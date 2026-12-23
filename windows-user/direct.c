/*
 * xtajit: the direct translator's engine in the x64 module (x-direct)
 *
 * Units built by target/i386/tcg/direct run between TCG's runs.  TCG's
 * lookup of a RIP the engine routes (one it has a unit for, or builds one
 * for on first sight) leaves cpu_exec with XT_EXCP_DIRECT, through the
 * module's foreign-code hook (ec_foreign_pc), and the run loop enters the
 * engine (xt_direct_run).  The engine enters the unit with the guest state
 * from env, and units go from one to the next through their lookups (the
 * shared lookup table, the dispatcher at the code buffer's start) and the
 * thread's return ring, until one leaves for a RIP no unit has, or a poll
 * or a fault stops it.  The state goes back to env, and the engine either
 * enters the next unit (building it), leaves for native code (as cpu_exec
 * would, XT_EXCP_NATIVE) or returns to TCG.  A run from native code (a
 * call's return, a callback) starts in the engine where cpu_exec would
 * only have left for it.  env is the interface at every boundary: TCG's
 * entry and exit already keep it canonical.
 *
 * Units are built only from pages that are executable and were never
 * writable, so the guest's own stores never change their code; a change
 * of mapping or protection reaches them through tb_invalidate_phys_range
 * (tcg_direct_invalidate), which retires them.  A retired unit's code
 * stays (a thread may still be inside it until its next poll, which every
 * other thread is made to reach); its routes and table entries go, and
 * the rings start again at each thread's next activation.
 *
 * A fault at a unit's guest access resumes the unit at the access's
 * recovery stub, which leaves through the exit with the state at the
 * instruction's start (the flags dead there taken from env, as last
 * exported); the engine then raises the guest's fault as TCG would.  An
 * ordered access that faults because it crosses 16 bytes declines its
 * instruction instead: TCG runs it from then on.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/cacheflush.h"
#include "qemu/atomic.h"
#include "qemu/units.h"
#include "qemu/rcu.h"
#include "qemu/host-utils.h"
#include "qemu/thread.h"
#include "hw/core/cpu.h"
#include "cpu.h"
#include "tcg/startup.h"
#include "exec/mmap-lock.h"
#include "exec/page-protection.h"
#include "accel/tcg/cpu-loop.h"
#include "accel/tcg/dispatch.h"
#include "user/cpu_loop.h"
#include "user/page-protection.h"
#include "accel/tcg/internal-common.h"
#include "accel/tcg/tb-internal.h"
#include "host/cpuinfo.h"
#include "tcg/tcg-cache.h"
#include "target/i386/tcg/direct/direct.h"
#include "target/i386/tcg/direct/a64.h"
#include "tcg/host-fpenv.h"
#include "xtajit.h"
#ifdef TARGET_X86_64
#include "arm64ec.h"
#else
/* A 32-bit process has no ARM64EC code. */
static inline bool xt_is_ec_code(uint64_t addr)
{
    return false;
}

#ifndef STATUS_CONFLICTING_ADDRESSES
#define STATUS_CONFLICTING_ADDRESSES ((NTSTATUS)0xc0000018)
#endif
/* The status of the band's reservation at 4 GiB (xt_direct_wow64_init) */
static NTSTATUS xtd_band;
#endif

/*
 * What a unit is entered with and leaves with (xtd_mod_enter's) besides
 * env's GPRs, XMM registers and RIP, which direct-asm.S loads and stores
 * in place: the flags as the direct ABI holds them, and x17.
 */
typedef struct XtDirectState {
    uint64_t nzcv, pf, af;
    uint64_t ring;                  /* x17, the direct ring's top */
    /*
     * The WOW64 module's exit: x10 whole, the next EIP with XTD_RIP_TCG,
     * which i386's 32-bit eip can't hold (the x64 module's eip keeps it).
     */
    uint64_t rip;
} XtDirectState;

QEMU_BUILD_BUG_ON(offsetof(XtDirectState, nzcv) != 0);
QEMU_BUILD_BUG_ON(offsetof(XtDirectState, ring) != 24);
QEMU_BUILD_BUG_ON(offsetof(CPUX86State, regs) != 0);
#ifndef TARGET_X86_64
/* direct-asm32.S's E_* and S_RIP */
QEMU_BUILD_BUG_ON(offsetof(CPUX86State, eip) != 0x20);
QEMU_BUILD_BUG_ON(offsetof(CPUX86State, segs[R_FS].base) != 0x88);
QEMU_BUILD_BUG_ON(offsetof(CPUX86State, xmm_regs) != 0x280);
QEMU_BUILD_BUG_ON(sizeof(ZMMReg) != 64);
QEMU_BUILD_BUG_ON(offsetof(XtDirectState, rip) != 32);
#endif



/*
 * The code buffer: segments, each with the dispatcher and the exit's glue
 * at its start, then units, all within a branch's reach of the start.  A
 * segment is begun when a unit doesn't fit the last one.  Units branch to
 * their own segment's dispatcher, and are linked to units of their own
 * segment alone; the dispatcher takes them to any.
 */
#define XTD_SEG_SIZE    (120 * MiB)
#define XTD_CODE_SIZE   (4 * XTD_SEG_SIZE)  /* reserved; committed as used */
#define XTD_DISP_SIZE   96
static size_t xtd_seg_size = XTD_SEG_SIZE;
static uint8_t *xtd_code;
static size_t xtd_code_used;
static uintptr_t xtd_out;       /* the first segment's, for tables' misses */
/* The dispatcher's literal of the units' exit (xt_direct_exit_lean) */
static uint32_t *xtd_exit_lit;

/* The lookup table units and the dispatcher index (CH-105-design §7). */
static uint64_t *xtd_lut;

/*
 * The routing map: a RIP's unit entry (a host address), XTD_TCG for a RIP
 * a build declined, 0 for none yet.  Open addressing; keys are written
 * once, under the mmap lock, and read without it.
 *
 * Two tables, one after the other in xtd_routes: most programs fit the
 * first.  The second is committed when the first is full, and takes every
 * new key from then on.
 */
#define XTD_TCG         1
#define XTD_ROUTE_BITS  19
#define XTD_ROUTE2_BITS 22
#define XTD_ROUTES      ((1u << XTD_ROUTE_BITS) + (1u << XTD_ROUTE2_BITS))
typedef struct XtdRoute {
    vaddr pc;
    uintptr_t host;
} XtdRoute;
static XtdRoute *xtd_routes;
static unsigned xtd_nroutes, xtd_nroutes2;
static unsigned xtd_routes_max = (1u << XTD_ROUTE_BITS) / 4 * 3;
static unsigned xtd_routes2_max = (1u << XTD_ROUTE2_BITS) / 2;
static bool xtd_routes2;        /* the second table is in use */
static bool xtd_routes_full;    /* neither takes another key */
/* The routes a checked unit was ever published at: a bit each, never clear. */
static uint32_t xtd_route_checked[DIV_ROUND_UP(XTD_ROUTES, 32)];

/*
 * Units, in the order (and so at the addresses) they were made, with
 * their records sorted by the access's address, and the RIPs routes may
 * lead into them from (the entry, its landings, its other joins).
 */
typedef struct XtdRec {
    uintptr_t at, stub;
    uint8_t live;
} XtdRec;
typedef struct XtdUnitInfo {
    uintptr_t start, end;
    vaddr lo, hi;
    uint32_t rec, nrec;
    uint32_t pcs, npcs;
    uint32_t ins, nins;     /* its instructions: offsets from lo, sorted */
    uint32_t hflags;        /* the build's */
    bool retired;
    /*
     * TCG-resident: for TCG's entries alone, or (retired too) for every
     * entry but the rings', until its guest code changes.
     */
    bool resident;
    bool checked;           /* it checks its code (xtd_build_check) */
    uint64_t sum;           /* checked: tcg_cache_hash64 of [lo, hi) */
    uint32_t in;            /* 1 + the first link into it (xtd_links), or 0 */
    uint32_t acts;          /* activations it began (entered from TCG) */
    uint64_t ticks;         /* their time, in counter ticks */
    uint32_t bounces;       /* of its last acts % 1024, those that bounced */
} XtdUnitInfo;
#define XTD_UNITS       (2 * 1024 * 1024)   /* reserved; committed as used */
#define XTD_RECS        (16 * 1024 * 1024)  /* reserved; committed as used */
#define XTD_RECS_STEP   (64 * 1024)
#define XTD_PCS         (16 * 1024 * 1024)
#define XTD_INS         (32 * 1024 * 1024)
static XtdUnitInfo *xtd_units;
static unsigned xtd_nunits, xtd_units_max = XTD_UNITS;
/*
 * For each 256-byte granule of the code buffer, 1 + the first unit that
 * ends above its start, or 0: unit_at's index (units are in address
 * order, so the unit holding an address is that one or a later one).
 */
#define XTD_GRAIN_SHIFT 8
static uint32_t *xtd_grain;
/*
 * The units by the guest pages they cover, for direct_invalidate (the mmap
 * lock held): 1 + the first node of a page's chain, or 0, and the nodes.
 * Pages share chains, so a walk checks each unit's range.  A node goes
 * once its unit is retired.  When no node can be had, xtd_nodes_full:
 * every unit is checked instead.
 */
typedef struct XtdPageNode {
    uint32_t unit;
    uint32_t next;          /* 1 + the next node, or 0 */
} XtdPageNode;
#define XTD_PAGE_BITS   16
#define XTD_NODES       (2 * XTD_UNITS)     /* reserved; committed as used */
static uint32_t *xtd_page_head;
static XtdPageNode *xtd_nodes;
static uint32_t xtd_nnodes, xtd_nodes_max = XTD_NODES, xtd_node_free;
static bool xtd_nodes_full;
/* XTCG_DIRECT_TEST_PAGES: 1 checks each walk against every unit */
static bool xtd_test_pages;
static XtdRec *xtd_recs;
static unsigned xtd_recs_committed;
static unsigned xtd_nrecs;
static vaddr *xtd_pcs;
static uint16_t *xtd_ins;

/* Links' records (link_add, below) */
typedef struct XtdLink {
    uint32_t site;          /* the branch: its word in the code buffer */
    uint32_t owner;         /* the unit it is in */
    uint32_t target;        /* the unit it points into, or XTD_UNLINKED */
    uint32_t next;          /* 1 + the next record in its chain, or 0 */
    vaddr rip;
} XtdLink;
#define XTD_UNLINKED    UINT32_MAX
#define XTD_LINKS_MAX   (16 * 1024 * 1024)   /* reserved; committed as used */
#define XTD_LINKS_STEP  (64 * 1024)
#define XTD_PEND_BITS   18
static XtdLink *xtd_links;
static uint32_t xtd_nlinks, xtd_links_cap;
static uint32_t *xtd_pend;      /* by bucket: 1 + the first pending link */
static unsigned xtd_nins;
static unsigned xtd_npcs;

/*
 * The code buffer and the arrays whose size follows it are reserved whole
 * and committed as they fill: SIZE bytes of BASE in steps of STEP.
 */
typedef struct XtdGrow {
    size_t size, step, committed;
} XtdGrow;
static XtdGrow xtd_code_grow = { XTD_CODE_SIZE, 2 * MiB };
static XtdGrow xtd_grain_grow = { (XTD_CODE_SIZE >> XTD_GRAIN_SHIFT) * 4,
                                  512 * KiB };
static XtdGrow xtd_units_grow = { XTD_UNITS * sizeof(XtdUnitInfo),
                                  512 * KiB };
static XtdGrow xtd_nodes_grow = { XTD_NODES * sizeof(XtdPageNode),
                                  512 * KiB };
static XtdGrow xtd_pcs_grow = { XTD_PCS * sizeof(vaddr), 512 * KiB };
static XtdGrow xtd_ins_grow = { XTD_INS * sizeof(uint16_t), 512 * KiB };

/* The first END bytes committed (under the lock): false if they can't be. */
static bool grow_to(XtdGrow *g, void *base, size_t end, DWORD prot)
{
    size_t to = MIN(ROUND_UP(end, g->step), g->size);

    if (end <= g->committed) {
        return true;
    }
    if (end > g->size ||
        !VirtualAlloc((char *)base + g->committed, to - g->committed,
                      MEM_COMMIT, prot)) {
        return false;
    }
    g->committed = to;
    return true;
}

static bool code_room(size_t end)
{
    return grow_to(&xtd_code_grow, xtd_code, end, PAGE_EXECUTE_READWRITE);
}

/* The segment P is in: its start, where its dispatcher is. */
static uint8_t *seg_of(uintptr_t p)
{
    size_t off = p - (uintptr_t)xtd_code;

    return xtd_code + off / xtd_seg_size * xtd_seg_size;
}

/* A branch at SITE may be linked to TO. */
static bool same_seg(const uint32_t *site, uintptr_t to)
{
    return seg_of((uintptr_t)site) == seg_of(to);
}

/*
 * Room for a unit of NEED bytes, in a new segment if the last has none:
 * its offset, or 0 if there is no more.  Under the lock.
 */
static size_t code_place(size_t need)
{
    size_t at = xtd_code_used, in = at % xtd_seg_size;
    bool begin = !in || in + need > xtd_seg_size;

    if (begin) {
        at = DIV_ROUND_UP(at, xtd_seg_size) * xtd_seg_size + XTD_DISP_SIZE;
    }
    if (at + need > XTD_CODE_SIZE || !code_room(at + need) ||
        !grow_to(&xtd_grain_grow, xtd_grain,
                 (((at + need) >> XTD_GRAIN_SHIFT) + 1) * 4, PAGE_READWRITE)) {
        return 0;
    }
    if (begin) {
        /* The dispatcher and its literals: the same anywhere. */
        uint8_t *seg = xtd_code + at - XTD_DISP_SIZE;

        memcpy(seg, xtd_code, XTD_DISP_SIZE);
        FlushInstructionCache(GetCurrentProcess(), seg, XTD_DISP_SIZE);
    }
    return at;
}

/*
 * The join map (CH-105-design §3.1): each unit's joins, {RIP, unit, the
 * word an entry there starts at}.  A RIP with no route yet that is a
 * valid unit's join is entered there, not built again, and discovery
 * ends a path at one.  Append-only, open addressing, under the mmap lock;
 * a RIP may be several units' join (a probe skips retired units and
 * units built under other hflags).
 */
#define XTD_JOIN_BITS   20
typedef struct XtdJoin {
    vaddr pc;
    uint32_t unit, word;
} XtdJoin;
static XtdJoin *xtd_joins;
static unsigned xtd_njoins;
static uint32_t xtd_build_hflags;   /* the build under way's, for its query */

/* Dispatcher hits (XTCG_DIRECT_COUNT, development): unit to unit. */
static uint64_t xtd_disp_hits;

/* Instructions declined after a crossing fault: TCG's from then on. */
#define XTD_DECLINED    1024
static vaddr xtd_declined[XTD_DECLINED];
static unsigned xtd_ndeclined;

/*
 * TCG residency: a decision that TCG's code, which keeps entering a unit
 * only to have it leave for TCG again, run the unit's code itself, for a
 * unit whose activations cost more in their switches than they gain.
 * Checked every 1024 activations the unit began:
 *   - the bounce test: an activation bounces when, entered once, it
 *     leaves for guest code TCG runs for good (end_tcg: a page units
 *     don't take, such as JIT code on a writable page, a TCG-resident
 *     unit's, a declined instruction or build), not native code: the
 *     unit is a stop between two runs of TCG's code, two switches for one
 *     entry's work.  At xtd_bounce_min bounces of the 1024, it goes;
 *   - the duration test (xtd_resident_ticks, counter ticks; 0, never): it
 *     goes when the 1024 average under that long.
 * With x-direct-resident=all, the unit is retired: every entry into it
 * goes to TCG, units' too.  With entry, it is only marked, and TCG's
 * entries are refused (route asked for TCG, which also decides a fresh
 * activation's first code, ring_pop_fresh): units that call it keep
 * running it, through their links, the table and the run loop's routes,
 * with no crossing, since the test's case against it is TCG's entries
 * alone.
 */
/*
 * The endings that bounce: a page units decline, and a unit the bounce
 * test made TCG-resident (PAGE); code TCG runs for good, but not such a
 * unit (TCG); either (ALL).
 */
enum { XTD_BOUNCE_PAGE, XTD_BOUNCE_TCG, XTD_BOUNCE_ALL };
static unsigned xtd_bounce_min = 512;
static int xtd_bounce_ends = XTD_BOUNCE_PAGE;
static uint64_t xtd_resident_ticks;
static uint64_t xtd_cntfrq;

static inline uint64_t ticks_now(void)
{
    uint64_t v;

    asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

/* The counter without ordering: for the residency check's estimates. */
static inline uint64_t ticks_fast(void)
{
    uint64_t v;

    asm volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

/* Bumped when a unit is retired: rings made before it start again. */
uint32_t xtd_gen;

/* The thread's state: its ring, between two guard regions. */
#define XTD_RING_SIZE   (64 * KiB)
typedef struct XtDirectThread {
    uint8_t *ring_base;     /* guard, ring, guard: 64 KiB each */
    uint64_t top;
    uint32_t gen;
    /*
     * The native round trip's lean form for this entry into units
     * (direct_lean): XTD_LEAN_*, or 0.
     */
    uint8_t lean;
    struct {
        bool pending, cross, maperr, replay, tracked;
        uint32_t code;
        vaddr addr;
        MMUAccessType access;
        uint8_t live;
    } f;
    /* The activation profile's (XTCG_DIRECT_PROF) */
    uint64_t p_end, p_hook;
    vaddr p_end_pc;
    int p_end_slot, p_end_cls;
    uint32_t p_hooks;
    /* A RIP TCG runs before a unit is entered there (XTD_RIP_TCG). */
    vaddr tcg_once;
    /*
     * The activation kept across a call to native code (direct_callout):
     * where it resumes, and the engine's generation when it left.
     */
    sigjmp_buf keep;
    uint32_t keep_gen;
    bool kept;
    /*
     * RSP where native code called in, for an activation that began at
     * that entry (xt_run_exec), or 0.
     */
    uint64_t entry_sp;
} XtDirectThread;
/* The assembly departure's (arm64ec.S's xtd_mod_out) */
QEMU_BUILD_BUG_ON(offsetof(XtDirectThread, top) != 8);
QEMU_BUILD_BUG_ON(offsetof(XtDirectThread, ring_base) != 0);
QEMU_BUILD_BUG_ON(offsetof(XtDirectThread, lean) != 0x14);
QEMU_BUILD_BUG_ON(XTD_RING_SIZE != 0x10000);

/*
 * Entries a build declined, by opcode (development: XTCG_DIRECT_STATS):
 * the entry's first opcode bytes past legacy and REX prefixes, as a key
 * (32-bit code's 40-4F are INC and DEC).
 */
#define XTD_DECL_KEYS   64
static struct {
    uint32_t key;
    uint64_t n;
} xtd_decl[XTD_DECL_KEYS];

static void decline_note(const uint8_t *p, size_t avail)
{
    uint32_t key = 0;
    size_t i = 0;

    while (i < avail && i < 4 &&
           (p[i] == 0x66 || p[i] == 0xf2 || p[i] == 0xf3 || p[i] == 0xf0 ||
            (TARGET_LONG_BITS == 64 && (p[i] & 0xf0) == 0x40))) {
        key = key << 8 | p[i];
        i++;
    }
    key = key << 8 | (i < avail ? p[i] : 0);
    if (i < avail && p[i] == 0x0f && i + 1 < avail) {
        key = key << 8 | p[i + 1];
    }
    for (unsigned k = 0; k < XTD_DECL_KEYS; k++) {
        if (xtd_decl[k].key == key || !xtd_decl[k].n) {
            xtd_decl[k].key = key;
            xtd_decl[k].n++;
            return;
        }
    }
}

static struct {
    uint64_t builds, insns, words, recs, landings;
    uint64_t declined_build, declined_page, full;
    uint64_t activations, entries, faults, crosses, pairs, retired, recentred;
    uint64_t tcg_once;
    uint64_t threads, threads_freed, resident, resident_bounce;
    uint64_t build_ticks;
    uint64_t why[4];
    uint64_t join_entries, stops_unit, joins_full;
    uint64_t kept, refills, resident_refused;
    uint64_t natives, first_entries, exec_activations;
    uint64_t links_built, links_published, unlinks, links_dropped, links_far;
    uint64_t ring_pops;
    uint64_t kept_departs, kept_resumes, native_returns;
    uint64_t admit_changed, admit_forced, bad_pages;
    uint64_t checked, stale, stale_pages;
    uint64_t rt_installed, rt_noncanon, rt_rejected[5];
    /* The unit cache (x-direct-cache) */
    uint64_t uc_lookups, uc_hits, uc_noimage, uc_nosnap, uc_declined;
    uint64_t uc_stale_pages, uc_stale_bytes, uc_full;
    uint64_t uc_rejects[TCG_CACHE_V_MAX];
    uint64_t uc_put, uc_put_image, uc_put_big, uc_put_bytes;
    /* Units outside images (x-direct-cache=copies), and hashing pages */
    uint64_t uc_copy_lookups, uc_copy_hits, uc_copy_unread, uc_copy_put;
    uint64_t uc_copy_put_bytes, uc_copy_hash_ticks, uc_copy_far;
    /* The shifted-build test (XTCG_DIRECT_TEST_RELOC) */
    uint64_t reloc_tested, reloc_differ, reloc_unbuilt;
    /* Ticks: a hit's lookup and checks; a miss's lookup; capture */
    uint64_t uc_hit_ticks, uc_check_ticks, uc_miss_ticks, uc_put_ticks;
    /* publish's parts, [0] installs, [1] builds: emit, flush, the rest */
    uint64_t pub_ticks[2][3], pub_n[2];
} xtd_stats;
/* Records the validator refused, by reason (any thread: compaction too). */
static uint64_t xtd_uc_invalid[5];

/*
 * Test: XTCG_DIRECT_TEST_ADMIT=N drops the entry page's flags (as another
 * thread's protection change would) before every Nth build takes the
 * mmap lock.
 */
static unsigned xtd_test_admit, xtd_admit_n;
static unsigned xtd_test_rt;          /* roundtrip() */
/*
 * Testing: XTCG_DIRECT_TEST_UC=1 changes a guest byte of every candidate
 * the files give (so that none matches memory); 2 keeps units under an
 * image base 64 KiB too high (so that lookups find other code's, or none).
 */
static unsigned xtd_test_uc;
/*
 * Test: XTCG_DIRECT_TEST_RELOC=1 builds every unit kept as a relative
 * record twice, first as if its bytes were 4.5 GiB and up to 16 MiB more on (or
 * back), and checks that both builds succeed or fail together and that
 * their records, made relative to their entry pages, are the same bytes
 * (xtd_build_reloc's contract).  Each difference is printed as found.
 */
static unsigned xtd_test_reloc;

/*
 * Development: XTCG_DIRECT_CALLS=0 leaves native calls to cpu_exec, both
 * ways (an activation ending at native code, a run starting in a unit).
 */
static bool xtd_calls = true;

/* Development: XTCG_DT_OFF=nopnext unlinks to a branch, not a NOP. */
static bool xtd_dt_nopnext;
/* Development: XTCG_DIRECT_LINK=0 leaves every exit to the dispatcher. */
static bool xtd_link = true;

/*
 * Development: XTCG_DIRECT_RING=0 leaves a call's ring entry in place when
 * the call returns other than by a unit's RET (ring_pop).
 */
static bool xtd_ringpop = true;

/*
 * Development: XTCG_DIRECT_KEEP=0 ends the activation at every call to
 * native code (direct_callout).
 */
static bool xtd_keep = true;

/*
 * The kept activation's departure and resume in assembly (arm64ec.S's
 * xtd_mod_out and xt_ec_fast_resume), where tcg_ecfast's run
 * (xt_ec_fast_asm): with xtd_keep and the RCU reader the thread's own.
 * Development: XTCG_DIRECT_FAST=0 leaves them to C.
 */
bool xtd_fast;
/*
 * Development: XTCG_DT_OFF=mxfast leaves calls under MXCSR's other modes
 * (RC, FTZ, DAZ) to the C departure (xtd_mod_out's mask of MXCSR).
 */
uint32_t xtd_mx_off;

/*
 * Development: XTCG_DIRECT_LEAN=0 turns off the native round trip's lean
 * form in assembly (xtd_out_fast's XTD_OUT_LEAN).
 */
bool xtd_lean = true;

/*
 * An activation's own costs, trimmed (development: XTCG_DIRECT_TRIM, a
 * mask of these in decimal, all by default):
 *   STATS  the per-activation counters only with the exit report or
 *          XTCG_DIRECT_STATS (atomic increments of shared lines);
 *   TIMER  the residency check's clock read without an ISB, and neither
 *          the read nor the check when residency is never;
 *   RESID  the unit's residency counters updated without atomic
 *          read-modify-writes (a racing update may be lost: they feed a
 *          heuristic);
 *   RCU    the thread's RCU reader from its record, not its TLS.
 */
enum {
    XTD_TRIM_STATS = 1,
    XTD_TRIM_TIMER = 2,
    XTD_TRIM_RESID = 4,
    XTD_TRIM_RCU = 8,
};
static unsigned xtd_trim = 15;
static bool xtd_counting;

/* A per-activation counter. */
static inline void act_inc(uint64_t *c)
{
    if (!(xtd_trim & XTD_TRIM_STATS) || xtd_counting || xt_exit_report) {
        qatomic_inc(c);
    }
}

/*
 * The activation profile (development: XTCG_DIRECT_PROF): why each
 * activation ended, where TCG entered, and the time between two on a
 * thread (TCG's, native code's and the kernel's, with the exit from
 * cpu_exec and the entry back).  A route to TCG keeps why it is one.
 */
enum {
    XTD_END_POLL, XTD_END_MODE, XTD_END_PAGE, XTD_END_TABLE,
    XTD_END_UNREADABLE, XTD_END_ENTRY, XTD_END_SIZE, XTD_END_OTHER,
    XTD_END_FULL, XTD_END_RESIDENT, XTD_END_DECLINED, XTD_END_CROSS,
    XTD_END_FAULT, XTD_END_ONCE, XTD_END_ROUTED, XTD_END_N
};
static const char *const xtd_end_name[XTD_END_N] = {
    "poll", "mode", "page", "route table", "unreadable",
    "build declined (entry)", "build declined (size)",
    "build declined (other)", "full", "TCG-resident unit",
    "declined instruction", "crossing", "fault", "TCG once (DIV)",
    "a route to TCG",
};
static bool xtd_prof;
static uint8_t *xtd_route_why;

#define XTD_PROF_BITS   16
#define XTD_HIST        32
typedef struct XtdProfEnt {
    vaddr a, b;
    uint32_t cls;
    uint64_t n, x, y;
} XtdProfEnt;
typedef struct XtdProfTab {
    XtdProfEnt *e;
    uint64_t dropped;
} XtdProfTab;
static struct {
    QemuSpin lock;
    XtdProfTab ends, starts, pairs;
    uint64_t end_n[XTD_END_N], end_gap[XTD_END_N], end_gapn[XTD_END_N];
    uint64_t act_hist[XTD_HIST], ent_hist[XTD_HIST], gap_hist[XTD_HIST];
    uint64_t exit_hist[XTD_HIST], hook_hist[XTD_HIST];
    uint64_t act_ticks, unit_ticks, gap_ticks, exit_ticks, exits;
    uint64_t start_entry, start_inner, start_first;
} xtd_p;

static unsigned prof_lg(uint64_t v)
{
    unsigned b = v ? 64 - clz64(v) : 0;

    return b < XTD_HIST ? b : XTD_HIST - 1;
}

/* T's entry for {A, B, CLS}, made if new; NULL if the table is full. */
static XtdProfEnt *prof_ent(XtdProfTab *t, vaddr a, vaddr b, uint32_t cls)
{
    unsigned mask = (1u << XTD_PROF_BITS) - 1;
    unsigned h = ((a ^ b * 31 ^ cls * 7) * 0x9e3779b97f4a7c15ull) >>
                 (64 - XTD_PROF_BITS);

    for (unsigned i = 0; i < 256; i++) {
        XtdProfEnt *e = &t->e[(h + i) & mask];

        if (!e->n) {
            e->a = a;
            e->b = b;
            e->cls = cls;
            return e;
        }
        if (e->a == a && e->b == b && e->cls == cls) {
            return e;
        }
    }
    t->dropped++;
    return NULL;
}

static void route_tcg(XtdRoute *r, int why)
{
    if (xtd_route_why) {
        xtd_route_why[r - xtd_routes] = why;
    }
    qatomic_store_release(&r->host, XTD_TCG);
}

static int xtd_poll_off(void)
{
    return (int)(offsetof(CPUState, neg.icount_decr.u32) - sizeof(CPUState));
}

/*
 * x-direct-prefault: a helper thread touches, ahead of the engine's
 * threads, the pages they are about to take first-touch faults on, which
 * they would otherwise take under the mmap lock:
 *
 * - the records of each image units are looked up in (the first lookup in
 *   an image queues it): each page of the image's envelopes in each pack
 *   of the translation cache's snapshot, once and in the file's order, and
 *   each segment whole, once;
 * - the code buffer's XTD_PF_WINDOW past what is used, moved on by
 *   publish each XTD_PF_STEP;
 * - the route, join and pending-link tables, whole, when the
 *   XTD_PF_TABLES'th unit is published: hash tables, of which that many
 *   units' entries touch most pages anyway.
 *
 * It changes no value.  File pages are read, guarded; the code buffer and
 * tables, which the engine writes meanwhile, get atomic adds of 0 in
 * assembly (FEAT_LSE; without it they are left alone): one indivisible
 * read-modify-write of the same value, which a racing store lands before
 * or after, and which isn't a C access to race with the engine's.
 *
 * The files are walked a chunk of XTD_PF_CHUNK index slots or pages at a
 * time, each under the RCU read lock, against the snapshot's generation;
 * an image's walk ends if the snapshot is replaced.  An image's pages are
 * marked in a bitmap, then touched in order.  The files' reads are held
 * to an allowance that grows with the code published, XTD_PF_FILES_STEP
 * per XTD_PF_STEP from XTD_PF_FILES_BASE up to XTD_PF_FILES_MAX: a
 * process that doesn't run much of an image's cached code doesn't read
 * all its records.  The code window and the tables come before the next
 * chunk.
 *
 * A chunk may overrun the allowance by up to a chunk.  A damaged index
 * entry ends the listing of its file, whose pages marked so far are
 * touched; a fault ends the touching of a file.
 *
 * The helper is created with the module's other internal threads, once
 * the settings are applied (xt_direct_prefault_start), never later, so
 * its creation can't race the process's end.  Requests are made under the
 * mmap lock and stored with release, then the helper is alerted; it
 * sleeps alertably, so an alert while it is awake ends its next sleep,
 * and the process's end (xt_internal_alert) wakes it to park.  None is
 * made once the process is ending.  The helper checks for a stop request
 * at each index slot and page.  If the registry couldn't keep its handle,
 * which that wake-up needs, it sleeps in XTD_PF_IDLE_MS slices instead.
 */
#define XTD_PF_IMGS         64
#define XTD_PF_SEGS         32
#define XTD_PF_WINDOW       (8 * MiB)
#define XTD_PF_STEP         (2 * MiB)
#define XTD_PF_TABLES       1024
#define XTD_PF_CHUNK        256
#define XTD_PF_IDLE_MS      50
#define XTD_PF_FILES_BASE   (8 * MiB)
#define XTD_PF_FILES_STEP   (8 * MiB)
#define XTD_PF_FILES_MAX    (128 * MiB)

NTSTATUS NTAPI NtAlertThread(HANDLE);
NTSTATUS NTAPI NtDelayExecution(BOOLEAN, PLARGE_INTEGER);

static HANDLE xtd_pf_thread;        /* set with qatomic_set */
static uint64_t xtd_pf_img[XTD_PF_IMGS];
static uint32_t xtd_pf_nimg;        /* stored with release, after the id */
static uint64_t xtd_pf_seen;        /* the last image asked for */
static bool xtd_pf_seen_ok;
static size_t xtd_pf_code_end;      /* page-aligned, stored with release */
static size_t xtd_pf_code_next;     /* SIZE_MAX: the helper is off */
static bool xtd_pf_tables;          /* asked for: stored with release */
/* The helper's, read with qatomic_read while it may run. */
static struct {
    uint64_t file_pages, file_bytes, code_pages, ticks;
    uint32_t walked, stale, files, waits;
    bool tables;
} xtd_pf_stats;

/* The helper's own: its walk through the images' records. */
enum { PF_START, PF_LIST, PF_TOUCH };
static struct {
    uint32_t img;               /* the image walked, in xtd_pf_img */
    bool active;
    uint64_t gen;               /* the snapshot's it walks */
    int file, phase;
    uint32_t slot, slot_end;    /* PF_LIST: the index slots left */
    uint32_t page, npages;      /* PF_TOUCH: the next page, the file's */
    uint64_t spent;             /* the files' bytes read */
    bool waiting;               /* for a larger allowance */
    uint64_t segs[XTD_PF_SEGS]; /* the segments walked: header checksums */
    int nseg;
} pf;
static unsigned long pf_bits[BITS_TO_LONGS(TCG_CACHE_FILE_PAGES)];

/* The pages of [@base, @base + @size) touched: their count. */
static uint64_t prefault_rw(void *base, size_t size)
{
    uint64_t n = 0;

    for (size_t o = 0; o < size && !xt_internal_stopping(); o += 4096, n++) {
        asm volatile(".arch_extension lse\n\tstadd wzr, [%0]"
                     : : "r"((uint8_t *)base + o) : "memory");
    }
    return n;
}

/* A chunk of file @f's part of the walk; the next file once it's done. */
static void prefault_file_chunk(const TCGCacheFile *f)
{
    uint32_t k = 0;

    switch (pf.phase) {
    case PF_START:
        pf.npages = MIN(DIV_ROUND_UP(f->size, 4096), TCG_CACHE_FILE_PAGES);
        pf.page = 0;
        bitmap_zero(pf_bits, pf.npages);
        if (f->hdr.magic != TCG_CACHE_PACK_MAGIC) {
            bool seen = false;

            for (int j = 0; j < pf.nseg && !seen; j++) {
                seen = pf.segs[j] == f->hdr.check;
            }
            if (seen || pf.nseg == XTD_PF_SEGS) {
                pf.file++;
                break;
            }
            pf.segs[pf.nseg++] = f->hdr.check;
            bitmap_set(pf_bits, 0, pf.npages);
            pf.phase = PF_TOUCH;
        } else {
            uint32_t n = tcg_cache_file_img_slots(f, xtd_pf_img[pf.img],
                                                  &pf.slot);

            if (!n) {
                pf.file++;
                break;
            }
            pf.slot_end = pf.slot + n;
            pf.phase = PF_LIST;
        }
        qatomic_inc(&xtd_pf_stats.files);
        break;
    case PF_LIST:
        for (; k < XTD_PF_CHUNK && pf.slot < pf.slot_end &&
             !xt_internal_stopping(); k++, pf.slot++) {
            if (!tcg_cache_file_mark(f, pf.slot, pf_bits)) {
                pf.slot = pf.slot_end;
                break;
            }
        }
        pf.spent += k * sizeof(TCGCacheIdx);
        if (pf.slot >= pf.slot_end) {
            pf.phase = PF_TOUCH;
        }
        break;
    case PF_TOUCH:
        for (; k < XTD_PF_CHUNK && !xt_internal_stopping(); k++) {
            pf.page = find_next_bit(pf_bits, pf.npages, pf.page);
            if (pf.page >= pf.npages ||
                !tcg_cache_file_touch(f, (uint64_t)pf.page * 4096)) {
                pf.page = pf.npages;
                break;
            }
            pf.page++;
        }
        pf.spent += (uint64_t)k * 4096;
        qatomic_add(&xtd_pf_stats.file_pages, k);
        if (pf.page >= pf.npages) {
            pf.file++;
            pf.phase = PF_START;
        }
        break;
    }
}

/* A chunk of the images' records' walk: false if there is none to do now. */
static bool prefault_files_step(uint32_t nimg)
{
    size_t code = qatomic_read(&xtd_code_used);
    uint64_t allow = MIN(XTD_PF_FILES_MAX, XTD_PF_FILES_BASE +
                         code / XTD_PF_STEP * XTD_PF_FILES_STEP);
    bool ended = false;

    if (!pf.active && pf.img == nimg) {
        return false;
    }
    if (pf.spent >= allow) {
        if (!pf.waiting) {
            qatomic_inc(&xtd_pf_stats.waits);
        }
        pf.waiting = true;
        return false;
    }
    pf.waiting = false;
    WITH_RCU_READ_LOCK_GUARD() {
        TCGCacheSnap *snap = qatomic_rcu_read(&tcg_cache_snap);

        if (!pf.active) {
            pf.active = true;
            pf.gen = snap ? snap->gen : 0;
            pf.file = 0;
            pf.phase = PF_START;
        }
        if (!snap || snap->gen != pf.gen) {
            qatomic_inc(&xtd_pf_stats.stale);
            ended = true;
        } else if (pf.file >= snap->n) {
            qatomic_inc(&xtd_pf_stats.walked);
            ended = true;
        } else {
            prefault_file_chunk(&snap->f[pf.file]);
        }
    }
    if (ended) {
        pf.active = false;
        pf.img++;
    }
    qatomic_set(&xtd_pf_stats.file_bytes, pf.spent);
    return true;
}

static unsigned __stdcall prefault_main(void *arg)
{
    LARGE_INTEGER forever = { .QuadPart = INT64_MIN };
    LARGE_INTEGER slice = { .QuadPart = -XTD_PF_IDLE_MS * 10000LL };
    bool lse = cpuinfo & CPUINFO_LSE;
    bool tables_done = false, alertable = xt_internal_alertable();
    size_t code_done = 0;

    if (xt_internal_stopping()) {
        xt_internal_park();
    }
    xt_track_own_thread();
#ifdef TARGET_X86_64
    xt_rcu_ensure();
#else
    rcu_register_thread();
#endif
    for (;;) {
        uint32_t nimg = qatomic_load_acquire(&xtd_pf_nimg);
        size_t end = qatomic_load_acquire(&xtd_pf_code_end);
        bool tables = !tables_done && qatomic_load_acquire(&xtd_pf_tables);
        uint64_t t0 = ticks_now();

        /* The process's end: here it holds nothing. */
        if (xt_internal_stopping()) {
            xt_internal_park();
        }
        if (tables) {
            if (lse) {
                size_t pages = ((sizeof(XtdRoute) << XTD_ROUTE_BITS) +
                                (sizeof(XtdJoin) << XTD_JOIN_BITS) +
                                (sizeof(uint32_t) << XTD_PEND_BITS)) / 4096;

                pages -= prefault_rw(xtd_routes,
                                     sizeof(XtdRoute) << XTD_ROUTE_BITS);
                pages -= prefault_rw(xtd_joins,
                                     sizeof(XtdJoin) << XTD_JOIN_BITS);
                pages -= prefault_rw(xtd_pend,
                                     sizeof(uint32_t) << XTD_PEND_BITS);
                qatomic_set(&xtd_pf_stats.tables, pages == 0);
            }
            tables_done = true;
        } else if (code_done < end) {
            if (lse) {
                /* From the first page with nothing in it. */
                size_t from = ROUND_UP(qatomic_read(&xtd_code_used), 4096);

                from = MAX(from, code_done);
                if (from < end) {
                    qatomic_add(&xtd_pf_stats.code_pages,
                                prefault_rw(xtd_code + from, end - from));
                }
            }
            code_done = end;
        } else if (!prefault_files_step(nimg)) {
            NtDelayExecution(TRUE, alertable ? &forever : &slice);
            continue;
        }
        qatomic_add(&xtd_pf_stats.ticks, ticks_now() - t0);
    }
    return 0;
}

/* Whether requests are made: the helper runs, and the process isn't ending. */
static bool prefault_ready(void)
{
    if (!xtd_pf_thread || xt_internal_stopping()) {
        xtd_pf_code_next = SIZE_MAX;
        return false;
    }
    return true;
}

/*
 * The helper started, with x-direct-prefault, once the settings are
 * applied (x-direct is set up before the others are), with the module's
 * other internal threads.
 */
void xt_direct_prefault_start(void)
{
    if (tcg_direct && tcg_direct_prefault) {
        qatomic_set(&xtd_pf_thread,
                    (HANDLE)_beginthreadex(NULL, 0, prefault_main, NULL, 0,
                                           NULL));
    }
}

/* The code buffer's window moved on past what is used: under the lock. */
static void prefault_code(void)
{
    size_t end = MIN(ROUND_UP(xtd_code_used + XTD_PF_WINDOW, 4096),
                     XTD_CODE_SIZE);

    if (!prefault_ready()) {
        return;
    }
    if (!code_room(end)) {
        end = xtd_code_grow.committed;
    }
    /* At the step's boundaries, where the files' allowance grows too. */
    xtd_pf_code_next = ROUND_UP(xtd_code_used + 1, XTD_PF_STEP);
    qatomic_store_release(&xtd_pf_code_end, end);
    NtAlertThread(xtd_pf_thread);
}

/* The tables asked for: under the lock. */
static void prefault_tables(void)
{
    if (prefault_ready()) {
        qatomic_store_release(&xtd_pf_tables, true);
        NtAlertThread(xtd_pf_thread);
    }
}

/* Image @id's records to be touched: under the mmap lock. */
static void prefault_image(uint64_t id)
{
    uint32_t n = xtd_pf_nimg;

    if ((xtd_pf_seen_ok && id == xtd_pf_seen) || !prefault_ready()) {
        return;
    }
    xtd_pf_seen = id;
    xtd_pf_seen_ok = true;
    for (uint32_t i = 0; i < n; i++) {
        if (xtd_pf_img[i] == id) {
            return;
        }
    }
    if (n < XTD_PF_IMGS) {
        xtd_pf_img[n] = id;
        qatomic_store_release(&xtd_pf_nimg, n + 1);
        NtAlertThread(xtd_pf_thread);
    }
}

/* The host can run units, and the engine is set up: x-direct's check. */
static bool xtd_ok(void)
{
    static int state;
    uint32_t *w;
    uint8_t *lut;

    if (state) {
        return state > 0;
    }
    state = -1;
    if (!(cpuinfo & CPUINFO_LSE2) || !(cpuinfo & CPUINFO_LRCPC2) ||
        !(cpuinfo & CPUINFO_SHA1)) {
        return false;
    }
    xtd_code = VirtualAlloc(NULL, XTD_CODE_SIZE, MEM_RESERVE,
                            PAGE_EXECUTE_READWRITE);
    lut = VirtualAlloc(NULL, 32u << XTD_LUT_BITS, MEM_RESERVE | MEM_COMMIT,
                       PAGE_READWRITE);
    xtd_routes = VirtualAlloc(NULL, XTD_ROUTES * sizeof(XtdRoute),
                              MEM_RESERVE, PAGE_READWRITE);
    xtd_units = VirtualAlloc(NULL, xtd_units_grow.size, MEM_RESERVE,
                             PAGE_READWRITE);
    xtd_grain = VirtualAlloc(NULL, xtd_grain_grow.size, MEM_RESERVE,
                             PAGE_READWRITE);
    xtd_page_head = VirtualAlloc(NULL, sizeof(uint32_t) << XTD_PAGE_BITS,
                                 MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    xtd_nodes = VirtualAlloc(NULL, xtd_nodes_grow.size, MEM_RESERVE,
                             PAGE_READWRITE);
    xtd_recs = VirtualAlloc(NULL, XTD_RECS * sizeof(XtdRec), MEM_RESERVE,
                            PAGE_READWRITE);
    xtd_pcs = VirtualAlloc(NULL, xtd_pcs_grow.size, MEM_RESERVE,
                           PAGE_READWRITE);
    xtd_ins = VirtualAlloc(NULL, xtd_ins_grow.size, MEM_RESERVE,
                           PAGE_READWRITE);
    xtd_joins = VirtualAlloc(NULL, sizeof(XtdJoin) << XTD_JOIN_BITS,
                             MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!xtd_code || !lut || !xtd_recs || !xtd_joins || !xtd_grain ||
        !xtd_page_head || !xtd_nodes ||
        !xtd_pcs || !xtd_ins || !xtd_units || !xtd_routes ||
        !VirtualAlloc(xtd_routes, sizeof(XtdRoute) << XTD_ROUTE_BITS,
                      MEM_COMMIT, PAGE_READWRITE) || !code_room(1)) {
        return false;
    }
    if (getenv("XTCG_DIRECT_TEST_FULL")) {
        unsigned n = MAX(atoi(getenv("XTCG_DIRECT_TEST_FULL")), 1);

        xtd_routes_max = MIN(n, xtd_routes_max);
        xtd_routes2_max = MIN(2 * n, xtd_routes2_max);
        xtd_units_max = MIN(n, XTD_UNITS);
    }
    if (getenv("XTCG_DIRECT_TEST_SEG")) {
        size_t n = atoi(getenv("XTCG_DIRECT_TEST_SEG")) * KiB;

        xtd_seg_size = MIN(MAX(n, 512 * KiB), XTD_SEG_SIZE);
    }
    if (getenv("XTCG_DIRECT_TEST_PAGES")) {
        xtd_test_pages = true;
        xtd_nodes_max = MAX(atoi(getenv("XTCG_DIRECT_TEST_PAGES")), 1);
        xtd_nodes_max = xtd_nodes_max == 1 ? XTD_NODES : xtd_nodes_max;
    }
    if (getenv("XTCG_DIRECT_CALLS") && !atoi(getenv("XTCG_DIRECT_CALLS"))) {
        xtd_calls = false;
    }
    if (getenv("XTCG_DIRECT_TEST_RT")) {
        xtd_test_rt = atoi(getenv("XTCG_DIRECT_TEST_RT"));
    }
    if (getenv("XTCG_DIRECT_TEST_UC")) {
        xtd_test_uc = atoi(getenv("XTCG_DIRECT_TEST_UC"));
    }
    if (getenv("XTCG_DIRECT_TEST_RELOC")) {
        xtd_test_reloc = atoi(getenv("XTCG_DIRECT_TEST_RELOC"));
    }
    if (getenv("XTCG_DIRECT_TEST_ADMIT")) {
        xtd_test_admit = atoi(getenv("XTCG_DIRECT_TEST_ADMIT"));
    }
    if (getenv("XTCG_DIRECT_LINK") && !atoi(getenv("XTCG_DIRECT_LINK"))) {
        xtd_link = false;
    }
    if (getenv("XTCG_DIRECT_RING") && !atoi(getenv("XTCG_DIRECT_RING"))) {
        xtd_ringpop = false;
    }
    if (getenv("XTCG_DIRECT_KEEP") && !atoi(getenv("XTCG_DIRECT_KEEP"))) {
        xtd_keep = false;
    }
    xtd_build_linkable = xtd_link;
    xtd_build_counter = true;
    xtd_dt_nopnext = getenv("XTCG_DT_OFF") &&
                     strstr(getenv("XTCG_DT_OFF"), "nopnext");
    if (getenv("XTCG_DT_OFF") && strstr(getenv("XTCG_DT_OFF"), "mxfast")) {
        xtd_mx_off = 0xe040;
    }
    if (getenv("XTCG_DIRECT_LEAN") && !atoi(getenv("XTCG_DIRECT_LEAN"))) {
        xtd_lean = false;
    }
    if (getenv("XTCG_DIRECT_TRIM")) {
        xtd_trim = atoi(getenv("XTCG_DIRECT_TRIM"));
    }
    xtd_fast = xtd_keep && (xtd_trim & XTD_TRIM_RCU) &&
               !(getenv("XTCG_DIRECT_FAST") &&
                 !atoi(getenv("XTCG_DIRECT_FAST")));
    /* The exit report's setting comes later, and is read at each count. */
    xtd_counting = getenv("XTCG_DIRECT_STATS");
    xtd_pend = VirtualAlloc(NULL, sizeof(uint32_t) << XTD_PEND_BITS,
                            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    xtd_links = VirtualAlloc(NULL, XTD_LINKS_MAX * sizeof(XtdLink),
                             MEM_RESERVE, PAGE_READWRITE);
    if (!xtd_pend || !xtd_links) {
        return false;
    }
    if (getenv("XTCG_DIRECT_PROF")) {
        xtd_route_why = g_new0(uint8_t, XTD_ROUTES);
        xtd_p.ends.e = g_new0(XtdProfEnt, 1u << XTD_PROF_BITS);
        xtd_p.starts.e = g_new0(XtdProfEnt, 1u << XTD_PROF_BITS);
        xtd_p.pairs.e = g_new0(XtdProfEnt, 1u << XTD_PROF_BITS);
        qemu_spin_init(&xtd_p.lock);
        xtd_prof = true;
    }
    xtd_lut = (uint64_t *)ROUND_UP((uintptr_t)lut, 16u << XTD_LUT_BITS);
    xtd_lut_base = (uintptr_t)xtd_lut;
    {
        uint64_t frq;

        asm volatile("mrs %0, cntfrq_el0" : "=r"(frq));
        xtd_cntfrq = frq;
        /*
         * Units stay the engine's however short their activations.
         * Development: XTCG_DIRECT_RESIDENT_US=N makes a unit whose
         * activations average under N us TCG-resident (checked every 1024
         * activations).
         */
        xtd_resident_ticks = 0;
        if (getenv("XTCG_DIRECT_RESIDENT_US")) {
            xtd_resident_ticks =
                frq * atoi(getenv("XTCG_DIRECT_RESIDENT_US")) / 1000000;
        }
    }
    /*
     * Development: XTCG_DIRECT_BOUNCE=N, the bounces of 1024 activations
     * that make a unit TCG-resident; 0, never.
     */
    if (getenv("XTCG_DIRECT_BOUNCE")) {
        xtd_bounce_min = atoi(getenv("XTCG_DIRECT_BOUNCE"));
    }
    /*
     * Development: XTCG_DIRECT_BOUNCE_ENDS=page|tcg|all, the endings that
     * bounce.
     */
    if (getenv("XTCG_DIRECT_BOUNCE_ENDS")) {
        const char *e = getenv("XTCG_DIRECT_BOUNCE_ENDS");

        xtd_bounce_ends = !strcmp(e, "tcg") ? XTD_BOUNCE_TCG :
                          !strcmp(e, "all") ? XTD_BOUNCE_ALL : XTD_BOUNCE_PAGE;
    }
    if (xtd_bounce_min && !xtd_route_why) {
        xtd_route_why = g_new0(uint8_t, XTD_ROUTES);
    }

    /*
     * The dispatcher (x10 the target RIP): the table's entry for it, its
     * poll, the jump; a miss or a poll goes out, to the exit.
     */
    w = (uint32_t *)xtd_code;
    w[0] = a64_ldr_lit(12, 40);
    w[1] = a64_bitfield(1, true, 12, 10, 60, XTD_LUT_BITS - 1);
    w[2] = a64_ldp(12, 13, 12);
    w[3] = a64_addsub_r(2, true, 12, 12, 10, A64_LSL, 0);
    w[4] = a64_cb(true, true, 12, 16);
    w[5] = a64_ldur(2, true, 11, 28, xtd_poll_off());
    w[6] = a64_tb(true, 11, 31, 8);
    w[7] = a64_br(13);
    if (getenv("XTCG_DIRECT_COUNT")) {
        /* A hit counts itself first (an atomic add), at w[16]. */
        uint64_t hits = (uintptr_t)&xtd_disp_hits;

        w[7] = a64_b(9 * 4);
        w[16] = a64_ldr_lit(11, 6 * 4);
        w[17] = 0xd2800020 | 12;                /* mov x12, #1 */
        w[18] = 0xf820001f | 12 << 16 | 11 << 5;  /* stadd x12, [x11] */
        w[19] = a64_br(13);
        memcpy(w + 22, &hits, 8);
    }
    w[8] = a64_ldr_lit(11, 16);         /* out: */
    w[9] = a64_br(11);
    memcpy(w + 10, &xtd_lut_base, 8);
    {
        /*
         * The x64 module's units leave through the departure to native
         * code (xtd_mod_out); the WOW64 module's straight to the exit.
         */
#ifdef TARGET_X86_64
        uint64_t exit_addr = (uintptr_t)xtd_mod_out;
#else
        uint64_t exit_addr = (uintptr_t)xtd_mod_exit;
#endif

        memcpy(w + 12, &exit_addr, 8);
    }
    xtd_out = (uintptr_t)(w + 8);
    xtd_exit_lit = w + 12;
    qatomic_set(&xtd_code_used, XTD_DISP_SIZE);
    FlushInstructionCache(GetCurrentProcess(), xtd_code, xtd_code_used);
    for (unsigned i = 0; i < 2u << XTD_LUT_BITS; i += 2) {
        xtd_lut[i] = 0;                 /* empty: {0, the miss path} */
        xtd_lut[i + 1] = xtd_out;
    }
    state = 1;
    return true;
}

/*
 * The units leave by xtd_mod_out's lean form (arm64ec.c, once it has
 * found the lean form can run): the dispatcher's exit address, before any
 * unit runs.
 */
#ifdef TARGET_X86_64
void xt_direct_exit_lean(void)
{
    uint64_t exit_addr = (uintptr_t)xtd_mod_out_lean;

    if (xtd_exit_lit) {
        memcpy(xtd_exit_lit, &exit_addr, 8);
        FlushInstructionCache(GetCurrentProcess(), xtd_code, xtd_code_used);
    }
}
#endif

static XtdRoute *route_probe(XtdRoute *tab, unsigned bits, vaddr pc,
                             bool insert)
{
    unsigned mask = (1u << bits) - 1;
    unsigned h = (pc * 0x9e3779b97f4a7c15ull) >> (64 - bits);

    for (unsigned i = 0; i < 64; i++) {
        XtdRoute *r = &tab[(h + i) & mask];
        vaddr k = qatomic_load_acquire(&r->pc);

        if (k == pc) {
            return r;
        }
        if (k == 0) {
            if (!insert) {
                return NULL;
            }
            r->host = 0;
            qatomic_store_release(&r->pc, pc);
            return r;
        }
    }
    return NULL;
}

/* The second table in use, from now on: false if it can't be committed. */
static bool routes2_open(void)
{
    if (!xtd_routes2 &&
        VirtualAlloc(xtd_routes + (1u << XTD_ROUTE_BITS),
                     sizeof(XtdRoute) << XTD_ROUTE2_BITS, MEM_COMMIT,
                     PAGE_READWRITE)) {
        qatomic_store_release(&xtd_routes2, true);
    }
    return xtd_routes2;
}

static XtdRoute *route_find(vaddr pc, bool insert)
{
    XtdRoute *r;

    /* A key of 0 marks a free slot: RIP 0, never code, has no route. */
    if (!pc) {
        return NULL;
    }
    r = route_probe(xtd_routes, XTD_ROUTE_BITS, pc, false);
    if (!r && qatomic_load_acquire(&xtd_routes2)) {
        r = route_probe(xtd_routes + (1u << XTD_ROUTE_BITS), XTD_ROUTE2_BITS,
                        pc, false);
    }
    if (r || !insert) {
        return r;
    }
    if (!xtd_routes2 && xtd_nroutes < xtd_routes_max) {
        r = route_probe(xtd_routes, XTD_ROUTE_BITS, pc, true);
        if (r) {
            xtd_nroutes++;
            return r;
        }
    }
    if (xtd_nroutes2 < xtd_routes2_max && routes2_open()) {
        r = route_probe(xtd_routes + (1u << XTD_ROUTE_BITS), XTD_ROUTE2_BITS,
                        pc, true);
        if (r) {
            xtd_nroutes2++;
            return r;
        }
    }
    qatomic_set(&xtd_routes_full, true);
    return NULL;
}

/*
 * A lookup table entry, as one single-copy-atomic pair (FEAT_LSE2): a
 * reader sees the old pair or the new one, never a key with another's
 * entry.
 */
static void lut_store(uint64_t *e, vaddr pc, uintptr_t host)
{
    /* What the entry leads to (code, records, routes) before the entry. */
    smp_wmb();
    asm volatile("stp %1, %2, [%0]" : : "r"(e), "r"(pc), "r"(host)
                 : "memory");
}

static void lut_set(vaddr pc, uintptr_t host)
{
    lut_store(xtd_lut + 2 * (pc & ((1u << XTD_LUT_BITS) - 1)), pc, host);
}

/*
 * Refills in progress, without the mmap lock, by thread: route refills an
 * entry with its slot raised, and lut_clear_unit waits for every slot to
 * drop before it clears.  Indexed by a hash of the thread (threads that
 * share a slot add), one cache line each.
 */
#define XTD_REFILL_SLOTS 64     /* 1 << 6, lut_refill's hash */
static struct {
    uint32_t n;
} QEMU_ALIGNED(64) xtd_refilling[XTD_REFILL_SLOTS];

/*
 * Make PC's entry lead to its route's host, if that is a unit, without the
 * mmap lock.  The slot raised (W), a full barrier, the route read (R); a
 * retirement changes routes (W), a full barrier, then reads the slots (R)
 * in lut_clear_unit.  So either the retirement sees the slot and waits for
 * the store, which its clear then removes, or this read sees the route
 * changed and stores nothing: once lut_clear_unit returns, no entry leads
 * into the unit, and none will.
 */
static void lut_refill(XtThread *t, XtdRoute *r, vaddr pc)
{
    uint32_t *slot = &xtd_refilling[((uintptr_t)t * 0x9e3779b97f4a7c15ull) >>
                                    (64 - 6)].n;
    uintptr_t host;

    qatomic_inc(slot);
    smp_mb();                   /* the slot raised before the route read */
    host = qatomic_load_acquire(&r->host);
    if (host > XTD_TCG) {
        lut_set(pc, host);
        act_inc(&xtd_stats.refills);
    }
    qatomic_dec(slot);          /* a release: after the entry's store */
}

/*
 * Empty the entries that lead into UI: {0, the miss path}.  An entry is
 * set only for a RIP whose route leads into a unit, and every such RIP is
 * in that unit's list (its entry, landings and joins).
 */
static void lut_clear_unit(const XtdUnitInfo *ui)
{
    /* The routes into UI changed first: wait out the refills (lut_refill). */
    smp_mb();
    for (unsigned i = 0; i < XTD_REFILL_SLOTS; i++) {
        while (qatomic_load_acquire(&xtd_refilling[i].n)) {
            cpu_relax();
        }
    }
    for (unsigned k = 0; k < ui->npcs; k++) {
        vaddr pc = xtd_pcs[ui->pcs + k];
        uint64_t *e = xtd_lut + 2 * (pc & ((1u << XTD_LUT_BITS) - 1));
        uintptr_t h = qatomic_read(&e[1]);

        if (qatomic_read(&e[0]) == pc && h >= ui->start && h < ui->end) {
            lut_store(e, 0, xtd_out);
        }
    }
}

/*
 * The corpus (development, XTCG_DIRECT_CORPUS=DIR): DIR\xtd-corpus-PID.bin,
 * XtdCorpusRec records (direct.h), written under the mmap lock.
 */
NTSTATUS NTAPI NtCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                            PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG,
                            ULONG, ULONG, PVOID, ULONG);
NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                           PVOID, ULONG, PLARGE_INTEGER, PULONG);

#define XTD_CORPUS_PAGES (1u << 16)
static HANDLE xtd_corpus;
static vaddr xtd_corpus_pages[XTD_CORPUS_PAGES];    /* page + 1; 0 free */

/* DIR\\NAME-<pid>.EXT, created for appending, or NULL. */
static HANDLE out_open(const char *dir, const char *name0, const char *ext)
{
    HANDLE h;
    char name[600];
    WCHAR path[600];
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    int k;

    if (!dir || !*dir) {
        return NULL;
    }
    snprintf(name, sizeof(name), "\\??\\%s\\%s-%lu.%s", dir, name0,
             GetCurrentProcessId(), ext);
    for (k = 0; name[k] && k < ARRAY_SIZE(path) - 1; k++) {
        path[k] = (unsigned char)name[k];
    }
    path[k] = 0;
    us.Buffer = path;
    us.Length = k * sizeof(WCHAR);
    us.MaximumLength = us.Length + sizeof(WCHAR);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NtCreateFile(&h, FILE_APPEND_DATA | SYNCHRONIZE, &oa, &io, NULL,
                     FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
                     FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL,
                     0) < 0) {
        return NULL;
    }
    return h;
}

static void corpus_open(void)
{
    xtd_corpus = out_open(getenv("XTCG_DIRECT_CORPUS"), "xtd-corpus", "bin");
}

/*
 * Development: XTCG_DIRECT_MAP=DIR writes DIR\\xtd-map-<pid>.txt, each unit
 * as it is published: "U start end entry lo hi", then "I word rip" for
 * each instruction, "X word rip src" for each exit and "M word why" for
 * each main-line materialization of deferred flags (words as host
 * addresses).
 */
static HANDLE xtd_map;

static void map_unit(uint32_t *dst, const XtdBuild *b, vaddr entry)
{
    static char buf[1 << 16];
    IO_STATUS_BLOCK io;
    size_t n;
    int word;
    vaddr rip, src;

    n = snprintf(buf, sizeof(buf), "U %p %p %" PRIx64 " %" PRIx64 " %"
                 PRIx64 "\n", dst, dst + b->words, (uint64_t)entry,
                 (uint64_t)b->lo, (uint64_t)b->hi);
    for (int k = 0; k < b->insns && n < sizeof(buf) - 64; k++) {
        n += snprintf(buf + n, sizeof(buf) - n, "I %p %" PRIx64 "\n",
                      dst + xtd_build_insn_word(k),
                      (uint64_t)xtd_build_insn(k));
    }
    for (int k = 0; k < xtd_build_nexits() && n < sizeof(buf) - 80; k++) {
        if (xtd_build_exit(k, &word, &rip, &src)) {
            n += snprintf(buf + n, sizeof(buf) - n, "X %p %" PRIx64 " %"
                          PRIx64 "\n", dst + word, (uint64_t)rip,
                          (uint64_t)src);
        }
    }
    for (int k = 0; k < xtd_build_nmats() && n < sizeof(buf) - 48; k++) {
        int why;

        xtd_build_mat(k, &word, &why);
        n += snprintf(buf + n, sizeof(buf) - n, "M %p %d\n", dst + word, why);
    }
    for (int k = 0; k < xtd_build_ncfinv() && n < sizeof(buf) - 48; k++) {
        int why;

        xtd_build_cfinv(k, &word, &why);
        n += snprintf(buf + n, sizeof(buf) - n, "C %p %d\n", dst + word, why);
    }
    NtWriteFile(xtd_map, NULL, NULL, NULL, &io, buf, n, NULL, NULL);
}

static void corpus_rec(uint32_t tag, uint32_t hflags, uint64_t addr,
                       uint64_t n, const void *page)
{
    XtdCorpusRec r = { .tag = tag, .hflags = hflags, .addr = addr, .n = n };
    IO_STATUS_BLOCK io;

    NtWriteFile(xtd_corpus, NULL, NULL, NULL, &io, &r, sizeof(r), NULL,
                NULL);
    if (page) {
        NtWriteFile(xtd_corpus, NULL, NULL, NULL, &io, (void *)page,
                    TARGET_PAGE_SIZE, NULL, NULL);
    }
}

/* PAGE's bytes, once. */
static void corpus_page(vaddr page, const uint8_t *bytes)
{
    unsigned h = (uint32_t)((page >> 12) * 0x9e3779b97f4a7c15ull >> 48);

    for (unsigned i = 0; i < XTD_CORPUS_PAGES; i++) {
        vaddr *e = &xtd_corpus_pages[(h + i) & (XTD_CORPUS_PAGES - 1)];

        if (*e == page + 1) {
            return;
        }
        if (!*e) {
            *e = page + 1;
            corpus_rec('P', 0, page, 0, bytes);
            return;
        }
    }
}

/* x-smc=track: the guest's next store to PAGE is reported (track.c). */
static bool page_tracked(vaddr page)
{
    return tcg_smc_track &&
           (page_get_flags(page) & (PAGE_WRITE_ORG | PAGE_WRITE)) ==
           PAGE_WRITE_ORG;
}

/*
 * Executable, mapped, and never writable, so that the guest's stores can't
 * change it, or tracked.
 */
static bool page_eligible(vaddr page)
{
    int f;

    if (page > guest_addr_max || xt_is_ec_code(page)) {
        return false;
    }
    f = page_get_flags(page);
    return (f & (PAGE_VALID | PAGE_EXEC | PAGE_READ)) ==
           (PAGE_VALID | PAGE_EXEC | PAGE_READ) &&
           (!(f & (PAGE_WRITE | PAGE_WRITE_ORG)) || page_tracked(page));
}

/* Whether PAGE, not eligible, may be once it is tracked. */
static bool page_trackable(vaddr page)
{
    const int rwx = PAGE_VALID | PAGE_EXEC | PAGE_READ | PAGE_WRITE;

    return tcg_smc_track && page <= guest_addr_max && !xt_is_ec_code(page) &&
           (page_get_flags(page) & rwx) == rwx && tcg_smc_tracker->wants(page);
}

/*
 * PAGE eligible, tracked for it if need be: before the code there is read,
 * so that no store after that is missed.  Under the mmap lock.
 */
static bool page_admit(vaddr page)
{
    if (!page_eligible(page) && page_trackable(page)) {
        tb_lock_page0(page);
    }
    return page_eligible(page);
}

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                     PSIZE_T);

/*
 * Checked units (x-direct-checked): code on a page the guest may write
 * gets units that compare their own bytes at each entry (xtd_build_check).
 * With image, only where the page is a loaded image's: .NET's runtime, say,
 * patches a page of its helpers at its start and leaves it writable; code
 * generated at run time stays TCG's.
 *
 * What is known of such pages, by hash, one page a slot, written under the
 * mmap lock or on a miss, and read without it: a page wrongly taken or left
 * is only slower.  A page whose units went stale XTD_STALE_MAX times is
 * TCG's from then on, since retired units' code is never freed.
 */
#define XTD_CK_BITS     10
#define XTD_STALE_MAX   16
enum { XTD_CK_NONE, XTD_CK_NO, XTD_CK_YES };
static uint64_t xtd_ck[1 << XTD_CK_BITS];   /* page | stale << 4 | state */
static uint64_t xtd_build_sum;     /* the checked unit being built's sum */

static uint64_t *ck_slot(vaddr page)
{
    return &xtd_ck[(uint32_t)((page >> TARGET_PAGE_BITS) * 0x9e3779b1u) >>
                   (32 - XTD_CK_BITS)];
}

/* Whether code on PAGE, which isn't eligible, may have checked units. */
static bool page_checkable(vaddr page)
{
    int f = page_get_flags(page);
    uint64_t *s, v;

    if (!tcg_direct_checked || page > guest_addr_max || xt_is_ec_code(page) ||
        (f & (PAGE_VALID | PAGE_EXEC | PAGE_READ)) !=
        (PAGE_VALID | PAGE_EXEC | PAGE_READ)) {
        return false;
    }
    s = ck_slot(page);
    v = qatomic_read(s);
    if ((v & TARGET_PAGE_MASK) != page || !(v & 3)) {
        MEMORY_BASIC_INFORMATION mbi;
        bool yes = tcg_direct_checked == TCG_DIRECT_CHECKED_ALL ||
                   (NtQueryVirtualMemory(GetCurrentProcess(),
                                         (void *)(uintptr_t)page, 0, &mbi,
                                         sizeof(mbi), NULL) >= 0 &&
                    mbi.Type == MEM_IMAGE);

        v = page | (yes ? XTD_CK_YES : XTD_CK_NO);
        qatomic_set(s, v);
    }
    return (v & 3) == XTD_CK_YES;
}

/* Room for N more records, committing the array's next steps as needed. */
static bool recs_room(unsigned n)
{
    while (xtd_nrecs + n > xtd_recs_committed) {
        if (xtd_recs_committed + XTD_RECS_STEP > XTD_RECS ||
            !VirtualAlloc(xtd_recs + xtd_recs_committed,
                          XTD_RECS_STEP * sizeof(XtdRec), MEM_COMMIT,
                          PAGE_READWRITE)) {
            return false;
        }
        xtd_recs_committed += XTD_RECS_STEP;
    }
    return true;
}

/* A valid unit's join at PC built under HFLAGS (the mmap lock held). */
static XtdJoin *join_find(vaddr pc, uint32_t hflags)
{
    unsigned mask = (1u << XTD_JOIN_BITS) - 1;
    unsigned h = (pc * 0x9e3779b97f4a7c15ull) >> (64 - XTD_JOIN_BITS);

    for (unsigned i = 0; i < 64; i++) {
        XtdJoin *j = &xtd_joins[(h + i) & mask];

        if (j->pc == 0) {
            return NULL;
        }
        if (j->pc == pc && !xtd_units[j->unit].retired &&
            xtd_units[j->unit].hflags == hflags) {
            return j;
        }
    }
    return NULL;
}

static void join_add(vaddr pc, uint32_t unit, uint32_t word)
{
    unsigned mask = (1u << XTD_JOIN_BITS) - 1;
    unsigned h = (pc * 0x9e3779b97f4a7c15ull) >> (64 - XTD_JOIN_BITS);

    if (xtd_njoins < (mask + 1) / 4 * 3) {
        for (unsigned i = 0; i < 64; i++) {
            XtdJoin *j = &xtd_joins[(h + i) & mask];

            if (j->pc == 0) {
                j->unit = unit;
                j->word = word;
                j->pc = pc;
                xtd_njoins++;
                return;
            }
        }
    }
    xtd_stats.joins_full++;
}

/* Whether UI has an instruction at PC (its list kept, if room was). */
static bool unit_holds(const XtdUnitInfo *ui, vaddr pc)
{
    const uint16_t *v = xtd_ins + ui->ins;
    unsigned a = 0, b = ui->nins;

    if (pc < ui->lo || pc >= ui->hi) {
        return false;
    }
    while (a < b) {
        unsigned m = (a + b) / 2;

        if (v[m] == pc - ui->lo) {
            return true;
        }
        if (v[m] < pc - ui->lo) {
            a = m + 1;
        } else {
            b = m;
        }
    }
    return false;
}

/*
 * Discovery's query: another unit's join, where a path ends; *HOLDS
 * whether that unit has an instruction at ENTRY.
 */
static bool join_query(vaddr pc, vaddr entry, bool *holds)
{
    XtdJoin *j = join_find(pc, xtd_build_hflags);

    if (j) {
        *holds = unit_holds(&xtd_units[j->unit], entry);
    }
    return j != NULL;
}

/*
 * Build the unit at PC (under the mmap lock): its route (the entry, or
 * XTD_TCG), its landings' routes, its joins, the table's entries; or, if
 * PC is a valid unit's join, its route into that unit.
 */

/*
 * Links (CH-105-design §14, L1).  A static exit's stub (polling first if
 * the exit goes backward) has a word of its own (xtd_build_link): a NOP,
 * on to the next word, which loads the exit's RIP for the dispatcher, or
 * a branch to the unit code the lookup table would give for that RIP
 * while that code is published.  Each such word is a link record, in one
 * of two chains: the incoming links of the unit it
 * points into, or the pending links of its RIP's bucket, waiting for a
 * unit there.  Records stay; a pending one whose owner retired is dropped
 * from its chain when next seen.  Everything here is under the
 * translation lock (the mmap lock).
 *
 * The word changes by one aligned store, between a NOP and a B or from
 * one B to another, which another core may run either way until the word
 * is synchronized: the architecture allows that for both, and both are
 * valid.  A branch is pointed at code only after that code's own
 * synchronization (publication's), and back at the dispatcher before the
 * unit's routes go, synchronized before its retirement completes.
 */

static XtdUnitInfo *unit_at(uintptr_t pc);

static inline uint32_t *pend_bucket(vaddr rip)
{
    return &xtd_pend[(rip ^ (rip >> XTD_PEND_BITS)) &
                     ((1u << XTD_PEND_BITS) - 1)];
}

/* Branches patched, to synchronize: each, or their range when many. */
typedef struct XtdSync {
    uint32_t *site[8];
    uint32_t *lo, *hi;
    unsigned n;
} XtdSync;

static void link_point(XtdSync *y, uint32_t *site, uintptr_t to)
{
    qatomic_set(site, xtd_dt_nopnext ? a64_b((intptr_t)to - (intptr_t)site)
                : a64_b_or_nop((intptr_t)to - (intptr_t)site));
    if (y->n < ARRAY_SIZE(y->site)) {
        y->site[y->n] = site;
    }
    y->lo = y->n && y->lo < site ? y->lo : site;
    y->hi = y->n && y->hi > site ? y->hi : site;
    y->n++;
}

/*
 * With qemu_icache_batch, one synchronization for their range; links
 * (@lazy: each a branch whose unlinked form reaches the dispatcher) may
 * wait for the next.
 */
static void link_sync(XtdSync *y, bool lazy)
{
    if (qemu_icache_batch) {
        if (y->n) {
            uintptr_t lo = (uintptr_t)y->lo;
            size_t len = 4 * (y->hi - y->lo + 1);

            if (lazy) {
                flush_idcache_range_lazy(lo, lo, len);
            } else {
                flush_idcache_range(lo, lo, len);
            }
        }
    } else if (y->n > ARRAY_SIZE(y->site)) {
        FlushInstructionCache(GetCurrentProcess(), y->lo,
                              4 * (y->hi - y->lo + 1));
    } else {
        for (unsigned i = 0; i < y->n; i++) {
            FlushInstructionCache(GetCurrentProcess(), y->site[i], 4);
        }
    }
    y->n = 0;
}

/*
 * A record for the branch at SITE in unit OWNER, to RIP, in its chain:
 * false when none can be made, the branch then to stay unpatched, since
 * nothing could find it to unlink it.
 */
static bool link_add(uint32_t *site, uint32_t owner, vaddr rip,
                     uint32_t target)
{
    XtdLink *l;
    uint32_t *head;

    if (xtd_nlinks == xtd_links_cap) {
        if (xtd_links_cap == XTD_LINKS_MAX ||
            !VirtualAlloc(xtd_links + xtd_links_cap,
                          XTD_LINKS_STEP * sizeof(XtdLink), MEM_COMMIT,
                          PAGE_READWRITE)) {
            return false;
        }
        xtd_links_cap += XTD_LINKS_STEP;
    }
    l = &xtd_links[xtd_nlinks];
    l->site = site - (uint32_t *)xtd_code;
    l->owner = owner;
    l->target = target;
    l->rip = rip;
    head = target == XTD_UNLINKED ? pend_bucket(rip) : &xtd_units[target].in;
    l->next = *head;
    *head = ++xtd_nlinks;
    return true;
}

/*
 * The published unit code for RIP, without building any: its route's, or
 * a unit's join there (routed now, as build_unit routes one), else 0.
 */
static uintptr_t link_host(vaddr rip, uint32_t hflags, XtdSync *y);

/* Pending links to RIP pointed at HOST, the code just routed there. */
static void link_pending(vaddr rip, uintptr_t host, XtdSync *y)
{
    XtdUnitInfo *v = unit_at(host);
    uint32_t *at = pend_bucket(rip);

    if (!v) {
        return;
    }
    while (*at) {
        XtdLink *l = &xtd_links[*at - 1];

        if (l->rip != rip && !xtd_units[l->owner].retired) {
            at = &l->next;
            continue;
        }
        *at = l->next;
        if (xtd_units[l->owner].retired) {
            xtd_stats.links_dropped++;
            continue;
        }
        if (!same_seg((uint32_t *)xtd_code + l->site, host)) {
            xtd_stats.links_far++;
            continue;
        }
        link_point(y, (uint32_t *)xtd_code + l->site, host);
        l->target = v - xtd_units;
        l->next = v->in;
        v->in = l - xtd_links + 1;
        xtd_stats.links_published++;
    }
}

static uintptr_t link_host(vaddr rip, uint32_t hflags, XtdSync *y)
{
    XtdRoute *r = route_find(rip, false);
    uintptr_t host = r ? qatomic_read(&r->host) : 0;
    XtdJoin *j;

    if (host > XTD_TCG) {
        return host;
    }
    j = host ? NULL : join_find(rip, hflags);
    r = j ? route_find(rip, true) : NULL;
    if (!r) {
        return 0;
    }
    host = xtd_units[j->unit].start + 4 * (uintptr_t)j->word;
    qatomic_store_release(&r->host, host);
    lut_set(rip, host);
    xtd_stats.join_entries++;
    link_pending(rip, host, y);
    return host;
}

/* UI's incoming links back to the dispatcher, pending again. */
static void unlink_unit(XtdUnitInfo *ui, XtdSync *y)
{
    while (ui->in) {
        XtdLink *l = &xtd_links[ui->in - 1];
        uint32_t *head = pend_bucket(l->rip);

        ui->in = l->next;
        /* On to the next word: the RIP's load and the dispatcher. */
        link_point(y, (uint32_t *)xtd_code + l->site,
                   (uintptr_t)((uint32_t *)xtd_code + l->site + 1));
        l->target = XTD_UNLINKED;
        l->next = *head;
        *head = l - xtd_links + 1;
        xtd_stats.unlinks++;
    }
}

/*
 * A unit to publish, as compiled: its code before placement, the words
 * placing it patches (its branches to the dispatcher and the fault exit,
 * the lookup table's literal), its links, instructions, records, landings
 * and joins.  From the builder (view_built) or a unit record.
 */
typedef struct XtdUnitView {
    vaddr pc, lo, hi;
    uint32_t hflags;
    int words, insns, nrec, nland, njoin, nlink, ndisp, nflt, lut_at;
    int nstop_unit, nkept, nmov, nhost, pool_at;
    /*
     * What the literals that are host code's addresses (at host_at) are
     * less than: 0 in a unit just built, the module's base in a record.
     */
    uint64_t host_base;
    const uint32_t *code;
    const int32_t *disp_at, *flt_at, *link_word, *rec_at, *rec_stub;
    const int32_t *land_word, *join_word, *mov_at, *host_at;
    const uint64_t *link_rip, *insn, *land_rip, *join_rip;
    const uint8_t *insn_len, *rec_live;
} XtdUnitView;

/* A view of the unit just built for PC under HFLAGS (B). */
static void view_built(XtdUnitView *v, const XtdBuild *b, vaddr pc,
                       uint32_t hflags)
{
    static int32_t *i32;
    static uint64_t *u64;
    static uint8_t *u8;
    static size_t n32, n64, n8;
    int nmov, pool, nhost;
    const int *mov = xtd_build_moving(&nmov, &pool);
    const int *hosts = xtd_build_host(&nhost);
    size_t need32 = b->nlink + 2 * b->nrec + b->nland + b->njoin + nmov +
                    nhost;
    size_t need64 = b->nlink + b->insns + b->nland + b->njoin;
    size_t need8 = b->insns + b->nrec;
    int32_t *w32;
    uint64_t *w64;
    uint8_t *w8;

    if (need32 > n32) {
        n32 = MAX(need32, 2 * n32);
        i32 = g_renew(int32_t, i32, n32);
    }
    if (need64 > n64) {
        n64 = MAX(need64, 2 * n64);
        u64 = g_renew(uint64_t, u64, n64);
    }
    if (need8 > n8) {
        n8 = MAX(need8, 2 * n8);
        u8 = g_renew(uint8_t, u8, n8);
    }
    v->pc = pc;
    v->lo = b->lo;
    v->hi = b->hi;
    v->hflags = hflags;
    v->words = b->words;
    v->insns = b->insns;
    v->nrec = b->nrec;
    v->nland = b->nland;
    v->njoin = b->njoin;
    v->nlink = b->nlink;
    v->nstop_unit = b->nstop_unit;
    v->nkept = b->nkept;
    v->code = xtd_build_code(&v->disp_at, &v->ndisp, &v->flt_at, &v->nflt,
                             &v->lut_at);
    w32 = i32;
    w64 = u64;
    w8 = u8;
    v->link_word = w32;
    v->link_rip = w64;
    for (int k = 0; k < b->nlink; k++) {
        int word;
        vaddr rip;

        xtd_build_link(k, &word, &rip);
        *w32++ = word;
        *w64++ = rip;
    }
    v->insn = w64;
    v->insn_len = w8;
    for (int k = 0; k < b->insns; k++) {
        *w64++ = xtd_build_insn(k);
        *w8++ = xtd_build_insn_len(k);
    }
    v->rec_at = w32;
    v->rec_stub = w32 + b->nrec;
    v->rec_live = w8;
    for (int k = 0; k < b->nrec; k++) {
        int at, stub;
        vaddr rip;

        xtd_build_record(k, &at, &stub, &rip, w8++);
        w32[k] = at;
        w32[b->nrec + k] = stub;
    }
    w32 += 2 * b->nrec;
    v->land_rip = w64;
    v->land_word = w32;
    for (int k = 0; k < b->nland; k++) {
        int word;
        vaddr rip;

        xtd_build_landing(k, &rip, &word);
        *w64++ = rip;
        *w32++ = word;
    }
    v->join_rip = w64;
    v->join_word = w32;
    for (int k = 0; k < b->njoin; k++) {
        int word;
        vaddr rip;

        xtd_build_join(k, &rip, &word);
        *w64++ = rip;
        *w32++ = word;
    }
    v->nmov = nmov;
    v->pool_at = pool;
    v->mov_at = w32;
    memcpy(w32, mov, nmov * sizeof(*w32));
    w32 += nmov;
    v->nhost = nhost;
    v->host_base = 0;
    v->host_at = w32;
    memcpy(w32, hosts, nhost * sizeof(*w32));
}

/* The literal pool's 64-bit word pair at W, D added to it. */
static void lit_add(uint32_t *w, uint64_t d)
{
    uint64_t x = ((uint64_t)w[1] << 32 | w[0]) + d;

    w[0] = x;
    w[1] = x >> 32;
}

/* Copy V's code to DST, placed: false if a branch can't reach. */
static bool view_emit(uint32_t *dst, const XtdUnitView *v)
{
    intptr_t reach = 128 * MiB - 4;
    uintptr_t disp = (uintptr_t)seg_of((uintptr_t)dst);
    uintptr_t out = disp + (xtd_out - (uintptr_t)xtd_code);

    memcpy(dst, v->code, 4 * (size_t)v->words);
    for (int i = 0; i < v->ndisp + v->nflt; i++) {
        int at = i < v->ndisp ? v->disp_at[i] : v->flt_at[i - v->ndisp];
        intptr_t d = (intptr_t)(i < v->ndisp ? disp : out) -
                     (intptr_t)(dst + at);

        if (d < -reach || d > reach) {
            return false;
        }
        dst[at] = a64_b(d);
    }
    if (v->lut_at >= 0) {
        dst[v->lut_at] = (uint32_t)xtd_lut_base;
        dst[v->lut_at + 1] = (uint32_t)(xtd_lut_base >> 32);
    }
    for (int k = 0; k < v->nhost; k++) {
        lit_add(dst + v->host_at[k], v->host_base);
    }
    return true;
}

static uint32_t *page_head(vaddr page)
{
    return &xtd_page_head[(page >> TARGET_PAGE_BITS) &
                          ((1u << XTD_PAGE_BITS) - 1)];
}

/* Unit I, covering [LO, HI), listed under its pages. */
static void pages_add(uint32_t i, vaddr lo, vaddr hi)
{
    for (vaddr p = lo & TARGET_PAGE_MASK; p < hi && !xtd_nodes_full;
         p += TARGET_PAGE_SIZE) {
        uint32_t *head = page_head(p), n = xtd_node_free;

        if (n) {
            xtd_node_free = xtd_nodes[n - 1].next;
        } else if (xtd_nnodes < xtd_nodes_max &&
                   grow_to(&xtd_nodes_grow, xtd_nodes,
                           (xtd_nnodes + 1) * sizeof(*xtd_nodes),
                           PAGE_READWRITE)) {
            n = ++xtd_nnodes;
        } else {
            xtd_nodes_full = true;
            return;
        }
        xtd_nodes[n - 1].unit = i;
        xtd_nodes[n - 1].next = *head;
        *head = n;
    }
}

/*
 * Publish unit V for route R (the mmap lock held): placed, linked, its
 * records, landings and joins listed.  Its entry, or XTD_TCG if there is
 * no room.  B, a build's, for the map.
 */
static uintptr_t publish(XtdRoute *r, const XtdUnitView *v, const XtdBuild *b)
{
    size_t need = ROUND_UP(4 * (size_t)v->words, 16), at;
    uint64_t *pt = xtd_stats.pub_ticks[b != NULL], t0 = ticks_now(), t1;
    vaddr pc = v->pc;
    XtdSync y = { 0 };
    XtdUnitInfo *ui;
    uint32_t *dst;
    uintptr_t host;

    /* Every page it covers eligible (counted: none should not be). */
    for (vaddr p = v->lo & TARGET_PAGE_MASK; p < v->hi; p += TARGET_PAGE_SIZE) {
        xtd_stats.bad_pages += !page_eligible(p) && !xtd_build_check;
    }
    at = xtd_nunits < xtd_units_max ? code_place(need) : 0;
    if (!at || !recs_room(v->nrec) ||
        !grow_to(&xtd_units_grow, xtd_units,
                 (xtd_nunits + 1) * sizeof(*xtd_units), PAGE_READWRITE) ||
        !grow_to(&xtd_pcs_grow, xtd_pcs,
                 (xtd_npcs + 1 + v->nland + v->njoin) * sizeof(*xtd_pcs),
                 PAGE_READWRITE)) {
        xtd_stats.full++;
        route_tcg(r, XTD_END_FULL);
        return XTD_TCG;
    }
    dst = (uint32_t *)(xtd_code + at);
    if (!view_emit(dst, v)) {
        xtd_stats.full++;
        route_tcg(r, XTD_END_FULL);
        return XTD_TCG;
    }
    qatomic_store_release(&xtd_code_used, at + need);
    if (xtd_code_used >= xtd_pf_code_next) {
        prefault_code();
    }
    /* Its exits to published units linked before its code is visible. */
    for (int k = 0; xtd_link && k < v->nlink; k++) {
        vaddr rip = v->link_rip[k];
        int word = v->link_word[k];
        uintptr_t to = link_host(rip, v->hflags, &y);

        if (to && !same_seg(dst + word, to)) {
            xtd_stats.links_far++;
        } else if (to) {
            /* Patched only once recorded, so that unlinking finds it. */
            if (link_add(dst + word, xtd_nunits, rip,
                         unit_at(to) - xtd_units)) {
                dst[word] = a64_b((intptr_t)to - (intptr_t)(dst + word));
                xtd_stats.links_built++;
            }
        } else {
            link_add(dst + word, xtd_nunits, rip, XTD_UNLINKED);
        }
    }
    t1 = ticks_now();
    pt[0] += t1 - t0;
    if (qemu_icache_batch) {
        flush_idcache_range((uintptr_t)dst, (uintptr_t)dst, 4 * v->words);
    } else {
        FlushInstructionCache(GetCurrentProcess(), dst, 4 * v->words);
    }
    t0 = ticks_now();
    pt[1] += t0 - t1;

    ui = &xtd_units[xtd_nunits];
    ui->start = (uintptr_t)dst;
    ui->end = (uintptr_t)(dst + v->words);
    ui->lo = v->lo;
    ui->hi = v->hi;
    ui->rec = xtd_nrecs;
    ui->nrec = v->nrec;
    ui->pcs = xtd_npcs;
    ui->npcs = 1;
    ui->ins = xtd_nins;
    ui->nins = 0;
    if (v->hi - v->lo <= UINT16_MAX &&
        grow_to(&xtd_ins_grow, xtd_ins,
                (xtd_nins + v->insns) * sizeof(*xtd_ins), PAGE_READWRITE)) {
        for (int k = 0; k < v->insns; k++) {
            xtd_ins[xtd_nins + k] = v->insn[k] - v->lo;
        }
        ui->nins = v->insns;
        xtd_nins += v->insns;
    }
    ui->hflags = v->hflags;
    ui->retired = false;
    ui->resident = false;
    ui->checked = xtd_build_check;
    ui->sum = xtd_build_check ? xtd_build_sum : 0;
    xtd_stats.checked += xtd_build_check;
    ui->in = 0;
    for (int k = 0; k < v->nrec; k++) {
        XtdRec *rc = &xtd_recs[xtd_nrecs + k];

        rc->at = (uintptr_t)(dst + v->rec_at[k]);
        rc->stub = (uintptr_t)(dst + v->rec_stub[k]);
        rc->live = v->rec_live[k];
    }
    xtd_nrecs += v->nrec;
    if (xtd_map && b) {
        map_unit(dst, b, pc);
    }
    xtd_pcs[xtd_npcs++] = pc;
    for (size_t g = (ui->start - (uintptr_t)xtd_code) >> XTD_GRAIN_SHIFT;
         g <= (ui->end - 1 - (uintptr_t)xtd_code) >> XTD_GRAIN_SHIFT; g++) {
        if (!xtd_grain[g]) {
            qatomic_set(&xtd_grain[g], xtd_nunits + 1);
        }
    }
    pages_add(xtd_nunits, ui->lo, ui->hi);
    qatomic_store_release(&xtd_nunits, xtd_nunits + 1);
    if (xtd_nunits == XTD_PF_TABLES) {
        prefault_tables();
    }

    host = (uintptr_t)dst;
    if (ui->checked) {
        qatomic_or(&xtd_route_checked[(r - xtd_routes) / 32],
                   1u << ((r - xtd_routes) % 32));
    }
    qatomic_store_release(&r->host, host);
    lut_set(pc, host);
    if (xtd_link) {
        link_pending(pc, host, &y);
    }
    for (int k = 0; k < v->nland; k++) {
        vaddr rip = v->land_rip[k];
        int word = v->land_word[k];
        XtdRoute *lr = route_find(rip, true);

        if (lr && !qatomic_read(&lr->host)) {
            qatomic_store_release(&lr->host, (uintptr_t)(dst + word));
            lut_set(rip, (uintptr_t)(dst + word));
            xtd_pcs[xtd_npcs++] = rip;
            ui->npcs++;
            if (xtd_link) {
                link_pending(rip, (uintptr_t)(dst + word), &y);
            }
        }
    }
    link_sync(&y, true);
    xtd_stats.landings += ui->npcs - 1;
    for (int k = 0; k < v->njoin; k++) {
        vaddr rip = v->join_rip[k];

        join_add(rip, ui - xtd_units, v->join_word[k]);
        if (rip != pc) {
            /* Listed for retirement: a route made to it later. */
            xtd_pcs[xtd_npcs++] = rip;
            ui->npcs++;
        }
    }
    xtd_stats.stops_unit += v->nstop_unit;
    xtd_stats.kept += v->nkept;
    xtd_stats.builds++;
    xtd_stats.insns += v->insns;
    xtd_stats.words += v->words;
    xtd_stats.recs += v->nrec;
    pt[2] += ticks_now() - t0;
    xtd_stats.pub_n[b != NULL]++;
    return host;
}

/*
 * A unit record: a unit as compiled and the guest bytes it was built
 * from, in one buffer, for keeping units outside the process.  The
 * header, then the view's arrays in a fixed order and the bytes, each
 * padded to 8 bytes with zeros.  The lookup table's literal is zero:
 * records of the same unit are the same bytes wherever they were built.
 *
 * A relative record (a unit built with xtd_build_reloc) holds its
 * addresses less its entry's page: the RIPs of the header and the arrays,
 * and each moving literal, mod 2^64.  Its last array, before the bytes,
 * has nreloc words: the literal pool's first word, then each moving
 * literal's (none: an absolute record, whose nreloc is 0).  urec_move
 * adds another page's address back.
 *
 * The literals that are host code's addresses (a 32-bit unit's calls of
 * TCG's helpers: nhost of them, their words the array after that one) are
 * all in this module, whose layout the fingerprint's build ID fixes: a
 * record holds them less the module's base, which is the process's.
 */
#define XTD_UREC_MAGIC 0x3343455255445458ull     /* "XTDUREC3" */
typedef struct XtdURecHdr {
    uint64_t magic;
    uint64_t check;         /* tcg_cache_hash64 of the bytes after it */
    uint64_t fp;            /* urec_fp: what else the build depended on */
    uint64_t pc, lo, hi;
    uint32_t size, hflags;
    uint32_t words, insns, nrec, nland, njoin, nlink, ndisp, nflt;
    int32_t lut_at;
    uint32_t nstop_unit, nkept, nreloc;
    uint32_t nhost, zero;
} XtdURecHdr;

QEMU_BUILD_BUG_ON(sizeof(XtdURecHdr) % 8);

/* This module's base and its image's size. */
static uint64_t own_base(void)
{
    return (uintptr_t)&__ImageBase;
}

static uint64_t own_size(void)
{
    const IMAGE_NT_HEADERS *nt =
        (const void *)((const uint8_t *)&__ImageBase + __ImageBase.e_lfanew);

    return nt->OptionalHeader.SizeOfImage;
}

enum { XTD_UREC_FORMAT, XTD_UREC_FP, XTD_UREC_CHECK, XTD_UREC_SHAPE,
       XTD_UREC_STALE };

/*
 * The size of a record with header H; with REC, *V viewing it (V's counts
 * set from H) and *BYTES its guest bytes.
 */
static size_t urec_layout(const XtdURecHdr *h, const uint8_t *rec,
                          XtdUnitView *v, const uint8_t **bytes)
{
    size_t at = sizeof(*h);
    const int32_t *mov = NULL;

#define UREC_TAKE(field, n, sz) do {                    \
        if (rec) {                                      \
            (field) = (const void *)(rec + at);         \
        }                                               \
        at += ROUND_UP((size_t)(n) * (sz), 8);          \
    } while (0)
    UREC_TAKE(v->code, h->words, 4);
    UREC_TAKE(v->disp_at, h->ndisp, 4);
    UREC_TAKE(v->flt_at, h->nflt, 4);
    UREC_TAKE(v->link_word, h->nlink, 4);
    UREC_TAKE(v->link_rip, h->nlink, 8);
    UREC_TAKE(v->insn, h->insns, 8);
    UREC_TAKE(v->insn_len, h->insns, 1);
    UREC_TAKE(v->rec_at, h->nrec, 4);
    UREC_TAKE(v->rec_stub, h->nrec, 4);
    UREC_TAKE(v->rec_live, h->nrec, 1);
    UREC_TAKE(v->land_rip, h->nland, 8);
    UREC_TAKE(v->land_word, h->nland, 4);
    UREC_TAKE(v->join_rip, h->njoin, 8);
    UREC_TAKE(v->join_word, h->njoin, 4);
    UREC_TAKE(mov, h->nreloc, 4);
    UREC_TAKE(v->host_at, h->nhost, 4);
    UREC_TAKE(*bytes, h->hi - h->lo, 1);
#undef UREC_TAKE
    if (rec) {
        v->pc = h->pc;
        v->lo = h->lo;
        v->hi = h->hi;
        v->hflags = h->hflags;
        v->words = h->words;
        v->insns = h->insns;
        v->nrec = h->nrec;
        v->nland = h->nland;
        v->njoin = h->njoin;
        v->nlink = h->nlink;
        v->ndisp = h->ndisp;
        v->nflt = h->nflt;
        v->lut_at = h->lut_at;
        v->nstop_unit = h->nstop_unit;
        v->nkept = h->nkept;
        v->nmov = h->nreloc ? h->nreloc - 1 : 0;
        v->pool_at = h->nreloc ? mov[0] : -1;
        v->mov_at = h->nreloc ? mov + 1 : NULL;
        v->nhost = h->nhost;
        v->host_base = own_base();
    }
    return at;
}

/*
 * What a build depends on besides its bytes, hflags and other units: the
 * disk cache's fingerprint (the module's build, its settings, the host,
 * the guest CPU) and the record's format.  The builder's development
 * variables, which the fingerprint doesn't see, turn the cache off
 * (ucache_on), so that every process validates records alike.
 */
static uint64_t urec_fp(void)
{
    static uint64_t fp;

    if (!fp) {
        uint64_t f = tcg_cache_hash64(XTD_UREC_MAGIC, tcg_cache_fingerprint,
                                      sizeof(tcg_cache_fingerprint));

        f ^= (uint64_t)XTD_LUT_BITS << 8 | 1 << 1 | 1;
        if (TARGET_LONG_BITS == 32) {
            /* The one policy units are kept under (ucache_on). */
            f ^= (uint64_t)(XTD_POL_GUARD + 1) << 16;
        }
        qatomic_set(&fp, f ? f : 1);
    }
    return qatomic_read(&fp);
}

static void urec_seal(uint8_t *rec)
{
    XtdURecHdr *h = (XtdURecHdr *)rec;

    h->check = tcg_cache_hash64(0, rec + 16, h->size - 16);
}

/*
 * Add D to the addresses of the record REC (laid out, not sealed): the
 * header's RIPs, the arrays' and the moving literals.
 */
static void urec_move(uint8_t *rec, uint64_t d)
{
    XtdURecHdr *h = (XtdURecHdr *)rec;
    const uint8_t *bytes;
    XtdUnitView v;
    uint32_t *code;
    uint64_t *a;

    urec_layout(h, rec, &v, &bytes);
    code = (uint32_t *)v.code;
    h->pc += d;
    h->lo += d;
    h->hi += d;
    for (int k = 0; k < v.nmov; k++) {
        lit_add(code + v.mov_at[k], d);
    }
    for (a = (uint64_t *)v.link_rip; a < v.link_rip + v.nlink; a++) {
        *a += d;
    }
    for (a = (uint64_t *)v.insn; a < v.insn + v.insns; a++) {
        *a += d;
    }
    for (a = (uint64_t *)v.land_rip; a < v.land_rip + v.nland; a++) {
        *a += d;
    }
    for (a = (uint64_t *)v.join_rip; a < v.join_rip + v.njoin; a++) {
        *a += d;
    }
}

/*
 * The record of V, built from BYTES (guest V->lo .. V->hi), into *BUF
 * (grown as needed, *CAP its size), relative to its entry's page if REL:
 * its size.
 */
static size_t urec_write(const XtdUnitView *v, const uint8_t *bytes,
                         uint8_t **buf, size_t *cap, bool rel)
{
    XtdURecHdr h = {
        .magic = XTD_UREC_MAGIC, .fp = urec_fp(), .pc = v->pc,
        .lo = v->lo, .hi = v->hi, .hflags = v->hflags, .words = v->words,
        .insns = v->insns, .nrec = v->nrec, .nland = v->nland,
        .njoin = v->njoin, .nlink = v->nlink, .ndisp = v->ndisp,
        .nflt = v->nflt, .lut_at = v->lut_at, .nstop_unit = v->nstop_unit,
        .nkept = v->nkept, .nreloc = rel || v->nmov ? v->nmov + 1 : 0,
        .nhost = v->nhost,
    };
    XtdUnitView w;
    const uint8_t *wb;
    size_t n = urec_layout(&h, NULL, &w, &wb);
    uint32_t *code;

    if (n > *cap) {
        *cap = MAX(n, 2 * *cap);
        *buf = g_realloc(*buf, *cap);
    }
    memset(*buf, 0, n);
    h.size = n;
    memcpy(*buf, &h, sizeof(h));
    urec_layout(&h, *buf, &w, &wb);
#define UREC_COPY(field, n, sz) \
    memcpy((void *)w.field, v->field, (size_t)(n) * (sz))
    UREC_COPY(code, v->words, 4);
    UREC_COPY(disp_at, v->ndisp, 4);
    UREC_COPY(flt_at, v->nflt, 4);
    UREC_COPY(link_word, v->nlink, 4);
    UREC_COPY(link_rip, v->nlink, 8);
    UREC_COPY(insn, v->insns, 8);
    UREC_COPY(insn_len, v->insns, 1);
    UREC_COPY(rec_at, v->nrec, 4);
    UREC_COPY(rec_stub, v->nrec, 4);
    UREC_COPY(rec_live, v->nrec, 1);
    UREC_COPY(land_rip, v->nland, 8);
    UREC_COPY(land_word, v->nland, 4);
    UREC_COPY(join_rip, v->njoin, 8);
    UREC_COPY(join_word, v->njoin, 4);
    UREC_COPY(host_at, v->nhost, 4);
#undef UREC_COPY
    if (h.nreloc) {
        int32_t *mov = (int32_t *)w.mov_at;

        mov[-1] = v->pool_at;
        memcpy(mov, v->mov_at, (size_t)v->nmov * 4);
    }
    memcpy((void *)wb, bytes, v->hi - v->lo);
    code = (uint32_t *)w.code;
    if (v->lut_at >= 0) {
        code[v->lut_at] = code[v->lut_at + 1] = 0;
    }
    for (int k = 0; k < v->nhost; k++) {
        lit_add(code + v->host_at[k], v->host_base - own_base());
    }
    if (rel) {
        urec_move(*buf, -(v->pc & TARGET_PAGE_MASK));
    }
    urec_seal(*buf);
    return n;
}

/* Whether PC starts one of V's instructions (in address order). */
static bool urec_insn(const XtdUnitView *v, vaddr pc)
{
    int lo = 0, hi = v->insns;

    while (lo < hi) {
        int mid = (lo + hi) / 2;

        if (v->insn[mid] < pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < v->insns && v->insn[lo] == pc;
}

/*
 * The word past the last of V's code that the record points at: its
 * branches, records' accesses and stubs, landings and joins (each already
 * checked to be within the code).
 */
static int32_t urec_code_end(const XtdUnitView *v)
{
    int32_t end = 0;

#define UREC_END(arr, n)                            \
    for (int k = 0; k < (n); k++) {                 \
        end = MAX(end, (arr)[k] + 1);               \
    }
    UREC_END(v->disp_at, v->ndisp);
    UREC_END(v->flt_at, v->nflt);
    UREC_END(v->link_word, v->nlink);
    UREC_END(v->rec_at, v->nrec);
    UREC_END(v->rec_stub, v->nrec);
    UREC_END(v->land_word, v->nland);
    UREC_END(v->join_word, v->njoin);
#undef UREC_END
    return end;
}

/* Whether word W of V's code is a branch (B), or a NOP if NOP_OK. */
static bool urec_b(const XtdUnitView *v, int32_t w, bool nop_ok)
{
    return w >= 0 && w < v->words &&
           ((v->code[w] & 0xfc000000) == 0x14000000 ||
            (nop_ok && v->code[w] == a64_nop()));
}

/*
 * Whether REC (ROOM bytes on) is a whole, undamaged record of a unit
 * built under fingerprint FP, internally consistent: *V viewing it,
 * *BYTES its guest bytes.  Else false, *WHY the reason.  Its checksum
 * only if SUM (an envelope's covers a record in a file).
 */
static bool urec_valid(const uint8_t *rec, size_t room, uint64_t fp,
                       bool sum, XtdUnitView *v, const uint8_t **bytes,
                       int *why)
{
    const XtdURecHdr *h = (const XtdURecHdr *)rec;
    uint32_t lim;

    *why = XTD_UREC_FORMAT;
    if (room < sizeof(*h) || h->magic != XTD_UREC_MAGIC ||
        h->size > room || h->size & 7 ||
        h->words == 0 || h->words > (1u << 20) || h->insns == 0 ||
        h->insns > 4096 || h->hi <= h->lo ||
        h->hi - h->lo > 2 * TARGET_PAGE_SIZE) {
        return false;
    }
    lim = h->words;
    if (h->nrec > lim || h->nland > lim || h->njoin > lim ||
        h->nlink > lim || h->ndisp > lim || h->nflt > lim ||
        h->nreloc > lim || h->nhost > lim || h->zero ||
        h->size != urec_layout(h, NULL, v, bytes)) {
        return false;
    }
    *why = XTD_UREC_FP;
    if (h->fp != fp) {
        return false;
    }
    *why = XTD_UREC_CHECK;
    if (sum && h->check != tcg_cache_hash64(0, rec + 16, h->size - 16)) {
        return false;
    }
    urec_layout(h, rec, v, bytes);
    *why = XTD_UREC_SHAPE;
    for (int k = 0; k < v->insns; k++) {
        vaddr end;

        /* Within lo .. hi before its end is taken, so that it can't wrap. */
        if (v->insn_len[k] == 0 || v->insn_len[k] > 15 ||
            v->insn[k] < v->lo || v->insn[k] >= v->hi ||
            v->insn_len[k] > v->hi - v->insn[k]) {
            return false;
        }
        end = v->insn[k] + v->insn_len[k];
        if ((k == 0 && v->insn[k] != v->lo) ||
            (k + 1 < v->insns ? end > v->insn[k + 1] : end != v->hi)) {
            return false;
        }
    }
    if (!urec_insn(v, v->pc)) {
        return false;
    }
    for (int k = 0; k < v->ndisp; k++) {
        if (!urec_b(v, v->disp_at[k], false)) {
            return false;
        }
    }
    for (int k = 0; k < v->nflt; k++) {
        if (!urec_b(v, v->flt_at[k], false)) {
            return false;
        }
    }
    for (int k = 0; k < v->nlink; k++) {
        if (!urec_b(v, v->link_word[k], true)) {
            return false;
        }
    }
    for (int k = 0; k < v->nrec; k++) {
        if (v->rec_at[k] < 0 || v->rec_at[k] >= v->words ||
            (k && v->rec_at[k] <= v->rec_at[k - 1]) ||
            v->rec_stub[k] < 0 || v->rec_stub[k] >= v->words) {
            return false;
        }
    }
    for (int k = 0; k < v->nland; k++) {
        if (v->land_word[k] < 0 || v->land_word[k] >= v->words ||
            !urec_insn(v, v->land_rip[k])) {
            return false;
        }
    }
    for (int k = 0; k < v->njoin; k++) {
        if (v->join_word[k] < 0 || v->join_word[k] >= v->words ||
            !urec_insn(v, v->join_rip[k])) {
            return false;
        }
    }
    /* The lookup table's literal: a pair of the pool's, 8-byte aligned. */
    if (v->lut_at >= 0 &&
        ((int64_t)v->lut_at > (int64_t)v->words - 2 || v->lut_at & 1 ||
         v->code[v->lut_at] || v->code[v->lut_at + 1])) {
        return false;
    }
    if (h->nreloc) {
        /*
         * The pool: past every word the record points at, word pairs to
         * the end, 8-byte aligned; the moving literals whole pairs of it,
         * in order, apart from the lookup table's.
         */
        int64_t pool = v->pool_at, end = v->words;

        if (pool < urec_code_end(v) || pool > end || (pool | end) & 1 ||
            (v->lut_at >= 0 && (v->lut_at < pool || (v->lut_at - pool) & 1))) {
            return false;
        }
        for (int k = 0; k < v->nmov; k++) {
            int64_t at = v->mov_at[k];

            if (at < pool || at > end - 2 || (at - pool) & 1 ||
                (k && at < (int64_t)v->mov_at[k - 1] + 2) ||
                at == v->lut_at) {
                return false;
            }
        }
    }
    /*
     * The host's addresses: word pairs past every word the record points
     * at, 8-byte aligned, in order, apart from the lookup table's, each an
     * offset in this module.
     */
    for (int k = 0; k < v->nhost; k++) {
        int64_t at = v->host_at[k];

        if (at < urec_code_end(v) || at > (int64_t)v->words - 2 || at & 1 ||
            (k && at < (int64_t)v->host_at[k - 1] + 2) || at == v->lut_at ||
            v->code[at + 1] || !v->code[at] || v->code[at] >= own_size()) {
            return false;
        }
    }
    return v->lut_at >= -1;
}

/*
 * Install the unit record REC (ROOM bytes on) for route R (the mmap lock
 * held): valid, built under this process's fingerprint, every page it
 * covers eligible and its guest bytes as they are now.  Its entry, or 0
 * (*WHY the reason).
 */
static uintptr_t urec_install(XtdRoute *r, const uint8_t *rec, size_t room,
                              int *why)
{
    const uint8_t *bytes;
    XtdUnitView v;
    int64_t d;

    if (!urec_valid(rec, room, urec_fp(), true, &v, &bytes, why)) {
        return 0;
    }
    *why = XTD_UREC_STALE;
    for (vaddr p = v.lo & TARGET_PAGE_MASK; p < v.hi; p += TARGET_PAGE_SIZE) {
        if (!page_eligible(p)) {
            return 0;
        }
    }
    d = tcg_cache_gcmp(bytes, (void *)(uintptr_t)v.lo, v.hi - v.lo);
    if (d) {
        if (d & TCG_CACHE_GFAULT) {
            xt_cache_fault(d);
        }
        return 0;
    }
    return publish(r, &v, NULL);
}

/*
 * Test: XTCG_DIRECT_TEST_RT=1 installs each unit built from its record
 * (written over garbage, then over zeros: the same bytes), not from the
 * builder.  2-5 damage the record first, so that it must be refused (the
 * unit then published from the builder): 2 a guest byte (the record
 * sealed again), 3 a code word (not sealed), 4 the fingerprint, 5 a
 * dispatcher branch's word (sealed again).
 */

static uintptr_t roundtrip(XtdRoute *r, const XtdUnitView *v,
                           const uint8_t *bytes)
{
    static uint8_t *a, *z;
    static size_t ca, cz;
    XtdURecHdr *h;
    XtdUnitView w;
    const uint8_t *wb;
    uintptr_t host;
    size_t n;
    int why;

    if (ca) {
        memset(a, 0xa5, ca);
    }
    n = urec_write(v, bytes, &a, &ca, false);
    urec_write(v, bytes, &z, &cz, false);
    xtd_stats.rt_noncanon += memcmp(a, z, n) != 0;
    h = (XtdURecHdr *)a;
    urec_layout(h, a, &w, &wb);
    switch (xtd_test_rt) {
    case 2:
        *(uint8_t *)wb ^= 1;
        urec_seal(a);
        break;
    case 3:
        *(uint32_t *)w.code ^= 1;
        break;
    case 4:
        h->fp ^= 1;
        urec_seal(a);
        break;
    case 5:
        if (h->ndisp) {
            *(int32_t *)w.disp_at = h->words;
            urec_seal(a);
        }
        break;
    }
    host = urec_install(r, a, n, &why);
    if (host) {
        xtd_stats.rt_installed++;
    } else {
        xtd_stats.rt_rejected[why]++;
    }
    return host;
}

/*
 * The unit cache (x-direct-cache): records of units kept in the
 * translation cache's files as their own kind (TCG_CACHE_KIND_UNIT),
 * keyed by the entry's image, its RVA and hflags.  A unit is kept only if
 * every page it covers is in that image (the cache's page_image) and no
 * instruction was left out of it.  A build first asks the files; a record
 * is installed only if, under the mmap lock, every page it covers is
 * eligible and in the same image, and its guest bytes are what memory
 * holds.  Installed, it is an ordinary unit.
 *
 * A 64-bit unit that may be kept is built to move (xtd_build_reloc) and
 * kept as a relative record, which is moved to its entry's page
 * (urec_move) before it is installed: a unit of an image serves it at
 * any base.  Entry pages from 4 GiB to 2^47 less two pages only
 * (ucache_rel), where no RIP-relative address or branch target within
 * 2 GiB of the unit wraps.  Any other unit's record holds its addresses
 * as they are, and its key the image's base too.
 *
 * With x-direct-cache=copies, units whose entry page is in no image (code
 * a program wrote and made read-only, such as a copy of an image's code)
 * are kept too if they can be relative, as TCG_CACHE_KIND_UNIT_COPY,
 * keyed by the entry's offset in its page, a hash of the whole page's
 * bytes and hflags, under one ID (XTD_COPY_ID).  The same bytes at
 * another page give the same key and record, installed where every page
 * it covers is eligible, image or not, and its guest bytes are what
 * memory holds.
 */
#define XTD_COPY_ID 0x3159504f43445458ull       /* "XTDCOPY1" */
static int xtd_uc_state;                /* 0 unknown, 1 on, 2 off */

/* Whether units at page BASE are kept as relative records. */
static bool ucache_rel(vaddr base)
{
    return TARGET_LONG_BITS == 64 && base >= 4 * GiB &&
           base <= (1ull << 47) - 2 * TARGET_PAGE_SIZE;
}
static uint8_t *xtd_uc_buf, *xtd_uc_wbuf;
static size_t xtd_uc_wcap;

/* Environment variables that don't change what the builder emits. */
static bool ucache_env_ok(const char *name)
{
    static const char *const ok[] = {
        "XTCG_DIRECT_STATS", "XTCG_DIRECT_PROF", "XTCG_DIRECT_COUNT",
        "XTCG_DIRECT_MAP",
    };

    if (!g_str_has_prefix(name, "XTCG_DIRECT_") &&
        !g_str_has_prefix(name, "XTCG_DT_")) {
        return true;
    }
    if (g_str_has_prefix(name, "XTCG_DIRECT_TEST_")) {
        return true;
    }
    for (int i = 0; i < ARRAY_SIZE(ok); i++) {
        if (!strcmp(name, ok[i])) {
            return true;
        }
    }
    return false;
}

/*
 * Whether units are kept and installed: x-direct-cache with the files,
 * and none of the builder's development variables set.  Decided at the
 * first build (under the mmap lock), once the settings and the files are.
 * A 32-bit unit's code depends on the address policy too, which is the
 * process's: only a process with the usual one (XTD_POL_GUARD, the band
 * at 4 GiB reserved) keeps and installs units.
 */
static bool ucache_on(void)
{
    if (!xtd_uc_state) {
        bool on = (TARGET_LONG_BITS == 64 ||
                   xtd_build_policy == XTD_POL_GUARD) &&
                  tcg_direct_cache && tcg_cache_files &&
                  tcg_cache_mode == TCG_CACHE_ON;
        /*
         * The process's environment block, under the PEB's lock: Environment
         * and EnvironmentSize (bytes) at 0x80 and 0x3f0 of the 64-bit
         * RTL_USER_PROCESS_PARAMETERS.  Each NAME=VALUE, its name in ASCII
         * (others aren't ours).
         */
        if (on) {
            RTL_USER_PROCESS_PARAMETERS *pp =
                NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters;
            const WCHAR *w;
            size_t n, k = 0;

            RtlAcquirePebLock();
            w = *(const WCHAR **)((char *)pp + 0x80);
            n = *(SIZE_T *)((char *)pp + 0x3f0) / sizeof(WCHAR);
            while (w && k < n && w[k]) {
                char name[64];
                int i = 0;

                while (k + i < n && w[k + i] && w[k + i] != '=' &&
                       i < sizeof(name) - 1) {
                    name[i] = w[k + i] < 0x80 ? (char)w[k + i] : '?';
                    i++;
                }
                name[i] = 0;
                if (i && !ucache_env_ok(name)) {
                    on = false;
                }
                while (k < n && w[k]) {
                    k++;
                }
                k++;
            }
            RtlReleasePebLock();
        }
        if (on) {
            xtd_uc_buf = g_malloc(sizeof(TCGCacheEnv) + TCG_CACHE_ART_MAX);
        }
        xtd_uc_state = on ? 1 : 2;
    }
    return xtd_uc_state == 1;
}

/*
 * The validator of the files' unit records (tcg_cache_kind_validate), in
 * any process and thread (compaction's too): the record whole and
 * consistent, and agreeing with its envelope's key.
 */
static int ucache_valid(const void *e)
{
    static const int v_of[] = {
        [XTD_UREC_FORMAT] = TCG_CACHE_V_HEADER,
        [XTD_UREC_FP] = TCG_CACHE_V_HEADER,
        [XTD_UREC_CHECK] = TCG_CACHE_V_CHECK,
        [XTD_UREC_SHAPE] = TCG_CACHE_V_EXTENT,
        [XTD_UREC_STALE] = TCG_CACHE_V_EXTENT,
    };
    const TCGCacheEnv *env = e;
    const XtdURecHdr *h = (const void *)(env + 1);
    size_t alen = env->len - sizeof(*env);
    const uint8_t *bytes;
    XtdUnitView v;
    int why;

    if (!urec_valid((const uint8_t *)h, alen, urec_fp(), false, &v, &bytes,
                    &why)) {
        qatomic_inc(&xtd_uc_invalid[why]);
        return v_of[why];
    }
    if (h->size != alen || h->hflags != env->flags || env->cflags ||
        (h->nreloc
         ? h->pc != (env->rva & ~TARGET_PAGE_MASK) ||
           (env->kind == TCG_CACHE_KIND_UNIT
            ? env->cs_base != 0
            : env->id != XTD_COPY_ID || env->rva >= TARGET_PAGE_SIZE)
         : env->kind != TCG_CACHE_KIND_UNIT || !env->cs_base ||
           h->pc != env->cs_base + env->rva)) {
        return TCG_CACHE_V_KEY;
    }
    return TCG_CACHE_V_OK;
}

/* Whether page P is eligible, and in image IMG. */
static bool ucache_page(vaddr p, const TCGCacheImage *img)
{
    TCGCacheImage im;

    return page_eligible(p) && tcg_cache_host->page_image(p, &im) &&
           im.id == img->id && im.base == img->base;
}

typedef struct XtdUcUse {
    XtdRoute *r;
    const TCGCacheImage *img;   /* the entry's image; NULL: none */
    vaddr pc;
    bool rel;                   /* its records are relative */
    uintptr_t host;
    uint64_t t_use;
} XtdUcUse;

/* A validated candidate (tcg_cache_snap_select): installed if it applies. */
static bool ucache_use(const TCGCacheEnv *env, void *opaque)
{
    XtdUcUse *u = opaque;
    const uint8_t *rec = (const uint8_t *)(env + 1), *bytes;
    vaddr base = u->pc & TARGET_PAGE_MASK;
    uint64_t t0 = ticks_now();
    XtdUnitView v;
    int64_t d;

    if (u->rel) {
        /* In the buffer the files copied it to. */
        urec_move((uint8_t *)rec, base);
    }
    urec_layout((const XtdURecHdr *)rec, rec, &v, &bytes);
    if (xtd_test_uc == 1) {
        *(uint8_t *)bytes ^= 1;
    }
    for (vaddr p = v.lo & TARGET_PAGE_MASK; p < v.hi; p += TARGET_PAGE_SIZE) {
        if (v.lo < base || v.hi > base + 2 * TARGET_PAGE_SIZE ||
            !(u->img ? ucache_page(p, u->img) : page_eligible(p))) {
            xtd_stats.uc_stale_pages++;
            u->t_use += ticks_now() - t0;
            return false;
        }
    }
    for (unsigned i = 0; i < xtd_ndeclined; i++) {
        if (xtd_declined[i] >= v.lo && xtd_declined[i] < v.hi) {
            xtd_stats.uc_declined++;
            u->t_use += ticks_now() - t0;
            return false;
        }
    }
    d = tcg_cache_gcmp(bytes, (const void *)(uintptr_t)v.lo, v.hi - v.lo);
    if (d) {
        if (d & TCG_CACHE_GFAULT) {
            tcg_cache_host->fault(d);
        }
        xtd_stats.uc_stale_bytes++;
        u->t_use += ticks_now() - t0;
        return false;
    }
    xtd_stats.uc_check_ticks += ticks_now() - t0;
    u->t_use += ticks_now() - t0;
    u->host = publish(u->r, &v, NULL);
    return true;
}

/* The hash of the bytes of a page outside images (PAGE, guest page bytes). */
static uint64_t ucache_copy_hash(const uint8_t *page)
{
    uint64_t t0 = ticks_now();
    uint64_t h = tcg_cache_hash64(XTD_COPY_ID, page, TARGET_PAGE_SIZE);

    xtd_stats.uc_copy_hash_ticks += ticks_now() - t0;
    return h;
}

/* Route R's unit for PC and HFLAGS from the files, or 0. */
static uintptr_t ucache_get(XtdRoute *r, vaddr pc, uint32_t hflags)
{
    static uint8_t page[TARGET_PAGE_SIZE];
    TCGCacheImage img;
    TCGCacheSnap *snap;
    XtdUcUse u = { .r = r, .img = &img, .pc = pc,
                   .rel = ucache_rel(pc & TARGET_PAGE_MASK) };
    uint64_t t0 = ticks_now();
    uint32_t kind = TCG_CACHE_KIND_UNIT;
    uint64_t id, rva, cs_base;

    xtd_stats.uc_lookups++;
    if (tcg_cache_host->page_image(pc & TARGET_PAGE_MASK, &img)) {
        id = img.id;
        rva = pc - img.base;
        cs_base = u.rel ? 0 : img.base;
    } else if (tcg_direct_cache == TCG_DIRECT_CACHE_COPIES) {
        xtd_stats.uc_copy_lookups++;
        if (!u.rel) {
            xtd_stats.uc_copy_far++;
            return 0;
        }
        if (!xt_code_read(page, pc & TARGET_PAGE_MASK, TARGET_PAGE_SIZE)) {
            xtd_stats.uc_copy_unread++;
            return 0;
        }
        kind = TCG_CACHE_KIND_UNIT_COPY;
        id = XTD_COPY_ID;
        rva = pc & ~TARGET_PAGE_MASK;
        cs_base = ucache_copy_hash(page);
        u.img = NULL;
    } else {
        xtd_stats.uc_noimage++;
        return 0;
    }
    RCU_READ_LOCK_GUARD();
    snap = qatomic_rcu_read(&tcg_cache_snap);
    if (!snap || !snap->n) {
        xtd_stats.uc_nosnap++;
        qatomic_set(&tcg_cache_file_missed, true);
        return 0;
    }
    prefault_image(id);
    tcg_cache_snap_select(snap, kind, id, rva, hflags, cs_base, 0, xtd_uc_buf,
                          sizeof(TCGCacheEnv) + TCG_CACHE_ART_MAX,
                          ucache_use, &u, xtd_stats.uc_rejects);
    if (u.host) {
        /* Published, or refused for want of room (routed to TCG). */
        xtd_stats.uc_hits += u.host != XTD_TCG;
        if (kind == TCG_CACHE_KIND_UNIT_COPY) {
            xtd_stats.uc_copy_hits += u.host != XTD_TCG;
        }
        xtd_stats.uc_full += u.host == XTD_TCG;
        xtd_stats.uc_hit_ticks += ticks_now() - t0 - u.t_use;
        return u.host;
    }
    qatomic_set(&tcg_cache_file_missed, true);
    xtd_stats.uc_miss_ticks += ticks_now() - t0;
    return 0;
}

/*
 * A unit just built (V, from guest BYTES, the bytes of its entry's page
 * at PAGE) kept in the files, if it can be.
 */
static void ucache_put(const XtdUnitView *v, const uint8_t *bytes,
                       const uint8_t *page)
{
    uint64_t t0 = ticks_now();
    TCGCacheImage img;
    TCGCacheEnv key;
    bool copy = false, rel = ucache_rel(v->pc & TARGET_PAGE_MASK);
    size_t n;

    if (tcg_cache_host->page_image(v->pc & TARGET_PAGE_MASK, &img)) {
        for (vaddr p = v->lo & TARGET_PAGE_MASK; p < v->hi;
             p += TARGET_PAGE_SIZE) {
            if (!ucache_page(p, &img)) {
                xtd_stats.uc_put_image++;
                return;
            }
        }
    } else if (rel && tcg_direct_cache == TCG_DIRECT_CACHE_COPIES) {
        for (vaddr p = v->lo & TARGET_PAGE_MASK; p < v->hi;
             p += TARGET_PAGE_SIZE) {
            if (!page_eligible(p)) {
                xtd_stats.uc_put_image++;
                return;
            }
        }
        copy = true;
    } else {
        return;
    }
    n = urec_write(v, bytes, &xtd_uc_wbuf, &xtd_uc_wcap, rel);
    if (n > TCG_CACHE_ART_MAX) {
        xtd_stats.uc_put_big++;
        return;
    }
    if (copy) {
        key = (TCGCacheEnv){
            .kind = TCG_CACHE_KIND_UNIT_COPY,
            .born = qatomic_read(&tcg_cache_born), .id = XTD_COPY_ID,
            .rva = v->pc & ~TARGET_PAGE_MASK, .cs_base = ucache_copy_hash(page),
            .flags = v->hflags,
        };
        xtd_stats.uc_copy_put++;
        xtd_stats.uc_copy_put_bytes += n;
    } else {
        if (xtd_test_uc == 2) {
            img.base += 0x10000;
        }
        key = (TCGCacheEnv){
            .kind = TCG_CACHE_KIND_UNIT, .born = qatomic_read(&tcg_cache_born),
            .id = img.id, .rva = v->pc - img.base,
            .cs_base = rel ? 0 : img.base, .flags = v->hflags,
        };
    }
    tcg_cache_sink_put_key(&key, xtd_uc_wbuf, n, get_clock());
    xtd_stats.uc_put++;
    xtd_stats.uc_put_bytes += n;
    xtd_stats.uc_put_ticks += ticks_now() - t0;
}

/*
 * The shifted-build test (XTCG_DIRECT_TEST_RELOC): the unit at PC built
 * again as if BYTES (guest BASE .. BASE + SIZE) were XTD_RELOC_D and some
 * pages on (or back), its relative record into xtd_reloc_buf (xtd_reloc_n
 * bytes, 0 if not built), for build_unit to compare with its own.
 */
#define XTD_RELOC_D 0x123456000ull
static uint8_t *xtd_reloc_buf, *xtd_reloc_buf2, *xtd_reloc_buf3;
static size_t xtd_reloc_cap, xtd_reloc_cap2, xtd_reloc_cap3, xtd_reloc_n;
static size_t xtd_reloc_n3;
static vaddr xtd_reloc_d, xtd_reloc_page;

static bool join_query_shifted(vaddr pc, vaddr entry, bool *holds)
{
    return join_query(pc - xtd_reloc_d, entry - xtd_reloc_d, holds);
}

static void reloc_build(CPUX86State *env, uint32_t hflags, vaddr pc,
                        const uint8_t *bytes, vaddr base, size_t size,
                        const vaddr *excl, unsigned nexcl)
{
    vaddr d = XTD_RELOC_D +
              (xtd_stats.reloc_tested * 0x9e3779b1u % 4096) * TARGET_PAGE_SIZE;
    vaddr ex[64];
    XtdUnitView v;
    XtdBuild b;

    if (!ucache_rel(base + d)) {
        d = -d;
    }
    xtd_reloc_n = 0;
    if (!ucache_rel(base + d)) {
        return;
    }
    for (unsigned i = 0; i < nexcl; i++) {
        ex[i] = excl[i] + d;
    }
    xtd_reloc_d = d;
    if (!xtd_build(env, hflags, pc + d, bytes, base + d, size, ex, nexcl,
                   join_query_shifted, &b)) {
        return;
    }
    view_built(&v, &b, pc + d, hflags);
    xtd_reloc_n = urec_write(&v, bytes + (b.lo - (base + d)), &xtd_reloc_buf,
                             &xtd_reloc_cap, true);
    /* And as built there, for the move from this page to be checked. */
    xtd_reloc_n3 = urec_write(&v, bytes + (b.lo - (base + d)),
                              &xtd_reloc_buf3, &xtd_reloc_cap3, false);
    xtd_reloc_page = base + d;
}

/*
 * Compare unit V's relative record (BYTES its guest bytes; V NULL: not
 * built) with the shifted build's.
 */
static void reloc_check(vaddr pc, const XtdUnitView *v, const uint8_t *bytes)
{
    static int printed;
    const XtdURecHdr *h;
    size_t n = 0, at = 16, code;

    xtd_stats.reloc_tested++;
    if (v) {
        n = urec_write(v, bytes, &xtd_reloc_buf2, &xtd_reloc_cap2, true);
    }
    if (!n || !xtd_reloc_n) {
        if (!n && !xtd_reloc_n) {
            return;                 /* declined at both addresses */
        }
        xtd_stats.reloc_unbuilt++;
        fprintf(stderr, "direct: relocation test: unit at 0x%" PRIx64
                " built %s only\n", (uint64_t)pc, n ? "in place" : "shifted");
        return;
    }
    /* The checksum (bytes 8-15) differs with anything else. */
    if (n == xtd_reloc_n && !memcmp(xtd_reloc_buf + 16, xtd_reloc_buf2 + 16,
                                    n - 16)) {
        /*
         * And this record moved to the shifted page (as ucache_use moves
         * one) is the shifted build's, as built there (when that has
         * moving literals: else it has no array to compare).
         */
        static uint8_t *moved;
        static size_t cap;

        if (xtd_reloc_n3 != n) {
            return;
        }
        if (n > cap) {
            cap = n;
            moved = g_realloc(moved, cap);
        }
        memcpy(moved, xtd_reloc_buf2, n);
        urec_move(moved, xtd_reloc_page);
        if (!memcmp(moved + 16, xtd_reloc_buf3 + 16, n - 16)) {
            return;
        }
        xtd_stats.reloc_differ++;
        if (printed++ < 8) {
            fprintf(stderr, "direct: relocation test: unit at 0x%" PRIx64
                    " moved differs from its build there\n", (uint64_t)pc);
        }
        return;
    }
    xtd_stats.reloc_differ++;
    if (printed++ >= 8) {
        return;
    }
    while (at < MIN(n, xtd_reloc_n) &&
           xtd_reloc_buf[at] == xtd_reloc_buf2[at]) {
        at++;
    }
    h = (const XtdURecHdr *)xtd_reloc_buf2;
    code = sizeof(*h) + 4 * (size_t)h->words;
    fprintf(stderr, "direct: relocation test: unit at 0x%" PRIx64 " (words %"
            PRIu32 ", moving literals %" PRIu32 ", %zu bytes against %zu): "
            "first difference at byte %zu of the record, %s %zd\n",
            (uint64_t)pc, h->words, h->nreloc - 1, n, xtd_reloc_n, at,
            at < sizeof(*h) ? "in the header, byte" : at < code ?
            "in the code, word" : "past the code, byte",
            at < sizeof(*h) ? (ssize_t)at : at < code ?
            (ssize_t)(at - sizeof(*h)) / 4 : (ssize_t)(at - code));
}

/* As build_unit; CHECK, a checked unit (page_checkable). */
static uintptr_t build_unit(XtThread *t, vaddr pc, bool check)
{
    static uint8_t bytes[2 * TARGET_PAGE_SIZE];
    static vaddr excl[64];
    CPUX86State *env = t->env;
    vaddr base = pc & TARGET_PAGE_MASK;
    size_t size = TARGET_PAGE_SIZE;
    uint32_t hflags;
    unsigned nexcl = 0;
    XtdUnitView v;
    XtdRoute *r;
    XtdBuild b;
    XtdJoin *j;
    uintptr_t host;
    XtdSync y = { 0 };
    TCGCacheImage img;
    bool files;

    r = route_find(pc, true);
    if (!r) {
        return XTD_TCG;
    }
    host = qatomic_read(&r->host);
    if (host) {
        return host;
    }
    hflags = env->hflags |
        (env->eflags & (IOPL_MASK | TF_MASK | RF_MASK | VM_MASK | AC_MASK));
    j = join_find(pc, hflags);
    if (j) {
        host = xtd_units[j->unit].start + 4 * (uintptr_t)j->word;
        qatomic_store_release(&r->host, host);
        lut_set(pc, host);
        xtd_stats.join_entries++;
        if (xtd_link) {
            link_pending(pc, host, &y);
            link_sync(&y, true);
        }
        return host;
    }
    xtd_build_check = check;
    /* A tracked page's code is the program's own, and may change yet. */
    files = !check && !page_tracked(base) && ucache_on();
    if (files) {
        host = ucache_get(r, pc, hflags);
        if (host) {
            return host;
        }
    }
    if (!check && page_admit(base + TARGET_PAGE_SIZE)) {
        size *= 2;
    }
    if (!xt_code_read(bytes, base, size)) {
        /* Not readable after all: the entry's page alone, or not routed. */
        if (size == TARGET_PAGE_SIZE ||
            !xt_code_read(bytes, base, TARGET_PAGE_SIZE)) {
            return XTD_TCG;
        }
        size = TARGET_PAGE_SIZE;
    }
    for (unsigned i = 0; i < xtd_ndeclined && nexcl < ARRAY_SIZE(excl);
         i++) {
        if (xtd_declined[i] >= base && xtd_declined[i] < base + size) {
            excl[nexcl++] = xtd_declined[i];
        }
    }
    if (xtd_corpus) {
        corpus_page(base, bytes);
        if (size > TARGET_PAGE_SIZE) {
            corpus_page(base + TARGET_PAGE_SIZE, bytes + TARGET_PAGE_SIZE);
        }
        corpus_rec('E', hflags, pc, base + size - pc, NULL);
    }
    xtd_build_hflags = hflags;
    /* A unit that may be kept as a relative record is built to move. */
    xtd_build_reloc = files && ucache_rel(base) &&
                      (tcg_direct_cache == TCG_DIRECT_CACHE_COPIES ||
                       tcg_cache_host->page_image(base, &img));
    if (xtd_build_reloc && xtd_test_reloc) {
        reloc_build(env, hflags, pc, bytes, base, size, excl, nexcl);
    }
    if (!xtd_build(env, hflags, pc, bytes, base, size, excl, nexcl,
                   join_query, &b)) {
        if (xtd_build_reloc && xtd_test_reloc) {
            reloc_check(pc, NULL, NULL);
        }
        decline_note(bytes + (pc - base), base + size - pc);
        xtd_stats.declined_build++;
        xtd_stats.why[!strcmp(b.why, "entry") ? 0 : !strcmp(b.why, "size")
                      ? 1 : 2]++;
        route_tcg(r, !strcmp(b.why, "entry") ? XTD_END_ENTRY :
                  !strcmp(b.why, "size") ? XTD_END_SIZE : XTD_END_OTHER);
        return XTD_TCG;
    }
    view_built(&v, &b, pc, hflags);
    if (xtd_build_reloc && xtd_test_reloc) {
        reloc_check(pc, &v, bytes + (b.lo - base));
    }
    if (xtd_test_rt) {
        host = roundtrip(r, &v, bytes + (b.lo - base));
        if (host) {
            return host;
        }
    }
    if (check) {
        xtd_build_sum = tcg_cache_hash64(0, bytes + (b.lo - base),
                                         b.hi - b.lo);
    }
    host = publish(r, &v, &b);
    if (files && host != XTD_TCG && !nexcl) {
        ucache_put(&v, bytes + (b.lo - base), bytes);
    }
    return host;
}

/* Whether the engine may run thread T's code now: its mode, no debugging. */
static bool route_mode(XtThread *t)
{
    CPUState *cs = t->cpu;
    CPUX86State *env = t->env;

#ifdef TARGET_X86_64
    bool mode = env->hflags & HF_CS64_MASK;
#else
    /*
     * 32-bit flat code at CPL 3: CS32 and SS32, CS, DS, ES and SS based at
     * 0 (HF_ADDSEG clear), and not in the shadow of MOV or POP SS.
     */
    uint32_t m = HF_PE_MASK | HF_CS32_MASK | HF_SS32_MASK | HF_CPL_MASK |
                 HF_ADDSEG_MASK | HF_INHIBIT_IRQ_MASK | HF_VM_MASK;
    bool mode = (env->hflags & m) ==
                (HF_PE_MASK | HF_CS32_MASK | HF_SS32_MASK | 3) &&
                env->segs[R_CS].base == 0;
#endif

    return tcg_direct && mode &&
           !(env->eflags & (TF_MASK | RF_MASK)) && !cpu_single_stepping(cs) &&
           QTAILQ_EMPTY(&cs->breakpoints);
}

/*
 * Whether HOST is in a unit TCG-resident for TCG's entries alone
 * (x-direct-resident=entry): its entry, a landing or a join alike, since
 * the mark is the unit's.  Read without the lock: an entry that races
 * make_resident runs the unit once more, whose code is valid either way.
 */
static bool resident_for_tcg(uintptr_t host)
{
    XtdUnitInfo *u;

    if (!tcg_direct_resident_entry || host <= XTD_TCG) {
        return false;
    }
    u = unit_at(host);
    return u && qatomic_read(&u->resident);
}

/*
 * The route for PC on thread T: its unit's code, built if PC has none
 * yet, or 0 with WHY the reason TCG runs it.  TCG asks when TCG's code is
 * to leave for it; it is then refused a unit TCG-resident for TCG's
 * entries.
 */
static uintptr_t route(XtThread *t, vaddr pc, int *why, bool tcg)
{
    XtdRoute *r;
    uintptr_t host;

    if (!route_mode(t)) {
        *why = XTD_END_MODE;
        return 0;
    }
    r = route_find(pc, false);
    host = r ? qatomic_load_acquire(&r->host) : 0;
    if (host > XTD_TCG &&
        qatomic_read(&xtd_lut[2 * (pc & ((1u << XTD_LUT_BITS) - 1))]) != pc) {
        /* The table missed (another RIP took the entry): refill it. */
        lut_refill(t, r, pc);
    }
    if (!r && qatomic_read(&xtd_routes_full)) {
        /* No room to note a unit, or that there is none: not even asked. */
        *why = XTD_END_TABLE;
        return 0;
    }
    if (!host) {
        bool ok;

        if (!page_eligible(pc & TARGET_PAGE_MASK) &&
            !page_trackable(pc & TARGET_PAGE_MASK) &&
            !page_checkable(pc & TARGET_PAGE_MASK)) {
            xtd_stats.declined_page++;
            *why = XTD_END_PAGE;
            return 0;
        }
        if (xtd_test_admit &&
            qatomic_fetch_inc(&xtd_admit_n) % xtd_test_admit == 0) {
            xtd_stats.admit_forced++;
            xt_mem_forget(2, PAGE_EXECUTE_READ, pc & TARGET_PAGE_MASK,
                          TARGET_PAGE_SIZE);
        }
        WITH_MMAP_LOCK_GUARD() {
            uint64_t t0 = ticks_now();

            /*
             * Again under the lock, which every change to page flags
             * takes: a unit built for a page whose mapping or protection
             * changed since the check above would miss that change's
             * invalidation.
             */
            ok = page_admit(pc & TARGET_PAGE_MASK);
            if (ok || page_checkable(pc & TARGET_PAGE_MASK)) {
                host = build_unit(t, pc, !ok);
                ok = true;
            }
            xtd_stats.build_ticks += ticks_now() - t0;
        }
        if (!ok) {
            xtd_stats.admit_changed++;
            xtd_stats.declined_page++;
            *why = XTD_END_PAGE;
            return 0;
        }
    }
    if (tcg && resident_for_tcg(host)) {
        act_inc(&xtd_stats.resident_refused);
        *why = XTD_END_RESIDENT;
        return 0;
    }
    if (host > XTD_TCG) {
        return host;
    }
    if (xtd_route_why) {
        r = route_find(pc, false);
        *why = !r ? XTD_END_TABLE :
               !qatomic_read(&r->host) ? XTD_END_UNREADABLE :
               xtd_route_why[r - xtd_routes];
    } else {
        /* Why it is one is kept only for the profile and the bounce test. */
        *why = host == XTD_TCG ? XTD_END_ROUTED : XTD_END_TABLE;
    }
    return 0;
}

bool xt_direct_routes(XtThread *t, vaddr pc)
{
    XtDirectThread *d = t->direct;
    int why;
    bool yes;

    if (d && d->tcg_once == pc) {
        d->tcg_once = 0;
        return false;           /* TCG runs it first */
    }
    yes = route(t, pc, &why, true) != 0;

    if (xtd_prof && d) {
        d->p_hooks++;
        if (yes) {
            d->p_hook = ticks_now();
        }
    }
    return yes;
}

static XtdUnitInfo *unit_at(uintptr_t pc);

/* An activation from PC begins, NOW: the time since the last, its kind. */
static XtdProfEnt *prof_start(XtDirectThread *d, vaddr pc, uintptr_t host,
                              uint64_t now)
{
    XtdUnitInfo *ui = host ? unit_at(host) : NULL;
    XtdProfEnt *e;

    qemu_spin_lock(&xtd_p.lock);
    if (d->p_hook && d->p_hook <= now) {
        xtd_p.exit_ticks += now - d->p_hook;
        xtd_p.exit_hist[prof_lg(now - d->p_hook)]++;
        xtd_p.exits++;
    }
    d->p_hook = 0;
    if (d->p_end) {
        uint64_t gap = now - d->p_end;

        xtd_p.gap_ticks += gap;
        xtd_p.gap_hist[prof_lg(gap)]++;
        xtd_p.hook_hist[prof_lg(d->p_hooks)]++;
        xtd_p.end_gap[d->p_end_cls] += gap;
        xtd_p.end_gapn[d->p_end_cls]++;
        if (d->p_end_slot >= 0) {
            xtd_p.ends.e[d->p_end_slot].x += gap;
        }
        e = prof_ent(&xtd_p.pairs, d->p_end_pc, pc, 0);
        if (e) {
            e->n++;
            e->x += gap;
        }
    }
    d->p_hooks = 0;
    if (ui) {
        if (host == ui->start && pc == xtd_pcs[ui->pcs]) {
            xtd_p.start_entry++;
        } else {
            xtd_p.start_inner++;
        }
        if (!qatomic_read(&ui->acts)) {
            xtd_p.start_first++;
        }
    }
    e = prof_ent(&xtd_p.starts, pc, 0, 0);
    if (e) {
        e->n++;
    }
    qemu_spin_unlock(&xtd_p.lock);
    return e;
}

/* The activation that began at START ends at PC, for CLS, after DT. */
static void prof_end(XtDirectThread *d, XtdProfEnt *start, vaddr pc,
                     int cls, unsigned nent, uint64_t dt, uint64_t ut)
{
    XtdProfEnt *e;

    qemu_spin_lock(&xtd_p.lock);
    xtd_p.end_n[cls]++;
    xtd_p.act_hist[prof_lg(dt)]++;
    xtd_p.ent_hist[prof_lg(nent)]++;
    xtd_p.act_ticks += dt;
    xtd_p.unit_ticks += ut;
    if (start) {
        start->x += dt;
        start->y += nent;
    }
    e = prof_ent(&xtd_p.ends, pc, 0, cls);
    if (e) {
        e->n++;
        e->y += nent;
    }
    d->p_end_slot = e ? e - xtd_p.ends.e : -1;
    d->p_end_pc = pc;
    d->p_end_cls = cls;
    d->p_end = ticks_now();
    qemu_spin_unlock(&xtd_p.lock);
}

static XtDirectThread *direct_thread(XtThread *t)
{
    XtDirectThread *d = t->direct;

    if (!d) {
        d = g_new0(XtDirectThread, 1);
        d->ring_base = VirtualAlloc(NULL, 3 * XTD_RING_SIZE, MEM_RESERVE,
                                    PAGE_NOACCESS);
        if (!d->ring_base ||
            !VirtualAlloc(d->ring_base + XTD_RING_SIZE, XTD_RING_SIZE,
                          MEM_COMMIT, PAGE_READWRITE)) {
            fprintf(stderr, "xtajit: no direct ring\n");
            abort();
        }
        d->gen = qatomic_read(&xtd_gen) - 1;
        t->direct = d;
        qatomic_inc(&xtd_stats.threads);
    }
    return d;
}

/* An empty ring ({0, the miss path} throughout), its top in the middle. */
static uint64_t ring_reset(XtDirectThread *d)
{
    uint64_t *e = (uint64_t *)(d->ring_base + XTD_RING_SIZE);

    for (unsigned i = 0; i < XTD_RING_SIZE / 8; i += 2) {
        e[i] = 0;
        e[i + 1] = xtd_out;
    }
    return (uintptr_t)(d->ring_base + XTD_RING_SIZE + XTD_RING_SIZE / 2);
}

bool xt_direct_ring_fault(XtThread *t, vaddr addr, XtNativeContext *ctx)
{
    XtDirectThread *d = t->direct;
    uintptr_t b;

    if (!d || !xt_direct_pc(ctx->Pc)) {
        return false;
    }
    b = (uintptr_t)d->ring_base;
    if (!((addr >= b && addr < b + XTD_RING_SIZE) ||
          (addr >= b + 2 * XTD_RING_SIZE && addr < b + 3 * XTD_RING_SIZE))) {
        return false;
    }
    ctx->X17 = ring_reset(d);
    qatomic_inc(&xtd_stats.recentred);
    return true;
}

bool xt_direct_pc(uintptr_t pc)
{
    return xtd_code && pc >= (uintptr_t)xtd_code &&
           pc < (uintptr_t)xtd_code + XTD_CODE_SIZE;
}

/* The unit holding host PC, or NULL. */
static XtdUnitInfo *unit_at(uintptr_t pc)
{
    unsigned n = qatomic_load_acquire(&xtd_nunits);
    uintptr_t off = pc - (uintptr_t)xtd_code;
    unsigned i;

    if (!xtd_code || off >= qatomic_load_acquire(&xtd_code_used)) {
        return NULL;
    }
    i = qatomic_read(&xtd_grain[off >> XTD_GRAIN_SHIFT]);
    for (i = i ? i - 1 : n; i < n && xtd_units[i].start <= pc; i++) {
        if (pc < xtd_units[i].end) {
            return &xtd_units[i];
        }
    }
    return NULL;
}

uintptr_t xt_direct_fault(XtThread *t, const XtFault *f)
{
    XtDirectThread *d = t->direct;
    XtdUnitInfo *ui = unit_at(f->ctx.Pc);
    unsigned lo, hi;

    if (!d || !ui) {
        return 0;
    }
    lo = ui->rec;
    hi = ui->rec + ui->nrec;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        XtdRec *rc = &xtd_recs[mid];

        if (f->ctx.Pc < rc->at) {
            hi = mid;
        } else if (f->ctx.Pc > rc->at) {
            lo = mid + 1;
        } else {
            d->f.pending = true;
            d->f.cross = f->code == STATUS_DATATYPE_MISALIGNMENT ||
                         f->code == STATUS_ILLEGAL_INSTRUCTION;
            d->f.code = f->code;
            d->f.addr = f->addr;
            d->f.access = (rc->live & XTD_REC_RMW) &&
                          f->access == MMU_DATA_LOAD ? MMU_DATA_STORE
                                                     : f->access;
            d->f.maperr = !(page_get_flags(f->addr) & PAGE_VALID);
            d->f.live = rc->live & ~(XTD_REC_REPLAY | XTD_REC_RMW);
            d->f.tracked = f->tracked;
            d->f.replay = f->tracked || (rc->live & XTD_REC_REPLAY);
            qatomic_inc(&xtd_stats.faults);
            return rc->stub;
        }
    }
    return 0;
}

/*
 * Retire unit UI if it has code in [START, LAST], its links' branches
 * for *Y: true if a thread may be in it, or its rings lead there.
 */
static bool retire_in(XtdUnitInfo *ui, vaddr start, vaddr last, XtdSync *y)
{
    if (ui->lo > last || ui->hi <= start) {
        return false;
    }
    if (ui->retired) {
        /*
         * make_resident retired it with its code still valid, so rings
         * may lead into it: they start again now, once.
         */
        bool any = ui->resident;

        qatomic_set(&ui->resident, false);
        return any;
    }
    unlink_unit(ui, y);
    ui->retired = true;
    qatomic_set(&ui->resident, false);
    for (unsigned k = 0; k < ui->npcs; k++) {
        XtdRoute *r = route_find(xtd_pcs[ui->pcs + k], false);

        if (r) {
            uintptr_t h = qatomic_read(&r->host);

            if (h >= ui->start && h < ui->end) {
                qatomic_store_release(&r->host, 0);
            }
        }
    }
    lut_clear_unit(ui);
    xtd_stats.retired++;
    return true;
}

/* tcg_direct_invalidate: retire the units with code in [START, LAST]. */
static void direct_invalidate(vaddr start, vaddr last)
{
    unsigned n = qatomic_read(&xtd_nunits);
    vaddr npages = (last >> TARGET_PAGE_BITS) - (start >> TARGET_PAGE_BITS) + 1;
    bool any = false;
    XtdSync y = { 0 };
    CPUState *cs;

    if (xtd_nodes_full || npages >= n) {
        for (unsigned i = 0; i < n; i++) {
            any |= retire_in(&xtd_units[i], start, last, &y);
        }
    } else {
        for (vaddr k = 0; k < npages; k++) {
            uint32_t *at = page_head(start + k * TARGET_PAGE_SIZE);

            while (*at) {
                uint32_t node = *at;
                XtdPageNode *pn = &xtd_nodes[node - 1];
                XtdUnitInfo *ui = &xtd_units[pn->unit];

                any |= retire_in(ui, start, last, &y);
                if (ui->retired && !ui->resident) {
                    *at = pn->next;
                    pn->next = xtd_node_free;
                    xtd_node_free = node;
                } else {
                    at = &pn->next;
                }
            }
        }
        for (unsigned i = 0; xtd_test_pages && i < n; i++) {
            XtdUnitInfo *ui = &xtd_units[i];

            g_assert(ui->lo > last || ui->hi <= start ||
                     (ui->retired && !ui->resident));
        }
    }
    /* No core follows a link into the retired units after this. */
    link_sync(&y, false);
    if (any) {
        /*
         * A thread inside a retired unit stops at its next poll; rings
         * made before now start again at each thread's next activation.
         */
        qatomic_inc(&xtd_gen);
        CPU_FOREACH(cs) {
            cpu_exit(cs);
        }
    }
}

/*
 * UI made TCG-resident, by the bounce test if BOUNCE: under
 * x-direct-resident=all, unlinked, its routes to TCG and its table
 * entries emptied, so that TCG runs its code from now on; its code stays
 * valid (nothing changed), so the rings keep it until its guest code
 * changes (direct_invalidate).  Under entry, only marked: TCG's entries
 * are refused, units' are not.  Counted once, when it happens.
 */
static void make_resident(XtdUnitInfo *ui, bool bounce)
{
    WITH_MMAP_LOCK_GUARD() {
        XtdSync y = { 0 };

        if (ui->retired || ui->resident) {
            break;
        }
        xtd_stats.resident++;
        xtd_stats.resident_bounce += bounce;
        qatomic_set(&ui->resident, true);
        if (tcg_direct_resident_entry) {
            break;
        }
        unlink_unit(ui, &y);
        link_sync(&y, false);
        ui->retired = true;
        for (unsigned k = 0; k < ui->npcs; k++) {
            XtdRoute *r = route_find(xtd_pcs[ui->pcs + k], false);

            if (r) {
                uintptr_t h = qatomic_read(&r->host);

                if (h >= ui->start && h < ui->end) {
                    route_tcg(r, XTD_END_RESIDENT);
                }
            }
        }
        lut_clear_unit(ui);
    }
}

/*
 * Whether an activation's END bounces.  A page units decline is code that
 * TCG runs for good, and so is a unit the bounce test made TCG-resident for
 * it: its callers follow it (with x-direct-resident=entry no activation
 * ends there: units run it).  Code a build declined is too, but a unit
 * that leaves for it is better kept: its callers would bounce at it
 * instead.
 */
static bool end_tcg(int end)
{
    switch (end) {
    case XTD_END_PAGE:
        return true;
    case XTD_END_RESIDENT:
        return xtd_bounce_ends != XTD_BOUNCE_TCG;
    case XTD_END_ENTRY:
    case XTD_END_SIZE:
    case XTD_END_OTHER:
    case XTD_END_DECLINED:
    case XTD_END_ROUTED:
        return xtd_bounce_ends != XTD_BOUNCE_PAGE;
    default:
        return false;
    }
}

/*
 * An activation that began at UI and took DT ticks (0 when the duration
 * test is off), BOUNCE whether it bounced.
 */
static void resident_check(XtdUnitInfo *ui, uint64_t dt, bool bounce)
{
    uint32_t n, b;
    uint64_t sum;

    if (xtd_trim & XTD_TRIM_RESID) {
        n = qatomic_read(&ui->acts) + 1;
        sum = qatomic_read(&ui->ticks) + dt;
        b = qatomic_read(&ui->bounces) + bounce;
        qatomic_set(&ui->acts, n);
        qatomic_set(&ui->ticks, sum);
        qatomic_set(&ui->bounces, n & 1023 ? b : 0);
    } else {
        n = qatomic_fetch_inc(&ui->acts) + 1;
        sum = qatomic_fetch_add(&ui->ticks, dt) + dt;
        b = qatomic_fetch_add(&ui->bounces, bounce) + bounce;
        if (!(n & 1023)) {
            qatomic_set(&ui->bounces, 0);
        }
    }

    if (!(n & 1023)) {
        if (xtd_bounce_min && b >= xtd_bounce_min) {
            make_resident(ui, true);
        } else if (sum / n < xtd_resident_ticks) {
            make_resident(ui, false);
        }
    }
}

/* Decline the instruction at PC: TCG's from now on (after a crossing). */
static void decline(vaddr pc)
{
    WITH_MMAP_LOCK_GUARD() {
        XtdRoute *r;

        if (xtd_ndeclined < XTD_DECLINED) {
            xtd_declined[xtd_ndeclined++] = pc;
        }
        direct_invalidate(pc, pc);
        r = route_find(pc, true);
        if (r) {
            route_tcg(r, XTD_END_DECLINED);
        }
    }
}

static void state_in(CPUX86State *env, XtDirectThread *d,
                     XtDirectState *st)
{
    uint64_t ef = env->eflags;

    st->nzcv = (ef & CC_S ? 1ull << 31 : 0) | (ef & CC_Z ? 1ull << 30 : 0) |
               (ef & CC_C ? 0 : 1ull << 29) | (ef & CC_O ? 1ull << 28 : 0);
    /* PF: even parity of x9's low byte; AF: bit 4 of x24 ^ x9. */
    st->pf = ef & CC_P ? 0 : 1;
    st->af = (ef & CC_A ? 16 : 0) ^ st->pf;
    st->ring = d->top;
}

/*
 * The flags a unit left back into env (its registers are there already);
 * LIVE: the flags it defines (as the unit compiler's F_* bits), the rest
 * staying env's.  EFLAGS is left whole in env->eflags with CC_SRC and
 * CC_OP agreeing with it, since cpu_compute_eflags ORs the lazy flags
 * into env->eflags: a flag a unit cleared would otherwise come back set
 * from a stale CC_SRC wherever EFLAGS is read outside cpu_exec.
 */
static void state_out(const XtDirectState *st, XtDirectThread *d,
                      CPUX86State *env, uint8_t live)
{
    uint64_t ef = (st->nzcv & (1ull << 31) ? CC_S : 0) |
                  (st->nzcv & (1ull << 30) ? CC_Z : 0) |
                  (st->nzcv & (1ull << 29) ? 0 : CC_C) |
                  (st->nzcv & (1ull << 28) ? CC_O : 0) |
                  (__builtin_parity(st->pf & 0xff) ? 0 : CC_P) |
                  ((st->af ^ st->pf) & 16 ? CC_A : 0);
    uint64_t keep = (live & 1 ? CC_C : 0) | (live & 2 ? CC_P : 0) |
                    (live & 4 ? CC_A : 0) | (live & 8 ? CC_Z : 0) |
                    (live & 16 ? CC_S : 0) | (live & 32 ? CC_O : 0);

    env->eflags = (env->eflags & ~keep) | (ef & keep);
    CC_SRC = env->eflags & (CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C);
    CC_OP = CC_OP_EFLAGS;
    d->top = st->ring;
}

#ifdef TARGET_X86_64
/*
 * Whether the instruction at PC is one a unit leaves for TCG to run
 * (XTD_RIP_TCG): DIV or IDIV r/m (F6 or F7 /6, /7), LDMXCSR m32 (0F AE /2,
 * or VEX's), a gather (VEX 0F38 90-93), or STOS (AA, AB), with any legacy
 * prefixes (operand size included: DIV r/m16, STOSW).  Not so, the RIP is
 * the guest's own, non-canonical.
 */
static bool once_exit(vaddr pc)
{
    /* An instruction's 15 bytes at most, and zeros the tests may read. */
    uint8_t b[20] = { 0 };
    int i = 0;

    /* The instruction's bytes, or those up to the page's end. */
    if (!xt_code_read(b, pc, 15) &&
        !xt_code_read(b, pc, MIN(15, 4096 - (pc & 4095)))) {
        return false;
    }
    while (i < 14 && (b[i] == 0x26 || b[i] == 0x2e || b[i] == 0x36 ||
                      b[i] == 0x3e || b[i] == 0x64 || b[i] == 0x65 ||
                      b[i] == 0x66 || b[i] == 0x67 || b[i] == 0xf2 ||
                      b[i] == 0xf3)) {
        i++;
    }
    if (b[i] == 0xc5) {
        /* VEX, two bytes: map 0F */
        return b[i + 2] == 0xae && ((b[i + 3] >> 3) & 7) == 2;
    }
    if (b[i] == 0xc4) {
        /* VEX, three bytes: the map in the second's low five bits */
        int map = b[i + 1] & 0x1f, op = b[i + 3];

        return (map == 1 && op == 0xae && ((b[i + 4] >> 3) & 7) == 2) ||
               (map == 2 && op >= 0x90 && op <= 0x93);
    }
    if ((b[i] & 0xf0) == 0x40) {
        i++;
    }
    if (b[i] == 0x0f) {
        return b[i + 1] == 0xae && ((b[i + 2] >> 3) & 7) == 2 &&
               (b[i + 2] >> 6) != 3;
    }
    if (b[i] == 0xaa || b[i] == 0xab) {
        return true;
    }
    return (b[i] == 0xf6 || b[i] == 0xf7) && ((b[i + 1] >> 3) & 7) >= 6;
}
#endif

/* The checked unit that begins at PC, or NULL. */
static XtdUnitInfo *checked_at(vaddr pc)
{
    XtdRoute *r = route_find(pc, false);
    uintptr_t host = r ? qatomic_load_acquire(&r->host) : 0;
    XtdUnitInfo *u = host > XTD_TCG ? unit_at(host) : NULL;

    return u && u->checked && u->start == host ? u : NULL;
}

/*
 * TCG is to run the instruction at PC once: if a checked unit left there
 * because its code changed, retire it, and so what else was built from
 * these bytes, for new ones to be built; or leave the page to TCG, if it
 * changes often.
 */
static void checked_stale(vaddr pc)
{
    if (!checked_at(pc)) {
        return;
    }
    WITH_MMAP_LOCK_GUARD() {
        XtdUnitInfo *u = checked_at(pc);
        uint8_t now[XTD_CHECK_MAX + 16];
        vaddr page = pc & TARGET_PAGE_MASK;
        uint64_t *s = ck_slot(page), v = *s;

        if (!u || u->retired ||
            (xt_code_read(now, u->lo, u->hi - u->lo) &&
             tcg_cache_hash64(0, now, u->hi - u->lo) == u->sum)) {
            break;
        }
        xtd_stats.stale++;
        if ((v & TARGET_PAGE_MASK) != page) {
            v = page | XTD_CK_YES;
        }
        if (((v & ~TARGET_PAGE_MASK) >> 4) + 1 < XTD_STALE_MAX) {
            v += 1 << 4;
            direct_invalidate(u->lo, u->hi - 1);
        } else {
            v = page | XTD_CK_NO;
            xtd_stats.stale_pages++;
            direct_invalidate(page, page + TARGET_PAGE_SIZE - 1);
        }
        qatomic_set(s, v);
    }
}

#ifdef TARGET_X86_64
/*
 * Whether a checked unit ever began at PC.  One may have left there and
 * been retired since, by another thread.
 */
static bool checked_ever(vaddr pc)
{
    XtdRoute *r = route_find(pc, false);

    return r && (qatomic_read(&xtd_route_checked[(r - xtd_routes) / 32]) &
                 1u << ((r - xtd_routes) % 32));
}
#endif

/*
 * Whether the unit left for TCG to run the instruction at env->eip once
 * (XTD_RIP_TCG).  The x64 module's tag is also a non-canonical RIP the
 * guest can reach, so the instruction there must be one the units leave
 * for, or a checked unit's first; a 32-bit EIP has no such bit, so the tag
 * is always the units'.
 */
static bool exit_tcg(const XtDirectState *st, CPUX86State *env)
{
#ifdef TARGET_X86_64
    return (env->eip & XTD_RIP_TCG) &&
           (once_exit(env->eip & ~XTD_RIP_TCG) ||
            checked_ever(env->eip & ~XTD_RIP_TCG));
#else
    return st->rip & XTD_RIP_TCG;
#endif
}

/*
 * A run's first activation (xt_run_exec) starts in a unit where cpu_exec
 * would have found one and left for it at once: its preamble's
 * conditions (no one-shot cflags or pending exception, no exit or
 * suspension request), no TB in the jump cache for the state (the
 * cache is looked up before ec_foreign_pc), and the hook's own answer
 * (xt_direct_routes: route, after a RIP TCG runs once).  The unit's
 * code, or 0.  Routing raises no fault, so it needs no jmp_env.
 */
static uintptr_t direct_entry(XtThread *t, CPUState *cs, XtDirectThread *d,
                              uintptr_t land)
{
    vaddr pc = t->env->eip;
    int why;

    if (!xtd_calls || cs->cflags_next_tb != -1 || cs->exception_index >= 0 ||
        (int32_t)qatomic_read(&cs->neg.icount_decr.u32) < 0 ||
        qatomic_read(&t->suspend_req) || d->tcg_once == pc ||
        cpu_exec_tb_cached(cs, cpu_exec_tb_state(cs))) {
        return 0;
    }
    return land && route_mode(t) ? land : route(t, pc, &why, true);
}

/*
 * An activation that begins at PC, the return address on the ring's top:
 * the call it was pushed for has returned other than by a unit's RET
 * (native code, or TCG's code, returned), so it is popped, as a unit's RET
 * would have popped it.  Its landing, the unit's code for PC, or 0.  An
 * entry with another key stays: it was pushed for a call still open.
 */
static uintptr_t ring_pop(XtDirectThread *d, vaddr pc)
{
    uintptr_t lo = (uintptr_t)d->ring_base + XTD_RING_SIZE;
    uint64_t *e = (uint64_t *)(uintptr_t)d->top;

    if (!xtd_ringpop || d->top < lo || d->top > lo + XTD_RING_SIZE - 16 ||
        e[0] != pc) {
        return 0;
    }
    d->top += 16;
    act_inc(&xtd_stats.ring_pops);
    return e[1];
}

/*
 * ring_pop for a fresh activation's first code.  Under
 * x-direct-resident=entry the route decides it, as the foreign-code hook
 * does: the ring's code (a landing, or a caller's exit stub linked on)
 * could lead into a unit TCG-resident for TCG's entries.  The entry is
 * popped either way, to keep the ring's depth.
 */
static uintptr_t ring_pop_fresh(XtDirectThread *d, vaddr pc)
{
    uintptr_t land = ring_pop(d, pc);

    return tcg_direct_resident_entry ? 0 : land;
}

/*
 * An activation that ends at native code leaves for it as cpu_exec would
 * (ec_foreign_pc's XT_EXCP_NATIVE), without a run of cpu_exec to find
 * that out.  Route's mode checks have passed (no single step, breakpoint,
 * TF or RF) and the loop's poll found no request; a one-shot cflags is
 * cpu_exec's to consume.
 */
/*
 * EFLAGS inside cpu_exec for units (xt_direct_in_exec): whole in
 * env->eflags, as cpu_exec's exit leaves it (x86_cpu_exec_exit, but for
 * the host FP state, which stays the guest's); then back in TCG's lazy
 * form, as cpu_exec's entry puts it (x86_cpu_exec_enter), with the thread
 * TCG's again for the fault handler and suspension (t->active).
 */
static void direct_exec_in(CPUX86State *env)
{
    env->eflags = cpu_compute_eflags(env);
    env_archcpu(env)->eflags_in_tcg = false;
}

static void direct_exec_out(XtThread *t, CPUX86State *env)
{
    CC_SRC = env->eflags & (CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C);
    env->df = 1 - (2 * ((env->eflags >> 10) & 1));
    CC_OP = CC_OP_EFLAGS;
    env->eflags &= ~(DF_MASK | CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C);
    env_archcpu(env)->eflags_in_tcg = true;
    t->active = XT_ACT_EXEC;
}

#ifdef TARGET_X86_64
static bool direct_native(XtThread *t, CPUState *cs, vaddr pc)
{
    if (!xtd_calls || cs->cflags_next_tb != -1 || !xt_is_ec_code(pc)) {
        return false;
    }
    t->native_target = pc;
    act_inc(&xtd_stats.natives);
    return true;
}


/*
 * The lean form of the native round trip in assembly (arm64ec.S's
 * xtd_mod_out_lean and the lean resume), for an entry into units: the
 * thread's own fields of the kept frame (its record and CPU) are written
 * here rather than at each departure, and what only C or
 * TCG's code on the thread changes is checked here rather than at each
 * departure and resume.  Units change none of it: a segment load, a debug
 * register's write and a raising helper each end the activation; native
 * code reaches it only through an entry, which discards a kept frame.
 * What a departure in C sets for itself is as it leaves it already: no
 * pending exception, I/O allowed, the classification cleared.  The
 * resume finds the record's suspension, breakpoint and fault marks idle,
 * as it would leave them.  XTD_LEAN_ON, with XTD_LEAN_FLAGS where the
 * departure leaves FPSR the guest's flags' only copy (x-ncfpcr), or 0
 * (the departure in assembly then checks everything itself).
 */
static uint8_t direct_lean(XtThread *t, CPUState *cs, CPUX86State *env,
                           struct rcu_reader_data *rr)
{
    XtCpuArea *area;
    XtEcFrame *f;
    XtGate *g;
    unsigned c;

    if (!(xtd_out_fast & XTD_OUT_LEAN)) {
        return 0;
    }
    area = xt_cpu_area(NtCurrentTeb());
    f = area->EmulatorData[1];
    /* The entry's gate level: admitted, the innermost. */
    g = qatomic_read((XtGate **)&area->EmulatorData[XT_EC_GATE]);
    c = g ? XT_ADM_COUNT(qatomic_read(&g->adm)) : 0;
    if (!c || c > XT_ADM_MAX_LEVELS || qatomic_read(&g->checking[c - 1])) {
        return 0;
    }
    /* DR6: BS and B0-B3, which the departure in C clears. */
    if (rr != t->rcu_reader || f->resume_sp || t->fault.busy ||
        cs->cflags_next_tb != -1 || cs->exception_index != -1 ||
        !cs->neg.can_do_io || !cs->host_fp_guest || cs->host_fp_suspended ||
        xtd_mx_off || cpu_single_stepping(cs) ||
        !QTAILQ_EMPTY(&cs->breakpoints) || (env->dr[6] & 0x400f) ||
        !xt_ec_segs_loaded(t) || t->ec_suspended || t->after_suspend ||
        t->bp_skip || t->bp_hit || t->gfault.code) {
        return 0;
    }
    f->fr_t = t;
    f->fr_cs = cs;
    /* The ring's generation, which the resume compares with xtd_gen. */
    f->fr_slot = (uint64_t **)(uintptr_t)t->direct->gen;
    f->fr_adm = &g->checking[c - 1];
    t->ec_seen = false;
    return XTD_LEAN_ON |
           (tcg_ncfpcr != TCG_NCFPCR_QEMU ? XTD_LEAN_FLAGS : 0);
}

/*
 * The activation kept across a call to native code at env->eip, as
 * x-ecinline keeps a TB's frame (ec_callout): ownership given back and the
 * host FP state released, as the activation's end gives them, then out to
 * native code with this frame left on the emulator stack, below which the
 * call's return enters.  It returns only when that return resumes it
 * (xt_direct_resume), with ownership taken again and the return's state in
 * env; any other entry discards the frame (ec_rebase), and with it the
 * activation, which holds nothing by then.  Only when nothing waits on the
 * thread (no request, no fault in hand, no one-shot cflags, no frame kept
 * already) and the RCU reader is the thread's own, which the resume takes.
 */
static bool __attribute__((noinline))
direct_callout(XtThread *t, CPUState *cs, XtDirectThread *d,
               struct rcu_reader_data *rr)
{
    XtEcFrame *f = xt_cpu_area(NtCurrentTeb())->EmulatorData[1];
    uintptr_t sp;

    if (!xtd_keep || !tcg_ecinline || rr != t->rcu_reader || f->resume_sp ||
        t->fault.busy || cs->cflags_next_tb != -1 ||
        qatomic_read(&t->suspend_req) || qatomic_read(&cs->exit_request) ||
        qatomic_read(&cs->neg.icount_decr.u16.high)) {
        return false;
    }
    if (sigsetjmp(d->keep, 0)) {
        d->kept = false;
        act_inc(&xtd_stats.kept_resumes);
        return true;
    }
    d->kept = true;
    d->keep_gen = qatomic_read(&xtd_gen);
    act_inc(&xtd_stats.kept_departs);
    x86_host_fp_exit(t->env);
    rcu_read_unlock_reader(rr);
    cpu_exec_end(cs);
    t->active = XT_ACT_NONE;
    asm volatile("mov %0, sp" : "=r"(sp));
    xt_ec_direct_depart(t, sp);
}

bool xt_direct_resumable(XtThread *t)
{
    XtDirectThread *d = t->direct;

    return d && d->kept && d->keep_gen == qatomic_read(&xtd_gen);
}

void xt_direct_kept_top(XtThread *t, uint64_t top)
{
    if (t->direct) {
        t->direct->top = top;
    }
}

void xt_direct_resume(XtThread *t)
{
    t->active = XT_ACT_DIRECT;
    siglongjmp(t->direct->keep, 1);
}
#else
/* The WOW64 module's guest code calls no native code. */
static bool direct_native(XtThread *t, CPUState *cs, vaddr pc)
{
    return false;
}

static uint8_t direct_lean(XtThread *t, CPUState *cs, CPUX86State *env,
                           struct rcu_reader_data *rr)
{
    return 0;
}

static bool direct_callout(XtThread *t, CPUState *cs, XtDirectThread *d,
                           struct rcu_reader_data *rr)
{
    return false;
}
#endif

/*
 * An activation's units from env->eip (PRE: the first's host address, if
 * known), until one leaves for a RIP no unit runs, a poll, or a fault:
 * -1 for TCG, XT_EXCP_NATIVE for native code (its departure the caller's),
 * a fault's trap by cpu_loop_exit_sigsegv into cs->jmp_env.  IN_EXEC
 * (xt_direct_in_exec): inside cpu_exec, whose state is put back for the
 * fault's recovery (direct_exec_out), and always -1: an ending at native
 * code is TCG's, whose lookup leaves for it, and counts as a bounce as
 * TCG's code does.  The lean form's round trip keeps cpu_exec's frames
 * below the unit's, as a TB's call-out keeps them (x-ecinline): holding
 * nothing while the thread is out (no exclusive section, no RCU read
 * section), and discarded with the kept frame by any other entry.
 */
static int direct_activation(XtThread *t, CPUState *cs, CPUX86State *env,
                             XtDirectThread *d, struct rcu_reader_data *rr,
                             uintptr_t pre, bool in_exec)
{
    XtDirectState st QEMU_ALIGNED(16);
    XtdUnitInfo *first = NULL;
    XtdProfEnt *pstart = NULL;
    /* The clock: the profile's ordered reads, else the residency check's. */
    bool fast = (xtd_trim & XTD_TRIM_TIMER) && !xtd_prof;
    bool timed = !fast || xtd_resident_ticks;
    uint64_t t0 = !timed ? 0 : fast ? ticks_fast() : ticks_now(), ut = 0;
    unsigned nent = 0;
    int ret = -1, end = XTD_END_POLL;
    /* A fresh activation is subject to TCG's entry policy. */
    bool from_tcg = true;

    d->tcg_once = 0;
    for (;;) {
        uintptr_t host;
        uint64_t tu = 0;
        uint8_t lean;

        if (unlikely(xt_susp_native) && xt_is_ec_code(env->eip)) {
            qatomic_set(&t->suspend_req, 1);
            cpu_exit(cs);
        }
        if ((int32_t)qatomic_read(&cs->neg.icount_decr.u32) < 0 ||
            qatomic_read(&t->suspend_req)) {
            end = XTD_END_POLL;
            break;
        }
        host = pre ? pre : route(t, env->eip, &end, from_tcg);
        pre = 0;
        from_tcg = false;
        if (!host) {
            if (end == XTD_END_PAGE && !in_exec &&
                direct_native(t, cs, env->eip)) {
                /*
                 * Leaving one slot above where native code called in is
                 * the return to it (or a jump with that slot popped):
                 * nothing will return into this activation, so it isn't
                 * kept.  The rest of the stack above is native code's.
                 */
                if (d->entry_sp && env->regs[R_ESP] == d->entry_sp + 8) {
                    act_inc(&xtd_stats.native_returns);
                } else if (direct_callout(t, cs, d, rr)) {
                    /* Resumed at the call's return, its landing popped. */
                    pre = ring_pop(d, env->eip);
                    continue;
                }
                ret = XT_EXCP_NATIVE;
            }
            break;
        }
        if (!first) {
            first = unit_at(host);
            if (xtd_prof) {
                pstart = prof_start(d, env->eip, host, t0);
            }
        }
        act_inc(&xtd_stats.entries);
        nent++;
        state_in(env, d, &st);
        d->f.pending = false;
        lean = d->lean = direct_lean(t, cs, env, rr);
        if (xtd_prof) {
            tu = ticks_now();
        }
        /*
         * The lean form's units run outside RCU's read section, so that
         * its round trip to native code needn't leave it and come back:
         * units read nothing RCU protects (their code, tables and rings
         * are never freed; a retired unit's code stays), and what they
         * reach C for takes the section itself (their faults, the
         * resume's slow ways).  An entry that discards the activation
         * meanwhile finds it holding nothing.
         */
        if (lean) {
            rcu_read_unlock_reader(rr);
        }
        xtd_mod_enter(&st, host, env);
        if (lean) {
            rcu_read_lock_reader(rr);
        }
        if (xtd_prof) {
            ut += ticks_now() - tu;
        }
        if (!d->f.pending) {
            state_out(&st, d, env, 0x3f);
            if (exit_tcg(&st, env)) {
                /* TCG runs this instruction, then units go on. */
                env->eip &= ~XTD_RIP_TCG;
                d->tcg_once = env->eip;
                qatomic_inc(&xtd_stats.tcg_once);
                checked_stale(env->eip);
                end = XTD_END_ONCE;
                break;
            }
            continue;
        }
        d->f.pending = false;
        state_out(&st, d, env, d->f.live);
        if (d->f.cross) {
            if (getenv("XTCG_DIRECT_DIAG")) {
                fprintf(stderr, "direct: cross code %08x addr %" VADDR_PRIx
                        " rip %" VADDR_PRIx "\n", d->f.code, d->f.addr,
                        (vaddr)env->eip);
            }
            qatomic_inc(&xtd_stats.crosses);
            decline(env->eip);
            end = XTD_END_CROSS;
            break;
        }
        if (d->f.replay && (d->f.code != STATUS_GUARD_PAGE_VIOLATION ||
                            xt_guard_restore(d->f.addr))) {
            /*
             * An access performing two instructions' (PUSH r; PUSH r2),
             * whose fault may be the second's, or a gather's element,
             * where x86 leaves the elements before it loaded.  TCG runs
             * the instruction, then units go on, and a fault is raised
             * at its own instruction with its own state.  A guard the
             * fault took is put back for that.  A store to a tracked page
             * runs in a block of one instruction, which it may change.
             */
            if (d->f.tracked) {
                cs->cflags_next_tb = 1 | CF_NOIRQ | curr_cflags(cs);
            }
            qatomic_inc(&xtd_stats.pairs);
            d->tcg_once = env->eip;
            end = XTD_END_ONCE;
            break;
        }
        if (getenv("XTCG_DIRECT_DIAG")) {
            fprintf(stderr, "direct: fault code %08x addr %" VADDR_PRIx
                    " rip %" VADDR_PRIx " access %d\n", d->f.code,
                    d->f.addr, (vaddr)env->eip, d->f.access);
        }
        t->gfault.code = d->f.code;
        if (xtd_prof && first) {
            prof_end(d, pstart, env->eip, XTD_END_FAULT, nent,
                     ticks_now() - t0, ut);
        }
        if (in_exec) {
            direct_exec_out(t, env);
        }
        cpu_loop_exit_sigsegv(cs, d->f.addr, d->f.access, d->f.maperr, 0);
    }
    if (first && (timed || xtd_bounce_min)) {
        uint64_t dt = !timed ? 0 : (fast ? ticks_fast() : ticks_now()) - t0;

        if (xtd_prof) {
            prof_end(d, pstart, env->eip, end, nent, dt, ut);
        }
        resident_check(first, dt, nent == 1 && ret != XT_EXCP_NATIVE &&
                                  end_tcg(end));
    }
    return ret;
}

int xt_direct_run(XtThread *t, bool entry)
{
    CPUState *cs = t->cpu;
    CPUX86State *env = t->env;
    XtDirectThread *d = direct_thread(t);
    struct rcu_reader_data *rr = (xtd_trim & XTD_TRIM_RCU) && t->rcu_reader ?
                                 t->rcu_reader : get_ptr_rcu_reader();
    uintptr_t pre = 0;
    int ret = -1;

    t->active = XT_ACT_DIRECT;
    cpu_exec_start(cs);
    rcu_read_lock_reader(rr);
    if (d->gen != qatomic_read(&xtd_gen)) {
        d->gen = qatomic_read(&xtd_gen);
        d->top = ring_reset(d);
    }
    pre = ring_pop_fresh(d, env->eip);
    if (entry) {
        pre = direct_entry(t, cs, d, pre);
        if (!pre) {
            rcu_read_unlock_reader(rr);
            cpu_exec_end(cs);
            t->active = XT_ACT_NONE;
            return -1;
        }
        act_inc(&xtd_stats.first_entries);
    }
    d->entry_sp = entry ? env->regs[R_ESP] : 0;
    act_inc(&xtd_stats.activations);
    if (sigsetjmp(cs->jmp_env, 0) != 0) {
        /* The guest's fault, raised by direct_activation. */
        cpu_exec_longjmp_cleanup(cs);
        ret = cs->exception_index;
        cs->exception_index = -1;
        goto out;
    }
    /*
     * Units run guest floating point on the host FPU in the guest's FP
     * mode, as TCG's code does inside cpu_exec: the host FP state is the
     * guest's for the activation (host-fpenv.h), and its C code, which
     * runs no FP of its own, obeys host-fp.h's rules as TCG's C does.
     */
    x86_host_fp_enter(env);
    ret = direct_activation(t, cs, env, d, rr, pre, false);
out:
    x86_host_fp_exit(env);
    rcu_read_unlock_reader(rr);
    cpu_exec_end(cs);
    t->active = XT_ACT_NONE;
    return ret;
}

/*
 * x-direct-exec=stay (tcg_foreign_run): cpu_exec's lookup found a RIP the
 * units run (ec_foreign_pc's XT_EXCP_DIRECT); run them here, in cpu_exec,
 * whose exclusive section, RCU read section, recovery point and host FP
 * state (the guest's, from its entry) are what xt_direct_run would set up.
 * Only EFLAGS differs: TCG keeps it lazy inside cpu_exec, the units take
 * and leave it whole (direct_exec_in, direct_exec_out).  True with the
 * units' state in env for TCG to go on from; false to leave cpu_exec with
 * XT_EXCP_DIRECT, for xt_direct_run, where the host FP state isn't the
 * guest's or anything waits on the thread.
 */
bool xt_direct_in_exec(CPUState *cs)
{
    XtThread *t = cs->opaque;
    CPUX86State *env = t->env;
    XtDirectThread *d;

    if (cs->exception_index != XT_EXCP_DIRECT || !cs->host_fp_guest ||
        cs->host_fp_suspended || t->fault.busy || cs->cflags_next_tb != -1) {
        return false;
    }
    d = direct_thread(t);
    cs->exception_index = -1;
    t->active = XT_ACT_DIRECT;
    direct_exec_in(env);
    if (d->gen != qatomic_read(&xtd_gen)) {
        d->gen = qatomic_read(&xtd_gen);
        d->top = ring_reset(d);
    }
    d->entry_sp = 0;
    act_inc(&xtd_stats.activations);
    act_inc(&xtd_stats.exec_activations);
    /*
     * The x64 module's readers stay registered for the thread's life
     * (t->rcu_reader); the WOW64 module's are registered per acquire.
     */
#ifdef TARGET_X86_64
    direct_activation(t, cs, env, d, t->rcu_reader,
                      ring_pop_fresh(d, env->eip), true);
#else
    direct_activation(t, cs, env, d, get_ptr_rcu_reader(),
                      ring_pop_fresh(d, env->eip), true);
#endif
    direct_exec_out(t, env);
    return true;
}

void xt_direct_thread_end(XtThread *t)
{
    XtDirectThread *d = t->direct;

    if (d) {
        t->direct = NULL;
        VirtualFree(d->ring_base, 0, MEM_RELEASE);
        g_free(d);
        qatomic_inc(&xtd_stats.threads_freed);
    }
}

/*
 * PC as its image's file name and offset, and its first 32 bytes, into
 * BUF: ntdll's queries (the module imports nothing else).
 */
static void prof_where(vaddr pc, char *buf, size_t len)
{
    MEMORY_BASIC_INFORMATION mbi;
    struct {
        UNICODE_STRING s;
        WCHAR w[MAX_PATH];
    } fn;
    uint8_t bytes[32];
    int n = 0, last = 0;

    if (NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)pc, 0,
                             &mbi, sizeof(mbi), NULL) >= 0 &&
        NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)pc, 2,
                             &fn, sizeof(fn), NULL) >= 0) {
        unsigned nw = fn.s.Length / 2;

        for (unsigned i = 0; i < nw; i++) {
            if (fn.s.Buffer[i] == '\\') {
                last = i + 1;
            }
        }
        for (unsigned i = last; i < nw && n < 60; i++) {
            buf[n++] = fn.s.Buffer[i] < 128 ? fn.s.Buffer[i] : '?';
        }
        n += snprintf(buf + n, len - n, "+%" PRIx64,
                      (uint64_t)(pc - (uintptr_t)mbi.AllocationBase));
    } else {
        n = snprintf(buf, len, "?");
    }
    if (n > 0 && (size_t)n < len &&
        xt_code_read(bytes, pc, sizeof(bytes))) {
        n += snprintf(buf + n, len - n, " ");
        for (unsigned i = 0; i < sizeof(bytes) && (size_t)n < len - 3; i++) {
            n += snprintf(buf + n, len - n, "%02x", bytes[i]);
        }
    }
}

static XtdProfTab *prof_sort_tab;

static int prof_cmp(const void *a, const void *b)
{
    uint64_t x = prof_sort_tab->e[*(const unsigned *)a].n;
    uint64_t y = prof_sort_tab->e[*(const unsigned *)b].n;

    return x < y ? 1 : x > y ? -1 : 0;
}

static void prof_top(const char *title, XtdProfTab *t, int kind)
{
    unsigned n = 1u << XTD_PROF_BITS, used = 0;
    unsigned *ix = g_new(unsigned, n);
    uint64_t total = 0;
    char wa[160], wb[160];

    for (unsigned i = 0; i < n; i++) {
        if (t->e[i].n) {
            ix[used++] = i;
            total += t->e[i].n;
        }
    }
    prof_sort_tab = t;
    qsort(ix, used, sizeof(*ix), prof_cmp);
    fprintf(stderr, "direct prof: %s: %u distinct, %" PRIu64 " in all"
            " (%" PRIu64 " not kept)\n", title, used, total, t->dropped);
    for (unsigned k = 0; k < used && k < 40; k++) {
        XtdProfEnt *e = &t->e[ix[k]];

        prof_where(e->a, wa, sizeof(wa));
        if (kind == 0) {
            fprintf(stderr, "  %10" PRIu64 " %" VADDR_PRIx " %s;"
                    " entries/act %.2f, after it %.2f us: %s\n", e->n,
                    e->a, xtd_end_name[e->cls], (double)e->y / e->n,
                    (double)e->x * 1e6 / xtd_cntfrq / e->n, wa);
        } else if (kind == 1) {
            fprintf(stderr, "  %10" PRIu64 " %" VADDR_PRIx " %.2f us,"
                    " entries/act %.2f: %s\n", e->n, e->a,
                    (double)e->x * 1e6 / xtd_cntfrq / e->n,
                    (double)e->y / e->n, wa);
        } else {
            prof_where(e->b, wb, sizeof(wb));
            fprintf(stderr, "  %10" PRIu64 " %" VADDR_PRIx " -> %" VADDR_PRIx
                    " %.2f us\n      from %s\n      to   %s\n", e->n, e->a,
                    e->b, (double)e->x * 1e6 / xtd_cntfrq / e->n, wa, wb);
        }
    }
    g_free(ix);
}

static void prof_hist(const char *title, const uint64_t *h, bool ticks)
{
    fprintf(stderr, "direct prof: %s:", title);
    for (unsigned b = 0; b < XTD_HIST; b++) {
        if (h[b]) {
            if (ticks) {
                fprintf(stderr, " <%.3gus:%" PRIu64,
                        (double)(1ull << b) * 1e6 / xtd_cntfrq, h[b]);
            } else {
                fprintf(stderr, " <%" PRIu64 ":%" PRIu64, 1ull << b, h[b]);
            }
        }
    }
    fprintf(stderr, "\n");
}

static void prof_print(void)
{
    double us = 1e6 / xtd_cntfrq;
    uint64_t acts = 0;

    for (int c = 0; c < XTD_END_N; c++) {
        acts += xtd_p.end_n[c];
    }
    fprintf(stderr, "direct prof: cntfrq %" PRIu64 "; activations %" PRIu64
            ": in them %.0f ms (in units %.0f ms), between them %.0f ms;"
            " the exit from cpu_exec %.0f ms over %" PRIu64 "\n",
            xtd_cntfrq, acts, xtd_p.act_ticks * us / 1000,
            xtd_p.unit_ticks * us / 1000, xtd_p.gap_ticks * us / 1000,
            xtd_p.exit_ticks * us / 1000, xtd_p.exits);
    fprintf(stderr, "direct prof: started at a unit's entry %" PRIu64
            ", inside one (a landing or join) %" PRIu64 "; a unit's first"
            " %" PRIu64 "\n", xtd_p.start_entry, xtd_p.start_inner,
            xtd_p.start_first);
    fprintf(stderr, "direct prof: ended by:\n");
    for (int c = 0; c < XTD_END_N; c++) {
        if (xtd_p.end_n[c]) {
            fprintf(stderr, "  %-24s %10" PRIu64 " (%.1f%%), then %.2f us"
                    " outside\n", xtd_end_name[c], xtd_p.end_n[c],
                    100.0 * xtd_p.end_n[c] / acts,
                    xtd_p.end_gapn[c] ?
                    (double)xtd_p.end_gap[c] * us / xtd_p.end_gapn[c] : 0);
        }
    }
    prof_hist("activation time", xtd_p.act_hist, true);
    prof_hist("unit entries per activation", xtd_p.ent_hist, false);
    prof_hist("time between activations", xtd_p.gap_hist, true);
    prof_hist("the exit from cpu_exec", xtd_p.exit_hist, true);
    prof_hist("TCG lookup misses between activations", xtd_p.hook_hist,
              false);
    prof_top("where activations ended", &xtd_p.ends, 0);
    prof_top("where activations began", &xtd_p.starts, 1);
    prof_top("an end, then the next start", &xtd_p.pairs, 2);
}

void xt_direct_print_stats(void)
{
    if (!tcg_direct) {
        return;
    }
#ifndef TARGET_X86_64
    fprintf(stderr, "direct: 32-bit address policy %s (the band at 4 GiB: "
            "status %08lx); the module at 0x%" PRIx64 "\n",
            xtd_build_policy == XTD_POL_GUARD ? "guard" :
            xtd_build_policy == XTD_POL_ESP ? "esp" : "w", (long)xtd_band,
            own_base());
#endif
    if (xtd_corpus) {
        WITH_MMAP_LOCK_GUARD() {
            for (unsigned i = 0; i < xtd_nunits; i++) {
                corpus_rec('A', 0, xtd_pcs[xtd_units[i].pcs],
                           xtd_units[i].acts, NULL);
            }
        }
    }
    fprintf(stderr, "direct: units %" PRIu64 " (guest insns %" PRIu64
            ", words %" PRIu64 ", records %" PRIu64 ", landings %" PRIu64
            "); declined: by the build %" PRIu64 " (entry %" PRIu64
            ", size %" PRIu64 ", other %" PRIu64 "), by the page %" PRIu64
            ", full %" PRIu64 "; activations %" PRIu64 " (in cpu_exec %"
            PRIu64 "), unit entries %"
            PRIu64 "; faults %" PRIu64 " (crossings %" PRIu64 ", pairs %" PRIu64
            "); to TCG once %"
            PRIu64 "; retired %"
            PRIu64 "; TCG-resident %" PRIu64 " (bounced %" PRIu64
            "); rings recentred %" PRIu64
            "; threads %" PRIu64
            " (freed %" PRIu64 "); code %zu KiB\n",
            xtd_stats.builds, xtd_stats.insns, xtd_stats.words,
            xtd_stats.recs, xtd_stats.landings, xtd_stats.declined_build,
            xtd_stats.why[0], xtd_stats.why[1], xtd_stats.why[2],
            xtd_stats.declined_page, xtd_stats.full, xtd_stats.activations,
            xtd_stats.exec_activations,
            xtd_stats.entries, xtd_stats.faults, xtd_stats.crosses,
            xtd_stats.pairs, xtd_stats.tcg_once, xtd_stats.retired,
            xtd_stats.resident, xtd_stats.resident_bounce,
            xtd_stats.recentred,
            xtd_stats.threads,
            xtd_stats.threads_freed, xtd_code_used / KiB);
    fprintf(stderr, "direct: route lookups for TCG refused at units"
            " TCG-resident for its entries %" PRIu64 "\n",
            xtd_stats.resident_refused);
    fprintf(stderr, "direct: joins %u (map full %" PRIu64 "), entered at a"
            " join %" PRIu64 ", paths ended at a unit's join %" PRIu64
            " (kept past one %" PRIu64 "); dispatcher hits %" PRIu64
            "%s; table refills %" PRIu64 "; to native code %" PRIu64
            ", runs entered in a unit %" PRIu64 "; links %u (built linked %"
            PRIu64 ", linked at publication %" PRIu64 ", unlinked %" PRIu64
            ", dropped %" PRIu64 "); ring entries popped at entry %" PRIu64
            "; activations kept across native calls %" PRIu64 " (resumed %"
            PRIu64 "); returns to native code %" PRIu64 "\n", xtd_njoins,
            xtd_stats.joins_full, xtd_stats.join_entries,
            xtd_stats.stops_unit, xtd_stats.kept,
            qatomic_read(&xtd_disp_hits),
            getenv("XTCG_DIRECT_COUNT") ? "" : " (not counted)",
            xtd_stats.refills, xtd_stats.natives,
            xtd_stats.first_entries, xtd_nlinks, xtd_stats.links_built,
            xtd_stats.links_published, xtd_stats.unlinks,
            xtd_stats.links_dropped, xtd_stats.ring_pops,
            xtd_stats.kept_departs, xtd_stats.kept_resumes,
            xtd_stats.native_returns);
    fprintf(stderr, "direct: admission: entry pages changed before the lock %"
            PRIu64 " (forced %" PRIu64 "); units published on pages not "
            "eligible %" PRIu64 "\n", xtd_stats.admit_changed,
            xtd_stats.admit_forced, xtd_stats.bad_pages);
    fprintf(stderr, "direct: checked units %" PRIu64 ", stale %" PRIu64
            ", pages left to TCG for it %" PRIu64 "\n", xtd_stats.checked,
            xtd_stats.stale, xtd_stats.stale_pages);
    if (xtd_test_reloc) {
        fprintf(stderr, "direct: relocation test: units %" PRIu64
                ", different %" PRIu64 ", built at one address only %" PRIu64
                "\n",
                xtd_stats.reloc_tested, xtd_stats.reloc_differ,
                xtd_stats.reloc_unbuilt);
    }
    if (xtd_test_rt) {
        fprintf(stderr, "direct: unit records: installed %" PRIu64
                ", not canonical %" PRIu64 "; refused: format %" PRIu64
                ", fingerprint %" PRIu64 ", checksum %" PRIu64 ", shape %"
                PRIu64 ", stale %" PRIu64 "\n", xtd_stats.rt_installed,
                xtd_stats.rt_noncanon, xtd_stats.rt_rejected[0],
                xtd_stats.rt_rejected[1], xtd_stats.rt_rejected[2],
                xtd_stats.rt_rejected[3], xtd_stats.rt_rejected[4]);
    }
    if (xtd_uc_state == 1) {
        typeof(xtd_stats) *x = &xtd_stats;
        double us = 1e6 / xtd_cntfrq;
        uint64_t rej = 0;

        for (int i = 0; i < TCG_CACHE_V_MAX; i++) {
            rej += x->uc_rejects[i];
        }
        fprintf(stderr, "direct: unit cache: lookups %" PRIu64 ", hits %"
                PRIu64 " (%.2f us each; checks %.2f), misses %.2f us each; "
                "no image %" PRIu64 ", no files %" PRIu64 "; candidates "
                "refused %" PRIu64 " (stale pages %" PRIu64 ", bytes %" PRIu64
                ", declined %" PRIu64 ", no room %" PRIu64 "); kept %"
                PRIu64 " (%.1f MB, %.2f us each), not kept: pages %" PRIu64
                ", too big %" PRIu64 "\n", x->uc_lookups, x->uc_hits,
                x->uc_hits ? x->uc_hit_ticks * us / x->uc_hits : 0,
                x->uc_hits ? x->uc_check_ticks * us / x->uc_hits : 0,
                x->uc_lookups > x->uc_hits ?
                x->uc_miss_ticks * us / (x->uc_lookups - x->uc_hits) : 0,
                x->uc_noimage, x->uc_nosnap, rej, x->uc_stale_pages,
                x->uc_stale_bytes, x->uc_declined, x->uc_full, x->uc_put,
                x->uc_put_bytes / 1e6,
                x->uc_put ? x->uc_put_ticks * us / x->uc_put : 0,
                x->uc_put_image, x->uc_put_big);
        fprintf(stderr, "direct: unit cache: refused by the files' checks:");
        for (int i = 0; i < TCG_CACHE_V_MAX; i++) {
            if (x->uc_rejects[i]) {
                fprintf(stderr, " %s %" PRIu64, tcg_cache_v_name(i),
                        x->uc_rejects[i]);
            }
        }
        fprintf(stderr, "; by the record's: format %" PRIu64 ", fingerprint %"
                PRIu64 ", shape %" PRIu64 "\n",
                qatomic_read(&xtd_uc_invalid[XTD_UREC_FORMAT]),
                qatomic_read(&xtd_uc_invalid[XTD_UREC_FP]),
                qatomic_read(&xtd_uc_invalid[XTD_UREC_SHAPE]));
        if (tcg_direct_cache == TCG_DIRECT_CACHE_COPIES) {
            fprintf(stderr, "direct: unit cache outside images: lookups %"
                    PRIu64 ", hits %" PRIu64 ", unreadable %" PRIu64
                    ", kept %" PRIu64 " (%.1f MB); hashing pages %.1f ms; "
                    "pages out of relocation's range %" PRIu64 "\n",
                    x->uc_copy_lookups, x->uc_copy_hits, x->uc_copy_unread,
                    x->uc_copy_put, x->uc_copy_put_bytes / 1e6,
                    x->uc_copy_hash_ticks * 1e3 / xtd_cntfrq,
                    x->uc_copy_far);
        }
    }
    for (int i = 0; i < 2; i++) {
        uint64_t n = xtd_stats.pub_n[i];
        double us = n ? 1e6 / xtd_cntfrq / n : 0;

        if (n) {
            fprintf(stderr, "direct: publishing %s: %" PRIu64 ", each %.2f us "
                    "placing and linking, %.2f us flushing, %.2f us the rest\n",
                    i ? "builds" : "installs", n,
                    xtd_stats.pub_ticks[i][0] * us,
                    xtd_stats.pub_ticks[i][1] * us,
                    xtd_stats.pub_ticks[i][2] * us);
        }
    }
    if (qatomic_read(&xtd_pf_thread)) {
        fprintf(stderr, "direct: prefault: images asked %u, walked %u (ended "
                "by a new snapshot %u; files %u), file pages %" PRIu64
                " (%.1f MB read, waits for the allowance %u), code pages %"
                PRIu64 ", tables %s, busy %.1f ms\n",
                qatomic_read(&xtd_pf_nimg), qatomic_read(&xtd_pf_stats.walked),
                qatomic_read(&xtd_pf_stats.stale),
                qatomic_read(&xtd_pf_stats.files),
                qatomic_read(&xtd_pf_stats.file_pages),
                qatomic_read(&xtd_pf_stats.file_bytes) / 1e6,
                qatomic_read(&xtd_pf_stats.waits),
                qatomic_read(&xtd_pf_stats.code_pages),
                qatomic_read(&xtd_pf_stats.tables) ? "touched" : "not touched",
                qatomic_read(&xtd_pf_stats.ticks) * 1e3 / xtd_cntfrq);
    }
    fprintf(stderr, "direct: building (declines included) %" PRIu64 " ms\n",
            xtd_cntfrq ? xtd_stats.build_ticks * 1000 / xtd_cntfrq : 0);
    fprintf(stderr, "direct: declined entries by opcode:");
    for (unsigned k = 0; k < XTD_DECL_KEYS && xtd_decl[k].n; k++) {
        fprintf(stderr, " %x:%" PRIu64, xtd_decl[k].key, xtd_decl[k].n);
    }
    fprintf(stderr, "\n");
    if (xtd_prof) {
        prof_print();
    }
}

#ifndef TARGET_X86_64
/*
 * The WOW64 module's units fold small displacements into their accesses
 * (XTD_POL_GUARD), which rests on [4 GiB, 4 GiB + 64 KiB) never being
 * accessible: it is reserved here, at the process's start, and held until
 * the process is destroyed (guest DLL detach code runs after
 * BTCpuProcessTerm's first call, and may still run units).  Where it
 * can't be reserved, units take W forms.  Development:
 * XTCG_DIRECT_POLICY=w|esp|guard, the policy (a folding one only with the
 * band reserved).
 */
void xt_direct_wow64_init(void)
{
    void *base = (void *)(uintptr_t)(4ull << 30);
    SIZE_T size = 64 * KiB;
    const char *p = getenv("XTCG_DIRECT_POLICY");

    xtd_band = NtAllocateVirtualMemory(GetCurrentProcess(), &base, 0, &size,
                                       MEM_RESERVE, PAGE_NOACCESS);
    if (xtd_band >= 0 && base != (void *)(uintptr_t)(4ull << 30)) {
        xtd_band = STATUS_CONFLICTING_ADDRESSES;
    }
    xtd_build_policy = xtd_band < 0 ? XTD_POL_W : XTD_POL_GUARD;
    if (p && !strcmp(p, "w")) {
        xtd_build_policy = XTD_POL_W;
    } else if (p && !strcmp(p, "esp") && xtd_band >= 0) {
        xtd_build_policy = XTD_POL_ESP;
    }
    xtd_call_stub = (void *)(uintptr_t)xtd_call32;
}
#endif

void xt_direct_init(void)
{
    corpus_open();
    xtd_map = out_open(getenv("XTCG_DIRECT_MAP"), "xtd-map", "txt");
    tcg_direct_ok = xtd_ok;
    tcg_direct_invalidate = direct_invalidate;
    tcg_cache_kind_validate[TCG_CACHE_KIND_UNIT] = ucache_valid;
    tcg_cache_kind_validate[TCG_CACHE_KIND_UNIT_COPY] = ucache_valid;
}
