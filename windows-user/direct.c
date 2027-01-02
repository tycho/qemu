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
 * instruction instead: TCG runs it from then on, or, if it is a locked
 * one, whenever its operand crosses (xtd_cross_note).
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
#include "imgfile.h"
#include "imgmaker.h"
#include "unitrec.h"
#include "runtime/runtime.h"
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
#define XTD_CODE_SIZE   (16 * XTD_SEG_SIZE)  /* reserved; committed as used */
QEMU_BUILD_BUG_ON(XTD_CODE_SIZE > UINT32_MAX);      /* XtdRec's offsets */
#define XTD_DISP_SIZE   96
static size_t xtd_seg_size = XTD_SEG_SIZE;
/* Its start is the first segment's dispatcher (arm64ec.S's lean resume). */
uint8_t *xtd_code;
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
 * Two tables: most programs fit the first.  The second is made when the
 * first is full, and takes every new key from then on.
 */
#define XTD_TCG         1
#define XTD_ROUTE_BITS  19
#define XTD_ROUTE_AREA  8       /* see probe_init */
#define XTD_ROUTE2_BITS 22
#define XTD_ROUTES      ((1u << XTD_ROUTE_BITS) + (1u << XTD_ROUTE2_BITS))
typedef struct XtdRoute {
    vaddr pc;
    uintptr_t host;
} XtdRoute;
static XtdRoute *xtd_routes, *xtd_routes_more;
static unsigned xtd_nroutes, xtd_nroutes2;

/* R's place in the two tables, one after the other. */
static uint32_t route_index(const XtdRoute *r)
{
    uintptr_t at = (uintptr_t)r - (uintptr_t)xtd_routes;

    return at < sizeof(XtdRoute) << XTD_ROUTE_BITS ? at / sizeof(XtdRoute)
           : (1u << XTD_ROUTE_BITS) + (r - xtd_routes_more);
}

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
    uint32_t at;            /* the access, from the code buffer's start */
    uint32_t stub;          /* its recovery stub, the same, or 0: none */
    uint16_t insn;          /* its instruction: the unit's insn-th */
    uint8_t live;
} XtdRec;
typedef struct XtdUnitInfo {
    uintptr_t start, end;
    vaddr lo, hi;
    uint32_t rec, nrec;
    uint32_t pcs, npcs;
    uint32_t ins, nins;     /* its instructions: offsets from lo, sorted */
    uint32_t hflags;        /* the build's */
    uint32_t x87;           /* the same (XtdBuild) */
    bool retired;
    /*
     * TCG-resident: for TCG's entries alone, or (retired too) for every
     * entry but the rings', until its guest code changes.
     */
    bool resident;
    bool checked;           /* it checks its code (xtd_build_check) */
    uint16_t image;         /* 1 + the image it came with (xtd_images), or 0 */
    uint64_t sum;           /* checked: tcg_cache_hash64 of [lo, hi) */
    uint32_t in;            /* 1 + the first link into it (xtd_links), or 0 */
    uint32_t acts;          /* activations it began (entered from TCG) */
    uint64_t ticks;         /* their time, in counter ticks */
    uint32_t bounces;       /* of its last acts % 1024, those that bounced */
} XtdUnitInfo;
#define XTD_UNITS       (2 * 1024 * 1024)   /* reserved; committed as used */
#define XTD_RECS        (128 * 1024 * 1024)  /* reserved; committed as used */
#define XTD_RECS_STEP   (64 * 1024)
#define XTD_PCS         (64 * 1024 * 1024)
#define XTD_INS         (256 * 1024 * 1024)
static XtdUnitInfo *xtd_units;
static unsigned xtd_nunits, xtd_units_max = XTD_UNITS;
/* Checked units: a RIP's asks before it has one, and how many (unit_due). */
#define XTD_CK_HOT      16
static unsigned xtd_ck_hot_min = XTD_CK_HOT, xtd_ck_max = XTD_UNITS / 4;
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

/*
 * Images whose units come from a file (x-direct-image, imgfile.h).  Each
 * unit is an XtdUnitInfo like any other, but its lists (records,
 * instructions, the RIPs that lead into it, the links into it) are in
 * the file's tables, which stay as read: only what changes is noted
 * elsewhere.  One of these is for one time an image was there: its units
 * retired, it stays, for the threads still in them, and another is made
 * if the image comes again.
 *
 * All units have their place in the code buffer from the start, but in a
 * large file (XTD_IMAGE_WHOLE), much of which a program may never run, a
 * chunk's code comes with the first of them that is entered, and only then
 * is what they were made from compared with the image.  Until then nothing
 * leads there: a link between two chunks is a branch while both are there
 * and the unit it leads to is valid; else its site goes on to the
 * dispatcher, whose lookup brings the chunk in.
 */
typedef struct XtdImage {
    uint64_t id;
    vaddr base, end;
    uint32_t hflags;
    uint32_t live;          /* its units not retired: 0 if it has no file */
    uint32_t first;         /* its units: the file's, in order, from here */
    uint32_t *code;
    unsigned long *moved;   /* the exits that have a link record: bits */
    ImgFile f;
    /* The file, open while there are chunks to come. */
    const TCGStoreOps *ops;
    void *fh;
    uint32_t to_come;
    bool there[IMGFILE_CHUNKS_MAX];
    /* Whether code came for an exit of it before it did (link_exits). */
    bool late[IMGFILE_CHUNKS_MAX];
    uint8_t *page;          /* XTD_PAGE_*, for each of the file's */
    uint32_t odd;           /* pages not as in the file, though shared */
    bool told;              /* a file was asked for in place of this one */
    /*
     * The units installed one by one that a new file would have as well,
     * and at how many one is asked for.
     */
    uint32_t single, ask;
} XtdImage;
enum { XTD_PAGE_UNSEEN, XTD_PAGE_SAME, XTD_PAGE_CHANGED };
#define XTD_IMAGES      256
#define XTD_IMAGE_TRIES 4       /* the times one image is brought in */
#define XTD_IMAGE_ASK   32
/*
 * A file of so many chunks comes at once: reading it takes less than going
 * back for most of them, one by one, as programs that use such an image do.
 */
#define XTD_IMAGE_WHOLE 32
static XtdImage xtd_images[XTD_IMAGES];
static unsigned xtd_nimages;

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
 * For tables that a program touches here and there: where a whole 64 KiB is
 * committed, Windows prepares all of it at a new process's first touch of
 * any page, which takes 20 us on some systems, but not in memory whose
 * writes it watches (1 us).  Nothing asks what was written.
 */
#define XTD_SPARSE      MEM_WRITE_WATCH

/*
 * The code buffer and the arrays whose size follows it are reserved whole
 * and committed as they fill: SIZE bytes of BASE in steps of STEP.  An
 * array's first step is less than 64 KiB (see XTD_SPARSE).
 */
#define XTD_GROW_FIRST  (32 * KiB)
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
    bool first = !g->committed && end <= XTD_GROW_FIRST &&
                 prot == PAGE_READWRITE;
    size_t to = MIN(ROUND_UP(end, first ? XTD_GROW_FIRST : g->step), g->size);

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

    if (need > xtd_seg_size - XTD_DISP_SIZE) {
        return 0;
    }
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
#define XTD_JOIN_AREA   9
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
/*
 * An empty ring's top: about the middle, and not at a multiple of 16 KiB,
 * whose L1 data cache set other lines the calls use are in already.
 */
#define XTD_RING_TOP    (XTD_RING_SIZE / 2 + 0x1800)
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
    uint64_t declined_build, declined_page, reasked, full;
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
    uint64_t rt_installed, rt_differ, rt_refused, rt_stale;
    /* The unit cache (x-direct-cache) */
    uint64_t uc_lookups, uc_hits, uc_noimage, uc_nosnap, uc_declined;
    uint64_t x87_refits;        /* units retired for another x87 state */
    uint64_t uc_stale_pages, uc_stale_bytes, uc_full;
    uint64_t uc_rejects[TCG_CACHE_V_MAX];
    uint64_t uc_put, uc_put_image, uc_put_big, uc_put_bytes;
    /* Units outside images (x-direct-cache=copies), and hashing pages */
    uint64_t uc_copy_lookups, uc_copy_hits, uc_copy_unread, uc_copy_put;
    uint64_t uc_copy_put_bytes, uc_copy_hash_ticks, uc_copy_far;
    uint64_t uc_test_misses;    /* XTCG_DIRECT_TEST_MISS */
    /* The shifted-build test (XTCG_DIRECT_TEST_RELOC) */
    uint64_t reloc_tested, reloc_differ, reloc_unbuilt, built_moving;
    uint64_t reloc_refused, reloc_unplaced;
    /* Ticks: unpacking; a hit's lookup and checks; a miss's lookup; capture */
    uint64_t uc_unpack_ticks, uc_hit_ticks, uc_check_ticks, uc_miss_ticks;
    uint64_t uc_put_ticks;
    /* publish's parts, [0] installs, [1] builds: emit, flush, the rest */
    uint64_t pub_ticks[2][3], pub_n[2];
} xtd_stats;
/* x-direct-image: images brought in, and why units weren't. */
static struct {
    uint32_t n, units, gone, pages, bad, moved, damaged, asked;
    uint32_t chunks, chunks_in;
    uint64_t code, tables, ticks, chunk_ticks;
} xtd_is;
/* Records the validator refused. */
static uint64_t xtd_uc_invalid;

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
 * Test: XTCG_DIRECT_TEST_RELOC=1 builds every unit that moves twice, first
 * as if its bytes were 4.5 GiB and up to 16 MiB more on (or back), or in
 * 32-bit code as if its image were anywhere else in the 4 GiB, and checks
 * that both builds succeed or fail together and that their records are the
 * same bytes (xtd_build_reloc's contract).  Each difference is printed as
 * found.  2 builds every unit it can to move, kept or not: what that costs,
 * with the cache off.
 */
static unsigned xtd_test_reloc;

/*
 * Test: XTCG_DIRECT_TEST_MISS=SEED leaves half of the units, as SEED picks
 * them by address, out of what the files give: units from there run beside
 * others built here than the ones they were built beside.
 */
static unsigned xtd_test_miss;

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

static XtdRoute *route_find(vaddr pc, bool insert);

/*
 * 32-bit code has two units for a RIP: the one that begins there, and,
 * for where one that holds x87's values as doubles left with a value that
 * is none, the slow one (xtd_build_slow), its route's key and its lookup
 * table's RIP with XTD_RIP_SLOW.  64-bit code has no slow units, and that
 * bit is a RIP's own.
 */
#ifdef TARGET_X86_64
#define RIP_SLOW        0
#else
#define RIP_SLOW        XTD_RIP_SLOW
#endif

/*
 * The RIPs route_tcg gave to TCG, for tcg_routes_forget.  Beyond this many,
 * a new one takes an earlier one's place, which is TCG's for good.  Under
 * the mmap lock.
 */
#define XTD_TCG_PCS     4096
#define XTD_INSN_MAX    15
static vaddr xtd_tcg_pcs[XTD_TCG_PCS];
static unsigned xtd_ntcg_pcs, xtd_tcg_pcs_next;

/* R's RIP is TCG's: until its code at PC changes, or for good if PC is 0. */
static void route_tcg(XtdRoute *r, vaddr pc, int why)
{
    if (xtd_route_why) {
        xtd_route_why[route_index(r)] = why;
    }
    if (pc && qatomic_read(&r->host) != XTD_TCG) {
        if (xtd_ntcg_pcs < XTD_TCG_PCS) {
            xtd_tcg_pcs[xtd_ntcg_pcs++] = pc;
        } else {
            xtd_tcg_pcs[xtd_tcg_pcs_next++ % XTD_TCG_PCS] = pc;
        }
    }
    qatomic_store_release(&r->host, XTD_TCG);
}

/*
 * The code in [START, LAST] changes, or may be read by units again: the
 * RIPs there that a build declined are asked about anew.  So is one whose
 * instruction may go on into the range: it is declined too while the page
 * it ends in can't be tracked.
 */
static void tcg_routes_forget(vaddr start, vaddr last)
{
    for (unsigned i = 0; i < xtd_ntcg_pcs;) {
        vaddr rip = xtd_tcg_pcs[i], pc = rip & ~RIP_SLOW;

        if (pc <= last && (pc >= start ||
                           start - pc < XTD_INSN_MAX)) {
            XtdRoute *r = route_find(rip, false);

            if (r && qatomic_read(&r->host) == XTD_TCG) {
                qatomic_store_release(&r->host, 0);
                xtd_stats.reasked++;
            }
            xtd_tcg_pcs[i] = xtd_tcg_pcs[--xtd_ntcg_pcs];
        } else {
            i++;
        }
    }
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
 * - the files of each image units are looked up in (the first lookup in
 *   an image queues it), in the order of their pages, the index first;
 * - the code buffer past what is used, as much again but at least
 *   XTD_PF_STEP_MIN and at most XTD_PF_WINDOW, moved on by publish each
 *   time a quarter of that is used: a process that runs little code
 *   touches little.
 *
 * Not the hash tables: a program touches the pages of them its pages of
 * code have their entries in (probe_init), which are few.
 *
 * It changes no value.  File pages are read, guarded; the code buffer,
 * which the engine writes meanwhile, gets atomic adds of 0 in
 * assembly (FEAT_LSE; without it it is left alone): one indivisible
 * read-modify-write of the same value, which a racing store lands before
 * or after, and which isn't a C access to race with the engine's.
 *
 * The files are walked a chunk of XTD_PF_CHUNK pages at a time; an
 * image's walk ends if its snapshot is replaced.  The files' reads are held
 * to an allowance that grows with the code published, XTD_PF_FILES_STEP
 * per XTD_PF_STEP from XTD_PF_FILES_BASE up to XTD_PF_FILES_MAX: a
 * process that doesn't run much of an image's cached code doesn't read
 * all its records.  The code window comes before the next chunk.
 *
 * A chunk may overrun the allowance by up to a chunk.
 *
 * The helper is created with the module's other internal threads, once
 * the settings are applied (xt_direct_prefault_start), never later, so
 * its creation can't race the process's end.  Requests are made under the
 * mmap lock and stored with release, then the helper is alerted; it
 * sleeps alertably, so an alert while it is awake ends its next sleep,
 * and the process's end (xt_internal_alert) wakes it to park.  None is
 * made once the process is ending.  The helper checks for a stop request
 * at each page.  If the registry couldn't keep its handle,
 * which that wake-up needs, it sleeps in XTD_PF_IDLE_MS slices instead.
 */
#define XTD_PF_IMGS         64
#define XTD_PF_WINDOW       (8 * MiB)
#define XTD_PF_STEP         (2 * MiB)
#define XTD_PF_STEP_MIN     (256 * KiB)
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
/* The helper's, read with qatomic_read while it may run. */
static struct {
    uint64_t file_pages, file_bytes, code_pages, ticks;
    uint32_t walked, stale, waits;
} xtd_pf_stats;

/* The helper's own: its walk through the images' files. */
static struct {
    uint32_t img;               /* the image walked, in xtd_pf_img */
    uint64_t gen;               /* its snapshot's, 0 at first */
    uint64_t page;
    uint64_t spent;             /* bytes read, of all images */
    bool waiting;               /* for a larger allowance */
} pf;

/* The pages of [@base, @base + @size) touched: their count. */
static uint64_t prefault_rw(void *base, size_t size)
{
    uint64_t n = 0;

    for (size_t o = 0; o < size && !xt_internal_stopping(); o += 4096, n++) {
        uint32_t old;

        /* Not STADD, which some cores send to the memory system. */
        asm volatile(".arch_extension lse\n\tldadd wzr, %w0, [%1]"
                     : "=r"(old) : "r"((uint8_t *)base + o) : "memory");
    }
    return n;
}

/* A chunk of the images' files: false if there is none to do now. */
static bool prefault_files_step(uint32_t nimg)
{
    size_t code = qatomic_read(&xtd_code_used);
    uint64_t allow = MIN(XTD_PF_FILES_MAX, XTD_PF_FILES_BASE +
                         code / XTD_PF_STEP * XTD_PF_FILES_STEP);
    uint32_t k = 0;
    int r = 1;

    if (pf.img == nimg) {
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
    while (k < XTD_PF_CHUNK && !xt_internal_stopping()) {
        r = tcg_cache_files_touch(xtd_pf_img[pf.img], &pf.gen, pf.page);
        if (r <= 0) {
            break;
        }
        pf.page++;
        k++;
    }
    if (r <= 0) {
        qatomic_inc(r ? &xtd_pf_stats.stale : &xtd_pf_stats.walked);
        pf.img++;
        pf.gen = 0;
        pf.page = 0;
    }
    pf.spent += (uint64_t)k * 4096;
    qatomic_add(&xtd_pf_stats.file_pages, k);
    qatomic_set(&xtd_pf_stats.file_bytes, pf.spent);
    return true;
}

static unsigned __stdcall prefault_main(void *arg)
{
    LARGE_INTEGER forever = { .QuadPart = INT64_MIN };
    LARGE_INTEGER slice = { .QuadPart = -XTD_PF_IDLE_MS * 10000LL };
    bool lse = cpuinfo & CPUINFO_LSE;
    bool alertable = xt_internal_alertable();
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
        uint64_t t0 = ticks_now();

        /* The process's end: here it holds nothing. */
        if (xt_internal_stopping()) {
            xt_internal_park();
        }
        if (code_done < end) {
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
    size_t window = MIN(MAX(xtd_code_used, XTD_PF_STEP_MIN), XTD_PF_WINDOW);
    size_t end = MIN(ROUND_UP(xtd_code_used + window, 4096), XTD_CODE_SIZE);

    if (!prefault_ready()) {
        return;
    }
    if (!code_room(end)) {
        end = xtd_code_grow.committed;
    }
    /* No later than a step's boundary, where the files' allowance grows. */
    xtd_pf_code_next = MIN(xtd_code_used + window / 4,
                           ROUND_UP(xtd_code_used + 1, XTD_PF_STEP));
    qatomic_store_release(&xtd_pf_code_end, end);
    NtAlertThread(xtd_pf_thread);
}

/* Image @id's files to be touched: under the mmap lock. */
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
    /* Executable once committed: see alloc_code_gen_buffer (tcg/region.c). */
    xtd_code = VirtualAlloc(NULL, XTD_CODE_SIZE, MEM_RESERVE, PAGE_NOACCESS);
    lut = VirtualAlloc(NULL, 32u << XTD_LUT_BITS, MEM_RESERVE | MEM_COMMIT,
                       PAGE_READWRITE);
    xtd_routes = VirtualAlloc(NULL, sizeof(XtdRoute) << XTD_ROUTE_BITS,
                              MEM_RESERVE | MEM_COMMIT | XTD_SPARSE,
                              PAGE_READWRITE);
    xtd_units = VirtualAlloc(NULL, xtd_units_grow.size, MEM_RESERVE,
                             PAGE_READWRITE);
    xtd_grain = VirtualAlloc(NULL, xtd_grain_grow.size,
                             MEM_RESERVE | XTD_SPARSE, PAGE_READWRITE);
    xtd_page_head = VirtualAlloc(NULL, sizeof(uint32_t) << XTD_PAGE_BITS,
                                 MEM_RESERVE | MEM_COMMIT | XTD_SPARSE,
                                 PAGE_READWRITE);
    xtd_nodes = VirtualAlloc(NULL, xtd_nodes_grow.size, MEM_RESERVE,
                             PAGE_READWRITE);
    xtd_recs = VirtualAlloc(NULL, XTD_RECS * sizeof(XtdRec), MEM_RESERVE,
                            PAGE_READWRITE);
    xtd_pcs = VirtualAlloc(NULL, xtd_pcs_grow.size, MEM_RESERVE,
                           PAGE_READWRITE);
    xtd_ins = VirtualAlloc(NULL, xtd_ins_grow.size, MEM_RESERVE,
                           PAGE_READWRITE);
    xtd_joins = VirtualAlloc(NULL, sizeof(XtdJoin) << XTD_JOIN_BITS,
                             MEM_RESERVE | MEM_COMMIT | XTD_SPARSE,
                             PAGE_READWRITE);
    if (!xtd_code || !lut || !xtd_recs || !xtd_joins || !xtd_grain ||
        !xtd_page_head || !xtd_nodes ||
        !xtd_pcs || !xtd_ins || !xtd_units || !xtd_routes || !code_room(1)) {
        return false;
    }
    if (getenv("XTCG_DIRECT_TEST_FULL")) {
        unsigned n = MAX(atoi(getenv("XTCG_DIRECT_TEST_FULL")), 1);

        xtd_routes_max = MIN(n, xtd_routes_max);
        xtd_routes2_max = MIN(2 * n, xtd_routes2_max);
        xtd_units_max = MIN(n, XTD_UNITS);
    }
    if (getenv("XTCG_DIRECT_CK_HOT")) {
        xtd_ck_hot_min = MIN(atoi(getenv("XTCG_DIRECT_CK_HOT")), 255);
    }
    if (getenv("XTCG_DIRECT_CK_MAX")) {
        xtd_ck_max = atoi(getenv("XTCG_DIRECT_CK_MAX"));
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
    if (getenv("XTCG_DIRECT_TEST_IMG")) {
        xt_image_test = atoi(getenv("XTCG_DIRECT_TEST_IMG"));
    }
    if (getenv("XTCG_DIRECT_TEST_MISS")) {
        xtd_test_miss = atoi(getenv("XTCG_DIRECT_TEST_MISS"));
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
                            MEM_RESERVE | MEM_COMMIT | XTD_SPARSE,
                            PAGE_READWRITE);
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
     * poll, the jump; a miss or a poll goes out, to the exit.  The table is
     * env's, as in the units' own lookups.
     */
    w = (uint32_t *)xtd_code;
    w[0] = a64_ldst_u(3, true, 12, 28, offsetof(CPUX86State, direct_lut));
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
        /* ldadd x12, x12, [x11] */
        w[18] = 0xf8200000 | 12 << 16 | 11 << 5 | 12;
        w[19] = a64_br(13);
        memcpy(w + 22, &hits, 8);
    }
    w[8] = a64_ldr_lit(11, 16);         /* out: */
    w[9] = a64_br(11);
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

/*
 * Where a table of 1 << BITS entries by RIP is probed: first near the place
 * of the RIP in its page's 1 << AREA entries, so that a program's few pages
 * of code take a few pages of the table, then from a hash of the RIP in
 * strides.  The areas of dense code fill up whole, many in a row, so each
 * stride is about 0.618 of the table, which leaves any such run, and
 * differs with the RIP.  It is odd, so that no entry comes twice.
 */
#define XTD_NEAR        4
#define XTD_PROBES      64

typedef struct XtdProbe {
    unsigned near_at, far_at, stride, mask;
} XtdProbe;

static XtdProbe probe_init(vaddr pc, unsigned bits, unsigned area)
{
    const uint64_t golden = 0x9e3779b97f4a7c15ull;
    unsigned n = bits - area;
    uint64_t page = pc >> TARGET_PAGE_BITS, hash = pc * golden;

    /* Pages next to each other have areas next to each other. */
    page += (page >> n) * golden >> (64 - n);
    return (XtdProbe) {
        .near_at = (page & ((1u << n) - 1)) << area |
                   (pc & ~TARGET_PAGE_MASK) >> (TARGET_PAGE_BITS - area),
        .far_at = hash >> (64 - bits),
        .stride = ((golden >> (64 - bits)) + (hash >> 20 & 0xffe)) | 1,
        .mask = (1u << bits) - 1,
    };
}

static unsigned probe_at(const XtdProbe *p, unsigned i)
{
    return (i < XTD_NEAR ? p->near_at + i :
            p->far_at + (i - XTD_NEAR) * p->stride) & p->mask;
}

static XtdRoute *route_probe(XtdRoute *tab, unsigned bits, vaddr pc,
                             bool insert)
{
    XtdProbe at = probe_init(pc, bits, XTD_ROUTE_AREA);

    for (unsigned i = 0; i < XTD_PROBES; i++) {
        XtdRoute *r = &tab[probe_at(&at, i)];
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

/* The second table in use, from now on: false if there is no memory. */
static bool routes2_open(void)
{
    if (!xtd_routes2) {
        bool was = xt_heap_own_op_set(true);

        xtd_routes_more = VirtualAlloc(NULL,
                                       sizeof(XtdRoute) << XTD_ROUTE2_BITS,
                                       MEM_RESERVE | MEM_COMMIT,
                                       PAGE_READWRITE);
        xt_heap_own_op_set(was);
        qatomic_store_release(&xtd_routes2, xtd_routes_more != NULL);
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
        r = route_probe(xtd_routes_more, XTD_ROUTE2_BITS, pc, false);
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
        r = route_probe(xtd_routes_more, XTD_ROUTE2_BITS, pc, true);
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

/* The image UI came with, *U which of its units it is, or NULL. */
static const XtdImage *unit_image(const XtdUnitInfo *ui, uint32_t *u)
{
    const XtdImage *m = ui->image ? &xtd_images[ui->image - 1] : NULL;

    *u = m ? ui - xtd_units - m->first : 0;
    return m;
}

/*
 * The next of the RIPs that routes may lead into UI from, its entry's not
 * always the first: false after the last.  *K is 0 at first.
 */
static bool unit_next_pc(const XtdUnitInfo *ui, uint32_t *k, vaddr *pc)
{
    uint32_t u;
    const XtdImage *m = unit_image(ui, &u);

    if (m) {
        const ImgEnt *e = imgfile_next(&m->f, u, k);

        *pc = e ? m->base + e->rva : 0;
        return e;
    }
    if (*k == ui->npcs) {
        return false;
    }
    *pc = xtd_pcs[ui->pcs + (*k)++];
    return true;
}

/* The RIP UI was made for. */
static vaddr unit_pc(const XtdUnitInfo *ui)
{
    uint32_t u;
    const XtdImage *m = unit_image(ui, &u);

    return m ? m->base + m->f.unit[u].rva : xtd_pcs[ui->pcs];
}

/*
 * Empty the entries that lead into UI: {0, the miss path}.  An entry is
 * set only for a RIP whose route leads into a unit, and every such RIP is
 * in that unit's list (its entry, landings and joins).
 */
static void lut_clear_unit(const XtdUnitInfo *ui)
{
    uint32_t k = 0;
    vaddr pc;

    /* The routes into UI changed first: wait out the refills (lut_refill). */
    smp_mb();
    for (unsigned i = 0; i < XTD_REFILL_SLOTS; i++) {
        while (qatomic_load_acquire(&xtd_refilling[i].n)) {
            cpu_relax();
        }
    }
    while (unit_next_pc(ui, &k, &pc)) {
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
/* Hashes of the pages written, each with its bytes; 0 free. */
static uint64_t xtd_corpus_pages[XTD_CORPUS_PAGES];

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

/* PAGE's bytes, once for each contents it has. */
static void corpus_page(vaddr page, const uint8_t *bytes)
{
    uint64_t key = tcg_cache_hash64(page, bytes, TARGET_PAGE_SIZE) | 1;

    for (unsigned i = 0; i < XTD_CORPUS_PAGES; i++) {
        uint64_t *e = &xtd_corpus_pages[((key >> 1) + i) &
                                        (XTD_CORPUS_PAGES - 1)];

        if (*e == key) {
            return;
        }
        if (!*e) {
            *e = key;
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
 * change it, or tracked.  Not one with a breakpoint, which TCG looks for.
 */
static bool page_eligible(vaddr page)
{
    int f;

    if (page > guest_addr_max || xt_is_ec_code(page) ||
        tcg_breakpoint_page(page)) {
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
           !tcg_breakpoint_page(page) &&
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
#define XTD_CK_BITS     14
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
    uint64_t *s, v;

    /* The flags last: a page without any is looked up under the mmap lock. */
    if (!tcg_direct_checked || page > guest_addr_max || xt_is_ec_code(page) ||
        tcg_breakpoint_page(page) ||
        (page_get_flags(page) & (PAGE_VALID | PAGE_EXEC | PAGE_READ)) !=
        (PAGE_VALID | PAGE_EXEC | PAGE_READ)) {
        return false;
    }
    s = ck_slot(page);
    v = qatomic_read(s);
    if ((v & TARGET_PAGE_MASK) != page || !(v & 3)) {
        bool yes = tcg_direct_checked == TCG_DIRECT_CHECKED_ALL ||
                   xt_page_image(page);

        v = page | (yes ? XTD_CK_YES : XTD_CK_NO);
        qatomic_set(s, v);
    }
    return (v & 3) == XTD_CK_YES;
}

/*
 * When code on a page_checkable page is to have a checked unit.  They are
 * short, a branch or a store long, and a program may hold hundreds of
 * megabytes of such code that it runs once, as copy protection does while it
 * starts; its units would fill the tables, and leave the rest of the program
 * without.  So a RIP is TCG's until it has been asked for xtd_ck_hot_min
 * times, and checked units take a quarter of the table at most.  The counts
 * are by hash, one RIP a slot: another's ask starts the slot again, so code
 * that runs once doesn't add up.
 */
#define XTD_CK_HOT_BITS 16
static uint32_t xtd_ck_hot[1 << XTD_CK_HOT_BITS];   /* tag << 8 | asks */

/*
 * Code on PAGE is hot: if the page is an image's and can be tracked, its
 * translations, which check their code, go, and unchecked units take their
 * place.  Under the mmap lock.
 */
static void page_hot(vaddr page)
{
    /* page_checkable() is for pages that aren't eligible. */
    if (tcg_smc_track && !page_eligible(page) && page_checkable(page) &&
        xt_page_image(page) && xt_track_ask(page)) {
        xt_invalidate(page, TARGET_PAGE_SIZE);
        if (page_admit(page)) {
            /* unit_due needn't count asks for the page's other code. */
            qatomic_set(ck_slot(page), 0);
        }
    }
}

void xt_direct_page_hot(vaddr page)
{
    if (tcg_direct && tcg_direct_checked && !page_eligible(page)) {
        WITH_MMAP_LOCK_GUARD() {
            page_hot(page);
        }
    }
}

/* An ask for RIP: true each xtd_ck_hot_min-th time. */
static bool checked_ask(vaddr rip)
{
    uint64_t hash = rip * 0x9e3779b97f4a7c15ull;
    uint32_t *n = &xtd_ck_hot[hash >> (64 - XTD_CK_HOT_BITS)];
    uint32_t tag = (uint32_t)(hash >> 16) & ~0xffu, v = qatomic_read(n);
    bool due;

    v = (v & ~0xffu) == tag ? v + 1 : tag | 1;
    due = (v & 0xff) >= xtd_ck_hot_min;
    qatomic_set(n, due ? tag : v);
    return due;
}

/*
 * Whether RIP, on PAGE and without a route yet, may have a unit now.  Most
 * asks are for cold code on a page known to be checkable: told without the
 * mmap lock, which page_get_flags may take.  Its flags are looked at again
 * when an ask is due, in case it has become eligible.
 */
static bool unit_due(vaddr rip, vaddr page)
{
    uint64_t v = qatomic_read(ck_slot(page));
    bool known = (v & TARGET_PAGE_MASK) == page && (v & 3) == XTD_CK_YES;

    if (known && !checked_ask(rip)) {
        return false;
    }
    if (page_eligible(page)) {
        return true;
    }
    if (page_checkable(page)) {
        if (qatomic_read(&xtd_stats.checked) < xtd_ck_max &&
            (known || checked_ask(rip))) {
            return true;
        }
        /* An image's page is tracked only once hot (page_hot). */
        return tcg_direct_checked == TCG_DIRECT_CHECKED_ALL &&
               page_trackable(page);
    }
    return page_trackable(page);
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
    XtdProbe at = probe_init(pc, XTD_JOIN_BITS, XTD_JOIN_AREA);

    for (unsigned i = 0; i < XTD_PROBES; i++) {
        XtdJoin *j = &xtd_joins[probe_at(&at, i)];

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
    XtdProbe at = probe_init(pc, XTD_JOIN_BITS, XTD_JOIN_AREA);

    if (xtd_njoins < (1u << XTD_JOIN_BITS) / 4 * 3) {
        for (unsigned i = 0; i < XTD_PROBES; i++) {
            XtdJoin *j = &xtd_joins[probe_at(&at, i)];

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

/* The image with units that covers PC, or NULL (the mmap lock held). */
static XtdImage *image_at(vaddr pc)
{
    static XtdImage *last;

    if (last && last->live && pc >= last->base && pc < last->end) {
        return last;
    }
    for (unsigned i = 0; i < xtd_nimages; i++) {
        XtdImage *m = &xtd_images[i];

        if (m->live && pc >= m->base && pc < m->end) {
            last = m;
            return m;
        }
    }
    return NULL;
}

static void image_chunks(XtdImage *m, uint32_t k, uint32_t n);

/* Whether M's chunk with WORD is there, brought in if it isn't and BRING. */
static bool image_there(XtdImage *m, uint32_t word, bool bring)
{
    uint32_t k = word >> IMGFILE_CHUNK_BITS;

    if (!m->there[k] && bring) {
        image_chunks(m, k, 1);
    }
    return m->there[k];
}

/*
 * The valid unit built under HFLAGS that can be entered at PC, its *WORD, or
 * NULL: one with a join there, or an image's (the mmap lock held).
 */
static XtdUnitInfo *enter_at(vaddr pc, uint32_t hflags, bool bring,
                             uint32_t *word)
{
    XtdJoin *j = join_find(pc, hflags);
    XtdImage *m;
    const ImgEnt *e;
    int u;

    if (j) {
        *word = j->word;
        return &xtd_units[j->unit];
    }
    m = image_at(pc);
    e = m && m->hflags == hflags ? imgfile_ent(&m->f, pc - m->base) : NULL;
    u = e ? imgfile_unit(&m->f, e->word) : -1;
    if (u < 0 || xtd_units[m->first + u].retired ||
        !image_there(m, e->word, bring) || xtd_units[m->first + u].retired) {
        return NULL;
    }
    *word = e->word - m->f.unit[u].word;
    return &xtd_units[m->first + u];
}

/* Whether UI has an instruction at PC. */
static bool unit_holds(const XtdUnitInfo *ui, vaddr pc)
{
    const uint16_t *v = xtd_ins + ui->ins;
    unsigned a = 0, b = ui->nins;
    const XtdImage *m;
    uint32_t u;

    if (pc < ui->lo || pc >= ui->hi) {
        return false;
    }
    m = unit_image(ui, &u);
    if (m) {
        return imgfile_holds(&m->f, u, pc - m->base);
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
    uint32_t word;
    XtdUnitInfo *ui = enter_at(pc, xtd_build_hflags, true, &word);

    if (ui) {
        *holds = unit_holds(ui, entry);
    }
    return ui != NULL;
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

/*
 * The exits to RIP in its image's file pointed at HOST, in unit V, those
 * that have no record of their own yet.  From then on they do.
 */
static void link_exits(vaddr rip, uintptr_t host, const XtdUnitInfo *v,
                       XtdSync *y)
{
    XtdImage *m = image_at(rip);
    const ImgExit *x;
    uint32_t n;

    if (!m || !same_seg(m->code, host)) {
        return;
    }
    x = imgfile_exits(&m->f, rip - m->base, &n);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t k = x + i - m->f.exit, site = x[i].site;
        int u = imgfile_unit(&m->f, site);

        if (!image_there(m, site, false)) {
            m->late[site >> IMGFILE_CHUNK_BITS] = true;
            continue;
        }
        if (u < 0 || imgfile_unit(&m->f, site + 1) != u ||
            xtd_units[m->first + u].retired || test_bit(k, m->moved) ||
            !link_add(m->code + site, m->first + u, rip, v - xtd_units)) {
            continue;
        }
        set_bit(k, m->moved);
        link_point(y, m->code + site, host);
        xtd_stats.links_published++;
    }
}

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
    link_exits(rip, host, v, y);
}

/*
 * R, the route of RIP, which has none, led into the valid unit that can be
 * entered there, if there is one: its code, or 0.
 */
static uintptr_t route_enter(XtdRoute *r, vaddr rip, uint32_t hflags,
                             bool bring, XtdSync *y)
{
    uint32_t word;
    XtdUnitInfo *ui = enter_at(rip, hflags, bring, &word);
    uintptr_t host;

    r = ui && !r ? route_find(rip, true) : r;
    if (!ui || !r) {
        return 0;
    }
    host = ui->start + 4 * (uintptr_t)word;
    qatomic_store_release(&r->host, host);
    lut_set(rip, host);
    xtd_stats.join_entries++;
    if (xtd_link) {
        link_pending(rip, host, y);
    }
    return host;
}

static uintptr_t link_host(vaddr rip, uint32_t hflags, XtdSync *y)
{
    XtdRoute *r = route_find(rip, false);
    uintptr_t host = r ? qatomic_read(&r->host) : 0;

    return host > XTD_TCG ? host : host ? 0
           : route_enter(r, rip, hflags, false, y);
}

/*
 * UI's incoming links back to the dispatcher, pending again: for one that
 * came with an image, those in the file too, which then have records.  It
 * is retired next, so this is once.
 */
static void unlink_unit(XtdUnitInfo *ui, XtdSync *y)
{
    uint32_t u, n;
    const XtdImage *m = unit_image(ui, &u);
    const ImgLink *l = m ? imgfile_links(&m->f, m->f.unit[u].word,
                                         m->f.unit[u].words, &n) : NULL;

    for (uint32_t i = 0; l && i < n; i++) {
        uint32_t site = l[i].site;
        int o = imgfile_unit(&m->f, site);

        /* A chunk to come finds it retired. */
        if (o < 0 || imgfile_unit(&m->f, site + 1) != o ||
            !m->there[site >> IMGFILE_CHUNK_BITS]) {
            continue;
        }
        link_point(y, m->code + site, (uintptr_t)(m->code + site + 1));
        if (!xtd_units[m->first + o].retired) {
            link_add(m->code + site, m->first + o,
                     m->base + m->f.ent[l[i].ent].rva, XTD_UNLINKED);
        }
        xtd_stats.unlinks++;
    }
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

/* Whether code under HFLAGS is 32-bit. */
static bool hflags_c32(uint32_t hflags)
{
    return (hflags & HF_CS32_MASK) && !(hflags & HF_CS64_MASK);
}

/*
 * A view of the unit just built for PC under HFLAGS (B), from GUEST, the
 * bytes at B->lo.
 */
static void view_built(XtdUnitView *v, const XtdBuild *b, vaddr pc,
                       uint32_t hflags, const uint8_t *guest)
{
    static int32_t *i32;
    static uint64_t *u64;
    static uint8_t *u8;
    static size_t n32, n64, n8;
    int nmov, pool, nhost;
    const int *mov = xtd_build_moving(&nmov, &pool);
    const int *hosts = xtd_build_host(&nhost);
    size_t need32 = b->nlink + 4 * b->nrec + b->nland + b->njoin + nmov +
                    nhost + b->nfield + 2 * b->nhalf;
    size_t need64 = b->nlink + b->insns + b->nland + b->njoin;
    size_t need8 = 16 * (size_t)b->insns + b->nrec;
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
    v->moves = xtd_build_reloc;
    v->c32 = hflags_c32(hflags);
    v->x87 = b->x87;
    v->words = b->words;
    v->insns = b->insns;
    v->nrec = b->nrec;
    v->nland = b->nland;
    v->njoin = b->njoin;
    v->nlink = b->nlink;
    v->nstop_unit = b->nstop_unit;
    v->nkept = b->nkept;
    v->code = xtd_build_code(&v->disp_at, &v->ndisp, &v->flt_at, &v->nflt);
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
    v->bytes = w8;
    v->nfield = b->nfield;
    v->field_at = w32;
    for (int k = 0; k < b->insns; k++) {
        int at[2];

        for (int i = 0, n = xtd_build_fields(k, at); i < n; i++) {
            *w32++ = w8 - v->bytes + at[i];
        }
        memcpy(w8, guest + (v->insn[k] - b->lo), v->insn_len[k]);
        w8 += v->insn_len[k];
    }
    v->nbytes = w8 - v->bytes;
    v->rec_at = w32;
    v->rec_insn = w32 + b->nrec;
    v->stub_rec = w32 + 2 * b->nrec;
    v->stub_word = w32 + 3 * b->nrec;
    v->rec_live = w8;
    v->nstub = 0;
    for (int k = 0; k < b->nrec; k++) {
        int at, stub, insn;

        xtd_build_record(k, &at, &stub, &insn, w8++);
        w32[k] = at;
        w32[b->nrec + k] = insn;
        if (stub >= 0) {
            w32[2 * b->nrec + v->nstub] = k;
            w32[3 * b->nrec + v->nstub++] = stub;
        }
    }
    w32 += 4 * b->nrec;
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
    w32 += nhost;
    v->nhalf = b->nhalf;
    v->half_at = w32;
    v->half_field = w32 + b->nhalf;
    for (int k = 0; k < b->nhalf; k++) {
        int word, field;

        xtd_build_half(k, &word, &field);
        w32[k] = word;
        w32[b->nhalf + k] = field;
    }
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
    for (int k = 0; k < v->nhost; k++) {
        unitrec_lit_add(dst + v->host_at[k], v->host_base);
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

/* Unit I, UI, in unit_at's index: after those before it. */
static void grain_add(const XtdUnitInfo *ui, uint32_t i)
{
    for (size_t g = (ui->start - (uintptr_t)xtd_code) >> XTD_GRAIN_SHIFT;
         g <= (ui->end - 1 - (uintptr_t)xtd_code) >> XTD_GRAIN_SHIFT; g++) {
        if (!xtd_grain[g]) {
            qatomic_set(&xtd_grain[g], i + 1);
        }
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
                 PAGE_READWRITE) ||
        !grow_to(&xtd_ins_grow, xtd_ins,
                 (xtd_nins + v->insns) * sizeof(*xtd_ins), PAGE_READWRITE)) {
        xtd_stats.full++;
        route_tcg(r, 0, XTD_END_FULL);
        return XTD_TCG;
    }
    dst = (uint32_t *)(xtd_code + at);
    if (!view_emit(dst, v)) {
        xtd_stats.full++;
        route_tcg(r, 0, XTD_END_FULL);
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
    ui->nins = v->insns;
    g_assert(v->hi - v->lo <= UINT16_MAX);
    for (int k = 0; k < v->insns; k++) {
        xtd_ins[xtd_nins + k] = v->insn[k] - v->lo;
    }
    xtd_nins += v->insns;
    ui->hflags = v->hflags;
    ui->x87 = v->x87;
    ui->image = 0;
    ui->retired = false;
    ui->resident = false;
    ui->checked = xtd_build_check;
    ui->sum = xtd_build_check ? xtd_build_sum : 0;
    xtd_stats.checked += xtd_build_check;
    ui->in = 0;
    for (int k = 0; k < v->nrec; k++) {
        XtdRec *rc = &xtd_recs[xtd_nrecs + k];

        rc->at = at + 4 * v->rec_at[k];
        rc->stub = 0;
        rc->insn = v->rec_insn[k];
        rc->live = v->rec_live[k];
    }
    for (int k = 0; k < v->nstub; k++) {
        xtd_recs[xtd_nrecs + v->stub_rec[k]].stub = at + 4 * v->stub_word[k];
    }
    xtd_nrecs += v->nrec;
    if (xtd_map && b) {
        map_unit(dst, b, pc);
    }
    xtd_pcs[xtd_npcs++] = pc;
    grain_add(ui, xtd_nunits);
    pages_add(xtd_nunits, ui->lo, ui->hi);
    qatomic_store_release(&xtd_nunits, xtd_nunits + 1);

    host = (uintptr_t)dst;
    if (ui->checked) {
        qatomic_or(&xtd_route_checked[route_index(r) / 32],
                   1u << (route_index(r) % 32));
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

/* Units' lists unpacked from records take at most this. */

/*
 * The record of V (unitrec.h) into *BUF (grown as needed, *CAP its size):
 * its size.
 */
static size_t urec_pack(const XtdUnitView *v, uint8_t **buf, size_t *cap)
{
    size_t n = unitrec_bound(v);

    if (n > *cap) {
        *cap = MAX(n, 2 * *cap);
        *buf = g_realloc(*buf, *cap);
    }
    return unitrec_pack(v, own_base(), *buf);
}

bool xt_unit_unpack(const uint8_t *rec, size_t len, vaddr pc, uint32_t hflags,
                    void *room, XtdUnitView *v)
{
    return unitrec_unpack(rec, len, pc, hflags, own_base(), own_size(), room,
                          XTD_UREC_ROOM, v);
}

/*
 * Test: XTCG_DIRECT_TEST_RT=1 installs each unit built from its record,
 * not from the builder, once the unpacked unit has packed to the same
 * bytes.  2 changes a guest byte of the record first and 3 cuts its last
 * off, so that it must be refused (the unit then published from the
 * builder).
 */
static uintptr_t roundtrip(XtdRoute *r, const XtdUnitView *v)
{
    static uint8_t *a, *z;
    static size_t ca, cz;
    static void *room;
    XtdUnitView w;
    uintptr_t host;
    size_t n = urec_pack(v, &a, &ca);

    if (!room) {
        room = g_malloc(XTD_UREC_ROOM);
    }
    if (xtd_test_rt == 2) {
        a[n - 1] ^= 1;
    }
    if (!xt_unit_unpack(a, n - (xtd_test_rt == 3), v->pc, v->hflags, room,
                     &w)) {
        xtd_stats.rt_refused++;
        return 0;
    }
    if (urec_pack(&w, &z, &cz) != n || memcmp(a, z, n)) {
        xtd_stats.rt_differ++;
    }
    for (vaddr p = w.lo & TARGET_PAGE_MASK; p < w.hi; p += TARGET_PAGE_SIZE) {
        if (!page_eligible(p)) {
            xtd_stats.rt_stale++;
            return 0;
        }
    }
    if (w.nbytes != v->nbytes || memcmp(w.bytes, v->bytes, w.nbytes)) {
        xtd_stats.rt_stale++;
        return 0;
    }
    host = publish(r, &w, NULL);
    xtd_stats.rt_installed++;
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
 * A unit that may be kept is built to move (xtd_build_reloc), so that its
 * record serves wherever its page is: a unit of an image serves it at any
 * base.  In 64-bit code, entry pages from 4 GiB to 2^47 less two pages
 * only (ucache_rel), where no RIP-relative address or branch target within
 * 2 GiB of the unit wraps; any other unit's record serves at its own
 * address alone, and its key has the image's base too.  In 32-bit code,
 * units of images only: the guest's bytes hold addresses, which the loader
 * changes with the base.  Those that look like the image's own are the
 * unit's moving fields; a record moves them with it, and then compares all
 * its bytes with memory's, so that a value taken for an address wrongly, or
 * one missed, costs a miss at another base.
 *
 * With x-direct-cache=copies, units whose entry page is in no image (code
 * a program wrote and made read-only, such as a copy of an image's code)
 * are kept too if they can be relative, as TCG_CACHE_KIND_UNIT_COPY,
 * keyed by the entry's offset in its page, a hash of the whole page's
 * bytes and hflags, under one ID (xtd_copy_id): with x-cache-tidy the
 * program's own, else XTD_COPY_ID for all.  The same bytes at
 * another page give the same key and record, installed where every page
 * it covers is eligible, image or not, and its guest bytes are what
 * memory holds.
 */
#define XTD_COPY_ID 0x3159504f43445458ull       /* "XTDCOPY1" */
static uint64_t xtd_copy_id = XTD_COPY_ID;
static int xtd_uc_state;                /* 0 unknown, 1 on, 2 off */

/*
 * Whether units entered on page BASE, of image IMG (NULL: none), are kept
 * as ones that move.
 */
static bool ucache_rel(vaddr base, const TCGCacheImage *img)
{
    if (TARGET_LONG_BITS == 32) {
        return img && img->size && !(img->base & 0xffff) &&
               img->base >= 64 * KiB && img->base + img->size <= 4 * GiB;
    }
    return base >= 4 * GiB && base <= (1ull << 47) - 2 * TARGET_PAGE_SIZE;
}

static uint8_t *xtd_uc_buf, *xtd_uc_wbuf;
static size_t xtd_uc_wcap;
/* The lookup's (ucache_get's) unit, as its validator unpacked it. */
static struct {
    vaddr pc;
    void *room;
    XtdUnitView v;
} xtd_uc_hit;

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
         * The process's environment: each NAME=VALUE, its name in ASCII
         * (others aren't ours).
         */
        if (on) {
            const WCHAR *w;

            for (w = xt_env_block(); *w; w += wcslen(w) + 1) {
                char name[64];
                int i = 0;

                while (w[i] && w[i] != '=' && i < sizeof(name) - 1) {
                    name[i] = w[i] < 0x80 ? (char)w[i] : '?';
                    i++;
                }
                name[i] = 0;
                if (i && !ucache_env_ok(name)) {
                    on = false;
                }
            }
        }
        if (on) {
            xtd_uc_buf = g_malloc(sizeof(TCGStoreEnv) + TCG_CACHE_ART_MAX);
            xtd_uc_hit.room = g_malloc(XTD_UREC_ROOM);
            if (tcg_cache_tidy) {
                uint64_t main_id = xt_main_program_id();

                xtd_copy_id = tcg_cache_hash64(XTD_COPY_ID, &main_id,
                                               sizeof(main_id));
                qatomic_set(&tcg_cache_tidy_id, xtd_copy_id);
            }
        }
        xtd_uc_state = on ? 1 : 2;
    }
    return xtd_uc_state == 1;
}

/*
 * The validator of the files' unit records (tcg_cache_kind_validate): the
 * envelope's key one its kind of record may have, and the record that of
 * a consistent unit.  A lookup's, under the mmap lock: the unit is left in
 * xtd_uc_hit, unpacked where it was looked up.
 */
static int ucache_valid(const void *e)
{
    const TCGStoreEnv *env = e;
    const uint8_t *rec = (const uint8_t *)(env + 1);
    size_t len = env->len - sizeof(*env);
    bool moves = unitrec_moves(rec, len), ok;
    uint64_t t0;

    QEMU_BUILD_BUG_ON(UNITREC_RIP_TAG != XTD_RIP_TCG);
    if ((env->cflags && !(env->cflags & X86_FPKEY_ON)) ||
        env->cflags > UINT16_MAX ||
        (env->kind == TCG_CACHE_KIND_UNIT
         ? moves != !env->cs_base
         : TARGET_LONG_BITS == 32 || !moves || env->id != xtd_copy_id ||
           env->rva >= TARGET_PAGE_SIZE)) {
        return TCG_CACHE_V_KEY;
    }
    t0 = ticks_now();
    ok = xt_unit_unpack(rec, len, xtd_uc_hit.pc, env->flags, xtd_uc_hit.room,
                     &xtd_uc_hit.v) &&
         xtd_uc_hit.v.c32 == hflags_c32(env->flags);
    xtd_stats.uc_unpack_ticks += ticks_now() - t0;
    if (!ok) {
        qatomic_inc(&xtd_uc_invalid);
        return TCG_CACHE_V_EXTENT;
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

int xt_image_test;

/* The slot of IMG as it is there now, or NULL. */
static XtdImage *image_slot(const TCGCacheImage *img)
{
    for (unsigned i = xtd_nimages; i-- > 0;) {
        XtdImage *m = &xtd_images[i];

        if (m->id == img->id && m->base == img->base) {
            /* With units, once, and now none: it went, and came again. */
            return m->f.nunit && !m->live ? NULL : m;
        }
    }
    return NULL;
}

/* A field across two pages, of the image at *OPAQUE. */
static bool image_field(void *opaque, uint32_t rva, void *to)
{
    return xt_code_read(to, *(const vaddr *)opaque + rva, 4);
}

/*
 * The pages of [RVA, END) that units of M's file were made from, in *IMG as
 * it is there, each looked at once: how many of them have changed or aren't
 * eligible.
 */
static uint32_t image_pages(XtdImage *m, const TCGCacheImage *img,
                            uint32_t rva, uint32_t end)
{
    static uint8_t bytes[TARGET_PAGE_SIZE];
    uint32_t n = 0;

    for (uint32_t k = imgfile_page_from(&m->f, rva);
         k < m->f.npage && m->f.page[k].rva < end; k++) {
        vaddr page = m->base + m->f.page[k].rva;
        bool bad;

        if (m->page[k] != XTD_PAGE_UNSEEN) {
            n += m->page[k] == XTD_PAGE_CHANGED;
            continue;
        }
        /* What is known of an image's pages comes as they are first run. */
        if (!(page_get_flags(page) & PAGE_VALID)) {
            page_refresh_flags(page, MMU_INST_FETCH);
        }
        bad = !ucache_page(page, img) ||
              !xt_code_read(bytes, page, TARGET_PAGE_SIZE);
        if (!bad && !imgfile_page(&m->f, k, bytes, m->base - m->f.h.base,
                                  image_field, (void *)&m->base)) {
            bad = true;
            m->odd += xt_page_shared(page);
        }
        bad = bad || (xt_image_test & XT_IMAGE_TEST_PAGES &&
                      (m->f.page[k].rva >> TARGET_PAGE_BITS) * 0x9e3779b1u
                      >> 28 == 0);
        m->page[k] = bad ? XTD_PAGE_CHANGED : XTD_PAGE_SAME;
        xtd_is.pages++;
        xtd_is.bad += bad;
        n += bad;
    }
    return n;
}

/* Whether unit U of M is on a page that changed (if PAGES), or declined. */
static bool image_unit_bad(const XtdImage *m, uint32_t u, bool pages)
{
    uint32_t lo, hi;

    imgfile_span(&m->f, u, &lo, &hi);
    for (unsigned i = 0; i < xtd_ndeclined; i++) {
        if (xtd_declined[i] >= m->base + lo && xtd_declined[i] < m->base + hi) {
            return true;
        }
    }
    if (xt_wc_in(m->base + lo, m->base + hi) ||
        xtd_cross_noted(m->base + lo, m->base + hi) ||
        xtd_copy_refused(m->base + lo, m->base + hi)) {
        return true;
    }
    /* A page it covers without an instruction there has none here. */
    for (uint32_t k = pages ? imgfile_page_from(&m->f, lo & TARGET_PAGE_MASK)
                            : m->f.npage;
         k < m->f.npage && m->f.page[k].rva < hi; k++) {
        if (m->page[k] == XTD_PAGE_CHANGED) {
            return true;
        }
    }
    return false;
}

/* M's file is needed no more. */
static void image_close(XtdImage *m)
{
    if (m->fh) {
        m->ops->close(m->fh);
        m->fh = NULL;
    }
}

static void unit_retired(XtdUnitInfo *ui)
{
    ui->retired = true;
    if (ui->image && !--xtd_images[ui->image - 1].live) {
        image_close(&xtd_images[ui->image - 1]);
    }
}

static void code_flush(void *at, size_t size)
{
    if (qemu_icache_batch) {
        flush_idcache_range((uintptr_t)at, (uintptr_t)at, size);
    } else {
        FlushInstructionCache(GetCurrentProcess(), at, size);
    }
}

/*
 * The word SITE of M's code, a link or an exit to RIP, pointed at the code
 * RIP's route leads to, with a record of it.  If there is none, it goes on
 * to the dispatcher, with a record if PENDING.
 */
static void image_site(XtdImage *m, uint32_t site, vaddr rip, bool pending,
                       XtdSync *y)
{
    XtdRoute *r = route_find(rip, false);
    uintptr_t host = r ? qatomic_read(&r->host) : 0;
    XtdUnitInfo *v = host > XTD_TCG && same_seg(m->code, host) ? unit_at(host)
                                                              : NULL;
    int u = v || pending ? imgfile_unit(&m->f, site) : -1;

    if (u >= 0 && v &&
        link_add(m->code + site, m->first + u, rip, v - xtd_units)) {
        link_point(y, m->code + site, host);
        return;
    }
    link_point(y, m->code + site, (uintptr_t)(m->code + site + 1));
    if (u >= 0 && pending) {
        link_add(m->code + site, m->first + u, rip, XTD_UNLINKED);
    }
}

/*
 * M's N chunks from K on read to their places, their units compared with the
 * image as it is now, and their links set right: those to and from chunks
 * that are there.  Nothing led to their code before (XtdImage), so that no
 * thread is in it.
 */
static void image_chunks(XtdImage *m, uint32_t k, uint32_t n)
{
    const ImgFile *f = &m->f;
    const ImgChunk *c = &f->chunk[k], *past = c + n;
    const TCGCacheImage img = { m->id, m->base, m->end - m->base };
    const uint32_t first = c->unit, end = past->unit;
    const uint32_t word = k * IMGFILE_CHUNK;
    const uint32_t words = MIN(n * IMGFILE_CHUNK,
                               f->h.code_size / 4 - word);
    uint64_t t0 = ticks_now();
    bool ok = m->fh, damaged = false, late = false;
    uint32_t cold = past->at - c->at, nbad = 0, nlink;
    XtdSync y = { 0 };
    const ImgLink *l;

    ok = ok && m->ops->read(m->fh, (void *)(f->cold + c->at), cold,
                            f->h.cold_at + c->at) &&
         m->ops->read(m->fh, m->code + word, 4 * (size_t)words,
                      f->h.code_at + 4 * (uint64_t)word);
    for (uint32_t i = k; i < k + n; i++) {
        damaged = damaged || (ok && !imgfile_chunk(f, i, m->code));
        late |= m->late[i];
    }
    ok = ok && !damaged;
    xtd_is.tables += cold;
    xtd_is.code += 4 * (size_t)words;
    xtd_is.chunks_in += n;
    m->to_come -= n;
    if (!m->to_come) {
        image_close(m);
    }
    if (ok) {
        for (uint32_t i = k; i < k + n; i++) {
            imgfile_move(f, i, m->code, m->base - f->h.base);
        }
        /* A unit is on the page it is entered on, and at most one more. */
        nbad = image_pages(m, &img, f->unit[first].rva & TARGET_PAGE_MASK,
                           (f->unit[end - 1].rva & TARGET_PAGE_MASK) +
                           2 * TARGET_PAGE_SIZE);
        /* With all there, and all valid, they are as they should be. */
        for (uint32_t i = c->site;
             i < past->site && (n < f->nchunk || m->live != f->nunit); i++) {
            const ImgEnt *e;

            l = &f->link[f->site[i]];
            e = &f->ent[l->ent];
            if (l->site - word >= words ||
                (l->site + 1) % IMGFILE_CHUNK == 0) {
                continue;
            }
            if (m->live != f->nunit) {
                int u = imgfile_unit(f, e->word);

                if (u >= 0 && xtd_units[m->first + u].retired) {
                    image_site(m, l->site, m->base + e->rva, true, &y);
                    continue;
                }
            }
            if (e->word - word >= words &&
                !m->there[e->word >> IMGFILE_CHUNK_BITS]) {
                link_point(&y, m->code + l->site,
                           (uintptr_t)(m->code + l->site + 1));
            }
        }
        memset(m->there + k, true, n);
    }
    for (uint32_t u = first; u < end && (!ok || nbad || xtd_ndeclined ||
                                         xt_wc_any() ||
                                         xtd_cross_noted(0, -1) ||
                                         xtd_copy_refused(0, -1)); u++) {
        XtdUnitInfo *ui = &xtd_units[m->first + u];

        if (!ui->retired && (!ok || image_unit_bad(m, u, nbad))) {
            unlink_unit(ui, &y);
            unit_retired(ui);
            xtd_is.gone++;
        }
    }
    if (ok) {
        for (uint32_t i = c->out; late && i < past->out; i++) {
            const ImgExit *x = &f->exit[f->out[i]];
            vaddr rip = m->base + x->rva;
            XtdRoute *r = route_find(rip, false);

            if (r && qatomic_read(&r->host) > XTD_TCG &&
                x->site - word < words && (x->site + 1) % IMGFILE_CHUNK) {
                uint32_t had = xtd_nlinks;

                image_site(m, x->site, rip, false, &y);
                if (xtd_nlinks != had) {
                    set_bit(f->out[i], m->moved);
                }
            }
        }
        code_flush(m->code + word, 4 * (size_t)words);
        /* The code is there to be run: the links into it from the others. */
        l = imgfile_links(f, word, words, &nlink);
        for (uint32_t i = 0, u = first; n < f->nchunk && i < nlink; i++) {
            uint32_t to = f->ent[l[i].ent].word, site = l[i].site;

            while (u + 1 < end && f->unit[u + 1].word <= to) {
                u++;
            }
            if (site - word >= words &&
                m->there[site >> IMGFILE_CHUNK_BITS] &&
                !xtd_units[m->first + u].retired) {
                link_point(&y, m->code + site, (uintptr_t)(m->code + to));
            }
        }
    }
    link_sync(&y, true);
    if (!m->told && (damaged || m->odd > f->npage / 8)) {
        /*
         * Damaged, or it has the image's own bytes otherwise: what was taken
         * for an address there may not be.
         */
        m->told = true;
        m->ask = UINT32_MAX;
        xtd_is.damaged++;
        xt_image_ask(&img, m->hflags, XT_IMAGE_DAMAGED);
    }
    xtd_is.chunk_ticks += ticks_now() - t0;
}

/*
 * IMG's file FH, of SIZE bytes, brought in for M: its tables read, and its
 * units given their places.  Then FH is M's; else false, and M->ask 0 if the
 * file is damaged.
 */
static bool image_load(XtdImage *m, const TCGCacheImage *img,
                       const TCGStoreOps *ops, void *fh, uint64_t size)
{
    const size_t lead = IMGFILE_LEAD;
    uint32_t n = xtd_nunits;
    size_t need, at, room;
    uint8_t *to, *tab;
    ImgHdr h;

    QEMU_BUILD_BUG_ON(IMGFILE_LEAD != XTD_DISP_SIZE);
    if (size < sizeof(h) || !ops->read(fh, &h, sizeof(h), 0) ||
        !imgfile_head(&h, size, tcg_cache_fingerprint, img->id)) {
        m->ask = 0;
        return false;
    }
    if (h.hflags != m->hflags || h.image_size > img->size ||
        xtd_out - (uintptr_t)xtd_code != IMGFILE_OUT) {
        /* One with more units may take its place. */
        m->ask = XTD_IMAGE_ASK;
        return false;
    }
    /* The chunks' own tables after the others: memory once they come. */
    room = ROUND_UP((size_t)h.tab_size, 64);
    tab = VirtualAlloc(NULL, room + h.cold_size, MEM_RESERVE | MEM_COMMIT,
                       PAGE_READWRITE);
    if (!tab) {
        return false;
    }
    if (!ops->read(fh, tab, h.tab_size, h.tab_at) ||
        !imgfile_tables(&m->f, &h, tab, tab + room)) {
        m->ask = 0;
        goto fail;
    }
    if (m->f.nunit > xtd_units_max - n ||
        !grow_to(&xtd_units_grow, xtd_units,
                 (n + m->f.nunit) * sizeof(*xtd_units), PAGE_READWRITE)) {
        goto fail;
    }
    need = lead + ROUND_UP(h.code_size, 16);
    at = code_place(need);
    if (!at) {
        goto fail;
    }
    to = xtd_code + at;
    m->code = (uint32_t *)(to + lead);
    /* From here it is taken. */
    memcpy(to, xtd_code, lead);
    code_flush(to, lead);
    xtd_is.moved += m->base != h.base;
    qatomic_store_release(&xtd_code_used, at + need);
    if (xtd_code_used >= xtd_pf_code_next) {
        prefault_code();
    }
    m->ops = ops;
    m->fh = fh;
    m->first = n;
    m->to_come = m->f.nchunk;
    m->moved = bitmap_new(m->f.nexit + 1);
    m->page = g_malloc0(m->f.npage);
    for (uint32_t u = 0; u < m->f.nunit; u++) {
        const ImgUnit *v = &m->f.unit[u];
        XtdUnitInfo *ui = &xtd_units[n + u];
        uint32_t lo, hi;

        imgfile_span(&m->f, u, &lo, &hi);
        *ui = (XtdUnitInfo) {
            .start = (uintptr_t)(m->code + v->word),
            .end = (uintptr_t)(m->code + v->word + v->words),
            .lo = m->base + lo, .hi = m->base + hi, .hflags = m->hflags,
            .image = m - xtd_images + 1,
        };
        grain_add(ui, n + u);
        pages_add(n + u, ui->lo, ui->hi);
    }
    m->live = m->f.nunit;
    qatomic_store_release(&xtd_nunits, n + m->f.nunit);
    m->ask = h.left + MAX(XTD_IMAGE_ASK, m->f.nunit / 16);
    xtd_is.units += m->f.nunit;
    xtd_is.chunks += m->f.nchunk;
    xtd_is.tables += h.tab_size;
    if (m->f.nchunk <= XTD_IMAGE_WHOLE &&
        !(xt_image_test & XT_IMAGE_TEST_CHUNKS)) {
        image_chunks(m, 0, m->f.nchunk);
    }
    return true;

fail:
    VirtualFree(tab, 0, MEM_RELEASE);
    m->f = (ImgFile) { 0 };
    return false;
}

/*
 * IMG is looked up in for the first time since it is there: its file, if it
 * has one, brought in, and true if it was.
 */
static bool image_meet(const TCGCacheImage *img, uint32_t hflags)
{
    XtdImage *m = image_slot(img);
    uint64_t t0 = ticks_now(), size;
    unsigned tries = 0;
    bool there, bad;
    TCGStoreDir d;
    void *fh;

    if (m || xtd_nimages == XTD_IMAGES) {
        return false;
    }
    for (unsigned i = 0; i < xtd_nimages; i++) {
        tries += xtd_images[i].id == img->id && xtd_images[i].f.nunit;
    }
    m = &xtd_images[xtd_nimages++];
    m->id = img->id;
    m->base = img->base;
    m->end = img->base + img->size;
    m->hflags = hflags;
    m->ask = UINT32_MAX;
    if (tries == XTD_IMAGE_TRIES || !tcg_cache_files_dir(img->id, &d)) {
        /* No store yet: nothing to make a file from. */
        return false;
    }
    fh = d.ops->open(d.dir, XT_IMAGE_FILE, false, &size, &bad);
    there = fh && image_load(m, img, d.ops, fh, size);
    if (!fh) {
        m->ask = XTD_IMAGE_ASK;
    } else if (!there) {
        d.ops->close(fh);
    }
    d.ops->dir_close(d.dir);
    if (xt_image_test & XT_IMAGE_TEST_SOON && m->ask != UINT32_MAX) {
        m->ask = MIN(m->ask, 1);
    }
    if (!m->ask) {
        xtd_is.damaged++;
        m->ask = UINT32_MAX;
        xt_image_ask(img, hflags, XT_IMAGE_DAMAGED);
    }
    xtd_is.n += there;
    xtd_is.ticks += ticks_now() - t0;
    return there;
}

/*
 * V, of IMG, was installed by itself from the cache's files: a file made now
 * would have it too, if it is of a kind they have.
 */
static void image_single(const TCGCacheImage *img, const XtdUnitView *v)
{
    XtdImage *m = image_slot(img);

    if (!m || m->ask == UINT32_MAX || v->x87 || v->nhost || !v->moves ||
        v->hflags != m->hflags || imgfile_ent(&m->f, v->pc - m->base) ||
        !xt_page_shared(v->pc & TARGET_PAGE_MASK)) {
        return;
    }
    if (++m->single >= m->ask) {
        m->ask = UINT32_MAX;
        xtd_is.asked += xt_image_ask(img, m->hflags, m->f.nunit);
    }
}

typedef struct XtdUcUse {
    XtdRoute *r;
    const TCGCacheImage *img;   /* the entry's image; NULL: none */
    uint32_t x87;               /* the key's (XtdBuild) */
    uintptr_t host;
    uint64_t t_use;
} XtdUcUse;

/*
 * A validated candidate (tcg_cache_files_select), unpacked in xtd_uc_hit:
 * installed if it applies.
 */
static bool ucache_use(const TCGStoreEnv *env, void *opaque)
{
    XtdUcUse *u = opaque;
    const XtdUnitView *v = &xtd_uc_hit.v;
    const uint8_t *bytes = v->bytes;
    vaddr base = v->pc & TARGET_PAGE_MASK;
    uint64_t t0 = ticks_now();
    bool stale = v->lo < base || v->hi > base + 2 * TARGET_PAGE_SIZE;
    int64_t d = 0;
    vaddr pc;
    size_t n;

    if (xtd_test_uc == 1) {
        *(uint8_t *)bytes ^= 1;
    }
    for (vaddr p = base; !stale && p < v->hi; p += TARGET_PAGE_SIZE) {
        stale = !(u->img ? ucache_page(p, u->img) : page_eligible(p));
    }
    if (stale) {
        xtd_stats.uc_stale_pages++;
        u->t_use += ticks_now() - t0;
        return false;
    }
    for (unsigned i = 0; i < xtd_ndeclined; i++) {
        if (xtd_declined[i] >= v->lo && xtd_declined[i] < v->hi) {
            xtd_stats.uc_declined++;
            u->t_use += ticks_now() - t0;
            return false;
        }
    }
    if (xt_wc_in(v->lo, v->hi) || xtd_cross_noted(v->lo, v->hi) ||
        xtd_copy_refused(v->lo, v->hi)) {
        /* Kept by a process that hadn't found what its store writes to. */
        xtd_stats.uc_declined++;
        u->t_use += ticks_now() - t0;
        return false;
    }
    for (int k = 0; !d && (n = unitrec_run(v, &k, &pc)); bytes += n) {
        d = tcg_cache_gcmp(bytes, (const void *)(uintptr_t)pc, n);
    }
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
    xtd_uc_hit.v.x87 = u->x87;
    u->host = publish(u->r, v, NULL);
    if (tcg_direct_image && u->img && u->host != XTD_TCG) {
        image_single(u->img, v);
    }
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

/*
 * Route R's unit for PC, HFLAGS and the x87 state X87 (xtd_x87_key) from the
 * files, or 0: one that is for any, else for that.
 */
static uintptr_t ucache_get(XtdRoute *r, vaddr pc, uint32_t hflags,
                            uint32_t x87)
{
    static uint8_t page[TARGET_PAGE_SIZE];
    TCGCacheImage img;
    XtdUcUse u = { .r = r, .img = &img };
    uint64_t t0 = ticks_now();
    uint32_t kind = TCG_CACHE_KIND_UNIT;
    uint64_t id, rva, cs_base;

    xtd_stats.uc_lookups++;
    if (xtd_test_miss &&
        ((pc ^ (uint64_t)xtd_test_miss << 32) * 0x9e3779b97f4a7c15ull) >> 63) {
        xtd_stats.uc_test_misses++;
        return 0;
    }
    if (tcg_cache_host->page_image(pc & TARGET_PAGE_MASK, &img)) {
        id = img.id;
        rva = pc - img.base;
        cs_base = ucache_rel(pc & TARGET_PAGE_MASK, &img) ? 0 : img.base;
        if (tcg_direct_image && !cs_base && image_meet(&img, hflags)) {
            XtdSync y = { 0 };

            u.host = route_enter(r, pc, hflags, true, &y);
            link_sync(&y, true);
            if (u.host) {
                return u.host;
            }
        }
    } else if (tcg_direct_cache == TCG_DIRECT_CACHE_COPIES) {
        xtd_stats.uc_copy_lookups++;
        if (!ucache_rel(pc & TARGET_PAGE_MASK, NULL)) {
            xtd_stats.uc_copy_far++;
            return 0;
        }
        if (!xt_code_read(page, pc & TARGET_PAGE_MASK, TARGET_PAGE_SIZE)) {
            xtd_stats.uc_copy_unread++;
            return 0;
        }
        kind = TCG_CACHE_KIND_UNIT_COPY;
        id = xtd_copy_id;
        rva = pc & ~TARGET_PAGE_MASK;
        cs_base = ucache_copy_hash(page);
        u.img = NULL;
    } else {
        xtd_stats.uc_noimage++;
        return 0;
    }
    xtd_uc_hit.pc = pc;
    do {
        if (!tcg_cache_files_select(kind, id, rva, hflags, cs_base, u.x87,
                                    xtd_uc_buf,
                                    sizeof(TCGStoreEnv) + TCG_CACHE_ART_MAX,
                                    ucache_use, &u, xtd_stats.uc_rejects)) {
            xtd_stats.uc_nosnap++;
            tcg_cache_files_missed(id);
            return 0;
        }
    } while (!u.host && u.x87 != x87 && (u.x87 = x87));
    if (!image_at(pc)) {
        prefault_image(id);
    }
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
    tcg_cache_files_missed(id);
    xtd_stats.uc_miss_ticks += ticks_now() - t0;
    return 0;
}

/*
 * A unit just built (V, the bytes of its entry's page at PAGE) kept in the
 * files, if it can be: as one of IMG, which it was built in (NULL: none).
 */
static void ucache_put(const XtdUnitView *v, const uint8_t *page,
                       const TCGCacheImage *img)
{
    uint64_t t0 = ticks_now();
    uint64_t base = img ? img->base : 0;
    TCGStoreEnv key;
    bool copy = false;
    size_t n;

    if (img) {
        for (vaddr p = v->lo & TARGET_PAGE_MASK; p < v->hi;
             p += TARGET_PAGE_SIZE) {
            if (!ucache_page(p, img)) {
                xtd_stats.uc_put_image++;
                return;
            }
        }
    } else if (v->moves && tcg_direct_cache == TCG_DIRECT_CACHE_COPIES) {
        for (vaddr p = v->lo & TARGET_PAGE_MASK; p < v->hi;
             p += TARGET_PAGE_SIZE) {
            /* Stores may be plain by where they are: no other copy's are. */
            if (!page_eligible(p) || xt_volmeta_followed(p)) {
                xtd_stats.uc_put_image++;
                return;
            }
        }
        copy = true;
    } else {
        return;
    }
    n = urec_pack(v, &xtd_uc_wbuf, &xtd_uc_wcap);
    if (n > TCG_CACHE_ART_MAX || unitrec_room(v) > XTD_UREC_ROOM) {
        xtd_stats.uc_put_big++;
        return;
    }
    if (copy) {
        key = (TCGStoreEnv){
            .kind = TCG_CACHE_KIND_UNIT_COPY, .id = xtd_copy_id,
            .rva = v->pc & ~TARGET_PAGE_MASK, .cs_base = ucache_copy_hash(page),
            .flags = v->hflags, .cflags = v->x87,
        };
        xtd_stats.uc_copy_put++;
        xtd_stats.uc_copy_put_bytes += n;
    } else {
        if (xtd_test_uc == 2) {
            base += 0x10000;
        }
        key = (TCGStoreEnv){
            .kind = TCG_CACHE_KIND_UNIT, .id = img->id,
            .rva = v->pc - base,
            .cs_base = v->moves ? 0 : base, .flags = v->hflags,
            .cflags = v->x87,
        };
    }
    tcg_cache_sink_put(&key, xtd_uc_wbuf, n, get_clock());
    xtd_stats.uc_put++;
    xtd_stats.uc_put_bytes += n;
    xtd_stats.uc_put_ticks += ticks_now() - t0;
}

/*
 * The shifted-build test (XTCG_DIRECT_TEST_RELOC): the unit at PC built
 * again as if BYTES (guest BASE .. BASE + SIZE) were elsewhere, its record
 * into xtd_reloc_buf (xtd_reloc_n bytes, 0 if not built), for build_unit to
 * compare with its own.  In 64-bit code, XTD_RELOC_D and some pages on (or
 * back).  In 32-bit code, with its image at another base, which varies over
 * the 4 GiB, and its moving fields changed as the loader would.
 */
#define XTD_RELOC_D 0x123456000ull
static uint8_t *xtd_reloc_buf;
static size_t xtd_reloc_cap, xtd_reloc_n;
static vaddr xtd_reloc_d;

static bool join_query_shifted(vaddr pc, vaddr entry, bool *holds)
{
    return join_query(pc - xtd_reloc_d, entry - xtd_reloc_d, holds);
}

/* The unit built with everything D on, *B and *V: whether it was. */
static bool reloc_build_at(CPUX86State *env, uint32_t hflags, vaddr pc,
                           const uint8_t *bytes, vaddr base, size_t size,
                           const vaddr *excl, unsigned nexcl, vaddr d,
                           XtdUnitView *v)
{
    vaddr ex[64];
    XtdBuild b;

    for (unsigned i = 0; i < nexcl; i++) {
        ex[i] = excl[i] + d;
    }
    xtd_reloc_d = d;
    if (!xtd_build(env, hflags, pc + d, bytes, base + d, size, ex, nexcl,
                   join_query_shifted, &b)) {
        return false;
    }
    view_built(v, &b, pc + d, hflags, bytes + (b.lo - (base + d)));
    return true;
}

static void reloc_build(CPUX86State *env, uint32_t hflags, vaddr pc,
                        const uint8_t *bytes, vaddr base, size_t size,
                        const vaddr *excl, unsigned nexcl)
{
    vaddr d = XTD_RELOC_D +
              (xtd_stats.reloc_tested * 0x9e3779b1u % 4096) * TARGET_PAGE_SIZE;
    XtdUnitView v;

    if (!ucache_rel(base + d, NULL)) {
        d = -d;
    }
    xtd_reloc_n = 0;
    if (ucache_rel(base + d, NULL) &&
        reloc_build_at(env, hflags, pc, bytes, base, size, excl, nexcl, d,
                       &v)) {
        xtd_reloc_n = urec_pack(&v, &xtd_reloc_buf, &xtd_reloc_cap);
    }
}

static void reloc_build32(CPUX86State *env, uint32_t hflags, vaddr pc,
                          const uint8_t *bytes, vaddr base, size_t size,
                          const vaddr *excl, unsigned nexcl)
{
    static uint8_t moved[2 * TARGET_PAGE_SIZE];
    static uint32_t seed;
    int field[2 * XTD_MAX_INSNS], nfield = 0;
    vaddr image = xtd_build_image;
    uint32_t places = (4 * GiB - 64 * KiB - xtd_build_image_size) / (64 * KiB);
    XtdUnitView v;

    xtd_reloc_n = 0;
    if (!reloc_build_at(env, hflags, pc, bytes, base, size, excl, nexcl, 0,
                        &v)) {
        return;
    }
    /* Where in BYTES its fields are. */
    for (int k = 0, at = 0; k < v.insns; at += v.insn_len[k++]) {
        while (nfield < v.nfield && v.field_at[nfield] < at + v.insn_len[k]) {
            field[nfield] = v.insn[k] - base + v.field_at[nfield] - at;
            nfield++;
        }
    }
    /*
     * Not where a constant of the unit's would be taken for an address
     * too: elsewhere then, a few times.
     */
    for (int i = 0; i < 8; i++) {
        vaddr d;

        seed = seed * 0x19660d + 0x3c6ef35f;
        xtd_build_image = 64 * KiB * (1 + (vaddr)(seed >> 8) % places);
        d = xtd_build_image - image;
        memcpy(moved, bytes, size);
        for (int k = 0; k < nfield; k++) {
            stl_le_p(moved + field[k], ldl_le_p(moved + field[k]) + d);
        }
        if (!reloc_build_at(env, hflags, pc, moved, base, size, excl, nexcl,
                            d, &v)) {
            break;
        }
        if (v.nfield == nfield) {
            xtd_reloc_n = urec_pack(&v, &xtd_reloc_buf, &xtd_reloc_cap);
            break;
        }
        xtd_stats.reloc_unplaced++;
    }
    xtd_build_image = image;
}

/*
 * Compare unit V's record (V NULL: not built) with the shifted build's; and
 * unpacked there, it is the same unit's still.  Where an address wraps in
 * one place only, the record must be refused there.
 */
static void reloc_check(vaddr pc, const XtdUnitView *v)
{
    static int printed;
    static uint8_t *a, *z;
    static size_t ca, cz;
    static void *room;
    size_t n = 0, at = 0;
    XtdUnitView w;

    xtd_stats.reloc_tested++;
    if (v) {
        n = urec_pack(v, &a, &ca);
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
    if (!room) {
        room = g_malloc(XTD_UREC_ROOM);
    }
    if (n == xtd_reloc_n && !memcmp(a, xtd_reloc_buf, n)) {
        if (xt_unit_unpack(a, n, pc + xtd_reloc_d, v->hflags, room, &w) &&
            urec_pack(&w, &z, &cz) == n && !memcmp(a, z, n)) {
            return;
        }
        xtd_stats.reloc_differ++;
        if (printed++ < 8) {
            fprintf(stderr, "direct: relocation test: unit at 0x%" PRIx64
                    " differs once moved\n", (uint64_t)pc);
        }
        return;
    }
    if (!xt_unit_unpack(a, n, pc + xtd_reloc_d, v->hflags, room, &w)) {
        xtd_stats.reloc_refused++;
        fprintf(stderr, "direct: relocation test: unit at 0x%" PRIx64
                " refused 0x%" PRIx64 " on\n", (uint64_t)pc,
                (uint64_t)xtd_reloc_d);
        return;
    }
    xtd_stats.reloc_differ++;
    if (printed++ >= 8) {
        return;
    }
    while (at < MIN(n, xtd_reloc_n) && xtd_reloc_buf[at] == a[at]) {
        at++;
    }
    fprintf(stderr, "direct: relocation test: unit at 0x%" PRIx64 " (words "
            "%d, moving literals %d, %zu bytes against %zu): first difference "
            "at byte %zu of the record\n", (uint64_t)pc, v->words, v->nmov, n,
            xtd_reloc_n, at);
}

/*
 * As build_unit; CHECK, a checked unit (page_checkable).  RIP's unit, the
 * slow one if it has RIP_SLOW: no other unit's code is it, and no cache
 * has it (few programs need any).
 */
static uintptr_t build_unit(XtThread *t, vaddr rip, bool check)
{
    vaddr pc = rip & ~RIP_SLOW;
    bool slow = rip != pc;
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
    uintptr_t host;
    XtdSync y = { 0 };
    TCGCacheImage img;
    bool files, move, image;

    r = route_find(rip, true);
    if (!r) {
        return XTD_TCG;
    }
    host = qatomic_read(&r->host);
    if (host) {
        return host;
    }
    hflags = env->hflags |
        (env->eflags & (IOPL_MASK | TF_MASK | RF_MASK | VM_MASK | AC_MASK));
    host = slow ? 0 : route_enter(r, pc, hflags, true, &y);
    if (host) {
        link_sync(&y, true);
        return host;
    }
    xtd_build_check = check;
    xtd_build_slow = slow;
    /* A tracked page's code is the program's own, and may change yet. */
    files = !check && !slow && !page_tracked(base) && ucache_on();
    if (files) {
        host = ucache_get(r, pc, hflags, xtd_x87_key(env));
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
    /* A unit that may be kept so is built to move. */
    move = files || (xtd_test_reloc == 2 && !check && !slow);
    image = move && tcg_cache_host &&
            tcg_cache_host->page_image(base, &img);
    xtd_build_reloc = move && ucache_rel(base, image ? &img : NULL) &&
                      (image || xtd_test_reloc == 2 ||
                       tcg_direct_cache == TCG_DIRECT_CACHE_COPIES);
    xtd_build_image = image ? img.base : 0;
    xtd_build_image_size = image ? img.size : 0;
    xtd_stats.built_moving += xtd_build_reloc;
    if (xtd_build_reloc && xtd_test_reloc == 1) {
        (TARGET_LONG_BITS == 32 ? reloc_build32 : reloc_build)
            (env, hflags, pc, bytes, base, size, excl, nexcl);
    }
    if (!xtd_build(env, hflags, pc, bytes, base, size, excl, nexcl,
                   join_query, &b)) {
        if (xtd_build_reloc && xtd_test_reloc == 1) {
            reloc_check(pc, NULL);
        }
        decline_note(bytes + (pc - base), base + size - pc);
        xtd_stats.declined_build++;
        xtd_stats.why[!strcmp(b.why, "entry") ? 0 : !strcmp(b.why, "size")
                      ? 1 : 2]++;
        route_tcg(r, rip, !strcmp(b.why, "entry") ? XTD_END_ENTRY :
                  !strcmp(b.why, "size") ? XTD_END_SIZE : XTD_END_OTHER);
        return XTD_TCG;
    }
    /*
     * Bringing in a chunk of an image, join_query learns what Windows says
     * of its pages, and maybe of these: a unit on one that may be written
     * now is not told of it.
     */
    for (vaddr p = b.lo & TARGET_PAGE_MASK; p < b.hi && !check;
         p += TARGET_PAGE_SIZE) {
        if (!page_eligible(p)) {
            return XTD_TCG;
        }
    }
    view_built(&v, &b, pc, hflags, bytes + (b.lo - base));
    v.pc = rip;
    if (slow) {
        g_assert(!v.nland && v.njoin <= 1);
        v.njoin = 0;            /* its entry: no way in without the bit */
    }
    if (xtd_build_reloc && xtd_test_reloc == 1) {
        reloc_check(pc, &v);
    }
    if (xtd_test_rt && !slow) {
        host = roundtrip(r, &v);
        if (host) {
            return host;
        }
    }
    if (check) {
        xtd_build_sum = tcg_cache_hash64(0, bytes + (b.lo - base),
                                         b.hi - b.lo);
    }
    host = publish(r, &v, &b);
    if (files && host != XTD_TCG && !nexcl && !xt_wc_in(b.lo, b.hi) &&
        !xtd_cross_noted(b.lo, b.hi)) {
        ucache_put(&v, bytes, image ? &img : NULL);
    }
    return host;
}

static void direct_invalidate(vaddr start, vaddr last);

#ifndef TARGET_X86_64
/*
 * A unit left at PC for the slow one, perhaps as x87's state isn't what it
 * was built for (another precision, TOP or registers in use), not for one
 * value: if so it is retired, for one to be built for the state there is.
 * At most XTD_REFITS times (PCs share the counts), as code may be run in
 * several states by turns.  Under the mmap lock.
 */
#define XTD_REFITS  4
#define XTD_REFIT_ROOM  (256 * KiB)     /* more than a unit takes */

static bool x87_refit(CPUX86State *env, vaddr pc)
{
    static uint8_t count[4096];
    uint8_t *n = &count[(uint32_t)pc * 0x9e3779b1u >> 20];
    uint32_t key = xtd_x87_key(env), hflags = env->hflags |
        (env->eflags & (IOPL_MASK | TF_MASK | RF_MASK | VM_MASK | AC_MASK));
    XtdRoute *r = route_find(pc, false);
    uintptr_t host = r ? qatomic_read(&r->host) : 0;
    XtdJoin *j = join_find(pc, hflags);
    XtdUnitInfo *u = host > XTD_TCG ? unit_at(host) :
                     j ? &xtd_units[j->unit] : NULL;

    if (!(key & XTD_X87_MODE) || !u || u->retired || !u->x87 ||
        !((u->x87 ^ key) & (host == u->start ? UINT32_MAX : XTD_X87_MODE)) ||
        *n == XTD_REFITS || xtd_nunits + 2 > xtd_units_max ||
        !code_place(XTD_REFIT_ROOM)) {
        return false;
    }
    ++*n;
    xtd_stats.x87_refits++;
    direct_invalidate(u->lo, u->hi - 1);
    return true;
}
#endif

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
           !(cs->tcg_cflags & CF_BP_CHECK);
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
 * The route for RIP on thread T: its unit's code, built if PC has none
 * yet, or 0 with WHY the reason TCG runs it.  TCG asks when TCG's code is
 * to leave for it; it is then refused a unit TCG-resident for TCG's
 * entries.
 */
static uintptr_t route(XtThread *t, vaddr rip, int *why, bool tcg)
{
    vaddr pc = rip & ~RIP_SLOW;
    XtdRoute *r;
    uintptr_t host;

    if (!route_mode(t)) {
        *why = XTD_END_MODE;
        return 0;
    }
    r = route_find(rip, false);
    host = r ? qatomic_load_acquire(&r->host) : 0;
    if (host > XTD_TCG &&
        qatomic_read(&xtd_lut[2 * (rip & ((1u << XTD_LUT_BITS) - 1))]) !=
        rip) {
        /* The table missed (another RIP took the entry): refill it. */
        lut_refill(t, r, rip);
    }
    if (!r && qatomic_read(&xtd_routes_full)) {
        /* No room to note a unit, or that there is none: not even asked. */
        *why = XTD_END_TABLE;
        return 0;
    }
    if (!host) {
        bool ok;

        if (!unit_due(rip, pc & TARGET_PAGE_MASK)) {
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
            page_hot(pc & TARGET_PAGE_MASK);
            if ((pc & ~TARGET_PAGE_MASK) >
                TARGET_PAGE_SIZE - 15) {
                /*
                 * The first instruction may go on into the next page, whose
                 * code would be read only if it is eligible too: without
                 * it, there would be no unit here for good.
                 */
                page_hot((pc & TARGET_PAGE_MASK) + TARGET_PAGE_SIZE);
            }
            ok = page_admit(pc & TARGET_PAGE_MASK);
            if (ok || page_checkable(pc & TARGET_PAGE_MASK)) {
#ifndef TARGET_X86_64
                if (rip != pc && x87_refit(t->env, pc)) {
                    rip = pc;
                }
#endif
                host = build_unit(t, rip, !ok);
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
        r = route_find(rip, false);
        *why = !r ? XTD_END_TABLE :
               !qatomic_read(&r->host) ? XTD_END_UNREADABLE :
               xtd_route_why[route_index(r)];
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
        if (host == ui->start && pc == unit_pc(ui)) {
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
        t->env->direct_lut = (uintptr_t)xtd_lut;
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
    return (uintptr_t)(d->ring_base + XTD_RING_SIZE + XTD_RING_TOP);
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

/*
 * The record of UI's access at host PC: what is live there, its recovery
 * stub's address, or 0, and its instruction's RIP.  False if it has none.
 */
static bool rec_at(const XtdUnitInfo *ui, uintptr_t pc, uint8_t *live,
                   uintptr_t *stub, vaddr *rip)
{
    uint32_t at = pc - (uintptr_t)xtd_code, u, word;
    unsigned lo = ui->rec, hi = ui->rec + ui->nrec;
    const XtdImage *m = unit_image(ui, &u);

    if (m) {
        const ImgRec *rc = imgfile_rec(&m->f, (uint32_t *)pc - m->code,
                                       &word);

        if (!rc) {
            return false;
        }
        *live = rc->word_live;
        *stub = word ? (uintptr_t)(m->code + word) : 0;
        *rip = m->base + rc->rva;
        return true;
    }
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        const XtdRec *rc = &xtd_recs[mid];

        if (at < rc->at) {
            hi = mid;
        } else if (at > rc->at) {
            lo = mid + 1;
        } else {
            *live = rc->live;
            *stub = rc->stub ? (uintptr_t)xtd_code + rc->stub : 0;
            *rip = ui->lo + xtd_ins[ui->ins + rc->insn];
            return true;
        }
    }
    return false;
}

/*
 * A unit's access faulted: F's context to resume in its recovery stub, or
 * straight in the fault exit, with the instruction's RIP in x10 as a stub
 * would leave it.  False if there is no record of the access.
 */
bool xt_direct_fault(XtThread *t, XtFault *f)
{
    XtDirectThread *d = t->direct;
    XtdUnitInfo *ui = unit_at(f->ctx.Pc);
    uintptr_t stub;
    uint8_t live;
    vaddr rip;

    if (!d || !ui || !rec_at(ui, f->ctx.Pc, &live, &stub, &rip)) {
        return false;
    }
    d->f.pending = true;
    d->f.cross = f->code == STATUS_DATATYPE_MISALIGNMENT ||
                 f->code == STATUS_ILLEGAL_INSTRUCTION;
    d->f.code = f->code;
    d->f.addr = f->addr;
    d->f.access = (live & XTD_REC_RMW) && f->access == MMU_DATA_LOAD
                  ? MMU_DATA_STORE : f->access;
    d->f.maperr = !(page_get_flags(f->addr) & PAGE_VALID);
    d->f.live = live & ~(XTD_REC_REPLAY | XTD_REC_RMW);
    d->f.tracked = f->tracked;
    d->f.replay = f->tracked || (live & XTD_REC_REPLAY);
    qatomic_inc(&xtd_stats.faults);
    if (stub) {
        f->ctx.Pc = stub;
    } else {
        f->ctx.X10 = rip;
        f->ctx.Pc = xtd_out;
    }
    return true;
}

/*
 * Retire unit UI if it has code in [START, LAST], its links' branches
 * for *Y: true if a thread may be in it, or its rings lead there.
 */
static bool retire_in(XtdUnitInfo *ui, vaddr start, vaddr last, XtdSync *y)
{
    uint32_t k = 0;
    vaddr pc;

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
    unit_retired(ui);
    qatomic_set(&ui->resident, false);
    while (unit_next_pc(ui, &k, &pc)) {
        XtdRoute *r = route_find(pc, false);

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
    tcg_routes_forget(start, last);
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
        uint32_t k = 0;
        vaddr pc;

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
        unit_retired(ui);
        while (unit_next_pc(ui, &k, &pc)) {
            XtdRoute *r = route_find(pc, false);

            if (r) {
                uintptr_t h = qatomic_read(&r->host);

                if (h >= ui->start && h < ui->end) {
                    route_tcg(r, pc, XTD_END_RESIDENT);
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

/* The code of the instruction at PC, or its page's rest: its size, or 0. */
static size_t insn_bytes(uint8_t b[XTD_INSN_MAX], vaddr pc)
{
    size_t n = XTD_INSN_MAX;

    if (!xt_code_read(b, pc, n)) {
        n = MIN(n, TARGET_PAGE_SIZE - (pc & ~TARGET_PAGE_MASK));
        if (!xt_code_read(b, pc, n)) {
            return 0;
        }
    }
    return n;
}

/*
 * Decline the instruction at PC: TCG's from now on (after a crossing).  But
 * first, if SEVERAL (the access did several instructions' or turns' work),
 * units without a copy loop's wider accesses there; or, for a locked
 * instruction, ones that leave it to TCG only where its operand crosses.
 */
static void decline(CPUX86State *env, vaddr pc, bool several)
{
    uint8_t b[XTD_INSN_MAX];
    size_t n = insn_bytes(b, pc);

    WITH_MMAP_LOCK_GUARD() {
        XtdRoute *r;

        if (n && xtd_cross_note(env, env->hflags, pc, b, n)) {
            direct_invalidate(pc, pc);
            return;
        }
        if (several && xtd_copy_refuse(pc)) {
            direct_invalidate(pc, pc);
            return;
        }
        if (xt_wc_unaligned(pc)) {
            direct_invalidate(pc, pc);
            return;
        }
        if (xtd_ndeclined < XTD_DECLINED) {
            xtd_declined[xtd_ndeclined++] = pc;
        }
        direct_invalidate(pc, pc);
        r = route_find(pc, true);
        if (r) {
            route_tcg(r, 0, XTD_END_DECLINED);
        }
    }
}

#ifdef TARGET_X86_64
/* The units with the instruction at PC go, for others.  mmap lock held. */
void xt_direct_rebuild(vaddr pc)
{
    direct_invalidate(pc, pc);
}

/* Units take the instruction at PC again: true if it was declined. */
bool xt_direct_undecline(vaddr pc)
{
    bool was = false;

    for (unsigned i = xtd_ndeclined; i-- > 0; ) {
        if (xtd_declined[i] == pc) {
            xtd_declined[i] = xtd_declined[--xtd_ndeclined];
            was = true;
        }
    }
    return was;
}

/*
 * The MOVs to memory of the code a unit at PC covers, by T's registers
 * (xtd_build_stores): their number.
 */
unsigned xt_direct_stores(XtThread *t, vaddr pc,
                          XtdStore st[XTD_STORES_MAX])
{
    static uint8_t bytes[2 * TARGET_PAGE_SIZE];
    vaddr base = pc & TARGET_PAGE_MASK;
    size_t size = sizeof(bytes);

    if (!route_mode(t) || xt_is_ec_code(pc)) {
        return 0;
    }
    WITH_MMAP_LOCK_GUARD() {
        if (!page_eligible(base)) {
            return 0;
        }
        if (!page_eligible(base + TARGET_PAGE_SIZE)) {
            size = TARGET_PAGE_SIZE;
        }
        if (!xt_code_read(bytes, base, size)) {
            return 0;
        }
        return xtd_build_stores(t->env, t->env->hflags, pc, bytes, base, size,
                                st);
    }
    g_assert_not_reached();
}
#endif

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
 * Whether the instruction at PC is one a unit may leave for TCG to run
 * (XTD_RIP_TCG).  Not so, the RIP is the guest's own, non-canonical.
 */
static bool once_exit(CPUX86State *env, vaddr pc)
{
    uint8_t b[XTD_INSN_MAX];
    size_t n = insn_bytes(b, pc);

    return n && xtd_may_leave_at(env, env->hflags, pc, b, n);
}
#endif

/* The checked unit that begins at RIP, or NULL. */
static XtdUnitInfo *checked_at(vaddr rip)
{
    XtdRoute *r = route_find(rip, false);
    uintptr_t host = r ? qatomic_load_acquire(&r->host) : 0;
    XtdUnitInfo *u = host > XTD_TCG ? unit_at(host) : NULL;

    return u && u->checked && u->start == host ? u : NULL;
}

/*
 * TCG is to run the instruction at RIP once: if a checked unit left there
 * because its code changed, retire it, and so what else was built from
 * these bytes, for new ones to be built; or leave the page to TCG, if it
 * changes often.
 */
static void checked_stale(vaddr rip)
{
    if (!checked_at(rip)) {
        return;
    }
    WITH_MMAP_LOCK_GUARD() {
        XtdUnitInfo *u = checked_at(rip);
        uint8_t now[XTD_CHECK_MAX + 16];
        vaddr page = (rip & ~RIP_SLOW) & TARGET_PAGE_MASK;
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

    return r && (qatomic_read(&xtd_route_checked[route_index(r) / 32]) &
                 1u << (route_index(r) % 32));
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
           (once_exit(env, env->eip & ~XTD_RIP_TCG) ||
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
 * that out.  Route's mode checks have passed (no single step, CF_BP_CHECK,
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
    /*
     * A return to a native caller: units take no entry off TCG's return
     * stack, where the native code's call put one (ec_retstack_entry).
     */
    if (tcg_retalign) {
        tcg_retstack_pop_key(cs, pc);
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
        (cs->tcg_cflags & CF_BP_CHECK) || (env->dr[6] & 0x400f) ||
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
    vaddr slow = 0;     /* RIP_SLOW, if the last unit left for a slow one */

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
        host = pre ? pre : route(t, env->eip | slow, &end, from_tcg);
        pre = 0;
        from_tcg = false;
        if (!host) {
            if (slow) {
                /* None: TCG runs the instruction, not the unit that left. */
                d->tcg_once = env->eip;
            }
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
#ifndef TARGET_X86_64
        xtd_x87_pack(env);
#endif
        xtd_mod_enter(&st, host, env);
#ifndef TARGET_X86_64
        slow = st.rip & RIP_SLOW;
        if (slow && !env->fpkey && xtd_x87_pack(env)) {
            /* Left as x87's state wasn't packed: it will be. */
            slow = 0;
        }
        xtd_x87_release(env);
#endif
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
#ifndef TARGET_X86_64
                checked_stale(env->eip | RIP_SLOW);
#endif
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
            decline(env, env->eip, d->f.replay);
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
     * The readers stay registered for the thread's life (t->rcu_reader).
     */
    direct_activation(t, cs, env, d, t->rcu_reader,
                      ring_pop_fresh(d, env->eip), true);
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
                corpus_rec('A', 0, unit_pc(&xtd_units[i]),
                           xtd_units[i].acts, NULL);
            }
        }
    }
    fprintf(stderr,
            "direct: units rebuilt for another x87 state: %" PRIu64 "\n",
            xtd_stats.x87_refits);
    fprintf(stderr, "direct: units %" PRIu64 " (guest insns %" PRIu64
            ", words %" PRIu64 ", records %" PRIu64 ", landings %" PRIu64
            "); declined: by the build %" PRIu64 " (entry %" PRIu64
            ", size %" PRIu64 ", other %" PRIu64 "; asked again %" PRIu64
            "), by the page %" PRIu64 ", full %" PRIu64
            "; activations %" PRIu64 " (in cpu_exec %"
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
            xtd_stats.reasked,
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
                ", refused at the other %" PRIu64 "; built to move %" PRIu64
                "; places passed over for a constant %" PRIu64 "\n",
                xtd_stats.reloc_tested, xtd_stats.reloc_differ,
                xtd_stats.reloc_unbuilt, xtd_stats.reloc_refused,
                xtd_stats.built_moving, xtd_stats.reloc_unplaced);
    }
    if (xtd_test_miss) {
        fprintf(stderr, "direct: unit cache: lookups left out %" PRIu64 "\n",
                xtd_stats.uc_test_misses);
    }
    if (xtd_test_rt) {
        fprintf(stderr, "direct: unit records: installed %" PRIu64
                ", different once packed again %" PRIu64 "; refused %" PRIu64
                ", stale %" PRIu64 "\n", xtd_stats.rt_installed,
                xtd_stats.rt_differ, xtd_stats.rt_refused,
                xtd_stats.rt_stale);
    }
    if (xtd_uc_state == 1) {
        typeof(xtd_stats) *x = &xtd_stats;
        double us = 1e6 / xtd_cntfrq;
        uint64_t rej = 0;

        for (int i = 0; i < TCG_CACHE_V_MAX; i++) {
            rej += x->uc_rejects[i];
        }
        fprintf(stderr, "direct: unit cache: lookups %" PRIu64 ", hits %"
                PRIu64 " (%.2f us each, unpacking %.2f; checks %.2f), "
                "misses %.2f us each; "
                "no image %" PRIu64 ", no files %" PRIu64 "; candidates "
                "refused %" PRIu64 " (stale pages %" PRIu64 ", bytes %" PRIu64
                ", declined %" PRIu64 ", no room %" PRIu64 "); kept %"
                PRIu64 " (%.1f MB, %.2f us each), not kept: pages %" PRIu64
                ", too big %" PRIu64 "\n", x->uc_lookups, x->uc_hits,
                x->uc_hits ? x->uc_hit_ticks * us / x->uc_hits : 0,
                x->uc_hits ? x->uc_unpack_ticks * us / x->uc_hits : 0,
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
        fprintf(stderr, "; by the record's %" PRIu64 "\n",
                qatomic_read(&xtd_uc_invalid));
        if (tcg_direct_image) {
            XtImageStats *s = &xt_image_stats;

            fprintf(stderr, "direct: images' files: %u brought in (%.2f ms, "
                    "and %u of %u chunks, %.2f ms; %u units, code %.1f MB, tables %.1f MB; %u at another "
                    "base), %u damaged; pages %u, changed %u, units left out "
                    "for that %u; asked for %u, made %u of %u (%u units, %u "
                    "that couldn't be in one; %.1f ms)\n", xtd_is.n,
                    xtd_is.ticks * 1e3 / xtd_cntfrq, xtd_is.chunks_in,
                    xtd_is.chunks, xtd_is.chunk_ticks * 1e3 / xtd_cntfrq,
                    xtd_is.units,
                    xtd_is.code / 1e6, xtd_is.tables / 1e6, xtd_is.moved,
                    xtd_is.damaged, xtd_is.pages, xtd_is.bad, xtd_is.gone,
                    xtd_is.asked, qatomic_read(&s->made),
                    qatomic_read(&s->makes), qatomic_read(&s->made_units),
                    qatomic_read(&s->left),
                    qatomic_read(&s->make_ns) / 1e6);
        }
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
                "by a new snapshot %u), file pages %" PRIu64
                " (%.1f MB read, waits for the allowance %u), code pages %"
                PRIu64 ", busy %.1f ms\n",
                qatomic_read(&xtd_pf_nimg), qatomic_read(&xtd_pf_stats.walked),
                qatomic_read(&xtd_pf_stats.stale),
                qatomic_read(&xtd_pf_stats.file_pages),
                qatomic_read(&xtd_pf_stats.file_bytes) / 1e6,
                qatomic_read(&xtd_pf_stats.waits),
                qatomic_read(&xtd_pf_stats.code_pages),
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
#ifdef TARGET_X86_64
    xtd_call_stub = xtd_call64;
#endif
    corpus_open();
    xtd_map = out_open(getenv("XTCG_DIRECT_MAP"), "xtd-map", "txt");
    tcg_direct_ok = xtd_ok;
    tcg_direct_invalidate = direct_invalidate;
    tcg_cache_dir_extra = xt_images_make;
    tcg_cache_kind_validate[TCG_CACHE_KIND_UNIT] = ucache_valid;
    tcg_cache_kind_validate[TCG_CACHE_KIND_UNIT_COPY] = ucache_valid;
}
