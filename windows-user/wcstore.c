/*
 * Stores to write-combining memory (x-tso-wc)
 *
 * x86 doesn't keep the order of stores to write-combining memory, but an
 * ordered one (STLR) to it takes some aarch64 cores about 100 ns, and
 * nothing in x86 code says where a store goes.  So where the running
 * threads are is sampled, and where that is a loop, its MOVs' stores are
 * looked at: the address each goes to by the registers there are, and what
 * Windows says of the memory.  A store found to go to write-combining
 * memory is translated again (xtd_store_wc): it looks its address up in
 * xtd_wc_table and is a plain store if it is there, else ordered.  All
 * others stay as they are.
 *
 * The table holds the pages of the regions found.  A region goes when the
 * process changes what is there: on the notes before a free or an unmap,
 * and on those after an allocation, a map or a protection change, as a
 * sample on another thread may have found it again in between.  Memory the
 * kernel unmaps by itself comes with no note, but the next use of its place
 * mostly does; what doesn't (a stack the kernel makes for a new thread) is
 * found at the next sample, as each asks about the regions again.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/thread.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "exec/mmap-lock.h"
#include "exec/target_page.h"
#include "tcg/startup.h"
#include "xtajit.h"
#include "../target/i386/tcg/direct/direct.h"

#ifdef TARGET_X86_64

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);

/*
 * A region is noted in parts, by the window of this size they are in: one
 * takes at most half of the table's slots.
 */
#define WC_WINDOW       (64 * MiB)
#define WC_REGIONS      256
#define WC_STORES       4096
#define WC_CHECK_NS     (15 * SCALE_MS)
#define WC_EAGER        16      /* a loop's samples, each looked at */
#define WC_QUERIES      8       /* a sample's, for memory not known */

QEMU_BUILD_BUG_ON(XTD_WC_SHIFT != TARGET_PAGE_BITS);
QEMU_BUILD_BUG_ON(XTD_WC_SLOTS < 2 * (WC_WINDOW >> XTD_WC_SHIFT));

typedef struct WcRegion {
    uint64_t start, end;
    uint64_t allocation;
} WcRegion;

typedef struct WcRegionInfo {   /* MEMORY_REGION_INFORMATION */
    PVOID allocation_base;
    ULONG allocation_protect;
    ULONG type;
    SIZE_T region_size;
    SIZE_T commit_size;
    ULONG_PTR partition, node;
} WcRegionInfo;
#define MEMORY_REGION_INFORMATION_CLASS 3

static WcRegion regions[WC_REGIONS];
static unsigned n_regions;
/* Counts the changes: what was read while one happened isn't kept. */
static unsigned changes;
static QemuSpin wc_lock;        /* regions, changes and the table's writes */

/* The stores to look their addresses up, sorted; under the mmap lock. */
typedef struct WcStore {
    vaddr pc;
    bool unaligned;         /* an ordered one has faulted for that */
} WcStore;
static WcStore stores[WC_STORES];
static unsigned n_stores;

static XtWcStats wc_stats;

/* R's slots set, or cleared where they are its. */
static void table_set(const WcRegion *r, bool on)
{
    for (uint64_t k = r->start >> XTD_WC_SHIFT; k < r->end >> XTD_WC_SHIFT;
         k++) {
        uint64_t *slot = &xtd_wc_table[k % XTD_WC_SLOTS];

        if (on) {
            qatomic_set(slot, k);
        } else if (*slot == k) {
            qatomic_set(slot, 0);
        }
    }
}

static bool query(uint64_t addr, MEMORY_BASIC_INFORMATION *mbi)
{
    qatomic_inc(&wc_stats.queries);
    return NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)addr,
                                0, mbi, sizeof(*mbi), NULL) >= 0;
}

static bool combining(const MEMORY_BASIC_INFORMATION *mbi)
{
    return mbi->State == MEM_COMMIT && (mbi->Protect & PAGE_WRITECOMBINE);
}

/*
 * The allocation ADDR is in, if it was made write-combining.  Windows
 * answers this without a walk of the pages, which query() takes: for those
 * from ADDR on that are alike, milliseconds in a block of gigabytes.  Most
 * stores looked at go to such blocks of ordinary memory.
 */
static bool allocation_at(uint64_t addr, WcRegionInfo *info)
{
    qatomic_inc(&wc_stats.queries);
    return NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)addr,
                                MEMORY_REGION_INFORMATION_CLASS, info,
                                sizeof(*info), NULL) >= 0 &&
           (info->allocation_protect & PAGE_WRITECOMBINE);
}

/*
 * The write-combining memory ADDR is in, of its window.  Windows tells of
 * the pages from the one asked about: from the allocation's or the window's
 * start, or if they aren't all alike up to ADDR, from its page.
 *
 * A store is looked up by its first byte.  So that none reaches into
 * ordinary memory, the last page before such memory is left out.
 */
static bool region_at(uint64_t addr, WcRegion *r)
{
    uint64_t window = QEMU_ALIGN_DOWN(addr, WC_WINDOW), from;
    MEMORY_BASIC_INFORMATION mbi, whole;
    WcRegionInfo info;

    if (!allocation_at(addr, &info) || !query(addr, &mbi) || !combining(&mbi)) {
        return false;
    }
    r->allocation = (uintptr_t)mbi.AllocationBase;
    r->start = (uintptr_t)mbi.BaseAddress;
    r->end = r->start + mbi.RegionSize;
    from = MAX(r->allocation, window);
    if (from < r->start && query(from, &whole) && combining(&whole) &&
        (uintptr_t)whole.BaseAddress + whole.RegionSize == r->end) {
        r->start = from;
    }
    if (r->end > window + WC_WINDOW) {
        r->end = window + WC_WINDOW;
    } else if (query(r->end, &whole) && whole.State == MEM_COMMIT &&
               !combining(&whole)) {
        r->end -= TARGET_PAGE_SIZE;
    }
    return addr < r->end;
}

/* Whether R's allocation is still there. */
static bool region_there(const WcRegion *r)
{
    WcRegionInfo info;

    return allocation_at(r->start, &info) &&
           (uintptr_t)info.allocation_base == r->allocation &&
           r->end <= r->allocation + info.region_size;
}

static void region_drop(unsigned i)
{
    WcRegion r = regions[i];

    regions[i] = regions[--n_regions];
    table_set(&r, false);
    wc_stats.dropped++;
}

void xt_wc_forget(vaddr start, vaddr last)
{
    if (!tcg_tso_wc) {
        return;
    }
    qemu_spin_lock(&wc_lock);
    changes++;
    for (unsigned i = n_regions; i-- > 0; ) {
        /* What follows one counts too: region_at() looks at it. */
        if (regions[i].start <= last && regions[i].end >= start) {
            region_drop(i);
        }
    }
    qemu_spin_unlock(&wc_lock);
}

/* Whether ADDR is in write-combining memory, its region then noted. */
static bool region_learn(uint64_t addr)
{
    WcRegion r;
    unsigned seen;
    bool full, ok = false;

    qemu_spin_lock(&wc_lock);
    seen = changes;
    for (unsigned i = 0; i < n_regions; i++) {
        if (addr >= regions[i].start && addr < regions[i].end) {
            /* Another region may have taken its slots. */
            if (xtd_wc_table[(addr >> XTD_WC_SHIFT) % XTD_WC_SLOTS] !=
                addr >> XTD_WC_SHIFT) {
                table_set(&regions[i], true);
            }
            qemu_spin_unlock(&wc_lock);
            return true;
        }
    }
    full = n_regions == WC_REGIONS;
    qemu_spin_unlock(&wc_lock);
    if (full || !region_at(addr, &r)) {
        return false;
    }
    qemu_spin_lock(&wc_lock);
    if (changes == seen) {
        /* One it overlaps has grown or shrunk. */
        for (unsigned i = n_regions; i-- > 0; ) {
            if (regions[i].start < r.end && regions[i].end > r.start) {
                region_drop(i);
            }
        }
        if (n_regions < WC_REGIONS) {
            regions[n_regions++] = r;
            table_set(&r, true);
            wc_stats.learned++;
            ok = true;
        }
    }
    qemu_spin_unlock(&wc_lock);
    return ok;
}

/* Ask about the regions again: Windows may have dropped one unheard. */
static void regions_check(void)
{
    static uint64_t next;
    static bool busy;
    uint64_t now = get_clock();

    if (now < qatomic_read(&next) || qatomic_xchg(&busy, true)) {
        return;
    }
    for (unsigned i = 0; ; i++) {
        WcRegion r;

        qemu_spin_lock(&wc_lock);
        if (i >= n_regions) {
            qemu_spin_unlock(&wc_lock);
            break;
        }
        r = regions[i];
        qemu_spin_unlock(&wc_lock);
        if (!region_there(&r)) {
            qemu_spin_lock(&wc_lock);
            if (i < n_regions && regions[i].start == r.start &&
                regions[i].end == r.end) {
                region_drop(i--);
                wc_stats.unheard++;
            }
            qemu_spin_unlock(&wc_lock);
        }
    }
    wc_stats.check_ns += get_clock() - now;
    qatomic_set(&next, now + WC_CHECK_NS);
    qatomic_store_release(&busy, false);
}

/* The first of the stores at PC or after it. */
static unsigned store_index(vaddr pc)
{
    unsigned lo = 0, hi = n_stores;

    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;

        if (stores[mid].pc < pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

/* Whether a store in [LO, HI) looks its address up.  Under the mmap lock. */
bool xt_wc_in(vaddr lo, vaddr hi)
{
    unsigned i = store_index(lo);

    return i < n_stores && stores[i].pc < hi;
}

bool xt_wc_any(void)
{
    return n_stores;
}

static int store_wc(vaddr pc)
{
    unsigned i = store_index(pc);

    return i == n_stores || stores[i].pc != pc ? XTD_WC_NOT :
           stores[i].unaligned ? XTD_WC_UNALIGNED : XTD_WC_LOOKUP;
}

/*
 * The ordered store at PC faulted as it isn't aligned.  True if it looks
 * its address up: its next unit has a barrier there instead, which takes
 * any.  Under the mmap lock.
 */
bool xt_wc_unaligned(vaddr pc)
{
    unsigned i = store_index(pc);

    if (i == n_stores || stores[i].pc != pc) {
        return false;
    }
    stores[i].unaligned = true;
    return true;
}

static void store_add(vaddr pc)
{
    WITH_MMAP_LOCK_GUARD() {
        unsigned i = store_index(pc);

        if ((i < n_stores && stores[i].pc == pc) || n_stores == WC_STORES) {
            return;
        }
        memmove(&stores[i + 1], &stores[i], (n_stores - i) * sizeof(*stores));
        /* One that TCG has, for a fault of the kind before it was found. */
        stores[i] = (WcStore) { pc, xt_direct_undecline(pc) };
        n_stores++;
        wc_stats.stores = n_stores;
        /* Units with it go; the next one built has the lookup. */
        xt_direct_rebuild(pc);
    }
}

typedef struct WcLoop {
    uint64_t pc;
    uint32_t n;
    bool found;
} WcLoop;

/*
 * T, sampled, is at PC: a loop's start, mostly.  Its stores are looked at
 * when it is sampled for the 2nd, 4th, 8th time and so on; in a program
 * known to store to such memory its first WC_EAGER times too, and each time
 * once one was found, for the regions it goes to next.  The counts are by
 * hash, one PC a slot.
 */
void xt_wc_sample(XtThread *t, vaddr pc)
{
    static WcLoop loops[1024];
    WcLoop *s = &loops[pc * 0x9e3779b97f4a7c15ull >> 54];
    XtdStore st[XTD_STORES_MAX];
    uint64_t no[WC_QUERIES], t0;
    unsigned n, count, nno = 0;
    bool found = false;

    if (!tcg_tso_wc || !tcg_direct || tcg_tso_mode != TCG_TSO_ACQREL) {
        return;
    }
    regions_check();
    if (qatomic_read(&s->pc) != pc) {
        qatomic_set(&s->n, 0);
        qatomic_set(&s->found, false);
        qatomic_set(&s->pc, pc);
    }
    n = qatomic_fetch_inc(&s->n) + 1;
    /* Few programs have such memory: with none yet, a loop is seen twice. */
    if (!qatomic_read(&s->found) &&
        (n >= WC_EAGER || !qatomic_read(&n_stores)) &&
        (n < 2 || !is_power_of_2(n))) {
        return;
    }
    t0 = get_clock();
    qatomic_inc(&wc_stats.looked);
    count = xt_direct_stores(t, pc, st);
    for (unsigned i = 0; i < count && nno < WC_QUERIES; i++) {
        /* Not the same ones first each time. */
        const XtdStore *o = &st[(i + n) % count];
        uint64_t page = o->addr >> XTD_WC_SHIFT;
        bool skip = false;

        for (unsigned k = 0; k < nno; k++) {
            skip |= no[k] == page;
        }
        if (skip) {
            continue;
        }
        if (region_learn(o->addr)) {
            found = true;
        } else {
            no[nno++] = page;
        }
    }
    if (found) {
        /*
         * All of them: another's address may not be the one it will have,
         * as the registers are those of here, and a lookup costs little.
         */
        qatomic_set(&s->found, true);
        for (unsigned i = 0; i < count; i++) {
            store_add(st[i].pc);
        }
    }
    qatomic_add(&wc_stats.look_ns, get_clock() - t0);
}

void xt_wc_init(void)
{
    if (tcg_tso_wc) {
        xtd_store_wc = store_wc;
        qatomic_set(&xt_track_sampling, true);
    }
}

void xt_wc_report(void)
{
    if (tcg_tso_wc) {
        fprintf(stderr, "wc: %" PRIu64 " loops looked at (%.2f ms), %" PRIu64
                " stores look their address up, %" PRIu64 " regions found, %"
                PRIu64 " gone, %" PRIu64 " of them without a note; checks "
                "%.2f ms, %" PRIu64 " queries\n",
                wc_stats.looked, wc_stats.look_ns / 1e6, wc_stats.stores,
                wc_stats.learned, wc_stats.dropped, wc_stats.unheard,
                wc_stats.check_ns / 1e6, wc_stats.queries);
        for (unsigned i = 0; i < n_stores; i++) {
            fprintf(stderr, "wc: store at %" VADDR_PRIx "%s\n", stores[i].pc,
                    stores[i].unaligned ? ", unaligned" : "");
        }
    }
}
#endif
