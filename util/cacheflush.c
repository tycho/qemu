/*
 * Info about, and flushing the host cpu caches.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "qemu/cacheflush.h"
#include "qemu/cacheinfo.h"
#include "qemu/bitops.h"
#include "qemu/host-utils.h"
#include "qemu/atomic.h"
#include "qemu/thread.h"
#include "qemu/units.h"


int qemu_icache_linesize = 0;
int qemu_icache_linesize_log;
int qemu_dcache_linesize = 0;
int qemu_dcache_linesize_log;

/*
 * Operating system specific cache detection mechanisms.
 */

#if defined(_WIN32)

static void sys_cache_info(int *isize, int *dsize)
{
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION *buf;
    DWORD size = 0;
    BOOL success;
    size_t i, n;

    /*
     * Check for the required buffer size first.  Note that if the zero
     * size we use for the probe results in success, then there is no
     * data available; fail in that case.
     */
    success = GetLogicalProcessorInformation(0, &size);
    if (success || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return;
    }

    n = size / sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION);
    size = n * sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION);
    buf = g_new0(SYSTEM_LOGICAL_PROCESSOR_INFORMATION, n);
    if (!GetLogicalProcessorInformation(buf, &size)) {
        goto fail;
    }

    for (i = 0; i < n; i++) {
        if (buf[i].Relationship == RelationCache
            && buf[i].Cache.Level == 1) {
            switch (buf[i].Cache.Type) {
            case CacheUnified:
                *isize = *dsize = buf[i].Cache.LineSize;
                break;
            case CacheInstruction:
                *isize = buf[i].Cache.LineSize;
                break;
            case CacheData:
                *dsize = buf[i].Cache.LineSize;
                break;
            default:
                break;
            }
        }
    }
 fail:
    g_free(buf);
}

#elif defined(CONFIG_DARWIN)
# include <sys/sysctl.h>
static void sys_cache_info(int *isize, int *dsize)
{
    /* There's only a single sysctl for both I/D cache line sizes.  */
    long size;
    size_t len = sizeof(size);
    if (!sysctlbyname("hw.cachelinesize", &size, &len, NULL, 0)) {
        *isize = *dsize = size;
    }
}
#elif defined(__FreeBSD__) || defined(__FreeBSD_kernel__)
# include <sys/sysctl.h>
static void sys_cache_info(int *isize, int *dsize)
{
    /* There's only a single sysctl for both I/D cache line sizes.  */
    int size;
    size_t len = sizeof(size);
    if (!sysctlbyname("machdep.cacheline_size", &size, &len, NULL, 0)) {
        *isize = *dsize = size;
    }
}
#else
/* POSIX */

static void sys_cache_info(int *isize, int *dsize)
{
# ifdef _SC_LEVEL1_ICACHE_LINESIZE
    int tmp_isize = (int) sysconf(_SC_LEVEL1_ICACHE_LINESIZE);
    if (tmp_isize > 0) {
        *isize = tmp_isize;
    }
# endif
# ifdef _SC_LEVEL1_DCACHE_LINESIZE
    int tmp_dsize = (int) sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
    if (tmp_dsize > 0) {
        *dsize = tmp_dsize;
    }
# endif
}
#endif /* sys_cache_info */


/*
 * Architecture (+ OS) specific cache detection mechanisms.
 */

#if defined(__powerpc__)
static bool have_coherent_icache;
#endif

#if defined(HOST_AARCH64) && !defined(CONFIG_DARWIN) && !defined(CONFIG_WIN32)
/*
 * Apple does not expose CTR_EL0, so we must use system interfaces.
 * Windows neither, but we use a generic implementation of flush_idcache_range
 * in this case.
 */
static uint64_t save_ctr_el0;
static void arch_cache_info(int *isize, int *dsize)
{
    uint64_t ctr;

    /*
     * The real cache geometry is in CCSIDR_EL1/CLIDR_EL1/CSSELR_EL1,
     * but (at least under Linux) these are marked protected by the
     * kernel.  However, CTR_EL0 contains the minimum linesize in the
     * entire hierarchy, and is used by userspace cache flushing.
     *
     * We will also use this value in flush_idcache_range.
     */
    asm volatile("mrs\t%0, ctr_el0" : "=r"(ctr));
    save_ctr_el0 = ctr;

    if (*isize == 0 || *dsize == 0) {
        if (*isize == 0) {
            *isize = 4 << (ctr & 0xf);
        }
        if (*dsize == 0) {
            *dsize = 4 << ((ctr >> 16) & 0xf);
        }
    }
}

#elif defined(HOST_AARCH64) && defined(CONFIG_WIN32)
#include "host/cpuinfo.h"

/*
 * Windows doesn't let user mode read CTR_EL0, but lists it in the
 * registry; without it, flush_idcache_range asks Windows.
 */
static uint64_t save_ctr_el0;
static void arch_cache_info(int *isize, int *dsize)
{
    uint64_t ctr = cpuinfo_win32_ctr_el0();

    save_ctr_el0 = ctr;
    if (ctr) {
        if (*isize == 0) {
            *isize = 4 << (ctr & 0xf);
        }
        if (*dsize == 0) {
            *dsize = 4 << ((ctr >> 16) & 0xf);
        }
    }
}

#elif defined(_ARCH_PPC64) && defined(__linux__)
# include "elf.h"

static void arch_cache_info(int *isize, int *dsize)
{
    if (*isize == 0) {
        *isize = qemu_getauxval(AT_ICACHEBSIZE);
    }
    if (*dsize == 0) {
        *dsize = qemu_getauxval(AT_DCACHEBSIZE);
    }
    have_coherent_icache = qemu_getauxval(AT_HWCAP) & PPC_FEATURE_ICACHE_SNOOP;
}

#else
static void arch_cache_info(int *isize, int *dsize) { }
#endif /* arch_cache_info */

/*
 * ... and if all else fails ...
 */

static void fallback_cache_info(int *isize, int *dsize)
{
    /* If we can only find one of the two, assume they're the same.  */
    if (*isize) {
        if (*dsize) {
            /* Success! */
        } else {
            *dsize = *isize;
        }
    } else if (*dsize) {
        *isize = *dsize;
    } else {
#if defined(_ARCH_PPC64)
        /*
         * For PPC, we're going to use the cache sizes computed for
         * flush_idcache_range.  Which means that we must use the
         * architecture minimum.
         */
        *isize = *dsize = 16;
#else
        /* Otherwise, 64 bytes is not uncommon.  */
        *isize = *dsize = 64;
#endif
    }
}

static void __attribute__((constructor)) init_cache_info(void)
{
    int isize = 0, dsize = 0;

    sys_cache_info(&isize, &dsize);
    arch_cache_info(&isize, &dsize);
    fallback_cache_info(&isize, &dsize);

    assert((isize & (isize - 1)) == 0);
    assert((dsize & (dsize - 1)) == 0);

    qemu_icache_linesize = isize;
    qemu_icache_linesize_log = ctz32(isize);
    qemu_dcache_linesize = dsize;
    qemu_dcache_linesize_log = ctz32(dsize);
}


/*
 * Architecture (+ OS) specific cache flushing mechanisms.
 */

#if defined(HOST_X86_64) || defined(__s390x__)

/* Caches are coherent and do not require flushing; symbol inline. */

#elif defined(EMSCRIPTEN)

/* Wasm doesn't have executable region of memory. */

#elif defined(HOST_AARCH64)

#ifdef CONFIG_DARWIN
/* Apple does not expose CTR_EL0, so we must use system interfaces. */
#include <libkern/OSCacheControl.h>

void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len)
{
    if (rx == rw) {
        /*
         * sys_icache_invalidate() syncs the dcache and icache,
         * so no need to call sys_dcache_flush().
         */
    } else {
        sys_dcache_flush((void *)rw, len);
    }
    sys_icache_invalidate((void *)rx, len);
}
#else

/*
 * This is a copy of gcc's __aarch64_sync_cache_range, modified to take
 * the data and instruction views of @n ranges and synchronize once.
 */
#ifdef CONFIG_WIN32
bool qemu_icache_test_fallback;
bool qemu_icache_batch;

/*
 * A FlushInstructionCache costs about the same for any range up to this
 * span, and more beyond it with other threads of the process running:
 * with qemu_icache_batch, ranges that fit in it go in one call.
 */
#define ICACHE_SPAN (64 * MiB)

/* Ranges flush_idcache_range_lazy left waiting: [lo, hi), empty if hi 0. */
static QemuSpin icache_lock;
static uintptr_t icache_lo, icache_hi;

static void icache_call(uintptr_t lo, uintptr_t hi)
{
    FlushInstructionCache(GetCurrentProcess(), (void *)lo, hi - lo);
}

/* The waiting range, taken: false if there is none. */
static bool icache_take(uintptr_t *lo, uintptr_t *hi)
{
    if (!qatomic_read(&icache_hi)) {
        return false;
    }
    qemu_spin_lock(&icache_lock);
    *lo = icache_lo;
    *hi = icache_hi;
    icache_lo = 0;
    qatomic_set(&icache_hi, 0);
    qemu_spin_unlock(&icache_lock);
    return *hi != 0;
}

/*
 * N ranges and the waiting one, in as few calls as fit ICACHE_SPAN each:
 * each range joins the first group it fits in.
 */
static void icache_sync_batch(const uintptr_t *rx, const uintptr_t *rw,
                              const size_t *len, int n)
{
    uintptr_t lo[5], hi[5];
    int groups = 0;

    assert(n <= 2);
    for (int i = 0; i < 2 * n + 1; i++) {
        uintptr_t a, b;
        int g;

        if (i == 2 * n) {
            if (!icache_take(&a, &b)) {
                continue;
            }
        } else {
            int r = i >> 1;

            if (!len[r] || ((i & 1) && rw[r] == rx[r])) {
                continue;
            }
            a = i & 1 ? rw[r] : rx[r];
            b = a + len[r];
        }
        for (g = 0; g < groups; g++) {
            if (MAX(hi[g], b) - MIN(lo[g], a) <= ICACHE_SPAN) {
                lo[g] = MIN(lo[g], a);
                hi[g] = MAX(hi[g], b);
                break;
            }
        }
        if (g == groups) {
            lo[groups] = a;
            hi[groups++] = b;
        }
    }
    for (int g = 0; g < groups; g++) {
        icache_call(lo[g], hi[g]);
    }
}
#endif

static void sync_cache_ranges(const uintptr_t *rx, const uintptr_t *rw,
                              const size_t *len, int n)
{
    const unsigned CTR_IDC = 1u << 28;
    const unsigned CTR_DIC = 1u << 29;
    const uint64_t ctr_el0 = save_ctr_el0;
    const uintptr_t icache_lsize = qemu_icache_linesize;
    const uintptr_t dcache_lsize = qemu_dcache_linesize;
    uintptr_t p;

#ifdef CONFIG_WIN32
    /*
     * Without CTR_EL0, or unless it says no maintenance by address is
     * needed (IDC and DIC), FlushInstructionCache: that Windows lets user
     * mode clean and invalidate by address, and at what stride across
     * the processors, isn't established.
     */
    if ((ctr_el0 & (CTR_IDC | CTR_DIC)) != (CTR_IDC | CTR_DIC) ||
        qemu_icache_test_fallback) {
        if (qemu_icache_batch) {
            icache_sync_batch(rx, rw, len, n);
            return;
        }
        for (int i = 0; i < n; i++) {
            if (!len[i]) {
                continue;
            }
            if (rw[i] != rx[i]) {
                __builtin___clear_cache((char *)rw[i], (char *)rw[i] + len[i]);
            }
            __builtin___clear_cache((char *)rx[i], (char *)rx[i] + len[i]);
        }
        return;
    }
#endif

    /*
     * If CTR_EL0.IDC is enabled, Data cache clean to the Point of Unification
     * is not required for instruction to data coherence.
     */
    if (!(ctr_el0 & CTR_IDC)) {
        /*
         * Loop over the address ranges, clearing one cache line at once.
         * Data cache must be flushed to unification first to make sure
         * the instruction cache fetches the updated data.
         */
        for (int i = 0; i < n; i++) {
            if (!len[i]) {
                continue;
            }
            for (p = rw[i] & -dcache_lsize; p < rw[i] + len[i];
                 p += dcache_lsize) {
                asm volatile("dc\tcvau, %0" : : "r" (p) : "memory");
            }
        }
    }

    /* DSB unconditionally to ensure any outstanding writes are committed. */
    asm volatile("dsb\tish" : : : "memory");

    /*
     * If CTR_EL0.DIC is enabled, Instruction cache cleaning to the Point
     * of Unification is not required for instruction to data coherence.
     */
    if (!(ctr_el0 & CTR_DIC)) {
        for (int i = 0; i < n; i++) {
            if (!len[i]) {
                continue;
            }
            for (p = rx[i] & -icache_lsize; p < rx[i] + len[i];
                 p += icache_lsize) {
                asm volatile("ic\tivau, %0" : : "r"(p) : "memory");
            }
        }
        asm volatile ("dsb\tish" : : : "memory");
    }

    asm volatile("isb" : : : "memory");
}

void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len)
{
    sync_cache_ranges(&rx, &rw, &len, 1);
}

#ifdef CONFIG_WIN32
void flush_idcache_range_lazy(uintptr_t rx, uintptr_t rw, size_t len)
{
    const unsigned CTR_IDC = 1u << 28;
    const unsigned CTR_DIC = 1u << 29;
    uintptr_t lo = 0, hi = 0;

    if (!qemu_icache_batch || rw != rx || !len ||
        ((save_ctr_el0 & (CTR_IDC | CTR_DIC)) == (CTR_IDC | CTR_DIC) &&
         !qemu_icache_test_fallback)) {
        flush_idcache_range(rx, rw, len);
        return;
    }
    qemu_spin_lock(&icache_lock);
    if (icache_hi &&
        MAX(icache_hi, rx + len) - MIN(icache_lo, rx) > ICACHE_SPAN) {
        /* Too far from the waiting range: that goes now, this waits. */
        lo = icache_lo;
        hi = icache_hi;
        icache_lo = rx;
        qatomic_set(&icache_hi, rx + len);
    } else if (icache_hi) {
        icache_lo = MIN(icache_lo, rx);
        qatomic_set(&icache_hi, MAX(icache_hi, rx + len));
    } else {
        icache_lo = rx;
        qatomic_set(&icache_hi, rx + len);
    }
    qemu_spin_unlock(&icache_lock);
    if (hi) {
        QEMU_FLUSH_SITE(QFL_LINK_COLD);
        icache_call(lo, hi);
    }
}

void flush_idcache_pending(void)
{
    uintptr_t lo, hi;

    if (icache_take(&lo, &hi)) {
        QEMU_FLUSH_SITE(QFL_LINK);
        icache_call(lo, hi);
    }
}
#endif

void flush_idcache_range2(uintptr_t rx0, uintptr_t rw0, size_t len0,
                          uintptr_t rx1, uintptr_t rw1, size_t len1)
{
    const uintptr_t rx[2] = { rx0, rx1 };
    const uintptr_t rw[2] = { rw0, rw1 };
    const size_t len[2] = { len0, len1 };

    sync_cache_ranges(rx, rw, len, 2);
}
#endif /* CONFIG_DARWIN */

#elif defined(__powerpc__)

void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len)
{
    uintptr_t p, b, e;
    size_t dsize, isize;

    /*
     * Some processors have coherent caches and support a simplified
     * flushing procedure.  See
     *   POWER9 UM, 4.6.2.2 Instruction Cache Block Invalidate (icbi) 
     *   https://ibm.ent.box.com/s/tmklq90ze7aj8f4n32er1mu3sy9u8k3k
     */
    if (have_coherent_icache) {
        asm volatile ("sync\n\t"
                      "icbi 0,%0\n\t"
                      "isync"
                      : : "r"(rx) : "memory");
        return;
    }

    dsize = qemu_dcache_linesize;
    isize = qemu_icache_linesize;

    b = rw & ~(dsize - 1);
    e = (rw + len + dsize - 1) & ~(dsize - 1);
    for (p = b; p < e; p += dsize) {
        asm volatile ("dcbst 0,%0" : : "r"(p) : "memory");
    }
    asm volatile ("sync" : : : "memory");

    b = rx & ~(isize - 1);
    e = (rx + len + isize - 1) & ~(isize - 1);
    for (p = b; p < e; p += isize) {
        asm volatile ("icbi 0,%0" : : "r"(p) : "memory");
    }
    asm volatile ("sync" : : : "memory");
    asm volatile ("isync" : : : "memory");
}

#elif defined(__sparc__)

void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len)
{
    /* No additional data flush to the RW virtual address required. */
    uintptr_t p, end = (rx + len + 7) & -8;
    for (p = rx & -8; p < end; p += 8) {
        __asm__ __volatile__("flush\t%0" : : "r" (p));
    }
}

#else

void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len)
{
    if (rw != rx) {
        __builtin___clear_cache((char *)rw, (char *)rw + len);
    }
    __builtin___clear_cache((char *)rx, (char *)rx + len);
}

#endif
