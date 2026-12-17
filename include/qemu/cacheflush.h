/*
 * Flush the host cpu caches.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#ifndef QEMU_CACHEFLUSH_H
#define QEMU_CACHEFLUSH_H

/*
 * [EXP] XTCG_FLUSH_STATS: which caller asked for each FlushInstructionCache
 * (the Windows modules), counted where the call is made.
 */
enum {
    QFL_OTHER, QFL_TB_HOT, QFL_TB_COLD, QFL_CACHE_INSTALL, QFL_TB_DISCARD,
    QFL_LINK_COND, QFL_LINK_CALL, QFL_LINK_COLD, QFL_LINK, QFL_UNLINK,
    QFL_UNIT_LINK, QFL_UNIT_INSTALL, QFL_UNIT_MISC, QFL_SETUP, QFL_GUEST,
    QFL_N
};
#ifdef _WIN32
extern __thread int qemu_flush_site;
#define QEMU_FLUSH_SITE(x) (qemu_flush_site = (x))
#else
#define QEMU_FLUSH_SITE(x) ((void)0)
#endif

/**
 * flush_idcache_range:
 * @rx: instruction address
 * @rw: data address
 * @len: length to flush
 *
 * Flush @len bytes of the data cache at @rw and the icache at @rx
 * to bring them in sync.  The two addresses may be different virtual
 * mappings of the same physical page(s).
 */

#if defined(HOST_X86_64) || defined(__s390x__)

static inline void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len)
{
    /* icache is coherent and does not require flushing. */
}

#elif defined(EMSCRIPTEN)

static inline void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len)
{
    /* Wasm doesn't have executable region of memory. */
}

#else

void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t len);

#endif

/**
 * flush_idcache_range2:
 * @rx0, @rw0, @len0: the first range, as for flush_idcache_range
 * @rx1, @rw1, @len1: the second range; @len1 may be 0
 *
 * As flush_idcache_range for both ranges, synchronizing once where the
 * host allows it.
 */
#if defined(HOST_AARCH64) && !defined(CONFIG_DARWIN)

#ifdef CONFIG_WIN32
/* Testing: take FlushInstructionCache even when IDC and DIC are set. */
extern bool qemu_icache_test_fallback;
#endif

void flush_idcache_range2(uintptr_t rx0, uintptr_t rw0, size_t len0,
                          uintptr_t rx1, uintptr_t rw1, size_t len1);

#else

static inline void flush_idcache_range2(uintptr_t rx0, uintptr_t rw0,
                                        size_t len0, uintptr_t rx1,
                                        uintptr_t rw1, size_t len1)
{
    if (len0) {
        flush_idcache_range(rx0, rw0, len0);
    }
    if (len1) {
        flush_idcache_range(rx1, rw1, len1);
    }
}

#endif

/**
 * flush_idcache_range_lazy:
 * @rx, @rw, @len: as for flush_idcache_range
 *
 * As flush_idcache_range, for a patch after which the old instructions
 * remain correct to execute (a branch linked where its unlinked form
 * also leads on).  Where synchronizing costs a system call and
 * qemu_icache_batch is set, the range waits for the next
 * synchronization, or for flush_idcache_pending.
 *
 * flush_idcache_pending:
 *
 * Synchronize the ranges flush_idcache_range_lazy left waiting, if any.
 */
#if defined(HOST_AARCH64) && defined(CONFIG_WIN32)

extern bool qemu_icache_batch;

void flush_idcache_range_lazy(uintptr_t rx, uintptr_t rw, size_t len);
void flush_idcache_pending(void);

#else

static inline void flush_idcache_range_lazy(uintptr_t rx, uintptr_t rw,
                                            size_t len)
{
    flush_idcache_range(rx, rw, len);
}

static inline void flush_idcache_pending(void)
{
}

#endif

#endif /* QEMU_CACHEFLUSH_H */
