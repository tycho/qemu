/*
 *  emulator main execution loop
 *
 *  Copyright (c) 2003-2005 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "qemu/cacheflush.h"
#include "qemu/memalign.h"
#include "qemu/qemu-print.h"
#include "qapi/error.h"
#include "qapi/type-helpers.h"
#include "hw/core/cpu.h"
#include "accel/tcg/cpu-loop.h"
#include "accel/tcg/dispatch.h"
#include "accel/tcg/cpu-ops.h"
#include "accel/tcg/helper-retaddr.h"
#include "accel/tcg/host-fp.h"
#include "trace.h"
#include "disas/disas.h"
#include "exec/tb-flush.h"
#include "exec/cpu-interrupt.h"
#include "exec/page-protection.h"
#include "exec/mmap-lock.h"
#include "user/host-mman.h"
#ifdef CONFIG_USER_ONLY
#include "user/page-protection.h"
#endif
#include "exec/translation-block.h"
#include "exec/cputlb.h"
#include "tcg/tcg.h"
#include "tcg/startup.h"
#include "qemu/plugin.h"
#include "qemu/atomic.h"
#include "qemu/rcu.h"
#include "exec/log.h"
#include "qemu/main-loop.h"
#include "exec/icount.h"
#include "exec/replay-core.h"
#include "system/tcg.h"
#include "exec/helper-proto-common.h"
#include "tcg-accel-ops.h"
#include "tb-jmp-cache.h"
#include "tcg/tcg-cache.h"
#include "tb-hash.h"
#include "tb-context.h"
#include "tb-internal.h"
#include "internal-common.h"
#include "tcg/startup.h"
#include "qemu/xtcg-stats.h"
#if !defined(CONFIG_USER_ONLY)
#include "accel/tcg/iommu.h"
#endif

/* -icount align implementation. */

typedef struct SyncClocks {
    int64_t diff_clk;
    int64_t last_cpu_icount;
    int64_t realtime_clock;
} SyncClocks;

#if !defined(CONFIG_USER_ONLY)
/* Allow the guest to have a max 3ms advance.
 * The difference between the 2 clocks could therefore
 * oscillate around 0.
 */
#define VM_CLOCK_ADVANCE 3000000
#define THRESHOLD_REDUCE 1.5
#define MAX_DELAY_PRINT_RATE 2000000000LL
#define MAX_NB_PRINTS 100

int64_t max_delay;
int64_t max_advance;

static void align_clocks(SyncClocks *sc, CPUState *cpu)
{
    int64_t cpu_icount;

    if (!icount_align_option) {
        return;
    }

    cpu_icount = cpu->icount_extra + cpu->neg.icount_decr.u16.low;
    sc->diff_clk += icount_to_ns(sc->last_cpu_icount - cpu_icount);
    sc->last_cpu_icount = cpu_icount;

    if (sc->diff_clk > VM_CLOCK_ADVANCE) {
#ifndef _WIN32
        struct timespec sleep_delay, rem_delay;
        sleep_delay.tv_sec = sc->diff_clk / 1000000000LL;
        sleep_delay.tv_nsec = sc->diff_clk % 1000000000LL;
        if (nanosleep(&sleep_delay, &rem_delay) < 0) {
            sc->diff_clk = rem_delay.tv_sec * 1000000000LL + rem_delay.tv_nsec;
        } else {
            sc->diff_clk = 0;
        }
#else
        Sleep(sc->diff_clk / SCALE_MS);
        sc->diff_clk = 0;
#endif
    }
}

static void print_delay(const SyncClocks *sc)
{
    static float threshold_delay;
    static int64_t last_realtime_clock;
    static int nb_prints;

    if (icount_align_option &&
        sc->realtime_clock - last_realtime_clock >= MAX_DELAY_PRINT_RATE &&
        nb_prints < MAX_NB_PRINTS) {
        if ((-sc->diff_clk / (float)1000000000LL > threshold_delay) ||
            (-sc->diff_clk / (float)1000000000LL <
             (threshold_delay - THRESHOLD_REDUCE))) {
            threshold_delay = (-sc->diff_clk / 1000000000LL) + 1;
            qemu_printf("Warning: The guest is now late by %.1f to %.1f seconds\n",
                        threshold_delay - 1,
                        threshold_delay);
            nb_prints++;
            last_realtime_clock = sc->realtime_clock;
        }
    }
}

static void init_delay_params(SyncClocks *sc, CPUState *cpu)
{
    if (!icount_align_option) {
        return;
    }
    sc->realtime_clock = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL_RT);
    sc->diff_clk = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - sc->realtime_clock;
    sc->last_cpu_icount
        = cpu->icount_extra + cpu->neg.icount_decr.u16.low;
    if (sc->diff_clk < max_delay) {
        max_delay = sc->diff_clk;
    }
    if (sc->diff_clk > max_advance) {
        max_advance = sc->diff_clk;
    }

    /* Print every 2s max if the guest is late. We limit the number
       of printed messages to NB_PRINT_MAX(currently 100) */
    print_delay(sc);
}
#else
static void align_clocks(SyncClocks *sc, const CPUState *cpu)
{
}

static void init_delay_params(SyncClocks *sc, const CPUState *cpu)
{
}
#endif /* CONFIG USER ONLY */

struct tb_desc {
    TCGTBCPUState s;
    CPUArchState *env;
    tb_page_addr_t page_addr0;
};

static bool tb_lookup_cmp(const void *p, const void *d)
{
    const TranslationBlock *tb = p;
    const struct tb_desc *desc = d;

    if ((tb_cflags(tb) & CF_PCREL || tb->pc == desc->s.pc) &&
        tb_page_addr0(tb) == desc->page_addr0 &&
        tb->cs_base == desc->s.cs_base &&
        tb->flags == desc->s.flags &&
        tb_cflags(tb) == desc->s.cflags) {
        /* check next page if needed */
        tb_page_addr_t tb_phys_page1 = tb_page_addr1(tb);
        if (tb_phys_page1 == -1) {
            return true;
        } else {
            tb_page_addr_t phys_page1;
            vaddr virt_page1;

            /*
             * We know that the first page matched, and an otherwise valid TB
             * encountered an incomplete instruction at the end of that page,
             * therefore we know that generating a new TB from the current PC
             * must also require reading from the next page -- even if the
             * second pages do not match, and therefore the resulting insn
             * is different for the new TB.  Therefore any exception raised
             * here by the faulting lookup is not premature.
             */
            virt_page1 = TARGET_PAGE_ALIGN(desc->s.pc);
            phys_page1 = get_page_addr_code(desc->env, virt_page1);
            if (tb_phys_page1 == phys_page1) {
                return true;
            }
        }
    }
    return false;
}

/*
 * The TB for state @s, whose first page is @stale's if @stale is
 * non-NULL: with x-tblookup, a jump-cache entry for s.pc under an older
 * salt, which is the answer if it still matches.
 */
static TranslationBlock *tb_htable_lookup_stale(CPUState *cpu,
                                                TCGTBCPUState s,
                                                TranslationBlock *stale)
{
    /*
     * The page walks may leave the vCPU's execution (an accessed bit set
     * through MMIO), during which a full flush may free @stale: it is
     * read only while no flush has happened since this snapshot.
     */
    unsigned flush_count = qatomic_read(&tb_ctx.tb_flush_count);
    tb_page_addr_t phys_pc;
    struct tb_desc desc;
    uint32_t h;

    desc.s = s;
    desc.env = cpu_env(cpu);
    phys_pc = get_page_addr_code(desc.env, s.pc);
    if (phys_pc == -1) {
        return NULL;
    }
    desc.page_addr0 = phys_pc;
    /* Again after the comparison: its second page's walk may invalidate it. */
    if (stale && flush_count == qatomic_read(&tb_ctx.tb_flush_count) &&
        !(tb_cflags(stale) & CF_INVALID) &&
        tb_lookup_cmp(stale, &desc) &&
        flush_count == qatomic_read(&tb_ctx.tb_flush_count) &&
        !(qatomic_read(&stale->cflags) & CF_INVALID)) {
        return stale;
    }
    h = tb_hash_func(phys_pc, (s.cflags & CF_PCREL ? 0 : s.pc),
                     s.flags, s.cs_base, s.cflags);
    return qht_lookup_custom(&tb_ctx.htable, &desc, h, tb_lookup_cmp);
}

TranslationBlock *tb_htable_lookup(CPUState *cpu, TCGTBCPUState s)
{
    return tb_htable_lookup_stale(cpu, s, NULL);
}

/* The key stored with a jump-cache entry for @pc. */
static inline vaddr tb_jmp_cache_key(CPUJumpCache *jc, vaddr pc, bool global)
{
    return pc ^ (global ? qatomic_read(&jc->gsalt) : qatomic_read(&jc->salt));
}

/* Whether jump-cache entry @key is for @pc, under either salt. */
static inline bool tb_jmp_cache_key_match(CPUJumpCache *jc, vaddr key,
                                          vaddr pc)
{
    return key == (pc ^ qatomic_read(&jc->salt)) ||
           (tcg_jc_global && key == (pc ^ qatomic_read(&jc->gsalt)));
}

/* tcg_jc_ctx: whether the jump cache holds TBs for state @s. */
static inline bool tb_jmp_cache_ctx_match(CPUJumpCache *jc, TCGTBCPUState s)
{
    return jc->ctx_cs_base == s.cs_base && jc->ctx_flags == s.flags &&
           jc->ctx_cflags == s.cflags;
}

/*
 * Whether @tb, read from a jump-cache entry whose key is at @key, is the
 * TB for state @s.
 */
static inline bool tb_jmp_cache_hit(CPUJumpCache *jc, const vaddr *key,
                                    TranslationBlock *tb,
                                    const TCGTBCPUState *s)
{
    return tb &&
           tb_jmp_cache_key_match(jc, qatomic_read(key), s->pc) &&
           tb->cs_base == s->cs_base &&
           tb->flags == s->flags &&
           tb_cflags(tb) == s->cflags;
}

/*
 * tcg_jcgen: whether the jump-cache entry for @tb at @pc may outlive a
 * flush of non-global translations: its code is on one page, which the
 * TLB holds as global.
 */
static bool tb_jmp_cache_global(CPUState *cpu, TranslationBlock *tb, vaddr pc)
{
#ifdef CONFIG_USER_ONLY
    return false;
#else
    return tcg_jc_global && tb_page_addr1(tb) == -1 && tlb_code_global(cpu, pc);
#endif
}

/*
 * The loop's steps that accel/tcg/dispatch.h exports have a second caller
 * in user mode: always inline in the loop there, as with one caller.
 */
#ifdef CONFIG_USER_ONLY
#define DISPATCH_INLINE QEMU_ALWAYS_INLINE
#else
#define DISPATCH_INLINE
#endif

/**
 * tb_lookup:
 * @cpu: CPU that will execute the returned translation block
 * @pc: guest PC
 * @cs_base: arch-specific value associated with translation block
 * @flags: arch-specific translation block flags
 * @cflags: CF_* flags
 *
 * Look up a translation block inside the QHT using @pc, @cs_base, @flags and
 * @cflags. Uses @cpu's tb_jmp_cache. Might cause an exception, so have a
 * longjmp destination ready.
 *
 * Returns: an existing translation block or NULL.
 */
bool (*tcg_foreign_pc)(CPUState *cpu, vaddr pc, bool exit);
const void *(*tcg_foreign_goto)(CPUState *cpu);
bool (*tcg_foreign_run)(CPUState *cpu);
bool (*tcg_foreign_code)(vaddr pc);
bool tcg_cpu_bound;

/* Make entry @h the one for @tb under @key. */
static void tb_jmp_cache_set(CPUJumpCache *jc, uint32_t h, vaddr key,
                             TranslationBlock *tb)
{
#ifdef CONFIG_USER_ONLY
    if (tcg_jc_code) {
        /*
         * The generated probe enters the code without looking at the TB.
         * Invalidation can't find a CF_PCREL TB's entry: leave it out.
         */
        if (tb_cflags(tb) & CF_PCREL) {
            tb_jmp_cache_clear(jc, h);
            return;
        }
        /*
         * Invalidation sets CF_INVALID under jmp_lock, then poisons the
         * entries naming the TB (tb_jmp_cache_inval_tb): an entry made
         * under the lock before is found, and none is made after.
         */
        qemu_spin_lock(&tb->jmp_lock);
        if (tb_cflags(tb) & CF_INVALID) {
            tb_jmp_cache_clear(jc, h);
        } else {
            qatomic_set(&jc->tbs[h], tb);
            qatomic_set(&jc->array[h].code, tb->tc.ptr);
            qatomic_set(&jc->array[h].pc, key);
        }
        qemu_spin_unlock(&tb->jmp_lock);
        return;
    }
#endif
    jc->array[h].pc = key;
    qatomic_set(&jc->array[h].tb, tb);
}

static inline TranslationBlock *tb_lookup(CPUState *cpu, TCGTBCPUState s,
                                          bool from_helper)
{
    TranslationBlock *tb;
    CPUJumpCache *jc;
    uint32_t hash;
    vaddr key;

    /* we should never be trying to look up an INVALID tb */
    tcg_debug_assert(!(s.cflags & CF_INVALID));

    hash = tb_jmp_cache_hash_func(s.pc);
    jc = cpu->tb_jmp_cache;

    tb = tb_jmp_cache_tb(jc, hash);
    if (likely(tb_jmp_cache_hit(jc, &jc->array[hash].pc, tb, &s))) {
        xtcg_stat_inc(from_helper ? XS_LOOKUP_PTR_JC_HIT : XS_LOOP_JC_HIT);
        goto hit;
    }

    /* Code that isn't the guest's has no TB, nor a page to probe. */
    if (unlikely(tcg_foreign_pc) && tcg_foreign_pc(cpu, s.pc, false)) {
        return NULL;
    }

    /*
     * tcg_jc_ctx: entries are made only for the TB state of the current
     * salt; in another state, move the salt on first.  The generated
     * lookup runs in the state its TB was made for (the front end sends a
     * TB that changes it to the helper), which is then the cache's.
     */
    if (tcg_jc_ctx && !tb_jmp_cache_ctx_match(jc, s)) {
        /* A one-off state (a TB of a single insn, say) isn't cached. */
        if (s.cflags & CF_COUNT_MASK) {
            return tb_htable_lookup(cpu, s);
        }
        tcg_flush_jmp_cache(cpu);
        jc->ctx_cs_base = s.cs_base;
        jc->ctx_flags = s.flags;
        jc->ctx_cflags = s.cflags;
    }

    /*
     * With x-tblookup, an entry for this pc made under an older salt (a
     * flush of the non-global translations since, a CR3 write) holds the
     * TB that was right then; it is again if it matches the current
     * state and pages, as the hash table's would.
     */
    if (tcg_ijmp_inline && tb && tcg_jcgen &&
        !((qatomic_read(&jc->array[hash].pc) ^ s.pc) &
          (jc->salt_step - 1))) {
        tb = tb_htable_lookup_stale(cpu, s, tb);
    } else {
        tb = tb_htable_lookup(cpu, s);
    }
    if (tb == NULL) {
        return NULL;
    }
    xtcg_stat_inc(from_helper ? XS_LOOKUP_PTR_HT_HIT : XS_LOOP_HT_HIT);

    key = tb_jmp_cache_key(jc, s.pc, tb_jmp_cache_global(cpu, tb, s.pc));
    tb_jmp_cache_set(jc, hash, key, tb);
#ifndef CONFIG_USER_ONLY
    set_bit(tb_jmp_cache_filter_bit(s.pc), jc->filter);
#endif

hit:
    /*
     * As long as tb is not NULL, the contents are consistent.  Therefore,
     * the virtual PC has to match for non-CF_PCREL translations.
     */
    assert((tb_cflags(tb) & CF_PCREL) || tb->pc == s.pc);
    return tb;
}

#ifdef CONFIG_USER_ONLY
TranslationBlock *cpu_exec_tb_cached(CPUState *cpu, TCGTBCPUState s)
{
    CPUJumpCache *jc = cpu->tb_jmp_cache;
    uint32_t hash = tb_jmp_cache_hash_func(s.pc);
    TranslationBlock *tb = tb_jmp_cache_tb(jc, hash);

    if (unlikely(jc->region_sample_next)) {
        return NULL;
    }
    return tb_jmp_cache_hit(jc, &jc->array[hash].pc, tb, &s) ? tb : NULL;
}
#endif

#ifdef CONFIG_USER_ONLY
TCGTBCPUState cpu_exec_tb_state(CPUState *cpu)
{
    TCGTBCPUState s = cpu->cc->tcg_ops->get_tb_cpu_state(cpu);

    s.cflags = curr_cflags(cpu);
    return s;
}
#endif

static void log_cpu_exec(vaddr pc, CPUState *cpu,
                         const TranslationBlock *tb)
{
    if (qemu_log_in_addr_range(pc)) {
        qemu_log_mask(CPU_LOG_EXEC,
                      "Trace %d: %p [%08" PRIx64
                      "/%016" VADDR_PRIx "/%08x/%08x] %s\n",
                      cpu->cpu_index, tb->tc.ptr, tb->cs_base, pc,
                      tb->flags, tb->cflags, lookup_symbol(pc));

        if (qemu_loglevel_mask(CPU_LOG_TB_CPU)) {
            FILE *logfile = qemu_log_trylock();
            if (logfile) {
                int flags = CPU_DUMP_CCOP;

                if (qemu_loglevel_mask(CPU_LOG_TB_FPU)) {
                    flags |= CPU_DUMP_FPU;
                }
                if (qemu_loglevel_mask(CPU_LOG_TB_VPU)) {
                    flags |= CPU_DUMP_VPU;
                }
                cpu_dump_state(cpu, logfile, flags);
                qemu_log_unlock(logfile);
            }
        }
    }
}

static bool check_for_breakpoints_slow(CPUState *cpu, vaddr pc,
                                       uint32_t *cflags)
{
    CPUBreakpoint *bp;
    bool match_page = false;

    /*
     * Singlestep overrides breakpoints.
     * This requirement is visible in the record-replay tests, where
     * we would fail to make forward progress in reverse-continue.
     *
     * TODO: gdb singlestep should only override gdb breakpoints,
     * so that one could (gdb) singlestep into the guest kernel's
     * architectural breakpoint handler.
     */
    if (cpu_single_stepping(cpu)) {
        return false;
    }

    QTAILQ_FOREACH(bp, &cpu->breakpoints, entry) {
        /*
         * If we have an exact pc match, trigger the breakpoint.
         * Otherwise, note matches within the page.
         */
        if (pc == bp->pc) {
            bool match_bp = false;

            if (bp->flags & BP_GDB) {
                match_bp = true;
            } else if (bp->flags & BP_CPU) {
#ifdef CONFIG_USER_ONLY
                g_assert_not_reached();
#else
                const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
                assert(tcg_ops->debug_check_breakpoint);
                match_bp = tcg_ops->debug_check_breakpoint(cpu);
#endif
            }

            if (match_bp) {
                cpu->exception_index = EXCP_DEBUG;
                return true;
            }
        } else if (((pc ^ bp->pc) & TARGET_PAGE_MASK) == 0) {
            match_page = true;
        }
    }

    /*
     * Within the same page as a breakpoint, single-step,
     * returning to helper_lookup_tb_ptr after each insn looking
     * for the actual breakpoint.
     *
     * TODO: Perhaps better to record all of the TBs associated
     * with a given virtual page that contains a breakpoint, and
     * then invalidate them when a new overlapping breakpoint is
     * set on the page.  Non-overlapping TBs would not be
     * invalidated, nor would any TB need to be invalidated as
     * breakpoints are removed.
     */
    if (match_page) {
        *cflags = (*cflags & ~CF_COUNT_MASK) | CF_NO_GOTO_TB | CF_BP_PAGE | 1;
    }
    return false;
}

static inline bool check_for_breakpoints(CPUState *cpu, vaddr pc,
                                         uint32_t *cflags)
{
    return unlikely(!QTAILQ_EMPTY(&cpu->breakpoints)) &&
        check_for_breakpoints_slow(cpu, pc, cflags);
}

/* A TB like the one described, starting at @head, for multi-block regions. */
struct region_tb_desc {
    tb_page_addr_t head;
    uint64_t cs_base;
    uint32_t flags, cflags;
};

static bool region_tb_cmp(const void *p, const void *d)
{
    const TranslationBlock *tb = p;
    const struct region_tb_desc *desc = d;

    return tb_page_addr0(tb) == desc->head &&
           ((tb_cflags(tb) & CF_PCREL) || tb->pc == desc->head) &&
           tb->cs_base == desc->cs_base &&
           tb->flags == desc->flags &&
           tb_cflags(tb) == desc->cflags;
}

/*
 * The TB whose code starts at @head, whatever virtual address it runs at
 * and wherever a second page is mapped.  A TB that isn't PC-relative is
 * only a region head in user mode, where @head is its virtual address.
 */
static TranslationBlock *region_tb_lookup(tb_page_addr_t head,
                                          uint64_t cs_base, uint32_t flags,
                                          uint32_t cflags)
{
    struct region_tb_desc desc = {
        .head = head, .cs_base = cs_base, .flags = flags, .cflags = cflags,
    };
    uint32_t h = tb_hash_func(head, cflags & CF_PCREL ? 0 : head,
                              flags, cs_base, cflags);

    return qht_lookup_custom(&tb_ctx.htable, &desc, h, region_tb_cmp);
}

bool translator_region_has_run(CPUState *cpu, const TranslationBlock *tb,
                               vaddr pc)
{
    tb_page_addr_t head = get_page_addr_code_probe(cpu_env(cpu), pc);

    return head != -1 &&
           region_tb_lookup(head, tb->cs_base, tb->flags,
                            tb_cflags(tb)) != NULL;
}

/*
 * Finding region heads (tcg_superblock): a host thread raises every vCPU's
 * exit request once per period, and the TB that leaves on it is the
 * sample.  The period starts at REGION_SAMPLE_US and doubles, up to
 * REGION_SAMPLE_US_MAX, after REGION_SAMPLE_QUIET periods in which no loop
 * was promoted; a promotion brings it back.  So the sampler's own wakeups,
 * which a virtual machine can make costly, are rare once a program's
 * loops are found.  The sample counts for the loop it belongs to: the TB itself
 * if a chained jump enters it from further on, else the earliest TB it
 * jumps back to; in a region, the loop around the region.  A jump that
 * goes further than a region reaches (two pages) is taken for a call.  A
 * loop with tcg_superblock samples becomes a region; counts halve every
 * REGION_SAMPLE_DECAY samples, so only steady hotspots get there.  The
 * sampler also ends the probation of new regions.  Nothing is added to
 * the generated code.  A vCPU that finds another holding the sample counts
 * or the region state drops its sample instead of waiting: with several
 * vCPUs there are samples to spare, and a vCPU that sleeps on a lock comes
 * back to cold caches.
 */
#define REGION_SAMPLE_US 1000
#define REGION_SAMPLE_US_MAX 4000
#define REGION_SAMPLE_QUIET 16
#define REGION_SAMPLE_DECAY 256

static unsigned region_sample_gen;
static unsigned region_promotions;
static __thread unsigned region_sample_seen;
static GHashTable *region_samples;          /* head pc -> samples */
static unsigned region_samples_total;
static QemuMutex region_sample_lock;

/*
 * A process's end may ask the sampler to stop: it parks at the top of its
 * loop, outside its read section, and stays there.
 */
static bool region_sampler_stop, region_sampler_stopped;
static int region_sampler_id;

void translator_region_sampler_park(void)
{
    qatomic_set(&region_sampler_stop, true);
}

bool translator_region_sampler_parked(int *tid)
{
    *tid = qatomic_read(&region_sampler_id);
    return !*tid || qatomic_load_acquire(&region_sampler_stopped);
}

static void *region_sampler(void *opaque)
{
    unsigned period = REGION_SAMPLE_US, quiet = 0, promotions = 0;

    qatomic_set(&region_sampler_id, qemu_get_thread_id());
    rcu_register_thread();
    for (;;) {
        CPUState *cpu;

        if (qatomic_read(&region_sampler_stop)) {
            qatomic_store_release(&region_sampler_stopped, true);
            for (;;) {
                g_usleep(G_USEC_PER_SEC);
            }
        }
        g_usleep(period);
        if (qatomic_read(&region_promotions) != promotions) {
            promotions = qatomic_read(&region_promotions);
            period = REGION_SAMPLE_US;
            quiet = 0;
        } else if (++quiet == REGION_SAMPLE_QUIET) {
            period = MIN(period * 2, REGION_SAMPLE_US_MAX);
            quiet = 0;
        }
        qatomic_inc(&region_sample_gen);
        /*
         * Under the list lock, not RCU alone: this stores to each CPU,
         * and a user may free a CPU as soon as it leaves the list.
         */
        cpu_list_lock();
        CPU_FOREACH(cpu) {
            qatomic_store_release(&cpu->neg.icount_decr.u16.high, -1);
        }
        cpu_list_unlock();
    }
    return NULL;
}

static gpointer region_sampler_init(gpointer opaque)
{
    static QemuThread thread;

    qemu_mutex_init(&region_sample_lock);
    region_samples = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                           g_free, NULL);
    qemu_thread_create(&thread, "region-sampler", region_sampler, NULL,
                       QEMU_THREAD_DETACHED);
    return NULL;
}

void translator_region_sampler_start(void)
{
    static GOnce once = G_ONCE_INIT;

    g_once(&once, region_sampler_init, NULL);
}

/*
 * The loop @tb belongs to (a region: the loop around it), or NULL: the TB
 * at its head.  TBs are compared by where their code starts, which for a
 * PC-relative TB is the only address it has.
 */
static TranslationBlock *region_sample_head(TranslationBlock *tb,
                                            bool region)
{
    tb_page_addr_t at = tb_page_addr0(tb);
    TranslationBlock *head = NULL;
    uintptr_t p;

    if (!region) {
        /* TBs are in the code buffer, which may be write-protected. */
        qemu_thread_jit_write();
        qemu_spin_lock(&tb->jmp_lock);
        for (p = tb->jmp_list_head; p; ) {
            TranslationBlock *src = (TranslationBlock *)(p & ~TB_JMP_TAG_MASK);

            if (src != tb && tb_page_addr0(src) > at &&
                tb_page_addr0(src) - at < 2 * TARGET_PAGE_SIZE) {
                head = tb;
                break;
            }
            p = src->jmp[p & TB_JMP_TAG_MASK].list_next;
        }
        qemu_spin_unlock(&tb->jmp_lock);
        if (head) {
            return head;
        }
    }
    for (int n = 0; n < tb->nb_slots; n++) {
        TranslationBlock *dst = (TranslationBlock *)
            (qatomic_read(&tb->jmp[n].dest) & ~(uintptr_t)1);

        if (dst && dst != tb && tb_page_addr0(dst) != -1 &&
            tb_page_addr0(dst) < at &&
            at - tb_page_addr0(dst) < 2 * TARGET_PAGE_SIZE &&
            (!head || tb_page_addr0(dst) < tb_page_addr0(head))) {
            head = dst;
        }
    }
    return head;
}

static void region_invalidate_tb(TranslationBlock *tb)
{
    mmap_lock();
    tb_phys_invalidate(tb, -1);
    mmap_unlock();
}

/* Invalidate the TBs starting at @head (one per second-page mapping). */
static void region_invalidate(tb_page_addr_t head, uint64_t cs_base,
                              uint32_t flags, uint32_t cflags)
{
    TranslationBlock *tb;

    while ((tb = region_tb_lookup(head, cs_base, flags, cflags))) {
        region_invalidate_tb(tb);
    }
}

/* @tb left on an exit request: a sample if the sampler asked for it. */
static void region_sample(CPUState *cpu, TranslationBlock *tb)
{
    unsigned gen = qatomic_read(&region_sample_gen);
    TranslatorRegionVerdict v[8];
    TranslationBlock *head_tb;
    uint64_t *key;
    uintptr_t n;
    tb_page_addr_t head;
    int nv, is_head;

    if (gen == region_sample_seen || tb_page_addr0(tb) == -1) {
        return;
    }
    region_sample_seen = gen;
    /* GHashTable resizes with host floating point. */
    TCG_HOST_FP_SUSPEND_GUARD(cpu);
    nv = translator_region_judge(v, ARRAY_SIZE(v));
    for (int i = 0; i < nv; i++) {
        region_invalidate(v[i].head, v[i].cs_base, v[i].flags, v[i].cflags);
    }
    /* A keyed TB (tcg_ccentry) is never sampled nor a region's head. */
    if (tcg_ccentry && tb_entry_key(tb)) {
        return;
    }
    is_head = translator_region_try_is_head(tb_page_addr0(tb));
    if (is_head < 0) {
        return;
    }
    head_tb = region_sample_head(tb, is_head);
    if (!head_tb || (tcg_ccentry && tb_entry_key(head_tb))) {
        return;
    }
    head = tb_page_addr0(head_tb);
    if (translator_region_try_is_head(head) != 0) {
        return;
    }
    if (qemu_mutex_trylock(&region_sample_lock)) {
        return;
    }
    if (++region_samples_total % REGION_SAMPLE_DECAY == 0) {
        GHashTableIter it;
        gpointer k, c;

        g_hash_table_iter_init(&it, region_samples);
        while (g_hash_table_iter_next(&it, &k, &c)) {
            if ((uintptr_t)c / 2) {
                g_hash_table_iter_replace(&it, (gpointer)((uintptr_t)c / 2));
            } else {
                g_hash_table_iter_remove(&it);
            }
        }
    }
    n = (uintptr_t)g_hash_table_lookup(region_samples, &(uint64_t){ head });
    if (++n >= tcg_superblock) {
        g_hash_table_remove(region_samples, &(uint64_t){ head });
    } else {
        key = g_new(uint64_t, 1);
        *key = head;
        g_hash_table_replace(region_samples, key, (gpointer)n);
    }
    qemu_mutex_unlock(&region_sample_lock);
    if (n >= tcg_superblock && translator_region_promote(head)) {
        qatomic_inc(&region_promotions);
        region_invalidate_tb(head_tb);
    }
}

/**
 * helper_lookup_tb_ptr: quick check for next tb
 * @env: current cpu state
 *
 * Look for an existing TB matching the current cpu state.
 * If found, return the code pointer.  If not found, return
 * the tcg epilogue so that we return into cpu_tb_exec.
 */
const void *HELPER(lookup_tb_ptr)(CPUArchState *env)
{
    CPUState *cpu = env_cpu(env);
    TranslationBlock *tb;

    /*
     * By definition we've just finished a TB, so I/O is OK.
     * Avoid the possibility of calling cpu_io_recompile() if
     * a page table walk triggered by tb_lookup() calling
     * probe_access_internal() happens to touch an MMIO device.
     * The next TB, if we chain to it, will clear the flag again.
     */
    cpu->neg.can_do_io = true;

    TCGTBCPUState s = cpu->cc->tcg_ops->get_tb_cpu_state(cpu);
    s.cflags = curr_cflags(cpu);

    if (check_for_breakpoints(cpu, s.pc, &s.cflags)) {
        cpu_loop_exit(cpu);
    }

    xtcg_stat_inc(XS_LOOKUP_PTR);
    tb = tb_lookup(cpu, s, true);
    if (tb == NULL) {
        xtcg_stat_inc(XS_LOOKUP_PTR_MISS);
        /*
         * Code that isn't the guest's: the exit to it is raised here,
         * where the lookup has just classified it, and cpu_exec_loop
         * leaves after the epilogue without looking it up again.
         */
        if (unlikely(tcg_foreign_pc) && tcg_foreign_pc(cpu, s.pc, true) &&
            tcg_foreign_goto) {
            const void *p = tcg_foreign_goto(cpu);

            if (p) {
                return p;
            }
        }
        return tcg_code_gen_epilogue;
    }

    if (qemu_loglevel_mask(CPU_LOG_TB_CPU | CPU_LOG_EXEC)) {
        log_cpu_exec(s.pc, cpu, tb);
    }

    return tb->tc.ptr;
}

/*
 * translator_lookup_and_goto_ptr's jump-cache probe, out of line, for
 * direct jumps to another page.  @cs_base and @flags are the calling TB's,
 * which the next TB must share (see translator_lookup_and_goto_ptr);
 * anything else goes to helper_lookup_tb_ptr.
 */
const void *HELPER(lookup_tb_ptr_jc)(CPUArchState *env, uint64_t pc,
                                     uint64_t cs_base, uint32_t flags)
{
    const void *ptr = HELPER(lookup_tb_ptr_jcp)(env, pc, cs_base, flags);

    return ptr ? ptr : HELPER(lookup_tb_ptr)(env);
}

/* The miss path of a guard from translator_ptr_guard() in the calling TB. */
void HELPER(ptr_respec)(CPUArchState *env, uint64_t pc)
{
#ifdef CONFIG_USER_ONLY
    TranslationBlock *tb = tcg_tb_lookup(GETPC());

    g_assert(tb);
    /* The site table is a GHashTable, which uses host floating point. */
    TCG_HOST_FP_SUSPEND_GUARD(env_cpu(env));
    ptr_guard_respec(tb, pc);
#else
    g_assert_not_reached();
#endif
}

/* TCG_XPAGE_STUB: the jump cache's layout for the backend's probe. */
void tcg_jc_layout_init(void)
{
#ifndef CONFIG_USER_ONLY
    TCGJumpCacheLayout *l = &tcg_jc_layout;

    QEMU_BUILD_BUG_ON(sizeof(((CPUJumpCache *)0)->array[0]) != 16);
    l->global = tcg_jc_global;
    l->jc_ofs = (int)offsetof(CPUState, tb_jmp_cache) -
                  (int)sizeof(CPUState);
    l->bp_ofs = (int)offsetof(CPUState, breakpoints.tqh_first) -
                  (int)sizeof(CPUState);
    l->cflags_ofs = (int)offsetof(CPUState, tcg_cflags) -
                  (int)sizeof(CPUState);
    l->salt_ofs = offsetof(CPUJumpCache, salt);
    l->gsalt_ofs = offsetof(CPUJumpCache, gsalt);
    l->entry_tb_ofs = offsetof(CPUJumpCache, array[0].tb);
    l->entry_pc_ofs = offsetof(CPUJumpCache, array[0].pc);
    l->entry_shift = 4;
    l->fold_shift = TB_JMP_FOLD_SHIFT;
    l->group_shift = TB_JMP_GROUP_SHIFT;
    l->mix_shift = TB_JMP_MIX_SHIFT;
    l->page_bits = TB_JMP_PAGE_BITS;
    l->cache_bits = TB_JMP_CACHE_BITS;
    l->tb_cs_base_ofs = offsetof(TranslationBlock, cs_base);
    l->tb_flags_ofs = offsetof(TranslationBlock, flags);
    l->tb_cflags_ofs = offsetof(TranslationBlock, cflags);
    l->tb_ptr_ofs = offsetof(TranslationBlock, tc.ptr);
    l->valid = true;
#endif
}

/*
 * The jump-cache probe of helper_lookup_tb_ptr_jc alone: NULL on a miss.
 * It reads no guest state and can't fault or leave (no page walk, no
 * breakpoint exit), so the caller needn't store the guest's globals for
 * it; the caller looks up a miss with helper_lookup_tb_ptr, which may.
 */
const void *HELPER(lookup_tb_ptr_jcp)(CPUArchState *env, uint64_t pc,
                                      uint64_t cs_base, uint32_t flags)
{
    CPUState *cpu = env_cpu(env);
    CPUJumpCache *jc = cpu->tb_jmp_cache;
    uint32_t hash = tb_jmp_cache_hash_func(pc);
    TranslationBlock *tb = tb_jmp_cache_tb(jc, hash);

    if (likely(tb &&
               tb_jmp_cache_key_match(jc, qatomic_read(&jc->array[hash].pc),
                                      pc) &&
               QTAILQ_EMPTY(&cpu->breakpoints) &&
               tb->cs_base == cs_base &&
               tb->flags == flags &&
               tb_cflags(tb) == cpu->tcg_cflags)) {
        return tb->tc.ptr;
    }
    return NULL;
}

/* Return the current PC from CPU, which may be cached in TB. */
static vaddr log_pc(CPUState *cpu, const TranslationBlock *tb)
{
    if (tb_cflags(tb) & CF_PCREL) {
        return cpu->cc->get_pc(cpu);
    } else {
        return tb->pc;
    }
}

static inline TranslationBlock *cpu_tb_exec_after(CPUState *cpu,
                                                  uintptr_t ret,
                                                  int *tb_exit);

/* Execute a TB, and fix up the CPU state afterwards if necessary */
/*
 * Disable CFI checks.
 * TCG creates binary blobs at runtime, with the transformed code.
 * A TB is a blob of binary code, created at runtime and called with an
 * indirect function call. Since such function did not exist at compile time,
 * the CFI runtime has no way to verify its signature and would fail.
 * TCG is not considered a security-sensitive part of QEMU so this does not
 * affect the impact of CFI in environment with high security requirements
 */
static inline TranslationBlock * QEMU_DISABLE_CFI
cpu_tb_exec(CPUState *cpu, TranslationBlock *itb, int *tb_exit)
{
    uintptr_t ret;
    const void *tb_ptr = itb->tc.ptr;

    if (qemu_loglevel_mask(CPU_LOG_TB_CPU | CPU_LOG_EXEC)) {
        log_cpu_exec(log_pc(cpu, itb), cpu, itb);
    }

    xtcg_stat_inc(XS_TB_EXEC);
#ifdef CONFIG_DEBUG_TCG
    /* tcg_retalign: no landing above 0 outside generated code. */
    tcg_retstack_check(cpu);
#ifdef CONFIG_USER_ONLY
    tcg_debug_assert(!cpu->neg.smc_stale);
#endif
#endif
    qemu_thread_jit_execute();
    ret = tcg_qemu_tb_exec(cpu_env(cpu), tb_ptr);
    return cpu_tb_exec_after(cpu, ret, tb_exit);
}

/*
 * After a TB's code has returned @ret: the TB it left from and how
 * (*@tb_exit), the guest PC restored if it left before starting, and the
 * single-step's debug exception raised.
 */
static inline QEMU_ALWAYS_INLINE
TranslationBlock *cpu_tb_exec_after(CPUState *cpu, uintptr_t ret,
                                    int *tb_exit)
{
    TranslationBlock *last_tb;

    cpu->neg.can_do_io = true;
    qemu_plugin_disable_mem_helpers(cpu);
    /*
     * TODO: Delay swapping back to the read-write region of the TB
     * until we actually need to modify the TB.  The read-only copy,
     * coming from the rx region, shares the same host TLB entry as
     * the code that executed the exit_tb opcode that arrived here.
     * If we insist on touching both the RX and the RW pages, we
     * double the host TLB pressure.
     */
    last_tb = tcg_splitwx_to_rw((void *)(ret & ~TB_EXIT_MASK));
    *tb_exit = ret & TB_EXIT_MASK;
    xtcg_stat_inc(*tb_exit == TB_EXIT_REQUESTED ? XS_EXIT_REQUESTED :
                  last_tb ? XS_EXIT_NOCHAIN : XS_EXIT_NOTB);

    trace_exec_tb_exit(last_tb, *tb_exit);

    if (*tb_exit == TB_EXIT_REQUESTED) {
        /* We didn't start executing this TB (eg because the instruction
         * counter hit zero); we must restore the guest PC to the address
         * of the start of the TB.
         */
        const CPUClass *cc = cpu->cc;
        const TCGCPUOps *tcg_ops = cc->tcg_ops;

#ifdef CONFIG_USER_ONLY
        /* The TB's code check failed, or it is about to change its code. */
        if (unlikely(cpu->neg.smc_stale)) {
            unsigned why = cpu->neg.smc_stale;

            cpu->neg.smc_stale = 0;
            if (why >= SMC_STALE_INSN) {
                tb_smc_store_exit(cpu, last_tb, why - SMC_STALE_INSN);
            }
            tb_smc_stale_exit(cpu, last_tb);
        }
#endif

        if (tcg_ops->synchronize_from_tb) {
            tcg_ops->synchronize_from_tb(cpu, last_tb);
        } else {
            tcg_debug_assert(!(tb_cflags(last_tb) & CF_PCREL));
            assert(cc->set_pc);
            cc->set_pc(cpu, last_tb->pc);
        }
        if (qemu_loglevel_mask(CPU_LOG_EXEC)) {
            vaddr pc = log_pc(cpu, last_tb);
            if (qemu_log_in_addr_range(pc)) {
                qemu_log("Stopped execution of TB chain before %p [%016"
                         VADDR_PRIx "] %s\n",
                         last_tb->tc.ptr, pc, lookup_symbol(pc));
            }
        }
    } else {
        /*
         * If gdb single-step, and we haven't raised another exception,
         * raise a debug exception.  Single-step with another exception
         * is handled in cpu_handle_exception.
         */
        if (unlikely(cpu_single_stepping(cpu)) && cpu->exception_index == -1) {
            cpu->exception_index = EXCP_DEBUG;
            cpu_loop_exit(cpu);
        }
    }

    return last_tb;
}


static void cpu_exec_enter(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

    if (tcg_ops->cpu_exec_enter) {
        tcg_ops->cpu_exec_enter(cpu);
    }
}

static void cpu_exec_exit(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

    if (tcg_ops->cpu_exec_exit) {
        tcg_ops->cpu_exec_exit(cpu);
    }
}

void cpu_exec_longjmp_cleanup(CPUState *cpu)
{
    /* Non-buggy compilers preserve this; assert the correct value. */
    g_assert(cpu == current_cpu);
    xtcg_stat_inc(XS_LONGJMP);
    tcg_retstack_settle(cpu);

#ifdef CONFIG_USER_ONLY
    clear_helper_retaddr();
    cpu->smc_check_tb = NULL;
    cpu->neg.smc_stale = 0;
    tb_gen_abort();
    mmap_lock_reset();
#else
    /*
     * For softmmu, a tlb_fill fault during translation will land here,
     * and we need to release any page locks held.  In system mode we
     * have one tcg_ctx per thread, so we know it was this cpu doing
     * the translation.
     *
     * Alternative 1: Install a cleanup to be called via an exception
     * handling safe longjmp.  It seems plausible that all our hosts
     * support such a thing.  We'd have to properly register unwind info
     * for the JIT for EH, rather that just for GDB.
     *
     * Alternative 2: Set and restore cpu->jmp_env in tb_gen_code to
     * capture the cpu_loop_exit longjmp, perform the cleanup, and
     * jump again to arrive here.
     */
    if (tcg_ctx->gen_tb) {
        tb_unlock_pages(tcg_ctx->gen_tb);
        tcg_ctx->gen_tb = NULL;
    }
#endif
    if (bql_locked()) {
        bql_unlock();
    }
    tcg_host_fp_unwind(cpu);
    assert_no_pages_locked();
}

void cpu_exec_step_atomic(CPUState *cpu)
{
    TranslationBlock *tb;
    int tb_exit;
    /* Whether cpu_exec_enter ran: volatile, as it's read after a longjmp. */
    volatile bool entered = false;

    if (sigsetjmp(cpu->jmp_env, 0) == 0) {
        start_exclusive();
        g_assert(cpu == current_cpu);
        g_assert(!cpu->running);
        cpu->running = true;

        TCGTBCPUState s = cpu->cc->tcg_ops->get_tb_cpu_state(cpu);
        s.cflags = curr_cflags(cpu);

        /* Execute in a serial context. */
        s.cflags &= ~CF_PARALLEL;
        /* After 1 insn, return and release the exclusive lock. */
        s.cflags |= CF_NO_GOTO_TB | CF_NO_GOTO_PTR |
                    CF_NOIRQ | CF_STEP_ATOMIC | 1;

        /*
         * No need to check_for_breakpoints here.
         * We only arrive in cpu_exec_step_atomic after beginning execution
         * of an insn that includes an atomic operation we can't handle.
         * Any breakpoint for this insn will have been recognized earlier.
         */

        tb = tb_lookup(cpu, s, false);
        if (tb == NULL) {
            tb = tb_gen_code(cpu, s);
        }

        cpu_exec_enter(cpu);
        entered = true;
        /* execute the generated code */
        trace_exec_tb(tb, s.pc);
        cpu_tb_exec(cpu, tb, &tb_exit);
        cpu_exec_exit(cpu);
    } else {
        cpu_exec_longjmp_cleanup(cpu);
        /*
         * The insn raised an exception: undo cpu_exec_enter as cpu_exec
         * does when it leaves.  Otherwise the state cpu_exec_enter moved
         * out of the architectural registers (x86: the arithmetic flags,
         * held as cc_src/cc_op) is lost: the signal frame or exception
         * frame, and the next cpu_exec_enter, read eflags without them.
         */
        if (entered) {
            cpu_exec_exit(cpu);
        }
    }

    /*
     * As we start the exclusive region before codegen we must still
     * be in the region if we longjump out of either the codegen or
     * the execution.
     */
    g_assert(cpu_in_exclusive_context(cpu));
    cpu->running = false;
    end_exclusive();
}

void tb_set_jmp_target(TranslationBlock *tb, int n, uintptr_t addr)
{
    /*
     * Get the rx view of the structure, from which we find the
     * executable code address, and tb_target_set_jmp_target can
     * produce a pc-relative displacement to jmp_target_addr[n].
     */
    const TranslationBlock *c_tb = tcg_splitwx_to_rx(tb);
    uintptr_t offset = tb->jmp[n].insn_offset;
    uintptr_t jmp_rx = (uintptr_t)tb->tc.ptr + offset;
    uintptr_t jmp_rw = jmp_rx - tcg_splitwx_diff;

    tb->jmp[n].target_addr = addr;
    tb_target_set_jmp_target(c_tb, n, jmp_rx, jmp_rw);
}

static inline void tb_add_jump(TranslationBlock *tb, int n,
                               TranslationBlock *tb_next)
{
    xtcg_stat_inc(XS_TB_ADD_JUMP);
    uintptr_t old;

    qemu_thread_jit_write();
    assert(n < tb->nb_slots);
    qemu_spin_lock(&tb_next->jmp_lock);

    /* make sure the destination TB is valid */
    if (tb_next->cflags & CF_INVALID) {
        goto out_unlock_next;
    }
#ifdef CONFIG_USER_ONLY
    /* A page with breakpoints is entered by a lookup, which checks. */
    if (((tb_page_addr0(tb) ^ tb_page_addr0(tb_next)) & TARGET_PAGE_MASK) &&
        tcg_breakpoint_page(tb_page_addr0(tb_next))) {
        goto out_unlock_next;
    }
#endif
    /* Atomically claim the jump destination slot only if it was NULL */
    old = qatomic_cmpxchg(&tb->jmp[n].dest, (uintptr_t)NULL,
                          (uintptr_t)tb_next);
    if (old) {
        qemu_spin_unlock(&tb_next->jmp_lock);
        /*
         * Linked to tb_next already, yet left through the slot: the old
         * insn, its link's synchronization still waiting.
         */
        if (old == (uintptr_t)tb_next) {
            flush_idcache_pending();
        }
        return;
    }

    /* patch the native jump address */
    tb_set_jmp_target(tb, n, (uintptr_t)tb_next->tc.ptr);

    /* add in TB jmp list */
    tb->jmp[n].list_next = tb_next->jmp_list_head;
    tb_next->jmp_list_head = (uintptr_t)tb | n;

    qemu_spin_unlock(&tb_next->jmp_lock);

    qemu_log_mask(CPU_LOG_EXEC, "Linking TBs %p index %d -> %p\n",
                  tb->tc.ptr, n, tb_next->tc.ptr);
    if (unlikely(tcg_cache_trace)) {
        tcg_cache_trace_event("link", tb, n, tb_next);
    }
    return;

 out_unlock_next:
    qemu_spin_unlock(&tb_next->jmp_lock);
}

/*
 * tcg_ccentry: the entry key @last_tb's exit @tb_exit requires of the TB
 * it links to (TBJmpSlot.key), or 0.
 */
static inline unsigned tb_slot_key(const TranslationBlock *last_tb,
                                   int tb_exit)
{
    if (tb_exit < 0 || tb_exit == TB_EXIT_REQUESTED ||
        tb_exit >= last_tb->nb_slots) {
        return 0;
    }
    return last_tb->jmp[tb_exit].key;
}

/*
 * tcg_ccentry: after an unlinked exit through a keyed slot, the TB with
 * that key at @s, from the hash table (the jump cache holds TBs for the
 * CPU state alone), translated if missing; NULL for an unkeyed exit, or a
 * destination that isn't guest code (the ordinary lookup classifies and
 * leaves for it).  The exit's path stored the state the key names, so
 * running the TB unlinked is right too.
 */
static TranslationBlock *tb_keyed(CPUState *cpu, TranslationBlock *last_tb,
                                  int tb_exit, TCGTBCPUState s)
{
    unsigned key;
    TranslationBlock *tb;

    if (!tcg_ccentry || !last_tb) {
        return NULL;
    }
    key = tb_slot_key(last_tb, tb_exit);
    if (!key ||
        (unlikely(tcg_foreign_pc) && tcg_foreign_pc(cpu, s.pc, false))) {
        return NULL;
    }
    s.cs_base |= (uint64_t)key << TB_ENTRY_KEY_SHIFT;
    tb = tb_htable_lookup(cpu, s);
    return tb ? tb : tb_gen_code(cpu, s);
}

/* Link @last_tb's exit *@tb_exit to @tb, and its dead slot's too. */
static inline QEMU_ALWAYS_INLINE
void tb_link(TranslationBlock *last_tb, const int *tb_exit,
             TranslationBlock *tb)
{
    /* A keyed slot links only to a TB with its key, others to none. */
    if (unlikely(tcg_ccentry)) {
        if (tb_slot_key(last_tb, *tb_exit) != tb_entry_key(tb)) {
            return;
        }
        if (tb_entry_key(tb)) {
            tb_add_jump(last_tb, *tb_exit, tb);
            return;
        }
    }
    tb_add_jump(last_tb, *tb_exit, tb);
    /* Its goto_tb_dead too, if tb writes them first. */
    if (last_tb->jmp[*tb_exit].dead && tb->chain_dead_in) {
        tb_add_jump(last_tb, last_tb->jmp[*tb_exit].dead - 1, tb);
    }
}

#ifdef CONFIG_USER_ONLY
TranslationBlock *cpu_exec_tb_keyed(CPUState *cpu, TranslationBlock *last_tb,
                                    int tb_exit, TCGTBCPUState s)
{
    return tb_keyed(cpu, last_tb, tb_exit, s);
}

void cpu_exec_tb_link(TranslationBlock *last_tb, int tb_exit,
                      TranslationBlock *tb)
{
    tb_link(last_tb, &tb_exit, tb);
}
#endif

#ifndef CONFIG_USER_ONLY
static bool cpu_poll_while_halted(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

    if (tcg_ops->poll_during_halt) {
        if (!tcg_ops->poll_during_halt(cpu)) {
            return false;
        }
    } else if (!cpu_has_work(cpu)) {
        return false;
    }

    if (tcg_ops->leaving_halt) {
        tcg_ops->leaving_halt(cpu);
    }

    cpu->halted = 0; /* allow execution */

    return true;
}
#endif /* !CONFIG_USER_ONLY */

static inline void cpu_handle_debug_exception(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
    CPUWatchpoint *wp;

    if (!cpu->watchpoint_hit) {
        QTAILQ_FOREACH(wp, &cpu->watchpoints, entry) {
            wp->flags &= ~BP_WATCHPOINT_HIT;
        }
    }

    if (tcg_ops->debug_excp_handler) {
        tcg_ops->debug_excp_handler(cpu);
    }
}

static inline DISPATCH_INLINE
bool cpu_handle_exception(CPUState *cpu, int *excp)
{
    if (cpu->exception_index < 0) {
#ifndef CONFIG_USER_ONLY
        if (replay_has_exception()
            && cpu->neg.icount_decr.u16.low + cpu->icount_extra == 0) {
            /* Execute just one insn to trigger exception pending in the log */
            cpu->cflags_next_tb = (curr_cflags(cpu) & ~CF_USE_ICOUNT)
                | CF_NOIRQ | 1;
        }
#endif
        return false;
    }

    xtcg_hist_inc(XH_EXCP, xtcg_excp_bucket(cpu->exception_index));
    if (cpu->exception_index >= EXCP_INTERRUPT) {
        /* exit request from the cpu execution loop */
        *excp = cpu->exception_index;
        if (*excp == EXCP_DEBUG) {
            cpu_handle_debug_exception(cpu);
        }
        cpu->exception_index = -1;
        return true;
    }

    xtcg_stat_inc(XS_EXCEPTION);
#if defined(CONFIG_USER_ONLY)
    /*
     * If user mode only, we simulate a fake exception which will be
     * handled outside the cpu execution loop.
     */
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
    if (tcg_ops->fake_user_interrupt) {
        tcg_ops->fake_user_interrupt(cpu);
    }
    *excp = cpu->exception_index;
    cpu->exception_index = -1;
    return true;
#else
    if (replay_exception()) {
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

        bql_lock();
        tcg_ops->do_interrupt(cpu);
        bql_unlock();
        cpu->exception_index = -1;

        if (unlikely(cpu_single_stepping(cpu))) {
            /*
             * After processing the exception, ensure an EXCP_DEBUG is
             * raised when single-stepping so that GDB doesn't miss the
             * next instruction.
             */
            *excp = EXCP_DEBUG;
            cpu_handle_debug_exception(cpu);
            return true;
        }
    } else if (!replay_has_interrupt()) {
        /* give a chance to iothread in replay mode */
        *excp = EXCP_INTERRUPT;
        return true;
    }
#endif

    return false;
}

#ifdef CONFIG_USER_ONLY
bool cpu_exec_exception(CPUState *cpu, int *excp)
{
    return cpu_handle_exception(cpu, excp);
}
#endif

void tcg_kick_vcpu_thread(CPUState *cpu)
{
    /*
     * Ensure cpu_exec will see the reason why the exit request was set.
     * FIXME: this is not always needed.  Other accelerators instead
     * read interrupt_request and set exit_request on demand from the
     * CPU thread; see kvm_arch_pre_run() for example.
     */
    qatomic_store_release(&cpu->exit_request, true);

    /* Ensure cpu_exec will see the exit request after TCG has exited.  */
    qatomic_store_release(&cpu->neg.icount_decr.u16.high, -1);
}

static inline bool icount_exit_request(CPUState *cpu)
{
    if (!icount_enabled()) {
        return false;
    }
    if (cpu->cflags_next_tb != -1 && !(cpu->cflags_next_tb & CF_USE_ICOUNT)) {
        return false;
    }
    return cpu->neg.icount_decr.u16.low + cpu->icount_extra == 0;
}

static inline DISPATCH_INLINE
bool cpu_handle_interrupt(CPUState *cpu, TranslationBlock **last_tb)
{
    /*
     * If we have requested custom cflags with CF_NOIRQ we should
     * skip checking here. Any pending interrupts will get picked up
     * by the next TB we execute under normal cflags.
     */
    if (cpu->cflags_next_tb != -1 && cpu->cflags_next_tb & CF_NOIRQ) {
        return false;
    }

    /* Clear the interrupt flag now since we're processing
     * cpu->interrupt_request and cpu->exit_request.
     * Ensure zeroing happens before reading cpu->exit_request or
     * cpu->interrupt_request (see also store-release in
     * tcg_kick_vcpu_thread())
     */
    qatomic_set_mb(&cpu->neg.icount_decr.u16.high, 0);

#ifdef CONFIG_USER_ONLY
    assert(!cpu_test_interrupt(cpu, ~0));
#else
    if (unlikely(cpu_test_interrupt(cpu, ~0))) {
        TCG_HOST_FP_SUSPEND_GUARD(cpu);

        bql_lock();
        if (cpu_test_interrupt(cpu, CPU_INTERRUPT_DEBUG)) {
            cpu_reset_interrupt(cpu, CPU_INTERRUPT_DEBUG);
            cpu->exception_index = EXCP_DEBUG;
            bql_unlock();
            return true;
        }
        if (replay_mode == REPLAY_MODE_PLAY && !replay_has_interrupt()) {
            /* Do nothing */
        } else if (cpu_test_interrupt(cpu, CPU_INTERRUPT_HALT)) {
            replay_interrupt();
            cpu_reset_interrupt(cpu, CPU_INTERRUPT_HALT);
            cpu->halted = 1;
            cpu->exception_index = EXCP_HLT;
            bql_unlock();
            return true;
        } else {
            const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
            int interrupt_request = cpu->interrupt_request;

            if (cpu_test_interrupt(cpu, CPU_INTERRUPT_RESET)) {
                replay_interrupt();
                tcg_ops->cpu_exec_reset(cpu);
                bql_unlock();
                return true;
            }

            if (unlikely(cpu->singlestep_flags & SSTEP_NOIRQ)) {
                /* Mask out external interrupts for this step. */
                interrupt_request &= ~CPU_INTERRUPT_SSTEP_MASK;
            }

            /*
             * The target hook has 3 exit conditions:
             * False when the interrupt isn't processed,
             * True when it is, and we should restart on a new TB,
             * and via longjmp via cpu_loop_exit.
             */
            if (tcg_ops->cpu_exec_interrupt(cpu, interrupt_request)) {
                xtcg_stat_inc(XS_INTERRUPT);
                if (!tcg_ops->need_replay_interrupt ||
                    tcg_ops->need_replay_interrupt(interrupt_request)) {
                    replay_interrupt();
                }
                /*
                 * After processing the interrupt, ensure an EXCP_DEBUG is
                 * raised when single-stepping so that GDB doesn't miss the
                 * next instruction.
                 */
                if (unlikely(cpu_single_stepping(cpu))) {
                    cpu->exception_index = EXCP_DEBUG;
                    bql_unlock();
                    return true;
                }
                cpu->exception_index = -1;
                *last_tb = NULL;
            }
        }
        if (cpu_test_interrupt(cpu, CPU_INTERRUPT_EXITTB)) {
            cpu_reset_interrupt(cpu, CPU_INTERRUPT_EXITTB);
            /* ensure that no TB jump will be modified as
               the program flow was changed */
            *last_tb = NULL;
        }

        /* If we exit via cpu_loop_exit/longjmp it is reset in cpu_exec */
        bql_unlock();
    }
#endif /* !CONFIG_USER_ONLY */

    /*
     * Finally, check if we need to exit to the main loop.
     * The corresponding store-release is in cpu_exit.
     */
    if (unlikely(qatomic_load_acquire(&cpu->exit_request)) || icount_exit_request(cpu)) {
        if (cpu->exception_index == -1) {
            cpu->exception_index = EXCP_INTERRUPT;
        }
        return true;
    }

    return false;
}

#ifdef CONFIG_USER_ONLY
bool cpu_exec_interrupted(CPUState *cpu, TranslationBlock **last_tb)
{
    return cpu_handle_interrupt(cpu, last_tb);
}
#endif

/*
 * The loop's work after a TB: *@last_tb for the next TB's link, the
 * region sample on a requested exit, the icount budget refilled.
 */
static inline QEMU_ALWAYS_INLINE
void cpu_loop_tb_after(CPUState *cpu, TranslationBlock *tb,
                       TranslationBlock **last_tb, int *tb_exit)
{
    if (*tb_exit != TB_EXIT_REQUESTED) {
        *last_tb = tb;
        /* A TB that checks the request on its exits left on it. */
        if (tcg_superblock && unlikely(cpu_loop_exit_requested(cpu))) {
            if (tb) {
                region_sample(cpu, tb);
            } else if (tcg_edge_sys) {
                cpu->tb_jmp_cache->region_sample_next = true;
            }
        }
        return;
    }

    *last_tb = NULL;
#ifdef CONFIG_USER_ONLY
    if (!cpu_loop_exit_requested(cpu)) {
        /* The count of a TB with DisasContextBase::smc_poll ran out. */
        TCG_HOST_FP_SUSPEND_GUARD(cpu);

        cpu->neg.icount_decr.u16.low = 0xffff;
        tcg_smc_tracker->poll();
        return;
    }
#endif
    if (tcg_superblock) {
        region_sample(cpu, tb);
    }
    if (cpu_loop_exit_requested(cpu)) {
        /* Something asked us to stop executing chained TBs; just
         * continue round the main loop. Whatever requested the exit
         * will also have set something else (eg exit_request or
         * interrupt_request) which will be handled by
         * cpu_handle_interrupt.  cpu_handle_interrupt will also
         * clear cpu->icount_decr.u16.high.
         */
        return;
    }

    /* Instruction counter expired.  */
    assert(icount_enabled());
#ifndef CONFIG_USER_ONLY
    /* Ensure global icount has gone forward */
    icount_update(cpu);
    /* Refill decrementer and continue execution.  */
    int32_t insns_left = MIN(0xffff, cpu->icount_budget);
    cpu->neg.icount_decr.u16.low = insns_left;
    cpu->icount_extra = cpu->icount_budget - insns_left;

    /*
     * If the next tb has more instructions than we have left to
     * execute we need to ensure we find/generate a TB with exactly
     * insns_left instructions in it.
     */
    if (insns_left > 0 && insns_left < tb->icount)  {
        assert(insns_left <= CF_COUNT_MASK);
        assert(cpu->icount_extra == 0);
        cpu->cflags_next_tb = (tb->cflags & ~CF_COUNT_MASK) | insns_left;
    }
#endif
}

static inline void cpu_loop_exec_tb(CPUState *cpu, TranslationBlock *tb,
                                    vaddr pc, TranslationBlock **last_tb,
                                    int *tb_exit)
{
    trace_exec_tb(tb, pc);
    tb = cpu_tb_exec(cpu, tb, tb_exit);
    cpu_loop_tb_after(cpu, tb, last_tb, tb_exit);
}

#ifdef CONFIG_USER_ONLY
TranslationBlock *cpu_exec_tb_done(CPUState *cpu, uintptr_t ret,
                                   TranslationBlock **last_tb, int *tb_exit)
{
    TranslationBlock *tb = cpu_tb_exec_after(cpu, ret, tb_exit);

    cpu_loop_tb_after(cpu, tb, last_tb, tb_exit);
    return tb;
}
#endif

/* main execution loop */

static int __attribute__((noinline))
cpu_exec_loop(CPUState *cpu, SyncClocks *sc)
{
    int excp;

    /* if an exception is pending, we execute it here */
    while (!cpu_handle_exception(cpu, &excp)) {
        TranslationBlock *last_tb = NULL;
        int tb_exit = 0;

        while (!cpu_handle_interrupt(cpu, &last_tb)) {
            TranslationBlock *tb;
            TCGTBCPUState s;

#ifndef CONFIG_USER_ONLY
            /*
             * tcg_edge_sys: TBs needn't check the exit request on entry,
             * so the main loop doesn't enter one with a request pending
             * (an interrupt that handling the last one raised, say): it
             * handles it first, as a TB's entry check would have; not
             * before a TB that must run uninterrupted (CF_NOIRQ), which
             * cpu_handle_interrupt leaves the request to.
             */
            if (tcg_edge_sys && tcg_region && !icount_enabled() &&
                unlikely(cpu_loop_exit_requested(cpu)) &&
                !(cpu->cflags_next_tb != -1 &&
                  (cpu->cflags_next_tb & CF_NOIRQ))) {
                continue;
            }
#endif
            s = cpu->cc->tcg_ops->get_tb_cpu_state(cpu);
            s.cflags = cpu->cflags_next_tb;

            /*
             * When requested, use an exact setting for cflags for the next
             * execution.  This is used for icount, precise smc, and stop-
             * after-access watchpoints.  Since this request should never
             * have CF_INVALID set, -1 is a convenient invalid value that
             * does not require tcg headers for cpu_common_reset.
             */
            if (s.cflags == -1) {
                s.cflags = curr_cflags(cpu);
            } else {
                cpu->cflags_next_tb = -1;
            }

            if (check_for_breakpoints(cpu, s.pc, &s.cflags)) {
                break;
            }

            /*
             * tcg_ccentry: after an unlinked exit through a keyed slot, the
             * TB with that key, from the hash table only: the jump cache
             * holds TBs for the CPU state alone.  The exit's path stored
             * the state the key names, so running it unlinked is right too.
             */
            tb = tb_keyed(cpu, last_tb, tb_exit, s);
            if (tb) {
                goto have_tb;
            }

            xtcg_stat_inc(XS_LOOP_LOOKUP);
            tb = tb_lookup(cpu, s, false);
            if (tb == NULL && unlikely(tcg_foreign_pc) &&
                tcg_foreign_pc(cpu, s.pc, true)) {
                if (unlikely(tcg_foreign_run) && tcg_foreign_run(cpu)) {
                    last_tb = NULL;
                    continue;
                }
                /* Out through cpu_handle_exception, no fault. */
                break;
            }
            if (tb == NULL) {
                CPUJumpCache *jc;
                uint32_t h;

                tb = tb_gen_code(cpu, s);

                /*
                 * We add the TB in the virtual pc hash table
                 * for the fast lookup
                 */
                h = tb_jmp_cache_hash_func(s.pc);
                jc = cpu->tb_jmp_cache;
                if (!tcg_jc_ctx || tb_jmp_cache_ctx_match(jc, s)) {
                    tb_jmp_cache_set(jc, h,
                                     tb_jmp_cache_key(jc, s.pc,
                                        tb_jmp_cache_global(cpu, tb, s.pc)),
                                     tb);
#ifndef CONFIG_USER_ONLY
                    set_bit(tb_jmp_cache_filter_bit(s.pc), jc->filter);
#endif
                }
            }

        have_tb:
#ifndef CONFIG_USER_ONLY
            /*
             * We don't take care of direct jumps when address mapping
             * changes in system emulation.  So it's not safe to make a
             * direct jump to a TB spanning two pages because the mapping
             * for the second page can change.
             */
            if (tb_page_addr1(tb) != -1) {
                last_tb = NULL;
            }
#endif
            /* See if we can patch the calling TB. */
            if (last_tb) {
                tb_link(last_tb, &tb_exit, tb);
            }

            if (unlikely(cpu->tb_jmp_cache->region_sample_next)) {
                cpu->tb_jmp_cache->region_sample_next = false;
                region_sample(cpu, tb);
            }
            cpu_loop_exec_tb(cpu, tb, s.pc, &last_tb, &tb_exit);

            /*
             * An exit to code that isn't the guest's, raised by
             * helper_lookup_tb_ptr: out through cpu_handle_exception, as
             * from the lookup above.  Nothing else leaves a TB normally
             * with an exception pending.
             */
            if (unlikely(tcg_foreign_pc) && cpu->exception_index >= 0) {
                if (unlikely(tcg_foreign_run) && tcg_foreign_run(cpu)) {
                    last_tb = NULL;
                    continue;
                }
                break;
            }

            /* Try to align the host and virtual clocks
               if the guest is in advance */
            align_clocks(sc, cpu);
        }
    }
    return excp;
}

static int cpu_exec_setjmp(CPUState *cpu, SyncClocks *sc)
{
    /* Prepare setjmp context for exception handling. */
    if (unlikely(sigsetjmp(cpu->jmp_env, 0) != 0)) {
        cpu_exec_longjmp_cleanup(cpu);
    }

    return cpu_exec_loop(cpu, sc);
}

int cpu_exec(CPUState *cpu)
{
    struct rcu_reader_data *rcu;
    int excp;
    SyncClocks sc = { 0 };

    /* replay_interrupt may need current_cpu */
    if (!tcg_cpu_bound) {
        current_cpu = cpu;
    }

#ifndef CONFIG_USER_ONLY
    if (cpu->halted) {
        if (!cpu_poll_while_halted(cpu)) {
            return EXCP_HALTED;
        }
        assert(!cpu->halted);
    }
#endif

    rcu = get_ptr_rcu_reader();
    rcu_read_lock_reader(rcu);
    cpu_exec_enter(cpu);

    /*
     * Calculate difference between guest clock and host clock.
     * This delay includes the delay of the last cycle, so
     * what we have to do is sleep until it is 0. As for the
     * advance/delay we gain here, we try to fix it next time.
     */
    init_delay_params(&sc, cpu);

    excp = cpu_exec_setjmp(cpu, &sc);

    cpu_exec_exit(cpu);
    rcu_read_unlock_reader(rcu);
    return excp;
}

/*
 * The return stack's ring and the guards around it.  Windows charges for
 * committed memory that is never used, so there the guards stay reserved.
 */
static char *retring_reserve(size_t len)
{
#ifdef _WIN32
    char *p = VirtualAlloc(NULL, len, MEM_RESERVE, PAGE_NOACCESS);

    return p ? p : MAP_FAILED;
#else
    return mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif
}

static bool retring_commit(char *ring)
{
#ifdef _WIN32
    return VirtualAlloc(ring, TCG_RETSTACK_SIZE, MEM_COMMIT, PAGE_READWRITE);
#else
    return !mprotect(ring, TCG_RETSTACK_SIZE, PROT_READ | PROT_WRITE);
#endif
}

bool tcg_exec_realizefn(CPUState *cpu, Error **errp)
{
    static bool tcg_target_initialized;

    if (!tcg_target_initialized) {
        /* Check mandatory TCGCPUOps handlers */
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
#ifndef CONFIG_USER_ONLY
        assert(tcg_ops->cpu_exec_interrupt);
        assert(tcg_ops->cpu_exec_reset);
        assert(tcg_ops->pointer_wrap);
#endif /* !CONFIG_USER_ONLY */
        assert(tcg_ops->translate_code);
        assert(tcg_ops->get_tb_cpu_state);
        assert(tcg_ops->mmu_index);
#ifndef CONFIG_USER_ONLY
        if (tcg_prologue_deferred) {
            /*
             * Pin guest registers if no plugin, which would read them
             * from env, is loaded (plugins are loaded before the vCPUs
             * are created); then the prologue, which loads and stores
             * the pinned ones.
             */
            tcg_pin_user = tcg_pin && !qemu_plugins_loaded();
        }
#endif
        tcg_ops->initialize();
#ifndef CONFIG_USER_ONLY
        if (tcg_prologue_deferred) {
            tcg_prologue_init();
            tcg_prologue_deferred = false;
        }
        /* Once the front end has said where the return stack lives. */
        tcg_retstack_env = tcg_sysret && tcg_retstack && tcg_retsp_off &&
                           tcg_retep_off && tcg_jc_layout.valid;
#endif
        tcg_target_initialized = true;
    }

    /* Pick up one-insn-per-tb and -d nochain from the command line. */
    tcg_update_cflags(cpu);

    cpu->tb_jmp_cache = qemu_memalign(TB_JMP_CACHE_ALIGN,
                                      sizeof(CPUJumpCache));
    memset(cpu->tb_jmp_cache, 0, sizeof(CPUJumpCache));
    cpu->tb_jmp_cache->gsalt = TB_JMP_GSALT_BASE;
#ifdef CONFIG_USER_ONLY
    /*
     * tcg_ijlean: the TBs beside the entries; an empty entry's key is the
     * poison, not 0.
     */
    if (tcg_jc_code) {
        cpu->tb_jmp_cache->tbs = g_new0(TranslationBlock *,
                                        TB_JMP_CACHE_SIZE);
        for (int i = 0; i < TB_JMP_CACHE_SIZE; i++) {
            tb_jmp_cache_clear(cpu->tb_jmp_cache, i);
        }
    }
#endif
    if (tcg_retstack_env) {
        /* A ring aligned to its size, which wraps (tcg_out_push_ret). */
        cpu->tb_jmp_cache->retring = qemu_memalign(TCG_RETSTACK_SIZE,
                                                   TCG_RETSTACK_SIZE);
        tcg_retstack_reset(cpu);
    } else if (tcg_retstack && tcg_retsp_off) {
        /*
         * A guard page at each end, the ring aligned to twice its size
         * (TCG_RETSTACK_MAP_SIZE).
         */
        size_t page = qemu_real_host_page_size();
        size_t len = TCG_RETSTACK_MAP_SIZE(page);
        char *p = retring_reserve(len);
        char *ring = p == MAP_FAILED ? NULL :
            (char *)ROUND_UP((uintptr_t)p + page, 2 * TCG_RETSTACK_SIZE);

        if (ring && retring_commit(ring)) {
            cpu->tb_jmp_cache->retring = ring;
            cpu->tb_jmp_cache->retmap = p;
            tcg_retstack_reset(cpu);
        } else {
            if (p != MAP_FAILED) {
                munmap(p, len);
            }
            /*
             * Generated code pushes and pops with the top in
             * tcg_retstack_reg, so it needs a ring.  Before the prologue
             * has taken a register for it, the return stack goes off for
             * good; after, this vCPU can't run.
             */
            if (tcg_retstack_reg < 0) {
                tcg_retstack = false;
            } else {
                qemu_vfree(cpu->tb_jmp_cache);
                cpu->tb_jmp_cache = NULL;
                error_setg(errp, "no memory for the return stack's ring");
                return false;
            }
        }
    }
    if (tcg_jcgen) {
        cpu->tb_jmp_cache->salt_step =
            1ull << cpu->cc->tcg_ops->jmp_cache_salt_shift(cpu);
    }
    /*
     * tcg_ijlean's poison keys differ from the slot's in the low bits, which
     * the salts must leave alone (tb_jmp_cache_poison).
     */
    assert(!tcg_jc_code ||
           cpu->tb_jmp_cache->salt_step >= TB_JMP_CACHE_SIZE);
    tlb_init(cpu);
#ifndef CONFIG_USER_ONLY
    tcg_iommu_init_notifier_list(cpu);
#endif /* !CONFIG_USER_ONLY */
    /* qemu_plugin_vcpu_init_hook delayed until cpu_index assigned. */

    return true;
}

/* undo the initializations in reverse order */
static void tb_jmp_cache_free(CPUJumpCache *jc)
{
#ifdef CONFIG_USER_ONLY
    g_free(jc->tbs);
#endif
    if (tcg_retstack_env) {
        qemu_vfree(jc->retring);
    } else if (jc->retring) {
        munmap(jc->retmap, TCG_RETSTACK_MAP_SIZE(qemu_real_host_page_size()));
    }
    qemu_vfree(jc);
}

void tcg_exec_unrealizefn(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    tcg_iommu_free_notifier_list(cpu);
#endif /* !CONFIG_USER_ONLY */

    tlb_destroy(cpu);
    call_rcu(cpu->tb_jmp_cache, tb_jmp_cache_free, rcu);
}
