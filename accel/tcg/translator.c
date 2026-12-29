/*
 * Generic intermediate code generation.
 *
 * Copyright (C) 2016-2017 Lluís Vilanova <vilanova@ac.upc.edu>
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "tcg/tcg-cache.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "accel/tcg/cpu-ldst-common.h"
#include "accel/tcg/cpu-mmu-index.h"
#include "exec/target_page.h"
#include "exec/translator.h"
#include "tcg/startup.h"
#include "exec/icount.h"
#ifdef CONFIG_USER_ONLY
#include "gdbstub/user.h"
#ifdef CONFIG_USER_ONLY
#include "user/guest-host.h"
#include "user/page-protection.h"
#include "exec/page-protection.h"
#endif
#endif
#include "exec/plugin-gen.h"
#include "tcg/tcg-op-common.h"
#include "tcg/startup.h"
#include "exec/helper-gen-common.h"
#include "internal-common.h"
#include "exec/mmap-lock.h"
#include "qemu/crc32c.h"
#include "disas/disas.h"
#include "tb-internal.h"
#include "tb-hash.h"
#include "tcg/tcg-temp-internal.h"
#include "tcg/tcg-internal.h"
#ifdef CONFIG_USER_ONLY
#include "exec/page-protection.h"
#include "user/page-protection.h"
#endif

#ifndef CONFIG_USER_ONLY
static void set_can_do_io(DisasContextBase *db, bool val)
{
    QEMU_BUILD_BUG_ON(sizeof_field(CPUState, neg.can_do_io) != 1);
    tcg_gen_st8_i32(tcg_constant_i32(val), tcg_env,
                    offsetof(CPUState, neg.can_do_io) - sizeof(CPUState));
}
#endif

bool translator_io_start(DisasContextBase *db)
{
    /*
     * Ensure that this instruction will be the last in the TB.
     * The target may override this to something more forceful.
     */
    if (db->is_jmp == DISAS_NEXT) {
        db->is_jmp = DISAS_TOO_MANY;
    }
#ifndef CONFIG_USER_ONLY
    /* tcg_edge_sys: an interrupt it makes pending is taken right after it. */
    if (db->edge_checks) {
        db->edge_end = true;
    }
#endif
    return true;
}

static TCGOp *gen_tb_start(DisasContextBase *db, uint32_t cflags)
{
    TCGv_i32 count = NULL;
    TCGOp *icount_start_insn = NULL;
    bool poll = db->smc_poll;

    if ((cflags & CF_USE_ICOUNT) || !(cflags & CF_NOIRQ || db->edge_checks)) {
        count = tcg_temp_new_i32();
        tcg_gen_ld_i32(count, tcg_env,
                       offsetof(CPUState, neg.icount_decr.u32) -
                       sizeof(CPUState));
    }

    if (cflags & CF_USE_ICOUNT) {
        /*
         * We emit a sub with a dummy immediate argument. Keep the insn index
         * of the sub so that we later (when we know the actual insn count)
         * can update the argument with the actual insn count.
         */
        tcg_gen_sub_i32(count, count, tcg_constant_i32(0));
        icount_start_insn = tcg_last_op();
    } else if (poll) {
        /* The low half, unused without icount, counts such TBs' entries. */
        tcg_gen_subi_i32(count, count, 1);
    }

    /*
     * Emit the check against icount_decr.u32 to see if we should exit
     * unless we suppress the check with CF_NOIRQ. If we are using
     * icount and have suppressed interruption the higher level code
     * should have ensured we don't run more instructions than the
     * budget.
     */
    if ((cflags & CF_NOIRQ) || db->edge_checks) {
        tcg_ctx->exitreq_label = NULL;
    } else {
        tcg_ctx->exitreq_label = gen_new_label();
        tcg_gen_brcondi_i32(TCG_COND_LT, count, 0, tcg_ctx->exitreq_label);
    }

    if ((cflags & CF_USE_ICOUNT) || poll) {
        tcg_gen_st16_i32(count, tcg_env,
                         offsetof(CPUState, neg.icount_decr.u16.low) -
                         sizeof(CPUState));
    }

    return icount_start_insn;
}

static void gen_tb_end(const TranslationBlock *tb, uint32_t cflags,
                       TCGOp *icount_start_insn, int num_insns)
{
    if (cflags & CF_USE_ICOUNT) {
        /*
         * Update the num_insn immediate parameter now that we know
         * the actual insn count.
         */
        tcg_set_insn_param(icount_start_insn, 2,
                           tcgv_i32_arg(tcg_constant_i32(num_insns)));
    }

    if (tcg_ctx->exitreq_label) {
        gen_set_label(tcg_ctx->exitreq_label);
        tcg_gen_exit_tb(tb, TB_EXIT_REQUESTED);
    }
}

TCGLabel *translator_edge_check(DisasContextBase *db, vaddr dest)
{
    TCGLabel *exit;
    TCGv_i32 count;

    if ((!db->edge_checks && !db->edge_end) || db->edge_checked ||
        (dest > db->pc_first && !db->edge_end)) {
        return NULL;
    }
    exit = gen_new_label();
    count = tcg_temp_new_i32();
    tcg_gen_ld_i32(count, tcg_env,
                   offsetof(CPUState, neg.icount_decr.u32) - sizeof(CPUState));
    tcg_gen_brcondi_i32(TCG_COND_LT, count, 0, exit);
    return exit;
}

void translator_exit_check(DisasContextBase *db, TCGLabel *exit)
{
    TCGv_i32 count = tcg_temp_new_i32();

    tcg_gen_ld_i32(count, tcg_env,
                   offsetof(CPUState, neg.icount_decr.u32) - sizeof(CPUState));
    tcg_gen_brcondi_i32(TCG_COND_LT, count, 0, exit);
    db->tb->loops = true;
}

bool translator_loop_back(DisasContextBase *db, vaddr dest)
{
    TCGLabel *exit;

    if (!db->loop_label || db->region || dest != db->pc_first) {
        return false;
    }
    /*
     * The exit path has a label of its own, reached only from here, so the
     * register allocator can store guest state on that path alone.
     */
    exit = gen_new_label();
    translator_exit_check(db, exit);
    tcg_gen_br(db->loop_label);
#ifdef CONFIG_USER_ONLY
    /* x-smc-loop: a periodic check of the TB's code may go before it. */
    if (tcg_smc_loop && !db->rep_reentry) {
        db->smc_loop_br = tcg_last_op();
    }
#endif
    gen_set_label(exit);
    tcg_gen_exit_tb(db->tb, TB_EXIT_REQUESTED);
    return true;
}

/*
 * Multi-block regions.  A region head (translator_region_promote) is
 * translated as one TB holding the blocks that have run and that its
 * blocks reach by direct jumps, at or after the head on the head's page and
 * the next one, up to REGION_MAX_BLOCKS blocks and the TB's insn limit.
 * Jumps between the region's blocks are branches to labels (backward ones
 * check the exit request); other jumps leave the TB.  A region in which no
 * jump goes back to one of its blocks, or of one block, gains nothing: the
 * head is dropped for good and translated as a plain TB.
 *
 * Probation: a new region is first translated with counters for its
 * entries and its backward jumps.  Once it has run REGION_TRIAL_RUNS times,
 * translator_region_judge() keeps it (backward jumps at least half its
 * entries: it holds a loop) or drops it, and invalidates the TB either way,
 * so a kept region is translated again without counters.  A trial that
 * hasn't run REGION_TRIAL_RUNS times within REGION_TRIAL_US is no longer
 * hot: its head stops being one (it may be promoted again) and its TB is
 * invalidated.  A trial's counters are never freed: an invalidated TB may
 * still be running on another vCPU.
 *
 * Every vCPU judges as it samples, so the judge and the head lookups on
 * that path only try the lock: a vCPU that finds it busy skips its turn
 * rather than wait.
 */
#define REGION_MAX_BLOCKS 64
#define REGION_TRIAL_RUNS 4096
#define REGION_TRIAL_US 1000000

typedef struct RegionTrial {
    uint64_t entries, backs;
    int64_t start;              /* when probation began, g_get_monotonic_time */
    tb_page_addr_t key;
    uint64_t cs_base;
    uint32_t flags, cflags;
} RegionTrial;

typedef struct TranslatorRegion {
    CPUState *cpu;
    bool unit;                  /* a unit (tcg_units), not a sampled loop */
    int8_t page2;               /* the next page executable: -1 unknown */
    int n;                      /* blocks so far */
    int next;                   /* the next block to translate */
    int backedges;              /* jumps back to a block already translated */
    bool stubbing;              /* insn budget spent: blocks just exit */
    int block_insns;            /* num_insns when the current block began */
    vaddr end;                  /* the end of the highest block */
    vaddr pc[REGION_MAX_BLOCKS];
    TCGLabel *label[REGION_MAX_BLOCKS];
    vaddr bend[REGION_MAX_BLOCKS];      /* the end of each block translated */
    /*
     * tcg_region_entry: the entry state of the jumps found so far into
     * each block not yet started, or -1 once two differ; and the state
     * each block started was translated for, or -1.
     */
    int meet[REGION_MAX_BLOCKS];
    int assumed[REGION_MAX_BLOCKS];
} TranslatorRegion;

/*
 * Loop headers inside a block of a unit's last try: each starts a block of
 * its own in the next try.  The code before a loop often falls into its
 * header; the unit would translate the first iteration inline there and
 * the body again at the target of the back edge.
 */
#define REGION_SPLIT_MAX 32
static __thread vaddr region_split[REGION_SPLIT_MAX];
static __thread int region_n_split;
static __thread bool region_resplit;    /* retry with region_split */

static bool region_is_split(vaddr pc)
{
    for (int i = 0; i < region_n_split; i++) {
        if (region_split[i] == pc) {
            return true;
        }
    }
    return false;
}

/*
 * tcg_region_entry: blocks of the region being translated whose entry
 * state is unknown, because a jump found after the block was started left
 * another state than the one it was translated for.  They and the retry
 * count belong to one translation (translator_region_start) and survive
 * its retries; after REGION_ENTRY_RETRIES, one last try takes every entry
 * state as unknown.
 */
#define REGION_ENTRY_RETRIES 8
static __thread vaddr region_entry_dyn[REGION_MAX_BLOCKS];
static __thread int region_n_entry_dyn;
static __thread int region_entry_retries;
static __thread bool region_entry_alldyn;
static __thread bool region_reentry;    /* retry with region_entry_dyn */

static bool region_entry_is_dyn(vaddr pc)
{
    if (region_entry_alldyn) {
        return true;
    }
    for (int i = 0; i < region_n_entry_dyn; i++) {
        if (region_entry_dyn[i] == pc) {
            return true;
        }
    }
    return false;
}

static void region_entry_clear(void)
{
    region_n_entry_dyn = 0;
    region_entry_retries = 0;
    region_entry_alldyn = false;
    region_reentry = false;
}

static GMutex region_lock;              /* static: needs no init */
static GHashTable *region_heads;        /* promoted heads, under region_lock */
static GHashTable *region_dropped;      /* dropped heads, under region_lock */
static GHashTable *region_kept;         /* heads past probation, ditto */
static GPtrArray *region_trials;        /* regions on probation, ditto */
static __thread RegionTrial *region_cur_trial;

/*
 * The retry after a TB overflow (translator_region_overflow): the block
 * limit for the region, or -1 to translate a plain TB.
 */
static __thread int region_cap;
static __thread int region_tried;       /* blocks of the region last tried */
static __thread bool region_reject;     /* the region was dropped: retry */
static __thread tb_page_addr_t region_head_key; /* head last tried */

static bool region_set_contains(GHashTable *set, tb_page_addr_t head)
{
    uint64_t key = head;

    return set && g_hash_table_contains(set, &key);
}

static void region_set_add(GHashTable **set, tb_page_addr_t head)
{
    uint64_t *key = g_new(uint64_t, 1);

    *key = head;
    if (!*set) {
        *set = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free,
                                     NULL);
    }
    g_hash_table_add(*set, key);
}

bool translator_region_is_head(tb_page_addr_t head)
{
    bool ret;

    g_mutex_lock(&region_lock);
    ret = region_set_contains(region_heads, head);
    g_mutex_unlock(&region_lock);
    return ret;
}

int translator_region_try_is_head(tb_page_addr_t head)
{
    bool ret;

    if (!g_mutex_trylock(&region_lock)) {
        return -1;
    }
    ret = region_set_contains(region_heads, head);
    g_mutex_unlock(&region_lock);
    return ret;
}

bool translator_region_promote(tb_page_addr_t head)
{
    bool added = false;

    g_mutex_lock(&region_lock);
    if (!region_set_contains(region_heads, head)
        && !region_set_contains(region_dropped, head)) {
        region_set_add(&region_heads, head);
        added = true;
    }
    g_mutex_unlock(&region_lock);
    return added;
}

/* Drop @head as a region head for good. */
static void region_drop(tb_page_addr_t head)
{
    uint64_t key = head;

    g_mutex_lock(&region_lock);
    if (region_heads) {
        g_hash_table_remove(region_heads, &key);
    }
    region_set_add(&region_dropped, head);
    g_mutex_unlock(&region_lock);
}

bool translator_region_io(const TranslationBlock *tb)
{
    tb_page_addr_t head = tb_page_addr0(tb);

    if (!tcg_superblock || !translator_region_is_head(head)) {
        return false;
    }
    region_drop(head);
    return true;
}

static void region_set_forget(GHashTable *set, tb_page_addr_t start,
                              tb_page_addr_t last)
{
    GHashTableIter it;
    gpointer k;

    if (!set) {
        return;
    }
    g_hash_table_iter_init(&it, set);
    while (g_hash_table_iter_next(&it, &k, NULL)) {
        uint64_t head = *(uint64_t *)k;

        if (head >= start && head <= last) {
            g_hash_table_iter_remove(&it);
        }
    }
}

void translator_region_forget(tb_page_addr_t start, tb_page_addr_t last)
{
    if (!tcg_superblock) {
        return;
    }
    g_mutex_lock(&region_lock);
    region_set_forget(region_heads, start, last);
    region_set_forget(region_kept, start, last);
    region_set_forget(region_dropped, start, last);
    g_mutex_unlock(&region_lock);
}

static void region_count(uint64_t *counter)
{
    tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_REGION);
    TCGv_ptr p = tcg_constant_ptr(counter);
    TCGv_i64 c = tcg_temp_new_i64();

    tcg_gen_ld_i64(c, p, 0);
    tcg_gen_addi_i64(c, c, 1);
    tcg_gen_st_i64(c, p, 0);
}

int translator_region_judge(TranslatorRegionVerdict *v, int max)
{
    int64_t now = g_get_monotonic_time();
    int n = 0;

    if (!g_mutex_trylock(&region_lock)) {
        return 0;
    }
    for (guint i = 0; region_trials && i < region_trials->len && n < max;) {
        RegionTrial *t = g_ptr_array_index(region_trials, i);
        uint64_t e = qatomic_read(&t->entries), b = qatomic_read(&t->backs);
        bool expired = now - t->start > REGION_TRIAL_US;

        if (e + b < REGION_TRIAL_RUNS && !expired) {
            i++;
            continue;
        }
        g_ptr_array_remove_index_fast(region_trials, i);
        v[n] = (TranslatorRegionVerdict){
            .head = t->key, .cs_base = t->cs_base, .flags = t->flags,
            .cflags = t->cflags,
        };
        if (e + b < REGION_TRIAL_RUNS) {
            g_hash_table_remove(region_heads, &(uint64_t){ t->key });
        } else if (b * 2 >= e) {
            region_set_add(&region_kept, t->key);
        } else {
            g_hash_table_remove(region_heads, &(uint64_t){ t->key });
            region_set_add(&region_dropped, t->key);
        }
        n++;
    }
    g_mutex_unlock(&region_lock);
    return n;
}

bool translator_region_overflow(void)
{
    if (region_reentry) {
        /* Another entry state to give up: the region keeps its size. */
        region_reentry = false;
        return true;
    }
    if (region_resplit) {
        region_resplit = false;
        return true;
    }
    if (region_cap < 0) {
        /* A plain TB: halve its insns as usual. */
        return false;
    }
    if (region_reject) {
        region_reject = false;
        region_cap = -1;
        return true;
    }
    if (region_tried > 1) {
        region_cap = region_tried / 2;
        return true;
    }
    if (region_tried == 1) {
        region_drop(region_head_key);
        g_free(region_cur_trial);
        region_cur_trial = NULL;
        region_cap = -1;
        return true;
    }
    return false;
}

void translator_region_start(void)
{
    region_entry_clear();
}

void translator_region_reset(void)
{
    if (region_cur_trial) {
        region_cur_trial->start = g_get_monotonic_time();
        g_mutex_lock(&region_lock);
        if (!region_trials) {
            region_trials = g_ptr_array_new();
        }
        g_ptr_array_add(region_trials, region_cur_trial);
        g_mutex_unlock(&region_lock);
        region_cur_trial = NULL;
    }
    region_cap = 0;
    region_tried = 0;
    region_reject = false;
    region_resplit = false;
    region_n_split = 0;
    region_entry_clear();
}

/*
 * Whether a breakpoint may stop code on @page.  A breakpoint on a TB's own
 * page makes the TB one insn (check_for_breakpoints), but nothing stops a
 * region's code on the next page at a breakpoint there.  So in user mode
 * the next page isn't used with a gdbstub, whose breakpoints invalidate
 * nothing, nor by a CPU with CF_BP_CHECK, nor if it is one of the guest's
 * breakpoint pages: a page's first breakpoint invalidates the TBs with code
 * there (tcg_breakpoints_changed()).  In system mode, it is used only while
 * none is set there.
 */
static bool region_page_has_breakpoint(CPUState *cpu, vaddr page)
{
    CPUBreakpoint *bp;

#ifdef CONFIG_USER_ONLY
    if (gdb_may_set_breakpoints() || tcg_cflags_has(cpu, CF_BP_CHECK) ||
        tcg_breakpoint_page(page)) {
        return true;
    }
#endif
    QTAILQ_FOREACH(bp, &cpu->breakpoints, entry) {
        if ((bp->pc & TARGET_PAGE_MASK) == page) {
            return true;
        }
    }
    return false;
}

#ifdef CONFIG_USER_ONLY
/* x-smc=track: whether the next store to PAGE is reported. */
static bool smc_page_tracked(vaddr page)
{
    return tcg_smc_track &&
           (page_get_flags(page) & (PAGE_WRITE_ORG | PAGE_WRITE)) ==
           PAGE_WRITE_ORG;
}

/*
 * x-smc=check: whether code on PAGE may change without QEMU hearing of it:
 * unless it is fixed (PAGE_FIXED_CODE: the OS layer vouches that only
 * mapping and protection changes, which reach the page flags and drop the
 * TBs, change it) and not writable, or its writes are tracked.
 */
static bool smc_page_needs_check(vaddr page)
{
    return (page_get_flags(page) & (PAGE_FIXED_CODE | PAGE_WRITE)) !=
           PAGE_FIXED_CODE && !smc_page_tracked(page);
}

/*
 * x-smc=check: whether code on PAGE needs no check at TB entry (fixed and
 * not writable, or tracked).  TBs of several blocks are made only from
 * such pages: a checked TB's CRC covers the bytes between its blocks too,
 * and data stored there would fail its check at every entry.
 */
static bool smc_page_unchecked(vaddr page)
{
    return !tcg_smc_check || !smc_page_needs_check(page);
}

/*
 * x-smc=track: whether the TB counts its entries, for the tracker's poll:
 * its page isn't wanted for now.  Not a TB of a set number of insns, whose
 * caller runs it once, nor one that ignores exit requests.
 */
static bool smc_may_poll(const DisasContextBase *db, uint32_t cflags)
{
    return tcg_smc_track && tcg_smc_tracker->poll &&
           !(cflags & (CF_NOIRQ | CF_COUNT_MASK)) &&
           !tcg_smc_tracker->wants(db->pc_first & TARGET_PAGE_MASK);
}
#else
static bool smc_page_unchecked(vaddr page)
{
    return true;
}
#endif

static bool region_page_ok(const DisasContextBase *db, vaddr pc)
{
    vaddr first = db->pc_first & TARGET_PAGE_MASK;
    TranslatorRegion *r = db->region;

    if (pc < db->pc_first) {
        return false;
    }
    if ((pc & TARGET_PAGE_MASK) == first) {
        return true;
    }
    if ((pc & TARGET_PAGE_MASK) != first + TARGET_PAGE_SIZE ||
        !smc_page_unchecked(first + TARGET_PAGE_SIZE)) {
        return false;
    }
    if (r && region_page_has_breakpoint(r->cpu, first + TARGET_PAGE_SIZE)) {
        return false;
    }
    /*
     * A unit's blocks need not have run: its code goes on to the next
     * page only if that is executable, found without raising a fault.
     */
    if (r && r->unit && r->page2 < 0) {
        r->page2 = get_page_addr_code_probe(cpu_env(r->cpu),
                                            first + TARGET_PAGE_SIZE) != -1;
    }
    return !(r && r->unit) || r->page2;
}

TCGLabel *translator_region_target(DisasContextBase *db, vaddr dest,
                                   bool *backward, int state)
{
    TranslatorRegion *r = db->region;
    int at;

    *backward = false;
    if (!r || r->stubbing) {
        return NULL;
    }
    if (!tcg_region_entry) {
        state = -1;
    }
    for (int i = 0; i < r->n; i++) {
        if (r->pc[i] == dest) {
            if (i == r->next - 1 && db->num_insns == r->block_insns) {
                /* The current block, still empty: don't spin on it. */
                return NULL;
            }
            if (i >= r->next) {
                /* Not started: meet this jump's state. */
                r->meet[i] = r->meet[i] == state ? state : -1;
            } else if (r->assumed[i] >= 0 && r->assumed[i] != state) {
                /*
                 * Started (or being translated) for another state than
                 * this jump leaves: translate the region again with the
                 * block's entry state unknown.
                 */
                assert(region_n_entry_dyn < REGION_MAX_BLOCKS);
                region_entry_dyn[region_n_entry_dyn++] = dest;
                if (++region_entry_retries >= REGION_ENTRY_RETRIES) {
                    region_entry_alldyn = true;
                }
                region_reentry = true;
                siglongjmp(tcg_ctx->jmp_trans, -2);
            }
            /* Already translated (or being translated): a cycle closes. */
            *backward = i < r->next;
            r->backedges += *backward;
            if (*backward && region_cur_trial) {
                region_count(&region_cur_trial->backs);
            }
            return r->label[i];
        }
    }
    for (int i = 0; r->unit && i < r->next; i++) {
        /*
         * A block translated covers [pc, bend); the current one runs to the
         * jump being translated, at db->pc_next.
         */
        bool inside = i == r->next - 1
                      ? dest > r->pc[i] && dest <= db->pc_next
                      : dest > r->pc[i] && dest < r->bend[i];

        if (inside && region_is_split(dest)) {
            /*
             * The block ended at this split point and goes on to it: it
             * would only split there again.  Translate a plain TB.
             */
            region_reject = true;
            siglongjmp(tcg_ctx->jmp_trans, -2);
        }
        if (inside) {
            /* A jump into a block already translated: split it there. */
            if (region_n_split < REGION_SPLIT_MAX) {
                region_split[region_n_split++] = dest;
                region_resplit = true;
            } else {
                region_reject = true;
            }
            siglongjmp(tcg_ctx->jmp_trans, -2);
        }
    }
    if (r->n == (region_cap ? region_cap
                 : r->unit ? tcg_units : REGION_MAX_BLOCKS)
        || !region_page_ok(db, dest)
        || (!r->unit && !translator_region_has_run(r->cpu, db->tb, dest))) {
        return NULL;
    }
    /* A block split off follows the one it was split from. */
    at = r->unit && region_is_split(dest) ? r->next : r->n;
    memmove(&r->pc[at + 1], &r->pc[at], (r->n - at) * sizeof(r->pc[0]));
    memmove(&r->label[at + 1], &r->label[at],
            (r->n - at) * sizeof(r->label[0]));
    memmove(&r->meet[at + 1], &r->meet[at],
            (r->n - at) * sizeof(r->meet[0]));
    r->pc[at] = dest;
    r->meet[at] = state;
    r->label[at] = gen_new_label();
    r->label[at]->region = true;
    r->n++;
    region_tried = r->n;
    return r->label[at];
}

bool translator_region_backward(DisasContextBase *db, vaddr dest)
{
    TranslatorRegion *r = db->region;

    if (!r || r->stubbing) {
        return false;
    }
    for (int i = 0; i < r->next; i++) {
        if (r->pc[i] == dest) {
            return !(i == r->next - 1 && db->num_insns == r->block_insns);
        }
    }
    return false;
}

bool translator_region_more(const DisasContextBase *db)
{
    const TranslatorRegion *r = db->region;

    return r && r->next < r->n;
}

int translator_region_entry(const DisasContextBase *db)
{
    const TranslatorRegion *r = db->region;

    return r ? r->assumed[r->next - 1] : -1;
}

bool translator_goto_tb_slot(DisasContextBase *db, int *slot)
{
    if (!db->region) {
        return true;
    }
    for (int i = 0; i < TB_JMP_SLOTS; i++) {
        int n = i < 2 ? *slot ^ i : i;

        if (n != TB_EXIT_REQUESTED && !(db->goto_tb_used & (1u << n))) {
            db->goto_tb_used |= 1u << n;
            *slot = n;
            return true;
        }
    }
    return false;
}

bool translator_in_tb_pages(const DisasContextBase *db, vaddr addr)
{
    return translator_is_same_page(db, addr)
           || (db->region && region_page_ok(db, addr));
}

bool translator_is_same_page(const DisasContextBase *db, vaddr addr)
{
    return ((addr ^ db->pc_first) & TARGET_PAGE_MASK) == 0;
}

/*
 * Whether a direct jump may be chained to a destination outside the page
 * the TB started in.
 *
 * In user-only mode there are no page tables.  Every mmap, mprotect and
 * munmap goes through page_set_flags(), which calls tb_invalidate_phys_range()
 * whenever a change in flags so warrants, and tb_phys_invalidate() unlinks
 * incoming jumps.  A cross-page link is therefore broken whenever the
 * destination page's permissions change.
 *
 * What the same-page rule also provides is that execution cannot enter a page
 * without a TB lookup, and so without check_for_breakpoints(), which is what
 * makes a breakpoint set after a block was translated take effect: a link
 * established beforehand would jump straight over it.  In user-only mode
 * breakpoints come from gdb, which has to be requested with -g before the
 * first block is translated, or from the guest itself (x86 debug registers,
 * where windows-user provides them).  A page's first breakpoint of the
 * latter kind breaks the links to the page, and from then on every other page
 * enters it by a lookup (tcg_breakpoint_page()); or a CPU runs TBs of its own
 * that enter all pages so (CF_BP_CHECK).
 */
static bool use_cross_page_goto_tb(const DisasContextBase *db, vaddr dest)
{
#ifdef CONFIG_USER_ONLY
    return !gdb_may_set_breakpoints() &&
           !(tb_cflags(db->tb) & CF_BP_CHECK) && !tcg_breakpoint_page(dest);
#else
    return false;
#endif
}

bool translator_use_goto_tb(DisasContextBase *db, vaddr dest)
{
    /* Suppress goto_tb if requested. */
    if (tb_cflags(db->tb) & CF_NO_GOTO_TB) {
        return false;
    }

    /* Check for the dest on the same page as the start of the TB.  */
    return use_cross_page_goto_tb(db, dest) ||
           translator_is_same_page(db, dest);
}

bool translator_use_foreign_call(DisasContextBase *db, vaddr dest)
{
    return tcg_ecinline && tcg_ec_callout_entry && tcg_foreign_code &&
           !(tb_cflags(db->tb) & CF_NO_GOTO_PTR) && tcg_foreign_code(dest);
}

void translator_gen_foreign_call(DisasContextBase *db)
{
    tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_HOSTPTR);
    tcg_gen_goto_ptr(tcg_constant_ptr(tcg_ec_callout_entry));
}

bool translator_ptr_guard(DisasContextBase *db, vaddr pc, vaddr addr,
                          MemOp mop, uint64_t *val)
{
#if defined(CONFIG_USER_ONLY) && defined(CONFIG_LINUX)
    unsigned size = memop_size(mop);
    uint8_t buf[8];
    struct iovec local = { .iov_base = buf, .iov_len = size };
    struct iovec remote = { .iov_len = size };

    if (!tcg_ijguard || (tb_cflags(db->tb) & CF_NO_GOTO_TB) ||
        !ptr_guard_allowed(pc) ||
        (mop & MO_BSWAP) != MO_LE || (size != 4 && size != 8) ||
        !page_check_range(addr, size, PAGE_READ)) {
        return false;
    }
    /*
     * A readable mapping can still fault (a file truncated under it, for
     * one): read through the kernel, which fails instead of raising a
     * signal.  The guest may not reach this load at all, so a failure
     * just means no guard.
     */
    remote.iov_base = g2h_untagged_vaddr(addr);
    if (process_vm_readv(getpid(), &local, 1, &remote, 1, 0) != size) {
        return false;
    }
    *val = size == 4 ? ldl_le_p(buf) : ldq_le_p(buf);
    if (!translator_use_goto_tb(db, *val)) {
        return false;
    }
    if (tcg_ctx->cap_on) {
        /* A pointer to elsewhere may have a new value in each process. */
        if (tcg_cache_code_kept(*val)) {
            tcg_cache_guard(tcg_ctx, pc, addr, *val, size);
        } else {
            tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_GUARD);
        }
    }
    return true;
#else
    return false;
#endif
}

void translator_gen_ptr_respec(DisasContextBase *db, vaddr pc)
{
    gen_helper_ptr_respec(tcg_env, tcg_constant_i64(pc));
}

bool translator_use_inline_lookup(DisasContextBase *db)
{
    return tcg_ijmp_inline &&
           !(tb_cflags(db->tb) & (CF_NO_GOTO_PTR | CF_USE_ICOUNT)) &&
           !qemu_loglevel_mask(CPU_LOG_TB_CPU | CPU_LOG_EXEC);
}

/*
 * Byte offset of @pc's entry in CPUJumpCache.array, computed as
 * tb_jmp_cache_hash_func() does.
 */
static void gen_jmp_cache_offset(TCGv_i64 off, TCGv_i64 pc)
{
#define JC_ENTRY_SIZE sizeof_field(CPUJumpCache, array[0])
    const unsigned e = ctz32(JC_ENTRY_SIZE);

    QEMU_BUILD_BUG_ON(JC_ENTRY_SIZE & (JC_ENTRY_SIZE - 1));
#undef JC_ENTRY_SIZE
#ifdef CONFIG_SOFTMMU
    TCGv_i64 tmp = tcg_temp_ebb_new_i64();
    TCGv_i64 hi = tcg_temp_ebb_new_i64();
    const unsigned fold = TB_JMP_FOLD_SHIFT;

    tcg_gen_shri_i64(hi, pc, TB_JMP_MIX_SHIFT);
    tcg_gen_xor_i64(hi, hi, pc);
    tcg_gen_shri_i64(hi, hi, TB_JMP_GROUP_SHIFT);
    tcg_gen_deposit_z_i64(hi, hi, e + TB_JMP_PAGE_BITS,
                          TB_JMP_CACHE_BITS - TB_JMP_PAGE_BITS);
    if (fold) {
        tcg_gen_shri_i64(tmp, pc, fold);
        tcg_gen_xor_i64(tmp, tmp, pc);
        tcg_gen_deposit_z_i64(off, tmp, e, TB_JMP_PAGE_BITS);
    } else {
        tcg_gen_deposit_z_i64(off, pc, e, TB_JMP_PAGE_BITS);
    }
    tcg_gen_or_i64(off, off, hi);
    tcg_temp_free_i64(hi);
    tcg_temp_free_i64(tmp);
#else
    /* Only the inline lookup uses this: tcg_ijmp_inline's hash. */
    tcg_gen_deposit_z_i64(off, pc, e, TB_JMP_CACHE_BITS);
#endif
}

/*
 * Whether a breakpoint can be inserted while generated code runs, and so
 * whether the inline lookup must defer to the helper, which checks them.
 */
static bool inline_lookup_checks_breakpoints(void)
{
#ifdef CONFIG_USER_ONLY
    return gdb_may_set_breakpoints();
#else
    return true;
#endif
}

/*
 * tcg_ijlean (tcg_jc_code): the probe's hit path, with @jc the entry and
 * @epc its key: the entry holds the TB's host code.  It is made only for a
 * TB valid in this TB's state (tcg_jc_ctx); a cleared entry's key is one
 * no lookup at the slot has; and a TB's invalidation poisons the entries
 * naming it (tb_jmp_cache_set).
 */
static void gen_inline_lookup_code(TCGv_ptr jc, TCGv_i64 epc, TCGv_i64 key,
                                   TCGLabel *miss)
{
    TCGv_ptr ptr = tcg_temp_ebb_new_ptr();

    tcg_gen_ld_ptr(ptr, jc, offsetof(CPUJumpCache, array[0].code));
    tcg_gen_brcond_i64(TCG_COND_NE, epc, key, miss);
    if (inline_lookup_checks_breakpoints()) {
        tcg_gen_ld_ptr(jc, tcg_env,
                       offsetof(CPUState, breakpoints.tqh_first) -
                       sizeof(CPUState));
        tcg_gen_brcondi_ptr(TCG_COND_NE, jc, 0, miss);
    }
    tcg_gen_goto_ptr(ptr);
    tcg_temp_free_ptr(ptr);
}

static void gen_inline_lookup(TCGv_i64 pc, uint64_t cs_base, uint32_t flags)
{
    TCGLabel *miss = gen_new_label();
    TCGv_ptr jc = tcg_temp_ebb_new_ptr();
    TCGv_ptr tb = tcg_temp_ebb_new_ptr();
    TCGv_i64 t64 = tcg_temp_ebb_new_i64();
    TCGv_i32 t32 = tcg_temp_ebb_new_i32();
    TCGv_i32 cf = tcg_temp_ebb_new_i32();
    TCGv_i64 key = pc;
    TCGv_i64 gkey = NULL;

    plugin_gen_disable_mem_helpers();

    /*
     * The same checks as tb_lookup(), against the jump cache only.  The
     * cache holds only TBs that are valid for the vCPU's current mappings:
     * TLB flushes clear it (or move its salt on), and TB invalidation
     * removes the TB from it.
     * The pc is compared before the first branch, so it needn't stay live
     * across them.
     */
    tcg_gen_ld_ptr(jc, tcg_env,
                   offsetof(CPUState, tb_jmp_cache) - sizeof(CPUState));
    if (tcg_jcgen) {
        /* Entries hold pc ^ salt; a flush moves the salt on. */
        key = tcg_temp_ebb_new_i64();
        tcg_gen_ld_i64(key, jc, offsetof(CPUJumpCache, salt));
        tcg_gen_xor_i64(key, key, pc);
        if (tcg_jc_global) {
            /* Or pc ^ gsalt, for code on a global page. */
            gkey = tcg_temp_ebb_new_i64();
            tcg_gen_ld_i64(gkey, jc, offsetof(CPUJumpCache, gsalt));
            tcg_gen_xor_i64(gkey, gkey, pc);
        }
    }
    gen_jmp_cache_offset(t64, pc);
    tcg_gen_trunc_i64_ptr(tb, t64);
    tcg_gen_add_ptr(jc, jc, tb);
    QEMU_BUILD_BUG_ON(sizeof(vaddr) != sizeof(uint64_t));
    tcg_gen_ld_i64(t64, jc, offsetof(CPUJumpCache, array[0].pc));
    if (tcg_jc_code) {
        /* tcg_ijlean: user mode, where there is no global salt. */
        tcg_debug_assert(!gkey);
        gen_inline_lookup_code(jc, t64, key, miss);
    } else {
        tcg_gen_ld_ptr(tb, jc, offsetof(CPUJumpCache, array[0].tb));
        if (gkey) {
            /* Either key; no branch between, as tb must stay live. */
            tcg_gen_setcond_i64(TCG_COND_EQ, key, t64, key);
            tcg_gen_setcond_i64(TCG_COND_EQ, gkey, t64, gkey);
            tcg_gen_or_i64(key, key, gkey);
            tcg_gen_brcondi_i64(TCG_COND_EQ, key, 0, miss);
            tcg_temp_free_i64(gkey);
        } else {
            tcg_gen_brcond_i64(TCG_COND_NE, t64, key, miss);
        }
        tcg_gen_brcondi_ptr(TCG_COND_EQ, tb, 0, miss);

        /* check_for_breakpoints() runs only in the helper. */
        if (inline_lookup_checks_breakpoints()) {
            tcg_gen_ld_ptr(jc, tcg_env,
                           offsetof(CPUState, breakpoints.tqh_first) -
                           sizeof(CPUState));
            tcg_gen_brcondi_ptr(TCG_COND_NE, jc, 0, miss);
        }

        if (tcg_jc_ctx) {
            /*
             * The cache holds TBs for this TB's state only (tcg_jc_ctx); still,
             * an entry may be a TB invalidated since, which must not run.
             */
            tcg_gen_ld_i32(t32, tb, offsetof(TranslationBlock, cflags));
            tcg_gen_brcondi_i32(TCG_COND_TSTNE, t32, CF_INVALID, miss);
        } else {
            tcg_gen_ld_i64(t64, tb, offsetof(TranslationBlock, cs_base));
            tcg_gen_brcondi_i64(TCG_COND_NE, t64, cs_base, miss);
            tcg_gen_ld_i32(t32, tb, offsetof(TranslationBlock, flags));
            tcg_gen_brcondi_i32(TCG_COND_NE, t32, flags, miss);

            /*
             * curr_cflags(); a stale TB has CF_INVALID set and never
             * matches.
             */
            tcg_gen_ld_i32(t32, tb, offsetof(TranslationBlock, cflags));
            tcg_gen_ld_i32(cf, tcg_env,
                           offsetof(CPUState, tcg_cflags) - sizeof(CPUState));
            tcg_gen_brcond_i32(TCG_COND_NE, t32, cf, miss);
        }

        tcg_gen_ld_ptr(tb, tb, offsetof(TranslationBlock, tc.ptr));
        tcg_gen_goto_ptr(tb);
    }

    gen_set_label(miss);
    if (tcg_tblayout) {
        /*
         * The miss path stores and reloads every pinned register around
         * the helper: with tcg_tblayout it goes to the cold part, and
         * the checks' branches reach it through one branch here.
         */
        TCGLabel *cold = gen_new_label();

        tcg_gen_br(cold);
        gen_set_label(cold);
        cold->cold = true;
    }
    tcg_gen_lookup_and_goto_ptr();

    if (key != pc) {
        tcg_temp_free_i64(key);
    }
    tcg_temp_free_i32(cf);
    tcg_temp_free_i32(t32);
    tcg_temp_free_i64(t64);
    tcg_temp_free_ptr(tb);
    tcg_temp_free_ptr(jc);
}

/*
 * tcg_xpage=stub: the jump-cache probe in a call that reads no guest
 * state, the backend's shared probe (tcg_xpage_stub) or, without one,
 * helper_lookup_tb_ptr_jcp, so the guest's globals stay in host registers
 * across it; on a miss, the full lookup, which may fault and so is a call
 * that stores them.
 */
static void gen_probe_lookup(TCGv_i64 pc, uint64_t cs_base, uint32_t flags)
{
    TCGLabel *miss = gen_new_label();
    TCGv_ptr ptr = tcg_temp_ebb_new_ptr();

    plugin_gen_disable_mem_helpers();
    if (tcg_xpage_stub) {
        /* The backend's probe, with the C probe's signature and flags. */
        tcg_gen_call4((void *)tcg_xpage_stub, &helper_info_lookup_tb_ptr_jcp,
                      tcgv_ptr_temp(ptr), tcgv_ptr_temp(tcg_env),
                      tcgv_i64_temp(pc),
                      tcgv_i64_temp(tcg_constant_i64(cs_base)),
                      tcgv_i32_temp(tcg_constant_i32(flags)));
    } else {
        gen_helper_lookup_tb_ptr_jcp(ptr, tcg_env, pc,
                                     tcg_constant_i64(cs_base),
                                     tcg_constant_i32(flags));
    }
    tcg_gen_brcondi_ptr(TCG_COND_EQ, ptr, 0, miss);
    tcg_gen_goto_ptr(ptr);
    tcg_temp_free_ptr(ptr);

    gen_set_label(miss);
    if (tcg_tblayout) {
        /* As gen_inline_lookup's miss path: in the cold part. */
        TCGLabel *cold = gen_new_label();

        tcg_gen_br(cold);
        gen_set_label(cold);
        cold->cold = true;
    }
    tcg_gen_lookup_and_goto_ptr();
}

void translator_lookup_and_goto_ptr(DisasContextBase *db, TCGv_i64 pc,
                                    uint64_t cs_base, uint32_t flags,
                                    bool direct)
{
    assert(translator_use_inline_lookup(db));
    if (direct && tcg_xpage == TCG_XPAGE_STUB) {
        gen_probe_lookup(pc, cs_base, flags);
    } else if (direct) {
        tcg_gen_lookup_jc_and_goto_ptr(pc, cs_base, flags);
    } else {
        gen_inline_lookup(pc, cs_base, flags);
    }
}

#ifdef CONFIG_USER_ONLY
/*
 * x-smc=check: whether TB's code may change without QEMU hearing of it, on
 * either of its pages.  The pages are those of the TB's extent:
 * tb_page_addr1() isn't valid until tb_record.
 */
static bool smc_needs_check(const DisasContextBase *db,
                            const TranslationBlock *tb)
{
    return smc_page_needs_check(db->pc_first & TARGET_PAGE_MASK) ||
           smc_page_needs_check((db->pc_first + tb->size - 1) &
                                TARGET_PAGE_MASK);
}

/*
 * x-smc=check: a TB whose code may be checked ends after each insn that
 * may store to guest memory, so that a store into the TB's own later code
 * is seen by the entry check of the TB that starts after the store, as an
 * x86 CPU sees it at the next fetch.  Decided at the TB's start: its code
 * lies on its first page and at most the one after.  A TB that starts on a
 * tracked page takes the next page to be tracked too, once it gets there,
 * unless that is known not to be; if it then isn't, the TB is translated
 * again, split (smc_second_page).
 */
static bool smc_may_split(const DisasContextBase *db)
{
    vaddr page = db->pc_first & TARGET_PAGE_MASK;
    vaddr next = page + TARGET_PAGE_SIZE;

    if (smc_page_needs_check(page) || tcg_ctx->smc_split_next) {
        return true;
    }
    if (!smc_page_needs_check(next)) {
        return false;
    }
    if (smc_page_tracked(page)) {
        const int code = PAGE_WRITE | PAGE_EXEC;

        return (page_get_flags(next) & code) == code &&
               !tcg_smc_tracker->wants(next);
    }
    return true;
}

/*
 * x-smc=track: a TB not split at its stores has reached its second page,
 * just locked: if that needs a check after all, start again, split.
 */
static void smc_second_page(vaddr page)
{
    if (tcg_ctx->smc_unsplit && smc_page_needs_check(page)) {
        tcg_ctx->smc_split_next = true;
        siglongjmp(tcg_ctx->jmp_trans, -7);
    }
}

/*
 * Whether the ops from OP on, up to END (exclusive; NULL, to the last),
 * may store to guest memory: a store, or a helper call that may have side
 * effects.
 */
static bool smc_ops_may_store(TCGOp *op, TCGOp *end)
{
    for (; op && op != end; op = QTAILQ_NEXT(op, link)) {
        switch (op->opc) {
        case INDEX_op_qemu_st:
        case INDEX_op_qemu_st2:
        case INDEX_op_qemu_st_x:
        case INDEX_op_qemu_st_vec:
        case INDEX_op_qemu_st_vec_x:
        case INDEX_op_qemu_atomic:
            return true;
        case INDEX_op_call:
            if (!(tcg_call_flags(op) & TCG_CALL_NO_SIDE_EFFECTS)) {
                return true;
            }
            break;
        default:
            break;
        }
    }
    return false;
}

/*
 * x-smc-store=test: the address OP stores to, if it is a store whose address
 * can be tested before it (smc_gen_store_tests), at most SMC_STORE_MAX bytes.
 */
#define SMC_STORE_MAX 16

static TCGTemp *smc_store_addr(TCGOp *op)
{
    switch (op->opc) {
    case INDEX_op_qemu_st:
    case INDEX_op_qemu_st_vec:
        return arg_temp(op->args[1]);
    case INDEX_op_qemu_st2:
        return arg_temp(op->args[2]);
    case INDEX_op_qemu_atomic:
        return arg_temp(op->args[3]);
    default:
        return NULL;
    }
}

/*
 * x-smc=check: whether a TB whose code may be checked ends after the insn at
 * PC, whose ops are those from OP on: it may store, and not only with one
 * store that x-smc-store=test tests.  (With several, a later one could hit
 * the TB after an earlier one has changed what the insn, run again, reads,
 * or the insn itself.)  With that setting, a TB also ends at a store
 * when another insn could make its code too long for the emitted check
 * (SMC_INLINE_MAX), and at an insn whose store was found to hit its TB.
 */
#define SMC_STORE_LEN 240

static bool smc_insn_ends_tb(const DisasContextBase *db, vaddr pc, TCGOp *op)
{
    int stores = 0;

    if (!smc_ops_may_store(op, NULL)) {
        return false;
    }
    if (!tcg_smc_store_test || db->pc_next - db->pc_first >= SMC_STORE_LEN ||
        tb_smc_store_known(pc)) {
        return true;
    }
    for (; op; op = QTAILQ_NEXT(op, link)) {
        if (smc_store_addr(op) ? stores++ :
            smc_ops_may_store(op, QTAILQ_NEXT(op, link))) {
            return true;
        }
    }
    return false;
}

/*
 * x-smc-store=test: before each store of an insn that isn't the TB's last, a
 * test of its address against the TB's code after the first such insn.  A
 * store that hits it leaves the TB with the guest state at the start of its
 * insn, as if it had faulted, with neg.smc_stale naming the insn
 * (tb_smc_store_exit): its next TB ends after it, and the TB after that one
 * finds the changed code when it's translated or checked.
 *
 * As an x86 CPU promises, this covers a store by the address the code runs
 * at: a program that changes code through another mapping of its page
 * serializes before it runs it, which ends the TB.
 */
static void smc_note_store_tests(DisasContextBase *db, TranslationBlock *tb)
{
    TCGContext *s = tcg_ctx;
    TCGOp *op;
    int insn = -1;

    /* The backend makes the tests, and their exits as slow paths. */
    QTAILQ_FOREACH(op, &s->ops, link) {
        if (op->opc == INDEX_op_insn_start) {
            if (++insn == db->num_insns - 1) {
                return;
            }
        } else if (insn >= 0 && smc_store_addr(op)) {
            s->smc_st_start = s->gen_insn_pc[insn + 1] - (SMC_STORE_MAX - 1);
            s->smc_st_len = db->pc_first + tb->size - s->smc_st_start;
            s->smc_st_last = db->num_insns - 1;
            return;
        }
    }
}

static void smc_gen_store_tests(DisasContextBase *db, TranslationBlock *tb)
{
    TCGContext *s = tcg_ctx;
    TCGLabel *stub[TCG_MAX_INSNS];
    vaddr start = 0, len = 0;
    TCGTemp *diff = NULL;
    TCGOp *op;
    int insn = -1, i;

    QTAILQ_FOREACH(op, &s->ops, link) {
        TCGTemp *addr;

        if (op->opc == INDEX_op_insn_start) {
            stub[++insn] = NULL;
            continue;
        }
        /* The TB's last insn: what follows starts a TB, which checks. */
        if (insn < 0 || insn == db->num_insns - 1) {
            continue;
        }
        addr = smc_store_addr(op);
        if (!addr) {
            continue;
        }
        if (!diff) {
            start = s->gen_insn_pc[insn + 1] - (SMC_STORE_MAX - 1);
            len = db->pc_first + tb->size - start;
            /* Not a temp that another op's value may be in. */
            diff = addr->base_type == TCG_TYPE_I32
                   ? tcgv_i32_temp(tcg_temp_new_i32())
                   : tcgv_i64_temp(tcg_temp_new_i64());
        }
        if (!stub[insn]) {
            stub[insn] = gen_new_label();
        }
        s->emit_before_op = op;
        if (addr->base_type == TCG_TYPE_I32) {
            tcg_gen_sub_i32(temp_tcgv_i32(diff), temp_tcgv_i32(addr),
                            tcg_constant_i32(start));
            tcg_gen_brcondi_i32(TCG_COND_LTU, temp_tcgv_i32(diff), len,
                                stub[insn]);
        } else {
            tcg_gen_sub_i64(temp_tcgv_i64(diff), temp_tcgv_i64(addr),
                            tcg_constant_i64(start));
            tcg_gen_brcondi_i64(TCG_COND_LTU, temp_tcgv_i64(diff), len,
                                stub[insn]);
        }
        s->emit_before_op = NULL;
    }
    for (i = 0; diff && i < db->num_insns - 1; i++) {
        if (stub[i]) {
            gen_set_label(stub[i]);
            tcg_gen_st16_i32(tcg_constant_i32(SMC_STALE_INSN + i), tcg_env,
                             offsetof(CPUState, neg.smc_stale) -
                             sizeof(CPUState));
            tcg_gen_exit_tb(tb, TB_EXIT_REQUESTED);
        }
    }
}

/*
 * x-smc=check, a TB whose code may change: the CRC32C of the guest bytes
 * its translation read, and a check of it at the TB's start, after
 * gen_tb_start's ops (MARK, the last of them, or none) and before
 * everything else.  Emitted last, so that the TB's pages are known.  The
 * bytes checked run from the TB's start to its end, or to the last byte
 * read if that is before it (an overlength instruction's): no others went
 * into it.  Bytes in between that weren't read (between the blocks of a
 * TB made of several) are taken from memory now; a change there only
 * costs a translation.  If a byte read changed during translation, the TB
 * is rejected at its first entry and translated again.  A TB that read no
 * guest bytes (a target's synthetic code) has nothing to check.
 */
/*
 * The check emitted in the TB, where the backend has crc32c, for code of
 * up to SMC_INLINE_MAX bytes: the bytes themselves up to SMC_EXACT_MAX
 * bytes, else tb_code_sum of them, read by host loads at their host
 * address (a constant in user mode), not as guest accesses.  A mismatch
 * branches to the TB's stale path, at its end, which discards the TB with
 * every global stored, as the helper does.  So does a fault of these
 * reads, before any guest insn (tb_smc_inline_fault).  Comparing short
 * code exactly misses no change, and takes fewer and cheaper host insns
 * than the CRC steps it replaces; longer, the compare's constants cost
 * more than the steps.
 */
#define SMC_INLINE_MAX (tcg_cache_smc ? 512 : 256)
#define SMC_EXACT_MAX 16

/* A CRC32C step of the word at OFF, shifted right by SHIFT bits. */
static void smc_gen_crc(TCGv_i64 sum, TCGv_ptr base, uint32_t off,
                        MemOp size, unsigned shift)
{
    TCGv_i64 w = tcg_temp_ebb_new_i64();

    switch (size) {
    case MO_8:
        tcg_gen_ld8u_i64(w, base, off);
        break;
    case MO_16:
        tcg_gen_ld16u_i64(w, base, off);
        break;
    case MO_32:
        tcg_gen_ld32u_i64(w, base, off);
        break;
    default:
        tcg_gen_ld_i64(w, base, off);
        break;
    }
    if (shift) {
        tcg_gen_shri_i64(w, w, shift);
    }
    tcg_gen_crc32c_i64(sum, sum, w, size);
    tcg_temp_free_i64(w);
}

/* As tb_code_sum. */
static void smc_gen_sum(TCGv_i64 sum, TCGv_ptr base, uint32_t len)
{
    uint32_t off;

    tcg_gen_movi_i64(sum, 0xffffffff);
    if (len < 4) {
        if (len & 2) {
            smc_gen_crc(sum, base, 0, MO_16, 0);
        }
        if (len & 1) {
            smc_gen_crc(sum, base, len & 2, MO_8, 0);
        }
        return;
    }
    if (len < 8) {
        smc_gen_crc(sum, base, 0, MO_32, 0);
        if (len > 4) {
            smc_gen_crc(sum, base, len - 4, MO_32, 8 * (8 - len));
        }
        return;
    }
    for (off = 0; off + 8 <= len; off += 8) {
        smc_gen_crc(sum, base, off, MO_64, 0);
    }
    if (off < len) {
        smc_gen_crc(sum, base, len - 8, MO_64, 8 * (8 - (len - off)));
    }
}

/*
 * Branch to STALE unless the LEN bytes at BASE, at most SMC_EXACT_MAX,
 * are those of BUF: one or two loads compared with a constant.
 */
static void smc_gen_exact(TCGv_ptr base, const uint8_t *buf, uint32_t len,
                          TCGLabel *stale)
{
    TCGv_i64 v = tcg_temp_ebb_new_i64();
    TCGv_i64 w = tcg_temp_ebb_new_i64();
    uint64_t want;

    /*
     * Where two loads are joined, the second is loaded first: the base
     * is then free for the first's result, which the deposit writes.
     */
    switch (len) {
    case 1:
        tcg_gen_ld8u_i64(v, base, 0);
        want = buf[0];
        break;
    case 2:
        tcg_gen_ld16u_i64(v, base, 0);
        want = lduw_le_p(buf);
        break;
    case 3:
        tcg_gen_ld16u_i64(w, base, 1);
        tcg_gen_ld16u_i64(v, base, 0);
        tcg_gen_deposit_i64(v, v, w, 16, 16);
        want = lduw_le_p(buf) | (uint64_t)lduw_le_p(buf + 1) << 16;
        break;
    case 4:
        tcg_gen_ld32u_i64(v, base, 0);
        want = (uint32_t)ldl_le_p(buf);
        break;
    case 5 ... 7:
        /* Two words, the second ending at the code's end. */
        tcg_gen_ld32u_i64(w, base, len - 4);
        tcg_gen_ld32u_i64(v, base, 0);
        tcg_gen_deposit_i64(v, v, w, 32, 32);
        want = (uint32_t)ldl_le_p(buf) |
               (uint64_t)(uint32_t)ldl_le_p(buf + len - 4) << 32;
        break;
    case 8:
        tcg_gen_ld_i64(v, base, 0);
        want = ldq_le_p(buf);
        break;
    default:
        /* As 5 to 7 with 8-byte words, each XORed with its value. */
        tcg_debug_assert(len <= SMC_EXACT_MAX);
        tcg_gen_ld_i64(v, base, 0);
        tcg_gen_ld_i64(w, base, len - 8);
        tcg_gen_xori_i64(v, v, ldq_le_p(buf));
        tcg_gen_xori_i64(w, w, ldq_le_p(buf + len - 8));
        tcg_gen_or_i64(v, v, w);
        want = 0;
        break;
    }
    tcg_gen_brcondi_i64(TCG_COND_NE, v, want, stale);
    tcg_temp_free_i64(v);
    tcg_temp_free_i64(w);
}

static void smc_gen_check(DisasContextBase *db, TranslationBlock *tb,
                          TCGOp *mark)
{
    TCGContext *s = tcg_ctx;
    uint32_t len = MIN(s->smc_len, tb->size);
    bool reject = s->smc_torn_at < len;

    if (len == 0) {
        return;
    }
    for (uint32_t off = 0, end; off < len; off = end) {
        if (s->smc_have[off]) {
            end = off + 1;
            continue;
        }
        for (end = off; end < len && !s->smc_have[end]; end++) {
            continue;
        }
        if (!translator_st(db, s->smc_buf + off, db->pc_first + off,
                           end - off)) {
            reject = true;
        }
    }
    tb->smc_len = len;
    tb->smc_crc = tb_code_sum(s->smc_buf, len);
    tb->smc_reject = reject;
    tb->smc_check = true;
    /*
     * The check may leave the TB before its first instruction, and the
     * TB that replaces it may read what this one overwrote first: no
     * predecessor may skip storing the chain-dead globals for it.
     */
    tb->chain_dead_in = false;
    if (!tcg_cache_smc) {
        tcg_cache_exclude(s, TCG_CACHE_X_SMC);
    }

    s->emit_before_op = mark ? QTAILQ_NEXT(mark, link)
                             : QTAILQ_FIRST(&s->ops);
    if (reject || tcg_smc_call || s->smc_fault_retry ||
        len > SMC_INLINE_MAX ||
        !tcg_op_supported(INDEX_op_crc32c, TCG_TYPE_I64, 0)) {
        tcg_cache_exclude(s, TCG_CACHE_X_SMC);
        gen_helper_tb_smc_check(tcg_env, tcg_constant_ptr(tb));
        s->emit_before_op = NULL;
        return;
    }

    if (tcg_has_smc_check()) {
        s->smc_ck_base = (uintptr_t)g2h_untagged_vaddr(db->pc_first);
        s->smc_ck_len = len;
        s->smc_ck_crc = tb->smc_crc;
        tcg_gen_smc_check();
        s->emit_before_op = NULL;
        tb->smc_inline = true;
        return;
    }

    TCGLabel *stale = gen_new_label();
    TCGv_ptr base = tcg_constant_ptr(g2h_untagged_vaddr(db->pc_first));

    if (len <= SMC_EXACT_MAX) {
        smc_gen_exact(base, s->smc_buf, len, stale);
    } else {
        TCGv_i64 sum = tcg_temp_ebb_new_i64();

        smc_gen_sum(sum, base, len);
        tcg_gen_brcondi_i64(TCG_COND_NE, sum, tb->smc_crc, stale);
        tcg_temp_free_i64(sum);
    }
    s->emit_before_op = NULL;
    /* Its faults resume at stale: tcg_gen_code checks they can. */
    s->smc_fault_base = tcgv_ptr_temp(base);
    s->smc_fault_label = stale;

    /* At the TB's end: a mismatch, or a fault of the reads above. */
    gen_set_label(stale);
    if (tcg_smc_lean) {
        /*
         * The TB-start exit, with the TB marked stale: the guest state is
         * that at the TB's start, as for an exit request there, and
         * cpu_tb_exec_after discards the TB (tb_smc_stale_exit).
         */
        tcg_gen_st16_i32(tcg_constant_i32(1), tcg_env,
                         offsetof(CPUState, neg.smc_stale) -
                         sizeof(CPUState));
        tcg_gen_exit_tb(tb, TB_EXIT_REQUESTED);
    } else {
        tcg_cache_exclude(s, TCG_CACHE_X_SMC);
        gen_helper_tb_smc_stale(tcg_env, tcg_constant_ptr(tb));
    }
    s->smc_stale = stale;
    tb->smc_inline = true;
}

/* x-smc-loop: env->neg.smc_loop, a global (translator_smc_loop_init). */
static TCGv_i32 smc_loop_count;

void translator_smc_loop_init(void)
{
    smc_loop_count = tcg_global_mem_new_i32(tcg_env,
                                            offsetof(CPUState, neg.smc_loop) -
                                            sizeof(CPUState), "smc_loop");
}

/*
 * x-smc-loop: whether the TB loops back to its start (translator_loop_back)
 * with no op before the branch back that may store.
 */
static bool smc_loop_qualifies(DisasContextBase *db)
{
    return db->smc_loop_br &&
           !smc_ops_may_store(QTAILQ_FIRST(&tcg_ctx->ops), db->smc_loop_br);
}

/*
 * x-smc-loop: a TB that loops back to its start (translator_loop_back)
 * and has no op before the branch back that may store (smc_loop_qualifies)
 * checks its code at entry and on every tcg_smc_loop-th back edge of the
 * thread, instead of on every iteration.  The loop can't have changed its
 * own code, since nothing in it stores.  Other agents' changes are seen
 * within the period; those that invalidate the TB (a flush, a mapping or
 * protection change) make the thread leave it at once (tb->loops), as
 * does membarrier's SYNC_CORE, which waits for it (linux-user).
 *
 *     recheck:  the check                 (after gen_tb_start's ops)
 *     loop:     the body
 *               the exit request's check
 *               if (!(--smc_loop & (N - 1))) goto slow;
 *               goto loop
 *     slow:     goto recheck              (a stub reached by one branch)
 *
 * The stub keeps the loop's one unconditional branch back, so the
 * register allocator keeps the loop's registers across iterations, the
 * count's among them, and syncs only on the stub's path.  At the back
 * edge the guest is at the TB's start, as at its entry, which is what the
 * check's stale path assumes.  Returns the op after which the check goes:
 * recheck's label.
 */
static TCGOp *smc_gen_loop_period(DisasContextBase *db, TCGOp *mark)
{
    TCGContext *s = tcg_ctx;
    TCGLabel *recheck = gen_new_label();
    TCGLabel *slow = gen_new_label();
    TCGOp *at;

    s->emit_before_op = mark ? QTAILQ_NEXT(mark, link) : QTAILQ_FIRST(&s->ops);
    gen_set_label(recheck);
    at = QTAILQ_PREV(s->emit_before_op, link);

    s->emit_before_op = db->smc_loop_br;
    tcg_gen_subi_i32(smc_loop_count, smc_loop_count, 1);
    tcg_gen_brcondi_i32(TCG_COND_TSTEQ, smc_loop_count, tcg_smc_loop - 1,
                        slow);

    s->emit_before_op = QTAILQ_NEXT(db->smc_loop_br, link);
    gen_set_label(slow);
    tcg_gen_br(recheck);
    s->emit_before_op = NULL;
    return at;
}
#endif

void translator_loop(CPUState *cpu, TranslationBlock *tb, int *max_insns,
                     vaddr pc, void *host_pc, const TranslatorOps *ops,
                     DisasContextBase *db, TCGType addr_type)
{
    uint32_t cflags = tb_cflags(tb);
    TCGOp *icount_start_insn;
    TCGOp *loop_op = NULL;
    bool plugin_enabled;
    bool is_head, unit = false;
#ifdef CONFIG_USER_ONLY
    TCGOp *smc_mark;
    bool smc_split;
#else
    TCGOp *first_insn_start = NULL;
#endif

    tcg_ctx->addr_type = addr_type;

    /* Initialize DisasContext */
    db->tb = tb;
    db->pc_first = pc;
    tcg_cache_tb_start(tcg_ctx, pc, TARGET_PAGE_BITS);
    db->pc_next = pc;
    db->pc_second_page = -1;
    db->is_jmp = DISAS_NEXT;
    db->num_insns = 0;
    db->max_insns = *max_insns;
    db->insn_start = NULL;
    db->fake_insn = false;
    db->host_addr[0] = host_pc;
    db->host_addr[1] = NULL;
    db->record_start = 0;
    db->record_len = 0;
    db->code_mmuidx = cpu_mmu_index(cpu, true);
    /*
     * In user mode, nothing needs an exit request seen sooner than a
     * cycle of TBs takes: the checks go on the exits that may close one.
     */
#ifdef CONFIG_USER_ONLY
    db->edge_checks = tcg_region && ops->edge_checks &&
                      !(cflags & (CF_NOIRQ | CF_USE_ICOUNT));
    db->edge_end = false;
#else
    /*
     * tcg_edge_sys: the same in system mode, except that an interrupt an
     * insn makes pending (I/O) is taken right after it: a TB with such an
     * insn checks on every exit (edge_end), as does a TB that runs I/O
     * uninterrupted (CF_NOIRQ, cpu_io_recompile), which has no checks of
     * its own and is followed by none at the next TB's entry.
     */
    db->edge_checks = tcg_edge_sys && tcg_region && ops->edge_checks &&
                      !(cflags & (CF_NOIRQ | CF_USE_ICOUNT));
    db->edge_end = tcg_edge_sys && tcg_region && ops->edge_checks &&
                   (cflags & CF_NOIRQ) && !(cflags & CF_USE_ICOUNT);
#endif
    db->edge_checked = false;

    ops->init_disas_context(db, cpu);
    tcg_debug_assert(db->is_jmp == DISAS_NEXT);  /* no early exit */

    /* Every way into a TB brings the boundary globals in registers. */
    if (tcg_ctx->nb_boundary) {
        tcg_gen_boundary_in();
    }

#ifdef CONFIG_USER_ONLY
    tb->smc_check = false;
    tb->smc_inline = false;
    tb->smc_check_end = 0;
    tcg_ctx->smc_stale = NULL;
    tcg_ctx->smc_st_len = 0;
    if (tcg_ctx->smc_have) {
        memset(tcg_ctx->smc_have, 0, tcg_ctx->smc_len);
    }
    tcg_ctx->smc_len = 0;
    tcg_ctx->smc_torn_at = UINT32_MAX;
    smc_split = tcg_smc_check && smc_may_split(db);
    tcg_ctx->smc_unsplit = false;
    if (tcg_smc_track && !smc_split) {
        vaddr page = db->pc_first & TARGET_PAGE_MASK;

        /*
         * A store into the TB's own page restarts it at the store, and
         * what follows may be translated anew: it needs exact flags.
         */
        tcg_ctx->smc_unsplit = smc_page_tracked(page);
        tcg_ctx->fault_exact = tcg_ctx->smc_unsplit ||
                               smc_page_tracked(page + TARGET_PAGE_SIZE);
        if (tcg_ctx->fault_exact) {
            tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_SMC);
        }
    }
#endif

    /* Start translating.  */
    db->smc_poll = false;
#ifdef CONFIG_USER_ONLY
    if (smc_may_poll(db, cflags)) {
        db->smc_poll = true;
        db->edge_checks = false;    /* the count is at the entry */
        tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_SMC);
    }
#endif
    icount_start_insn = gen_tb_start(db, cflags);
#ifdef CONFIG_USER_ONLY
    smc_mark = tcg_last_op();
#endif
    ops->tb_start(db, cpu);
    tcg_debug_assert(db->is_jmp == DISAS_NEXT);  /* no early exit */

    plugin_enabled = plugin_gen_tb_start(cpu, db);
    db->plugin_enabled = plugin_enabled;
    if (plugin_enabled) {
        tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_PLUGIN);
    }

    /*
     * With tcg_region, a TB may branch back to its first insn instead
     * of chaining to itself.  Not with icount (the budget is charged per
     * TB entry, as smc_poll's count is), plugins (they count TB
     * executions) or without an exit check.  A keyed TB (tcg_ccentry)
     * holds one block and is no region's head; it loops back to its first
     * insn only with its entry state (the front end's choice), so an exit
     * request there finds the key's state (the target's
     * synchronize_from_tb).
     */
    db->loop_label = NULL;
    db->smc_loop_br = NULL;
    db->rep_reentry = false;
    db->region = NULL;
    db->region_capable = false;
    db->goto_tb_used = 0;
    if (tcg_region && !plugin_enabled
        && (tcg_ctx->exitreq_label || db->edge_checks)
        && !(cflags & CF_USE_ICOUNT) && !db->smc_poll) {
        db->loop_label = gen_new_label();
        db->loop_label->loop = true;
        gen_set_label(db->loop_label);
        loop_op = tcg_last_op();
        db->region_capable = (tcg_superblock || tcg_units) && ops->block_start
                             && tb_page_addr0(tb) != -1
                             && !(cflags & CF_COUNT_MASK)
                             && smc_page_unchecked(db->pc_first);
        if (db->region_capable && tcg_superblock) {
            translator_region_sampler_start();
        }
    }
    is_head = db->region_capable && tcg_superblock && region_cap >= 0
              && !(tcg_ccentry && tb_entry_key(tb))
              && translator_region_is_head(tb_page_addr0(tb));
#ifdef CONFIG_USER_ONLY
    /*
     * A keyed TB (tcg_ccentry) holds one block: keyed copies of units
     * would translate their blocks again for each entry state.
     */
    unit = db->region_capable && region_cap >= 0 && !is_head
           && tcg_units > 1 && !(tcg_ccentry && tb_entry_key(tb));
#endif
    if (is_head) {
        tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_REGION);
    }
    if (is_head || unit) {
        TranslatorRegion *r = tcg_malloc(sizeof(*r));
        bool kept = unit;

        if (is_head) {
            g_mutex_lock(&region_lock);
            kept = region_set_contains(region_kept, tb_page_addr0(tb));
            g_mutex_unlock(&region_lock);
        }
        g_free(region_cur_trial);
        region_cur_trial = NULL;
        if (!kept) {
            region_cur_trial = g_new0(RegionTrial, 1);
            region_cur_trial->key = tb_page_addr0(tb);
            region_cur_trial->cs_base = tb->cs_base;
            region_cur_trial->flags = tb->flags;
            region_cur_trial->cflags = cflags;
            /* Count entries before the head's label. */
            tcg_ctx->emit_before_op = loop_op;
            region_count(&region_cur_trial->entries);
            tcg_ctx->emit_before_op = NULL;
        }

        r->cpu = cpu;
        r->unit = unit;
        r->page2 = -1;
        r->n = r->next = 1;
        r->backedges = 0;
        r->stubbing = false;
        r->block_insns = 0;
        r->end = pc;
        r->pc[0] = pc;
        r->label[0] = db->loop_label;
        /* The head is entered from outside the region. */
        r->meet[0] = r->assumed[0] = -1;
        db->loop_label->loop = false;
        db->loop_label->region = true;
        db->region = r;
        region_tried = 1;
        region_head_key = tb_page_addr0(tb);
    }
#ifdef CONFIG_USER_ONLY
    /* A TB of several blocks holds no checked code: none needs ending. */
    smc_split = smc_split && !db->region;
#endif

 next_block:
    while (!(db->region && db->region->stubbing)) {
        vaddr insn_pc = db->pc_next;

        *max_insns = ++db->num_insns;
        ops->insn_start(db, cpu);
        db->insn_start = tcg_last_op();
#ifndef CONFIG_USER_ONLY
        if (first_insn_start == NULL) {
            first_insn_start = db->insn_start;
        }
#endif
        tcg_debug_assert(db->is_jmp == DISAS_NEXT);  /* no early exit */

        if (plugin_enabled) {
            plugin_gen_insn_start(cpu, db);
        }

        /*
         * Disassemble one instruction.  The translate_insn hook should
         * update db->pc_next and db->is_jmp to indicate what should be
         * done next -- either exiting this loop or locate the start of
         * the next instruction.
         */
        tcg_ctx->insn_pc = db->pc_next;
        tcg_ctx->ldst_private = false;
        tcg_ctx->ldst_vector = false;
        tcg_ctx->gen_insn_pc[db->num_insns - 1] = db->pc_next;
        ops->translate_insn(db, cpu);

        /*
         * We can't instrument after instructions that change control
         * flow although this only really affects post-load operations.
         *
         * Calling plugin_gen_insn_end() before we possibly stop translation
         * is important. Even if this ends up as dead code, plugin generation
         * needs to see a matching plugin_gen_insn_{start,end}() pair in order
         * to accurately track instrumented helpers that might access memory.
         */
        if (plugin_enabled) {
            plugin_gen_insn_end();
        }

        /* Stop translation if translate_insn so indicated.  */
        if (db->is_jmp != DISAS_NEXT) {
            break;
        }

        /*
         * End the TB after an instruction known to do I/O, so that its
         * accesses happen with can_do_io set.
         */
        if (tcg_iolast && !icount_enabled() &&
            tb_io_insn_known(insn_pc)) {
            db->is_jmp = DISAS_TOO_MANY;
            if (db->edge_checks) {
                db->edge_end = true;
            }
            break;
        }

#ifdef CONFIG_USER_ONLY
        /* Stop after an insn that may store into the TB's own code.  */
        if (smc_split && smc_insn_ends_tb(db, insn_pc, db->insn_start)) {
            db->is_jmp = DISAS_TOO_MANY;
            break;
        }
#endif

        /* Stop translation if the output buffer is full,
           or we have executed all of the allowed instructions.  */
        if (tcg_op_buf_full() || db->num_insns >= db->max_insns) {
            db->is_jmp = DISAS_TOO_MANY;
            if (db->region) {
                db->region->stubbing = true;
            }
            break;
        }

        /* A loop header split off starts a block: jump (fall) into it. */
        if (db->region && region_n_split && region_is_split(db->pc_next)) {
            db->is_jmp = DISAS_TOO_MANY;
            break;
        }
    }

    /* Emit code to exit the TB, as indicated by db->is_jmp.  */
    ops->tb_stop(db, cpu);
    if (db->region) {
        TranslatorRegion *r = db->region;

        r->end = MAX(r->end, db->pc_next);
        r->bend[r->next - 1] = db->pc_next;
        if (r->next < r->n) {
            /*
             * The next block of the region.  Once the insn budget is spent,
             * the remaining blocks only jump out to themselves.
             */
            gen_set_label(r->label[r->next]);
#ifndef CONFIG_USER_ONLY
            /* The last insn's block may branch back to this one. */
            if (!tcg_iolazy_active()) {
                set_can_do_io(db, false);
            }
#endif
            db->pc_next = r->pc[r->next];
            r->assumed[r->next] = region_entry_is_dyn(db->pc_next)
                                  ? -1 : r->meet[r->next];
            r->next++;
            db->is_jmp = r->stubbing ? DISAS_TOO_MANY : DISAS_NEXT;
            r->block_insns = db->num_insns;
            ops->block_start(db, cpu);
            if (tcg_op_buf_full() || db->num_insns >= db->max_insns) {
                r->stubbing = true;
                db->is_jmp = DISAS_TOO_MANY;
            }
            goto next_block;
        }
        if (r->unit && r->n == 1) {
            /*
             * A plain TB: its start is the loop label again, and its end
             * the one the front end set, as for any TB.
             */
            db->loop_label->region = false;
            db->loop_label->loop = true;
        } else if (r->unit) {
            /* A unit gains without a cycle: its jumps stay within it. */
            db->pc_next = r->end;
        } else if (r->n == 1 || !r->backedges) {
            /* Nothing to gain: translate the head as a plain TB. */
            region_drop(tb_page_addr0(tb));
            region_reject = true;
            g_free(region_cur_trial);
            region_cur_trial = NULL;
            siglongjmp(tcg_ctx->jmp_trans, -2);
        } else {
            db->pc_next = r->end;
        }
    }
    gen_tb_end(tb, cflags, icount_start_insn, db->num_insns);
    /* Every exit checks, or the entry checks (no edge checks at all). */
    tb->edge_end = db->edge_end || !db->edge_checks;

#ifndef CONFIG_USER_ONLY
    /*
     * Manage can_do_io for the translation block: set to false before
     * the first insn and set to true before the last insn.
     *
     * Nothing reads can_do_io in user-only builds.  There is no MMIO
     * there, and every reader (cputlb.c, watchpoint.c, icount) is in
     * system_ss, so skip the two stores per TB entirely.
     */
    if (tcg_iolazy_active()) {
        /* I/O finds whether its insn is the last (cpu_io_last_insn). */
    } else if (db->num_insns == 1) {
        tcg_debug_assert(first_insn_start == db->insn_start);
    } else {
        tcg_debug_assert(first_insn_start != db->insn_start);
        tcg_ctx->emit_before_op = first_insn_start;
        set_can_do_io(db, false);
    }
    if (!tcg_iolazy_active()) {
        tcg_ctx->emit_before_op = db->insn_start;
        set_can_do_io(db, true);
        tcg_ctx->emit_before_op = NULL;
    }
#endif

    /* May be used by disas_log or plugin callbacks. */
    tb->size = db->pc_next - db->pc_first;
    tb->icount = db->num_insns;

#ifdef CONFIG_USER_ONLY
    if (tcg_smc_check && smc_needs_check(db, tb)) {
        if (tcg_smc_store_test && tcg_has_smc_store_test()) {
            smc_note_store_tests(db, tb);
        } else if (tcg_smc_store_test) {
            smc_gen_store_tests(db, tb);
        }
        /*
         * A TB that loops back to its start (tcg_region) checks at its
         * loop label, so on every iteration as at its entry, unless
         * x-smc-loop gives it a periodic check.
         */
        if (smc_loop_qualifies(db)) {
            smc_gen_check(db, tb, smc_gen_loop_period(db, smc_mark));
        } else {
            smc_gen_check(db, tb, db->loop_label ? loop_op : smc_mark);
        }
    }
#endif

    if (plugin_enabled) {
        plugin_gen_tb_end(cpu, db->num_insns);
    }

    if (qemu_loglevel_mask(CPU_LOG_TB_IN_ASM)
        && qemu_log_in_addr_range(db->pc_first)) {
        FILE *logfile = qemu_log_trylock();
        if (logfile) {
            fprintf(logfile, "----------------\n");

            if (!ops->disas_log ||
                !ops->disas_log(db, cpu, logfile)) {
                fprintf(logfile, "IN: %s\n", lookup_symbol(db->pc_first));
                target_disas(logfile, cpu, db);
            }
            fprintf(logfile, "\n");
            qemu_log_unlock(logfile);
        }
    }
}

static bool translator_ld_1(CPUArchState *env, DisasContextBase *db,
                            void *dest, vaddr pc, size_t len)
{
    TranslationBlock *tb = db->tb;
    vaddr last = pc + len - 1;
    void *host;
    vaddr base;

    /* Use slow path if first page is MMIO. */
    if (unlikely(tb_page_addr0(tb) == -1)) {
        /* We capped translation with first page MMIO in tb_gen_code. */
        tcg_debug_assert(db->max_insns == 1);
        return false;
    }

    host = db->host_addr[0];
    base = db->pc_first;

    if (likely(((base ^ last) & TARGET_PAGE_MASK) == 0)) {
        /* Entire read is from the first page. */
        goto do_read;
    }

    if (unlikely(((base ^ pc) & TARGET_PAGE_MASK) == 0)) {
        /*
         * Read begins on the first page and extends to the second.
         * The unaligned read is never atomic.
         */
        size_t len0 = -(pc | TARGET_PAGE_MASK);
        memcpy(dest, host + (pc - base), len0);
        pc += len0;
        dest += len0;
        len -= len0;
    }

    /*
     * The read must conclude on the second page and not extend to a third.
     *
     * TODO: This doesn't handle address space wraparound properly for
     * multi-byte reads, as we don't know the size of the address space here.
     * But if the target translator wraps pc to 0 itself, and issues aligned
     * reads, then this can work.
     */
    if (db->pc_second_page == -1) {
        db->pc_second_page = pc & TARGET_PAGE_MASK;
    } else {
        assert((pc & TARGET_PAGE_MASK) == db->pc_second_page);
    }
    assert((last & TARGET_PAGE_MASK) == db->pc_second_page);
    base = db->pc_second_page;
    host = db->host_addr[1];

    if (host == NULL) {
        tb_page_addr_t page0, old_page1, new_page1;

        new_page1 = get_page_addr_code_hostp(env, base, &db->host_addr[1]);

        /*
         * If the second page is MMIO, treat as if the first page
         * was MMIO as well, so that we do not cache the TB.
         */
        if (unlikely(new_page1 == -1)) {
            tb_unlock_pages(tb);
            tb_set_page_addr0(tb, -1);
            /* Require that this be the final insn. */
            db->max_insns = db->num_insns;
            return false;
        }

        /*
         * If this is not the first time around, and page1 matches,
         * then we already have the page locked.  Alternately, we're
         * not doing anything to prevent the PTE from changing, so
         * we might wind up with a different page, requiring us to
         * re-do the locking.
         */
        old_page1 = tb_page_addr1(tb);
        if (likely(new_page1 != old_page1)) {
            page0 = tb_page_addr0(tb);
            if (unlikely(old_page1 != -1)) {
                tb_unlock_page1(page0, old_page1);
            }
            tb_set_page_addr1(tb, new_page1);
            mmap_lock();
            tb_lock_page1(page0, new_page1);
            mmap_unlock();
#ifdef CONFIG_USER_ONLY
            smc_second_page(base);
#endif
        }
        host = db->host_addr[1];
    }

 do_read:
    /*
     * Assume aligned reads should be atomic, if possible.
     * We're not in a position to jump out with EXCP_ATOMIC.
     */
    host += pc - base;
    switch (len) {
    case 2:
        if (QEMU_IS_ALIGNED(pc, 2)) {
            uint16_t t = qatomic_read((uint16_t *)host);
            stw_he_p(dest, t);
            return true;
        }
        break;
    case 4:
        if (QEMU_IS_ALIGNED(pc, 4)) {
            uint32_t t = qatomic_read((uint32_t *)host);
            stl_he_p(dest, t);
            return true;
        }
        break;
    case 8:
        if (QEMU_IS_ALIGNED(pc, 8)) {
            uint64_t t = qatomic_read((uint64_t *)host);
            stq_he_p(dest, t);
            return true;
        }
        break;
    }
    /* Unaligned or partial read from the second page is not atomic. */
    memcpy(dest, host, len);
    return true;
}

#ifdef CONFIG_USER_ONLY
static void smc_grow(TCGContext *s, size_t size)
{
    if (size > s->smc_buf_size) {
        size_t old = s->smc_buf_size;

        s->smc_buf_size = MAX(old * 2, size + 256);
        s->smc_buf = g_realloc(s->smc_buf, s->smc_buf_size);
        s->smc_have = g_realloc(s->smc_have, s->smc_buf_size);
        memset(s->smc_have + old, 0, s->smc_buf_size - old);
    }
}

/*
 * x-smc=check: keep the guest bytes the translator reads, at their
 * offsets from the TB's start, for the CRC its entry check compares with.
 * The first read of a byte wins; the first offset where a later read
 * differs is kept (a byte changed during translation).
 */
static void smc_capture(DisasContextBase *db, vaddr pc, const void *src,
                        size_t len)
{
    TCGContext *s = tcg_ctx;
    const uint8_t *b = src;
    size_t off;

    if (pc < db->pc_first) {
        return;
    }
    off = pc - db->pc_first;
    smc_grow(s, off + len);
    for (size_t i = 0; i < len; i++) {
        if (!s->smc_have[off + i]) {
            s->smc_buf[off + i] = b[i];
            s->smc_have[off + i] = 1;
        } else if (s->smc_buf[off + i] != b[i]) {
            s->smc_torn_at = MIN(s->smc_torn_at, off + i);
        }
    }
    s->smc_len = MAX(s->smc_len, off + len);
}

bool translator_smc_check(void)
{
    return tcg_smc_check;
}
#else
static void smc_capture(DisasContextBase *db, vaddr pc, const void *src,
                        size_t len)
{
}

bool translator_smc_check(void)
{
    return false;
}
#endif

static bool translator_ld(CPUArchState *env, DisasContextBase *db,
                          void *dest, vaddr pc, size_t len)
{
    bool ok = translator_ld_1(env, db, dest, pc, len);

    if (ok && translator_smc_check()) {
        smc_capture(db, pc, dest, len);
    }
    if (ok && tcg_ctx->cap_on) {
        tcg_cache_read(tcg_ctx, pc, dest, len);
    }
    return ok;
}

static void record_save(DisasContextBase *db, vaddr pc,
                        const void *from, int size)
{
    int offset;

    /*
     * In translator_ld, we verified that we touched no more than 2 pages,
     * but we did not verify that they were virtually contiguous.
     * Here, reimagine the two pages as virtually contiguous.
     */
    if (likely(((db->pc_first ^ pc) & TARGET_PAGE_MASK) == 0)) {
        /* first page */
        /* Do not record probes before the start of TB. */
        if (pc < db->pc_first) {
            return;
        }
        offset = pc - db->pc_first;
    } else {
        int first_page_end_offset = -(db->pc_first | TARGET_PAGE_MASK);
        assert(db->pc_second_page != -1);
        assert((pc & TARGET_PAGE_MASK) == db->pc_second_page);
        offset = pc - db->pc_second_page + first_page_end_offset;
    }

    /*
     * Either the first or second page may be I/O.  If it is the second,
     * then the first byte we need to record will be at a non-zero offset.
     * In either case, we should not need to record but a single insn.
     *
     * A read may re-read bytes that are already recorded: a target may
     * fetch a whole aligned word to decode an insn (e.g. riscv Ziccif),
     * then probe the following insn, which lies within that same word.
     * Such a read extends the record only by the bytes past its end.
     */
    if (db->record_len == 0) {
        db->record_start = offset;
        db->record_len = size;
    } else {
        int end = offset - db->record_start + size;

        assert(offset >= db->record_start);
        assert(offset <= db->record_start + db->record_len);
        assert(end <= sizeof(db->record));
        db->record_len = MAX(db->record_len, end);
    }

    memcpy(db->record + (offset - db->record_start), from, size);
}

size_t translator_st_len(const DisasContextBase *db)
{
    return db->fake_insn ? db->record_len : db->tb->size;
}

bool translator_st(const DisasContextBase *db, void *dest,
                   vaddr addr, size_t len)
{
    size_t offset, offset_end;

    if (addr < db->pc_first) {
        return false;
    }
    offset = addr - db->pc_first;
    offset_end = offset + len;
    if (offset_end > translator_st_len(db)) {
        return false;
    }

    if (!db->fake_insn) {
        size_t offset_page1 = -(db->pc_first | TARGET_PAGE_MASK);

        /* Get all the bytes from the first page. */
        if (db->host_addr[0]) {
            if (offset_end <= offset_page1) {
                memcpy(dest, db->host_addr[0] + offset, len);
                return true;
            }
            if (offset < offset_page1) {
                size_t len0 = offset_page1 - offset;
                memcpy(dest, db->host_addr[0] + offset, len0);
                offset += len0;
                dest += len0;
            }
        }

        /* Get any bytes from the second page. */
        if (db->host_addr[1] && offset >= offset_page1) {
            memcpy(dest, db->host_addr[1] + (offset - offset_page1),
                   offset_end - offset);
            return true;
        }
    }

    /* Else get recorded bytes. */
    if (db->record_len != 0 &&
        offset >= db->record_start &&
        offset_end <= db->record_start + db->record_len) {
        memcpy(dest, db->record + (offset - db->record_start),
               offset_end - offset);
        return true;
    }
    return false;
}

uint8_t translator_ldub(CPUArchState *env, DisasContextBase *db, vaddr pc)
{
    uint8_t val;

    if (!translator_ld(env, db, &val, pc, sizeof(val))) {
        MemOpIdx oi = make_memop_idx(MO_UB, db->code_mmuidx);
        val = cpu_ldb_code_mmu(env, pc, oi, 0);
        record_save(db, pc, &val, sizeof(val));
        if (translator_smc_check()) {
            smc_capture(db, pc, &val, sizeof(val));
        }
        if (tcg_ctx->cap_on) {
            tcg_cache_read(tcg_ctx, pc, &val, sizeof(val));
        }
    }
    return val;
}

uint16_t translator_lduw_end(CPUArchState *env, DisasContextBase *db,
                             vaddr pc, MemOp endian)
{
    uint16_t val;

    if (!translator_ld(env, db, &val, pc, sizeof(val))) {
        MemOpIdx oi = make_memop_idx(MO_UW, db->code_mmuidx);
        val = cpu_ldw_code_mmu(env, pc, oi, 0);
        record_save(db, pc, &val, sizeof(val));
        if (translator_smc_check()) {
            smc_capture(db, pc, &val, sizeof(val));
        }
        if (tcg_ctx->cap_on) {
            tcg_cache_read(tcg_ctx, pc, &val, sizeof(val));
        }
    }
    if (endian & MO_BSWAP) {
        val = bswap16(val);
    }
    return val;
}

uint32_t translator_ldl_end(CPUArchState *env, DisasContextBase *db,
                            vaddr pc, MemOp endian)
{
    uint32_t val;

    if (!translator_ld(env, db, &val, pc, sizeof(val))) {
        MemOpIdx oi = make_memop_idx(MO_UL, db->code_mmuidx);
        val = cpu_ldl_code_mmu(env, pc, oi, 0);
        record_save(db, pc, &val, sizeof(val));
        if (translator_smc_check()) {
            smc_capture(db, pc, &val, sizeof(val));
        }
        if (tcg_ctx->cap_on) {
            tcg_cache_read(tcg_ctx, pc, &val, sizeof(val));
        }
    }
    if (endian & MO_BSWAP) {
        val = bswap32(val);
    }
    return val;
}

uint64_t translator_ldq_end(CPUArchState *env, DisasContextBase *db,
                            vaddr pc, MemOp endian)
{
    uint64_t val;

    if (!translator_ld(env, db, &val, pc, sizeof(val))) {
        MemOpIdx oi = make_memop_idx(MO_UQ, db->code_mmuidx);
        val = cpu_ldq_code_mmu(env, pc, oi, 0);
        record_save(db, pc, &val, sizeof(val));
        if (translator_smc_check()) {
            smc_capture(db, pc, &val, sizeof(val));
        }
        if (tcg_ctx->cap_on) {
            tcg_cache_read(tcg_ctx, pc, &val, sizeof(val));
        }
    }
    if (endian & MO_BSWAP) {
        val = bswap64(val);
    }
    return val;
}

void translator_fake_ld(DisasContextBase *db, const void *data, size_t len)
{
    tcg_cache_exclude(tcg_ctx, TCG_CACHE_X_FAKE);
    db->fake_insn = true;
    record_save(db, db->pc_first, data, len);
}
