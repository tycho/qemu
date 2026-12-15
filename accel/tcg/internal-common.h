/*
 * Internal execution defines for qemu (target agnostic)
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef ACCEL_TCG_INTERNAL_COMMON_H
#define ACCEL_TCG_INTERNAL_COMMON_H

#include "exec/cpu-common.h"
#include "qemu/bswap.h"
#include "qemu/crc32c.h"
#include "exec/translation-block.h"
#include "exec/mmap-lock.h"
#include "exec/icount.h"
#include "accel/tcg/tb-cpu-state.h"

extern int64_t max_delay;
extern int64_t max_advance;

extern bool one_insn_per_tb;

/*
 * tcg_ijmp_inline: at a TB exit that looks up the next TB, probe the
 * vCPU's jump cache in generated code, and call helper_lookup_tb_ptr only
 * on a miss (see translator_lookup_and_goto_ptr).
 */
extern bool tcg_ijmp_inline;

/*
 * tcg_xpage: with tcg_ijmp_inline, how a direct jump to another page
 * probes the jump cache: in a short helper call that also looks up a miss
 * (TCG_XPAGE_CALL), or in a call to the backend's shared generated probe
 * (tcg_xpage_stub; else the same probe in C), which reads no guest state,
 * followed on a miss by the full lookup (TCG_XPAGE_STUB).
 */
typedef enum {
    TCG_XPAGE_CALL,
    TCG_XPAGE_STUB,
} TCGXPage;
extern TCGXPage tcg_xpage;

/*
 * tcg_ijguard: in user mode, guard jumps and calls through a pointer at a
 * constant address with the pointer's value at translation time
 * (translator_ptr_guard).
 */
extern bool tcg_ijguard;

#ifdef CONFIG_USER_ONLY
bool ptr_guard_allowed(vaddr pc);
void ptr_guard_respec(TranslationBlock *tb, vaddr pc);
#endif
void tcg_jc_layout_init(void);

/*
 * tcg_jcgen: flushing a vCPU's jump cache moves its salt on (O(1))
 * instead of clearing every entry (see CPUJumpCache); set from the
 * target's TCGCPUOps.jmp_cache_salt_shift.
 */
extern bool tcg_jcgen;

/*
 * tcg_jc_ctx: the jump cache holds only TBs for one TB state at a time
 * (CPUJumpCache.ctx_*), so the generated lookup compares only the key.
 * Set in user mode with tcg_jcgen and the inline lookup.
 */
extern bool tcg_jc_ctx;

/*
 * tcg_iolast: an instruction that did I/O from the middle of its TB is
 * remembered, and translation ends TBs after it, so that its accesses
 * no longer unwind the TB (cpu_io_recompile).  Not with icount.
 */
extern bool tcg_iolast;
bool tb_io_insn_known(vaddr pc);

/*
 * tcg_iolazy: without icount, TBs don't store can_do_io; an access to
 * I/O memory from generated code is allowed in a TB's last insn alone
 * (cpu_io_last_insn), as the stores would allow it.
 */
extern bool tcg_iolazy;

static inline bool tcg_iolazy_active(void)
{
    return tcg_iolazy && !icount_enabled();
}

/*
 * tcg_mmio_lockless: MMIO from generated code to a lockless_io region
 * doesn't take the BQL (the region's callbacks do their own locking).
 */
extern bool tcg_mmio_lockless;

/*
 * x-tlb-grow: grow a softmmu TLB between flushes once it has had this
 * many times its size in fills within 100 ms while over 35% used, and
 * size it for 15-35% use at flushes (0: QEMU's sizing, only at flushes).
 */
extern unsigned tcg_tlb_grow;

/*
 * tcg_jc_global: with tcg_jcgen, jump-cache entries for code on a global
 * page (CPUJumpCache.gsalt) outlive flushes of the non-global
 * translations; set in system mode when x-tblookup and
 * x-cr3-flush=nonglobal are on.
 */
extern bool tcg_jc_global;

/* x-ijlean, as set; tcg_jc_code (tb-jmp-cache.h) is whether it applies. */
extern bool tcg_ijlean;

/*
 * x-smc=check (user mode): self-modifying code is detected by a CRC32C of
 * each TB's guest bytes at its entry, not by write-protecting its pages.
 */
extern bool tcg_smc_check;

/*
 * x-smc-loop (user mode, with x-smc=check): 0, or the period N, a power of
 * two: a TB that loops back to its start without storing checks its code
 * at entry and on every Nth back edge, rather than on every iteration.
 */
extern uint32_t tcg_smc_loop;

/*
 * x-smc-trace (user mode, with x-smc=check): 0, or the most blocks in a
 * checked trace: a TB whose code is checked goes on past a conditional
 * jump to its fall-through on the TB's first page, its taken side leaving
 * the TB through a goto_tb slot of its own (translator_trace_fall).
 */
extern uint32_t tcg_smc_trace;

/*
 * x-smc=check-call: the check at a TB's entry is always a helper call,
 * not the checksum emitted in the TB (where the backend has crc32c).
 */
extern bool tcg_smc_call;

/*
 * x-smc=check: the checksum of a TB's guest code bytes, taken when it is
 * translated and again at its entry.  It reads exactly LEN bytes from P,
 * no more (the code may end at an unmapped page), in overlapping
 * little-endian words: two CRC32C steps for up to 16 bytes, and for
 * longer code three independent chains over interleaved 8-byte words,
 * folded into one at the end.  Any change confined to one chain changes
 * the result.
 */
static inline uint32_t tb_code_sum(const uint8_t *p, uint32_t len)
{
    uint32_t c0 = 0xffffffff, c1 = 0xffffffff, c2 = 0xffffffff;
    const uint8_t *last;

    if (len < 4) {
        if (len & 2) {
            c0 = crc32c_u16(c0, lduw_le_p(p));
            p += 2;
        }
        return len & 1 ? crc32c_u8(c0, *p) : c0;
    }
    if (len <= 8) {
        c0 = crc32c_u32(c0, ldl_le_p(p));
        return crc32c_u32(c0, ldl_le_p(p + len - 4));
    }
    last = p + len - 8;
    for (; p + 24 <= last; p += 24) {
        c0 = crc32c_u64(c0, ldq_le_p(p));
        c1 = crc32c_u64(c1, ldq_le_p(p + 8));
        c2 = crc32c_u64(c2, ldq_le_p(p + 16));
    }
    for (; p < last; p += 8) {
        c0 = crc32c_u64(c0, ldq_le_p(p));
    }
    c0 = crc32c_u64(c0, ldq_le_p(last));
    return len < 32 ? c0 : crc32c_u32(crc32c_u32(c0, c1), c2);
}

extern bool icount_align_option;

/*
 * tcg_prologue_deferred: system mode generates the prologue when the
 * first vCPU is created, after the front end has pinned its guest
 * registers (tcg_pin_system_ok), instead of at accelerator init.
 */
extern bool tcg_prologue_deferred;

/*
 * Return true if CS is not running in parallel with other cpus, either
 * because there are no other cpus or we are within an exclusive context.
 */
static inline bool cpu_in_serial_context(CPUState *cs)
{
    return !tcg_cflags_has(cs, CF_PARALLEL) || cpu_in_exclusive_context(cs);
}

/**
 * cpu_plugin_mem_cbs_enabled() - are plugin memory callbacks enabled?
 * @cs: CPUState pointer
 *
 * The memory callbacks are installed if a plugin has instrumented an
 * instruction for memory. This can be useful to know if you want to
 * force a slow path for a series of memory accesses.
 */
static inline bool cpu_plugin_mem_cbs_enabled(const CPUState *cpu)
{
#ifdef CONFIG_PLUGIN
    return !!cpu->neg.plugin_mem_cbs;
#else
    return false;
#endif
}

TranslationBlock *tb_gen_code(CPUState *cpu, TCGTBCPUState s);
TranslationBlock *tb_htable_lookup(CPUState *cpu, TCGTBCPUState s);
#ifdef CONFIG_USER_ONLY
/* Ends the translation in progress on this thread, if any (tb_gen_code). */
void tb_gen_end(void);
#endif
void page_init(void);
void tb_htable_init(void);
void tb_reset_jump(TranslationBlock *tb, int n);
TranslationBlock *tb_link_page(TranslationBlock *tb, bool defer_pages);
void cpu_restore_state_from_tb(CPUState *cpu, TranslationBlock *tb,
                               uintptr_t host_pc);

/**
 * tlb_init - initialize a CPU's TLB
 * @cpu: CPU whose TLB should be initialized
 */
void tlb_init(CPUState *cpu);
/**
 * tlb_destroy - destroy a CPU's TLB
 * @cpu: CPU whose TLB should be destroyed
 */
void tlb_destroy(CPUState *cpu);

bool tcg_exec_realizefn(CPUState *cpu, Error **errp);
void tcg_exec_unrealizefn(CPUState *cpu);

/*
 * Current cflags for hashing/comparison.  Everything that feeds into the
 * value is folded into CPUState::tcg_cflags when it changes, by
 * tcg_update_cflags(), so that TB dispatch only has to load it.
 */
static inline uint32_t curr_cflags(CPUState *cpu)
{
    return cpu->tcg_cflags;
}

void tb_check_watchpoint(CPUState *cpu, uintptr_t retaddr);

/**
 * get_page_addr_code_hostp()
 * @env: CPUArchState
 * @addr: guest virtual address of guest code
 *
 * See get_page_addr_code() (full-system version) for documentation on the
 * return value.
 *
 * Sets *@hostp as follows.
 * If the return value is -1, sets *@hostp to NULL. Otherwise, sets *@hostp
 * to the host address where @addr's content is kept.
 *
 * Note: this function can trigger an exception.
 */
tb_page_addr_t get_page_addr_code_hostp(CPUArchState *env, vaddr addr,
                                        void **hostp);

/**
 * get_page_addr_code()
 * @env: CPUArchState
 * @addr: guest virtual address of guest code
 *
 * If we cannot translate and execute from the entire RAM page, or if
 * the region is not backed by RAM, returns -1. Otherwise, returns the
 * ram_addr_t corresponding to the guest code at @addr.
 *
 * Note: this function can trigger an exception.
 */
/*
 * get_page_addr_code_probe()
 *
 * As get_page_addr_code(), but never raises an exception: -1 where that
 * would (the page is not mapped or not executable).
 */
tb_page_addr_t get_page_addr_code_probe(CPUArchState *env, vaddr addr);

static inline tb_page_addr_t get_page_addr_code(CPUArchState *env,
                                                vaddr addr)
{
    void *discard;
    return get_page_addr_code_hostp(env, addr, &discard);
}

/*
 * Access to the various translations structures need to be serialised
 * via locks for consistency.  In user-mode emulation access to the
 * memory related structures are protected with mmap_lock.
 * In !user-mode we use per-page locks.
 */
#ifdef CONFIG_USER_ONLY
#define assert_memory_lock() tcg_debug_assert(have_mmap_lock())
#define assert_translation_lock() \
    tcg_debug_assert(have_mmap_lock_translation())
/*
 * Code is invalidated, and page flags change, with no translation in
 * flight: never from inside one with x-partrans (tb_gen_code).
 */
#define assert_no_translation() \
    tcg_debug_assert(!tcg_partrans || !tb_gen_active())
#else
#define assert_memory_lock()
#define assert_translation_lock()
#define assert_no_translation()
#endif

#if defined(CONFIG_SOFTMMU) && defined(CONFIG_DEBUG_TCG)
void assert_no_pages_locked(void);
#else
static inline void assert_no_pages_locked(void) { }
#endif

#ifdef CONFIG_USER_ONLY
static inline void page_table_config_init(void) { }
#else
void page_table_config_init(void);
#endif

#ifndef CONFIG_USER_ONLY
G_NORETURN void cpu_io_recompile(CPUState *cpu, uintptr_t retaddr);
bool cpu_io_last_insn(uintptr_t retaddr);
/* tcg_edge_sys: whether I/O at @retaddr may run without recompiling. */
bool cpu_io_edge_ok(uintptr_t retaddr);
#endif /* CONFIG_USER_ONLY */

void tb_phys_invalidate(TranslationBlock *tb, tb_page_addr_t page_addr);
void tb_set_jmp_target(TranslationBlock *tb, int n, uintptr_t addr);

void tcg_get_stats(AccelState *accel, GString *buf);

/*
 * Multi-block regions (translator_region_target).  A region head is named
 * by where its TB starts, tb_page_addr0(): a PC-relative TB runs at any
 * virtual alias of its code.
 */

/* Make @head a region head; false if it is one or was dropped. */
bool translator_region_promote(tb_page_addr_t head);
/* Whether @head is a region head. */
bool translator_region_is_head(tb_page_addr_t head);
/* Likewise, but -1 if another thread holds the region state. */
int translator_region_try_is_head(tb_page_addr_t head);
/*
 * An I/O access in @tb, which made it end there: if @tb is a region, drop
 * its head for good (true), so the loop isn't recompiled every time.
 */
bool translator_region_io(const TranslationBlock *tb);
/* Code in [@start, @last] was rewritten: forget its region heads. */
void translator_region_forget(tb_page_addr_t start, tb_page_addr_t last);
/*
 * After a TB overflow: true if the TB was a region and the retry takes
 * fewer of its blocks (or a plain TB at its head) instead of fewer insns.
 */
bool translator_region_overflow(void);
/* Before a TB is generated, with its retries: forget the last one's. */
void translator_region_start(void);
/* After a TB is generated: regions take their full size again. */
void translator_region_reset(void);
/* Whether a TB like @tb exists at @pc: its block has run. */
bool translator_region_has_run(CPUState *cpu, const TranslationBlock *tb,
                               vaddr pc);

/* A region whose probation is over; its TB is to be invalidated. */
typedef struct TranslatorRegionVerdict {
    tb_page_addr_t head;
    uint64_t cs_base;
    uint32_t flags, cflags;
} TranslatorRegionVerdict;

/*
 * Judge regions whose probation is over, or has gone on too long: at most
 * @max, into @v.  None if another thread holds the region state.
 */
int translator_region_judge(TranslatorRegionVerdict *v, int max);
/* Start the profile sampler that finds region heads (tcg_superblock). */
void translator_region_sampler_start(void);
/*
 * Stop the sampler for good, where it holds nothing; whether it has (or
 * never started), and its thread id in *@tid (0 if it never started).
 */
void translator_region_sampler_park(void);
bool translator_region_sampler_parked(int *tid);

#ifdef CONFIG_USER_ONLY
/*
 * [EXP] Measurement only.  XTCG_SMC_DOUBLE: each x-smc=check entry check
 * emitted twice (its cost, measured by the slowdown).  XTCG_SMC_SHAPE:
 * with x-smc=protect, TBs shaped as x-smc=check shapes them (one block,
 * ended after stores) on writable pages, with no check.  XTCG_SMC_CENSUS: every TB calls
 * helper_xc_census at its entry (at its loop label if it loops), and the
 * entries of checked TBs are counted by what ran before them; printed at
 * exit.
 */
#define XC_CHECKED      1   /* the TB checks its code at entry */
#define XC_STOREFREE    2   /* no op of the TB may store */
#define XC_SPLIT        4   /* ended after an insn that may store */
#define XC_LOOP         8   /* loops back to its start (in-TB loop) */
#define XC_PERIODIC     16  /* x-smc-loop's periodic check */
extern int xc_double, xc_census, xc_shape;
#define XC_KEYED 32
#define XC_TRACE  64
void xc_note_succ(TranslationBlock *tb, vaddr dest);
void xc_census_init(void);
void xc_census_report(void);
void xc_note_gen(TranslationBlock *tb, int host_size);
#endif

#endif
