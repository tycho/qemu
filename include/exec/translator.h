/*
 * Generic intermediate code generation.
 *
 * Copyright (C) 2016-2017 Lluís Vilanova <vilanova@ac.upc.edu>
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#ifndef EXEC__TRANSLATOR_H
#define EXEC__TRANSLATOR_H

/*
 * Include this header from a target-specific file, and add a
 *
 *     DisasContextBase base;
 *
 * member in your target-specific DisasContext.
 */

#include "exec/memop.h"
#include "exec/vaddr.h"
#include "tcg/tcg.h"

/**
 * DisasJumpType:
 * @DISAS_NEXT: Next instruction in program order.
 * @DISAS_TOO_MANY: Too many instructions translated.
 * @DISAS_NORETURN: Following code is dead.
 * @DISAS_TARGET_*: Start of target-specific conditions.
 *
 * What instruction to disassemble next.
 */
typedef enum DisasJumpType {
    DISAS_NEXT,
    DISAS_TOO_MANY,
    DISAS_NORETURN,
    DISAS_TARGET_0,
    DISAS_TARGET_1,
    DISAS_TARGET_2,
    DISAS_TARGET_3,
    DISAS_TARGET_4,
    DISAS_TARGET_5,
    DISAS_TARGET_6,
    DISAS_TARGET_7,
    DISAS_TARGET_8,
    DISAS_TARGET_9,
    DISAS_TARGET_10,
    DISAS_TARGET_11,
} DisasJumpType;

/**
 * DisasContextBase:
 * @tb: Translation block for this disassembly.
 * @pc_first: Address of first guest instruction in this TB.
 * @pc_next: Address of next guest instruction in this TB (current during
 *           disassembly).
 * @pc_second_page: Address of the beginning of the second page of this TB,
 *                  or -1 if the TB does not yet extend to a second page.
 * @is_jmp: What instruction to disassemble next.
 * @num_insns: Number of translated instructions (including current).
 * @max_insns: Maximum number of instructions to be translated in this TB.
 * @plugin_enabled: TCG plugin enabled in this TB.
 * @fake_insn: True if translator_fake_ldb used.
 * @insn_start: The last op emitted by the insn_start hook,
 *              which is expected to be INDEX_op_insn_start.
 *
 * Architecture-agnostic disassembly context.
 */
struct DisasContextBase {
    TranslationBlock *tb;
    vaddr pc_first;
    vaddr pc_next;
    vaddr pc_second_page;
    DisasJumpType is_jmp;
    int num_insns;
    int max_insns;
    bool plugin_enabled;
    bool fake_insn;
    uint8_t code_mmuidx;
    struct TCGOp *insn_start;
    void *host_addr[2];
    /*
     * With tcg_region, the label before the TB's first insn, or NULL: a
     * direct jump back to pc_first may branch to it (translator_loop_back).
     */
    struct TCGLabel *loop_label;
    /*
     * x-smc-loop: the branch back to loop_label (translator_loop_back),
     * before which a periodic check of the TB's code may go; NULL if
     * none may.  rep_reentry: the loop back re-enters the current insn
     * (a repeated string insn), which gets no periodic check.
     */
    struct TCGOp *smc_loop_br;
    bool rep_reentry;
    /*
     * Whether the exit request is checked on the TB's backward and
     * indirect exits instead of at its entry (translator_edge_check).
     */
    bool edge_checks;
    /*
     * In system mode with edge checks: whether every exit of the TB
     * checks, because an insn in it may make an interrupt pending (I/O)
     * that must be taken right after it (TranslationBlock.edge_end).
     */
    bool edge_end;
    /*
     * Set by a front end around the exits of one branch whose exit check
     * it has already emitted, ahead of the branch on every path to them,
     * with no guest effect in between: translator_edge_check() then emits
     * no check.
     */
    bool edge_checked;
    /*
     * A multi-block region (translator_region_target), or NULL; whether
     * this TB may become one; the goto_tb slots it has used.
     */
    struct TranslatorRegion *region;
    bool region_capable;
    unsigned goto_tb_used;
    /*
     * x-smc-trace: the most blocks this TB may hold as a checked trace (0:
     * it is none), and the blocks it holds so far (translator_trace_fall).
     */
    int trace_max;
    int trace_blocks;

    /*
     * Record insn data that we cannot read directly from host memory.
     * There are only two reasons we cannot use host memory:
     * (1) We are executing from I/O,
     * (2) We are executing a synthetic instruction (s390x EX).
     * In both cases we need record exactly one instruction,
     * and thus the maximum amount of data we record is limited.
     */
    int record_start;
    int record_len;
    uint8_t record[32];
};

/**
 * TranslatorOps:
 * @init_disas_context:
 *      Initialize the target-specific portions of DisasContext struct.
 *      The generic DisasContextBase has already been initialized.
 *
 * @tb_start:
 *      Emit any code required before the start of the main loop,
 *      after the generic gen_tb_start().
 *
 * @insn_start:
 *      Emit the tcg_gen_insn_start opcode.
 *
 * @translate_insn:
 *      Disassemble one instruction and set db->pc_next for the start
 *      of the following instruction.  Set db->is_jmp as necessary to
 *      terminate the main loop.
 *
 * @tb_stop:
 *      Emit any opcodes required to exit the TB, based on db->is_jmp.
 *
 * @disas_log:
 *      Print instruction disassembly to log.
 */
typedef struct TranslatorOps {
    void (*init_disas_context)(DisasContextBase *db, CPUState *cpu);
    void (*tb_start)(DisasContextBase *db, CPUState *cpu);
    void (*insn_start)(DisasContextBase *db, CPUState *cpu);
    void (*translate_insn)(DisasContextBase *db, CPUState *cpu);
    void (*tb_stop)(DisasContextBase *db, CPUState *cpu);
    bool (*disas_log)(const DisasContextBase *db, CPUState *cpu, FILE *f);
    /*
     * Whether the target calls translator_edge_check() on every exit that
     * goes to another TB without the main loop, so that TBs need not
     * check the exit request at their entry.
     */
    bool edge_checks;
    /*
     * Start translating another block of a multi-block region at
     * db->pc_next: reset what the front end tracks across insns to the
     * state of a TB entry.  Targets without it don't form regions.
     */
    void (*block_start)(DisasContextBase *db, CPUState *cpu);
} TranslatorOps;

/**
 * translator_loop:
 * @cpu: Target vCPU.
 * @tb: Translation block.
 * @max_insns: Maximum number of insns to translate.
 * @pc: guest virtual program counter address
 * @host_pc: host physical program counter address
 * @ops: Target-specific operations.
 * @db: Disassembly context.
 * @addr_type: TCG Type for addresses (TCG_TYPE_VA).
 *
 * Generic translator loop.
 *
 * Translation will stop in the following cases (in order):
 * - When is_jmp set by #TranslatorOps::breakpoint_check.
 *   - set to DISAS_TOO_MANY exits after translating one more insn
 *   - set to any other value than DISAS_NEXT exits immediately.
 * - When is_jmp set by #TranslatorOps::translate_insn.
 *   - set to any value other than DISAS_NEXT exits immediately.
 * - When the TCG operation buffer is full.
 * - When single-stepping is enabled (system-wide or on the current vCPU).
 * - When too many instructions have been translated.
 */
void translator_loop(CPUState *cpu, TranslationBlock *tb, int *max_insns,
                     vaddr pc, void *host_pc, const TranslatorOps *ops,
                     DisasContextBase *db, TCGType addr_type);

/**
 * translator_use_goto_tb
 * @db: Disassembly context
 * @dest: target pc of the goto
 *
 * Return true if goto_tb is allowed between the current TB
 * and the destination PC.
 */
bool translator_use_goto_tb(DisasContextBase *db, vaddr dest);

/**
 * translator_loop_back:
 * @db: Disassembly context
 * @dest: the destination of a direct jump
 *
 * If @dest is the TB's first insn and the TB may loop (tcg_region), emit
 * the check of the exit request that a TB entry does, then a branch back
 * to the first insn, and return true: the caller has already brought the
 * guest state up to date as for a jump between TBs.  Otherwise return
 * false and emit nothing.
 */
bool translator_loop_back(DisasContextBase *db, vaddr dest);

/**
 * translator_smc_loop_init:
 *
 * With x-smc-loop, create the TCG global that counts the back edges of
 * loops with a periodic check of their code.  Called once, after tcg_init.
 */
void translator_smc_loop_init(void);

/**
 * translator_edge_check
 * @db: Disassembly context
 * @dest: the destination of a jump to another TB; for an indirect jump,
 *        db->pc_first
 *
 * With db->edge_checks, a TB doesn't check the exit request at its entry;
 * its exits do, where a chain of TBs may close a cycle: a direct jump to
 * @dest at or before the TB's start (every cycle of TBs has such a jump,
 * from the one that starts last), and an indirect jump.  Emit that check
 * and return the label it branches to when an exit is requested, at which
 * the caller leaves to the main loop with the guest state of @dest (as
 * for an unchained jump).  Otherwise return NULL and emit nothing.  The
 * guest state must be up to date as for a jump between TBs.
 */
TCGLabel *translator_edge_check(DisasContextBase *db, vaddr dest);

/*
 * translator_use_foreign_call: with tcg_ecinline, whether a direct jump to
 * @dest, which the front end may chain (no single-stepping or other
 * per-insn exit pending), leaves for code that isn't the guest's from the
 * TB (tcg_foreign_code).  translator_gen_foreign_call() then ends the TB
 * there, the guest's pc already set to @dest: goto_ptr to
 * tcg_ec_callout_entry, a host address no translation cache keeps.
 */
bool translator_use_foreign_call(DisasContextBase *db, vaddr dest);
void translator_gen_foreign_call(DisasContextBase *db);

/**
 * translator_ptr_guard
 * @db: Disassembly context
 * @pc: virtual pc of the jump or call
 * @addr: guest virtual address of the pointer it goes through
 * @mop: size and byte order of the pointer
 * @val: the pointer's current value
 *
 * For a jump or call at @pc through a pointer at the constant address
 * @addr: return true if the target should guard the transfer with the
 * pointer's value at translation time, setting @val to it.  The target
 * then compares the loaded pointer with @val, leaves through a direct
 * jump to @val on a match, and otherwise calls
 * translator_gen_ptr_respec() before its usual indirect jump.  Reads
 * @addr without faulting; @val is a prediction only.  User mode with
 * x-ijguard, while the site has re-speculations left.
 */
bool translator_ptr_guard(DisasContextBase *db, vaddr pc, vaddr addr,
                          MemOp mop, uint64_t *val);

/**
 * translator_gen_ptr_respec
 * @db: Disassembly context
 * @pc: virtual pc of the guarded jump or call
 *
 * On the miss path of a guard from translator_ptr_guard(): invalidate
 * this TB, so that the site is translated again with the pointer's new
 * value, or, once the site has used its re-speculations, without a guard.
 */
void translator_gen_ptr_respec(DisasContextBase *db, vaddr pc);

/**
 * translator_use_inline_lookup
 * @db: Disassembly context
 *
 * Return true if translator_lookup_and_goto_ptr() may be used to end the
 * current TB.
 */
bool translator_use_inline_lookup(DisasContextBase *db);

/**
 * translator_lookup_and_goto_ptr
 * @db: Disassembly context
 * @pc: virtual pc of the next TB
 * @cs_base: cs_base of the next TB
 * @flags: flags of the next TB
 * @direct: the jump is direct (its target is fixed), to another page
 *
 * Like tcg_gen_lookup_and_goto_ptr(), for a target that knows at
 * translation time the CPU state at this TB exit: @cs_base and @flags must
 * be what TCGCPUOps.get_tb_cpu_state() would return there, and @pc its pc.
 * Probe the vCPU's jump cache, and call helper_lookup_tb_ptr only on a
 * miss.  An indirect jump probes in generated code; a @direct one, which
 * runs rarely per site but has many sites, in a short helper call.  Only
 * valid when translator_use_inline_lookup() returns true.
 */
void translator_lookup_and_goto_ptr(DisasContextBase *db, TCGv_i64 pc,
                                    uint64_t cs_base, uint32_t flags,
                                    bool direct);

/**
 * translator_exit_check:
 * @db: Disassembly context
 * @exit: label to branch to if an exit is requested
 *
 * Emit the check of the exit request that a TB entry does, as a branch to
 * @exit; marks the TB as one that loops.
 */
void translator_exit_check(DisasContextBase *db, struct TCGLabel *exit);

/**
 * translator_region_target:
 * @db: Disassembly context
 * @dest: the destination of a direct jump
 * @backward: set if the jump goes back to a block already translated
 *
 * @state: the state the jump leaves that the front end may rely on in
 *         @dest's block (tcg_region_entry), or -1
 *
 * In a multi-block region, the label of @dest's block, adding the block if
 * it may join the region; NULL if @dest is outside (the jump leaves the TB
 * as usual).  The caller has brought the guest state up to date as for a
 * jump between TBs.  A backward jump must check the exit request first
 * (translator_exit_check).  If @dest's block was started for another
 * @state, the region is translated again with that block's state unknown.
 */
struct TCGLabel *translator_region_target(DisasContextBase *db, vaddr dest,
                                          bool *backward, int state);

/**
 * translator_region_entry:
 * @db: Disassembly context
 *
 * In the block_start hook: the @state every jump into the block leaves
 * (translator_region_target), or -1 if they differ, if the block is the
 * region's head, or without tcg_region_entry.
 */
int translator_region_entry(const DisasContextBase *db);

/**
 * translator_region_more:
 * @db: Disassembly context
 *
 * In the tb_stop hook: whether another block of the region follows.  Work
 * for the whole TB, such as finishing a check emitted on entry, waits for
 * the last block's tb_stop.
 */
bool translator_region_more(const DisasContextBase *db);

/**
 * translator_region_backward:
 * @db: Disassembly context
 * @dest: the destination of a direct jump
 *
 * Whether translator_region_target(@db, @dest) would branch back to a block
 * already translated; adds nothing.
 */
bool translator_region_backward(DisasContextBase *db, vaddr dest);

/**
 * translator_goto_tb_slot:
 * @db: Disassembly context
 * @slot: the goto_tb slot the front end would use (0 or 1)
 *
 * Set @slot to the goto_tb slot to use: the same, or in a multi-block
 * region or a checked trace with side exits a slot that is still free.
 * Return false if none is (leave the TB by lookup instead).
 */
bool translator_goto_tb_slot(DisasContextBase *db, int *slot);

/**
 * translator_goto_tb_numbered:
 * @db: Disassembly context
 *
 * Whether the TB's goto_tb slots are numbered by the front end (0 and 1
 * for a jump's two ways, and the others from those) rather than taken by
 * translator_goto_tb_slot from those still free.
 */
bool translator_goto_tb_numbered(const DisasContextBase *db);

/**
 * translator_trace_fall:
 * @db: Disassembly context
 * @next: the fall-through of the conditional jump being translated
 *
 * x-smc-trace: whether a conditional jump, whose condition the front end
 * has just emitted as a branch to a label, goes on within the TB to its
 * fall-through, @next: the TB's code is checked at entry, @next is on its
 * first page, the trace has fewer than its most blocks, and goto_tb slots
 * are left for the side exit and the last block's two ways.  If so, the
 * front end emits the taken side at the label, an exit from the TB as a
 * TB ending at the jump has, calls translator_trace_side_exit, and goes
 * on translating at @next.
 */
bool translator_trace_fall(DisasContextBase *db, vaddr next);

/**
 * translator_trace_side_exit:
 * @db: Disassembly context
 * @mark: the last op before the side exit
 *
 * x-smc-trace: set aside the ops emitted after @mark, a side exit that
 * starts at its label and leaves the TB, to follow the TB's last block.
 */
void translator_trace_side_exit(DisasContextBase *db, struct TCGOp *mark);

/**
 * translator_in_tb_pages:
 * @db: Disassembly context
 * @addr: guest address
 *
 * Whether @addr is on a page the TB may translate from without ending:
 * the first page, or in a multi-block region its second page too.
 */
bool translator_in_tb_pages(const DisasContextBase *db, vaddr addr);

/**
 * translator_io_start
 * @db: Disassembly context
 *
 * Adjust db->is_jmp to DISAS_TOO_MANY if it is still DISAS_NEXT and return
 * true.  The instruction will then be the last instruction in the TB.
 */
bool translator_io_start(DisasContextBase *db);

/*
 * Translator Load Functions
 *
 * These are intended to replace the direct usage of the cpu_ld*_code
 * functions and are mandatory for front-ends that have been migrated
 * to the common translator_loop. These functions are only intended
 * to be called from the translation stage and should not be called
 * from helper functions. Those functions should be converted to encode
 * the relevant information at translation time.
 */

uint8_t translator_ldub(CPUArchState *env, DisasContextBase *db, vaddr pc);
uint16_t translator_lduw_end(CPUArchState *env, DisasContextBase *db,
                             vaddr pc, MemOp endian);
uint32_t translator_ldl_end(CPUArchState *env, DisasContextBase *db,
                            vaddr pc, MemOp endian);
uint64_t translator_ldq_end(CPUArchState *env, DisasContextBase *db,
                            vaddr pc, MemOp endian);

#if !defined(TARGET_NOT_USING_LEGACY_NATIVE_ENDIAN_API) \
    && defined(COMPILING_PER_TARGET)
static inline uint16_t
translator_lduw(CPUArchState *env, DisasContextBase *db, vaddr pc)
{
    return translator_lduw_end(env, db, pc, MO_TE);
}

static inline uint32_t
translator_ldl(CPUArchState *env, DisasContextBase *db, vaddr pc)
{
    return translator_ldl_end(env, db, pc, MO_TE);
}

static inline uint64_t
translator_ldq(CPUArchState *env, DisasContextBase *db, vaddr pc)
{
    return translator_ldq_end(env, db, pc, MO_TE);
}

static inline uint16_t
translator_lduw_swap(CPUArchState *env, DisasContextBase *db,
                     vaddr pc, bool do_swap)
{
    return translator_lduw_end(env, db, pc, MO_TE ^ (do_swap * MO_BSWAP));
}

static inline uint32_t
translator_ldl_swap(CPUArchState *env, DisasContextBase *db,
                    vaddr pc, bool do_swap)
{
    return translator_ldl_end(env, db, pc, MO_TE ^ (do_swap * MO_BSWAP));
}

static inline uint64_t
translator_ldq_swap(CPUArchState *env, DisasContextBase *db,
                    vaddr pc, bool do_swap)
{
    return translator_ldq_end(env, db, pc, MO_TE ^ (do_swap * MO_BSWAP));
}
#endif /* !TARGET_NOT_USING_LEGACY_NATIVE_ENDIAN_API && COMPILING_PER_TARGET */

/**
 * translator_fake_ld - fake instruction load
 * @db: Disassembly context
 * @data: bytes of instruction
 * @len: number of bytes
 *
 * This is a special case helper used where the instruction we are
 * about to translate comes from somewhere else (e.g. being
 * re-synthesised for s390x "ex"). It ensures we update other areas of
 * the translator with details of the executed instruction.
 */
void translator_fake_ld(DisasContextBase *db, const void *data, size_t len);

/**
 * translator_st
 * @db: disassembly context
 * @dest: address to copy into
 * @addr: virtual address within TB
 * @len: length
 *
 * Copy @len bytes from @addr into @dest.
 * All bytes must have been read during translation.
 * Return true on success or false on failure.
 */
/*
 * translator_smc_check: whether self-modifying code is detected by a check
 * of each TB's guest bytes at its entry (x-smc=check), in which case the
 * TB must end where x86 serializes instruction fetch (CPUID).
 */
bool translator_smc_check(void);

bool translator_st(const DisasContextBase *db, void *dest,
                   vaddr addr, size_t len);

/**
 * translator_st_len
 * @db: disassembly context
 *
 * Return the number of bytes available to copy from the
 * current translation block with translator_st.
 */
size_t translator_st_len(const DisasContextBase *db);

/**
 * translator_is_same_page
 * @db: disassembly context
 * @addr: virtual address within TB
 *
 * Return whether @addr is on the same page as where disassembly started.
 * Translators can use this to enforce the rule that only single-insn
 * translation blocks are allowed to cross page boundaries.
 */
bool translator_is_same_page(const DisasContextBase *db, vaddr addr);

#endif /* EXEC__TRANSLATOR_H */
