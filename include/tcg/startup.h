/*
 * Tiny Code Generator for QEMU: definitions used by runtime startup
 *
 * Copyright (c) 2008 Fabrice Bellard
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef TCG_STARTUP_H
#define TCG_STARTUP_H

#include "exec/vaddr.h"

/*
 * x86 guests: CR0.MP, EM and TS are not part of the TB flags; the first
 * instruction in a TB that depends on them checks them at run time.
 */
extern bool tcg_fpcheck_runtime;

/*
 * x86 guests outside virtual-8086 mode: EFLAGS.IOPL is not part of the TB
 * flags; the instructions that depend on it test it at run time.
 */
extern bool tcg_iopl_runtime;

/*
 * How guest memory ordering is implemented for ordinary guest loads and
 * stores (accel property x-tso).
 */
typedef enum TCGTsoMode {
    TCG_TSO_BARRIER,    /* a barrier before each access (default) */
    TCG_TSO_ACQREL,     /* load-acquire / store-release accesses */
    TCG_TSO_NONE,       /* no barriers at all: UNSAFE, for measurement */
} TCGTsoMode;

extern TCGTsoMode tcg_tso_mode;

/*
 * x-tso=acqrel, aarch64: LDAPUR for load-acquires with an offset and for
 * sign-extending ones (x-ldapur).  Without it, an addition, LDAPR and an
 * extension: some cores have LDAPUR wait as LDAR does, and by default
 * (tcg_ldapur_auto) it is left out where the host has one.
 */
extern bool tcg_ldapur;
bool tcg_ldapur_auto(void);

/*
 * Windows' x64 module, x-tso=acqrel: stores found to go to write-combining
 * memory, which x86 doesn't order, are plain ones there (x-tso-wc).
 */
extern bool tcg_tso_wc;

/*
 * tcg_copyloop: a loop of the guest's that copies one byte a turn copies 8
 * at a time where that can't be told apart (x-copyloop; the direct
 * translator, 64-bit code).
 */
extern bool tcg_copyloop;

/*
 * User mode: when the last thread but one exits, the remaining CPU goes
 * back to serial code, as before the first thread was created (x-tso=auto).
 */
extern bool tcg_reserial;

/*
 * Guest accesses wider than 8 bytes that the guest doesn't make atomic
 * (accel property x-tso-vec): each ordered like any access (false, the
 * default), or, under TCG_TSO_ACQREL, as runs with barriers only where a
 * run begins and ends (true).  Not exact: see tcg_tso_run_end().
 */
extern bool tcg_tso_vec_group;

/*
 * x-tso-vec=none: guest accesses the front end marks as moving vector or
 * floating-point register data (TCGContext.ldst_vector) get no
 * memory-order constraint, unless the guest makes them atomic as a whole.
 * Implies tcg_tso_vec_group for the remaining wide accesses.
 */
extern bool tcg_tso_vec_none;

/*
 * x-tso-vec=atomic: as x-tso-vec=none, but the front end keeps the
 * whole atomicity, and so the order, of the vector accesses a guest may
 * use as 16-byte atomic loads and stores.  With x-tso-vec=none it makes
 * vector accesses atomic only in parts.
 */
extern bool tcg_tso_vec_atomic;

/*
 * In qemu-user, guest accesses the front end marks as thread-private
 * (TCGContext.ldst_private: x86 RSP-based and implicit stack accesses)
 * get no memory-order constraint (accel property x-tso-stack).
 */
extern bool tcg_tso_stack;

/*
 * Windows modules: which images' volatile metadata is followed (accel
 * property x-tso-volmeta).  tcg_store_unordered, if set, says whether the
 * stores of the guest instruction at PC get no memory-order constraint;
 * tcg_nop_barrier, whether the one-byte NOP at PC stands for a compiler
 * barrier, across which stores keep their order.
 */
enum { TCG_VOLMETA_OFF, TCG_VOLMETA_ON, TCG_VOLMETA_AUTO };
extern int tcg_tso_volmeta;
extern bool (*tcg_store_unordered)(vaddr pc);
extern bool (*tcg_nop_barrier)(vaddr pc);

/*
 * With TCG_TSO_ACQREL, a promoted load (MO_ACQ_REL_CROSS) is a plain load
 * ordered before the next ordered load by an address dependency, and the
 * barrier a load-acquire stands for is shared by a chain of them
 * (tcg_tso_chain; tcg_gen_qemu_ld_int).
 */
extern bool tcg_tso_chain;

/*
 * With TCG_TSO_ACQREL, a guest insn whose MO_ACQ_REL accesses have crossed
 * a 16-byte boundary is promoted: retranslated with MO_ACQ_REL_CROSS, a
 * form that handles any alignment without a data-dependent branch.
 *
 * tcg_tso_cross_count counts one crossing at guest insn @pc, and returns
 * true once the insn is promoted; tcg_tso_cross_promoted returns true if
 * it has been.
 */
bool tcg_tso_cross_count(uint64_t pc);
bool tcg_tso_cross_promoted(uint64_t pc);

/*
 * User mode: the host's alignment-fault handler deals with MO_ACQ_REL
 * accesses that cross 16 bytes (LDAPR and STLR fault on them), so the
 * backend emits no inline check.  tcg_insn_is_acqrel_ldst tells whether
 * the generated insn at host address @pc is such an access.
 */
extern bool tcg_tso_cross_faults;
bool tcg_insn_is_acqrel_ldst(uintptr_t pc);

/*
 * tcg_tso_fault: system mode tests a 16-byte crossing by the alignment
 * fault too, on backends that support it (tcg_tso_fault_supported).  The
 * vCPU thread's SIGBUS handler resumes a faulting access at its
 * out-of-line path, which handles the crossing: tcg_tso_fault_resume
 * moves the PC of the signal context @puc there, or returns false if the
 * fault isn't such an access.
 */
extern bool tcg_tso_fault;
bool tcg_tso_fault_supported(void);
bool tcg_tso_fault_resume(void *puc);

/* True if the host backend can emit MO_ACQ_REL accesses. */
bool tcg_can_ldst_acqrel(void);

/*
 * Whether the backend can chain promoted loads (tcg_tso_chain), and whether
 * it pays on this host ("auto").
 */
bool tcg_can_tso_chain(void);
bool tcg_tso_chain_auto(void);

/*
 * tcg_atomic: guest atomic read-modify-write accesses (xchg, add, and, or,
 * xor, cmpxchg, up to 64 bits) in parallel mode are host atomic insns
 * after the guest access's own checks, with the out-of-line helper only
 * for what those checks don't pass, on backends that support it
 * (tcg_atomic_supported).
 */
extern bool tcg_atomic;
bool tcg_atomic_supported(void);

/*
 * Target SIMD floating-point helpers try the softfloat vector fast paths
 * (float32_add_vec etc.) before computing lane by lane.
 */
extern bool tcg_ssefp_vec;

/*
 * On hosts whose FPU can take the guest's FP mode (host_fpenv_native()),
 * the vCPU thread runs with it while in cpu_exec, so generated code can
 * use host FP instructions for guest FP.  Never set together with
 * tcg_ssefp_vec, as the vector fast paths run host FP on unvalidated
 * values.
 */
extern bool tcg_ssefp_native;

/*
 * Before liveness, remove stores to CPUArchState that are overwritten
 * later in the same extended basic block before any operation could
 * read them.
 */
extern bool tcg_dse;

/*
 * Values stay in the registers that a guest memory access's slow path
 * saves, instead of being spilled around every access (where the
 * backend's slow path saves them).
 */
extern bool tcg_ldstkeep;

/*
 * Guest memory accesses leave dirty globals in registers; their slow
 * paths store them before anything can observe env, and save the
 * call-clobbered registers in use, where the backend supports it.
 * In user mode, where an access faults on its fast path, also where the
 * host signal handler supports it (tcg_lazysync_user).
 */
extern bool tcg_lazysync;

/*
 * User mode: the host signal handler stores the dirty globals a faulting
 * guest access had in registers (tb_lazysync_unwind), so tcg_lazysync
 * can apply.
 */
extern bool tcg_lazysync_user;

/*
 * With tcg_lazysync in user mode: a copy into a global from a constant or
 * a pinned global, whose value only a fault's recovery needs (the global
 * is written again before anything else reads it), emits no code; the
 * guest accesses' writeback lists name the constant or the pinned
 * register instead.
 */
extern bool tcg_flagdesc;

/*
 * tcg_pin: a front end pins its most used guest registers (tcg_temp_pin).
 * tcg_pin_user: user mode sets it where the host signal handler can store
 * pinned globals (tcg_pinned_unwind) and no plugin reads guest registers;
 * pinning applies only then.
 * tcg_pin_vec: with tcg_pin_user, a front end pins its vector registers
 * too, where the backend has registers for them.
 * tcg_pin_cc: with tcg_pin_user, a front end pins the global that holds
 * its lazy condition-code operation, when a register is left after its
 * guest registers.
 * tcg_pin_pc: with tcg_pin_user, in system mode, a front end whose TBs are
 * PC-relative pins the global that holds the guest PC first: every TB
 * exit adds to it.
 */
extern bool tcg_pin;
extern bool tcg_pin_user;
extern bool tcg_pin_vec;
extern bool tcg_pin_cc;
extern bool tcg_pin_pc;
/*
 * tcg_pinned_reg: the host register (the backend's TCGReg) that holds the
 * global at env offset @offset across TBs, or -1 if it isn't pinned.
 */
int tcg_pinned_reg(intptr_t offset);
/*
 * tcg_edge_sys: with tcg_region, in system mode as in user mode, TBs check
 * the exit request on the exits that may close a cycle instead of at
 * their entry; a TB with I/O checks on every exit.  Not with icount.
 */
extern bool tcg_edge_sys;

/*
 * tcg_pin_system_ok: whether the backend can pin guest registers in system
 * mode (TCG_TARGET_NB_PIN_REGS_SYSTEM: callee-saved registers only, which
 * calls keep); system mode then sets tcg_pin_user from tcg_pin when the
 * first vCPU is created, before the front end creates its globals and
 * before the prologue, which loads and stores them.
 */
bool tcg_pin_system_ok(void);

/*
 * tcg_cc_regs: with tcg_pin_user, a front end keeps the operands of its
 * lazy condition codes in host registers between TBs (boundary globals,
 * tcg_boundary_global_add), where the backend has registers for them.
 */
extern bool tcg_cc_regs;

/*
 * tcg_cc_op_reg: with tcg_cc_regs, the front end's lazy condition-code
 * operation becomes a boundary global too, where it isn't pinned and the
 * backend has a register for it.
 */
extern bool tcg_cc_op_reg;

/*
 * tcg_nzcv: front ends may keep a flag result in the host's NZCV for
 * readers in the same block (INDEX_op_nzcv_*), where the host has them
 * (tcg_nzcv_host); tcg_nzcv_retries counts TBs translated again without
 * them (a reader found them changed).
 */
extern bool tcg_nzcv;
extern unsigned tcg_nzcv_retries;

/*
 * x-smc=check: TBs translated again with the code check as a helper call,
 * because a fault of the emitted check's reads couldn't have resumed at
 * its stale label (TCGContext.smc_fault_unsafe).
 */
extern unsigned tcg_smc_fault_retries;
bool tcg_nzcv_host(void);

/*
 * Front ends keep vector registers in env_alias vector
 * globals (tcg_global_mem_new_vec), so TCG holds them in host registers
 * within a TB.
 */
extern bool tcg_vecglobal;

/*
 * With tcg_vecglobal, the upper 128 bits of each ymm register as
 * vector globals too.
 */
extern bool tcg_ymmglobal;

/*
 * Let the register allocator use the host vector registers whose low
 * halves the host ABI makes callee-saved (AArch64 v8-v15): the prologue
 * then saves and restores them for its caller.
 */
extern bool tcg_vregs_all;

/*
 * The front end's scratch area in env, [ofs, ofs + size): values there
 * live only within one guest instruction, so a fault or an exit never
 * observes them (tcg_dse may remove stores to it across guest memory
 * accesses and before exits).
 */
void tcg_set_env_scratch(intptr_t ofs, intptr_t size);

/*
 * A TB whose direct jump returns to its first insn branches back within
 * the TB instead of chaining to itself, and the register allocator keeps
 * values in host registers across the labels of such a loop.
 */
extern bool tcg_region;

/*
 * With exit checks on backward edges (DisasContextBase.edge_checks): a
 * conditional jump whose taken side goes back prepares its condition,
 * checks the exit request, and then branches back on the condition
 * itself.
 */
extern bool tcg_backedge;

/*
 * With boundary globals: a conditional branch to a label that opens with
 * a goto_tb slot puts them in their registers before the branch rather
 * than at the label, so that the slot can be first at its label and the
 * branch linked straight to the slot's TB.
 */
extern bool tcg_slotplace;

/*
 * With tcg_region, the profile samples (one per millisecond) after which a
 * loop's blocks are translated as one multi-block region (0: never).
 * User mode, and only for TBs that aren't PC-relative.
 */
extern unsigned tcg_superblock;

/*
 * The most blocks of a unit (0: none; with or without tcg_superblock's
 * sampled loops): in user mode,
 * a TB that isn't a sampled loop head is translated with the blocks its
 * direct jumps reach, at or after its start on its page and the next,
 * whether or not they have run.
 */
extern unsigned tcg_units;

/*
 * In a multi-block region, a block whose every jump in leaves the same
 * front-end state (translator_region_target) is translated for that state.
 */
extern bool tcg_region_entry;

/**
 * tcg_init: Initialize the TCG runtime
 * @tb_size: translation buffer size
 * @splitwx: use separate rw and rx mappings
 * @max_threads: number of vcpu threads in system mode
 *
 * Allocate and initialize TCG resources, especially the JIT buffer.
 * In user-only mode, @max_threads is the number of translation contexts
 * (x-partrans), 1 by default.
 */
void tcg_init(size_t tb_size, int splitwx, unsigned max_threads);

/**
 * tcg_register_thread: Register this thread with the TCG runtime
 *
 * All TCG threads except the parent (i.e. the one that called the TCG
 * accelerator's init_machine() method) must register with this
 * function before initiating translation.
 */
void tcg_register_thread(void);

#ifdef CONFIG_USER_ONLY
/*
 * x-partrans: the number of translation contexts in user mode, or 0 for
 * the one shared context.
 */
extern unsigned tcg_partrans;

/**
 * tcg_ctx_borrow: Take a translation context for one translation
 *
 * With x-partrans, a context no other thread is using, waiting for one if
 * all are; otherwise the one shared context.  It becomes tcg_ctx until the
 * caller gives it back with tcg_ctx_return, which makes tcg_ctx the shared
 * context again.
 */
struct TCGContext *tcg_ctx_borrow(void);
void tcg_ctx_return(struct TCGContext *s);
#endif

/**
 * tcg_prologue_init(): Generate the code for the TCG prologue
 *
 * In softmmu this is done automatically as part of the TCG
 * accelerator's init_machine() method, but for user-mode, the
 * user-mode code must call this function after it has loaded
 * the guest binary and the value of guest_base is known.
 */
void tcg_prologue_init(void);

/*
 * tcg_vecld: a guest vector load puts the loaded value in a host vector
 * register (when the backend can build one from general registers), so
 * that it is stored to CPU state in one piece.
 */
extern bool tcg_vecld;

/*
 * tcg_vecmem: 128-bit guest vector loads and stores use qemu_ld_vec and
 * qemu_st_vec where tcg_can_qemu_ldst_vec() allows.
 */
extern bool tcg_vecmem;

/*
 * tcg_vperm: guest permutes by a constant (shuffles, unpacks, blends,
 * element inserts) are generated with perm_vec where the backend has it.
 */
extern bool tcg_vperm;

/*
 * tcg_vpermvar: permutes by indices in a register (x86 vpermd, vpermps,
 * pshufb) as host table lookups (tbl_vec) instead of helper calls.
 */
extern bool tcg_vpermvar;

/*
 * tcg_vint: guest integer vector operations that TCG has no single op for
 * (unpacks of bytes, byte shifts and aligns, widening and narrowing,
 * pairwise sums, ...) as sequences of host vector ops instead of helper
 * calls, where the backend has them.
 */
extern bool tcg_vint;

/*
 * tcg_gather: with tcg_vint, x86 gathers whose mask is all ones loaded
 * element by element in a shorter form: each address as base plus scaled
 * index in one operation, which the backend can fold into the access, and
 * the mask's state after each element as a constant.
 */
extern bool tcg_gather;

/*
 * tcg_vexzero: x86 VEX.128 writes leave the upper half of their ymm
 * register pending zero until the state is next visible, so that a block
 * zeroes each register's upper half once.
 */
extern bool tcg_vexzero;

/*
 * tcg_crypto: guest SHA-1, SHA-256, AES round, carry-less multiply and
 * CRC-32C insns as TCG's ops for them (sha1c_vec, sha256h_vec, aese_vec,
 * clmul64_vec, crc32c, ...) where the backend has them, instead of helper
 * calls.
 */
extern bool tcg_crypto;

/*
 * tcg_sha_chain: with tcg_crypto, the guest's SHA-1 and SHA-256 insns pass
 * their results to each other in the host's element order where the guest
 * registers are globals, instead of converting every input and result.
 */
extern bool tcg_sha_chain;

/*
 * tcg_tbpack: tcg_tb_alloc puts a TB's struct right below its code, both
 * 16-byte aligned, instead of each in its own instruction-cache lines.
 */
extern bool tcg_tbpack;

/*
 * tcg_tblayout: hot code packed; TB structs and the code of exits not yet
 * linked out of the code stream, in the cold part of a chunk (tcg_tb_alloc).
 */
extern bool tcg_tblayout;

/* Whether the backend can do tcg_tblayout. */
bool tcg_can_tblayout(void);

/* Whether this build has the translation cache (x-cache): user mode. */
bool tcg_can_cache(void);

/*
 * tcg_slowthunk: with tcg_tblayout, each chunk starts its cold part with
 * a thunk that performs an MO_ACQ_REL access's out-of-line path from a
 * descriptor; the access's slow path is then a call and the descriptor,
 * not its own argument setup and helper call.
 */
extern bool tcg_slowthunk;

/*
 * tcg_bti: where the host has BTI, the code buffer is mapped as guarded
 * pages and generated code has landing pads at indirect branch targets
 * (the default).  Without it neither: fewer host insns, no BTI checks on
 * generated code.  Read when the code buffer is mapped and at code
 * generation, so it must be set before tcg_init().
 */
extern bool tcg_bti;

/*
 * tcg_retstack: guest calls and returns through a return stack in host
 * code (tcg_gen_push_ret).  The front end sets tcg_retsp_off, the offset
 * in env where the stack's top is kept outside generated code, and
 * tcg_retstack_addr64 if all its guest addresses are 64-bit; the backend
 * sets tcg_retstack_reg, the host register that holds the top in
 * generated code, if it has one to spare, else -1.
 */
extern bool tcg_retstack;

/*
 * tcg_goto_tb_cold: a goto_tb's unlinked path goes to the end of the TB,
 * so that the TB's code on its linked paths is contiguous and each goto_tb
 * is one branch where the backend allows (TCG_TARGET_HAS_GOTO_TB_COLD).
 */
extern bool tcg_goto_tb_cold;
extern intptr_t tcg_retsp_off;
extern int tcg_retstack_reg;
extern bool tcg_retstack_addr64;
/*
 * tcg_sysret: the return stack in system mode too, where the backend
 * implements it (tcg_sysret_supported), with its top in env
 * (tcg_retstack_env, set when the front end has set tcg_retep_off): an
 * entry is good only under the vCPU's epoch at tcg_retep_off in env,
 * which tcg_retstack_bump() moves on wherever the jump cache is
 * invalidated.
 */
extern bool tcg_sysret;
extern bool tcg_retstack_env;
extern intptr_t tcg_retep_off;
bool tcg_sysret_supported(void);
void tcg_retstack_bump(CPUState *cpu);
#define TCG_RETSTACK_SIZE (16 * 1024)
/*
 * User mode: the mapping for a ring aligned to twice its size, which
 * generated code's walk relies on (tcg_retalign), with a guard page of
 * size @page at each end.
 */
#define TCG_RETSTACK_MAP_SIZE(page) (3 * TCG_RETSTACK_SIZE + 2 * (page))
/*
 * The tags of tcg_gen_push_ret() are below this; the epoch at
 * tcg_retep_off counts in steps of it.
 */
#define TCG_RETSTACK_TAGS 128
void tcg_retstack_reset(CPUState *cpu);
/*
 * tcg_retalign (user mode): keep the return stack in step
 * with the host's calls where guest code is entered from outside it.
 * With the top in tcg_retstack_reg (outside generated code, in env):
 * tcg_retstack_pop_key() pops the top entry if its key is @key, and
 * tcg_retstack_push_key() pushes @key with no landing, an entry that a
 * return with that key reaches by the lookup.  Both stay within the ring
 * and return whether they changed it.
 */
extern bool tcg_retalign;

/*
 * tcg_ecinline (x-ecinline, user mode, a front end with native code):
 * generated code leaving for native code keeps its frame.  The prologue
 * then has two more entries, which no flush reclaims, and which keep the
 * host's return predictor in step with the return stack (a call that
 * doesn't return leaves an entry there that a later return mispredicts):
 * - tcg_ec_callout_entry, reached by goto_ptr (a direct jump,
 *   translator_gen_foreign_call, or helper_lookup_tb_ptr's
 *   tcg_foreign_goto): stores the TB boundary's state to env as the
 *   epilogue does, then calls tcg_ec_callout_fn(sp, env) on the frame,
 *   which returns where to go.  A zero target declines: the state is
 *   loaded again and the TB leaves through the epilogue, its exit to
 *   native code intact.  Otherwise the stub jumps (not calls) to
 *   tcg_ec_leave_fn(env, target, arg).
 * - tcg_ec_resume_entry(env, code, sp), jumped to by the front end: back
 *   on the frame at SP, with the TB boundary's state loaded from env, then
 *   to CODE: by a return if its bit 0 is set (a return stack landing,
 *   tcg_retstack_take_landing, whose host call is owed), else by a jump,
 *   or out through the epilogue if it is zero.
 * - with tcg_ecfast, if the front end has tcg_ec_callout_fast_fn: the
 *   call-out entry jumps there first, the state stored and still in the
 *   pinned registers, env in its register, with x0 (the host's first
 *   argument register) the rest of the entry, where it goes on if it
 *   doesn't leave.
 * - tcg_ec_resume_fast_entry(env, landing, sp), jumped to by a front end
 *   that has put the pinned globals in their registers itself
 *   (tcg_pinned_reg): back on the frame at SP, with the rest of the TB
 *   boundary's state loaded from env, then to LANDING by a return.
 */
typedef struct TCGEcCallout {
    uintptr_t target, arg;
} TCGEcCallout;

extern bool tcg_ecinline;
/*
 * tcg_ecfast (with x-ecinline): a call-out made with the
 * default FP control leaves the flags lazy and the host FP state held,
 * and its return takes the flags from the incoming state.
 */
extern bool tcg_ecfast;
/*
 * tcg_ncfpcr (x-ncfpcr, the x64 Windows module, with x-ssefp=native): the
 * host FP mode native code called from guest code runs in.
 * TCG_NCFPCR_QEMU: QEMU's own.  TCG_NCFPCR_NATIVE: the one the guest's
 * MXCSR maps to, as Windows gives it.  TCG_NCFPCR_GUEST: the guest's own,
 * with DAZ also where Windows shows it, so that a call switches no mode.
 * Under NATIVE and GUEST the mode and flags native code leaves come back
 * into MXCSR.  A byte, which assembly reads.
 */
typedef enum TCGNcFpcr {
    TCG_NCFPCR_QEMU,
    TCG_NCFPCR_NATIVE,
    TCG_NCFPCR_GUEST,
} TCGNcFpcr;
extern uint8_t tcg_ncfpcr;
extern TCGEcCallout (*tcg_ec_callout_fn)(uintptr_t sp, void *env);
extern const void *tcg_ec_leave_fn;
extern const void *tcg_ec_callout_entry;
extern const void *tcg_ec_resume_entry;
extern const void *tcg_ec_resume_fast_entry;
extern const void *tcg_ec_callout_fast_fn;
/*
 * tcg_retalign: pop the top entry if its key is @key, and return its
 * landing if a return may take it (pushed in this invocation of generated
 * code, its host call owed), else 0.
 */
uintptr_t tcg_retstack_take_landing(CPUState *cpu, uint64_t key);
/*
 * tcg_retalign: the top entry's landing, as tcg_retstack_take_landing
 * would return it, without popping the entry: its key in *KEY, the env
 * slot that holds the return stack's top in *SLOT, the top once the
 * entry is popped in *NEXT, and the ring's bounds in *LO and *HI.  0 if
 * a return may take none.
 */
uintptr_t tcg_retstack_peek_landing(CPUState *cpu, uint64_t *key,
                                    uint64_t ***slot, uint64_t **next,
                                    uint64_t **lo, uint64_t **hi);
bool tcg_retstack_pop_key(CPUState *cpu, uint64_t key);
bool tcg_retstack_push_key(CPUState *cpu, uint64_t key);
/*
 * tcg_retalign: after generated code was left without its epilogue (a
 * longjmp), mark old every landing above 0 from the top in env up, as
 * the epilogue would its run of them, but return nothing: the host's
 * return predictor is past repair.
 */
void tcg_retstack_settle(CPUState *cpu);
/* tcg_retalign: assert that no landing from the top in env up is above 0. */
void tcg_retstack_check(CPUState *cpu);
/*
 * Whether the insn at @pc in the code buffer is a return stack push or
 * pop with its top in tcg_retstack_reg.
 */
bool tcg_retstack_access(uintptr_t pc);
/*
 * A fault at @addr by the insn at @pc in generated code: if that insn is
 * a return stack push or pop and @addr is on a guard page of @cpu's ring
 * (pushed or popped past an end), the top to retry with, else 0.  A
 * guest access that happens to address a guard page is the guest's own.
 */
uintptr_t tcg_retstack_fault(CPUState *cpu, uintptr_t pc, uintptr_t addr);

/*
 * tcg_tb_flags_canon: targets leave out of a TB's flags the state that
 * can't change its code in the current mode, so one TB serves them all
 * (x86: SS.B in 64-bit code).
 */
extern bool tcg_tb_flags_canon;

/*
 * TCG_XPAGE_STUB: the layout of the vCPU's jump cache, which the backend's
 * shared jump-cache probe (tcg_xpage_stub) reads; filled in by the
 * accelerator before the prologue is generated.  Offsets marked env are
 * relative to the env pointer.
 */
typedef struct TCGJumpCacheLayout {
    bool valid;
    bool global;            /* tcg_jc_global: also match gsalt */
    int jc_ofs;             /* env: CPUState.tb_jmp_cache */
    int bp_ofs;             /* env: CPUState.breakpoints.tqh_first */
    int cflags_ofs;         /* env: CPUState.tcg_cflags */
    int salt_ofs, gsalt_ofs;
    int entry_tb_ofs, entry_pc_ofs, entry_shift;
    int fold_shift, group_shift, mix_shift, page_bits, cache_bits;
    int tb_cs_base_ofs, tb_flags_ofs, tb_cflags_ofs, tb_ptr_ofs;
} TCGJumpCacheLayout;

extern TCGJumpCacheLayout tcg_jc_layout;

/*
 * The backend's shared jump-cache probe, called as
 * helper_lookup_tb_ptr_jcp (env, pc, cs_base, flags) is, or NULL.
 */
extern const void *tcg_xpage_stub;

/*
 * tcg_addr32: a target with 64-bit addresses may translate a TB with
 * 32-bit ones (x86 outside long mode), and the optimizer lets an access
 * with a 32-bit address read through an extension of the low 32 bits.
 */
extern bool tcg_addr32;

/*
 * tcg_exit_irq_only: a TB that ends to let a pending interrupt be taken
 * (after STI's interrupt shadow, after an x86 CR8 write) leaves generated
 * code only if the vCPU has an interrupt request; otherwise it chains.
 */
extern bool tcg_exit_irq_only;

/*
 * x86 guests: the TSC from the host's constant-rate counter
 * (host/counter.h) plus a per-vCPU offset, instead of
 * cpu_get_ticks(); with IA32_TSC and IA32_TSC_ADJUST, invariant TSC and
 * CPUID leaf 0x15.
 */
extern bool tcg_tsc_counter;

/*
 * Translate x86 PAUSE as a host spin hint inline (spin_hint) instead of
 * a helper that leaves the execution loop; for MTTCG, where each vCPU
 * has its own thread.
 */
extern bool tcg_pause_hint;

/*
 * tcg_flags_dead: in user mode, a TB leaves the guest's condition codes
 * unstored when it jumps to a TB that writes them before reading them
 * (tcg_gen_goto_tb_dead), with no guest access or exception before that
 * write, so that a fault never shows stale ones.  Set by x-flags=dead.
 */
extern bool tcg_flags_dead;

/*
 * x86 guests: INC and DEC after an unknown flags state (a TB's first
 * flag producer) keep the earlier state for CF instead of computing it.
 */
extern bool tcg_lazy_incdec;

/*
 * x86 user mode: a direct jump whose flags state is known at translation
 * links only to a TB translated for that state (its key in the TB's
 * cs_base, tb_entry_key), and stores the state only on its unlinked path.
 */
extern bool tcg_ccentry;

/*
 * x86 guests: a rotate by a nonzero count after a known flags state keeps
 * that state for SF, ZF, AF and PF instead of computing all the flags.
 */
extern bool tcg_lazy_rot;

/*
 * User mode: a guest memory access doesn't keep the values of
 * fault-optional globals (x86: the lazy condition codes' inputs) that no
 * later insn reads before they are written again; the accesses of an insn
 * that reads them stay exact.  A guest fault can then show stale flags
 * that nothing reads (the accelerator property x-faultflags=loose).
 */
extern bool tcg_faultflags;

/*
 * x86 guests: what a CR3 write flushes from the softmmu TLB (the TCG
 * accelerator property x-cr3-flush).
 */
typedef enum TCGCR3Flush {
    TCG_CR3_FLUSH_ALL,      /* every mmu index */
    TCG_CR3_FLUSH_PAGING,   /* the indexes that translate through paging */
    TCG_CR3_FLUSH_NONGLOBAL, /* ... and of those, only non-global entries */
} TCGCR3Flush;

extern TCGCR3Flush tcg_cr3_flush;

/*
 * tcg_tlb_nglist (with x-cr3-flush=nonglobal, fixed at machine init):
 * each softmmu tlb lists the slots it fills with non-global entries, so
 * that a flush of the non-global entries (an x86 CR3 write) clears those
 * instead of scanning the table.
 */
extern bool tcg_tlb_nglist;

/*
 * tcg_tlb_dirtyfilter (with x-cr3-flush=nonglobal, fixed at machine
 * init): each softmmu tlb keeps a bitmap of the host pages of its
 * writable RAM entries, so that clearing a page's dirty state (code
 * translated from it) scans only the tlbs that may map it.
 */
extern bool tcg_tlb_dirtyfilter;

/*
 * x86 guests: offer PCIDs (CPUID PCID and INVPCID; the TCG accelerator
 * property x-pcid).
 */
extern bool tcg_pcid;

/*
 * x-lean: leaner code for common guest patterns, where the host allows:
 * guest accesses whose address is a register plus a shifted register or
 * an offset use the host's addressing modes (qemu_ld_x, qemu_st_x); an
 * operation whose result is only zero-extended from 32 bits is a 32-bit
 * operation, and so are compares and right shifts of 32-bit extensions,
 * whose extensions are then dropped; a shift feeding an add is an add
 * with a shifted operand (lea).
 */
extern bool tcg_lean;

/*
 * tcg_lean_narrow32: tcg_lean, on a host whose 32-bit operations
 * zero-extend into the 64-bit register: a front end can leave a 64-bit
 * result whose only use is its low 32 bits to be computed in 32 bits.
 */
bool tcg_lean_narrow32(void);

/*
 * tcg_alignfold: a guest access's alignment check is dropped where an
 * earlier check on the same globals plus a constant implies it.
 */
extern bool tcg_alignfold;

/*
 * x86 guests (accel property x-repstr): REP STOS and REP MOVS a page at
 * a time with the host's widest stores where they can, as CPUs with fast
 * string operations do.
 */
extern bool tcg_repstr;

/*
 * x86 guests: TCG implements the Hyper-V interface for the enlightenments
 * it supports (hv-* CPU properties), and turns them on by default.  Needs
 * tcg_tsc_counter.
 */
extern bool tcg_hyperv;

/* tcg_hyperv: also the SynIC and synthetic timers (hv-synic, hv-stimer). */
extern bool tcg_hvtimers;

/*
 * tcg_tlbpin: in system mode, the TLB mask and table of the mmu index most
 * of a TB's guest accesses use stay in two host registers, loaded at the
 * TB's start and after every call, on backends that support it
 * (tcg_tlbpin_supported).
 */
extern bool tcg_tlbpin;
bool tcg_tlbpin_supported(void);

/*
 * x-zext32: in user mode with no guest base, a guest whose addresses are
 * all 32-bit (tcg_guest_addr32) accesses memory at its address register
 * itself.  The backend then keeps every defined, live 32-bit value in a
 * host register zero-extended at each op's boundary, extending where a
 * value could otherwise carry other bits above it.  TCG_ZEXT32_CHECK
 * also tests the register before each such access, and traps if its
 * high half isn't zero.
 */
typedef enum TCGZext32Mode {
    TCG_ZEXT32_OFF,
    TCG_ZEXT32_ON,
    TCG_ZEXT32_CHECK,
} TCGZext32Mode;

extern TCGZext32Mode tcg_zext32;

/*
 * Development switches for TCG_ZEXT32_CHECK's own tests: tcg_zext32_poison
 * puts other bits above every 32-bit value the backend zero-extends for
 * x-zext32 before it does so, and tcg_zext32_nofix leaves them there;
 * tcg_zext32_report (implied by either) says on stderr, once the prologue
 * is generated, whether the checks are active.
 */
extern bool tcg_zext32_poison;
extern bool tcg_zext32_nofix;
extern bool tcg_zext32_report;

/*
 * Set by the front end, before the prologue is generated, if every guest
 * address is a 32-bit (I32) temp.
 */
extern bool tcg_guest_addr32;

/* Whether x-zext32 applies, decided when the prologue is generated. */
extern bool tcg_zext32_active;

/*
 * tcg_foreign_pc: set by a user-mode front end whose guest calls into
 * code that isn't the guest's (an x64 process's native ARM64EC code on
 * Windows): whether @pc is such code, which lookups then skip without
 * probing its page.  With @exit, the call also prepares the CPU's exit to
 * it (its exception_index), for cpu_exec to return: from the main loop's
 * lookup, or from helper_lookup_tb_ptr's after a TB, which then leaves
 * through the epilogue to the main loop, which returns.
 */
extern bool (*tcg_foreign_pc)(CPUState *cpu, vaddr pc, bool exit);

/*
 * tcg_foreign_goto: after helper_lookup_tb_ptr's tcg_foreign_pc has
 * prepared an exit, the front end may take the jump instead: a host
 * address for goto_ptr to jump to (tcg_ec_callout_entry), or NULL for the
 * exit through the epilogue.
 */
extern const void *(*tcg_foreign_goto)(CPUState *cpu);

/*
 * tcg_foreign_run: after tcg_foreign_pc has prepared an exit, from the main
 * loop's lookup or from helper_lookup_tb_ptr's, the front end may run the
 * code itself without leaving cpu_exec: true if it did, with the exit
 * consumed (exception_index -1) and the CPU's state where that code left
 * it, from which the main loop goes on; false to leave with the exit.
 * Set by the front end only where it wants the exits run in place
 * (x-direct-exec=stay).
 */
extern bool (*tcg_foreign_run)(CPUState *cpu);

/*
 * tcg_direct (x-direct, user mode): the front end's direct translator runs
 * guest code where it can, TCG the rest.  tcg_direct_ok: set by a front
 * end that has one, whether the host can run it; x-direct=on needs it.
 * tcg_direct_invalidate: set with it, called by tb_invalidate_phys_range
 * with the range (under the mmap lock), whose direct translations go too.
 */
extern bool tcg_direct;
/*
 * x-direct-cache: with x-direct and x-cache=files, the direct translator's
 * units kept in the translation cache's files and installed from them:
 * units of image code (on), and also units of code outside any image,
 * found by its page's content at the same address (copies).  A setting of
 * what is kept, not of what is emitted: outside the files' fingerprint.
 */
enum {
    TCG_DIRECT_CACHE_OFF,
    TCG_DIRECT_CACHE_ON,
    TCG_DIRECT_CACHE_COPIES,
};
extern int tcg_direct_cache;
/*
 * x-direct-image: with x-direct-cache, all the units the files have for an
 * image made into one file, linked to each other, which is brought in whole
 * at the first lookup in the image: copied into the code buffer (copy).
 * Outside the files' fingerprint, like it.
 */
enum {
    TCG_DIRECT_IMAGE_OFF,
    TCG_DIRECT_IMAGE_COPY,
};
extern int tcg_direct_image;
/*
 * x-direct-exec: with x-direct, whether the direct translator's code runs
 * from cpu_exec's main loop where a lookup finds it (stay, through
 * tcg_foreign_run), or after cpu_exec has returned for it (leave).
 */
extern bool tcg_direct_stay;
/*
 * x-direct-prefault: a helper thread touches, ahead of the threads that
 * would fault on them, the pages x-direct is about to use: the records of
 * the images it looks units up in, in the translation cache's files; a
 * window of its code buffer past what is used; and, for a program with
 * many cached units, its hash tables.  Outside the files' fingerprint: it
 * changes when pages fault, not what is kept or emitted.
 */
extern bool tcg_direct_prefault;
/*
 * x-direct-resident: with x-direct, what a unit's TCG residency refuses:
 * every entry into it, the unit retired (all), or only TCG's entries, the
 * units that call it still running it (entry).
 */
extern bool tcg_direct_resident_entry;
/*
 * x-direct-checked: with x-direct, units for code on pages the guest may
 * write, which compare their guest bytes at each entry: none (off), on the
 * pages of loaded images alone (image), or anywhere (all).
 */
enum { TCG_DIRECT_CHECKED_OFF, TCG_DIRECT_CHECKED_IMAGE,
       TCG_DIRECT_CHECKED_ALL };
extern int tcg_direct_checked;
extern bool (*tcg_direct_ok)(void);
extern void (*tcg_direct_invalidate)(vaddr start, vaddr last);

/*
 * tcg_foreign_code: whether @pc is code that isn't the guest's, with no
 * other effect: for the translator, which may then leave a direct jump to
 * it through tcg_ec_callout_entry (translator_use_foreign_call).
 */
extern bool (*tcg_foreign_code)(vaddr pc);

/*
 * tcg_cpu_bound: set by a user-mode front end that sets current_cpu
 * itself, whenever a thread takes a CPU, and calls cpu_exec only with the
 * calling thread's CPU.  cpu_exec then leaves current_cpu as it is.
 */
extern bool tcg_cpu_bound;

/* Whether x-zext32 can be on: user mode on a host that supports it. */
bool tcg_can_zext32(void);

/*
 * The host register named by a failed TCG_ZEXT32_CHECK trap at host @pc
 * (a synchronous trap in generated code), or -1 if @pc isn't one.
 */
int tcg_zext32_trap(uintptr_t pc);

#endif
