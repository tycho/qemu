/*
 * TCG specific prototypes for helpers
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#ifndef I386_HELPER_TCG_H
#define I386_HELPER_TCG_H

#include "qemu/host-utils.h"

/* Maximum instruction code size */
#define TARGET_MAX_INSN_SIZE 16

#if defined(TARGET_X86_64)
# define TCG_PHYS_ADDR_BITS 40
#else
# define TCG_PHYS_ADDR_BITS 36
#endif

/**
 * x86_cpu_do_interrupt:
 * @cpu: vCPU the interrupt is to be handled by.
 */
void x86_cpu_do_interrupt(CPUState *cpu);
#ifndef CONFIG_USER_ONLY
bool x86_cpu_poll_during_halt(CPUState *cpu);
void x86_cpu_leaving_halt(CPUState *cpu);
bool x86_need_replay_interrupt(int interrupt_request);
bool x86_cpu_exec_interrupt(CPUState *cpu, int int_req);
#endif

void breakpoint_handler(CPUState *cs);

/* n must be a constant to be efficient */
static inline target_long lshift(target_long x, int n)
{
    if (n >= 0) {
        return x << n;
    } else {
        return x >> (-n);
    }
}

/* translate.c */
void tcg_x86_init(void);
target_ulong x86_cc_compute_all_cox(target_ulong dst, target_ulong src1,
                                    target_ulong src2, target_ulong dst2,
                                    int op);
void x86_translate_code(CPUState *cs, TranslationBlock *tb,
                        int *max_insns, vaddr pc, void *host_pc);

/* excp_helper.c */
G_NORETURN void raise_exception(CPUX86State *env, int exception_index);
G_NORETURN void raise_exception_ra(CPUX86State *env, int exception_index,
                                   uintptr_t retaddr);
G_NORETURN void raise_exception_err(CPUX86State *env, int exception_index,
                                    int error_code);
G_NORETURN void raise_exception_err_ra(CPUX86State *env, int exception_index,
                                       int error_code, uintptr_t retaddr);
G_NORETURN void raise_interrupt(CPUX86State *nenv, int intno, int next_eip_addend);
G_NORETURN void handle_unaligned_access(CPUX86State *env, vaddr vaddr,
                                        MMUAccessType access_type,
                                        uintptr_t retaddr);
/*
 * Flags in the third insn_start word (see i386_tr_insn_start):
 * X86_INSN_RMW: the insn reads and writes its memory operand, so a fault
 * on the read is reported as a write, as hardware does.
 */
#define X86_INSN_RMW 1
bool x86_insn_is_rmw(CPUState *cs, uintptr_t retaddr);

#ifdef CONFIG_USER_ONLY
void x86_cpu_record_sigsegv(CPUState *cs, vaddr addr,
                            MMUAccessType access_type,
                            bool maperr, uintptr_t ra);
void x86_cpu_record_sigbus(CPUState *cs, vaddr addr,
                           MMUAccessType access_type, uintptr_t ra);
#else
bool x86_cpu_tlb_fill(CPUState *cs, vaddr address, int size,
                      MMUAccessType access_type, int mmu_idx,
                      bool probe, uintptr_t retaddr);
G_NORETURN void x86_cpu_do_unaligned_access(CPUState *cs, vaddr vaddr,
                                            MMUAccessType access_type,
                                            int mmu_idx, uintptr_t retaddr);
#endif

/* cc_helper.c */
static inline unsigned int compute_pf(uint8_t x)
{
    /*
     * Even parity of the low nibble of x ^ (x >> 4), from a 16-bit table:
     * no population count, which needs vector registers on some hosts
     * (cc_helper.c is built without them).
     */
    x ^= x >> 4;
    return ((0x9669 >> (x & 0xf)) & 1) * CC_P;
}

/* misc_helper.c */
void cpu_load_eflags(CPUX86State *env, int eflags, int update_mask);

/* system/svm_helper.c */
#ifndef CONFIG_USER_ONLY
G_NORETURN void cpu_vmexit(CPUX86State *nenv, uint64_t exit_code,
                           uint64_t exit_info_1, uintptr_t retaddr);
void do_vmexit(CPUX86State *env);
#endif

/* seg_helper.c */
void do_interrupt_x86_hardirq(CPUX86State *env, int intno, int is_hw);
void do_interrupt_all(X86CPU *cpu, int intno, int is_int,
                      int error_code, target_ulong next_eip, int is_hw);
void handle_even_inj(CPUX86State *env, int intno, int is_int,
                     int error_code, int is_hw, int rm);
int exception_has_error_code(int intno);

/* smm_helper.c */
void do_smm_enter(X86CPU *cpu);

/* system/bpt_helper.c */
bool check_hw_breakpoints(CPUX86State *env, bool force_dr6_update);

/* system/hyperv.c */
#ifndef CONFIG_USER_ONLY
void x86_tcg_hyperv_init(void);
void x86_tcg_hyperv_tsc_changed(CPUX86State *env);
bool x86_tcg_hyperv_rdmsr(CPUX86State *env, uint32_t msr, uint64_t *val);
int x86_tcg_hyperv_wrmsr(CPUX86State *env, uint32_t msr, uint64_t val);
#endif

/*
 * Do the tasks usually performed by gen_eob().  Callers of this function
 * should also handle TF as appropriate.
 */
static inline void do_end_instruction(CPUX86State *env)
{
    /* needed if sti is just before */
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    env->eflags &= ~HF_RF_MASK;
}
/*
 * Bits 16-31 of the third insn_start word: the ymm registers whose upper
 * half earlier VEX.128 insns of the block left pending zero (tcg_vexzero);
 * restoring the state at the insn zeroes them.
 */
#define X86_INSN_YMMH_SHIFT 16

/*
 * VSIB gathers: the helpers' descriptor holds the scale and how each
 * element's address is formed.  The base (base register plus displacement)
 * and the scaled index are added and truncated to the address size; then
 * the segment base is added, and in 32-bit code the sum truncated again.
 */
#define VSIB_SCALE_MASK 3
#define VSIB_ADDR32     4
#define VSIB_LINEAR32   8

static inline target_ulong vsib_addr(target_ulong base, target_ulong index,
                                     target_ulong seg_base, uint32_t desc)
{
    target_ulong addr = base + (index << (desc & VSIB_SCALE_MASK));

    if (desc & VSIB_ADDR32) {
        addr = (uint32_t)addr;
    }
    addr += seg_base;
    if (desc & VSIB_LINEAR32) {
        addr = (uint32_t)addr;
    }
    return addr;
}
#endif /* I386_HELPER_TCG_H */
