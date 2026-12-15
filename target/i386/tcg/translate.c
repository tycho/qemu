/*
 *  i386 translation
 *
 *  Copyright (c) 2003 Fabrice Bellard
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
#include "tcg/tcg-cache.h"

#include "qemu/host-utils.h"
#include "cpu.h"
#include "accel/tcg/cpu-mmu-index.h"
#include "exec/translation-block.h"
#include "tcg/tcg-op.h"
#include "tcg/startup.h"
#include "tcg/tcg-op-gvec.h"
#include "tcg/startup.h"
#include "exec/translator.h"
#include "exec/target_page.h"
#include "fpu/softfloat.h"

#include "exec/helper-proto.h"
#include "exec/helper-gen.h"
#include "helper-tcg.h"
#include "host/counter.h"
#include "decode-new.h"
#include "direct/direct.h"

static void gen_lea_modrm(struct DisasContext *s, X86DecodedInsn *decode);

#include "exec/log.h"

#define HELPER_H "helper.h"
#include "exec/helper-info.c.inc"
#undef  HELPER_H

/* Fixes for Windows namespace pollution.  */
#undef IN
#undef OUT

#ifdef TARGET_X86_64
# define ctztl  ctz64
# define clztl  clz64
#else
# define ctztl  ctz32
# define clztl  clz32
#endif

/* For a switch indexed by MODRM, match all memory operands for a given OP.  */
#define CASE_MODRM_MEM_OP(OP) \
    case (0 << 6) | (OP << 3) | 0 ... (0 << 6) | (OP << 3) | 7: \
    case (1 << 6) | (OP << 3) | 0 ... (1 << 6) | (OP << 3) | 7: \
    case (2 << 6) | (OP << 3) | 0 ... (2 << 6) | (OP << 3) | 7

#define CASE_MODRM_OP(OP) \
    case (0 << 6) | (OP << 3) | 0 ... (0 << 6) | (OP << 3) | 7: \
    case (1 << 6) | (OP << 3) | 0 ... (1 << 6) | (OP << 3) | 7: \
    case (2 << 6) | (OP << 3) | 0 ... (2 << 6) | (OP << 3) | 7: \
    case (3 << 6) | (OP << 3) | 0 ... (3 << 6) | (OP << 3) | 7

//#define MACRO_TEST   1

/* global register indexes */
static TCGv cpu_cc_dst, cpu_cc_src, cpu_cc_src2, cpu_cc_dst2;
static TCGv cpu_eip;
static TCGv_i32 cpu_cc_op;
static TCGv cpu_regs[CPU_NB_EREGS];
static TCGv cpu_seg_base[6];
static TCGv_i64 cpu_bndl[4];
static TCGv_i64 cpu_bndu[4];

/*
 * tcg_sha_chain: a SHA insn's result as the lowering computed it, with the
 * forms of it, in the host's element order, that the next SHA insn wants.
 * Valid while the guest register still holds @x (tcg_vec_global_is_copy).
 */
typedef struct ShaForm {
    enum {
        SHA_FORM_NONE,
        SHA_FORM_REV,           /* @rev: @x, its elements reversed */
        /* SHA1NEXTE's: @rev its message words reversed, @abcd its state */
        SHA_FORM_SHA1NEXTE,
        /*
         * SHA256RNDS2's, for the next one whose source holds @x and whose
         * destination holds @y; the state in Arm's order, @abcd, @efgh.
         * PENDING: the first of a pair, its state before its rounds, XMM0
         * then in @wk, @y its source.  STATE: the second, its state after
         * four rounds, @y the first's result.
         */
        SHA_FORM_SHA256_PENDING,
        SHA_FORM_SHA256_STATE,
    } kind;
    /*
     * Every TCGv_vec here is a temp that nothing writes once the form
     * exists: the forms stay valid while the registers hold @x and @y.
     */
    TCGOp *mark;                /* the last op computing @x */
    TCGv_vec x;                 /* the result, as the guest register has it */
    TCGv_vec rev;
    TCGv_vec abcd;
    TCGv_vec efgh;
    TCGv_vec wk;
    TCGOp *ymark;               /* as @mark, for @y */
    TCGv_vec y;
} ShaForm;

#define SHA_FORMS 16

typedef struct DisasContext {
    DisasContextBase base;

    target_ulong pc;       /* pc = eip + cs_base */
    target_ulong cs_base;  /* base of CS segment */
    target_ulong pc_save;

    /*
     * The current instruction's decode state: the decoder works on ds,
     * code generation reads the same fields by their own names.
     */
    union {
        X86DecodeState ds;
        struct {
            X86_DECODE_STATE_FIELDS
        };
    };

#ifndef CONFIG_USER_ONLY
    uint8_t cpl;   /* code priv level */
    uint8_t iopl;  /* i/o priv level */
#endif
    bool fp_runtime; /* tcg_fpcheck_runtime: CR0.MP/EM/TS not in flags */
    bool iopl_runtime; /* tcg_iopl_runtime, not vm86: IOPL not in flags */
    uint32_t fp_clear; /* HF_MP/EM/TS bits checked clear earlier in the TB */
    /* tcg_fpcheck_runtime, TBs of more than one insn: the check on entry */
    TCGLabel *fp_entry_label;
    TCGOp *fp_entry_and;
    uint32_t fp_entry_mask;
    bool fence_insn; /* this insn is LFENCE or MFENCE */
    bool after_fence; /* the previous insn was */
    bool jmp_opt; /* use direct block chaining for direct jumps */
    bool jmp_direct; /* the TB ends in a direct jump to another page */
    /*
     * The return stack (tcg_retstack): the TB ends in a near CALL, whose
     * return address is rs_next, or in a near RET.
     */
    bool rs_call;
    bool rs_ret;
    /* The CALL's return lands through the lookup (gen_JMP_m's guard). */
    bool rs_land_unlinked;
    target_ulong rs_next;
    TCGv_i64 rs_key;    /* tcg_retstack_env: the CALL's key, at run time */
    /*
     * tcg_flags_dead: the last op before the first insn; whether CC_OP
     * has left the TB's entry state, and whether nothing read that state
     * before (the TB is chain_dead_in).
     */
    TCGOp *cc_entry_op;
    bool cc_entry_done;
    bool cc_entry_dead;
    bool cc_op_dirty;
    /*
     * The insn stores to memory after its flags consumers run (its
     * destination is memory): they must leave the flags state as it is,
     * which a fault in that store restores (insn_start).
     */
    bool cc_keep;

    CCOp cc_op;  /* current CC operation */
    CCOp cox_base;  /* with cc_op CC_OP_COX, the earlier operation */
    bool in_insn;   /* within disas_insn (jmpbuf is set) */
    /*
     * tcg_nzcv (nzcv_on for this TB): the op of the last 32- or 64-bit
     * ADD, SUB or AND (nzcv_prod, recorded by gen_nzcv_alu, nzcv_w32 for
     * 32 bits) and its CC operation, once set (nzcv_pending until then):
     * nzcv_cc.  A reader, while cc_op is still that one (nzcv_valid) and
     * no op since may change the host's flags, turns the op into its
     * flag-setting form and reads them (gen_nzcv_cond).
     */
    bool nzcv_on, nzcv_pending, nzcv_valid, nzcv_w32;
    CCOp nzcv_cc;
    TCGOp *nzcv_prod;
    /*
     * With tcg_flags_guess, the CC operation the block was entered with
     * when it was translated, while cc_op is still that dynamic state;
     * else CC_OP_DYNAMIC.
     */
    CCOp cc_op_guess;
    int mem_index; /* select memory access functions */
    uint32_t flags; /* all execution flags */
    int cpuid_features;
    int cpuid_ext_features;
    int cpuid_ext2_features;
    int cpuid_ext3_features;
    int cpuid_7_0_ebx_features;
    int cpuid_7_0_ecx_features;
    int cpuid_7_1_eax_features;
    int cpuid_xsave_features;

    /* TCG local temps */
    TCGv cc_srcT;
    TCGv A0;
    TCGv T0;
    TCGv T1;

    sigjmp_buf jmpbuf;
    const X86FetchOps *fetch; /* NULL: through the translator */
    void *fetch_opaque;
    TCGOp *prev_insn_start;
    /*
     * tcg_vexzero: the ymm registers whose upper half a VEX.128 write left
     * to be zeroed (gen_vexzero_flush), one bit per register.
     */
    uint16_t ymmh_pending;
    TCGOp *prev_insn_end;
    /* tcg_sha_chain: the last SHA_FORMS forms, a ring; the count made. */
    ShaForm sha_forms[SHA_FORMS];
    unsigned sha_forms_made;
} DisasContext;

/*
 * Point EIP to next instruction before ending translation.
 * For instructions that can change hflags.
 */
#define DISAS_EOB_NEXT         DISAS_TARGET_0

/*
 * Point EIP to next instruction and set HF_INHIBIT_IRQ if not
 * already set.  For instructions that activate interrupt shadow.
 */
#define DISAS_EOB_INHIBIT_IRQ  DISAS_TARGET_1

/*
 * Return to the main loop; EIP might have already been updated
 * but even in that case do not use lookup_and_goto_ptr().
 */
#define DISAS_EOB_ONLY         DISAS_TARGET_2

/*
 * EIP has already been updated.  For jumps that wish to use
 * lookup_and_goto_ptr()
 */
#define DISAS_JUMP             DISAS_TARGET_3

/*
 * EIP has already been updated.  Use updated value of
 * EFLAGS.TF to determine singlestep trap (SYSCALL/SYSRET).
 */
#define DISAS_EOB_RECHECK_TF   DISAS_TARGET_4

/*
 * EIP has already been updated.  Like DISAS_JUMP, for a far jump that
 * may also have changed CS and the hflags.
 */
#define DISAS_JUMP_FAR         DISAS_TARGET_5

/* The environment in which user-only runs is constrained. */
#ifdef CONFIG_USER_ONLY
#define PE(S)     true
#define CPL(S)    3
#define IOPL(S)   0
#define SVME(S)   false
#define GUEST(S)  false
#else
#define PE(S)     (((S)->flags & HF_PE_MASK) != 0)
#define CPL(S)    ((S)->cpl)
#define IOPL(S)   ((S)->iopl)
#define SVME(S)   (((S)->flags & HF_SVME_MASK) != 0)
#define GUEST(S)  (((S)->flags & HF_GUEST_MASK) != 0)
#endif
#if defined(CONFIG_USER_ONLY) && defined(TARGET_X86_64)
#define VM86(S)   false
#define CODE32(S) true
#define SS32(S)   true
#define ADDSEG(S) false
#else
#define VM86(S)   (((S)->flags & HF_VM_MASK) != 0)
#define CODE32(S) (((S)->flags & HF_CS32_MASK) != 0)
#define SS32(S)   (((S)->flags & HF_SS32_MASK) != 0)
#define ADDSEG(S) (((S)->flags & HF_ADDSEG_MASK) != 0)
#endif
#if !defined(TARGET_X86_64)
#define CODE64(S) false
#elif defined(CONFIG_USER_ONLY)
#define CODE64(S) true
#else
#define CODE64(S) (((S)->flags & HF_CS64_MASK) != 0)
#endif
#if defined(CONFIG_USER_ONLY) || defined(TARGET_X86_64)
#define LMA(S)    (((S)->flags & HF_LMA_MASK) != 0)
#else
#define LMA(S)    false
#endif

#ifdef TARGET_X86_64
#define REX_PREFIX(S)  (((S)->prefix & (PREFIX_REX | PREFIX_REX2 | PREFIX_VEX | PREFIX_EVEX)) != 0)
#define REX_W(S)       ((S)->vex_w)
#define REX_R(S)       ((S)->rex_r + 0)
#define REX_X(S)       ((S)->rex_x + 0)
#define REX_B(S)       ((S)->rex_b + 0)
#define EVEX_APX_ND(S) (((S)->evex4 & 0x10) != 0)
#define EVEX_APX_NF(S) (((S)->evex4 & 0x04) != 0)
#else
#define REX_PREFIX(S)  false
#define REX_W(S)       false
#define REX_R(S)       0
#define REX_X(S)       0
#define REX_B(S)       0
#define EVEX_APX_ND(S) 0
#define EVEX_APX_NF(S) 0
#endif

/*
 * Many system-only helpers are not reachable for user-only.
 * Define stub generators here, so that we need not either sprinkle
 * ifdefs through the translator, nor provide the helper function.
 */
#define STUB_HELPER(NAME, ...) \
    static inline void gen_helper_##NAME(__VA_ARGS__) \
    { qemu_build_not_reached(); }

#ifdef CONFIG_USER_ONLY
STUB_HELPER(clgi, TCGv_env env)
STUB_HELPER(flush_page, TCGv_env env, TCGv addr)
STUB_HELPER(inb, TCGv ret, TCGv_env env, TCGv_i32 port)
STUB_HELPER(inw, TCGv ret, TCGv_env env, TCGv_i32 port)
STUB_HELPER(inl, TCGv ret, TCGv_env env, TCGv_i32 port)
STUB_HELPER(monitor, TCGv_env env, TCGv addr)
STUB_HELPER(mwait, TCGv_env env, TCGv_i32 pc_ofs)
STUB_HELPER(outb, TCGv_env env, TCGv_i32 port, TCGv_i32 val)
STUB_HELPER(outw, TCGv_env env, TCGv_i32 port, TCGv_i32 val)
STUB_HELPER(outl, TCGv_env env, TCGv_i32 port, TCGv_i32 val)
STUB_HELPER(stgi, TCGv_env env)
STUB_HELPER(svm_check_intercept, TCGv_env env, TCGv_i32 type)
STUB_HELPER(vmload, TCGv_env env, TCGv_i32 aflag)
STUB_HELPER(vmmcall, TCGv_env env)
STUB_HELPER(hyperv_hypercall, TCGv_env env)
STUB_HELPER(invpcid, TCGv_env env, TCGv type, TCGv_i64 desc, TCGv_i64 addr)
STUB_HELPER(vmrun, TCGv_env env, TCGv_i32 aflag, TCGv_i32 pc_ofs)
STUB_HELPER(vmsave, TCGv_env env, TCGv_i32 aflag)
STUB_HELPER(write_crN, TCGv_env env, TCGv_i32 reg, TCGv val)
#endif

static void gen_jmp_rel(DisasContext *s, MemOp ot, target_long diff,
                        int tb_num);
static void gen_jmp_rel_csize(DisasContext *s, int diff, int tb_num);
static void gen_update_cc_op_exit(DisasContext *s);
static void gen_exception_gpf(DisasContext *s);

/* i386 shift ops */
enum {
    OP_ROL,
    OP_ROR,
    OP_RCL,
    OP_RCR,
    OP_SHL,
    OP_SHR,
    OP_SHL1, /* undocumented */
    OP_SAR = 7,
};

enum {
    JCC_O,
    JCC_B,
    JCC_Z,
    JCC_BE,
    JCC_S,
    JCC_P,
    JCC_L,
    JCC_LE,
};

enum {
    CCMP_T = JCC_P << 1,
    CCMP_F,
};

enum {
    USES_CC_DST  = 1,
    USES_CC_SRC  = 2,
    USES_CC_SRC2 = 4,
    USES_CC_SRCT = 8,
    USES_CC_DST2 = 16,
};

/* Bit set if the global variable is live after setting CC_OP to X.  */
static const uint8_t cc_op_live_[] = {
    [CC_OP_DYNAMIC] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_EFLAGS] = USES_CC_SRC,
    [CC_OP_MULB ... CC_OP_MULQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_ADDB ... CC_OP_ADDQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_ADCB ... CC_OP_ADCQ] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_SUBB ... CC_OP_SUBQ] = USES_CC_DST | USES_CC_SRC | USES_CC_SRCT,
    [CC_OP_SBBB ... CC_OP_SBBQ] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_LOGICB ... CC_OP_LOGICQ] = USES_CC_DST,
    [CC_OP_INCB ... CC_OP_INCQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_DECB ... CC_OP_DECQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_SHLB ... CC_OP_SHLQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_SARB ... CC_OP_SARQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_BMILGB ... CC_OP_BMILGQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_BLSIB ... CC_OP_BLSIQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_CCMPB ... CC_OP_CCMPQ] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_ADCX] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_ADOX] = USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_ADCOX] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_POPCNT] = USES_CC_DST,
    [CC_OP_SBB_SELF] = USES_CC_DST,
    [CC_OP_INCLB ... CC_OP_DECLQ] =
        USES_CC_DST | USES_CC_SRC | USES_CC_SRC2 | USES_CC_DST2,
    [CC_OP_COX] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2 | USES_CC_DST2,
};

/*
 * x-faultflags: the incoming flags state is read here; name the globals
 * it is computed from (fault-optional in this order: CC_DST, CC_SRC,
 * CC_SRC2, CC_DST2).
 */
static uint8_t cc_op_live(CCOp op);

static void gen_flags_use(DisasContext *s)
{
    uint8_t live = cc_op_live(s->cc_op);

    tcg_gen_flags_use((live & USES_CC_DST ? 1 : 0) |
                      (live & USES_CC_SRC ? 2 : 0) |
                      (live & USES_CC_SRC2 ? 4 : 0) |
                      (live & USES_CC_DST2 ? 8 : 0));
}

/* A lazy INC/DEC: CC_OP holds the earlier operation too (cpu.h). */
static bool cc_op_lazy(CCOp op)
{
    return op >= CC_OP_INCLB && op <= CC_OP_DECLQ;
}

static uint8_t cc_op_live(CCOp op)
{
    uint8_t result;
    assert(op >= 0 && op < ARRAY_SIZE(cc_op_live_));

    /*
     * Check that the array is fully populated.  A zero entry would correspond
     * to a fixed value of EFLAGS, which can be obtained with CC_OP_EFLAGS
     * as well.
     */
    result = cc_op_live_[op];
    assert(result);
    if (op == CC_OP_DYNAMIC && tcg_lazy_incdec) {
        result |= USES_CC_DST2;
    }
    return result;
}

/*
 * tcg_lazy_rot: the operations a lazy rotate keeps for SF, ZF, AF and PF,
 * whose ZF and SF come from CC_DST alone.
 */
static bool cc_op_cox_base(CCOp op)
{
    return (op >= CC_OP_ADDB && op <= CC_OP_LOGICQ) ||
           (op >= CC_OP_SHLB && op <= CC_OP_SARQ);
}

/* x-flags=dead: in user mode, and not with RF or single-stepping. */
static bool use_flags_dead(DisasContext *s)
{
#ifdef CONFIG_USER_ONLY
    /* Not with CC_DST and CC_SRC as boundary globals (tcg_cc_regs). */
    return tcg_flags_dead && s->jmp_opt && !tcg_ctx->nb_boundary;
#else
    return false;
#endif
}

static void set_cc_op_1(DisasContext *s, CCOp op, bool dirty)
{
    int dead;

    if (!s->cc_entry_done && s->cc_op == CC_OP_DYNAMIC &&
        op != CC_OP_DYNAMIC) {
        s->cc_entry_done = true;
        s->cc_entry_dead = use_flags_dead(s) && !cc_op_lazy(op) &&
                           !tcg_chain_dead_read_since(s->cc_entry_op);
    }

    if (s->cc_op == op) {
        return;
    }

    /* Discard CC computation that will no longer be used.  */
    dead = cc_op_live(s->cc_op) & ~cc_op_live(op);
    if (dead & USES_CC_DST) {
        tcg_gen_discard_tl(cpu_cc_dst);
    }
    if (dead & USES_CC_SRC) {
        tcg_gen_discard_tl(cpu_cc_src);
    }
    if (dead & USES_CC_SRC2) {
        tcg_gen_discard_tl(cpu_cc_src2);
    }
    if (dead & USES_CC_SRCT) {
        s->cc_srcT = NULL;
    }
    if (dead & USES_CC_DST2) {
        tcg_gen_discard_tl(cpu_cc_dst2);
    }

    /* A lazy INC/DEC's CC_OP is only ever set at run time. */
    assert(!dirty || !cc_op_lazy(op));
    if (dirty && s->cc_op == CC_OP_DYNAMIC) {
        tcg_gen_discard_i32(cpu_cc_op);
    }
    s->cc_op_dirty = dirty;
    if (op == CC_OP_COX) {
        s->cox_base = s->cc_op;
    }
    s->cc_op = op;
    s->cc_op_guess = CC_OP_DYNAMIC;
}

static void set_cc_op(DisasContext *s, CCOp op)
{
    s->nzcv_valid = s->nzcv_pending && op != CC_OP_DYNAMIC;
    s->nzcv_cc = op;
    s->nzcv_pending = false;
    /*
     * The DYNAMIC setting is translator only, everything else
     * will be spilled later.
     */
    set_cc_op_1(s, op, op != CC_OP_DYNAMIC);
}

static void assume_cc_op(DisasContext *s, CCOp op)
{
    s->nzcv_valid = false;
    set_cc_op_1(s, op, false);
}

/*
 * tcg_nzcv: the aarch64 condition code for Jcc condition b on the flags of
 * the last ADD, SUB or AND recorded (gen_nzcv_alu), its op turned into the
 * form that sets them, if nothing since may change them; else -1.
 */
static int gen_nzcv_cond(DisasContext *s, int b)
{
    /* O, B, Z, BE, S, P, L, LE: VS, CS/CC, EQ, LS, MI, -, LT, LE. */
    static const int8_t cond[3][8] = {
        { 6, 2, 0, -1, 4, -1, 11, 13 },     /* ADDS: C is CF */
        { 6, 3, 0, 9, 4, -1, 11, 13 },      /* SUBS: C is !CF */
        { 6, 2, 0, 0, 4, -1, 11, 13 },      /* ANDS: C and V clear */
    };
    int fam, c, n = 0;

    gen_flags_use(s);

    if (!s->nzcv_valid || s->cc_op != s->nzcv_cc) {
        return -1;
    }
    switch (s->cc_op) {
    case CC_OP_ADDL:
    case CC_OP_ADDQ:
        fam = 0;
        break;
    case CC_OP_SUBL:
    case CC_OP_SUBQ:
        fam = 1;
        break;
    case CC_OP_LOGICL:
    case CC_OP_LOGICQ:
        fam = 2;
        break;
    default:
        return -1;
    }
    c = cond[fam][(b >> 1) & 7];
    if (c < 0) {
        return -1;
    }
    for (TCGOp *op = tcg_last_op(); op && n < 256;
         op = QTAILQ_PREV(op, link), n++) {
        TCGOp *p = s->nzcv_prod;

        if (op != p) {
            if (tcg_op_may_set_nzcv(op)) {
                return -1;
            }
            continue;
        }
        tcg_op_set_nzcv(p, s->nzcv_w32);
        return c ^ (b & 1);
    }
    return -1;
}

/*
 * Zero the upper halves that VEX.128 writes left pending, where the state
 * becomes visible: before helpers and exits (gen_update_cc_op), at the end
 * of the block, and before an insn that uses the upper halves.
 */
static void gen_vexzero_flush(DisasContext *s)
{
    TCGv_vec zero = NULL;

    if (!s->ymmh_pending) {
        return;
    }
    /* One zero register for all the stores, where the host has vectors. */
    if (tcg_op_supported(INDEX_op_mov_vec, TCG_TYPE_V128, 0)) {
        zero = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_dupi_vec(MO_64, zero, 0);
    }
    for (int i = 0; s->ymmh_pending; ++i) {
        int ofs = offsetof(CPUX86State, xmm_regs[i].ZMM_X(1));

        if (!(s->ymmh_pending & (1u << i))) {
            continue;
        }
        if (zero) {
            tcg_gen_st_vec(zero, tcg_env, ofs);
        } else {
            tcg_gen_gvec_dup_imm(MO_64, ofs, 16, 16, 0);
        }
        s->ymmh_pending &= ~(1u << i);
    }
}

/* Whether an op since the current insn's start may fault or call out. */
static bool insn_may_have_faulted(DisasContext *s)
{
    for (TCGOp *op = QTAILQ_NEXT(s->base.insn_start, link); op;
         op = QTAILQ_NEXT(op, link)) {
        if (op->opc == INDEX_op_call ||
            (tcg_op_defs[op->opc].flags & TCG_OPF_SIDE_EFFECTS)) {
            return true;
        }
    }
    return false;
}

/*
 * A lazy rotate's state is never stored: EFLAGS instead, computed from
 * its operands into CC_SRC.  Within an insn, a fault must restore the
 * state that the insn's record names.  Before anything that may fault,
 * the record becomes EFLAGS.  After it, the record keeps the lazy state:
 * only the insns cox_keeps admits get here, and none of them may fault
 * after converting.  Every other insn converts before its first op.
 */
static void gen_mov_eflags(DisasContext *s, TCGv reg);

static void gen_flush_cox(DisasContext *s)
{
    bool first = s->in_insn && !insn_may_have_faulted(s);

    /*
     * Not set_cc_op: a condition prepared from CC_DST and CC_DST2 may be
     * evaluated after this, so nothing is discarded.
     */
    gen_mov_eflags(s, cpu_cc_src);
    s->cc_op = CC_OP_EFLAGS;
    s->cc_op_dirty = true;
    s->nzcv_valid = false;
    if (first) {
        tcg_set_insn_start_param(s->base.insn_start, 1, CC_OP_EFLAGS);
    }
}

static void gen_update_cc_op(DisasContext *s)
{
    gen_vexzero_flush(s);
    if (s->cc_op == CC_OP_COX) {
        gen_flush_cox(s);
    }
    if (s->cc_op_dirty) {
        tcg_gen_movi_i32(cpu_cc_op, s->cc_op);
        s->cc_op_dirty = false;
    }
}

/* In instruction encodings for byte register accesses the
 * register number usually indicates "low 8 bits of register N";
 * however there are some special cases where N 4..7 indicates
 * [AH, CH, DH, BH], ie "bits 15..8 of register N-4". Return
 * true for this special case, false otherwise.
 */
static inline bool byte_reg_is_xH(DisasContext *s, int reg)
{
    /* Any time the REX prefix is present, byte registers are uniform */
    if (reg < 4 || REX_PREFIX(s)) {
        return false;
    }
    return true;
}

/* Select the size of an INS/OUTS operation ("z" operand size).  */
static inline MemOp mo_ins_outs(DisasContext *s)
{
    return s->dflag == MO_16 ? MO_16 : MO_32;
}

/* Select the size of a push/pop operation.  */
static inline MemOp mo_pushpop(DisasContext *s, MemOp ot)
{
    if (CODE64(s)) {
        return ot == MO_16 ? MO_16 : MO_64;
    } else {
        return ot;
    }
}

/* Select the size of the stack pointer.  */
static inline MemOp mo_stacksize(DisasContext *s)
{
    return CODE64(s) ? MO_64 : SS32(s) ? MO_32 : MO_16;
}

/* Compute the result of writing t0 to the OT-sized register REG.
 *
 * If DEST is NULL, store the result into the register and return the
 * register's TCGv.
 *
 * If DEST is not NULL, store the result into DEST and return the
 * register's TCGv.
 */
static TCGv gen_op_deposit_reg_v(DisasContext *s, MemOp ot, int reg, TCGv dest, TCGv t0)
{
    switch(ot) {
    case MO_8:
        if (byte_reg_is_xH(s, reg)) {
            dest = dest ? dest : cpu_regs[reg - 4];
            tcg_gen_deposit_tl(dest, cpu_regs[reg - 4], t0, 8, 8);
            return cpu_regs[reg - 4];
        }
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_deposit_tl(dest, cpu_regs[reg], t0, 0, 8);
        break;
    case MO_16:
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_deposit_tl(dest, cpu_regs[reg], t0, 0, 16);
        break;
    case MO_32:
#ifdef TARGET_X86_64
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_ext32u_tl(dest, t0);
        break;
    case MO_64:
#endif
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_mov_tl(dest, t0);
        break;
    default:
        g_assert_not_reached();
    }
    return cpu_regs[reg];
}

static void gen_op_mov_reg_v(DisasContext *s, MemOp ot, int reg, TCGv t0)
{
    gen_op_deposit_reg_v(s, ot, reg, NULL, t0);
}

static inline
void gen_op_mov_v_reg(DisasContext *s, MemOp ot, TCGv t0, int reg)
{
    if (ot == MO_8 && byte_reg_is_xH(s, reg)) {
        tcg_gen_shri_tl(t0, cpu_regs[reg - 4], 8);
    } else {
        tcg_gen_mov_tl(t0, cpu_regs[reg]);
    }
}

static void gen_add_A0_im(DisasContext *s, int val)
{
    tcg_gen_addi_tl(s->A0, s->A0, val);
    if (!CODE64(s)) {
        tcg_gen_ext32u_tl(s->A0, s->A0);
    }
}

static inline void gen_op_jmp_v(DisasContext *s, TCGv dest)
{
    tcg_gen_mov_tl(cpu_eip, dest);
    s->pc_save = -1;
}

static inline void gen_op_add_reg(DisasContext *s, MemOp size, int reg, TCGv val)
{
    /* Using cpu_regs[reg] does not work for xH registers.  */
    assert(size >= MO_16);
    if (size == MO_16) {
        TCGv temp = tcg_temp_new();
        tcg_gen_add_tl(temp, cpu_regs[reg], val);
        gen_op_mov_reg_v(s, size, reg, temp);
    } else {
        tcg_gen_add_tl(cpu_regs[reg], cpu_regs[reg], val);
        tcg_gen_ext_tl(cpu_regs[reg], cpu_regs[reg], size);
    }
}

static inline
void gen_op_add_reg_im(DisasContext *s, MemOp size, int reg, int32_t val)
{
    gen_op_add_reg(s, size, reg, tcg_constant_tl(val));
}

static inline void gen_op_ld_v(DisasContext *s, int idx, TCGv t0, TCGv a0)
{
    tcg_gen_qemu_ld_tl(t0, a0, s->mem_index, idx | MO_LE);
}

static inline void gen_op_st_v(DisasContext *s, int idx, TCGv t0, TCGv a0)
{
    tcg_gen_qemu_st_tl(t0, a0, s->mem_index, idx | MO_LE);
}

static void gen_update_eip_next(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        tcg_gen_addi_tl(cpu_eip, cpu_eip, s->pc - s->pc_save);
    } else if (CODE64(s)) {
        tcg_gen_movi_tl(cpu_eip, s->pc);
    } else {
        tcg_gen_movi_tl(cpu_eip, (uint32_t)(s->pc - s->cs_base));
    }
    s->pc_save = s->pc;
}

static void gen_update_eip_cur(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        tcg_gen_addi_tl(cpu_eip, cpu_eip, s->base.pc_next - s->pc_save);
    } else if (CODE64(s)) {
        tcg_gen_movi_tl(cpu_eip, s->base.pc_next);
    } else {
        tcg_gen_movi_tl(cpu_eip, (uint32_t)(s->base.pc_next - s->cs_base));
    }
    s->pc_save = s->base.pc_next;
}

static int cur_insn_len(DisasContext *s)
{
    return s->pc - s->base.pc_next;
}

static TCGv_i32 cur_insn_len_i32(DisasContext *s)
{
    return tcg_constant_i32(cur_insn_len(s));
}

static TCGv_i32 eip_next_i32(DisasContext *s)
{
    assert(s->pc_save != -1);
    /*
     * This function has two users: lcall_real (always 16-bit mode), and
     * iret_protected (16, 32, or 64-bit mode).  IRET only uses the value
     * when EFLAGS.NT is set, which is illegal in 64-bit mode, which is
     * why passing a 32-bit value isn't broken.  To avoid using this where
     * we shouldn't, return -1 in 64-bit mode so that execution goes into
     * the weeds quickly.
     */
    if (CODE64(s)) {
        return tcg_constant_i32(-1);
    }
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        TCGv_i32 ret = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(ret, cpu_eip);
        tcg_gen_addi_i32(ret, ret, s->pc - s->pc_save);
        return ret;
    } else {
        return tcg_constant_i32(s->pc - s->cs_base);
    }
}

static TCGv eip_next_tl(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        TCGv ret = tcg_temp_new();
        tcg_gen_addi_tl(ret, cpu_eip, s->pc - s->pc_save);
        return ret;
    } else if (CODE64(s)) {
        return tcg_constant_tl(s->pc);
    } else {
        return tcg_constant_tl((uint32_t)(s->pc - s->cs_base));
    }
}

static TCGv eip_cur_tl(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        TCGv ret = tcg_temp_new();
        tcg_gen_addi_tl(ret, cpu_eip, s->base.pc_next - s->pc_save);
        return ret;
    } else if (CODE64(s)) {
        return tcg_constant_tl(s->base.pc_next);
    } else {
        return tcg_constant_tl((uint32_t)(s->base.pc_next - s->cs_base));
    }
}

/*
 * The base of the segment selected from the override segment (OVR_SEG,
 * -1 for none) and the default segment (DEF_SEG), or NULL if addresses in
 * it have none to add.
 */
static TCGv lea_seg_base(DisasContext *s, int def_seg, int ovr_seg)
{
    if (ovr_seg < 0) {
        ovr_seg = def_seg;
    }
    if (ovr_seg >= R_FS || (ovr_seg >= 0 && ADDSEG(s))) {
        return cpu_seg_base[ovr_seg];
    }
    return NULL;
}

/* Compute SEG:REG into DEST.  SEG is selected from the override segment
   (OVR_SEG) and the default segment (DEF_SEG).  OVR_SEG may be -1 to
   indicate no override.  */
static void gen_lea_v_seg_dest(DisasContext *s, MemOp aflag, TCGv dest, TCGv a0,
                               int def_seg, int ovr_seg)
{
    TCGv seg_base = lea_seg_base(s, def_seg, ovr_seg);
    int easize = CODE64(s) ? MO_64 : MO_32;

    if (seg_base) {
        if (aflag < easize) {
            /* Truncate before summing base.  */
            tcg_gen_ext_tl(dest, a0, aflag);
            a0 = dest;
        }
        tcg_gen_add_tl(dest, a0, seg_base);
        a0 = dest;
    } else {
        /* Possibly one extension, but that's it.  */
        easize = aflag;
    }

    if (easize == MO_32 && a0 == dest &&
        tcg_ctx->addr_type == TCG_TYPE_I32 && TCG_TYPE_VA == TCG_TYPE_I64) {
        /*
         * Keep the unextended address in a temp of its own: an access
         * reads only its low 32 bits, so the optimizer can give it that
         * temp and drop the extension when nothing else reads dest.
         */
        a0 = tcg_temp_new();
        tcg_gen_mov_tl(a0, dest);
    }
    tcg_gen_ext_tl(dest, a0, easize);
}

static void gen_lea_v_seg(DisasContext *s, TCGv a0,
                          int def_seg, int ovr_seg)
{
    gen_lea_v_seg_dest(s, s->aflag, s->A0, a0, def_seg, ovr_seg);
}

static inline void gen_string_movl_A0_ESI(DisasContext *s)
{
    gen_lea_v_seg(s, cpu_regs[R_ESI], R_DS, s->override);
}

static inline void gen_string_movl_A0_EDI(DisasContext *s)
{
    gen_lea_v_seg(s, cpu_regs[R_EDI], R_ES, -1);
}

static void gen_op_j_ecx(DisasContext *s, TCGCond cond, TCGLabel *label1)
{
    TCGv cmpval;
    if (s->aflag == MO_TL) {
        cmpval = cpu_regs[R_ECX];
    } else {
        cmpval = tcg_temp_new();
        tcg_gen_ext_tl(cmpval, cpu_regs[R_ECX], s->aflag);
    }

    tcg_gen_brcondi_tl(cond, cmpval, 0, label1);
}

static inline void gen_op_jz_ecx(DisasContext *s, TCGLabel *label1)
{
    gen_op_j_ecx(s, TCG_COND_EQ, label1);
}

static inline void gen_op_jnz_ecx(DisasContext *s, TCGLabel *label1)
{
    gen_op_j_ecx(s, TCG_COND_NE, label1);
}

static void gen_set_hflag(DisasContext *s, uint32_t mask)
{
    if ((s->flags & mask) == 0) {
        TCGv_i32 t = tcg_temp_new_i32();
        tcg_gen_ld_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        tcg_gen_ori_i32(t, t, mask);
        tcg_gen_st_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        s->flags |= mask;
    }
}

static void gen_reset_hflag(DisasContext *s, uint32_t mask)
{
    if (s->flags & mask) {
        TCGv_i32 t = tcg_temp_new_i32();
        tcg_gen_ld_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        tcg_gen_andi_i32(t, t, ~mask);
        tcg_gen_st_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        s->flags &= ~mask;
    }
}

static void gen_set_eflags(DisasContext *s, target_ulong mask)
{
    TCGv t = tcg_temp_new();

    tcg_gen_ld_tl(t, tcg_env, offsetof(CPUX86State, eflags));
    tcg_gen_ori_tl(t, t, mask);
    tcg_gen_st_tl(t, tcg_env, offsetof(CPUX86State, eflags));
}

static void gen_reset_eflags(DisasContext *s, target_ulong mask)
{
    TCGv t = tcg_temp_new();

    tcg_gen_ld_tl(t, tcg_env, offsetof(CPUX86State, eflags));
    tcg_gen_andi_tl(t, t, ~mask);
    tcg_gen_st_tl(t, tcg_env, offsetof(CPUX86State, eflags));
}

static void gen_helper_in_func(MemOp ot, TCGv v, TCGv_i32 n)
{
    switch (ot) {
    case MO_8:
        gen_helper_inb(v, tcg_env, n);
        break;
    case MO_16:
        gen_helper_inw(v, tcg_env, n);
        break;
    case MO_32:
        gen_helper_inl(v, tcg_env, n);
        break;
    default:
        g_assert_not_reached();
    }
}

static void gen_helper_out_func(MemOp ot, TCGv_i32 v, TCGv_i32 n)
{
    switch (ot) {
    case MO_8:
        gen_helper_outb(tcg_env, v, n);
        break;
    case MO_16:
        gen_helper_outw(tcg_env, v, n);
        break;
    case MO_32:
        gen_helper_outl(tcg_env, v, n);
        break;
    default:
        g_assert_not_reached();
    }
}

/*
 * Validate that access to [port, port + 1<<ot) is allowed.
 * Raise #GP, or VMM exit if not.
 */
static bool gen_check_io(DisasContext *s, MemOp ot, TCGv_i32 port,
                         uint32_t svm_flags)
{
#ifdef CONFIG_USER_ONLY
    /*
     * We do not implement the ioperm(2) syscall, so the TSS check
     * will always fail.
     */
    gen_exception_gpf(s);
    return false;
#else
    if (PE(s) && (CPL(s) > IOPL(s) || VM86(s))) {
        if (s->iopl_runtime) {
            gen_helper_check_io_iopl(tcg_env, port, tcg_constant_i32(1 << ot));
        } else {
            gen_helper_check_io(tcg_env, port, tcg_constant_i32(1 << ot));
        }
    }
    if (GUEST(s)) {
        gen_update_cc_op(s);
        gen_update_eip_cur(s);
        if (s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) {
            svm_flags |= SVM_IOIO_REP_MASK;
        }
        svm_flags |= 1 << (SVM_IOIO_SIZE_SHIFT + ot);
        gen_helper_svm_check_io(tcg_env, port,
                                tcg_constant_i32(svm_flags),
                                cur_insn_len_i32(s));
    }
    return true;
#endif
}

static void gen_movs(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);
    gen_string_movl_A0_EDI(s);
    gen_op_st_v(s, ot, s->T0, s->A0);

    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

/* compute all eflags to reg */
static void gen_mov_eflags(DisasContext *s, TCGv reg)
{
    TCGv dst, src1, src2;
    TCGv_i32 cc_op;
    int live, dead;

    gen_flags_use(s);

    if (s->cc_op == CC_OP_EFLAGS) {
        tcg_gen_mov_tl(reg, cpu_cc_src);
        return;
    }

    if (s->cc_op == CC_OP_COX) {
        live = cc_op_live(s->cox_base);
        gen_helper_cc_compute_all_cox(reg,
            live & USES_CC_DST ? cpu_cc_dst : tcg_constant_tl(0),
            live & USES_CC_SRC ? cpu_cc_src : tcg_constant_tl(0),
            live & USES_CC_SRC2 ? cpu_cc_src2 : tcg_constant_tl(0),
            cpu_cc_dst2, tcg_constant_i32(s->cox_base));
        return;
    }

    dst = cpu_cc_dst;
    src1 = cpu_cc_src;
    src2 = cpu_cc_src2;

    /* Take care to not read values that are not live.  */
    live = cc_op_live(s->cc_op) & ~(USES_CC_SRCT | USES_CC_DST2);
    dead = live ^ (USES_CC_DST | USES_CC_SRC | USES_CC_SRC2);
    if (dead) {
        TCGv zero = tcg_constant_tl(0);
        if (dead & USES_CC_DST) {
            dst = zero;
        }
        if (dead & USES_CC_SRC) {
            src1 = zero;
        }
        if (dead & USES_CC_SRC2) {
            src2 = zero;
        }
    }

    if (cc_op_lazy(s->cc_op) ||
        (s->cc_op == CC_OP_DYNAMIC && tcg_lazy_incdec)) {
        gen_helper_cc_compute_all2(reg, dst, src1, src2, cpu_cc_dst2,
                                   cpu_cc_op);
        return;
    }
    if (s->cc_op != CC_OP_DYNAMIC) {
        cc_op = tcg_constant_i32(s->cc_op);
    } else {
        cc_op = cpu_cc_op;
    }
    gen_helper_cc_compute_all(reg, dst, src1, src2, cc_op);
}

/* compute all eflags to cc_src */
static void gen_compute_eflags(DisasContext *s)
{
    gen_flags_use(s);
    if (s->cc_op == CC_OP_COX) {
        gen_flush_cox(s);
        return;
    }
    gen_mov_eflags(s, cpu_cc_src);
    set_cc_op(s, CC_OP_EFLAGS);
}

/*
 * All eflags for a consumer: in cc_src, which becomes the flags state, or,
 * with cc_keep, in a temp, leaving the state as it is.
 */
static TCGv gen_eflags(DisasContext *s)
{
    TCGv t;

    gen_flags_use(s);

    if (!s->cc_keep || s->cc_op == CC_OP_EFLAGS) {
        gen_compute_eflags(s);
        return cpu_cc_src;
    }
    t = tcg_temp_new();
    gen_mov_eflags(s, t);
    return t;
}

typedef enum {
    /* imm is valid and reg2 is a constant */
    CC_PREPARE_IMM,
    /* imm is invalid */
    CC_PREPARE_REG,
    /* imm and reg2 are 0, and reg is known to be 0/1 */
    CC_PREPARE_DIRECT,
} CCPrepareRHS;

typedef struct CCPrepare {
    TCGCond cond;
    TCGv reg;
    TCGv reg2;
    target_ulong imm;
    CCPrepareRHS rhs_type;
} CCPrepare;

static CCPrepare gen_prepare_sign_nz(TCGv src, MemOp size)
{
    if (size == MO_TL) {
        return (CCPrepare) { .cond = TCG_COND_LT, .reg = src };
    } else {
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = src,
                             .imm = 1ull << ((8 << size) - 1) };
    }
}

static CCPrepare gen_prepare_val_nz(TCGv src, MemOp size, bool eqz)
{
    if (size == MO_TL) {
        return (CCPrepare) { .cond = eqz ? TCG_COND_EQ : TCG_COND_NE,
                             .reg = src };
    } else {
        return (CCPrepare) { .cond = eqz ? TCG_COND_TSTEQ : TCG_COND_TSTNE,
                             .imm = MAKE_64BIT_MASK(0, 8 << size),
                             .reg = src };
    }
}

/* compute eflags.C, trying to store it in reg if not NULL */
/* CF from the CC_OP in env, through the helper. */
static void gen_compute_c_helper(TCGv reg)
{
    if (tcg_lazy_incdec) {
        gen_helper_cc_compute_c2(reg, cpu_cc_dst, cpu_cc_src, cpu_cc_src2,
                                 cpu_cc_dst2, cpu_cc_op);
    } else {
        gen_helper_cc_compute_c(reg, cpu_cc_dst, cpu_cc_src, cpu_cc_src2,
                                cpu_cc_op);
    }
}

/*
 * CF from a dynamic CC operation, inline for the one the block was entered
 * with when it was translated (s->cc_op_guess), and through the helper for
 * any other.  Only operations whose CF is a simple function of CC_DST and
 * CC_SRC are guessed; returns false, with nothing emitted, for the others.
 */
static bool gen_compute_c_guess(DisasContext *s, TCGv reg)
{
    CCOp op = s->cc_op_guess;
    TCGLabel *slow, *done;
    TCGv t;
    MemOp size;

    switch (op) {
    case CC_OP_LOGICB ... CC_OP_LOGICQ:
    case CC_OP_POPCNT:
    case CC_OP_EFLAGS:
    case CC_OP_SARB ... CC_OP_SARQ:
    case CC_OP_ADDB ... CC_OP_ADDQ:
    case CC_OP_SUBB ... CC_OP_SUBQ:
    case CC_OP_INCB ... CC_OP_INCQ:
    case CC_OP_DECB ... CC_OP_DECQ:
    case CC_OP_SHLB ... CC_OP_SHLQ:
    case CC_OP_MULB ... CC_OP_MULQ:
    case CC_OP_SBB_SELF:
    case CC_OP_ADCX:
    case CC_OP_ADCOX:
        break;
    default:
        return false;
    }

    slow = gen_new_label();
    done = gen_new_label();
    tcg_gen_brcondi_i32(TCG_COND_NE, cpu_cc_op, op, slow);
    switch (op) {
    case CC_OP_LOGICB ... CC_OP_LOGICQ:
    case CC_OP_POPCNT:
        tcg_gen_movi_tl(reg, 0);
        break;
    case CC_OP_EFLAGS:
    case CC_OP_SARB ... CC_OP_SARQ:
        tcg_gen_andi_tl(reg, cpu_cc_src, CC_C);
        break;
    case CC_OP_ADDB ... CC_OP_ADDQ:
        /* (DATA_TYPE)CC_DST < (DATA_TYPE)CC_SRC */
        size = cc_op_size(op);
        t = tcg_temp_new();
        tcg_gen_ext_tl(reg, cpu_cc_dst, size);
        tcg_gen_ext_tl(t, cpu_cc_src, size);
        tcg_gen_setcond_tl(TCG_COND_LTU, reg, reg, t);
        break;
    case CC_OP_SUBB ... CC_OP_SUBQ:
        /* (DATA_TYPE)(CC_DST + CC_SRC) < (DATA_TYPE)CC_SRC */
        size = cc_op_size(op);
        t = tcg_temp_new();
        tcg_gen_add_tl(reg, cpu_cc_dst, cpu_cc_src);
        tcg_gen_ext_tl(reg, reg, size);
        tcg_gen_ext_tl(t, cpu_cc_src, size);
        tcg_gen_setcond_tl(TCG_COND_LTU, reg, reg, t);
        break;
    case CC_OP_INCB ... CC_OP_INCQ:
    case CC_OP_DECB ... CC_OP_DECQ:
        tcg_gen_mov_tl(reg, cpu_cc_src);
        break;
    case CC_OP_SHLB ... CC_OP_SHLQ:
        tcg_gen_extract_tl(reg, cpu_cc_src, (8 << cc_op_size(op)) - 1, 1);
        break;
    case CC_OP_MULB ... CC_OP_MULQ:
        tcg_gen_setcondi_tl(TCG_COND_NE, reg, cpu_cc_src, 0);
        break;
    case CC_OP_SBB_SELF:
        tcg_gen_andi_tl(reg, cpu_cc_dst, 1);
        break;
    default: /* CC_OP_ADCX, CC_OP_ADCOX */
        tcg_gen_mov_tl(reg, cpu_cc_dst);
        break;
    }
    tcg_gen_br(done);
    gen_set_label(slow);
    gen_compute_c_helper(reg);
    gen_set_label(done);
    return true;
}

static CCPrepare gen_prepare_eflags_c(DisasContext *s, TCGv reg)
{
    MemOp size;

    gen_flags_use(s);

    switch (s->cc_op) {
    case CC_OP_SUBB ... CC_OP_SUBQ:
        /* (DATA_TYPE)CC_SRCT < (DATA_TYPE)CC_SRC */
        size = s->cc_op - CC_OP_SUBB;
        tcg_gen_ext_tl(s->cc_srcT, s->cc_srcT, size);
        tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size);
        return (CCPrepare) { .cond = TCG_COND_LTU, .reg = s->cc_srcT,
                             .reg2 = cpu_cc_src, .rhs_type = CC_PREPARE_REG };

    case CC_OP_ADDB ... CC_OP_ADDQ:
        /* (DATA_TYPE)CC_DST < (DATA_TYPE)CC_SRC */
        size = cc_op_size(s->cc_op);
        tcg_gen_ext_tl(cpu_cc_dst, cpu_cc_dst, size);
        tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size);
        return (CCPrepare) { .cond = TCG_COND_LTU, .reg = cpu_cc_dst,
                             .reg2 = cpu_cc_src, .rhs_type = CC_PREPARE_REG };

    case CC_OP_LOGICB ... CC_OP_LOGICQ:
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_NEVER, .reg = cpu_cc_dst };

    case CC_OP_INCB ... CC_OP_INCQ:
    case CC_OP_DECB ... CC_OP_DECQ:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_src,
                             .rhs_type = CC_PREPARE_DIRECT };

    case CC_OP_SHLB ... CC_OP_SHLQ:
    case CC_OP_CCMPB ... CC_OP_CCMPQ:
        /* (CC_SRC >> (DATA_BITS - 1)) & 1 */
        size = cc_op_size(s->cc_op);
        return gen_prepare_sign_nz(cpu_cc_src, size);

    case CC_OP_MULB ... CC_OP_MULQ:
        return (CCPrepare) { .cond = TCG_COND_NE,
                             .reg = cpu_cc_src };

    case CC_OP_BMILGB ... CC_OP_BMILGQ:
        size = cc_op_size(s->cc_op);
        return gen_prepare_val_nz(cpu_cc_src, size, true);

    case CC_OP_BLSIB ... CC_OP_BLSIQ:
        size = cc_op_size(s->cc_op);
        return gen_prepare_val_nz(cpu_cc_src, size, false);

    case CC_OP_SBB_SELF:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_dst };

    case CC_OP_ADCX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_dst,
                             .rhs_type = CC_PREPARE_DIRECT };

    case CC_OP_EFLAGS:
    case CC_OP_ADOX:
    case CC_OP_SARB ... CC_OP_SARQ:
        /* CC_SRC & 1 */
        return (CCPrepare) { .cond = TCG_COND_TSTNE,
                             .reg = cpu_cc_src, .imm = CC_C };

    case CC_OP_COX:
        return (CCPrepare) { .cond = TCG_COND_TSTNE,
                             .reg = cpu_cc_dst2, .imm = 1 };

    default:
        /*
         * The need to compute only C from CC_OP_DYNAMIC is important
         * in efficiently implementing e.g. INC at the start of a TB.
         */
        gen_update_cc_op(s);
        if (!reg) {
            reg = tcg_temp_new();
        }
        if (s->cc_op != CC_OP_DYNAMIC || !gen_compute_c_guess(s, reg)) {
            gen_compute_c_helper(reg);
        }
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = reg,
                             .rhs_type = CC_PREPARE_DIRECT };
    }
}

/* compute eflags.P, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_p(DisasContext *s, TCGv reg)
{
    gen_flags_use(s);
    return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = gen_eflags(s),
                         .imm = CC_P };
}

/* compute eflags.S, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_s(DisasContext *s, TCGv reg)
{
    gen_flags_use(s);
    switch (s->cc_op) {
    case CC_OP_DYNAMIC:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = gen_eflags(s),
                             .imm = CC_S };
    case CC_OP_EFLAGS:
    case CC_OP_ADCX:
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                             .imm = CC_S };
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_NEVER, .reg = cpu_cc_dst };
    case CC_OP_CCMPB ... CC_OP_CCMPQ:
        return gen_prepare_sign_nz(cpu_cc_src2, cc_op_size(s->cc_op));
    case CC_OP_COX:
        return gen_prepare_sign_nz(cpu_cc_dst, cc_op_size(s->cox_base));
    default:
        return gen_prepare_sign_nz(cpu_cc_dst, cc_op_size(s->cc_op));
    }
}

/* compute eflags.O, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_o(DisasContext *s, TCGv reg)
{
    gen_flags_use(s);
    switch (s->cc_op) {
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_src2,
                             .rhs_type = CC_PREPARE_DIRECT };
    case CC_OP_COX:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_dst2,
                             .imm = 2 };
    case CC_OP_SBB_SELF:
    case CC_OP_LOGICB ... CC_OP_LOGICQ:
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_NEVER, .reg = cpu_cc_dst };
    case CC_OP_MULB ... CC_OP_MULQ:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_src };

    case CC_OP_CCMPB ... CC_OP_CCMPQ:
        if (!reg) {
            reg = tcg_temp_new();
        }
        /*
         * Sum the carry-out vector and the value of the bit below the MSB;
         * the XOR of the top two carry bits ends up in the sign bit.
         */
        int size = cc_op_size(s->cc_op);
        target_ulong adj = 1ull << ((8 << size) - 2);
        tcg_gen_add_tl(reg, cpu_cc_src, tcg_constant_tl(adj));
        return gen_prepare_sign_nz(reg, size);

    default:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = gen_eflags(s),
                             .imm = CC_O };

    case CC_OP_EFLAGS:
    case CC_OP_ADCX:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                             .imm = CC_O };
    }
}

/* compute eflags.Z, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_z(DisasContext *s, TCGv reg)
{
    gen_flags_use(s);
    switch (s->cc_op) {
    case CC_OP_EFLAGS:
    case CC_OP_ADCX:
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                             .imm = CC_Z };
    case CC_OP_DYNAMIC:
        gen_update_cc_op(s);
        if (!reg) {
            reg = tcg_temp_new();
        }
        gen_helper_cc_compute_nz(reg, cpu_cc_dst, cpu_cc_src, cpu_cc_op);
        return (CCPrepare) { .cond = TCG_COND_EQ, .reg = reg, .imm = 0 };
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_EQ, .reg = cpu_cc_dst };
    case CC_OP_COX:
        return gen_prepare_val_nz(cpu_cc_dst, cc_op_size(s->cox_base), true);
    default:
        {
            MemOp size = cc_op_size(s->cc_op);
            return gen_prepare_val_nz(cpu_cc_dst, size, true);
        }
    }
}

/* return how to compute jump opcode 'b'.  'reg' can be clobbered
 * if needed; it may be used for CCPrepare.reg if that will
 * provide more freedom in the translation of a subsequent setcond. */
static CCPrepare gen_prepare_cc(DisasContext *s, int b, TCGv reg)
{
    int inv, jcc_op, cond;
    MemOp size;
    CCPrepare cc;
    TCGv flags;

    gen_flags_use(s);

    inv = b & 1;
    jcc_op = (b >> 1) & 7;

    switch (s->cc_op) {
    case CC_OP_SUBB ... CC_OP_SUBQ:
        /* We optimize relational operators for the cmp/jcc case.  */
        size = cc_op_size(s->cc_op);
        switch (jcc_op) {
        case JCC_BE:
            tcg_gen_ext_tl(s->cc_srcT, s->cc_srcT, size);
            tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size);
            cc = (CCPrepare) { .cond = TCG_COND_LEU, .reg = s->cc_srcT,
                               .reg2 = cpu_cc_src, .rhs_type = CC_PREPARE_REG };
            break;
        case JCC_L:
            cond = TCG_COND_LT;
            goto fast_jcc_l;
        case JCC_LE:
            cond = TCG_COND_LE;
        fast_jcc_l:
            tcg_gen_ext_tl(s->cc_srcT, s->cc_srcT, size | MO_SIGN);
            tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size | MO_SIGN);
            cc = (CCPrepare) { .cond = cond, .reg = s->cc_srcT,
                               .reg2 = cpu_cc_src, .rhs_type = CC_PREPARE_REG };
            break;

        default:
            goto slow_jcc;
        }
        break;

    case CC_OP_SBB_SELF:
        /* checking for nonzero is usually the most efficient */
        if (jcc_op == JCC_L || jcc_op == JCC_B || jcc_op == JCC_S) {
            jcc_op = JCC_Z;
            inv = !inv;
        }
        goto slow_jcc;

    case CC_OP_CCMPB ... CC_OP_CCMPQ:
        size = cc_op_size(s->cc_op);
        switch (jcc_op) {
            CCPrepare zf;

        case JCC_L:
        case JCC_LE:
            if (!reg) {
                reg = tcg_temp_new();
            }
            /*
             * Sum the carry-out vector and the value of the bit below the MSB;
             * the XOR of the top two carry bits ends up in the sign bit.
             */
            size = s->cc_op - CC_OP_CCMPB;
            target_ulong adj = 1ull << ((8 << size) - 2);
            tcg_gen_add_tl(reg, cpu_cc_src, tcg_constant_tl(adj));
            /* Now XOR in SF too.  */
            tcg_gen_xor_tl(reg, reg, cpu_cc_src2);
            /* And possibly OR the zero flag...  */
            if (jcc_op == JCC_LE) {
                goto ccmp_or_zf;
            }
            cc = gen_prepare_sign_nz(reg, size);
            break;

        case JCC_BE:
            if (!reg) {
                reg = tcg_temp_new();
            }
            tcg_gen_mov_tl(reg, cpu_cc_src);
        ccmp_or_zf:
            /* OR ZF into CF: if CPU_CC_DST is zero, set reg to all ones.  */
            zf = gen_prepare_val_nz(cpu_cc_dst, size, true);
            if (zf.rhs_type != CC_PREPARE_REG) {
                zf.reg2 = tcg_constant_tl(zf.imm);
            }
            tcg_gen_movcond_tl(zf.cond, reg, zf.reg, zf.reg2, tcg_constant_tl(-1), reg);
            cc = gen_prepare_sign_nz(reg, size);
            break;

        default:
            goto slow_jcc;
        }
        break;

    case CC_OP_LOGICB ... CC_OP_LOGICQ:
        /* Mostly used for test+jump */
        size = s->cc_op - CC_OP_LOGICB;
        switch (jcc_op) {
        case JCC_BE:
            /* CF = 0, becomes jz/je */
            jcc_op = JCC_Z;
            goto slow_jcc;
        case JCC_L:
            /* OF = 0, becomes js/jns */
            jcc_op = JCC_S;
            goto slow_jcc;
        case JCC_LE:
            /* SF or ZF, becomes signed <= 0 */
            tcg_gen_ext_tl(cpu_cc_dst, cpu_cc_dst, size | MO_SIGN);
            cc = (CCPrepare) { .cond = TCG_COND_LE, .reg = cpu_cc_dst };
            break;
        default:
            goto slow_jcc;
        }
        break;

    default:
    slow_jcc:
        /* This actually generates good code for JC, JZ and JS.  */
        switch (jcc_op) {
        case JCC_O:
            cc = gen_prepare_eflags_o(s, reg);
            break;
        case JCC_B:
            cc = gen_prepare_eflags_c(s, reg);
            break;
        case JCC_Z:
            cc = gen_prepare_eflags_z(s, reg);
            break;
        case JCC_BE:
            cc = (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = gen_eflags(s),
                               .imm = CC_Z | CC_C };
            break;
        case JCC_S:
            cc = gen_prepare_eflags_s(s, reg);
            break;
        case JCC_P:
            cc = gen_prepare_eflags_p(s, reg);
            break;
        case JCC_L:
            flags = gen_eflags(s);
            if (!reg || reg == flags) {
                reg = tcg_temp_new();
            }
            tcg_gen_addi_tl(reg, flags, CC_O - CC_S);
            cc = (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = reg,
                               .imm = CC_O };
            break;
        default:
        case JCC_LE:
            flags = gen_eflags(s);
            if (!reg || reg == flags) {
                reg = tcg_temp_new();
            }
            tcg_gen_addi_tl(reg, flags, CC_O - CC_S);
            cc = (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = reg,
                               .imm = CC_O | CC_Z };
            break;
        }
        break;
    }

    if (cc.rhs_type != CC_PREPARE_REG) {
        cc.reg2 = tcg_constant_tl(cc.imm);
    }
    if (inv) {
        cc.cond = tcg_invert_cond(cc.cond);
    }
    return cc;
}

static void gen_neg_setcc(DisasContext *s, int b, TCGv reg)
{
    int ac = gen_nzcv_cond(s, b);
    CCPrepare cc;

    if (ac >= 0) {
        tcg_gen_nzcv_setcond(TCG_TYPE_TL, tcgv_tl_temp(reg), ac, true);
        return;
    }
    cc = gen_prepare_cc(s, b, reg);

    if (cc.rhs_type == CC_PREPARE_DIRECT) {
        if (cc.cond == TCG_COND_EQ) {
            tcg_gen_addi_tl(reg, cc.reg, -1);
        } else {
            tcg_gen_neg_tl(reg, cc.reg);
        }
        return;
    }

    tcg_gen_negsetcond_tl(cc.cond, reg, cc.reg, cc.reg2);
}

static void gen_setcc(DisasContext *s, int b, TCGv reg)
{
    int ac = gen_nzcv_cond(s, b);
    CCPrepare cc;

    if (ac >= 0) {
        tcg_gen_nzcv_setcond(TCG_TYPE_TL, tcgv_tl_temp(reg), ac, false);
        return;
    }
    cc = gen_prepare_cc(s, b, reg);

    if (cc.rhs_type == CC_PREPARE_DIRECT) {
        if (cc.cond == TCG_COND_EQ) {
            tcg_gen_xori_tl(reg, cc.reg, 1);
        } else {
            tcg_gen_mov_tl(reg, cc.reg);
        }
        return;
    }

    tcg_gen_setcond_tl(cc.cond, reg, cc.reg, cc.reg2);
}

static inline void gen_compute_eflags_c(DisasContext *s, TCGv reg)
{
    gen_setcc(s, JCC_B << 1, reg);
}

/* generate a conditional jump to label 'l1' according to jump opcode
   value 'b'. In the fast case, T0 is guaranteed not to be used. */
static inline void gen_jcc_noeob(DisasContext *s, int b, TCGLabel *l1)
{
    int ac = gen_nzcv_cond(s, b);
    CCPrepare cc;

    if (ac >= 0) {
        tcg_gen_nzcv_brcond(ac, l1);
        return;
    }
    cc = gen_prepare_cc(s, b, NULL);

    tcg_gen_brcond_tl(cc.cond, cc.reg, cc.reg2, l1);
}

/* Generate a conditional jump to label 'l1' according to jump opcode
   value 'b'. In the fast case, T0 is guaranteed not to be used.
   One or both of the branches will call gen_jmp_rel, so ensure
   cc_op is clean.  */
static inline void gen_jcc(DisasContext *s, int b, TCGLabel *l1)
{
    int ac = gen_nzcv_cond(s, b);
    CCPrepare cc;

    if (ac >= 0) {
        gen_update_cc_op_exit(s);
        tcg_gen_nzcv_brcond(ac, l1);
        return;
    }
    cc = gen_prepare_cc(s, b, NULL);

    /*
     * Note that this must be _after_ gen_prepare_cc, because it can change
     * the cc_op to CC_OP_EFLAGS (because it's CC_OP_DYNAMIC or because
     * it's cheaper to just compute the flags)!  Both ways are gen_jmp_rel,
     * which stores cc_op where it must (gen_update_cc_op_exit).
     */
    gen_update_cc_op_exit(s);
    tcg_gen_brcond_tl(cc.cond, cc.reg, cc.reg2, l1);
}

static void gen_stos(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_EDI(s);
    gen_op_st_v(s, ot, s->T0, s->A0);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

static void gen_lods(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);
    gen_op_mov_reg_v(s, ot, R_EAX, s->T0);
    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
}

static void gen_scas(DisasContext *s, MemOp ot, TCGv dshift)
{
    s->cc_srcT = tcg_temp_new();
    gen_string_movl_A0_EDI(s);
    gen_op_ld_v(s, ot, s->T1, s->A0);
    tcg_gen_mov_tl(cpu_cc_src, s->T1);
    tcg_gen_mov_tl(s->cc_srcT, s->T0);
    tcg_gen_sub_tl(cpu_cc_dst, s->T0, s->T1);
    set_cc_op(s, CC_OP_SUBB + ot);

    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

static void gen_cmps(DisasContext *s, MemOp ot, TCGv dshift)
{
    s->cc_srcT = tcg_temp_new();
    gen_string_movl_A0_EDI(s);
    gen_op_ld_v(s, ot, s->T1, s->A0);
    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);
    tcg_gen_mov_tl(cpu_cc_src, s->T1);
    tcg_gen_mov_tl(s->cc_srcT, s->T0);
    tcg_gen_sub_tl(cpu_cc_dst, s->T0, s->T1);
    set_cc_op(s, CC_OP_SUBB + ot);

    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

static void gen_bpt_io(DisasContext *s, TCGv_i32 t_port, int ot)
{
    if (s->flags & HF_IOBPT_MASK) {
#ifdef CONFIG_USER_ONLY
        /* user-mode cpu should not be in IOBPT mode */
        g_assert_not_reached();
#else
        TCGv_i32 t_size = tcg_constant_i32(1 << ot);
        TCGv t_next = eip_next_tl(s);
        gen_helper_bpt_io(tcg_env, t_port, t_size, t_next);
#endif /* CONFIG_USER_ONLY */
    }
}

static void gen_ins(DisasContext *s, MemOp ot, TCGv dshift)
{
    TCGv_i32 port = tcg_temp_new_i32();

    gen_string_movl_A0_EDI(s);
    /* Note: we must do this dummy write first to be restartable in
       case of page fault. */
    tcg_gen_movi_tl(s->T0, 0);
    gen_op_st_v(s, ot, s->T0, s->A0);
    tcg_gen_trunc_tl_i32(port, cpu_regs[R_EDX]);
    tcg_gen_andi_i32(port, port, 0xffff);
    gen_helper_in_func(ot, s->T0, port);
    gen_op_st_v(s, ot, s->T0, s->A0);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
    gen_bpt_io(s, port, ot);
}

static void gen_outs(DisasContext *s, MemOp ot, TCGv dshift)
{
    TCGv_i32 port = tcg_temp_new_i32();
    TCGv_i32 value = tcg_temp_new_i32();

    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);

    tcg_gen_trunc_tl_i32(port, cpu_regs[R_EDX]);
    tcg_gen_andi_i32(port, port, 0xffff);
    tcg_gen_trunc_tl_i32(value, s->T0);
    gen_helper_out_func(ot, port, value);
    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
    gen_bpt_io(s, port, ot);
}

#define REP_MAX 65535
/* Bytes from which x-repstr's bulk path is worth its call. */
#define REP_FAST_MIN 256

static void do_gen_rep(DisasContext *s, MemOp ot, TCGv dshift,
                       void (*fn)(DisasContext *s, MemOp ot, TCGv dshift),
                       bool is_repz_nz)
{
    TCGLabel *last = gen_new_label();
    TCGLabel *loop = gen_new_label();
    TCGLabel *done = gen_new_label();
    TCGLabel *slow = gen_new_label();
    TCGLabel *reenter = NULL;

    target_ulong cx_mask = MAKE_64BIT_MASK(0, 8 << s->aflag);
    TCGv cx_next = tcg_temp_new();

    /*
     * Check if we must translate a single iteration only.  Normally, HF_RF_MASK
     * would also limit translation blocks to one instruction, so that gen_eob
     * can reset the flag; here however RF is set throughout the repetition, so
     * we can plow through until CX/ECX/RCX is zero.
     */
    bool can_loop =
        (!(tb_cflags(s->base.tb) & (CF_USE_ICOUNT | CF_SINGLE_STEP))
	 && !(s->flags & (HF_TF_MASK | HF_INHIBIT_IRQ_MASK)));
    bool had_rf = s->flags & HF_RF_MASK;

    /*
     * Even if EFLAGS.RF was set on entry (such as if we're on the second or
     * later iteration and an exception or interrupt happened), force gen_eob()
     * not to clear the flag.  We do that ourselves after the last iteration.
     */
    s->flags &= ~HF_RF_MASK;

    /*
     * For CMPS/SCAS, the CC_OP after a memory fault could come from either
     * the previous instruction or the string instruction; but because we
     * arrange to keep CC_OP up to date all the time, just mark the whole
     * insn as CC_OP_DYNAMIC.
     *
     * It's not a problem to do this even for instructions that do not
     * modify the flags, so do it unconditionally.
     */
    gen_update_cc_op(s);
    tcg_set_insn_start_param(s->base.insn_start, 1, CC_OP_DYNAMIC);

    /* Any iteration at all?  */
    tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cpu_regs[R_ECX], cx_mask, done);

    /*
     * x-repstr: REP STOS and REP MOVS in bulk first (helper_rep_fast);
     * with something done and more to do, run the instruction again (the
     * exit request is checked on the way); with nothing done, the loop
     * below.
     */
    if (tcg_repstr && can_loop && !is_repz_nz && s->aflag >= MO_32 &&
        !s->base.plugin_enabled && (fn == gen_stos || fn == gen_movs)) {
        TCGv_i32 progress = tcg_temp_new_i32();
        int src_seg = s->override < 0 ? R_DS : s->override;
        /* Segment bases as gen_lea_v_seg_dest() adds them. */
        uint32_t desc = ot | s->aflag << 2 | (fn == gen_movs) << 4 |
                        src_seg << 5 | ADDSEG(s) << 8 |
                        (src_seg >= R_FS || ADDSEG(s)) << 9 |
                        CODE64(s) << 10 | s->mem_index << 11;

        reenter = gen_new_label();
        /* Short strings are cheaper element by element. */
        tcg_gen_brcondi_tl(TCG_COND_LTU, cpu_regs[R_ECX],
                           REP_FAST_MIN >> ot, slow);
        gen_helper_rep_fast(progress, tcg_env, tcg_constant_i32(desc));
        tcg_gen_brcondi_i32(TCG_COND_EQ, progress, 0, slow);
        tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cpu_regs[R_ECX], cx_mask, done);
        tcg_gen_br(reenter);
        gen_set_label(slow);
    }

    /*
     * From now on we operate on the value of CX/ECX/RCX that will be written
     * back, which is stored in cx_next.  There can be no carry, so we can zero
     * extend here if needed and not do any expensive deposit operations later.
     */
    tcg_gen_subi_tl(cx_next, cpu_regs[R_ECX], 1);
#ifdef TARGET_X86_64
    if (s->aflag == MO_32) {
        tcg_gen_ext32u_tl(cx_next, cx_next);
        cx_mask = ~0;
    }
#endif

    /*
     * The last iteration is handled outside the loop, so that cx_next
     * can never underflow.
     */
    if (can_loop) {
        tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cx_next, cx_mask, last);
    }

    gen_set_label(loop);
    fn(s, ot, dshift);
    tcg_gen_mov_tl(cpu_regs[R_ECX], cx_next);
    gen_update_cc_op(s);

    /* Leave if REP condition fails.  */
    if (is_repz_nz) {
        int nz = (s->prefix & PREFIX_REPNZ) ? 1 : 0;
        gen_jcc_noeob(s, (JCC_Z << 1) | (nz ^ 1), done);
        /* gen_prepare_eflags_z never changes cc_op.  */
	assert(!s->cc_op_dirty);
    }

    if (can_loop) {
        tcg_gen_subi_tl(cx_next, cx_next, 1);
        tcg_gen_brcondi_tl(TCG_COND_TSTNE, cx_next, REP_MAX, loop);
        tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cx_next, cx_mask, last);
    }

    /*
     * Traps or interrupts set RF_MASK if they happen after any iteration
     * but the last.  Set it here before giving the main loop a chance to
     * execute.  (For faults, seg_helper.c sets the flag as usual).
     */
    if (reenter) {
        gen_set_label(reenter);
    }
    if (!had_rf) {
        gen_set_eflags(s, RF_MASK);
    }

    /* Go to the main loop but reenter the same instruction.  */
    s->base.rep_reentry = true;
    gen_jmp_rel_csize(s, -cur_insn_len(s), 0);

    if (can_loop) {
        /*
         * The last iteration needs no conditional jump, even if is_repz_nz,
         * because the repeats are ending anyway.
         */
        gen_set_label(last);
        set_cc_op(s, CC_OP_DYNAMIC);
        fn(s, ot, dshift);
        tcg_gen_mov_tl(cpu_regs[R_ECX], cx_next);
        gen_update_cc_op(s);
    }

    /* CX/ECX/RCX is zero, or REPZ/REPNZ broke the repetition.  */
    gen_set_label(done);
    set_cc_op(s, CC_OP_DYNAMIC);
    if (had_rf) {
        gen_reset_eflags(s, RF_MASK);
    }
    gen_jmp_rel_csize(s, 0, 1);
}

static void do_gen_string(DisasContext *s, MemOp ot,
                          void (*fn)(DisasContext *s, MemOp ot, TCGv dshift),
                          bool is_repz_nz)
{
    TCGv dshift = tcg_temp_new();
    tcg_gen_ld32s_tl(dshift, tcg_env, offsetof(CPUX86State, df));
    tcg_gen_shli_tl(dshift, dshift, ot);

    if (s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) {
        do_gen_rep(s, ot, dshift, fn, is_repz_nz);
    } else {
        fn(s, ot, dshift);
    }
}

static void gen_repz(DisasContext *s, MemOp ot,
                     void (*fn)(DisasContext *s, MemOp ot, TCGv dshift))
{
    do_gen_string(s, ot, fn, false);
}

static void gen_repz_nz(DisasContext *s, MemOp ot,
                        void (*fn)(DisasContext *s, MemOp ot, TCGv dshift))
{
    do_gen_string(s, ot, fn, true);
}

static void gen_helper_fp_arith_ST0_FT0(int op)
{
    switch (op) {
    case 0:
        gen_helper_fadd_ST0_FT0(tcg_env);
        break;
    case 1:
        gen_helper_fmul_ST0_FT0(tcg_env);
        break;
    case 2:
        gen_helper_fcom_ST0_FT0(tcg_env);
        break;
    case 3:
        gen_helper_fcom_ST0_FT0(tcg_env);
        gen_helper_fpop(tcg_env);
        break;
    case 4:
        gen_helper_fsub_ST0_FT0(tcg_env);
        break;
    case 5:
        gen_helper_fsubr_ST0_FT0(tcg_env);
        break;
    case 6:
        gen_helper_fdiv_ST0_FT0(tcg_env);
        break;
    case 7:
        gen_helper_fdivr_ST0_FT0(tcg_env);
        break;
    }
}

/* NOTE the exception in "r" op ordering */
static void gen_helper_fp_arith_STN_ST0(int op, int opreg)
{
    TCGv_i32 tmp = tcg_constant_i32(opreg);
    switch (op) {
    case 0:
        gen_helper_fadd_STN_ST0(tcg_env, tmp);
        break;
    case 1:
        gen_helper_fmul_STN_ST0(tcg_env, tmp);
        break;
    case 4:
        gen_helper_fsubr_STN_ST0(tcg_env, tmp);
        break;
    case 5:
        gen_helper_fsub_STN_ST0(tcg_env, tmp);
        break;
    case 6:
        gen_helper_fdivr_STN_ST0(tcg_env, tmp);
        break;
    case 7:
        gen_helper_fdiv_STN_ST0(tcg_env, tmp);
        break;
    }
}

static void gen_exception(DisasContext *s, int trapno)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_raise_exception(tcg_env, tcg_constant_i32(trapno));
    s->base.is_jmp = DISAS_NORETURN;
}

/* Generate #UD for the current instruction.  The assumption here is that
   the instruction is known, but it isn't allowed in the current cpu mode.  */
static void gen_illegal_opcode(DisasContext *s)
{
    gen_exception(s, EXCP06_ILLOP);
}

/*
 * With tcg_fpcheck_runtime, CR0.MP, EM and TS (HF_MP/EM/TS) are not in
 * the TB flags, so a guest that sets TS on task switches (lazy FPU state
 * switching) runs one translation of its code in both states.  An
 * instruction that depends on them checks env->hflags instead of
 * s->flags: raise @trapno if any bit of @mask is set (or, with @all, if
 * all of them are).
 *
 * CR0 writes end the TB, so the bits hold for the whole TB.  A TB of
 * more than one insn checks them once, on entry (i386_tr_tb_start): if
 * a bit that may fault is set, it runs nothing and asks for one-insn TBs
 * (helper_cr0_fallback), which check here, at the insn, and raise the
 * exception with its state.
 */
static void gen_check_cr0_fp(DisasContext *s, uint32_t mask, bool all,
                             int trapno)
{
    TCGLabel *ok;
    TCGv_i32 t;

    if (!s->fp_runtime ||
        (all ? (s->fp_clear & mask) != 0 : (s->fp_clear & mask) == mask)) {
        return;
    }
    if (s->fp_entry_label) {
        /* With @all, TS alone sends the TB to the exact checks. */
        s->fp_entry_mask |= all ? HF_TS_MASK : mask;
        return;
    }
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    t = tcg_temp_new_i32();
    tcg_gen_ld_i32(t, tcg_env, offsetof(CPUX86State, hflags));
    tcg_gen_andi_i32(t, t, mask);
    ok = gen_new_label();
    if (all) {
        tcg_gen_brcondi_i32(TCG_COND_NE, t, mask, ok);
    } else {
        tcg_gen_brcondi_i32(TCG_COND_EQ, t, 0, ok);
    }
    gen_helper_raise_exception(tcg_env, tcg_constant_i32(trapno));
    gen_set_label(ok);
    if (!all) {
        s->fp_clear |= mask;
    }
}

/*
 * With tcg_iopl_runtime, IOPL is not in the TB flags (outside vm86 mode):
 * test CPL <= IOPL at run time, and raise #GP if not.
 */
static void gen_check_iopl(DisasContext *s)
{
    TCGLabel *ok;
    TCGv_i32 t;

    if (CPL(s) == 0) {
        return;
    }
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    t = tcg_temp_new_i32();
    tcg_gen_ld_i32(t, tcg_env, offsetof(CPUX86State, eflags));
    tcg_gen_extract_i32(t, t, IOPL_SHIFT, 2);
    ok = gen_new_label();
    tcg_gen_brcondi_i32(TCG_COND_GEU, t, CPL(s), ok);
    gen_helper_raise_exception(tcg_env, tcg_constant_i32(EXCP0D_GPF));
    gen_set_label(ok);
}

/* Generate #GP for the current instruction. */
static void gen_exception_gpf(DisasContext *s)
{
    gen_exception(s, EXCP0D_GPF);
}

/* Check for cpl == 0; if not, raise #GP and return false. */
static bool check_cpl0(DisasContext *s)
{
    if (CPL(s) == 0) {
        return true;
    }
    gen_exception_gpf(s);
    return false;
}

/* XXX: add faster immediate case */
static TCGv gen_shiftd_rm_T1(DisasContext *s, MemOp ot,
                             bool is_right, TCGv count)
{
    target_ulong mask = (ot == MO_64 ? 63 : 31);
    TCGv cc_src = tcg_temp_new();
    TCGv tmp = tcg_temp_new();
    TCGv hishift;

    switch (ot) {
    case MO_16:
        /* Note: we implement the Intel behaviour for shift count > 16.
           This means "shrdw C, B, A" shifts A:B:A >> C.  Build the B:A
           portion by constructing it as a 32-bit value.  */
        if (is_right) {
            tcg_gen_deposit_tl(tmp, s->T0, s->T1, 16, 16);
            tcg_gen_mov_tl(s->T1, s->T0);
            tcg_gen_mov_tl(s->T0, tmp);
        } else {
            tcg_gen_deposit_tl(s->T1, s->T0, s->T1, 16, 16);
        }
        /*
         * If TARGET_X86_64 defined then fall through into MO_32 case,
         * otherwise fall through default case.
         */
    case MO_32:
#ifdef TARGET_X86_64
        /* Concatenate the two 32-bit values and use a 64-bit shift.  */
        tcg_gen_subi_tl(tmp, count, 1);
        if (is_right) {
            tcg_gen_concat_tl_i64(s->T0, s->T0, s->T1);
            tcg_gen_shr_i64(cc_src, s->T0, tmp);
            tcg_gen_shr_i64(s->T0, s->T0, count);
        } else {
            tcg_gen_concat_tl_i64(s->T0, s->T1, s->T0);
            tcg_gen_shl_i64(cc_src, s->T0, tmp);
            tcg_gen_shl_i64(s->T0, s->T0, count);
            tcg_gen_shri_i64(cc_src, cc_src, 32);
            tcg_gen_shri_i64(s->T0, s->T0, 32);
        }
        break;
    case MO_64:
#endif
        hishift = tcg_temp_new();
        tcg_gen_subi_tl(tmp, count, 1);
        if (is_right) {
            tcg_gen_shr_tl(cc_src, s->T0, tmp);

            /* mask + 1 - count = mask - tmp = mask ^ tmp */
            tcg_gen_xori_tl(hishift, tmp, mask);
            tcg_gen_shr_tl(s->T0, s->T0, count);
            tcg_gen_shl_tl(s->T1, s->T1, hishift);
        } else {
            tcg_gen_shl_tl(cc_src, s->T0, tmp);

            /* mask + 1 - count = mask - tmp = mask ^ tmp */
            tcg_gen_xori_tl(hishift, tmp, mask);
            tcg_gen_shl_tl(s->T0, s->T0, count);
            tcg_gen_shr_tl(s->T1, s->T1, hishift);

            if (ot == MO_16) {
                /* Only needed if count > 16, for Intel behaviour.  */
                tcg_gen_shri_tl(tmp, s->T1, 1);
                tcg_gen_or_tl(cc_src, cc_src, tmp);
            }
        }
        tcg_gen_movcond_tl(TCG_COND_EQ, s->T1,
                           count, tcg_constant_tl(0),
                           tcg_constant_tl(0), s->T1);
        tcg_gen_or_tl(s->T0, s->T0, s->T1);
        break;

    default:
	g_assert_not_reached();
    }

    return cc_src;
}

/* Compute the address, with a minimum number of TCG ops.  */
static TCGv gen_lea_modrm_1(DisasContext *s, AddressParts a, bool is_vsib)
{
    TCGv ea = (a.base >= 0 ? cpu_regs[a.base] : NULL);

    if (a.index >= 0 && !is_vsib) {
        TCGv index = cpu_regs[a.index];

        if (ea) {
            tcg_gen_lea_tl(s->A0, ea, index, a.scale, a.disp);
            return s->A0;
        }
        if (a.scale == 0) {
            ea = index;
        } else {
            tcg_gen_shli_tl(s->A0, index, a.scale);
            ea = s->A0;
        }
    } else if (!ea) {
        if (tb_cflags(s->base.tb) & CF_PCREL && a.base == -2) {
            /* With cpu_eip ~= pc_save, the expression is pc-relative. */
            tcg_gen_addi_tl(s->A0, cpu_eip, a.disp - s->pc_save);
        } else {
            tcg_gen_movi_tl(s->A0, a.disp);
        }
        return s->A0;
    }

    if (a.disp != 0) {
        tcg_gen_addi_tl(s->A0, ea, a.disp);
        ea = s->A0;
    }

    return ea;
}

/* Used for BNDCL, BNDCU, BNDCN.  */
static void gen_bndck(DisasContext *s, X86DecodedInsn *decode,
                      TCGCond cond, TCGv_i64 bndv)
{
    TCGv ea = gen_lea_modrm_1(s, decode->mem, false);
    TCGv_i32 t32 = tcg_temp_new_i32();
    TCGv_i64 t64 = tcg_temp_new_i64();

    tcg_gen_extu_tl_i64(t64, ea);
    if (!CODE64(s)) {
        tcg_gen_ext32u_i64(t64, t64);
    }
    tcg_gen_setcond_i64(cond, t64, t64, bndv);
    tcg_gen_extrl_i64_i32(t32, t64);
    gen_helper_bndck(tcg_env, t32);
}

/* generate modrm load of memory or register. */
static void gen_ld_modrm(DisasContext *s, X86DecodedInsn *decode, MemOp ot)
{
    int modrm = s->modrm;
    int mod, rm;

    mod = (modrm >> 6) & 3;
    rm = (modrm & 7) | REX_B(s);
    if (mod == 3) {
        gen_op_mov_v_reg(s, ot, s->T0, rm);
    } else {
        gen_lea_modrm(s, decode);
        gen_op_ld_v(s, ot, s->T0, s->A0);
    }
}

/* generate modrm store of memory or register. */
static void gen_st_modrm(DisasContext *s, X86DecodedInsn *decode, MemOp ot)
{
    int modrm = s->modrm;
    int mod, rm;

    mod = (modrm >> 6) & 3;
    rm = (modrm & 7) | REX_B(s);
    if (mod == 3) {
        gen_op_mov_reg_v(s, ot, rm, s->T0);
    } else {
        gen_lea_modrm(s, decode);
        gen_op_st_v(s, ot, s->T0, s->A0);
    }
}

static void gen_conditional_jump_labels(DisasContext *s, target_long diff,
                                        TCGLabel *not_taken, TCGLabel *taken)
{
    if (not_taken) {
        gen_set_label(not_taken);
    }
    gen_jmp_rel_csize(s, 0, 1);

    gen_set_label(taken);
    gen_jmp_rel(s, s->dflag, diff, 0);
}

static void gen_cmovcc(DisasContext *s, int b, TCGv dest, TCGv src)
{
    int ac = gen_nzcv_cond(s, b);
    CCPrepare cc;

    if (ac >= 0) {
        tcg_gen_nzcv_movcond(TCG_TYPE_TL, tcgv_tl_temp(dest), ac,
                             tcgv_tl_temp(src), tcgv_tl_temp(dest));
        return;
    }
    cc = gen_prepare_cc(s, b, NULL);

    tcg_gen_movcond_tl(cc.cond, dest, cc.reg, cc.reg2, src, dest);
}

static void gen_op_movl_seg_real(DisasContext *s, X86Seg seg_reg, TCGv seg)
{
    TCGv selector = tcg_temp_new();
    tcg_gen_ext16u_tl(selector, seg);
    tcg_gen_st32_tl(selector, tcg_env,
                    offsetof(CPUX86State,segs[seg_reg].selector));
    tcg_gen_shli_tl(cpu_seg_base[seg_reg], selector, 4);
}

/* move SRC to seg_reg and compute if the CPU state may change. Never
   call this function with seg_reg == R_CS */
static void gen_movl_seg(DisasContext *s, X86Seg seg_reg, TCGv src, bool inhibit_irq)
{
    if (PE(s) && !VM86(s)) {
        TCGv_i32 sel = tcg_temp_new_i32();

        tcg_gen_trunc_tl_i32(sel, src);
        gen_helper_load_seg(tcg_env, tcg_constant_i32(seg_reg), sel);

        /*
         * For moves to SS, the SS32 flag may change. For CODE32 only, changes
         * to SS, DS and ES may change the ADDSEG flags.
         */
        if (seg_reg == R_SS || (CODE32(s) && seg_reg < R_FS)) {
            s->base.is_jmp = DISAS_EOB_NEXT;
        }
    } else {
        gen_op_movl_seg_real(s, seg_reg, src);
    }

    /*
     * For MOV or POP to SS (but not LSS) translation must always
     * stop as a special handling must be done to disable hardware
     * interrupts for the next instruction.
     *
     * This is the last instruction, so it's okay to overwrite
     * HF_TF_MASK; the next TB will start with the flag set.
     *
     * DISAS_EOB_INHIBIT_IRQ is a superset of DISAS_EOB_NEXT which
     * might have been set above.
     */
    if (inhibit_irq) {
        s->base.is_jmp = DISAS_EOB_INHIBIT_IRQ;
        s->flags &= ~HF_TF_MASK;
    }
}

static void gen_far_call(DisasContext *s)
{
    TCGv_i32 new_cs = tcg_temp_new_i32();
    tcg_gen_trunc_tl_i32(new_cs, s->T1);
    if (PE(s) && !VM86(s)) {
        gen_helper_lcall_protected(tcg_env, new_cs, s->T0,
                                   tcg_constant_i32(s->dflag - 1),
                                   eip_next_tl(s));
    } else {
        TCGv_i32 new_eip = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(new_eip, s->T0);
        gen_helper_lcall_real(tcg_env, new_cs, new_eip,
                              tcg_constant_i32(s->dflag - 1),
                              eip_next_i32(s));
    }
    s->base.is_jmp = DISAS_JUMP_FAR;
}

static void gen_far_jmp(DisasContext *s)
{
    if (PE(s) && !VM86(s)) {
        TCGv_i32 new_cs = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(new_cs, s->T1);
        gen_helper_ljmp_protected(tcg_env, new_cs, s->T0,
                                  eip_next_tl(s));
    } else {
        gen_op_movl_seg_real(s, R_CS, s->T1);
        gen_op_jmp_v(s, s->T0);
    }
    s->base.is_jmp = DISAS_JUMP_FAR;
}

static void gen_svm_check_intercept(DisasContext *s, uint32_t type)
{
    /* no SVM activated; fast case */
    if (likely(!GUEST(s))) {
        return;
    }
    gen_helper_svm_check_intercept(tcg_env, tcg_constant_i32(type));
}

static inline void gen_stack_update(DisasContext *s, int addend)
{
    gen_op_add_reg_im(s, mo_stacksize(s), R_ESP, addend);
}

static void gen_lea_ss_ofs(DisasContext *s, TCGv dest, TCGv src, target_ulong offset)
{
    if (offset) {
        tcg_gen_addi_tl(dest, src, offset);
        src = dest;
    }
    gen_lea_v_seg_dest(s, mo_stacksize(s), dest, src, R_SS, -1);
}

/*
 * Implicit stack accesses (push, pop, call, ret, enter, leave) are to this
 * thread's stack whatever the insn's other operand is (x-tso-stack).
 */
static bool gen_stack_private(bool private)
{
    bool old = tcg_ctx->ldst_private;

    tcg_ctx->ldst_private = private;
    return old;
}

/* Generate a push. It depends on ss32, addseg and dflag.  */
static void gen_push_v(DisasContext *s, TCGv val)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);
    MemOp a_ot = mo_stacksize(s);
    int size = 1 << d_ot;
    TCGv new_esp;
    bool old;

    if (tcg_lean && a_ot == MO_64) {
        /*
         * The address apart from the new stack pointer, which is updated
         * after the store: an access at rsp - size can take the offset in
         * the host's addressing mode.
         */
        TCGv addr = tcg_temp_new();

        gen_lea_ss_ofs(s, addr, cpu_regs[R_ESP], -size);
        old = gen_stack_private(true);
        gen_op_st_v(s, d_ot, val, addr);
        gen_stack_private(old);
        tcg_gen_subi_tl(cpu_regs[R_ESP], cpu_regs[R_ESP], size);
        return;
    }

    new_esp = tcg_temp_new();
    tcg_gen_subi_tl(new_esp, cpu_regs[R_ESP], size);

    /* Now reduce the value to the address size and apply SS base.  */
    gen_lea_ss_ofs(s, s->A0, new_esp, 0);
    old = gen_stack_private(true);
    gen_op_st_v(s, d_ot, val, s->A0);
    gen_stack_private(old);
    gen_op_mov_reg_v(s, a_ot, R_ESP, new_esp);
}

/* two step pop is necessary for precise exceptions */
static MemOp gen_pop_T0(DisasContext *s)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);
    bool old;

    gen_lea_ss_ofs(s, s->T0, cpu_regs[R_ESP], 0);
    old = gen_stack_private(true);
    gen_op_ld_v(s, d_ot, s->T0, s->T0);
    gen_stack_private(old);

    return d_ot;
}

static inline void gen_pop_update(DisasContext *s, MemOp ot)
{
    gen_stack_update(s, 1 << ot);
}

static void gen_pusha(DisasContext *s)
{
    MemOp d_ot = s->dflag;
    int size = 1 << d_ot;
    bool old = gen_stack_private(true);
    int i;

    for (i = 0; i < 8; i++) {
        gen_lea_ss_ofs(s, s->A0, cpu_regs[R_ESP], (i - 8) * size);
        gen_op_st_v(s, d_ot, cpu_regs[7 - i], s->A0);
    }
    gen_stack_private(old);

    gen_stack_update(s, -8 * size);
}

static void gen_popa(DisasContext *s)
{
    MemOp d_ot = s->dflag;
    int size = 1 << d_ot;
    bool old = gen_stack_private(true);
    int i;

    for (i = 0; i < 8; i++) {
        /* ESP is not reloaded */
        if (7 - i == R_ESP) {
            continue;
        }
        gen_lea_ss_ofs(s, s->A0, cpu_regs[R_ESP], i * size);
        gen_op_ld_v(s, d_ot, s->T0, s->A0);
        gen_op_mov_reg_v(s, d_ot, 7 - i, s->T0);
    }
    gen_stack_private(old);

    gen_stack_update(s, 8 * size);
}

static void gen_enter(DisasContext *s, int esp_addend, int level)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);
    MemOp a_ot = mo_stacksize(s);
    int size = 1 << d_ot;
    bool old = gen_stack_private(true);

    /* Push BP; compute FrameTemp into T1.  */
    tcg_gen_subi_tl(s->T1, cpu_regs[R_ESP], size);
    gen_lea_ss_ofs(s, s->A0, s->T1, 0);
    gen_op_st_v(s, d_ot, cpu_regs[R_EBP], s->A0);

    level &= 31;
    if (level != 0) {
        int i;
        if (level > 1) {
            TCGv fp = tcg_temp_new();

            /* Copy level-1 pointers from the previous frame.  */
            for (i = 1; i < level; ++i) {
                gen_lea_ss_ofs(s, s->A0, cpu_regs[R_EBP], -size * i);
                gen_op_ld_v(s, d_ot, fp, s->A0);

                gen_lea_ss_ofs(s, s->A0, s->T1, -size * i);
                gen_op_st_v(s, d_ot, fp, s->A0);
            }
        }

        /* Push the current FrameTemp as the last level.  */
        gen_lea_ss_ofs(s, s->A0, s->T1, -size * level);
        gen_op_st_v(s, d_ot, s->T1, s->A0);
    }

    gen_stack_private(old);

    /* Copy the FrameTemp value to EBP.  */
    gen_op_mov_reg_v(s, d_ot, R_EBP, s->T1);

    /* Compute the final value of ESP.  */
    tcg_gen_subi_tl(s->T1, s->T1, esp_addend + size * level);
    gen_op_mov_reg_v(s, a_ot, R_ESP, s->T1);
}

/* an interrupt is different from an exception because of the
   privilege checks */
static void gen_interrupt(DisasContext *s, uint8_t intno)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_raise_interrupt(tcg_env, tcg_constant_i32(intno),
                               cur_insn_len_i32(s));
    s->base.is_jmp = DISAS_NORETURN;
}

/* Clear BND registers during legacy branches.  */
static void gen_bnd_jmp(DisasContext *s)
{
    /* Clear the registers only if BND prefix is missing, MPX is enabled,
       and if the BNDREGs are known to be in use (non-zero) already.
       The helper itself will check BNDPRESERVE at runtime.  */
    if ((s->prefix & PREFIX_REPNZ) == 0
        && (s->flags & HF_MPX_EN_MASK) != 0
        && (s->flags & HF_MPX_IU_MASK) != 0) {
        gen_helper_bnd_jmp(tcg_env);
    }
}

/* tcg_exit_irq_only, outside icount (which counts every exit). */
static bool exit_irq_only(DisasContext *s)
{
    return tcg_exit_irq_only && !(tb_cflags(s->base.tb) & CF_USE_ICOUNT);
}

/*
 * Leave generated code if the vCPU has an interrupt request (one that IF
 * or the TPR held back may now be taken); otherwise fall through.  With
 * @eip_next, cpu_eip is set to the next instruction on the way out only.
 */
static void gen_exit_if_irq_pending(DisasContext *s, bool eip_next)
{
    TCGLabel *cont = gen_new_label();
    TCGv_i32 t = tcg_temp_new_i32();

    gen_update_cc_op(s);
    tcg_gen_ld_i32(t, tcg_env,
                   offsetof(CPUState, interrupt_request) - sizeof(CPUState));
    tcg_gen_brcondi_i32(TCG_COND_EQ, t, 0, cont);
    if (eip_next) {
        if (tb_cflags(s->base.tb) & CF_PCREL) {
            tcg_gen_addi_tl(cpu_eip, cpu_eip, s->pc - s->pc_save);
        } else if (CODE64(s)) {
            tcg_gen_movi_tl(cpu_eip, s->pc);
        } else {
            tcg_gen_movi_tl(cpu_eip, (uint32_t)(s->pc - s->cs_base));
        }
    }
    tcg_gen_exit_tb(NULL, 0);
    gen_set_label(cont);
}

/*
 * tcg_retstack_env: the return stack's entries carry an id of the TB's
 * flags as their tag, so that a landing is entered only by a RET in the
 * state its CALL was translated in.  0: no id left.
 */
#define RS_FLAGS_IDS (TCG_RETSTACK_TAGS - 1)

static int rs_flags_id(uint32_t flags)
{
    static uint32_t tab[RS_FLAGS_IDS + 1];
    static int used;
    static GMutex lock;
    int n = qatomic_load_acquire(&used), id = 0;

    for (int i = 1; i <= n; i++) {
        if (tab[i] == flags) {
            return i;
        }
    }
    g_mutex_lock(&lock);
    for (int i = 1; i <= used; i++) {
        if (tab[i] == flags) {
            id = i;
            break;
        }
    }
    if (!id && used < RS_FLAGS_IDS) {
        id = used + 1;
        tab[id] = flags;
        qatomic_store_release(&used, id);
    }
    g_mutex_unlock(&lock);
    return id;
}

/*
 * Whether a near CALL or RET at the end of the TB uses the return stack:
 * under the same conditions as the inline lookup of the next TB.  With
 * tcg_retstack_env (system mode), in code whose EIP is its pc.
 */
static bool use_retstack(DisasContext *s)
{
    if (tcg_retstack_reg >= 0) {
        if (tb_cflags(s->base.tb) & CF_PCREL) {
            return false;
        }
    } else if (!tcg_retstack_env ||
               !(CODE64(s) || (CODE32(s) && s->cs_base == 0)) ||
               s->dflag == MO_16 || !rs_flags_id(s->flags)) {
        return false;
    }
    return s->jmp_opt &&
           !(tb_cflags(s->base.tb) & CF_NO_GOTO_PTR) &&
           s->flags == s->base.tb->flags &&
           !(s->flags & (HF_RF_MASK | HF_MPX_IU_MASK)) &&
           translator_use_inline_lookup(&s->base);
}

/* The return stack's tag for the TB's state (tcg_gen_push_ret). */
static unsigned rs_tag(DisasContext *s)
{
    return tcg_retstack_env ? rs_flags_id(s->flags) : 0;
}

/*
 * At a near CALL: with tcg_retstack_env, the key of the return address
 * the CALL pushes, before the jump moves EIP on.
 */
static void rs_call_key(DisasContext *s)
{
    if (tcg_retstack_env && (tb_cflags(s->base.tb) & CF_PCREL)) {
        TCGv_i64 pc = tcg_temp_new_i64();

        if (CODE64(s)) {
            tcg_gen_extu_tl_i64(pc, eip_next_tl(s));
        } else {
            TCGv t = tcg_temp_new();

            tcg_gen_ext32u_tl(t, eip_next_tl(s));
            tcg_gen_extu_tl_i64(pc, t);
        }
        s->rs_key = pc;
    }
}

/* The key the CALL that ends the TB pushes. */
static TCGv_i64 rs_push_key(DisasContext *s)
{
    if (tcg_retstack_env) {
        assert(s->rs_key);
        return s->rs_key;
    }
    return tcg_constant_i64(s->rs_next);
}

/* The pc of the return address of the CALL that ends the TB. */
static target_ulong rs_next_pc(DisasContext *s)
{
    return CODE64(s) ? s->rs_next : (uint32_t)(s->rs_next + s->cs_base);
}

/*
 * The return landing, where the host returns to after the guest RET to
 * the CALL's return address: chain to it through goto_tb @slot, or look
 * it up if @slot is negative.
 */
static void gen_ret_landing(DisasContext *s, TCGLabel *land, int slot)
{
    bool pcrel = tb_cflags(s->base.tb) & CF_PCREL;

    gen_set_label(land);
    if (slot >= 0) {
        /* With CF_PCREL, EIP is the address the RET returned to. */
        tcg_gen_goto_tb(slot);
        if (!pcrel) {
            tcg_gen_movi_tl(cpu_eip, s->rs_next);
        }
        tcg_gen_exit_tb(s->base.tb, slot);
    } else if (pcrel) {
        TCGv_i64 pc = tcg_temp_new_i64();

        if (CODE64(s)) {
            tcg_gen_extu_tl_i64(pc, cpu_eip);
        } else {
            TCGv t = tcg_temp_new();

            tcg_gen_ext32u_tl(t, cpu_eip);
            tcg_gen_extu_tl_i64(pc, t);
        }
        translator_lookup_and_goto_ptr(&s->base, pc, s->cs_base, s->flags,
                                       false);
    } else {
        /* No goto_tb slot for it: look it up. */
        tcg_gen_movi_tl(cpu_eip, s->rs_next);
        translator_lookup_and_goto_ptr(&s->base,
                                       tcg_constant_i64(rs_next_pc(s)),
                                       s->cs_base, s->flags, false);
    }
}

/* A goto_tb slot for the return landing other than @used, or -1. */
static int ret_landing_slot(DisasContext *s, int used)
{
    int slot = used < 0 ? 0 : used ^ 1;

    if (s->rs_land_unlinked) {
        return -1;
    }
    if (!translator_use_goto_tb(&s->base, rs_next_pc(s)) ||
        !translator_goto_tb_slot(&s->base, &slot)) {
        return -1;
    }
    return slot;
}

/*
 * Look up the next TB after a near jump.  The CPU state is then the one
 * this TB was translated for: an insn that changes the hflags or CS ends
 * the TB by returning to the main loop, or updates s->flags.  The
 * exceptions are RF, which gen_eob clears, and BND JMP, which may clear
 * HF_MPX_IU; with those, and after a far jump, use the helper.
 */
static void gen_lookup_and_goto_ptr(DisasContext *s, int mode)
{
    TCGv_i64 pc;

    if (mode != DISAS_JUMP ||
        s->flags != s->base.tb->flags ||
        (s->flags & (HF_RF_MASK | HF_MPX_IU_MASK)) ||
        !translator_use_inline_lookup(&s->base)) {
        tcg_gen_lookup_and_goto_ptr();
        return;
    }

    /* As x86_get_tb_cpu_state computes the pc. */
    pc = tcg_temp_new_i64();
    if (CODE64(s)) {
        tcg_gen_extu_tl_i64(pc, cpu_eip);
    } else {
        TCGv t = tcg_temp_new();

        tcg_gen_addi_tl(t, cpu_eip, s->cs_base);
        tcg_gen_ext32u_tl(t, t);
        tcg_gen_extu_tl_i64(pc, t);
    }
    translator_lookup_and_goto_ptr(&s->base, pc, s->cs_base, s->flags,
                                   s->jmp_direct);
}

/*
 * Generate an end of block, including common tasks such as generating
 * single step traps, resetting the RF flag, and handling the interrupt
 * shadow.
 */
static void
gen_eob(DisasContext *s, int mode)
{
    bool inhibit_reset, req_done = false;
    TCGLabel *req = NULL, *land = NULL;

    gen_update_cc_op(s);

    /* If several instructions disable interrupts, only the first does it.  */
    inhibit_reset = false;
    if (s->flags & HF_INHIBIT_IRQ_MASK) {
        gen_reset_hflag(s, HF_INHIBIT_IRQ_MASK);
        inhibit_reset = true;
    } else if (mode == DISAS_EOB_INHIBIT_IRQ) {
        gen_set_hflag(s, HF_INHIBIT_IRQ_MASK);
    }

    if (s->flags & HF_RF_MASK) {
        gen_reset_eflags(s, RF_MASK);
    }
    if (mode == DISAS_EOB_RECHECK_TF) {
        gen_helper_rechecking_single_step(tcg_env);
        tcg_gen_exit_tb(NULL, 0);
    } else if (s->flags & HF_TF_MASK) {
        gen_helper_single_step(tcg_env);
    } else if ((mode == DISAS_JUMP || mode == DISAS_JUMP_FAR) &&
               /* give irqs a chance to happen */
               !inhibit_reset) {
        if (mode == DISAS_JUMP && s->rs_ret && use_retstack(s)) {
            TCGv_i64 key = tcg_temp_new_i64();

            tcg_gen_extu_tl_i64(key, cpu_eip);
            if (tb_cflags(s->base.tb) & CF_PCREL) {
                /* The exit check first: a hit leaves the TB. */
                req = translator_edge_check(&s->base, s->base.pc_first);
                req_done = true;
                tcg_gen_ret_tb(key, rs_tag(s));
            } else {
                /*
                 * A hit returns to the code after the CALL, which sets
                 * EIP from constants wherever it is needed: store it on
                 * the miss path only.
                 */
                tcg_gen_discard_tl(cpu_eip);
                tcg_gen_ret_tb(key, 0);
                tcg_gen_trunc_i64_tl(cpu_eip, key);
            }
        } else if (mode == DISAS_JUMP && s->rs_call && use_retstack(s)) {
            /* The lookup leaves by a host call; land comes after it. */
            land = gen_new_label();
            tcg_gen_push_ret(rs_push_key(s), gen_new_label(), land,
                             rs_tag(s));
        }
        if (!req_done) {
            req = translator_edge_check(&s->base, s->base.pc_first);
        }
        gen_lookup_and_goto_ptr(s, mode);
        tcg_gen_push_ret_done();
    } else if (inhibit_reset && exit_irq_only(s) &&
               (mode == DISAS_EOB_NEXT || mode == DISAS_EOB_INHIBIT_IRQ ||
                mode == DISAS_JUMP || mode == DISAS_JUMP_FAR)) {
        /* The shadow is over: leave only if an interrupt may be taken. */
        gen_exit_if_irq_pending(s, false);
        req = translator_edge_check(&s->base, s->base.pc_first);
        tcg_gen_lookup_and_goto_ptr();
    } else if (mode == DISAS_EOB_INHIBIT_IRQ && exit_irq_only(s)) {
        /*
         * No interrupt is taken in the shadow (x86_cpu_interrupts_enabled
         * checks HF_INHIBIT_IRQ): chain to its block.
         */
        req = translator_edge_check(&s->base, s->base.pc_first);
        tcg_gen_lookup_and_goto_ptr();
    } else {
        tcg_gen_exit_tb(NULL, 0);
    }
    if (req) {
        gen_set_label(req);
        if (land) {
            /* Pushed, but leaving before the call. */
            tcg_gen_ret_cancel();
        }
        tcg_gen_exit_tb(NULL, 0);
    }
    if (land) {
        gen_ret_landing(s, land, ret_landing_slot(s, -1));
    }
    s->rs_call = s->rs_ret = false;
    s->rs_land_unlinked = false;

    s->base.is_jmp = DISAS_NORETURN;
}

/*
 * The CC operation a jump within a multi-block region leaves for the
 * block it enters (translator_region_target): a static one whose CF is
 * computed inline, or -1.  With ADC and SBB, whose CF needs the helper, a
 * dynamic entry state lets INC and DEC defer CF instead (x-lazyinc).
 */
static int region_entry_cc_op(DisasContext *s)
{
    switch (s->cc_op) {
    case CC_OP_DYNAMIC:
    case CC_OP_ADCB ... CC_OP_ADCQ:
    case CC_OP_SBBB ... CC_OP_SBBQ:
    case CC_OP_COX:
        return -1;
    default:
        return cc_op_lazy(s->cc_op) ? -1 : s->cc_op;
    }
}

/*
 * tcg_ccentry: whether a goto_tb exit with the current flags state may be
 * keyed: linked only to a TB translated for this state, which the exit then
 * stores on its unlinked path alone.  User mode; not with plugins (a TB
 * callback before the first insn would see env's stale state), CF_PCREL,
 * or x-flags=dead's goto_tb_dead slots.
 */
static bool ccentry_keyable(DisasContext *s)
{
#ifdef CONFIG_USER_ONLY
    return tcg_ccentry && s->jmp_opt && !s->base.plugin_enabled &&
           !(tb_cflags(s->base.tb) & CF_PCREL) && !use_flags_dead(s) &&
           region_entry_cc_op(s) >= 0;
#else
    return false;
#endif
}

/*
 * Before a direct jump's gen_jmp_rel: the state's normalization, and its
 * store only if the jump can't be keyed; gen_jmp_rel stores it on every
 * path that needs it.  A unit's or region's branches store it first: a
 * branch between its blocks is a two-op stub (region_stub_pass), which a
 * store on the taken side would keep in place.
 */
static void gen_update_cc_op_exit(DisasContext *s)
{
    if (ccentry_keyable(s) && !s->base.region) {
        gen_vexzero_flush(s);
    } else {
        gen_update_cc_op(s);
    }
}

static void gen_jmp_rel_1(DisasContext *s, MemOp ot, target_long diff,
                          int tb_num);

/*
 * Jump to eip+diff, truncating the result to OT.  A store of cc_op it
 * emits is on that jump's path alone: what follows (a Jcc's other way, a
 * miss path) still has it to store.
 */
static void gen_jmp_rel(DisasContext *s, MemOp ot, target_long diff,
                        int tb_num)
{
    bool dirty = s->cc_op_dirty;

    gen_jmp_rel_1(s, ot, diff, tb_num);
    s->cc_op_dirty = dirty;
}

static void gen_jmp_rel_1(DisasContext *s, MemOp ot, target_long diff,
                          int tb_num)
{
    bool use_goto_tb = s->jmp_opt;
    target_ulong mask = -1;
    target_ulong new_pc = s->pc + diff;
    target_ulong new_eip = new_pc - s->cs_base;
    /* gen_update_cc_op_exit left cc_op unstored for a keyed slot. */
    unsigned key = ccentry_keyable(s) ? region_entry_cc_op(s) + 1 : 0;

    assert(!s->cc_op_dirty || key);

    /* In 64-bit mode, operand size is fixed at 64 bits. */
    if (!CODE64(s)) {
        if (ot == MO_16) {
            mask = 0xffff;
            if (tb_cflags(s->base.tb) & CF_PCREL && CODE32(s)) {
                use_goto_tb = false;
            }
        } else {
            mask = 0xffffffff;
        }
    }
    new_eip &= mask;

    if (tb_cflags(s->base.tb) & CF_PCREL) {
        tcg_gen_addi_tl(cpu_eip, cpu_eip, new_pc - s->pc_save);
        /*
         * If we can prove the branch does not leave the page and we have
         * no extra masking to apply (data16 branch in code32, see above),
         * then we have also proven that the addition does not wrap.
         */
        if (!use_goto_tb || !translator_is_same_page(&s->base, new_pc)) {
            tcg_gen_andi_tl(cpu_eip, cpu_eip, mask);
            use_goto_tb = false;
        }
    } else if (!CODE64(s)) {
        new_pc = (uint32_t)(new_eip + s->cs_base);
    }

    /*
     * Native code (x-ecinline): left for from the TB, with no return
     * stack entry for a CALL, whose return comes back through the module
     * (an import's x64 view jumps straight to its native function).
     */
    if (s->jmp_opt && translator_use_foreign_call(&s->base, new_pc)) {
        gen_update_cc_op(s);
        s->rs_call = false;
        if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
            tcg_gen_movi_tl(cpu_eip, new_eip);
        }
        translator_gen_foreign_call(&s->base);
        s->base.is_jmp = DISAS_NORETURN;
        return;
    }

    /*
     * A CALL with the return stack: push the return, then leave through
     * a goto_tb slot that calls, so the host predicts the return to the
     * landing that follows.  Never a branch within the TB: each CALL
     * pushes once.  Through the lookup, gen_eob does the same.
     */
    if (s->rs_call && use_retstack(s) && use_goto_tb &&
        translator_use_goto_tb(&s->base, new_pc) &&
        translator_goto_tb_slot(&s->base, &tb_num)) {
        TCGLabel *land = gen_new_label();
        TCGLabel *reset = gen_new_label();
        TCGLabel *req;

        gen_update_cc_op(s);
        s->rs_call = false;
        tcg_gen_push_ret(rs_push_key(s), land, NULL, rs_tag(s));
        req = translator_edge_check(&s->base, new_pc);
        tcg_gen_call_tb(tb_num, reset);
        gen_ret_landing(s, land, ret_landing_slot(s, tb_num));
        gen_set_label(reset);
        if (req) {
            gen_set_label(req);
        }
        /* Pushed, but leaving before the call. */
        tcg_gen_ret_cancel();
        if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
            tcg_gen_movi_tl(cpu_eip, new_eip);
        }
        tcg_gen_exit_tb(s->base.tb, tb_num);
        s->base.is_jmp = DISAS_NORETURN;
        return;
    }
    if (s->rs_call && use_retstack(s)) {
        /* gen_eob pushes the return and calls through the lookup. */
        if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
            tcg_gen_movi_tl(cpu_eip, new_eip);
        }
        s->jmp_direct = true;
        gen_eob(s, DISAS_JUMP);
        return;
    }

    if (s->jmp_opt) {
        bool backward;
        TCGLabel *l = translator_region_target(&s->base, new_pc, &backward,
                                               region_entry_cc_op(s));

        if (l) {
            /*
             * Within a multi-block region: branch to the destination's
             * block; a backward branch checks the exit request first and
             * leaves the TB through the code below if one is pending.
             * Region blocks take cc_op from env.
             */
            TCGLabel *exit = backward ? gen_new_label() : NULL;

            gen_update_cc_op(s);
            if (exit) {
                translator_exit_check(&s->base, exit);
            }
            tcg_gen_br(l);
            s->base.is_jmp = DISAS_NORETURN;
            if (!exit) {
                return;
            }
            gen_set_label(exit);
        }
    }

    /* A loop back to the TB's start finds cc_op in env (not keyed TBs'). */
    if (s->base.loop_label && !tb_entry_key(s->base.tb) &&
        new_pc == s->base.pc_first) {
        gen_update_cc_op(s);
    }
    /*
     * A keyed TB loops back to its start only with its entry state, which
     * its first insn assumes; with another, it chains to the TB keyed so.
     */
    if (use_goto_tb && translator_use_goto_tb(&s->base, new_pc)
        && (!tb_entry_key(s->base.tb) ||
            (unsigned)region_entry_cc_op(s) + 1 == tb_entry_key(s->base.tb))
        && translator_loop_back(&s->base, new_pc)) {
        /*
         * A loop within the TB (tcg_region): the exit path takes the pc
         * from the TB, or, with CF_PCREL, from cpu_eip, already updated.
         */
        s->base.is_jmp = DISAS_NORETURN;
    } else if (use_goto_tb && translator_use_goto_tb(&s->base, new_pc)
               && translator_goto_tb_slot(&s->base, &tb_num)) {
        /* jump to same page: we can use a direct jump */
        TCGLabel *req = translator_edge_check(&s->base, new_pc);
        int dslot = s->base.region ? 4 : tb_num + 4;
        bool dead = false;

        /*
         * x-flags=dead: first a jump that the main loop links only to a
         * TB that overwrites the condition codes, before they are stored;
         * in TBs with slots to spare, not in a checked trace's (whose
         * slots go to its side exits).
         */
        if (use_flags_dead(s) &&
            (s->base.region ? translator_goto_tb_slot(&s->base, &dslot)
             : translator_goto_tb_numbered(&s->base) &&
               dslot <= TB_EXIT_IDXMAX)) {
            tcg_gen_goto_tb_dead(dslot, tb_num);
            dead = true;
        }
        /*
         * tcg_ccentry: a keyed slot links only to a TB translated for this
         * flags state; cc_op is stored on the unlinked path and the exit
         * request's, which share it.
         */
        if (key && tb_num < ARRAY_SIZE(tcg_ctx->slot_key)) {
            tcg_ctx->slot_key[tb_num] = key;
        } else {
            key = 0;
            gen_update_cc_op(s);
        }
        tcg_gen_goto_tb(tb_num);
        if (req && !dead) {
            gen_set_label(req);
            req = NULL;
        }
        if (key) {
            gen_update_cc_op(s);
        }
        if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
            tcg_gen_movi_tl(cpu_eip, new_eip);
        }
        tcg_gen_exit_tb(s->base.tb, tb_num);
        if (req) {
            /*
             * With goto_tb_dead, the exit request's own exit, reached only
             * from its check, so that the condition codes are stored on
             * its path alone.
             */
            gen_set_label(req);
            if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
                tcg_gen_movi_tl(cpu_eip, new_eip);
            }
            tcg_gen_exit_tb(s->base.tb, tb_num);
        }
        s->base.is_jmp = DISAS_NORETURN;
    } else {
        gen_update_cc_op(s);
        if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
            tcg_gen_movi_tl(cpu_eip, new_eip);
        }
        if (s->jmp_opt) {
            s->jmp_direct = true;
            gen_eob(s, DISAS_JUMP);   /* jump to another page */
        } else {
            gen_eob(s, DISAS_EOB_ONLY);  /* exit to main loop */
        }
    }
}

/*
 * The destination of gen_jmp_rel(s, ot, diff, ...) as a linear pc, like
 * pc_first (cs_base included: not an eip); false where it isn't known at
 * translation, which with CF_PCREL is so for a 16-bit jump in 32-bit code
 * (masked at run time) and for a jump off the page.
 */
static bool jmp_rel_dest(DisasContext *s, MemOp ot, int diff,
                         target_ulong *dest)
{
    target_ulong mask = -1;
    target_ulong new_pc = s->pc + diff;
    target_ulong new_eip = new_pc - s->cs_base;

    if (!CODE64(s)) {
        if (ot == MO_16) {
            mask = 0xffff;
            if (tb_cflags(s->base.tb) & CF_PCREL && CODE32(s)) {
                return false;
            }
        } else {
            mask = 0xffffffff;
        }
    }
    new_eip &= mask;
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        if (!translator_is_same_page(&s->base, new_pc)) {
            return false;
        }
    } else if (!CODE64(s)) {
        new_pc = (uint32_t)(new_eip + s->cs_base);
    }
    *dest = new_pc;
    return true;
}

/*
 * Whether gen_jmp_rel(s, ot, diff, ...) would branch back within the TB
 * (tcg_region, or an earlier block of a multi-block region), from the same
 * conditions it uses.
 */
static bool gen_jmp_rel_loops(DisasContext *s, MemOp ot, int diff)
{
    target_ulong new_pc;

    if (!s->jmp_opt || !s->base.loop_label ||
        !jmp_rel_dest(s, ot, diff, &new_pc)) {
        return false;
    }
    if (s->base.region) {
        return translator_region_backward(&s->base, new_pc);
    }
    return new_pc == s->base.pc_first
           && translator_use_goto_tb(&s->base, new_pc);
}

/*
 * tcg_backedge: a Jcc whose taken side is a backward edge with an exit
 * check prepares its condition, checks the exit request, and then
 * branches on its own condition.  Otherwise, within a multi-block region,
 * the Jcc takes the inverse condition to its fall-through, then checks
 * and branches back; where the edge leaves the TB, the Jcc branches to
 * a label that checks before the goto_tb slot.  Here a region's back
 * edge branches straight to its block, and a TB's to a label whose exit
 * no longer checks: where that exit gets a slot and nothing precedes it
 * (tcg_slotplace keeps the boundary globals' moves off it), the branch
 * can be linked through to the target TB.
 *
 * The condition is prepared before the check, so that host flags kept
 * from the producer (x-nzcv) reach the branch.  A pending request leaves
 * the TB at the Jcc with the flags as prepared (the same flags, perhaps
 * as CC_OP_EFLAGS), and the Jcc runs again.
 *
 * Not with MPX (gen_bnd_jmp acts before the branch); in a TB's loop to
 * its own start (an XLBL_LOOP label takes one unconditional branch);
 * with plugins (the Jcc's callbacks would run twice); where every exit
 * checks (edge_end); with CF_PCREL, whose eip update would precede the
 * slot or have to be undone on the fall-through; with sampled regions
 * (tcg_superblock), whose samples the request's exit, with no TB, would
 * lose; or where the edge can't use goto_tb, or leaves for native code.
 * Returns false, emitting nothing, where the Jcc keeps the usual shape.
 */
static bool gen_jcc_checked_backedge(DisasContext *s, int b, int diff)
{
    target_ulong pc_save = s->pc_save;
    bool dirty, region, backward;
    TCGLabel *req, *taken;
    target_ulong dest;
    CCPrepare cc = { };
    CCOp cc_op;
    int ac;

    if (!tcg_backedge || tcg_superblock || !s->jmp_opt ||
        !s->base.edge_checks || s->base.edge_end ||
        s->base.plugin_enabled || (s->flags & HF_MPX_EN_MASK) ||
        (tb_cflags(s->base.tb) & CF_PCREL) ||
        !jmp_rel_dest(s, s->dflag, diff, &dest)) {
        return false;
    }
    if (s->base.region && translator_region_backward(&s->base, dest)) {
        region = true;
    } else if (dest > s->base.pc_first ||
               !translator_use_goto_tb(&s->base, dest) ||
               translator_use_foreign_call(&s->base, dest) ||
               gen_jmp_rel_loops(s, s->dflag, diff)) {
        return false;
    } else {
        region = false;
    }

    /* As gen_jcc, with the check between the preparation and the branch. */
    ac = gen_nzcv_cond(s, b);
    if (ac < 0) {
        cc = gen_prepare_cc(s, b, NULL);
    }
    gen_update_cc_op_exit(s);
    /* The request's exit stores cc_op on its own path if it must. */
    cc_op = s->cc_op;
    dirty = s->cc_op_dirty;

    if (region) {
        req = gen_new_label();
        translator_exit_check(&s->base, req);
        /* The state the branch enters the block with, as prepared. */
        taken = translator_region_target(&s->base, dest, &backward,
                                         region_entry_cc_op(s));
        assert(taken && backward);
    } else {
        req = translator_edge_check(&s->base, dest);
        assert(req);
        taken = gen_new_label();
    }
    if (ac >= 0) {
        tcg_gen_nzcv_brcond(ac, taken);
    } else {
        tcg_gen_brcond_tl(cc.cond, cc.reg, cc.reg2, taken);
    }
    if (region) {
        gen_jmp_rel_csize(s, 0, 1);
    } else {
        s->base.edge_checked = true;
        gen_conditional_jump_labels(s, diff, NULL, taken);
        s->base.edge_checked = false;
    }

    gen_set_label(req);
    if (dirty) {
        tcg_gen_movi_i32(cpu_cc_op, cc_op);
    }
    s->pc_save = pc_save;
    gen_update_eip_cur(s);
    tcg_gen_exit_tb(NULL, 0);
    s->base.is_jmp = DISAS_NORETURN;
    return true;
}

/*
 * x-smc-trace: after a Jcc's condition branches to @taken (gen_jcc), go on
 * to the fall-through within the TB (translator_trace_fall), with the
 * taken side a side exit: at @taken, the exit a TB ending at this Jcc
 * has, from the same state, set aside to follow the TB's last block.  The
 * fall-through goes on from the state after the condition's preparation,
 * as a TB's fall-through exit leaves it; the side exit's changes to the
 * state are its own.  32- and 64-bit code only, where the fall-through
 * is s->pc (16-bit code's IP wraps).  Returns false, emitting nothing,
 * where the Jcc ends the TB.
 */
static bool gen_jcc_trace(DisasContext *s, int diff, TCGLabel *taken)
{
    DisasContext save;
    DisasContextBase base;
    target_ulong dest;
    TCGOp *mark;

    /* A jump back to the TB's start stays its loop (gen_jmp_rel_loops). */
    if (!s->base.trace_max || !s->jmp_opt || !(CODE32(s) || CODE64(s)) ||
        (tb_cflags(s->base.tb) & CF_PCREL) ||
        !jmp_rel_dest(s, s->dflag, diff, &dest) ||
        dest == s->base.pc_first ||
        !translator_trace_fall(&s->base, s->pc)) {
        return false;
    }
    save = *s;
    mark = tcg_last_op();
    gen_set_label(taken);
    gen_jmp_rel(s, s->dflag, diff, 0);
    translator_trace_side_exit(&s->base, mark);

    base = s->base;
    *s = save;
    s->base = base;
    s->base.is_jmp = DISAS_NEXT;
    return true;
}

/* Jump to eip+diff, truncating to the current code size. */
static void gen_jmp_rel_csize(DisasContext *s, int diff, int tb_num)
{
    /* CODE64 ignores the OT argument, so we need not consider it. */
    gen_jmp_rel(s, CODE32(s) ? MO_32 : MO_16, diff, tb_num);
}

static inline void gen_ldq_env_A0(DisasContext *s, int offset)
{
    TCGv_i64 t = tcg_temp_new_i64();

    tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index, MO_LEUQ);
    tcg_gen_st_i64(t, tcg_env, offset);
}

static inline void gen_stq_env_A0(DisasContext *s, int offset)
{
    TCGv_i64 t = tcg_temp_new_i64();

    tcg_gen_ld_i64(t, tcg_env, offset);
    tcg_gen_qemu_st_i64(t, s->A0, s->mem_index, MO_LEUQ);
}

/*
 * Store a 128-bit value loaded from guest memory to CPU state.  With
 * tcg_vecld, put it together in a host vector register and store it in one
 * piece: a following vector load of the same bytes then finds one store
 * to forward from (in the TB, TCG uses the register directly), where two
 * 64-bit stores would make some hosts wait.
 */
static void gen_st_i128_env(TCGv_i128 t, int offset)
{
    if (tcg_vecld &&
        tcg_can_emit_vec_op(INDEX_op_concat_i64_vec, TCG_TYPE_V128, MO_64)) {
        TCGv_i64 lo = tcg_temp_new_i64();
        TCGv_i64 hi = tcg_temp_new_i64();
        TCGv_vec v = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_extr_i128_i64(lo, hi, t);
        tcg_gen_concat_i64_vec(v, lo, hi);
        tcg_gen_st_vec(v, tcg_env, offset);
    } else {
        tcg_gen_st_i128(t, tcg_env, offset);
    }
}

/*
 * With tcg_vecmem, a 128-bit guest access whose atomicity a host vector
 * access can give goes straight between guest memory and a vector.
 */
static bool gen_ld_vec_env(DisasContext *s, TCGv addr, int offset, MemOp mop)
{
    TCGv_vec v;

    if (!tcg_vecmem || !tcg_can_qemu_ldst_vec(mop)) {
        return false;
    }
    v = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_qemu_ld_vec(v, addr, s->mem_index, mop);
    tcg_gen_st_vec(v, tcg_env, offset);
    return true;
}

static bool gen_st_vec_env(DisasContext *s, TCGv addr, int offset, MemOp mop)
{
    TCGv_vec v;

    if (!tcg_vecmem || !tcg_can_qemu_ldst_vec(mop)) {
        return false;
    }
    v = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(v, tcg_env, offset);
    tcg_gen_qemu_st_vec(v, addr, s->mem_index, mop);
    return true;
}

/*
 * The atomicity of a 16-byte vector access: with AVX, x86 makes an aligned
 * one atomic as a whole.  Under x-tso-vec=none, where vector accesses are
 * not ordered (tcg_tso_vec_none), only each 8-byte half is, so that the
 * host needs no 16-byte atomic access for them; with x-tso-vec=atomic,
 * the aligned integer moves (MOVDQA, VMOVDQA) that 16-byte atomic loads
 * and stores use stay atomic as a whole, and ordered.
 */
static MemOp sse_atom(DisasContext *s, bool atomic_move)
{
    if (!(s->cpuid_ext_features & CPUID_EXT_AVX) ||
        (tcg_tso_vec_none && !(tcg_tso_vec_atomic && atomic_move))) {
        return MO_ATOM_IFALIGN_PAIR;
    }
    return MO_ATOM_IFALIGN;
}

static inline void gen_ldo_env_A0(DisasContext *s, int offset, bool align,
                                  bool atomic_move)
{
    MemOp atom = sse_atom(s, atomic_move);
    MemOp mop = MO_128 | MO_LE | atom | (align ? MO_ALIGN_16 : 0);
    int mem_index = s->mem_index;
    TCGv_i128 t;

    if (gen_ld_vec_env(s, s->A0, offset, mop)) {
        return;
    }
    t = tcg_temp_new_i128();
    tcg_gen_qemu_ld_i128(t, s->A0, mem_index, mop);
    gen_st_i128_env(t, offset);
}

static inline void gen_sto_env_A0(DisasContext *s, int offset, bool align,
                                  bool atomic_move)
{
    MemOp atom = sse_atom(s, atomic_move);
    MemOp mop = MO_128 | MO_LE | atom | (align ? MO_ALIGN_16 : 0);
    int mem_index = s->mem_index;
    TCGv_i128 t;

    if (gen_st_vec_env(s, s->A0, offset, mop)) {
        return;
    }
    t = tcg_temp_new_i128();
    tcg_gen_ld_i128(t, tcg_env, offset);
    tcg_gen_qemu_st_i128(t, s->A0, mem_index, mop);
}

/*
 * The upper half of a 32-byte aligned access is 16-byte aligned.  Say so
 * where aligned halves are ordered accesses themselves
 * (tcg_can_qemu_ldst_vec_acqrel); elsewhere the check is redundant.
 */
static MemOp ymm_hi_align(bool align)
{
    return align && tcg_can_qemu_ldst_vec_acqrel() ? MO_ALIGN_16 : 0;
}

static void gen_ldy_env_A0(DisasContext *s, int offset, bool align)
{
    MemOp mop = MO_128 | MO_LE | MO_ATOM_IFALIGN_PAIR;
    int mem_index = s->mem_index;
    TCGv_i128 t0 = tcg_temp_new_i128();
    TCGv_i128 t1 = tcg_temp_new_i128();
    TCGv a0_hi = tcg_temp_new();

    if (tcg_vecmem && tcg_can_qemu_ldst_vec(mop)) {
        TCGv_vec v0 = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec v1 = tcg_temp_new_vec(TCG_TYPE_V128);

        /*
         * Both halves are loaded before either is stored, as below.  x86
         * doesn't order the accesses that make up one instruction's
         * access, so they are ordered against other accesses as one.
         */
        tcg_gen_addi_tl(a0_hi, s->A0, 16);
        tcg_gen_qemu_ld_vec2(v0, s->A0, mop | (align ? MO_ALIGN_32 : 0),
                             v1, a0_hi, mop | ymm_hi_align(align), mem_index);
        tcg_gen_st_vec(v0, tcg_env, offset + offsetof(YMMReg, YMM_X(0)));
        tcg_gen_st_vec(v1, tcg_env, offset + offsetof(YMMReg, YMM_X(1)));
        return;
    }
    tcg_gen_qemu_ld_i128(t0, s->A0, mem_index, mop | (align ? MO_ALIGN_32 : 0));
    tcg_gen_addi_tl(a0_hi, s->A0, 16);
    tcg_gen_qemu_ld_i128(t1, a0_hi, mem_index, mop);

    gen_st_i128_env(t0, offset + offsetof(YMMReg, YMM_X(0)));
    gen_st_i128_env(t1, offset + offsetof(YMMReg, YMM_X(1)));
}

static void gen_sty_env_A0(DisasContext *s, int offset, bool align)
{
    MemOp mop = MO_128 | MO_LE | MO_ATOM_IFALIGN_PAIR;
    int mem_index = s->mem_index;
    TCGv_i128 t = tcg_temp_new_i128();
    TCGv a0_hi = tcg_temp_new();

    if (tcg_vecmem && tcg_can_qemu_ldst_vec(mop)) {
        TCGv_vec v0 = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec v1 = tcg_temp_new_vec(TCG_TYPE_V128);

        /* One access, as for gen_ldy_env_A0. */
        tcg_gen_ld_vec(v0, tcg_env, offset + offsetof(YMMReg, YMM_X(0)));
        tcg_gen_ld_vec(v1, tcg_env, offset + offsetof(YMMReg, YMM_X(1)));
        tcg_gen_addi_tl(a0_hi, s->A0, 16);
        tcg_gen_qemu_st_vec2(v0, s->A0, mop | (align ? MO_ALIGN_32 : 0),
                             v1, a0_hi, mop | ymm_hi_align(align), mem_index);
        return;
    }
    tcg_gen_ld_i128(t, tcg_env, offset + offsetof(YMMReg, YMM_X(0)));
    tcg_gen_qemu_st_i128(t, s->A0, mem_index, mop | (align ? MO_ALIGN_32 : 0));
    tcg_gen_addi_tl(a0_hi, s->A0, 16);
    tcg_gen_ld_i128(t, tcg_env, offset + offsetof(YMMReg, YMM_X(1)));
    tcg_gen_qemu_st_i128(t, a0_hi, mem_index, mop);
}

/*
 * tcg_tsc_counter: RDTSC (and RDTSCP's TSC) without a helper: the host
 * counter scaled to the guest's 1 GHz TSC (host/counter.h), in system
 * mode plus the vCPU's offset (and SVM's, as helper_rdtsc).  With @ordered
 * the counter isn't read before earlier instructions complete.  The
 * helper stays for the SVM intercept, icount, and, checked at run time
 * outside ring 0, CR4.TSD.  Returns false, emitting nothing, where the
 * helper is needed.
 */
static bool gen_tsc_counter(DisasContext *s, bool ordered)
{
#if HOST_COUNTER_SUPPORTED
    TCGLabel *slow = NULL, *done;
    TCGv_i64 t, o;

    if (!tcg_tsc_counter || GUEST(s) ||
        (tb_cflags(s->base.tb) & CF_USE_ICOUNT) ||
        !tcg_op_supported(INDEX_op_host_counter, TCG_TYPE_I64, 0)) {
        return false;
    }
#ifndef CONFIG_USER_ONLY
    if (CPL(s) != 0) {
        TCGv cr4 = tcg_temp_new();

        slow = gen_new_label();
        tcg_gen_ld_tl(cr4, tcg_env, offsetof(CPUX86State, cr[4]));
        tcg_gen_andi_tl(cr4, cr4, CR4_TSD_MASK);
        tcg_gen_brcondi_tl(TCG_COND_NE, cr4, 0, slow);
    }
#endif

    t = tcg_temp_new_i64();
    o = tcg_temp_new_i64();
    tcg_gen_host_counter_i64(t, ordered);
    if (host_counter_shift) {
        tcg_gen_mulu2_i64(o, t, t, tcg_constant_i64(host_counter_mult));
        tcg_gen_extract2_i64(t, o, t, host_counter_shift);
    } else if (host_counter_mult != 1) {
        tcg_gen_muli_i64(t, t, host_counter_mult);
    }
#ifndef CONFIG_USER_ONLY
    tcg_gen_ld_i64(o, tcg_env, offsetof(CPUX86State, tsc_counter_offset));
    tcg_gen_add_i64(t, t, o);
    /* Strictly increasing on this vCPU (tsc_counter_last). */
    tcg_gen_ld_i64(o, tcg_env, offsetof(CPUX86State, tsc_counter_last));
    tcg_gen_addi_i64(o, o, 1);
    tcg_gen_umax_i64(t, t, o);
    tcg_gen_st_i64(t, tcg_env, offsetof(CPUX86State, tsc_counter_last));
    tcg_gen_ld_i64(o, tcg_env, offsetof(CPUX86State, tsc_offset));
    tcg_gen_add_i64(t, t, o);
#endif
    tcg_gen_extr_i64_tl(cpu_regs[R_EAX], cpu_regs[R_EDX], t);

    if (slow) {
        done = gen_new_label();
        tcg_gen_br(done);
        gen_set_label(slow);
        gen_helper_rdtsc(tcg_env);
        gen_set_label(done);
    }
    return true;
#else
    return false;
#endif
}

#include "emit.c.inc"

static void gen_x87(DisasContext *s, X86DecodedInsn *decode)
{
    bool update_fip = true;
    int b = decode->b;
    int modrm = s->modrm;
    int mod, rm, op;

    if (s->flags & (HF_EM_MASK | HF_TS_MASK)) {
        /* if CR0.EM or CR0.TS are set, generate an FPU exception */
        /* XXX: what to do if illegal op ? */
        gen_exception(s, EXCP07_PREX);
        return;
    }
    gen_check_cr0_fp(s, HF_EM_MASK | HF_TS_MASK, false, EXCP07_PREX);
    mod = (modrm >> 6) & 3;
    rm = modrm & 7;
    op = ((b & 7) << 3) | ((modrm >> 3) & 7);
    if (mod != 3) {
        /* memory op */
        TCGv ea = gen_lea_modrm_1(s, decode->mem, false);
        TCGv last_addr = tcg_temp_new();
        bool update_fdp = true;
        TCGv_i32 t32;
        TCGv_i64 t64;

        tcg_gen_mov_tl(last_addr, ea);
        gen_lea_v_seg(s, ea, decode->mem.def_seg, s->override);

        switch (op) {
        case 0x00 ... 0x07: /* fxxxs */
            t32 = tcg_temp_new_i32();
            tcg_gen_qemu_ld_i32(t32, s->A0,
                                s->mem_index, MO_LEUL);
            gen_helper_flds_FT0(tcg_env, t32);
            gen_helper_fp_arith_ST0_FT0(op & 7);
            break;

        case 0x10 ... 0x17: /* fixxxl */
            t32 = tcg_temp_new_i32();
            tcg_gen_qemu_ld_i32(t32, s->A0,
                                s->mem_index, MO_LEUL);
            gen_helper_fildl_FT0(tcg_env, t32);
            gen_helper_fp_arith_ST0_FT0(op & 7);
            break;

        case 0x20 ... 0x27: /* fxxxl */
            t64 = tcg_temp_new_i64();
            tcg_gen_qemu_ld_i64(t64, s->A0,
                                s->mem_index, MO_LEUQ);
            gen_helper_fldl_FT0(tcg_env, t64);
            gen_helper_fp_arith_ST0_FT0(op & 7);
            break;

        case 0x30 ... 0x37: /* fixxx */
            t32 = tcg_temp_new_i32();
            tcg_gen_qemu_ld_i32(t32, s->A0,
                                s->mem_index, MO_LESW);
            gen_helper_fildl_FT0(tcg_env, t32);
            gen_helper_fp_arith_ST0_FT0(op & 7);
            break;

        case 0x08: /* flds */
            t32 = tcg_temp_new_i32();
            tcg_gen_qemu_ld_i32(t32, s->A0,
                                s->mem_index, MO_LEUL);
            gen_helper_flds_ST0(tcg_env, t32);
            break;
        case 0x18: /* fildl */
            t32 = tcg_temp_new_i32();
            tcg_gen_qemu_ld_i32(t32, s->A0,
                                s->mem_index, MO_LEUL);
            gen_helper_fildl_ST0(tcg_env, t32);
            break;
        case 0x28: /* fldl */
            t64 = tcg_temp_new_i64();
            tcg_gen_qemu_ld_i64(t64, s->A0,
                                s->mem_index, MO_LEUQ);
            gen_helper_fldl_ST0(tcg_env, t64);
            break;
        case 0x38: /* filds */
            t32 = tcg_temp_new_i32();
            tcg_gen_qemu_ld_i32(t32, s->A0,
                                s->mem_index, MO_LESW);
            gen_helper_fildl_ST0(tcg_env, t32);
            break;

        case 0x19: /* fisttpl */
            t32 = tcg_temp_new_i32();
            gen_helper_fisttl_ST0(t32, tcg_env);
            tcg_gen_qemu_st_i32(t32, s->A0,
                                s->mem_index, MO_LEUL);
            gen_helper_fpop(tcg_env);
            break;
        case 0x29: /* fisttpll */
            t64 = tcg_temp_new_i64();
            gen_helper_fisttll_ST0(t64, tcg_env);
            tcg_gen_qemu_st_i64(t64, s->A0,
                                s->mem_index, MO_LEUQ);
            gen_helper_fpop(tcg_env);
            break;
        case 0x39: /* fisttps */
            t32 = tcg_temp_new_i32();
            gen_helper_fistt_ST0(t32, tcg_env);
            tcg_gen_qemu_st_i32(t32, s->A0,
                                s->mem_index, MO_LEUW);
            gen_helper_fpop(tcg_env);
            break;

        case 0x0a: case 0x0b: /* fsts, fstps */
            t32 = tcg_temp_new_i32();
            gen_helper_fsts_ST0(t32, tcg_env);
            tcg_gen_qemu_st_i32(t32, s->A0,
                                s->mem_index, MO_LEUL);
            if ((op & 7) == 3) {
                gen_helper_fpop(tcg_env);
            }
            break;
        case 0x1a: case 0x1b: /* fistl, fistpl */
            t32 = tcg_temp_new_i32();
            gen_helper_fistl_ST0(t32, tcg_env);
            tcg_gen_qemu_st_i32(t32, s->A0,
                                s->mem_index, MO_LEUL);
            if ((op & 7) == 3) {
                gen_helper_fpop(tcg_env);
            }
            break;
        case 0x2a: case 0x2b: /* fstl, fstpl */
            t64 = tcg_temp_new_i64();
            gen_helper_fstl_ST0(t64, tcg_env);
            tcg_gen_qemu_st_i64(t64, s->A0,
                                s->mem_index, MO_LEUQ);
            if ((op & 7) == 3) {
                gen_helper_fpop(tcg_env);
            }
            break;

        case 0x3a: case 0x3b: /* fists, fistps */
            t32 = tcg_temp_new_i32();
            gen_helper_fist_ST0(t32, tcg_env);
            tcg_gen_qemu_st_i32(t32, s->A0,
                                s->mem_index, MO_LEUW);
            if ((op & 7) == 3) {
                gen_helper_fpop(tcg_env);
            }
            break;
        case 0x0c: /* fldenv mem */
            gen_helper_fldenv(tcg_env, s->A0,
                              tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x0d: /* fldcw mem */
            t32 = tcg_temp_new_i32();
            tcg_gen_qemu_ld_i32(t32, s->A0,
                                s->mem_index, MO_LEUW);
            gen_helper_fldcw(tcg_env, t32);
            update_fip = update_fdp = false;
            break;
        case 0x0e: /* fnstenv mem */
            gen_helper_fstenv(tcg_env, s->A0,
                              tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x0f: /* fnstcw mem */
            t32 = tcg_temp_new_i32();
            gen_helper_fnstcw(t32, tcg_env);
            tcg_gen_qemu_st_i32(t32, s->A0,
                                s->mem_index, MO_LEUW);
            update_fip = update_fdp = false;
            break;
        case 0x1d: /* fldt mem */
            gen_helper_fldt_ST0(tcg_env, s->A0);
            break;
        case 0x1f: /* fstpt mem */
            gen_helper_fstt_ST0(tcg_env, s->A0);
            gen_helper_fpop(tcg_env);
            break;
        case 0x2c: /* frstor mem */
            gen_helper_frstor(tcg_env, s->A0,
                              tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x2e: /* fnsave mem */
            gen_helper_fsave(tcg_env, s->A0,
                             tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x2f: /* fnstsw mem */
            t32 = tcg_temp_new_i32();
            gen_helper_fnstsw(t32, tcg_env);
            tcg_gen_qemu_st_i32(t32, s->A0,
                                s->mem_index, MO_LEUW);
            update_fip = update_fdp = false;
            break;
        case 0x3c: /* fbld */
            gen_helper_fbld_ST0(tcg_env, s->A0);
            break;
        case 0x3e: /* fbstp */
            gen_helper_fbst_ST0(tcg_env, s->A0);
            gen_helper_fpop(tcg_env);
            break;
        case 0x3d: /* fildll */
            t64 = tcg_temp_new_i64();
            tcg_gen_qemu_ld_i64(t64, s->A0,
                                s->mem_index, MO_LEUQ);
            gen_helper_fildll_ST0(tcg_env, t64);
            break;
        case 0x3f: /* fistpll */
            t64 = tcg_temp_new_i64();
            gen_helper_fistll_ST0(t64, tcg_env);
            tcg_gen_qemu_st_i64(t64, s->A0,
                                s->mem_index, MO_LEUQ);
            gen_helper_fpop(tcg_env);
            break;
        default:
            goto illegal_op;
        }

        if (update_fdp) {
            int last_seg = s->override >= 0 ? s->override : decode->mem.def_seg;

            t32 = tcg_temp_new_i32();
            tcg_gen_ld_i32(t32, tcg_env,
                           offsetof(CPUX86State,
                                    segs[last_seg].selector));
            tcg_gen_st16_i32(t32, tcg_env,
                             offsetof(CPUX86State, fpds));
            tcg_gen_st_tl(last_addr, tcg_env,
                          offsetof(CPUX86State, fpdp));
        }
    } else {
        /* register float ops */
        int opreg = rm;
        TCGv_i32 t32;

        switch (op) {
        case 0x08: /* fld sti */
            gen_helper_fpush(tcg_env);
            gen_helper_fmov_ST0_STN(tcg_env,
                                    tcg_constant_i32((opreg + 1) & 7));
            break;
        case 0x09: /* fxchg sti */
        case 0x29: /* fxchg4 sti, undocumented op */
        case 0x39: /* fxchg7 sti, undocumented op */
            gen_helper_fxchg_ST0_STN(tcg_env, tcg_constant_i32(opreg));
            break;
        case 0x0a: /* grp d9/2 */
            switch (rm) {
            case 0: /* fnop */
                /*
                 * check exceptions (FreeBSD FPU probe)
                 * needs to be treated as I/O because of ferr_irq
                 */
                translator_io_start(&s->base);
                gen_helper_fwait(tcg_env);
                update_fip = false;
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x0c: /* grp d9/4 */
            switch (rm) {
            case 0: /* fchs */
                gen_helper_fchs_ST0(tcg_env);
                break;
            case 1: /* fabs */
                gen_helper_fabs_ST0(tcg_env);
                break;
            case 4: /* ftst */
                gen_helper_fldz_FT0(tcg_env);
                gen_helper_fcom_ST0_FT0(tcg_env);
                break;
            case 5: /* fxam */
                gen_helper_fxam_ST0(tcg_env);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x0d: /* grp d9/5 */
            switch (rm) {
            case 0:
                gen_helper_fpush(tcg_env);
                gen_helper_fld1_ST0(tcg_env);
                break;
            case 1:
                gen_helper_fpush(tcg_env);
                gen_helper_fldl2t_ST0(tcg_env);
                break;
            case 2:
                gen_helper_fpush(tcg_env);
                gen_helper_fldl2e_ST0(tcg_env);
                break;
            case 3:
                gen_helper_fpush(tcg_env);
                gen_helper_fldpi_ST0(tcg_env);
                break;
            case 4:
                gen_helper_fpush(tcg_env);
                gen_helper_fldlg2_ST0(tcg_env);
                break;
            case 5:
                gen_helper_fpush(tcg_env);
                gen_helper_fldln2_ST0(tcg_env);
                break;
            case 6:
                gen_helper_fpush(tcg_env);
                gen_helper_fldz_ST0(tcg_env);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x0e: /* grp d9/6 */
            switch (rm) {
            case 0: /* f2xm1 */
                gen_helper_f2xm1(tcg_env);
                break;
            case 1: /* fyl2x */
                gen_helper_fyl2x(tcg_env);
                break;
            case 2: /* fptan */
                gen_helper_fptan(tcg_env);
                break;
            case 3: /* fpatan */
                gen_helper_fpatan(tcg_env);
                break;
            case 4: /* fxtract */
                gen_helper_fxtract(tcg_env);
                break;
            case 5: /* fprem1 */
                gen_helper_fprem1(tcg_env);
                break;
            case 6: /* fdecstp */
                gen_helper_fdecstp(tcg_env);
                break;
            default:
            case 7: /* fincstp */
                gen_helper_fincstp(tcg_env);
                break;
            }
            break;
        case 0x0f: /* grp d9/7 */
            switch (rm) {
            case 0: /* fprem */
                gen_helper_fprem(tcg_env);
                break;
            case 1: /* fyl2xp1 */
                gen_helper_fyl2xp1(tcg_env);
                break;
            case 2: /* fsqrt */
                gen_helper_fsqrt(tcg_env);
                break;
            case 3: /* fsincos */
                gen_helper_fsincos(tcg_env);
                break;
            case 5: /* fscale */
                gen_helper_fscale(tcg_env);
                break;
            case 4: /* frndint */
                gen_helper_frndint(tcg_env);
                break;
            case 6: /* fsin */
                gen_helper_fsin(tcg_env);
                break;
            default:
            case 7: /* fcos */
                gen_helper_fcos(tcg_env);
                break;
            }
            break;
        case 0x00 ... 0x07: /* fxxx st, sti */
        case 0x22 ... 0x23: /* fcom2 and fcomp3, undocumented ops */
        case 0x32: /* fcomp5, undocumented op */
            gen_helper_fmov_FT0_STN(tcg_env,
                                    tcg_constant_i32(opreg));
            gen_helper_fp_arith_ST0_FT0(op & 7);
            if (op >= 0x30) {
                gen_helper_fpop(tcg_env);
            }
            break;

        case 0x20: case 0x21: case 0x24 ... 0x27: /* fxxx sti, st */
        case 0x30: case 0x31: case 0x34 ... 0x37: /* fxxxp sti, st */
            gen_helper_fp_arith_STN_ST0(op & 7, opreg);
            if (op >= 0x30) {
                gen_helper_fpop(tcg_env);
            }
            break;
        case 0x15: /* da/5 */
            switch (rm) {
            case 1: /* fucompp */
                gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(1));
                gen_helper_fucom_ST0_FT0(tcg_env);
                gen_helper_fpop(tcg_env);
                gen_helper_fpop(tcg_env);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x1c:
            switch (rm) {
            case 0: /* feni (287 only, just do nop here) */
                break;
            case 1: /* fdisi (287 only, just do nop here) */
                break;
            case 2: /* fclex */
                gen_helper_fclex(tcg_env);
                update_fip = false;
                break;
            case 3: /* fninit */
                gen_helper_fninit(tcg_env);
                update_fip = false;
                break;
            case 4: /* fsetpm (287 only, just do nop here) */
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x1d: /* fucomi */
        case 0x3d: /* fucomip */
            if (!(s->cpuid_features & CPUID_CMOV)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fucomi_ST0_FT0(tcg_env);
            if (op >= 0x30) {
                gen_helper_fpop(tcg_env);
            }
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        case 0x1e: /* fcomi */
        case 0x3e: /* fcomip */
            if (!(s->cpuid_features & CPUID_CMOV)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fcomi_ST0_FT0(tcg_env);
            if (op >= 0x30) {
                gen_helper_fpop(tcg_env);
            }
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        case 0x28: /* ffree sti */
        case 0x38: /* ffreep sti, undocumented op */
            gen_helper_ffree_STN(tcg_env, tcg_constant_i32(opreg));
            if (op >= 0x30) {
                gen_helper_fpop(tcg_env);
            }
            break;
        case 0x2a: /* fst sti */
        case 0x2b: /* fstp sti */
        case 0x0b: /* fstp1 sti, undocumented op */
        case 0x3a: /* fstp8 sti, undocumented op */
        case 0x3b: /* fstp9 sti, undocumented op */
            gen_helper_fmov_STN_ST0(tcg_env, tcg_constant_i32(opreg));
            if (op != 0x2a) {
                gen_helper_fpop(tcg_env);
            }
            break;
        case 0x2c: /* fucom st(i) */
        case 0x2d: /* fucomp st(i) */
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fucom_ST0_FT0(tcg_env);
            if (op == 0x2d) {
                gen_helper_fpop(tcg_env);
            }
            break;
        case 0x33: /* de/3 */
	    /*
	     * TODO: does 0x32 also have the same limitation of requiring
	     * rm == 1?  If so, worth bundling it here and switch the fcom
	     * helper to gen_helper_fp_arith_ST0_FT0(op & 7).
	     */
            switch (rm) {
            case 1: /* fcompp */
                gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(1));
                gen_helper_fcom_ST0_FT0(tcg_env);
                gen_helper_fpop(tcg_env);
                gen_helper_fpop(tcg_env);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x3c: /* df/4 */
            switch (rm) {
            case 0:
                t32 = tcg_temp_new_i32();
                gen_helper_fnstsw(t32, tcg_env);
                tcg_gen_extu_i32_tl(s->T0, t32);
                gen_op_mov_reg_v(s, MO_16, R_EAX, s->T0);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x10 ... 0x13: /* fcmovxx */
        case 0x18 ... 0x1b:
            {
                int op1;
                TCGLabel *l1;
                static const uint8_t fcmov_cc[8] = {
                    (JCC_B << 1),
                    (JCC_Z << 1),
                    (JCC_BE << 1),
                    (JCC_P << 1),
                };

                if (!(s->cpuid_features & CPUID_CMOV)) {
                    goto illegal_op;
                }
                op1 = fcmov_cc[op & 3] | (((op >> 3) & 1) ^ 1);
                l1 = gen_new_label();
                gen_jcc_noeob(s, op1, l1);
                gen_helper_fmov_ST0_STN(tcg_env,
                                        tcg_constant_i32(opreg));
                gen_set_label(l1);
            }
            break;
        default:
            goto illegal_op;
        }
    }

    if (update_fip) {
        TCGv_i32 t32 = tcg_temp_new_i32();
        tcg_gen_ld_i32(t32, tcg_env,
                       offsetof(CPUX86State, segs[R_CS].selector));
        tcg_gen_st16_i32(t32, tcg_env,
                         offsetof(CPUX86State, fpcs));
        tcg_gen_st_tl(eip_cur_tl(s),
                      tcg_env, offsetof(CPUX86State, fpip));
    }
    return;

 illegal_op:
    gen_illegal_opcode(s);
}

static void gen_multi0F(DisasContext *s, X86DecodedInsn *decode)
{
    int prefixes = s->prefix;
    MemOp dflag = s->dflag;
    int b = decode->b + 0x100;
    int modrm = s->modrm;
    MemOp ot;
    int reg, rm, mod, op;
    TCGv_i32 t32;
    TCGv_i64 t64;

    /* now check op code */
    switch (b) {
    case 0x1c7: /* RDSEED, RDPID with f3 prefix */
        mod = (modrm >> 6) & 3;
        switch ((modrm >> 3) & 7) {
        case 7:
            if (mod != 3 ||
                (s->prefix & PREFIX_REPNZ)) {
                goto illegal_op;
            }
            if (s->prefix & PREFIX_REPZ) {
                if (!(s->cpuid_7_0_ecx_features & CPUID_7_0_ECX_RDPID)) {
                    goto illegal_op;
                }
                gen_helper_rdpid(s->T0, tcg_env);
                rm = (modrm & 7) | REX_B(s);
                gen_op_mov_reg_v(s, dflag, rm, s->T0);
                break;
            } else {
                if (!(s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_RDSEED)) {
                    goto illegal_op;
                }
                goto do_rdrand;
            }

        case 6: /* RDRAND */
            if (mod != 3 ||
                (s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) ||
                !(s->cpuid_ext_features & CPUID_EXT_RDRAND)) {
                goto illegal_op;
            }
        do_rdrand:
            translator_io_start(&s->base);
            gen_helper_rdrand(s->T0, tcg_env);
            rm = (modrm & 7) | REX_B(s);
            gen_op_mov_reg_v(s, dflag, rm, s->T0);
            assume_cc_op(s, CC_OP_EFLAGS);
            break;

        default:
            goto illegal_op;
        }
        break;

    case 0x100:
        mod = (modrm >> 6) & 3;
        op = (modrm >> 3) & 7;
        switch(op) {
        case 0: /* sldt */
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_LDTR_READ);
            tcg_gen_ld32u_tl(s->T0, tcg_env,
                             offsetof(CPUX86State, ldt.selector));
            ot = mod == 3 ? dflag : MO_16;
            gen_st_modrm(s, decode, ot);
            break;
        case 2: /* lldt */
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (check_cpl0(s)) {
                t32 = tcg_temp_new_i32();
                gen_svm_check_intercept(s, SVM_EXIT_LDTR_WRITE);
                gen_ld_modrm(s, decode, MO_16);
                tcg_gen_trunc_tl_i32(t32, s->T0);
                gen_helper_lldt(tcg_env, t32);
            }
            break;
        case 1: /* str */
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_TR_READ);
            tcg_gen_ld32u_tl(s->T0, tcg_env,
                             offsetof(CPUX86State, tr.selector));
            ot = mod == 3 ? dflag : MO_16;
            gen_st_modrm(s, decode, ot);
            break;
        case 3: /* ltr */
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (check_cpl0(s)) {
                t32 = tcg_temp_new_i32();
                gen_svm_check_intercept(s, SVM_EXIT_TR_WRITE);
                gen_ld_modrm(s, decode, MO_16);
                tcg_gen_trunc_tl_i32(t32, s->T0);
                gen_helper_ltr(tcg_env, t32);
            }
            break;
        case 4: /* verr */
        case 5: /* verw */
            if (!PE(s) || VM86(s))
                goto illegal_op;
            gen_ld_modrm(s, decode, MO_16);
            gen_update_cc_op(s);
            if (op == 4) {
                gen_helper_verr(tcg_env, s->T0);
            } else {
                gen_helper_verw(tcg_env, s->T0);
            }
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        default:
            goto illegal_op;
        }
        break;

    case 0x101:
        switch (modrm) {
        CASE_MODRM_MEM_OP(0): /* sgdt */
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_GDTR_READ);
            gen_lea_modrm(s, decode);
            tcg_gen_ld32u_tl(s->T0,
                             tcg_env, offsetof(CPUX86State, gdt.limit));
            gen_op_st_v(s, MO_16, s->T0, s->A0);
            gen_add_A0_im(s, 2);
            tcg_gen_ld_tl(s->T0, tcg_env, offsetof(CPUX86State, gdt.base));
            /*
             * NB: Despite a confusing description in Intel CPU documentation,
             *     all 32-bits are written regardless of operand size.
             */
            gen_op_st_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            break;

        case 0xc8: /* monitor */
            if (!(s->cpuid_ext_features & CPUID_EXT_MONITOR) || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_lea_v_seg(s, cpu_regs[R_EAX], R_DS, s->override);
            gen_helper_monitor(tcg_env, s->A0);
            break;

        case 0xc9: /* mwait */
            if (!(s->cpuid_ext_features & CPUID_EXT_MONITOR) || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_mwait(tcg_env, cur_insn_len_i32(s));
            s->base.is_jmp = DISAS_NORETURN;
            break;

        case 0xc1: /* VMCALL: only as a Hyper-V hypercall */
            if (!tcg_hyperv || CPL(s) != 0 || GUEST(s)) {
                goto illegal_op;
            }
        hypercall:
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_hyperv_hypercall(tcg_env);
            break;

        case 0xca: /* clac */
            if (!(s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_SMAP)
                || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_reset_eflags(s, AC_MASK);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        case 0xcb: /* stac */
            if (!(s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_SMAP)
                || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_set_eflags(s, AC_MASK);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        CASE_MODRM_MEM_OP(1): /* sidt */
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_IDTR_READ);
            gen_lea_modrm(s, decode);
            tcg_gen_ld32u_tl(s->T0, tcg_env, offsetof(CPUX86State, idt.limit));
            gen_op_st_v(s, MO_16, s->T0, s->A0);
            gen_add_A0_im(s, 2);
            tcg_gen_ld_tl(s->T0, tcg_env, offsetof(CPUX86State, idt.base));
            /*
             * NB: Despite a confusing description in Intel CPU documentation,
             *     all 32-bits are written regardless of operand size.
             */
            gen_op_st_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            break;

        case 0xd0: /* xgetbv */
            if ((s->cpuid_ext_features & CPUID_EXT_XSAVE) == 0
                || (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ))) {
                goto illegal_op;
            }
            t32 = tcg_temp_new_i32();
            t64 = tcg_temp_new_i64();
            tcg_gen_trunc_tl_i32(t32, cpu_regs[R_ECX]);
            gen_helper_xgetbv(t64, tcg_env, t32);
            tcg_gen_extr_i64_tl(cpu_regs[R_EAX], cpu_regs[R_EDX], t64);
            break;

        case 0xd1: /* xsetbv */
            if ((s->cpuid_ext_features & CPUID_EXT_XSAVE) == 0
                || (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ))) {
                goto illegal_op;
            }
            gen_svm_check_intercept(s, SVM_EXIT_XSETBV);
            if (!check_cpl0(s)) {
                break;
            }
            t32 = tcg_temp_new_i32();
            t64 = tcg_temp_new_i64();
            tcg_gen_concat_tl_i64(t64, cpu_regs[R_EAX],
                                  cpu_regs[R_EDX]);
            tcg_gen_trunc_tl_i32(t32, cpu_regs[R_ECX]);
            gen_helper_xsetbv(tcg_env, t32, t64);
            /* End TB because translation flags may change.  */
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        case 0xd8: /* VMRUN */
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            /*
             * Reloads INHIBIT_IRQ mask as well as TF and RF with guest state.
             * The usual gen_eob() handling is performed on vmexit after
             * host state is reloaded.
             */
            gen_helper_vmrun(tcg_env, tcg_constant_i32(s->aflag - 1),
                             cur_insn_len_i32(s));
            tcg_gen_exit_tb(NULL, 0);
            s->base.is_jmp = DISAS_NORETURN;
            break;

        case 0xd9: /* VMMCALL */
            if (tcg_hyperv && CPL(s) == 0 && !GUEST(s)) {
                goto hypercall;
            }
            if (!SVME(s)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_vmmcall(tcg_env);
            break;

        case 0xda: /* VMLOAD */
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_vmload(tcg_env, tcg_constant_i32(s->aflag - 1));
            break;

        case 0xdb: /* VMSAVE */
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_vmsave(tcg_env, tcg_constant_i32(s->aflag - 1));
            break;

        case 0xdc: /* STGI */
            if ((!SVME(s) && !(s->cpuid_ext3_features & CPUID_EXT3_SKINIT))
                || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_helper_stgi(tcg_env);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        case 0xdd: /* CLGI */
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_clgi(tcg_env);
            break;

        case 0xde: /* SKINIT */
            if ((!SVME(s) && !(s->cpuid_ext3_features & CPUID_EXT3_SKINIT))
                || !PE(s)) {
                goto illegal_op;
            }
            gen_svm_check_intercept(s, SVM_EXIT_SKINIT);
            /* If not intercepted, not implemented -- raise #UD. */
            goto illegal_op;

        case 0xdf: /* INVLPGA */
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_INVLPGA);
            if (s->aflag == MO_64) {
                tcg_gen_mov_tl(s->A0, cpu_regs[R_EAX]);
            } else {
                tcg_gen_ext32u_tl(s->A0, cpu_regs[R_EAX]);
            }
            gen_helper_flush_page(tcg_env, s->A0);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        CASE_MODRM_MEM_OP(2): /* lgdt */
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_GDTR_WRITE);
            gen_lea_modrm(s, decode);
            gen_op_ld_v(s, MO_16, s->T1, s->A0);
            gen_add_A0_im(s, 2);
            gen_op_ld_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            if (dflag == MO_16) {
                tcg_gen_andi_tl(s->T0, s->T0, 0xffffff);
            }
            tcg_gen_st_tl(s->T0, tcg_env, offsetof(CPUX86State, gdt.base));
            tcg_gen_st32_tl(s->T1, tcg_env, offsetof(CPUX86State, gdt.limit));
            break;

        CASE_MODRM_MEM_OP(3): /* lidt */
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_IDTR_WRITE);
            gen_lea_modrm(s, decode);
            gen_op_ld_v(s, MO_16, s->T1, s->A0);
            gen_add_A0_im(s, 2);
            gen_op_ld_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            if (dflag == MO_16) {
                tcg_gen_andi_tl(s->T0, s->T0, 0xffffff);
            }
            tcg_gen_st_tl(s->T0, tcg_env, offsetof(CPUX86State, idt.base));
            tcg_gen_st32_tl(s->T1, tcg_env, offsetof(CPUX86State, idt.limit));
            break;

        CASE_MODRM_OP(4): /* smsw */
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_READ_CR0);
            tcg_gen_ld_tl(s->T0, tcg_env, offsetof(CPUX86State, cr[0]));
            /*
             * In 32-bit mode, the higher 16 bits of the destination
             * register are undefined.  In practice CR0[31:0] is stored
             * just like in 64-bit mode.
             */
            mod = (modrm >> 6) & 3;
            ot = (mod != 3 ? MO_16 : s->dflag);
            gen_st_modrm(s, decode, ot);
            break;
        case 0xee: /* rdpkru */
            if (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ)) {
                goto illegal_op;
            }
            t32 = tcg_temp_new_i32();
            t64 = tcg_temp_new_i64();
            tcg_gen_trunc_tl_i32(t32, cpu_regs[R_ECX]);
            gen_helper_rdpkru(t64, tcg_env, t32);
            tcg_gen_extr_i64_tl(cpu_regs[R_EAX], cpu_regs[R_EDX], t64);
            break;
        case 0xef: /* wrpkru */
            if (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ)) {
                goto illegal_op;
            }
            t32 = tcg_temp_new_i32();
            t64 = tcg_temp_new_i64();
            tcg_gen_concat_tl_i64(t64, cpu_regs[R_EAX],
                                  cpu_regs[R_EDX]);
            tcg_gen_trunc_tl_i32(t32, cpu_regs[R_ECX]);
            gen_helper_wrpkru(tcg_env, t32, t64);
            break;

        CASE_MODRM_OP(6): /* lmsw */
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_WRITE_CR0);
            gen_ld_modrm(s, decode, MO_16);
            /*
             * Only the 4 lower bits of CR0 are modified.
             * PE cannot be set to zero if already set to one.
             */
            tcg_gen_ld_tl(s->T1, tcg_env, offsetof(CPUX86State, cr[0]));
            tcg_gen_andi_tl(s->T0, s->T0, 0xf);
            tcg_gen_andi_tl(s->T1, s->T1, ~0xe);
            tcg_gen_or_tl(s->T0, s->T0, s->T1);
            gen_helper_write_crN(tcg_env, tcg_constant_i32(0), s->T0);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        CASE_MODRM_MEM_OP(7): /* invlpg */
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_INVLPG);
            gen_lea_modrm(s, decode);
            gen_helper_flush_page(tcg_env, s->A0);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        case 0xf8: /* swapgs */
#ifdef TARGET_X86_64
            if (CODE64(s)) {
                if (check_cpl0(s)) {
                    tcg_gen_mov_tl(s->T0, cpu_seg_base[R_GS]);
                    tcg_gen_ld_tl(cpu_seg_base[R_GS], tcg_env,
                                  offsetof(CPUX86State, kernelgsbase));
                    tcg_gen_st_tl(s->T0, tcg_env,
                                  offsetof(CPUX86State, kernelgsbase));
                }
                break;
            }
#endif
            goto illegal_op;

        case 0xf9: /* rdtscp */
            if (!(s->cpuid_ext2_features & CPUID_EXT2_RDTSCP)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            if (!gen_tsc_counter(s, true)) {
                translator_io_start(&s->base);
                gen_helper_rdtsc(tcg_env);
            }
            gen_helper_rdpid(s->T0, tcg_env);
            gen_op_mov_reg_v(s, dflag, R_ECX, s->T0);
            break;

        default:
            goto illegal_op;
        }
        break;

    case 0x11a:
        if (s->flags & HF_MPX_EN_MASK) {
            mod = (modrm >> 6) & 3;
            reg = ((modrm >> 3) & 7) | REX_R(s);
            if (prefixes & PREFIX_REPZ) {
                /* bndcl */
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                gen_bndck(s, decode, TCG_COND_LTU, cpu_bndl[reg]);
            } else if (prefixes & PREFIX_REPNZ) {
                /* bndcu */
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                TCGv_i64 notu = tcg_temp_new_i64();
                tcg_gen_not_i64(notu, cpu_bndu[reg]);
                gen_bndck(s, decode, TCG_COND_GTU, notu);
            } else if (prefixes & PREFIX_DATA) {
                /* bndmov -- from reg/mem */
                if (reg >= 4 || s->aflag == MO_16) {
                    goto illegal_op;
                }
                if (mod == 3) {
                    int reg2 = (modrm & 7) | REX_B(s);
                    if (reg2 >= 4) {
                        goto illegal_op;
                    }
                    if (s->flags & HF_MPX_IU_MASK) {
                        tcg_gen_mov_i64(cpu_bndl[reg], cpu_bndl[reg2]);
                        tcg_gen_mov_i64(cpu_bndu[reg], cpu_bndu[reg2]);
                    }
                } else {
                    gen_lea_modrm(s, decode);
                    if (CODE64(s)) {
                        tcg_gen_qemu_ld_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                        tcg_gen_addi_tl(s->A0, s->A0, 8);
                        tcg_gen_qemu_ld_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                    } else {
                        tcg_gen_qemu_ld_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                        tcg_gen_addi_tl(s->A0, s->A0, 4);
                        tcg_gen_qemu_ld_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                    }
                    /* bnd registers are now in-use */
                    gen_set_hflag(s, HF_MPX_IU_MASK);
                }
            } else if (mod != 3) {
                /* bndldx */
                AddressParts a = decode->mem;
                if (reg >= 4
                    || s->aflag == MO_16
                    || a.base < -1) {
                    goto illegal_op;
                }
                if (a.base >= 0) {
                    tcg_gen_addi_tl(s->A0, cpu_regs[a.base], a.disp);
                } else {
                    tcg_gen_movi_tl(s->A0, 0);
                }
                gen_lea_v_seg(s, s->A0, a.def_seg, s->override);
                if (a.index >= 0) {
                    tcg_gen_mov_tl(s->T0, cpu_regs[a.index]);
                } else {
                    tcg_gen_movi_tl(s->T0, 0);
                }
                if (CODE64(s)) {
                    gen_helper_bndldx64(cpu_bndl[reg], tcg_env, s->A0, s->T0);
                    tcg_gen_ld_i64(cpu_bndu[reg], tcg_env,
                                   offsetof(CPUX86State, mmx_t0.MMX_Q(0)));
                } else {
                    gen_helper_bndldx32(cpu_bndu[reg], tcg_env, s->A0, s->T0);
                    tcg_gen_ext32u_i64(cpu_bndl[reg], cpu_bndu[reg]);
                    tcg_gen_shri_i64(cpu_bndu[reg], cpu_bndu[reg], 32);
                }
                gen_set_hflag(s, HF_MPX_IU_MASK);
            }
        }
        break;
    case 0x11b:
        if (s->flags & HF_MPX_EN_MASK) {
            mod = (modrm >> 6) & 3;
            reg = ((modrm >> 3) & 7) | REX_R(s);
            if (mod != 3 && (prefixes & PREFIX_REPZ)) {
                /* bndmk */
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                AddressParts a = decode->mem;
                if (a.base >= 0) {
                    tcg_gen_extu_tl_i64(cpu_bndl[reg], cpu_regs[a.base]);
                    if (!CODE64(s)) {
                        tcg_gen_ext32u_i64(cpu_bndl[reg], cpu_bndl[reg]);
                    }
                } else if (a.base == -1) {
                    /* no base register has lower bound of 0 */
                    tcg_gen_movi_i64(cpu_bndl[reg], 0);
                } else {
                    /* rip-relative generates #ud */
                    goto illegal_op;
                }
                tcg_gen_not_tl(s->A0, gen_lea_modrm_1(s, decode->mem, false));
                if (!CODE64(s)) {
                    tcg_gen_ext32u_tl(s->A0, s->A0);
                }
                tcg_gen_extu_tl_i64(cpu_bndu[reg], s->A0);
                /* bnd registers are now in-use */
                gen_set_hflag(s, HF_MPX_IU_MASK);
                break;
            } else if (prefixes & PREFIX_REPNZ) {
                /* bndcn */
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                gen_bndck(s, decode, TCG_COND_GTU, cpu_bndu[reg]);
            } else if (prefixes & PREFIX_DATA) {
                /* bndmov -- to reg/mem */
                if (reg >= 4 || s->aflag == MO_16) {
                    goto illegal_op;
                }
                if (mod == 3) {
                    int reg2 = (modrm & 7) | REX_B(s);
                    if (reg2 >= 4) {
                        goto illegal_op;
                    }
                    if (s->flags & HF_MPX_IU_MASK) {
                        tcg_gen_mov_i64(cpu_bndl[reg2], cpu_bndl[reg]);
                        tcg_gen_mov_i64(cpu_bndu[reg2], cpu_bndu[reg]);
                    }
                } else {
                    gen_lea_modrm(s, decode);
                    if (CODE64(s)) {
                        tcg_gen_qemu_st_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                        tcg_gen_addi_tl(s->A0, s->A0, 8);
                        tcg_gen_qemu_st_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                    } else {
                        tcg_gen_qemu_st_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                        tcg_gen_addi_tl(s->A0, s->A0, 4);
                        tcg_gen_qemu_st_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                    }
                }
            } else if (mod != 3) {
                /* bndstx */
                AddressParts a = decode->mem;
                if (reg >= 4
                    || s->aflag == MO_16
                    || a.base < -1) {
                    goto illegal_op;
                }
                if (a.base >= 0) {
                    tcg_gen_addi_tl(s->A0, cpu_regs[a.base], a.disp);
                } else {
                    tcg_gen_movi_tl(s->A0, 0);
                }
                gen_lea_v_seg(s, s->A0, a.def_seg, s->override);
                if (a.index >= 0) {
                    tcg_gen_mov_tl(s->T0, cpu_regs[a.index]);
                } else {
                    tcg_gen_movi_tl(s->T0, 0);
                }
                if (CODE64(s)) {
                    gen_helper_bndstx64(tcg_env, s->A0, s->T0,
                                        cpu_bndl[reg], cpu_bndu[reg]);
                } else {
                    gen_helper_bndstx32(tcg_env, s->A0, s->T0,
                                        cpu_bndl[reg], cpu_bndu[reg]);
                }
            }
        }
        break;
    default:
        g_assert_not_reached();
    }
    return;
 illegal_op:
    gen_illegal_opcode(s);
}

#include "decode-new.c.inc"

/*
 * An insn's unwind data as x86_restore_state_to_opc and the fault path
 * read it, from a cached translation (tcg-cache.h): a CC_OP that
 * cc_compute_all implements at this target's width;
 * X86_INSN_RMW the only flag below the mask of YMM registers, which must
 * exist.
 */
static bool x86_cache_cc_op_ok(uint64_t op)
{
    /*
     * The sized groups up to CCMP, at this target's widths; of POPCNT and
     * SBB_SELF only their aliases.  Not by their low bits: the aliases
     * restart the enum's count, so after them the groups aren't aligned
     * to 4 on every target (on i386, CC_OP_DYNAMIC is CC_OP_SBB_SELFQ__).
     */
    if (op <= CC_OP_ADCOX || op == CC_OP_DYNAMIC || op == CC_OP_POPCNT
        || op == CC_OP_SBB_SELF) {
        return true;
    }
    /* A lazy rotate: its earlier operation in bits 8 to 15. */
    if ((op & 0xff) == CC_OP_COX && !(op >> 16)) {
        op >>= 8;
        return cc_op_cox_base(op) && (op & 3) <= MO_TL;
    }
    return op >= CC_OP_FIRST_BWLQ && op <= CC_OP_CCMPQ && (op & 3) <= MO_TL;
}

/* Inside the numeric range, but not implemented (testing). */
static const uint64_t x86_cache_bad_cc_ops[] = {
    CC_OP_POPCNTB__, CC_OP_POPCNTW__, CC_OP_SBB_SELFB__, CC_OP_SBB_SELFW__,
#ifdef TARGET_X86_64
    CC_OP_POPCNTL__, CC_OP_SBB_SELFL__,
#else
    CC_OP_ADDQ, CC_OP_CCMPQ,
#endif
    CC_OP_DYNAMIC + 1, CC_OP_DECLQ,
};

static bool x86_cache_insn_ok(const uint64_t *data, bool pcrel)
{
    uint64_t ymmh = data[2] >> X86_INSN_YMMH_SHIFT;

    return x86_cache_cc_op_ok(data[1])
           && !(data[2] & ((1ull << X86_INSN_YMMH_SHIFT) - 1)
                & ~(uint64_t)X86_INSN_RMW)
           && ymmh < (1ull << CPU_NB_REGS)
           && (!pcrel || data[0] < TARGET_PAGE_SIZE);
}

void tcg_x86_init(void)
{
    static const char reg_names[CPU_NB_EREGS][4] = {
#ifdef TARGET_X86_64
        [R_EAX] = "rax",
        [R_EBX] = "rbx",
        [R_ECX] = "rcx",
        [R_EDX] = "rdx",
        [R_ESI] = "rsi",
        [R_EDI] = "rdi",
        [R_EBP] = "rbp",
        [R_ESP] = "rsp",
        [8]  = "r8",
        [9]  = "r9",
        [10] = "r10",
        [11] = "r11",
        [12] = "r12",
        [13] = "r13",
        [14] = "r14",
        [15] = "r15",
        [16] = "r16",
        [17] = "r17",
        [18] = "r18",
        [19] = "r19",
        [20] = "r20",
        [21] = "r21",
        [22] = "r22",
        [23] = "r23",
        [24] = "r24",
        [25] = "r25",
        [26] = "r26",
        [27] = "r27",
        [28] = "r28",
        [29] = "r29",
        [30] = "r30",
        [31] = "r31",
#else
        [R_EAX] = "eax",
        [R_EBX] = "ebx",
        [R_ECX] = "ecx",
        [R_EDX] = "edx",
        [R_ESI] = "esi",
        [R_EDI] = "edi",
        [R_EBP] = "ebp",
        [R_ESP] = "esp",
#endif
    };
    static const char eip_name[] = {
#ifdef TARGET_X86_64
        "rip"
#else
        "eip"
#endif
    };
    static const char seg_base_names[6][8] = {
        [R_CS] = "cs_base",
        [R_DS] = "ds_base",
        [R_ES] = "es_base",
        [R_FS] = "fs_base",
        [R_GS] = "gs_base",
        [R_SS] = "ss_base",
    };
    static const char bnd_regl_names[4][8] = {
        "bnd0_lb", "bnd1_lb", "bnd2_lb", "bnd3_lb"
    };
    static const char bnd_regu_names[4][8] = {
        "bnd0_ub", "bnd1_ub", "bnd2_ub", "bnd3_ub"
    };
    int i;

    cpu_cc_op = tcg_global_mem_new_i32(tcg_env,
                                       offsetof(CPUX86State, cc_op), "cc_op");
    cpu_cc_dst = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, cc_dst),
                                    "cc_dst");
    cpu_cc_src = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, cc_src),
                                    "cc_src");
    cpu_cc_src2 = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, cc_src2),
                                     "cc_src2");
    cpu_cc_dst2 = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, cc_dst2),
                                     "cc_dst2");
    cpu_eip = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, eip), eip_name);
    tcg_retsp_off = offsetof(CPUX86State, retsp);
    tcg_retep_off = offsetof(CPUX86State, retep);
#ifdef TARGET_X86_64
    tcg_retstack_addr64 = true;
#endif
    tcg_chain_dead_add(tcgv_i32_temp(cpu_cc_op));
    tcg_chain_dead_add(tcgv_tl_temp(cpu_cc_dst));
    tcg_chain_dead_add(tcgv_tl_temp(cpu_cc_src));
    tcg_chain_dead_add(tcgv_tl_temp(cpu_cc_src2));
    tcg_chain_dead_add(tcgv_tl_temp(cpu_cc_dst2));
    /*
     * The inputs of the lazy flags: a guest access needn't keep those no
     * later insn reads (x-faultflags=loose).  CC_OP stays exact: a lazy
     * INC/DEC's state lives in it, which the insn records can't restore.
     */
    tcg_global_fault_optional(tcgv_tl_temp(cpu_cc_dst));
    tcg_global_fault_optional(tcgv_tl_temp(cpu_cc_src));
    tcg_global_fault_optional(tcgv_tl_temp(cpu_cc_src2));
    tcg_global_fault_optional(tcgv_tl_temp(cpu_cc_dst2));
#ifndef TARGET_X86_64
    tcg_guest_addr32 = true;
#endif

    for (i = 0; i < CPU_NB_EREGS; ++i) {
        cpu_regs[i] = tcg_global_mem_new(tcg_env,
                                         offsetof(CPUX86State, regs[i]),
                                         reg_names[i]);
    }

#ifndef CONFIG_USER_ONLY
    /*
     * With tcg_pin_pc, EIP first: in system mode TBs are PC-relative, and
     * every exit adds its displacement to EIP; the next TB reads it.
     */
    if (tcg_pin_user && tcg_pin_pc) {
        tcg_temp_pin(tcgv_tl_temp(cpu_eip));
    }
#endif

    /*
     * With tcg_pin_user, as many general registers as the backend allows
     * stay in host registers across TBs, the most used first: summed over
     * compilers, an interpreter and image code, these load and store most
     * at block boundaries.  A 32-bit guest has only the first eight.
     */
    if (tcg_pin_user) {
        static const int pin_order[] = {
            R_ESP, R_EAX, R_EDI, R_EBX, R_EDX, R_ECX, 12, R_ESI,
            14, R_EBP, 15, 13, 9, 10, 8, 11,
        };

        for (i = 0; i < ARRAY_SIZE(pin_order); ++i) {
            if (pin_order[i] < CPU_NB_REGS &&
                !tcg_temp_pin(tcgv_tl_temp(cpu_regs[pin_order[i]]))) {
                break;
            }
        }
        /*
         * With tcg_pin_cc, CC_OP after them, if a register is left: every
         * exit sets it, most TBs that read the flags read it.
         */
        if (tcg_pin_cc && i == ARRAY_SIZE(pin_order)) {
            tcg_temp_pin(tcgv_i32_temp(cpu_cc_op));
        }
        /*
         * With tcg_cc_regs, CC_DST and CC_SRC in host registers between
         * TBs: a TB that sets the flags leaves them for the next, and one
         * that reads them first doesn't load them.  With tcg_cc_op_reg,
         * CC_OP too, unless it is pinned: no store of it at block ends.
         */
        if (tcg_cc_regs &&
            tcg_boundary_global_add(tcgv_tl_temp(cpu_cc_dst))) {
            bool both = tcg_boundary_global_add(tcgv_tl_temp(cpu_cc_src));

            tcg_debug_assert(both);
            if (tcg_cc_op_reg && !tcgv_i32_temp(cpu_cc_op)->pinned) {
                tcg_boundary_global_add(tcgv_i32_temp(cpu_cc_op));
            }
        }
    }

    for (i = 0; i < 6; ++i) {
        cpu_seg_base[i]
            = tcg_global_mem_new(tcg_env,
                                 offsetof(CPUX86State, segs[i].base),
                                 seg_base_names[i]);
    }

    for (i = 0; i < 4; ++i) {
        cpu_bndl[i]
            = tcg_global_mem_new_i64(tcg_env,
                                     offsetof(CPUX86State, bnd_regs[i].lb),
                                     bnd_regl_names[i]);
        cpu_bndu[i]
            = tcg_global_mem_new_i64(tcg_env,
                                     offsetof(CPUX86State, bnd_regs[i].ub),
                                     bnd_regu_names[i]);
    }

    /*
     * With tcg_vecglobal, the low 128 bits of each xmm register as a
     * vector global; whole-register loads and stores become moves of it.
     * With tcg_pin_vec too, they stay in host registers across TBs.
     */
    if (tcg_vecglobal) {
        static const char xmm_names[CPU_NB_REGS][6] = {
            "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
#ifdef TARGET_X86_64
            "xmm8", "xmm9", "xmm10", "xmm11",
            "xmm12", "xmm13", "xmm14", "xmm15",
#endif
        };

        for (i = 0; i < CPU_NB_REGS; ++i) {
            TCGv_vec v = tcg_global_mem_new_vec(tcg_env,
                                    offsetof(CPUX86State, xmm_regs[i].ZMM_X(0)),
                                    TCG_TYPE_V128, xmm_names[i]);

            if (v && tcg_pin_user && tcg_pin_vec) {
                tcg_temp_pin(tcgv_vec_temp(v));
            }
        }
    }

    /*
     * With tcg_ymmglobal, the upper 128 bits of each ymm register too, so
     * that 256-bit AVX code, which hosts without 256-bit vectors run as
     * two 128-bit halves, keeps both halves in host registers.
     */
    if (tcg_vecglobal && tcg_ymmglobal) {
        static const char ymmh_names[CPU_NB_REGS][7] = {
            "ymm0h", "ymm1h", "ymm2h", "ymm3h",
            "ymm4h", "ymm5h", "ymm6h", "ymm7h",
#ifdef TARGET_X86_64
            "ymm8h", "ymm9h", "ymm10h", "ymm11h",
            "ymm12h", "ymm13h", "ymm14h", "ymm15h",
#endif
        };

        for (i = 0; i < CPU_NB_REGS; ++i) {
            tcg_global_mem_new_vec(tcg_env,
                                   offsetof(CPUX86State, xmm_regs[i].ZMM_X(1)),
                                   TCG_TYPE_V128, ymmh_names[i]);
        }
    }

    /* xmm_t0 and mmx_t0 hold an operand only within one instruction. */
    tcg_set_env_scratch(offsetof(CPUX86State, xmm_t0),
                        offsetof(CPUX86State, mmx_t0) + sizeof(MMXReg)
                        - offsetof(CPUX86State, xmm_t0));
    tcg_cache_insn_ok = x86_cache_insn_ok;
    tcg_cache_insn_bad = x86_cache_bad_cc_ops;
    tcg_cache_insn_nbad = ARRAY_SIZE(x86_cache_bad_cc_ops);
}

/* The CPUID feature words the decoder and code generation check. */
static void x86_init_cpuid_features(DisasContext *dc, CPUX86State *env)
{
    dc->cpuid_features = env->features[FEAT_1_EDX];
    dc->cpuid_ext_features = env->features[FEAT_1_ECX];
    dc->cpuid_ext2_features = env->features[FEAT_8000_0001_EDX];
    dc->cpuid_ext3_features = env->features[FEAT_8000_0001_ECX];
    dc->cpuid_7_0_ebx_features = env->features[FEAT_7_0_EBX];
    dc->cpuid_7_0_ecx_features = env->features[FEAT_7_0_ECX];
    dc->cpuid_7_1_eax_features = env->features[FEAT_7_1_EAX];
    dc->cpuid_xsave_features = env->features[FEAT_XSAVE];
}

static void i386_tr_init_disas_context(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);
    CPUX86State *env = cpu_env(cpu);
    uint32_t flags = dc->base.tb->flags;
    uint32_t cflags = tb_cflags(dc->base.tb);
    int cpl = (flags >> HF_CPL_SHIFT) & 3;
    int iopl = (flags >> IOPL_SHIFT) & 3;

#ifdef HOST_AARCH64
    if (unlikely(getenv("XTCG_DT_COMPILE"))) {
        /* Development: the direct translator's compile tool. */
        xtd_compile_tool(env, flags, getenv("XTCG_DT_COMPILE"));
    }
#endif
    dc->fetch = NULL;
#ifndef CONFIG_USER_ONLY
    dc->fp_runtime = tcg_fpcheck_runtime;
    dc->iopl_runtime = tcg_iopl_runtime && !(flags & HF_VM_MASK);
#else
    dc->fp_runtime = false;
    dc->iopl_runtime = false;
#endif
    dc->fp_clear = 0;
    dc->fp_entry_label = NULL;
    dc->fp_entry_mask = 0;
    dc->fence_insn = false;

    /* The base, without a tcg_ccentry key (tb_entry_key). */
    dc->cs_base = (uint32_t)dc->base.tb->cs_base;
    dc->pc_save = dc->base.pc_next;
    dc->flags = flags;
#ifndef CONFIG_USER_ONLY
    dc->cpl = cpl;
    dc->iopl = iopl;
#endif

    /* We make some simplifying assumptions; validate they're correct. */
    g_assert(PE(dc) == ((flags & HF_PE_MASK) != 0));
    g_assert(CPL(dc) == cpl);
    g_assert(IOPL(dc) == iopl);
    g_assert(VM86(dc) == ((flags & HF_VM_MASK) != 0));
    g_assert(CODE32(dc) == ((flags & HF_CS32_MASK) != 0));
    g_assert(CODE64(dc) == ((flags & HF_CS64_MASK) != 0));
    g_assert(SS32(dc) == ((flags & HF_SS32_MASK) != 0));
    g_assert(LMA(dc) == ((flags & HF_LMA_MASK) != 0));
    g_assert(ADDSEG(dc) == ((flags & HF_ADDSEG_MASK) != 0));
    g_assert(SVME(dc) == ((flags & HF_SVME_MASK) != 0));
    g_assert(GUEST(dc) == ((flags & HF_GUEST_MASK) != 0));

    dc->cc_op = CC_OP_DYNAMIC;
    dc->cox_base = CC_OP_DYNAMIC;
    dc->in_insn = false;
    dc->nzcv_on = tcg_nzcv && !tcg_ctx->nzcv_retry;
    dc->nzcv_pending = dc->nzcv_valid = false;
    dc->cc_op_dirty = false;
    /* The block is translated when it is first entered. */
    dc->cc_op_guess = tcg_flags_guess ? env->cc_op : CC_OP_DYNAMIC;
    dc->ymmh_pending = 0;
    /* select memory access functions */
    dc->mem_index = cpu_mmu_index(cpu, false);
    x86_init_cpuid_features(dc, env);
    dc->jmp_direct = false;
    dc->rs_call = dc->rs_ret = false;
    dc->rs_land_unlinked = false;
    dc->rs_key = NULL;
    dc->jmp_opt = !((cflags & CF_NO_GOTO_TB) ||
                    (flags & (HF_RF_MASK | HF_TF_MASK | HF_INHIBIT_IRQ_MASK)));

    dc->T0 = tcg_temp_new();
    dc->T1 = tcg_temp_new();
    dc->A0 = tcg_temp_new();

    dc->cc_srcT = NULL;

    /*
     * A keyed TB (tcg_ccentry) starts with the flags state of the jumps
     * that link to it, which they didn't store: the operands are in their
     * globals, cc_op only here (i386_tr_tb_start finishes the state).
     */
    if (tb_entry_key(dc->base.tb)) {
        dc->cc_op = tb_entry_key(dc->base.tb) - 1;
        dc->cc_op_dirty = true;
    }
}

static void i386_tr_tb_start(DisasContextBase *db, CPUState *cpu)
{
    DisasContext *dc = container_of(db, DisasContext, base);

    dc->sha_forms_made = 0;

    /*
     * The CR0 check on entry (gen_check_cr0_fp), its mask filled in by
     * i386_tr_tb_stop; with no FPU or SIMD insn it stays 0 and
     * i386_tr_tb_stop removes the check.
     */
    if (dc->fp_runtime && db->max_insns > 1) {
        TCGv_i32 t = tcg_temp_new_i32();

        dc->fp_entry_label = gen_new_label();
        tcg_gen_ld_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        tcg_gen_and_i32(t, t, tcg_constant_i32(0));
        dc->fp_entry_and = tcg_last_op();
        tcg_gen_brcondi_i32(TCG_COND_NE, t, 0, dc->fp_entry_label);
    }
    dc->cc_entry_op = tcg_last_op();
    dc->cc_entry_done = dc->cc_entry_dead = false;
}

static void i386_tr_insn_start(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);
    target_ulong pc_arg = dc->base.pc_next;

    if (dcbase->plugin_enabled) {
        gen_update_cc_op(dc);
    }
    /*
     * A keyed TB's SUB: its first operand rebuilt, as a region block's,
     * after the loop label, so on every iteration of a loop back here.
     */
    if (dcbase->num_insns == 1 && tb_entry_key(dcbase->tb) &&
        (cc_op_live(dc->cc_op) & USES_CC_SRCT)) {
        dc->cc_srcT = tcg_temp_new();
        tcg_gen_add_tl(dc->cc_srcT, cpu_cc_dst, cpu_cc_src);
    }
    dc->prev_insn_start = dc->base.insn_start;
    dc->prev_insn_end = tcg_last_op();
    if (tb_cflags(dcbase->tb) & CF_PCREL) {
        pc_arg &= ~TARGET_PAGE_MASK;
    }
    /* A lazy INC/DEC's CC_OP is already in env, set at run time. */
    tcg_gen_insn_start(pc_arg,
                       cc_op_lazy(dc->cc_op) ? CC_OP_DYNAMIC :
                       dc->cc_op == CC_OP_COX ?
                       CC_OP_COX | dc->cox_base << 8 : dc->cc_op,
                       (uint64_t)dc->ymmh_pending << X86_INSN_YMMH_SHIFT);
}

static void i386_tr_translate_insn(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);
    bool orig_cc_op_dirty = dc->cc_op_dirty;
    CCOp orig_cc_op = dc->cc_op;
    target_ulong orig_pc_save = dc->pc_save;
    uint16_t orig_ymmh_pending = dc->ymmh_pending;

#ifdef TARGET_VSYSCALL_PAGE
    /*
     * Detect entry into the vsyscall page and invoke the syscall.
     */
    if ((dc->base.pc_next & TARGET_PAGE_MASK) == TARGET_VSYSCALL_PAGE) {
        gen_exception(dc, EXCP_VSYSCALL);
        dc->base.pc_next = dc->pc + 1;
        return;
    }
#endif

    dc->after_fence = dc->fence_insn;
    dc->nzcv_pending = false;
    dc->fence_insn = false;

    switch (sigsetjmp(dc->jmpbuf, 0)) {
    case 0:
        dc->in_insn = true;
        disas_insn(dc, cpu);
        dc->in_insn = false;
        break;
    case 1:
        dc->in_insn = false;
        gen_exception_gpf(dc);
        break;
    case 2:
        dc->in_insn = false;
        /* Restore state that may affect the next instruction. */
        dc->pc = dc->base.pc_next;
        assert(dc->cc_op_dirty == orig_cc_op_dirty);
        assert(dc->cc_op == orig_cc_op);
        assert(dc->pc_save == orig_pc_save);
        dc->ymmh_pending = orig_ymmh_pending;
        dc->base.num_insns--;
        tcg_remove_ops_after(dc->prev_insn_end);
        dc->sha_forms_made = 0;
        dc->base.insn_start = dc->prev_insn_start;
        dc->base.is_jmp = DISAS_TOO_MANY;
        return;
    default:
        g_assert_not_reached();
    }

    /*
     * Instruction decoding completed (possibly with #GP if the
     * 15-byte boundary was exceeded).
     */
    dc->base.pc_next = dc->pc;
    if (dc->base.is_jmp == DISAS_NEXT) {
        if (dc->flags & (HF_TF_MASK | HF_INHIBIT_IRQ_MASK)) {
            /*
             * If single step mode, we generate only one instruction and
             * generate an exception.
             * If irq were inhibited with HF_INHIBIT_IRQ_MASK, we clear
             * the flag and abort the translation to give the irqs a
             * chance to happen.
             */
            dc->base.is_jmp = DISAS_EOB_NEXT;
        } else if (!translator_in_tb_pages(&dc->base, dc->base.pc_next)) {
            dc->base.is_jmp = DISAS_TOO_MANY;
        }
    }
}

static void i386_tr_tb_stop(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);

    dc->base.tb->chain_dead_in = dc->cc_entry_done && dc->cc_entry_dead;
    if (dc->base.is_jmp != DISAS_NORETURN) {
        gen_vexzero_flush(dc);
    }
    assert(!dc->ymmh_pending);

    switch (dc->base.is_jmp) {
    case DISAS_NORETURN:
        /*
         * Most instructions should not use DISAS_NORETURN, as that suppresses
         * the handling of hflags normally done by gen_eob().  We can
         * get here:
         * - for exception and interrupts
         * - for jump optimization (which is disabled by INHIBIT_IRQ/RF/TF)
         * - for VMRUN because RF/TF handling for the host is done after vmexit,
         *   and INHIBIT_IRQ is loaded from the VMCB
         * - for HLT/PAUSE/MWAIT to exit the main loop with specific EXCP_* values;
         *   the helpers handle themselves the tasks normally done by gen_eob().
         */
        break;
    case DISAS_TOO_MANY:
        gen_update_cc_op_exit(dc);
        gen_jmp_rel_csize(dc, 0, 0);
        break;
    case DISAS_EOB_NEXT:
    case DISAS_EOB_INHIBIT_IRQ:
        assert(dc->base.pc_next == dc->pc);
        gen_update_eip_cur(dc);
        /* fall through */
    case DISAS_EOB_ONLY:
    case DISAS_EOB_RECHECK_TF:
    case DISAS_JUMP:
    case DISAS_JUMP_FAR:
        gen_eob(dc, dc->base.is_jmp);
        break;
    default:
        g_assert_not_reached();
    }

#ifndef CONFIG_USER_ONLY
    /*
     * The entry check covers the whole TB: in a multi-block region, finish
     * it after the last block, once every block has added to its mask.
     */
    if (dc->fp_entry_label && !translator_region_more(dcbase)) {
        if (!dc->fp_entry_mask) {
            /* No insn checks CR0: drop the entry check and its fallback. */
            TCGOp *ld = QTAILQ_PREV(dc->fp_entry_and, link);
            TCGOp *br = QTAILQ_NEXT(dc->fp_entry_and, link);

            tcg_debug_assert(ld->opc == INDEX_op_ld &&
                             br->opc == INDEX_op_brcond);
            tcg_op_remove(tcg_ctx, br);
            tcg_op_remove(tcg_ctx, dc->fp_entry_and);
            tcg_op_remove(tcg_ctx, ld);
        } else {
            dc->fp_entry_and->args[2] =
                tcgv_i32_arg(tcg_constant_i32(dc->fp_entry_mask));
            gen_set_label(dc->fp_entry_label);
            gen_helper_cr0_fallback(tcg_env);
        }
    }
#endif
}

/*
 * Another block of a multi-block region: every jump into it leaves cc_op
 * in env (gen_jmp_rel runs with cc_op clean) and, with CF_PCREL, cpu_eip
 * at the block's pc.  If every jump leaves the same CC operation
 * (translator_region_entry), the block starts with it, as straight-line
 * code after the jump would: the flags globals hold its operands.  A SUB's
 * first operand, a temp, is rebuilt: CC_DST + CC_SRC, exact in the
 * operation's width, which is all its consumers read.
 */
static void i386_tr_block_start(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);
    int entry = translator_region_entry(dcbase);

    dc->cc_op = entry < 0 ? CC_OP_DYNAMIC : entry;
    dc->nzcv_valid = false;
    dc->cc_op_dirty = false;
    assert(!dc->ymmh_pending);
    dc->cc_srcT = NULL;
    if (cc_op_live(dc->cc_op) & USES_CC_SRCT) {
        dc->cc_srcT = tcg_temp_new();
        tcg_gen_add_tl(dc->cc_srcT, cpu_cc_dst, cpu_cc_src);
    }
    dc->pc = dc->base.pc_next;
    dc->pc_save = dc->base.pc_next;
}

static const TranslatorOps i386_tr_ops = {
    .init_disas_context = i386_tr_init_disas_context,
    .tb_start           = i386_tr_tb_start,
    .insn_start         = i386_tr_insn_start,
    .translate_insn     = i386_tr_translate_insn,
    .tb_stop            = i386_tr_tb_stop,
    .block_start        = i386_tr_block_start,
    .edge_checks        = true,
};

void x86_translate_code(CPUState *cpu, TranslationBlock *tb,
                        int *max_insns, vaddr pc, void *host_pc)
{
    DisasContext dc;
    TCGType addr_type = TCG_TYPE_VA;

#ifdef TARGET_X86_64
    /*
     * Outside long mode every linear address, and every TLB entry's, fits
     * in 32 bits (the TLB is flushed when long mode is entered or left).
     */
    if (tcg_addr32 && !(tb->flags & HF_LMA_MASK)) {
        addr_type = TCG_TYPE_I32;
    }
#endif
    translator_loop(cpu, tb, max_insns, pc, host_pc, &i386_tr_ops, &dc.base,
                    addr_type);
}

X86DecodeResult x86_decode_insn(CPUX86State *env, vaddr pc, uint32_t hflags,
                                const X86FetchOps *fetch, void *opaque,
                                X86DecodeState *ds, X86DecodedInsn *decode,
                                int *len)
{
    /* No translation block: only what decoding reads is set. */
    DisasContext dc = { };
    X86DecodeResult r;
    bool accept_lock;
    int jmp;

    dc.base.pc_next = pc;
    dc.base.num_insns = 1;      /* no later instruction to keep in the TB */
    dc.flags = hflags;
    dc.fetch = fetch;
    dc.fetch_opaque = opaque;
    x86_init_cpuid_features(&dc, env);

    jmp = sigsetjmp(dc.jmpbuf, 0);
    if (jmp) {
        /* 2, a later instruction crossing out of the TB, can't happen. */
        assert(jmp == 1 || jmp == X86_FETCH_FAULT);
        return jmp == X86_FETCH_FAULT ? X86_DECODE_FETCH_FAULT
                                      : X86_DECODE_TOO_LONG;
    }
    r = x86_decode(&dc, env, decode, &accept_lock);
    *ds = dc.ds;
    *len = dc.pc - pc;
    return r;
}

XtdOp x86_direct_op(const X86DecodedInsn *decode, XtdExt *ext)
{
    static const struct {
        X86GenFunc gen;
        XtdOp op;
    } map[] = {
        { gen_MOV, XTD_MOV }, { gen_LEA, XTD_LEA },
        { gen_ADD, XTD_ADD }, { gen_SUB, XTD_SUB },
        { gen_AND, XTD_AND }, { gen_OR, XTD_OR }, { gen_XOR, XTD_XOR },
        { gen_CMP, XTD_CMP }, { gen_TEST, XTD_TEST },
        { gen_INC, XTD_INC }, { gen_DEC, XTD_DEC },
        { gen_NEG, XTD_NEG }, { gen_NOT, XTD_NOT },
        { gen_IMUL3, XTD_IMUL3 }, { gen_BEXTR, XTD_BEXTR },
        { gen_SHL, XTD_SHL }, { gen_SHR, XTD_SHR }, { gen_SAR, XTD_SAR },
        { gen_Jcc, XTD_JCC }, { gen_JMP, XTD_JMP },
        { gen_PUSH, XTD_PUSH }, { gen_POP, XTD_POP },
        { gen_CALL, XTD_CALL }, { gen_CALL_m, XTD_CALLM },
        { gen_RET, XTD_RET }, { gen_JMP_m, XTD_JMPM },
        { gen_CMOVcc, XTD_CMOV },
        { gen_SETcc, XTD_SETCC }, { gen_BT, XTD_BT },
        { gen_CBW, XTD_CBW }, { gen_CWD, XTD_CWD },
        { gen_ADC, XTD_ADC }, { gen_SBB, XTD_SBB },
        { gen_MOVDQ, XTD_MOVDQ }, { gen_PSHUFD, XTD_PSHUFD },
        { gen_PSHUFB, XTD_PSHUFB }, { gen_PSLLDQ_i, XTD_PSLLDQ },
        { gen_MOVD_to, XTD_MOVD_TO }, { gen_PADDD, XTD_PADDD },
        { gen_PXOR, XTD_PXOR }, { gen_VEXTRACTPS, XTD_EXTRACTPS },
        { gen_SHA1RNDS4, XTD_SHA1RNDS4 }, { gen_SHA1NEXTE, XTD_SHA1NEXTE },
        { gen_SHA1MSG1, XTD_SHA1MSG1 }, { gen_SHA1MSG2, XTD_SHA1MSG2 },
        { gen_ROL, XTD_ROL }, { gen_ROR, XTD_ROR },
        { gen_BSF, XTD_BSF }, { gen_BSR, XTD_BSR },
        { gen_TZCNT, XTD_TZCNT }, { gen_LZCNT, XTD_LZCNT },
        { gen_BSWAP, XTD_BSWAP }, { gen_MUL, XTD_MUL }, { gen_IMUL, XTD_IMUL1 },
        { gen_DIV, XTD_DIV }, { gen_IDIV, XTD_IDIV },
        { gen_BTC, XTD_BTC }, { gen_BTS, XTD_BTS }, { gen_BTR, XTD_BTR },
        { gen_MOVQ, XTD_MOVQ }, { gen_MOVD_from, XTD_MOVD_FROM },
        { gen_PUNPCKLBW, XTD_PUNPCKLBW }, { gen_PUNPCKLWD, XTD_PUNPCKLWD },
        { gen_PUNPCKLDQ, XTD_PUNPCKLDQ }, { gen_PUNPCKLQDQ, XTD_PUNPCKLQDQ },
        { gen_PUNPCKHBW, XTD_PUNPCKHBW }, { gen_PUNPCKHWD, XTD_PUNPCKHWD },
        { gen_PUNPCKHDQ, XTD_PUNPCKHDQ }, { gen_PUNPCKHQDQ, XTD_PUNPCKHQDQ },
        { gen_PCMPEQB, XTD_PCMPEQB }, { gen_PCMPEQW, XTD_PCMPEQW },
        { gen_PCMPEQD, XTD_PCMPEQD }, { gen_PCMPEQQ, XTD_PCMPEQQ },
        { gen_PADDQ, XTD_PADDQ }, { gen_VSHUF, XTD_SHUF },
        { gen_PMOVMSKB, XTD_PMOVMSKB }, { gen_MOVMSK, XTD_MOVMSK },
        { gen_PSHUFLW, XTD_PSHUFLW }, { gen_PSHUFHW, XTD_PSHUFHW },
        { gen_PADDB, XTD_PADDB }, { gen_PADDW, XTD_PADDW },
        { gen_PSUBB, XTD_PSUBB }, { gen_PSUBW, XTD_PSUBW },
        { gen_PSUBD, XTD_PSUBD }, { gen_PSUBQ, XTD_PSUBQ },
        { gen_PAND, XTD_PAND }, { gen_PANDN, XTD_PANDN }, { gen_POR, XTD_POR },
        { gen_PEXTRW, XTD_PEXTRW }, { gen_PEXTRB, XTD_PEXTR },
        { gen_PEXTR, XTD_PEXTR },
        { gen_VMOVSS_ld, XTD_MOVSS_LD }, { gen_VMOVSD_ld, XTD_MOVSD_LD },
        { gen_VMOVSS_st, XTD_MOVSS_ST }, { gen_VMOVLPx_st, XTD_MOVLP_ST },
        { gen_VMOVHPx_st, XTD_MOVHP_ST }, { gen_VMOVSS, XTD_MOVSS_RR },
        { gen_VMOVLPx, XTD_MOVSD_RR }, { gen_VMOVLPx_ld, XTD_MOVLP_LD },
        { gen_VMOVHPx_ld, XTD_MOVHP_LD }, { gen_VMOVLHPS, XTD_MOVLHPS },
        { gen_VMOVHLPS, XTD_MOVHLPS },
        { gen_VUNPCKLPx, XTD_UNPCKLP }, { gen_VUNPCKHPx, XTD_UNPCKHP },
        { gen_VADD, XTD_FADD }, { gen_VSUB, XTD_FSUB },
        { gen_VMUL, XTD_FMUL }, { gen_VDIV, XTD_FDIV },
        { gen_VMIN, XTD_FMIN }, { gen_VMAX, XTD_FMAX },
        { gen_VSQRT, XTD_FSQRT },
        { gen_VCVTSI2Sx, XTD_CVTSI2SX }, { gen_VCVTTSx2SI, XTD_CVTTSX2SI },
        { gen_VCVTSS2SD, XTD_CVTSS2SD }, { gen_VCVTSD2SS, XTD_CVTSD2SS },
        { gen_VUCOMI, XTD_UCOMI }, { gen_VCOMI, XTD_COMI },
        { gen_VCMP, XTD_FCMP },
        { gen_VCVTDQ2PD, XTD_CVTDQ2PD }, { gen_VCVTTPD2DQ, XTD_CVTTPD2DQ },
        { gen_VCVTPD2DQ, XTD_CVTPD2DQ },
        { gen_VFMADD231Sx, XTD_FMADD231 }, { gen_VFMADD213Sx, XTD_FMADD213 },
        { gen_VFMADD132Sx, XTD_FMADD132 },
        { gen_VFNMADD231Sx, XTD_FNMADD231 },
        { gen_VFNMADD213Sx, XTD_FNMADD213 },
        { gen_VFNMADD132Sx, XTD_FNMADD132 },
        { gen_VFMSUB231Sx, XTD_FMSUB231 }, { gen_VFMSUB213Sx, XTD_FMSUB213 },
        { gen_VFMSUB132Sx, XTD_FMSUB132 },
        { gen_VFNMSUB231Sx, XTD_FNMSUB231 },
        { gen_VFNMSUB213Sx, XTD_FNMSUB213 },
        { gen_VFNMSUB132Sx, XTD_FNMSUB132 },
        { gen_PCMPGTB, XTD_PCMPGTB }, { gen_PCMPGTW, XTD_PCMPGTW },
        { gen_PCMPGTD, XTD_PCMPGTD }, { gen_PCMPGTQ, XTD_PCMPGTQ },
        { gen_PACKSSWB, XTD_PACKSSWB }, { gen_PACKSSDW, XTD_PACKSSDW },
        { gen_PACKUSWB, XTD_PACKUSWB }, { gen_VPACKUSDW, XTD_PACKUSDW },
        { gen_PSRLW_i, XTD_PSRLW_I }, { gen_PSRLD_i, XTD_PSRLD_I },
        { gen_PSRLQ_i, XTD_PSRLQ_I }, { gen_PSRAW_i, XTD_PSRAW_I },
        { gen_PSRAD_i, XTD_PSRAD_I }, { gen_PSLLW_i, XTD_PSLLW_I },
        { gen_PSLLD_i, XTD_PSLLD_I }, { gen_PSLLQ_i, XTD_PSLLQ_I },
        { gen_PSRLDQ_i, XTD_PSRLDQ },
        { gen_VZEROUPPER, XTD_VZEROUPPER },
        { gen_VBROADCASTx128, XTD_VBROADCAST128 },
        { gen_VINSERTx128, XTD_VINSERT128 },
        { gen_VEXTRACTx128, XTD_VEXTRACT128 },
        { gen_VPERM2x128, XTD_VPERM2X128 }, { gen_VPERMQ, XTD_VPERMQ },
        { gen_VPERMD, XTD_VPERMD },
        { gen_VPBROADCASTB, XTD_VPBROADCASTB },
        { gen_VPBROADCASTW, XTD_VPBROADCASTW },
        { gen_VPBROADCASTD, XTD_VPBROADCASTD },
        { gen_VPBROADCASTQ, XTD_VPBROADCASTQ },
        { gen_SHLD, XTD_SHLD }, { gen_SHRD, XTD_SHRD },
        { gen_XADD, XTD_XADD }, { gen_CMPXCHG, XTD_CMPXCHG },
        { gen_STOS, XTD_STOS },
        { gen_XCHG, XTD_XCHG }, { gen_INT, XTD_INT },
        { gen_LFENCE, XTD_LFENCE },
        { gen_SFENCE, XTD_SFENCE }, { gen_MFENCE, XTD_MFENCE },
        { gen_STMXCSR, XTD_STMXCSR }, { gen_LDMXCSR, XTD_LDMXCSR },
        { gen_PAVGB, XTD_PAVGB }, { gen_PAVGW, XTD_PAVGW },
        { gen_PSLLW_r, XTD_PSLLW_R }, { gen_PSLLD_r, XTD_PSLLD_R },
        { gen_PSLLQ_r, XTD_PSLLQ_R }, { gen_PSRLW_r, XTD_PSRLW_R },
        { gen_PSRLD_r, XTD_PSRLD_R }, { gen_PSRLQ_r, XTD_PSRLQ_R },
        { gen_PSRAW_r, XTD_PSRAW_R }, { gen_PSRAD_r, XTD_PSRAD_R },
        { gen_PMULLW, XTD_PMULLW }, { gen_PMULLD, XTD_PMULLD },
        { gen_PMULHW, XTD_PMULHW }, { gen_PMULHUW, XTD_PMULHUW },
        { gen_PMADDWD, XTD_PMADDWD }, { gen_PMULUDQ, XTD_PMULUDQ },
        { gen_PMULDQ, XTD_PMULDQ },
        { gen_VAESENC, XTD_AESENC }, { gen_VAESENCLAST, XTD_AESENCLAST },
        { gen_VAESDEC, XTD_AESDEC }, { gen_VAESDECLAST, XTD_AESDECLAST },
        { gen_PALIGNR, XTD_PALIGNR },
        { gen_VPMOVSXBW, XTD_PMOVSXBW }, { gen_VPMOVSXBD, XTD_PMOVSXBD },
        { gen_VPMOVSXBQ, XTD_PMOVSXBQ }, { gen_VPMOVSXWD, XTD_PMOVSXWD },
        { gen_VPMOVSXWQ, XTD_PMOVSXWQ }, { gen_VPMOVSXDQ, XTD_PMOVSXDQ },
        { gen_VPMOVZXBW, XTD_PMOVZXBW }, { gen_VPMOVZXBD, XTD_PMOVZXBD },
        { gen_VPMOVZXBQ, XTD_PMOVZXBQ }, { gen_VPMOVZXWD, XTD_PMOVZXWD },
        { gen_VPMOVZXWQ, XTD_PMOVZXWQ }, { gen_VPMOVZXDQ, XTD_PMOVZXDQ },
        { gen_PINSRW, XTD_PINSRW },
        { gen_PINSRB, XTD_PINSRB }, { gen_PINSR, XTD_PINSR },
        { gen_PMAXSB, XTD_PMAXSB }, { gen_PMAXSW, XTD_PMAXSW },
        { gen_PMAXSD, XTD_PMAXSD }, { gen_PMAXUB, XTD_PMAXUB },
        { gen_PMAXUW, XTD_PMAXUW }, { gen_PMAXUD, XTD_PMAXUD },
        { gen_PMINSB, XTD_PMINSB }, { gen_PMINSW, XTD_PMINSW },
        { gen_PMINSD, XTD_PMINSD }, { gen_PMINUB, XTD_PMINUB },
        { gen_PMINUW, XTD_PMINUW }, { gen_PMINUD, XTD_PMINUD },
        { gen_PSIGNB, XTD_PSIGNB }, { gen_PSIGNW, XTD_PSIGNW },
        { gen_PSIGND, XTD_PSIGND },
        { gen_BLENDVPS, XTD_BLENDVPS }, { gen_VBLENDVPS, XTD_BLENDVPS },
        { gen_BLENDVPD, XTD_BLENDVPD }, { gen_VBLENDVPD, XTD_BLENDVPD },
        { gen_PBLENDVB, XTD_PBLENDVB }, { gen_VPBLENDVB, XTD_PBLENDVB },
        { gen_VRSQRT, XTD_RSQRT }, { gen_VRCP, XTD_RCP },
        { gen_VCVTSx2SI, XTD_CVTSX2SI }, { gen_VCVTDQ2PS, XTD_CVTDQ2PS },
        { gen_VCVTTPS2DQ, XTD_CVTTPS2DQ }, { gen_VCVTPS2DQ, XTD_CVTPS2DQ },
        { gen_PMULHRSW, XTD_PMULHRSW }, { gen_PSADBW, XTD_PSADBW },
        { gen_PHADDW, XTD_PHADDW }, { gen_PHADDD, XTD_PHADDD },
        { gen_VPSLLV, XTD_PSLLV }, { gen_VPSRLV, XTD_PSRLV },
        { gen_VPSRAV, XTD_PSRAV },
        { gen_VPBLENDW, XTD_PBLENDW }, { gen_VBLENDPS, XTD_BLENDPS },
        { gen_VBLENDPD, XTD_BLENDPD },
        { gen_VPDPBUSD, XTD_PDPBUSD }, { gen_VPDPBUSDS, XTD_PDPBUSDS },
        { gen_VCVTPS2PD, XTD_CVTPS2PD }, { gen_VCVTPD2PS, XTD_CVTPD2PS },
        { gen_VPTEST, XTD_PTEST },
        { gen_VINSERTPS_r, XTD_INSERTPS }, { gen_VINSERTPS_m, XTD_INSERTPS },
        { gen_VDPPS, XTD_DPPS }, { gen_VHADD, XTD_HADDP },
        { gen_VTESTPS, XTD_VTESTP }, { gen_VTESTPD, XTD_VTESTP },
        { gen_VPERMILPS_i, XTD_PSHUFD }, { gen_VPERMILPS, XTD_PERMILPS },
        { gen_VPGATHERD, XTD_VPGATHERD }, { gen_VPGATHERQ, XTD_VPGATHERQ },
        { gen_VPMASKMOV, XTD_MASKMOV_LD }, { gen_VPMASKMOV_st, XTD_MASKMOV_ST },
        { gen_VMASKMOVPS, XTD_MASKMOV_LD }, { gen_VMASKMOVPD, XTD_MASKMOV_LD },
        { gen_VMASKMOVPS_st, XTD_MASKMOV_ST },
        { gen_VMASKMOVPD_st, XTD_MASKMOV_ST },
        { gen_VMOVSLDUP, XTD_MOVSLDUP }, { gen_VMOVSHDUP, XTD_MOVSHDUP },
        { gen_VMOVDDUP, XTD_MOVDDUP },
        { gen_VROUNDPS, XTD_ROUND }, { gen_VROUNDPD, XTD_ROUND },
        { gen_VROUNDSS, XTD_ROUND }, { gen_VROUNDSD, XTD_ROUND },
        { gen_VFMADD231Px, XTD_FMADD231 }, { gen_VFMADD213Px, XTD_FMADD213 },
        { gen_VFMADD132Px, XTD_FMADD132 },
        { gen_VFNMADD231Px, XTD_FNMADD231 },
        { gen_VFNMADD213Px, XTD_FNMADD213 },
        { gen_VFNMADD132Px, XTD_FNMADD132 },
        { gen_VFMSUB231Px, XTD_FMSUB231 }, { gen_VFMSUB213Px, XTD_FMSUB213 },
        { gen_VFMSUB132Px, XTD_FMSUB132 },
        { gen_VFNMSUB231Px, XTD_FNMSUB231 },
        { gen_VFNMSUB213Px, XTD_FNMSUB213 },
        { gen_VFNMSUB132Px, XTD_FNMSUB132 },
    };
    unsigned check;

    *ext = decode->e.ext1 == X86_EXT_Signed ? XTD_EXT_SIGN
           : decode->e.ext1 == X86_EXT_Unsigned ? XTD_EXT_ZERO
           : XTD_EXT_NONE;
    /*
     * Not with a check the translator makes before emitting (privilege,
     * IOPL, mode) or an intercept: a NOP with one (WBINVD) is no NOP.
     * INT's IOPL check is virtual-8086 mode's alone, which the units'
     * 64-bit code (lower_int) never runs in.
     */
    check = decode->e.check;
    if (decode->e.gen == gen_INT) {
        check &= ~X86_CHECK_vm86_iopl;
    }
    if (decode->e.is_decode || decode->e.has_intercept ||
        (check & (X86_CHECK_cpl0 | X86_CHECK_iopl |
                  X86_CHECK_prot | X86_CHECK_smm))) {
        return XTD_NONE;
    }
    for (int i = 0; i < ARRAY_SIZE(map); i++) {
        if (decode->e.gen == map[i].gen) {
            /* gen_NOP is gen_MOV: a NOP writes nothing. */
            if (map[i].op == XTD_MOV && decode->op[0].unit == X86_OP_SKIP) {
                return XTD_NOP;
            }
            return map[i].op;
        }
    }
    return XTD_NONE;
}
