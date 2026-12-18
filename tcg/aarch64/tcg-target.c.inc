/*
 * Initial TCG Implementation for aarch64
 *
 * Copyright (c) 2013 Huawei Technologies Duesseldorf GmbH
 * Written by Claudio Fontana
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or
 * (at your option) any later version.
 *
 * See the COPYING file in the top-level directory for details.
 */

#include "qemu/bitops.h"

/* Used for function call generation. */
#define TCG_REG_CALL_STACK              TCG_REG_SP
#define TCG_TARGET_STACK_ALIGN          16
#define TCG_TARGET_CALL_STACK_OFFSET    0
#define TCG_TARGET_CALL_ARG_I32         TCG_CALL_ARG_NORMAL
#define TCG_TARGET_CALL_ARG_I64         TCG_CALL_ARG_NORMAL
#ifdef CONFIG_DARWIN
# define TCG_TARGET_CALL_ARG_I128       TCG_CALL_ARG_NORMAL
#else
# define TCG_TARGET_CALL_ARG_I128       TCG_CALL_ARG_EVEN
#endif
#define TCG_TARGET_CALL_RET_I128        TCG_CALL_RET_NORMAL

/* We're going to re-use TCGType in setting of the SF bit, which controls
   the size of the operation performed.  If we know the values match, it
   makes things much cleaner.  */
QEMU_BUILD_BUG_ON(TCG_TYPE_I32 != 0 || TCG_TYPE_I64 != 1);

#ifdef CONFIG_DEBUG_TCG
static const char * const tcg_target_reg_names[TCG_TARGET_NB_REGS] = {
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
    "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
    "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
    "x24", "x25", "x26", "x27", "x28", "fp", "x30", "sp",

    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
    "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
    "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
    "v24", "v25", "v26", "v27", "v28", "fp", "v30", "v31",
};
#endif /* CONFIG_DEBUG_TCG */

static const int tcg_target_reg_alloc_order[] = {
    TCG_REG_X20, TCG_REG_X21, TCG_REG_X22, TCG_REG_X23,
    TCG_REG_X24, TCG_REG_X25, TCG_REG_X26, TCG_REG_X27,
    TCG_REG_X28, /* we will reserve this for guest_base if configured */

    TCG_REG_X8, TCG_REG_X9, TCG_REG_X10, TCG_REG_X11,
    TCG_REG_X12, TCG_REG_X13, TCG_REG_X14, TCG_REG_X15,

    TCG_REG_X0, TCG_REG_X1, TCG_REG_X2, TCG_REG_X3,
    TCG_REG_X4, TCG_REG_X5, TCG_REG_X6, TCG_REG_X7,

    /* X16 reserved as temporary */
    /* X17 reserved as temporary */
    /* X18 reserved by system */
    /* X19 reserved for AREG0 */
    /* X29 reserved as fp */
    /* X30 reserved as temporary */

    TCG_REG_V0, TCG_REG_V1, TCG_REG_V2, TCG_REG_V3,
    TCG_REG_V4, TCG_REG_V5, TCG_REG_V6, TCG_REG_V7,
    TCG_REG_V16, TCG_REG_V17, TCG_REG_V18, TCG_REG_V19,
    TCG_REG_V20, TCG_REG_V21, TCG_REG_V22, TCG_REG_V23,
    TCG_REG_V24, TCG_REG_V25, TCG_REG_V26, TCG_REG_V27,
    TCG_REG_V28, TCG_REG_V29, TCG_REG_V30, TCG_REG_V31,
    /*
     * V8 - V15 last, and only with tcg_vregs_all: the prologue then saves
     * their call-saved low halves (d8-d15).
     */
    TCG_REG_V8, TCG_REG_V9, TCG_REG_V10, TCG_REG_V11,
    TCG_REG_V12, TCG_REG_V13, TCG_REG_V14, TCG_REG_V15,
};

static const int tcg_target_call_iarg_regs[8] = {
    TCG_REG_X0, TCG_REG_X1, TCG_REG_X2, TCG_REG_X3,
    TCG_REG_X4, TCG_REG_X5, TCG_REG_X6, TCG_REG_X7
};

static TCGReg tcg_target_call_oarg_reg(TCGCallReturnKind kind, int slot)
{
    tcg_debug_assert(kind == TCG_CALL_RET_NORMAL);
    tcg_debug_assert(slot >= 0 && slot <= 1);
    return TCG_REG_X0 + slot;
}

#define TCG_REG_TMP0 TCG_REG_X16
#define TCG_REG_TMP1 TCG_REG_X17
#define TCG_REG_TMP2 TCG_REG_X30
#define TCG_VEC_TMP0 TCG_REG_V31

#define TCG_REG_GUEST_BASE TCG_REG_X28

/*
 * tcg_tlbpin: the pinned mmu index's CPUTLBDescFast.{mask, table}.
 * System mode only, out of the allocator when the setting is on.
 */
#define TCG_TARGET_HAS_TLB_PIN
#define TCG_REG_TLB_MASK   TCG_REG_X28
#define TCG_REG_TLB_TABLE  TCG_REG_X27

static bool reloc_pc26(tcg_insn_unit *src_rw, const tcg_insn_unit *target)
{
    const tcg_insn_unit *src_rx = tcg_splitwx_to_rx(src_rw);
    ptrdiff_t offset = target - src_rx;

    if (offset == sextract64(offset, 0, 26)) {
        /* read instruction, mask away previous PC_REL26 parameter contents,
           set the proper offset, then write back the instruction. */
        *src_rw = deposit32(*src_rw, 0, 26, offset);
        tcg_cap_rec_k(tcg_ctx, src_rw, TCG_CAPF_B26, TCG_CAP_NONE, 0, 0);
        return true;
    }
    return false;
}

static bool reloc_pc19(tcg_insn_unit *src_rw, const tcg_insn_unit *target)
{
    const tcg_insn_unit *src_rx = tcg_splitwx_to_rx(src_rw);
    ptrdiff_t offset = target - src_rx;

    if (offset == sextract64(offset, 0, 19)) {
        *src_rw = deposit32(*src_rw, 5, 19, offset);
        tcg_cap_rec_k(tcg_ctx, src_rw,
                      (*src_rw & 0x3b000000) == 0x18000000
                      ? TCG_CAPF_LDRLIT19 : TCG_CAPF_BCOND19,
                      TCG_CAP_NONE, 0, 0);
        return true;
    }
    return false;
}

static bool reloc_pc14(tcg_insn_unit *src_rw, const tcg_insn_unit *target)
{
    const tcg_insn_unit *src_rx = tcg_splitwx_to_rx(src_rw);
    ptrdiff_t offset = target - src_rx;

    if (offset == sextract64(offset, 0, 14)) {
        *src_rw = deposit32(*src_rw, 5, 14, offset);
        tcg_cap_rec_k(tcg_ctx, src_rw, TCG_CAPF_TBZ14, TCG_CAP_NONE, 0, 0);
        return true;
    }
    return false;
}

static bool patch_reloc(tcg_insn_unit *code_ptr, int type,
                        intptr_t value, intptr_t addend)
{
    tcg_debug_assert(addend == 0);
    switch (type) {
    case R_AARCH64_JUMP26:
    case R_AARCH64_CALL26:
        return reloc_pc26(code_ptr, (const tcg_insn_unit *)value);
    case R_AARCH64_CONDBR19:
        return reloc_pc19(code_ptr, (const tcg_insn_unit *)value);
    case R_AARCH64_TSTBR14:
        return reloc_pc14(code_ptr, (const tcg_insn_unit *)value);
    case R_AARCH64_ADR_PREL_LO21:
        {
            const tcg_insn_unit *rx = tcg_splitwx_to_rx(code_ptr);
            ptrdiff_t disp = tcg_ptr_byte_diff((void *)value, rx);

            if (disp != sextract64(disp, 0, 21)) {
                return false;
            }
            *code_ptr = deposit32(deposit32(*code_ptr, 29, 2, disp),
                                  5, 19, disp >> 2);
            tcg_cap_rec_k(tcg_ctx, code_ptr, TCG_CAPF_ADR21, TCG_CAP_NONE,
                          0, 0);
            return true;
        }
    default:
        g_assert_not_reached();
    }
}

#define TCG_CT_CONST_AIMM 0x100
#define TCG_CT_CONST_LIMM 0x200
#define TCG_CT_CONST_ZERO 0x400
#define TCG_CT_CONST_MONE 0x800
#define TCG_CT_CONST_ORRI 0x1000
#define TCG_CT_CONST_ANDI 0x2000
#define TCG_CT_CONST_CMP  0x4000
#define TCG_CT_CONST_S8   0x8000
#define TCG_CT_CONST_U8   0x10000

#define ALL_GENERAL_REGS  0xffffffffu
#define ALL_VECTOR_REGS   0xffffffff00000000ull

/* Match a constant valid for addition (12-bit, optionally shifted).  */
static inline bool is_aimm(uint64_t val)
{
    return (val & ~0xfff) == 0 || (val & ~0xfff000) == 0;
}

/* Match a constant valid for logical operations.  */
static inline bool is_limm(uint64_t val)
{
    /* Taking a simplified view of the logical immediates for now, ignoring
       the replication that can happen across the field.  Match bit patterns
       of the forms
           0....01....1
           0..01..10..0
       and their inverses.  */

    /* Make things easier below, by testing the form with msb clear. */
    if ((int64_t)val < 0) {
        val = ~val;
    }
    if (val == 0) {
        return false;
    }
    val += val & -val;
    return (val & (val - 1)) == 0;
}

/* Return true if v16 is a valid 16-bit shifted immediate.  */
static bool is_shimm16(uint16_t v16, int *cmode, int *imm8)
{
    if (v16 == (v16 & 0xff)) {
        *cmode = 0x8;
        *imm8 = v16 & 0xff;
        return true;
    } else if (v16 == (v16 & 0xff00)) {
        *cmode = 0xa;
        *imm8 = v16 >> 8;
        return true;
    }
    return false;
}

/* Return true if v32 is a valid 32-bit shifted immediate.  */
static bool is_shimm32(uint32_t v32, int *cmode, int *imm8)
{
    if (v32 == (v32 & 0xff)) {
        *cmode = 0x0;
        *imm8 = v32 & 0xff;
        return true;
    } else if (v32 == (v32 & 0xff00)) {
        *cmode = 0x2;
        *imm8 = (v32 >> 8) & 0xff;
        return true;
    } else if (v32 == (v32 & 0xff0000)) {
        *cmode = 0x4;
        *imm8 = (v32 >> 16) & 0xff;
        return true;
    } else if (v32 == (v32 & 0xff000000)) {
        *cmode = 0x6;
        *imm8 = v32 >> 24;
        return true;
    }
    return false;
}

/* Return true if v32 is a valid 32-bit shifting ones immediate.  */
static bool is_soimm32(uint32_t v32, int *cmode, int *imm8)
{
    if ((v32 & 0xffff00ff) == 0xff) {
        *cmode = 0xc;
        *imm8 = (v32 >> 8) & 0xff;
        return true;
    } else if ((v32 & 0xff00ffff) == 0xffff) {
        *cmode = 0xd;
        *imm8 = (v32 >> 16) & 0xff;
        return true;
    }
    return false;
}

/* Return true if v32 is a valid float32 immediate.  */
static bool is_fimm32(uint32_t v32, int *cmode, int *imm8)
{
    if (extract32(v32, 0, 19) == 0
        && (extract32(v32, 25, 6) == 0x20
            || extract32(v32, 25, 6) == 0x1f)) {
        *cmode = 0xf;
        *imm8 = (extract32(v32, 31, 1) << 7)
              | (extract32(v32, 25, 1) << 6)
              | extract32(v32, 19, 6);
        return true;
    }
    return false;
}

/* Return true if v64 is a valid float64 immediate.  */
static bool is_fimm64(uint64_t v64, int *cmode, int *imm8)
{
    if (extract64(v64, 0, 48) == 0
        && (extract64(v64, 54, 9) == 0x100
            || extract64(v64, 54, 9) == 0x0ff)) {
        *cmode = 0xf;
        *imm8 = (extract64(v64, 63, 1) << 7)
              | (extract64(v64, 54, 1) << 6)
              | extract64(v64, 48, 6);
        return true;
    }
    return false;
}

/*
 * Return non-zero if v32 can be formed by MOVI+ORR.
 * Place the parameters for MOVI in (cmode, imm8).
 * Return the cmode for ORR; the imm8 can be had via extraction from v32.
 */
static int is_shimm32_pair(uint32_t v32, int *cmode, int *imm8)
{
    int i;

    for (i = 6; i > 0; i -= 2) {
        /* Mask out one byte we can add with ORR.  */
        uint32_t tmp = v32 & ~(0xffu << (i * 4));
        if (is_shimm32(tmp, cmode, imm8) ||
            is_soimm32(tmp, cmode, imm8)) {
            break;
        }
    }
    return i;
}

/* Return true if V is a valid 16-bit or 32-bit shifted immediate.  */
static bool is_shimm1632(uint32_t v32, int *cmode, int *imm8)
{
    if (v32 == deposit32(v32, 16, 16, v32)) {
        return is_shimm16(v32, cmode, imm8);
    } else {
        return is_shimm32(v32, cmode, imm8);
    }
}

static bool tcg_target_const_match(int64_t val, int ct,
                                   TCGType type, TCGCond cond, int vece)
{
    if (ct & TCG_CT_CONST) {
        return 1;
    }
    if (type == TCG_TYPE_I32) {
        val = (int32_t)val;
    }

    if (ct & TCG_CT_CONST_CMP) {
        if (is_tst_cond(cond)) {
            ct |= TCG_CT_CONST_LIMM;
        } else {
            ct |= TCG_CT_CONST_AIMM;
        }
    }

    if ((ct & TCG_CT_CONST_AIMM) && (is_aimm(val) || is_aimm(-val))) {
        return 1;
    }
    if ((ct & TCG_CT_CONST_LIMM) && is_limm(val)) {
        return 1;
    }
    if ((ct & TCG_CT_CONST_S8) && val == (int8_t)val) {
        return 1;
    }
    if ((ct & TCG_CT_CONST_U8) && val == (uint8_t)val) {
        return 1;
    }
    if ((ct & TCG_CT_CONST_ZERO) && val == 0) {
        return 1;
    }
    if ((ct & TCG_CT_CONST_MONE) && val == -1) {
        return 1;
    }

    switch (ct & (TCG_CT_CONST_ORRI | TCG_CT_CONST_ANDI)) {
    case 0:
        break;
    case TCG_CT_CONST_ANDI:
        val = ~val;
        /* fallthru */
    case TCG_CT_CONST_ORRI:
        if (val == deposit64(val, 32, 32, val)) {
            int cmode, imm8;
            return is_shimm1632(val, &cmode, &imm8);
        }
        break;
    default:
        /* Both bits should not be set for the same insn.  */
        g_assert_not_reached();
    }

    return 0;
}

enum aarch64_cond_code {
    COND_EQ = 0x0,
    COND_NE = 0x1,
    COND_CS = 0x2,     /* Unsigned greater or equal */
    COND_HS = COND_CS, /* ALIAS greater or equal */
    COND_CC = 0x3,     /* Unsigned less than */
    COND_LO = COND_CC, /* ALIAS Lower */
    COND_MI = 0x4,     /* Negative */
    COND_PL = 0x5,     /* Zero or greater */
    COND_VS = 0x6,     /* Overflow */
    COND_VC = 0x7,     /* No overflow */
    COND_HI = 0x8,     /* Unsigned greater than */
    COND_LS = 0x9,     /* Unsigned less or equal */
    COND_GE = 0xa,
    COND_LT = 0xb,
    COND_GT = 0xc,
    COND_LE = 0xd,
    COND_AL = 0xe,
    COND_NV = 0xf, /* behaves like COND_AL here */
};

static const enum aarch64_cond_code tcg_cond_to_aarch64[] = {
    [TCG_COND_EQ] = COND_EQ,
    [TCG_COND_NE] = COND_NE,
    [TCG_COND_LT] = COND_LT,
    [TCG_COND_GE] = COND_GE,
    [TCG_COND_LE] = COND_LE,
    [TCG_COND_GT] = COND_GT,
    /* unsigned */
    [TCG_COND_LTU] = COND_LO,
    [TCG_COND_GTU] = COND_HI,
    [TCG_COND_GEU] = COND_HS,
    [TCG_COND_LEU] = COND_LS,
    /* bit test */
    [TCG_COND_TSTEQ] = COND_EQ,
    [TCG_COND_TSTNE] = COND_NE,
};

typedef enum {
    LDST_ST = 0,    /* store */
    LDST_LD = 1,    /* load */
    LDST_LD_S_X = 2,  /* load and sign-extend into Xt */
    LDST_LD_S_W = 3,  /* load and sign-extend into Wt */
} AArch64LdstType;

/* We encode the format of the insn into the beginning of the name, so that
   we can have the preprocessor help "typecheck" the insn vs the output
   function.  Arm didn't provide us with nice names for the formats, so we
   use the section number of the architecture reference manual in which the
   instruction group is described.  */
typedef enum {
    /* Compare and branch (immediate).  */
    Icbz_CBZ         = 0x34000000,
    Icbz_CBNZ        = 0x35000000,

    /* Conditional branch (immediate).  */
    Ibcond_imm_B_C   = 0x54000000,

    /* Test and branch (immediate).  */
    Itbz_TBZ         = 0x36000000,
    Itbz_TBNZ        = 0x37000000,

    /* Unconditional branch (immediate).  */
    Ibranch_B        = 0x14000000,
    Ibranch_BL       = 0x94000000,

    /* Unconditional branch (register).  */
    Ibcond_reg_BR    = 0xd61f0000,
    Ibcond_reg_BLR   = 0xd63f0000,
    Ibcond_reg_RET   = 0xd65f0000,

    /* AdvSIMD load/store single structure.  */
    Isimd_loadrep_LD1R = 0x0d40c000,

    /* Load literal for loading the address at pc-relative offset */
    Ildlit_LDR       = 0x58000000,
    Ildlit_LDR_v64   = 0x5c000000,
    Ildlit_LDR_v128  = 0x9c000000,

    /* Load/store exclusive. */
    Istxp_LDXP       = 0xc8600000,
    Istxp_STXP       = 0xc8200000,

    /* Load-acquire RCpc and store-release, [Xn] only (FEAT_LRCPC) */
    Ildapr_B         = 0x38bfc000,
    Ildapr_H         = 0x78bfc000,
    Ildapr_W         = 0xb8bfc000,
    Ildapr_X         = 0xf8bfc000,
    Istlr_B          = 0x089ffc00,
    Istlr_H          = 0x489ffc00,
    Istlr_W          = 0x889ffc00,
    Istlr_X          = 0xc89ffc00,
    /* Sign-extending load-acquire RCpc, offset 0 (FEAT_LRCPC2) */
    Ildapurs_BW      = 0x19c00000,
    Ildapurs_BX      = 0x19800000,
    Ildapurs_HW      = 0x59c00000,
    Ildapurs_HX      = 0x59800000,
    Ildapurs_WX      = 0x99800000,

    /* Load/store register.  Described here as 3.3.12, but the helper
       that emits them can transform to 3.3.10 or 3.3.13.  */
    Ildst_imm_STRB   = 0x38000000 | LDST_ST << 22 | MO_8 << 30,
    Ildst_imm_STRH   = 0x38000000 | LDST_ST << 22 | MO_16 << 30,
    Ildst_imm_STRW   = 0x38000000 | LDST_ST << 22 | MO_32 << 30,
    Ildst_imm_STRX   = 0x38000000 | LDST_ST << 22 | MO_64 << 30,

    Ildst_imm_LDRB   = 0x38000000 | LDST_LD << 22 | MO_8 << 30,
    Ildst_imm_LDRH   = 0x38000000 | LDST_LD << 22 | MO_16 << 30,
    Ildst_imm_LDRW   = 0x38000000 | LDST_LD << 22 | MO_32 << 30,
    Ildst_imm_LDRX   = 0x38000000 | LDST_LD << 22 | MO_64 << 30,

    Ildst_imm_LDRSBW = 0x38000000 | LDST_LD_S_W << 22 | MO_8 << 30,
    Ildst_imm_LDRSHW = 0x38000000 | LDST_LD_S_W << 22 | MO_16 << 30,

    Ildst_imm_LDRSBX = 0x38000000 | LDST_LD_S_X << 22 | MO_8 << 30,
    Ildst_imm_LDRSHX = 0x38000000 | LDST_LD_S_X << 22 | MO_16 << 30,
    Ildst_imm_LDRSWX = 0x38000000 | LDST_LD_S_X << 22 | MO_32 << 30,

    Ildst_imm_LDRVS  = 0x3c000000 | LDST_LD << 22 | MO_32 << 30,
    Ildst_imm_STRVS  = 0x3c000000 | LDST_ST << 22 | MO_32 << 30,

    Ildst_imm_LDRVD  = 0x3c000000 | LDST_LD << 22 | MO_64 << 30,
    Ildst_imm_STRVD  = 0x3c000000 | LDST_ST << 22 | MO_64 << 30,

    Ildst_imm_LDRVQ  = 0x3c000000 | 3 << 22 | 0 << 30,
    Ildst_imm_STRVQ  = 0x3c000000 | 2 << 22 | 0 << 30,

    /* Additions to the ldst_imm format */
    ldst_imm_to_reg  = 0x00200800,
    ldst_imm_to_uimm = 0x01000000,

    /* Load/store register pair instructions.  */
    Ildstpair_LDP    = 0x28400000,
    Ildstpair_STP    = 0x28000000,

    /* Add/subtract immediate instructions.  */
    Iaddsub_imm_ADDI  = 0x11000000,
    Iaddsub_imm_ADDSI = 0x31000000,
    Iaddsub_imm_SUBI  = 0x51000000,
    Iaddsub_imm_SUBSI = 0x71000000,

    /* Min/max immediate instructions. */
    Iminmax_imm_SMAXI = 0x11c00000,
    Iminmax_imm_UMAXI = 0x11c40000,
    Iminmax_imm_SMINI = 0x11c80000,
    Iminmax_imm_UMINI = 0x11cc0000,

    /* Bitfield instructions.  */
    Ibitfield_BFM     = 0x33000000,
    Ibitfield_SBFM    = 0x13000000,
    Ibitfield_UBFM    = 0x53000000,

    /* Extract instruction.  */
    Iextract_EXTR     = 0x13800000,

    /* Logical immediate instructions.  */
    Ilogic_imm_ANDI   = 0x12000000,
    Ilogic_imm_ORRI   = 0x32000000,
    Ilogic_imm_EORI   = 0x52000000,
    Ilogic_imm_ANDSI  = 0x72000000,

    /* Move wide immediate instructions.  */
    Imovw_MOVN        = 0x12800000,
    Imovw_MOVZ        = 0x52800000,
    Imovw_MOVK        = 0x72800000,

    /* PC relative addressing instructions.  */
    Ipcrel_ADR        = 0x10000000,
    Ipcrel_ADRP       = 0x90000000,

    /* Add/subtract extended register instructions. */
    Iaddsub_ext_ADD   = 0x0b200000,

    /* Add/subtract shifted register instructions (without a shift).  */
    Iaddsub_shift_ADD  = 0x0b000000,
    Iaddsub_shift_ADDS = 0x2b000000,
    Iaddsub_shift_SUB  = 0x4b000000,
    Iaddsub_shift_SUBS = 0x6b000000,

    /* Add/subtract shifted register instructions (with a shift).  */
    Iaddsub_realshift_ADD_LSL = Iaddsub_shift_ADD,

    /* Add/subtract with carry instructions.  */
    Irrr_sf_ADC        = 0x1a000000,
    Irrr_sf_ADCS       = 0x3a000000,
    Irrr_sf_SBC        = 0x5a000000,
    Irrr_sf_SBCS       = 0x7a000000,

    /* Conditional select instructions.  */
    Icsel_CSEL         = 0x1a800000,
    Icsel_CSINC        = 0x1a800400,
    Icsel_CSINV        = 0x5a800000,
    Icsel_CSNEG        = 0x5a800400,

    /* Conditional compare (immediate).  */
    Iccmp_imm_CCMP     = 0x7a400800,

    /* Data-processing (1 source) instructions.  */
    Irr_sf_CLZ         = 0x5ac01000,
    Irr_sf_CTZ         = 0x5ac01800,
    Irr_sf_CNT         = 0x5ac01c00,
    Irr_sf_RBIT        = 0x5ac00000,
    Irr_sf_REV         = 0x5ac00000, /* + size << 10 */

    /* Data-processing (2 source) instructions.  */
    Irrr_LSLV          = 0x1ac02000,
    Irrr_LSRV          = 0x1ac02400,
    Irrr_ASRV          = 0x1ac02800,
    Irrr_RORV          = 0x1ac02c00,
    Irrr_CRC32CB       = 0x1ac05000,  /* FEAT_CRC32 */
    Irrr_CRC32CH       = 0x1ac05400,
    Irrr_CRC32CW       = 0x1ac05800,
    Irrr_CRC32CX       = 0x1ac05c00,  /* with sf */
    Irrr_SMULH         = 0x9b407c00,
    Irrr_UMULH         = 0x9bc07c00,
    Irrr_UDIV          = 0x1ac00800,
    Irrr_SDIV          = 0x1ac00c00,
    Irrr_SMAX          = 0x1ac06000,
    Irrr_UMAX          = 0x1ac06400,
    Irrr_SMIN          = 0x1ac06800,
    Irrr_UMIN          = 0x1ac06c00,

    /* Data-processing (3 source) instructions.  */
    Irrrr_MADD         = 0x1b000000,
    Irrrr_MSUB         = 0x1b008000,

    /* Logical shifted register instructions (without a shift).  */
    Ilogic_shift_AND   = 0x0a000000,
    Ilogic_shift_BIC   = 0x0a200000,
    Ilogic_shift_ORR   = 0x2a000000,
    Ilogic_shift_ORN   = 0x2a200000,
    Ilogic_shift_EOR   = 0x4a000000,
    Ilogic_shift_EON   = 0x4a200000,
    Ilogic_shift_ANDS  = 0x6a000000,

    /* Logical shifted register instructions (with a shift).  */
    Iaddsub_realshift_AND_LSR  = Ilogic_shift_AND | (1 << 22),

    /* AdvSIMD copy */
    Isimd_copy_DUP     = 0x0e000400,
    Isimd_copy_INS     = 0x4e001c00,
    Isimd_copy_UMOV    = 0x0e003c00,
    Isimd_copy_INSE    = 0x6e000400,     /* INS (element) */

    /* FMOV (general), X to D: writes the whole vector register. */
    Ifmov_DX          = 0x9e670000,

    /* AdvSIMD modified immediate */
    Isimd_imm_MOVI     = 0x0f000400,
    Isimd_imm_MVNI     = 0x2f000400,
    Isimd_imm_BIC      = 0x2f001400,
    Isimd_imm_ORR      = 0x0f001400,

    /* AdvSIMD scalar shift by immediate */
    Iq_shift_SSHR      = 0x5f000400,
    Iq_shift_SSRA      = 0x5f001400,
    Iq_shift_SHL       = 0x5f005400,
    Iq_shift_USHR      = 0x7f000400,
    Iq_shift_USRA      = 0x7f001400,
    Iq_shift_SLI       = 0x7f005400,

    /* AdvSIMD scalar three same */
    Irrr_e_SQADD      = 0x5e200c00,
    Irrr_e_SQSUB      = 0x5e202c00,
    Irrr_e_CMGT       = 0x5e203400,
    Irrr_e_CMGE       = 0x5e203c00,
    Irrr_e_SSHL       = 0x5e204400,
    Irrr_e_ADD        = 0x5e208400,
    Irrr_e_CMTST      = 0x5e208c00,
    Irrr_e_UQADD      = 0x7e200c00,
    Irrr_e_UQSUB      = 0x7e202c00,
    Irrr_e_CMHI       = 0x7e203400,
    Irrr_e_CMHS       = 0x7e203c00,
    Irrr_e_USHL       = 0x7e204400,
    Irrr_e_SUB        = 0x7e208400,
    Irrr_e_CMEQ       = 0x7e208c00,
    Irrr_e_FCMEQ      = 0x5e20e400,
    Irrr_e_FCMGE      = 0x7e20e400,
    Irrr_e_FCMGT      = 0x7ea0e400,

    /* AdvSIMD scalar two-reg misc */
    Isimd_rr_CMGT0    = 0x5e208800,
    Isimd_rr_CMEQ0    = 0x5e209800,
    Isimd_rr_CMLT0    = 0x5e20a800,
    Isimd_rr_ABS      = 0x5e20b800,
    Isimd_rr_CMGE0    = 0x7e208800,
    Isimd_rr_CMLE0    = 0x7e209800,
    Isimd_rr_NEG      = 0x7e20b800,

    /* AdvSIMD shift by immediate */
    Isimd_shift_imm_SSHR = 0x0f000400,
    Isimd_shift_imm_SSRA = 0x0f001400,
    Isimd_shift_imm_SHL  = 0x0f005400,
    Isimd_shift_imm_SLI  = 0x2f005400,
    Isimd_shift_imm_USHR = 0x2f000400,
    Isimd_shift_imm_USRA = 0x2f001400,
    Isimd_shift_imm_SSHLL = 0x0f00a400,
    Isimd_shift_imm_USHLL = 0x2f00a400,
    Isimd_shift_imm_SHRN = 0x0f008400,
    Isimd_shift_imm_RSHRN = 0x0f008c00,
    Isimd_shift_imm_SQSHRN = 0x0f009400,
    Isimd_shift_imm_SQRSHRN = 0x0f009c00,
    Isimd_shift_imm_SQSHRUN = 0x2f008400,
    Isimd_shift_imm_SQRSHRUN = 0x2f008c00,
    Isimd_shift_imm_UQSHRN = 0x2f009400,
    Isimd_shift_imm_UQRSHRN = 0x2f009c00,

    /* AdvSIMD three same.  */
    Iqrrr_e_ADD       = 0x0e208400,
    Iqrrr_e_UZP1      = 0x0e001800,
    Iqrrr_e_TRN1      = 0x0e002800,
    Iqrrr_e_ZIP1      = 0x0e003800,
    Iqrrr_e_UZP2      = 0x0e005800,
    Iqrrr_e_TRN2      = 0x0e006800,
    Iqrrr_e_ZIP2      = 0x0e007800,
    Iqrrr_e_ADDP      = 0x0e20bc00,
    Iqrrr_e_SDOT      = 0x0e809400,  /* FEAT_DotProd */
    Iqrrr_e_UDOT      = 0x2e809400,  /* FEAT_DotProd */
    Iqrrr_e_USDOT     = 0x0e809c00,  /* FEAT_I8MM */
    /* Cryptographic three-register SHA (Q bit and size are fixed). */
    Iqrrr_e_SHA1C     = 0x5e000000,  /* FEAT_SHA1 */
    Iqrrr_e_SHA1P     = 0x5e001000,  /* FEAT_SHA1 */
    Iqrrr_e_SHA1M     = 0x5e002000,  /* FEAT_SHA1 */
    Iqrrr_e_SHA256H   = 0x5e004000,  /* FEAT_SHA256 */
    Iqrrr_e_SHA256H2  = 0x5e005000,  /* FEAT_SHA256 */
    Iqrrr_e_SHA256SU1 = 0x5e006000,  /* FEAT_SHA256 */
    /* PMULL, PMULL2 (Q); the 64-bit form with size 3 is FEAT_PMULL. */
    Iqrrr_e_PMULL     = 0x0e20e000,
    Iqrrr_e_SABD      = 0x0e207400,
    Iqrrr_e_UABD      = 0x2e207400,
    Iqrrr_e_URHADD    = 0x2e201400,
    Iqrrr_e_SMULL     = 0x0e20c000,      /* three different */
    Iqrrr_e_UMULL     = 0x2e20c000,
    Iqrrr_e_TBL       = 0x0e000000,      /* one table register */
    Iqrrr_e_TBX       = 0x0e001000,
    Iqrrr_e_EXT       = 0x2e000000,      /* index in bits 11-14 */
    Iqrrr_e_AND       = 0x0e201c00,
    Iqrrr_e_BIC       = 0x0e601c00,
    Iqrrr_e_BIF       = 0x2ee01c00,
    Iqrrr_e_BIT       = 0x2ea01c00,
    Iqrrr_e_BSL       = 0x2e601c00,
    Iqrrr_e_EOR       = 0x2e201c00,
    Iqrrr_e_MUL       = 0x0e209c00,
    Iqrrr_e_ORR       = 0x0ea01c00,
    Iqrrr_e_ORN       = 0x0ee01c00,
    Iqrrr_e_SUB       = 0x2e208400,
    Iqrrr_e_CMGT      = 0x0e203400,
    Iqrrr_e_CMGE      = 0x0e203c00,
    Iqrrr_e_CMTST     = 0x0e208c00,
    Iqrrr_e_CMHI      = 0x2e203400,
    Iqrrr_e_CMHS      = 0x2e203c00,
    Iqrrr_e_CMEQ      = 0x2e208c00,
    Iqrrr_e_SMAX      = 0x0e206400,
    Iqrrr_e_SMIN      = 0x0e206c00,
    Iqrrr_e_SSHL      = 0x0e204400,
    Iqrrr_e_SQADD     = 0x0e200c00,
    Iqrrr_e_SQSUB     = 0x0e202c00,
    Iqrrr_e_UMAX      = 0x2e206400,
    Iqrrr_e_UMIN      = 0x2e206c00,
    Iqrrr_e_UQADD     = 0x2e200c00,
    Iqrrr_e_UQSUB     = 0x2e202c00,
    Iqrrr_e_USHL      = 0x2e204400,

    /*
     * AdvSIMD three same, floating point.  The size field's low bit
     * selects double precision; its high bit is part of the opcode.
     */
    Iqrrr_e_FADD      = 0x0e20d400,
    Iqrrr_e_FSUB      = 0x0ea0d400,
    Iqrrr_e_FMUL      = 0x2e20dc00,
    Iqrrr_e_FDIV      = 0x2e20fc00,
    Iqrrr_e_FMAX      = 0x0e20f400,
    Iqrrr_e_FMIN      = 0x0ea0f400,
    Iqrrr_e_FMLA      = 0x0e20cc00,
    Iqrrr_e_FMLS      = 0x0ea0cc00,
    Iqrrr_e_FCMEQ     = 0x0e20e400,
    Iqrrr_e_FCMGE     = 0x2e20e400,
    Iqrrr_e_FCMGT     = 0x2ea0e400,

    /* Cryptographic AES (Q bit and size are fixed). */
    Iqrr_e_AESE       = 0x4e284800,  /* FEAT_AES */
    Iqrr_e_AESD       = 0x4e285800,  /* FEAT_AES */
    Iqrr_e_AESMC      = 0x4e286800,  /* FEAT_AES */
    Iqrr_e_AESIMC     = 0x4e287800,  /* FEAT_AES */
    /* Cryptographic two-register SHA (Q bit and size are fixed). */
    Iqrr_e_SHA1H      = 0x5e280800,  /* FEAT_SHA1 */
    Iqrr_e_SHA1SU1    = 0x5e281800,  /* FEAT_SHA1 */
    Iqrr_e_SHA256SU0  = 0x5e282800,  /* FEAT_SHA256 */

    /* AdvSIMD two-reg misc.  */
    Iqrr_e_REV64      = 0x0e200800,
    Iqrr_e_XTN        = 0x0e212800,
    Iqrr_e_SADDLP     = 0x0e202800,
    Iqrr_e_UADDLP     = 0x2e202800,
    Iqrr_e_SQXTN      = 0x0e214800,
    Iqrr_e_SQXTUN     = 0x2e212800,
    Iqrr_e_UQXTN      = 0x2e214800,
    Iqrr_e_REV32      = 0x2e200800,
    Iqrr_e_REV16      = 0x0e201800,
    Iqrr_e_CMGT0      = 0x0e208800,
    Iqrr_e_CMEQ0      = 0x0e209800,
    Iqrr_e_CMLT0      = 0x0e20a800,
    Iqrr_e_CMGE0      = 0x2e208800,
    Iqrr_e_CMLE0      = 0x2e209800,
    Iqrr_e_NOT        = 0x2e205800,
    Iqrr_e_ABS        = 0x0e20b800,
    Iqrr_e_NEG        = 0x2e20b800,

    /* AdvSIMD two-reg misc, floating point: as for three same. */
    Iqrr_e_FSQRT      = 0x2ea1f800,
    Iqrr_e_FRECPE     = 0x0ea1d800,
    Iqrr_e_FRSQRTE    = 0x2ea1d800,
    Iqrr_e_FNEG       = 0x2ea0f800,
    Iqrr_e_SCVTF      = 0x0e21d800,
    Iqrr_e_FCVTZS     = 0x0ea1b800,
    Iqrr_e_FRINTX     = 0x2e219800,
    Iqrr_e_FRINT32X   = 0x2e21e800,  /* FEAT_FRINTTS */
    Iqrr_e_FRINT32Z   = 0x0e21e800,  /* FEAT_FRINTTS */
    Iqrr_e_FRINTN     = 0x0e218800,
    Iqrr_e_FRINTM     = 0x0e219800,
    Iqrr_e_FRINTP     = 0x0ea18800,
    Iqrr_e_FRINTZ     = 0x0ea19800,
    Iqrr_e_FRINTI     = 0x2ea19800,
    Iqrr_e_FCVTL      = 0x0e217800,  /* size: the narrow format */
    Iqrr_e_FCVTN      = 0x0e216800,

    /*
     * Floating-point data processing, scalar: two sources, one source,
     * three sources.  The "type" field selects double precision.
     */
    Ifp_rrr_FMUL      = 0x1e200800,
    Ifp_rrr_FDIV      = 0x1e201800,
    Ifp_rrr_FADD      = 0x1e202800,
    Ifp_rrr_FSUB      = 0x1e203800,
    Ifp_rrr_FMAX      = 0x1e204800,
    Ifp_rrr_FMIN      = 0x1e205800,
    Ifp_rr_FSQRT      = 0x1e21c000,
    Ifp_rr_FRINTN     = 0x1e244000,
    Ifp_rr_FRINTP     = 0x1e24c000,
    Ifp_rr_FRINTM     = 0x1e254000,
    Ifp_rr_FRINTZ     = 0x1e25c000,
    Ifp_rr_FRINTX     = 0x1e274000,
    Ifp_rr_FRINTI     = 0x1e27c000,
    Ifp_rr_FCVT_SD    = 0x1e22c000,     /* single to double */
    Ifp_rr_FCVT_DS    = 0x1e624000,     /* double to single */
    /* Advanced SIMD scalar, with the size in the same bit as the type. */
    Ifp_rr_FRECPE     = 0x5ea1d800,
    Ifp_rr_FRSQRTE    = 0x7ea1d800,
    Ifp_rrrr_FMADD    = 0x1f000000,
    Ifp_rrrr_FMSUB    = 0x1f008000,
    Ifp_rrrr_FNMADD   = 0x1f200000,
    Ifp_rrrr_FNMSUB   = 0x1f208000,

    /* Floating-point compare; conversion between FP and integer. */
    Ifp_cmp_FCMP      = 0x1e202000,
    Ifp_cmp_FCMPE     = 0x1e202010,
    Ifp_cvt_SCVTF     = 0x1e220000,
    Ifp_cvt_FCVTZS    = 0x1e380000,

    /* AdvSIMD copy: insert element 0 from element 0. */
    Isimd_ins_S       = 0x6e040400,
    Isimd_ins_D       = 0x6e080400,

    /* System instructions.  */
    NOP               = 0xd503201f,
    DMB_ISH           = 0xd50338bf,
    DMB_LD            = 0x00000100,
    DMB_ST            = 0x00000200,

    BTI_C             = 0xd503245f,
    BTI_J             = 0xd503249f,
    BTI_JC            = 0xd50324df,

    /* Population count without FEAT_CSSC: AdvSIMD CNT and ADDV, 8B. */
    Isimd_CNT_8B      = 0x0e205800,
    Isimd_ADDV_8B     = 0x0e31b800,
    /* FMOV (general): S or D from W or X, and W from S. */
    Ifmovg_SW         = 0x1e270000,
    Ifmovg_DX         = 0x9e670000,
    Ifmovg_WS         = 0x1e260000,
} AArch64Insn;

static inline uint32_t tcg_in32(TCGContext *s)
{
    uint32_t v = *(uint32_t *)s->code_ptr;
    return v;
}

/* Emit an opcode with "type-checking" of the format.  */
#define tcg_out_insn(S, FMT, OP, ...) \
    glue(tcg_out_insn_,FMT)(S, glue(glue(glue(I,FMT),_),OP), ## __VA_ARGS__)

static void tcg_out_insn_simd_loadrep(TCGContext *s, AArch64Insn insn, bool q,
                              TCGReg rt, TCGReg rn, unsigned size)
{
    tcg_out32(s, insn | (rt & 0x1f) | (rn << 5) | (size << 10) | (q << 30));
}

static void tcg_out_insn_ldlit(TCGContext *s, AArch64Insn insn,
                              int imm19, TCGReg rt)
{
    tcg_cap_rec(s, s->code_ptr, TCG_CAPF_LDRLIT19);
    tcg_out32(s, insn | (imm19 & 0x7ffff) << 5 | rt);
}

static void tcg_out_insn_stxp(TCGContext *s, AArch64Insn insn, TCGReg rs,
                              TCGReg rt, TCGReg rt2, TCGReg rn)
{
    tcg_out32(s, insn | rs << 16 | rt2 << 10 | rn << 5 | rt);
}

static void tcg_out_insn_cbz(TCGContext *s, AArch64Insn insn, TCGType ext,
                              TCGReg rt, int imm19)
{
    tcg_cap_rec(s, s->code_ptr, TCG_CAPF_BCOND19);
    tcg_out32(s, insn | ext << 31 | (imm19 & 0x7ffff) << 5 | rt);
}

static void tcg_out_insn_bcond_imm(TCGContext *s, AArch64Insn insn,
                              TCGCond c, int imm19)
{
    tcg_cap_rec(s, s->code_ptr, TCG_CAPF_BCOND19);
    tcg_out32(s, insn | tcg_cond_to_aarch64[c] | (imm19 & 0x7ffff) << 5);
}

static void tcg_out_insn_tbz(TCGContext *s, AArch64Insn insn,
                              TCGReg rt, int imm6, int imm14)
{
    tcg_cap_rec(s, s->code_ptr, TCG_CAPF_TBZ14);
    insn |= (imm6 & 0x20) << (31 - 5);
    insn |= (imm6 & 0x1f) << 19;
    tcg_out32(s, insn | (imm14 & 0x3fff) << 5 | rt);
}

static void tcg_out_insn_branch(TCGContext *s, AArch64Insn insn, int imm26)
{
    tcg_cap_rec(s, s->code_ptr, TCG_CAPF_B26);
    tcg_out32(s, insn | (imm26 & 0x03ffffff));
}

static void tcg_out_insn_bcond_reg(TCGContext *s, AArch64Insn insn, TCGReg rn)
{
    tcg_out32(s, insn | rn << 5);
}

static void tcg_out_insn_ldstpair(TCGContext *s, AArch64Insn insn,
                              TCGReg r1, TCGReg r2, TCGReg rn,
                              tcg_target_long ofs, bool pre, bool w)
{
    insn |= 1u << 31; /* ext */
    insn |= pre << 24;
    insn |= w << 23;

    tcg_debug_assert(ofs >= -0x200 && ofs < 0x200 && (ofs & 7) == 0);
    insn |= (ofs & (0x7f << 3)) << (15 - 3);

    tcg_out32(s, insn | r2 << 10 | rn << 5 | r1);
}

static void tcg_out_insn_addsub_imm(TCGContext *s, AArch64Insn insn,
                                    TCGType ext, TCGReg rd, TCGReg rn,
                                    uint64_t aimm)
{
    if (aimm > 0xfff) {
        tcg_debug_assert((aimm & 0xfff) == 0);
        aimm >>= 12;
        tcg_debug_assert(aimm <= 0xfff);
        aimm |= 1 << 12;  /* apply LSL 12 */
    }
    tcg_out32(s, insn | ext << 31 | aimm << 10 | rn << 5 | rd);
}

static void tcg_out_insn_minmax_imm(TCGContext *s, AArch64Insn insn,
                                    TCGType ext, TCGReg rd, TCGReg rn,
                                    uint8_t imm)
{
    tcg_out32(s, insn | ext << 31 | imm << 10 | rn << 5 | rd);
}

/* This function can be used for both 3.4.2 (Bitfield) and 3.4.4
   (Logical immediate).  Both insn groups have N, IMMR and IMMS fields
   that feed the DecodeBitMasks pseudo function.  */
static void tcg_out_insn_bitfield(TCGContext *s, AArch64Insn insn, TCGType ext,
                                  TCGReg rd, TCGReg rn, int n, int immr,
                                  int imms)
{
    tcg_out32(s, insn | ext << 31 | n << 22 | immr << 16 | imms << 10
              | rn << 5 | rd);
}

#define tcg_out_insn_logic_imm  tcg_out_insn_bitfield

static void tcg_out_insn_extract(TCGContext *s, AArch64Insn insn, TCGType ext,
                              TCGReg rd, TCGReg rn, TCGReg rm, int imms)
{
    tcg_out32(s, insn | ext << 31 | ext << 22 | rm << 16 | imms << 10
              | rn << 5 | rd);
}

/* This function is used for the Move (wide immediate) instruction group.
   Note that SHIFT is a full shift count, not the 2 bit HW field. */
static void tcg_out_insn_movw(TCGContext *s, AArch64Insn insn, TCGType ext,
                              TCGReg rd, uint16_t half, unsigned shift)
{
    tcg_debug_assert((shift & ~0x30) == 0);
    tcg_out32(s, insn | ext << 31 | shift << (21 - 4) | half << 5 | rd);
}

static void tcg_out_insn_pcrel(TCGContext *s, AArch64Insn insn,
                              TCGReg rd, int64_t disp)
{
    /* An ADRP's consumer must be declared (s->cap_adrp). */
    if (unlikely(s->cap_on)) {
        tcg_cap_rec(s, s->code_ptr,
                    insn == Ipcrel_ADR ? TCG_CAPF_ADR21
                    : s->cap_adrp ? s->cap_adrp : TCG_CAPF_RAW_ADRP);
    }
    s->cap_adrp = 0;
    tcg_out32(s, insn | (disp & 3) << 29 | (disp & 0x1ffffc) << (5 - 2) | rd);
}

static inline void tcg_out_insn_addsub_ext(TCGContext *s, AArch64Insn insn,
                                     TCGType sf, TCGReg rd, TCGReg rn,
                                     TCGReg rm, int opt, int imm3)
{
    tcg_out32(s, insn | sf << 31 | rm << 16 | opt << 13 |
              imm3 << 10 | rn << 5 | rd);
}

/* This function is for both 3.5.2 (Add/Subtract shifted register), for
   the rare occasion when we actually want to supply a shift amount.  */
static inline void tcg_out_insn_addsub_realshift(TCGContext *s,
                                                 AArch64Insn insn,
                                                 TCGType ext, TCGReg rd,
                                                 TCGReg rn, TCGReg rm,
                                                 int imm6)
{
    tcg_out32(s, insn | ext << 31 | rm << 16 | imm6 << 10 | rn << 5 | rd);
}

/* This function is for 3.5.2 (Add/subtract shifted register),
   and 3.5.10 (Logical shifted register), for the vast majorty of cases
   when we don't want to apply a shift.  Thus it can also be used for
   3.5.3 (Add/subtract with carry) and 3.5.8 (Data processing 2 source).  */
static void tcg_out_insn_addsub_shift(TCGContext *s, AArch64Insn insn,
                                      TCGType ext, TCGReg rd, TCGReg rn,
                                      TCGReg rm)
{
    tcg_out32(s, insn | ext << 31 | rm << 16 | rn << 5 | rd);
}

#define tcg_out_insn_rrr_sf       tcg_out_insn_addsub_shift
#define tcg_out_insn_rrr          tcg_out_insn_addsub_shift
#define tcg_out_insn_logic_shift  tcg_out_insn_addsub_shift

static void tcg_out_insn_csel(TCGContext *s, AArch64Insn insn, TCGType ext,
                              TCGReg rd, TCGReg rn, TCGReg rm, TCGCond c)
{
    tcg_out32(s, insn | ext << 31 | rm << 16 | rn << 5 | rd
              | tcg_cond_to_aarch64[c] << 12);
}

static void tcg_out_insn_ccmp_imm(TCGContext *s, AArch64Insn insn,
                                  TCGType ext, TCGReg rn, unsigned imm5,
                                  unsigned nzcv, TCGCond c)
{
    tcg_debug_assert(imm5 < 32 && nzcv < 16);
    tcg_out32(s, insn | ext << 31 | imm5 << 16 | rn << 5 | nzcv
              | tcg_cond_to_aarch64[c] << 12);
}

static void tcg_out_insn_rr_sf(TCGContext *s, AArch64Insn insn, TCGType ext,
                              TCGReg rd, TCGReg rn)
{
    tcg_out32(s, insn | ext << 31 | rn << 5 | rd);
}

static void tcg_out_insn_rrrr(TCGContext *s, AArch64Insn insn, TCGType ext,
                              TCGReg rd, TCGReg rn, TCGReg rm, TCGReg ra)
{
    tcg_out32(s, insn | ext << 31 | rm << 16 | ra << 10 | rn << 5 | rd);
}

static void tcg_out_insn_simd_copy(TCGContext *s, AArch64Insn insn, bool q,
                              TCGReg rd, TCGReg rn, int dst_idx, int src_idx)
{
    /* Note that bit 11 set means general register input.  Therefore
       we can handle both register sets with one function.  */
    tcg_out32(s, insn | q << 30 | (dst_idx << 16) | (src_idx << 11)
              | (rd & 0x1f) | (~rn & 0x20) << 6 | (rn & 0x1f) << 5);
}

static void tcg_out_insn_fmov(TCGContext *s, AArch64Insn insn,
                              TCGReg rd, TCGReg rn)
{
    tcg_out32(s, insn | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_simd_imm(TCGContext *s, AArch64Insn insn, bool q,
                              TCGReg rd, bool op, int cmode, uint8_t imm8)
{
    tcg_out32(s, insn | q << 30 | op << 29 | cmode << 12 | (rd & 0x1f)
              | (imm8 & 0xe0) << (16 - 5) | (imm8 & 0x1f) << 5);
}

static void tcg_out_insn_q_shift(TCGContext *s, AArch64Insn insn,
                              TCGReg rd, TCGReg rn, unsigned immhb)
{
    tcg_out32(s, insn | immhb << 16 | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_rrr_e(TCGContext *s, AArch64Insn insn,
                              unsigned size, TCGReg rd, TCGReg rn, TCGReg rm)
{
    tcg_out32(s, insn | (size << 22) | (rm & 0x1f) << 16
              | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_simd_rr(TCGContext *s, AArch64Insn insn,
                              unsigned size, TCGReg rd, TCGReg rn)
{
    tcg_out32(s, insn | (size << 22) | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_simd_shift_imm(TCGContext *s, AArch64Insn insn, bool q,
                              TCGReg rd, TCGReg rn, unsigned immhb)
{
    tcg_out32(s, insn | q << 30 | immhb << 16
              | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_qrrr_e(TCGContext *s, AArch64Insn insn, bool q,
                              unsigned size, TCGReg rd, TCGReg rn, TCGReg rm)
{
    tcg_out32(s, insn | q << 30 | (size << 22) | (rm & 0x1f) << 16
              | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_qrr_e(TCGContext *s, AArch64Insn insn, bool q,
                              unsigned size, TCGReg rd, TCGReg rn)
{
    tcg_out32(s, insn | q << 30 | (size << 22)
              | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_fp_rrr(TCGContext *s, AArch64Insn insn,
                                unsigned type, TCGReg rd, TCGReg rn,
                                TCGReg rm)
{
    tcg_out32(s, insn | type << 22 | (rm & 0x1f) << 16
              | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_fp_rr(TCGContext *s, AArch64Insn insn,
                               unsigned type, TCGReg rd, TCGReg rn)
{
    tcg_out32(s, insn | type << 22 | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_fp_rrrr(TCGContext *s, AArch64Insn insn,
                                 unsigned type, TCGReg rd, TCGReg rn,
                                 TCGReg rm, TCGReg ra)
{
    tcg_out32(s, insn | type << 22 | (rm & 0x1f) << 16 | (ra & 0x1f) << 10
              | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_simd_ins(TCGContext *s, AArch64Insn insn,
                                  TCGReg rd, TCGReg rn)
{
    tcg_out32(s, insn | (rn & 0x1f) << 5 | (rd & 0x1f));
}

static void tcg_out_insn_fp_cmp(TCGContext *s, AArch64Insn insn,
                                unsigned type, TCGReg rn, TCGReg rm)
{
    tcg_out32(s, insn | type << 22 | (rm & 0x1f) << 16 | (rn & 0x1f) << 5);
}

/* sf: a 64-bit general register; type: double precision. */
static void tcg_out_insn_fp_cvt(TCGContext *s, AArch64Insn insn, bool sf,
                                unsigned type, TCGReg rd, TCGReg rn)
{
    tcg_out32(s, insn | sf << 31 | type << 22 | (rn & 0x1f) << 5
              | (rd & 0x1f));
}

static void tcg_out_insn_ldst_reg(TCGContext *s, AArch64Insn insn,
                                  TCGReg rd, TCGReg base, TCGType ext,
                                  TCGReg regoff)
{
    /* Note the AArch64Insn constants above are for C3.3.12.  Adjust.  */
    tcg_out32(s, insn | ldst_imm_to_reg | regoff << 16 | 0x4000 | ext << 13 |
              base << 5 | (rd & 0x1f));
}

static void tcg_out_insn_ldst_imm(TCGContext *s, AArch64Insn insn,
                              TCGReg rd, TCGReg rn, intptr_t offset)
{
    tcg_out32(s, insn | (offset & 0x1ff) << 12 | rn << 5 | (rd & 0x1f));
}

static void tcg_out_insn_ldst_uimm(TCGContext *s, AArch64Insn insn,
                                   TCGReg rd, TCGReg rn, uintptr_t scaled_uimm)
{
    /* Note the AArch64Insn constants above are for C3.3.12.  Adjust.  */
    tcg_out32(s, insn | ldst_imm_to_uimm | scaled_uimm << 10
              | rn << 5 | (rd & 0x1f));
}

static void tcg_out_bti(TCGContext *s, AArch64Insn insn)
{
    /*
     * While BTI insns are nops on hosts without FEAT_BTI,
     * there is no point in emitting them in that case either.
     */
    if ((cpuinfo & CPUINFO_BTI) && tcg_bti) {
        tcg_out32(s, insn);
    }
}

/* Register to register move using ORR (shifted register with no shift). */
static void tcg_out_movr(TCGContext *s, TCGType ext, TCGReg rd, TCGReg rm)
{
    tcg_out_insn(s, logic_shift, ORR, ext, rd, TCG_REG_XZR, rm);
}

/* Register to register move using ADDI (move to/from SP).  */
static void tcg_out_movr_sp(TCGContext *s, TCGType ext, TCGReg rd, TCGReg rn)
{
    tcg_out_insn(s, addsub_imm, ADDI, ext, rd, rn, 0);
}

/* This function is used for the Logical (immediate) instruction group.
   The value of LIMM must satisfy IS_LIMM.  See the comment above about
   only supporting simplified logical immediates.  */
static void tcg_out_logicali(TCGContext *s, AArch64Insn insn, TCGType ext,
                             TCGReg rd, TCGReg rn, uint64_t limm)
{
    unsigned h, l, r, c;

    tcg_debug_assert(is_limm(limm));

    h = clz64(limm);
    l = ctz64(limm);
    if (l == 0) {
        r = 0;                  /* form 0....01....1 */
        c = ctz64(~limm) - 1;
        if (h == 0) {
            r = clz64(~limm);   /* form 1..10..01..1 */
            c += r;
        }
    } else {
        r = 64 - l;             /* form 1....10....0 or 0..01..10..0 */
        c = r - h - 1;
    }
    if (ext == TCG_TYPE_I32) {
        r &= 31;
        c &= 31;
    }

    tcg_out_insn_logic_imm(s, insn, ext, rd, rn, ext, r, c);
}

static void tcg_out_dupi_vec(TCGContext *s, TCGType type, unsigned vece,
                             TCGReg rd, int64_t v64)
{
    bool q = type == TCG_TYPE_V128;
    int cmode, imm8, i;

    /* Test all bytes equal first.  */
    if (vece == MO_8) {
        imm8 = (uint8_t)v64;
        tcg_out_insn(s, simd_imm, MOVI, q, rd, 0, 0xe, imm8);
        return;
    }

    /*
     * Test all bytes 0x00 or 0xff second.  This can match cases that
     * might otherwise take 2 or 3 insns for MO_16 or MO_32 below.
     */
    for (i = imm8 = 0; i < 8; i++) {
        uint8_t byte = v64 >> (i * 8);
        if (byte == 0xff) {
            imm8 |= 1 << i;
        } else if (byte != 0) {
            goto fail_bytes;
        }
    }
    tcg_out_insn(s, simd_imm, MOVI, q, rd, 1, 0xe, imm8);
    return;
 fail_bytes:

    /*
     * Tests for various replications.  For each element width, if we
     * cannot find an expansion there's no point checking a larger
     * width because we already know by replication it cannot match.
     */
    if (vece == MO_16) {
        uint16_t v16 = v64;

        if (is_shimm16(v16, &cmode, &imm8)) {
            tcg_out_insn(s, simd_imm, MOVI, q, rd, 0, cmode, imm8);
            return;
        }
        if (is_shimm16(~v16, &cmode, &imm8)) {
            tcg_out_insn(s, simd_imm, MVNI, q, rd, 0, cmode, imm8);
            return;
        }

        /*
         * Otherwise, all remaining constants can be loaded in two insns:
         * rd = v16 & 0xff, rd |= v16 & 0xff00.
         */
        tcg_out_insn(s, simd_imm, MOVI, q, rd, 0, 0x8, v16 & 0xff);
        tcg_out_insn(s, simd_imm, ORR, q, rd, 0, 0xa, v16 >> 8);
        return;
    } else if (vece == MO_32) {
        uint32_t v32 = v64;
        uint32_t n32 = ~v32;

        if (is_shimm32(v32, &cmode, &imm8) ||
            is_soimm32(v32, &cmode, &imm8) ||
            is_fimm32(v32, &cmode, &imm8)) {
            tcg_out_insn(s, simd_imm, MOVI, q, rd, 0, cmode, imm8);
            return;
        }
        if (is_shimm32(n32, &cmode, &imm8) ||
            is_soimm32(n32, &cmode, &imm8)) {
            tcg_out_insn(s, simd_imm, MVNI, q, rd, 0, cmode, imm8);
            return;
        }

        /*
         * Restrict the set of constants to those we can load with
         * two instructions.  Others we load from the pool.
         */
        i = is_shimm32_pair(v32, &cmode, &imm8);
        if (i) {
            tcg_out_insn(s, simd_imm, MOVI, q, rd, 0, cmode, imm8);
            tcg_out_insn(s, simd_imm, ORR, q, rd, 0, i,
                         extract32(v32, i * 4, 8));
            return;
        }
        i = is_shimm32_pair(n32, &cmode, &imm8);
        if (i) {
            tcg_out_insn(s, simd_imm, MVNI, q, rd, 0, cmode, imm8);
            tcg_out_insn(s, simd_imm, BIC, q, rd, 0, i,
                         extract32(n32, i * 4, 8));
            return;
        }
    } else if (is_fimm64(v64, &cmode, &imm8)) {
        tcg_out_insn(s, simd_imm, MOVI, q, rd, 1, cmode, imm8);
        return;
    }

    /*
     * As a last resort, load from the constant pool.  Sadly there
     * is no LD1R (literal), so store the full 16-byte vector.
     */
    if (type == TCG_TYPE_V128) {
        new_pool_l2(s, R_AARCH64_CONDBR19, s->code_ptr, 0, v64, v64);
        tcg_out_insn(s, ldlit, LDR_v128, 0, rd);
    } else {
        new_pool_label(s, v64, R_AARCH64_CONDBR19, s->code_ptr, 0);
        tcg_out_insn(s, ldlit, LDR_v64, 0, rd);
    }
}

static bool tcg_out_dup_vec(TCGContext *s, TCGType type, unsigned vece,
                            TCGReg rd, TCGReg rs)
{
    int is_q = type - TCG_TYPE_V64;
    tcg_out_insn(s, simd_copy, DUP, is_q, rd, rs, 1 << vece, 0);
    return true;
}

static bool tcg_out_dupm_vec(TCGContext *s, TCGType type, unsigned vece,
                             TCGReg r, TCGReg base, intptr_t offset)
{
    TCGReg temp = TCG_REG_TMP0;

    if (offset < -0xffffff || offset > 0xffffff) {
        tcg_out_movi(s, TCG_TYPE_PTR, temp, offset);
        tcg_out_insn(s, addsub_shift, ADD, 1, temp, temp, base);
        base = temp;
    } else {
        AArch64Insn add_insn = Iaddsub_imm_ADDI;

        if (offset < 0) {
            add_insn = Iaddsub_imm_SUBI;
            offset = -offset;
        }
        if (offset & 0xfff000) {
            tcg_out_insn_addsub_imm(s, add_insn, 1, temp, base,
                                    offset & 0xfff000);
            base = temp;
        }
        if (offset & 0xfff) {
            tcg_out_insn_addsub_imm(s, add_insn, 1, temp, base, offset & 0xfff);
            base = temp;
        }
    }
    tcg_out_insn(s, simd_loadrep, LD1R, type == TCG_TYPE_V128, r, base, vece);
    return true;
}

/*
 * A captured translation (tcg-cache.h): the value's provenance is the
 * caller's (s->cap_kind), else the value itself.  A relocatable one is
 * recorded in whatever form is chosen; the value itself only where the
 * form is PC-relative.
 */
static void tcg_out_movi_cap(TCGContext *s, int kind, int form,
                             uint16_t aux, tcg_target_long value)
{
    if (kind > TCG_CAP_ABS) {
        if (form == TCG_CAPF_NONE) {
            tcg_cap_fail(s, TCG_CACHE_X_ORR_PTR);
        } else {
            tcg_cap_rec_k(s, s->code_ptr, form, kind, aux, value);
        }
    }
}

static void tcg_out_movi(TCGContext *s, TCGType type, TCGReg rd,
                         tcg_target_long value)
{
    tcg_target_long svalue = value;
    tcg_target_long ivalue = ~value;
    tcg_target_long t0, t1, t2;
    int s0, s1;
    AArch64Insn opc;
    const int kind = s->cap_kind;
    const tcg_target_long cvalue = value;
    uint16_t mx = type == TCG_TYPE_I64 ? TCG_CAP_MOVW_X : 0;

    switch (type) {
    case TCG_TYPE_I32:
    case TCG_TYPE_I64:
        tcg_debug_assert(rd < 32);
        break;
    default:
        g_assert_not_reached();
    }

    /* For 32-bit values, discard potential garbage in value.  For 64-bit
       values within [2**31, 2**32-1], we can create smaller sequences by
       interpreting this as a negative 32-bit number, while ensuring that
       the high 32 bits are cleared by setting SF=0.  */
    if (type == TCG_TYPE_I32 || (value & ~0xffffffffull) == 0) {
        svalue = (int32_t)value;
        value = (uint32_t)value;
        ivalue = (uint32_t)ivalue;
        type = TCG_TYPE_I32;
        mx = 0;
    }

    /* Speed things up by handling the common case of small positive
       and negative values specially.  */
    if ((value & ~0xffffull) == 0) {
        tcg_out_movi_cap(s, kind, TCG_CAPF_MOVW, mx | 1, cvalue);
        tcg_out_insn(s, movw, MOVZ, type, rd, value, 0);
        return;
    } else if ((ivalue & ~0xffffull) == 0) {
        tcg_out_movi_cap(s, kind, TCG_CAPF_MOVW,
                         mx | TCG_CAP_MOVW_MOVN | 1, cvalue);
        tcg_out_insn(s, movw, MOVN, type, rd, ivalue, 0);
        return;
    }

    /* Check for bitfield immediates.  For the benefit of 32-bit quantities,
       use the sign-extended value.  That lets us match rotated values such
       as 0xff0000ff with the same 64-bit logic matching 0xffffffffff0000ff. */
    if (is_limm(svalue)) {
        tcg_out_movi_cap(s, kind, TCG_CAPF_NONE, 0, cvalue);
        tcg_out_logicali(s, Ilogic_imm_ORRI, type, rd, TCG_REG_XZR, svalue);
        return;
    }

    /* Look for host pointer values within 4G of the PC.  This happens
       often when loading pointers to QEMU's own data structures.  */
    if (type == TCG_TYPE_I64) {
        intptr_t src_rx = (intptr_t)tcg_splitwx_to_rx(s->code_ptr);
        tcg_target_long disp = value - src_rx;
        if (disp == sextract64(disp, 0, 21)) {
            tcg_cap_prov(s, kind > TCG_CAP_ABS ? kind : TCG_CAP_ABS);
            tcg_out_insn(s, pcrel, ADR, rd, disp);
            tcg_cap_prov(s, kind);
            return;
        }
        disp = (value >> 12) - (src_rx >> 12);
        if (disp == sextract64(disp, 0, 21)) {
            tcg_cap_prov(s, kind > TCG_CAP_ABS ? kind : TCG_CAP_ABS);
            s->cap_adrp = value & 0xfff ? TCG_CAPF_ADRP_ADD : TCG_CAPF_ADRP;
            tcg_out_insn(s, pcrel, ADRP, rd, disp);
            tcg_cap_prov(s, kind);
            if (value & 0xfff) {
                tcg_out_insn(s, addsub_imm, ADDI, type, rd, rd, value & 0xfff);
            }
            return;
        }
    }

    /* Would it take fewer insns to begin with MOVN?  */
    if (ctpop64(value) >= 32) {
        t0 = ivalue;
        opc = Imovw_MOVN;
    } else {
        t0 = value;
        opc = Imovw_MOVZ;
    }
    s0 = ctz64(t0) & (63 & -16);
    t1 = t0 & ~(0xffffull << s0);
    s1 = ctz64(t1) & (63 & -16);
    t2 = t1 & ~(0xffffull << s1);
    if (t2 == 0) {
        tcg_out_movi_cap(s, kind, TCG_CAPF_MOVW,
                         mx | (opc == Imovw_MOVN ? TCG_CAP_MOVW_MOVN : 0)
                         | 1 << (s0 / 16) | (t1 ? 1 << (s1 / 16) : 0),
                         cvalue);
        tcg_out_insn_movw(s, opc, type, rd, t0 >> s0, s0);
        if (t1 != 0) {
            tcg_out_insn(s, movw, MOVK, type, rd, value >> s1, s1);
        }
        return;
    }

    /*
     * Built in place in cold code (tcg_tblayout), whose pool could be out
     * of LDR's reach.
     */
    if (s->lay_cold_now) {
        uint16_t m = 1;

        for (int sh = 16; sh < 64; sh += 16) {
            m |= (value >> sh) & 0xffff ? 1 << (sh / 16) : 0;
        }
        tcg_out_movi_cap(s, kind, TCG_CAPF_MOVW, mx | m, cvalue);
        tcg_out_insn(s, movw, MOVZ, type, rd, value & 0xffff, 0);
        for (int sh = 16; sh < 64; sh += 16) {
            if ((value >> sh) & 0xffff) {
                tcg_out_insn(s, movw, MOVK, type, rd, value >> sh, sh);
            }
        }
        return;
    }

    /*
     * For more than 2 insns, dump it into the constant pool: the pool word
     * keeps the value's provenance, the LDR refers to the TB's own pool.
     */
    new_pool_label(s, value, R_AARCH64_CONDBR19, s->code_ptr, 0);
    tcg_cap_prov(s, TCG_CAP_NONE);
    tcg_out_insn(s, ldlit, LDR, 0, rd);
    tcg_cap_prov(s, kind);
}

static bool tcg_out_xchg(TCGContext *s, TCGType type, TCGReg r1, TCGReg r2)
{
    return false;
}

static void tcg_out_addi_ptr(TCGContext *s, TCGReg rd, TCGReg rs,
                             tcg_target_long imm)
{
    /* This function is only used for passing structs by reference. */
    g_assert_not_reached();
}

static void tcg_out_ldst(TCGContext *s, AArch64Insn insn, TCGReg rd,
                         TCGReg rn, intptr_t offset, int lgsize)
{
    /* If the offset is naturally aligned and in range, then we can
       use the scaled uimm12 encoding */
    if (offset >= 0 && !(offset & ((1 << lgsize) - 1))) {
        uintptr_t scaled_uimm = offset >> lgsize;
        if (scaled_uimm <= 0xfff) {
            tcg_out_insn_ldst_uimm(s, insn, rd, rn, scaled_uimm);
            return;
        }
    }

    /* Small signed offsets can use the unscaled encoding.  */
    if (offset >= -256 && offset < 256) {
        tcg_out_insn_ldst_imm(s, insn, rd, rn, offset);
        return;
    }

    /* Worst-case scenario, move offset to temp register, use reg offset.  */
    tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0, offset);
    tcg_out_insn_ldst_reg(s, insn, rd, rn, TCG_TYPE_I64, TCG_REG_TMP0);
}

static bool tcg_out_mov(TCGContext *s, TCGType type, TCGReg ret, TCGReg arg)
{
    if (ret == arg) {
        return true;
    }
    switch (type) {
    case TCG_TYPE_I32:
    case TCG_TYPE_I64:
        if (ret < 32 && arg < 32) {
            tcg_out_movr(s, type, ret, arg);
            break;
        } else if (ret < 32) {
            tcg_out_insn(s, simd_copy, UMOV, type, ret, arg, 0, 0);
            break;
        } else if (arg < 32) {
            tcg_out_insn(s, simd_copy, INS, 0, ret, arg, 4 << type, 0);
            break;
        }
        /* FALLTHRU */

    case TCG_TYPE_V64:
        tcg_debug_assert(ret >= 32 && arg >= 32);
        tcg_out_insn(s, qrrr_e, ORR, 0, 0, ret, arg, arg);
        break;
    case TCG_TYPE_V128:
        tcg_debug_assert(ret >= 32 && arg >= 32);
        tcg_out_insn(s, qrrr_e, ORR, 1, 0, ret, arg, arg);
        break;

    default:
        g_assert_not_reached();
    }
    return true;
}

static void tcg_out_ld(TCGContext *s, TCGType type, TCGReg ret,
                       TCGReg base, intptr_t ofs)
{
    AArch64Insn insn;
    int lgsz;

    switch (type) {
    case TCG_TYPE_I32:
        insn = (ret < 32 ? Ildst_imm_LDRW : Ildst_imm_LDRVS);
        lgsz = 2;
        break;
    case TCG_TYPE_I64:
        insn = (ret < 32 ? Ildst_imm_LDRX : Ildst_imm_LDRVD);
        lgsz = 3;
        break;
    case TCG_TYPE_V64:
        insn = Ildst_imm_LDRVD;
        lgsz = 3;
        break;
    case TCG_TYPE_V128:
        insn = Ildst_imm_LDRVQ;
        lgsz = 4;
        break;
    default:
        g_assert_not_reached();
    }
    tcg_out_ldst(s, insn, ret, base, ofs, lgsz);
}

static void tcg_out_st(TCGContext *s, TCGType type, TCGReg src,
                       TCGReg base, intptr_t ofs)
{
    AArch64Insn insn;
    int lgsz;

    switch (type) {
    case TCG_TYPE_I32:
        insn = (src < 32 ? Ildst_imm_STRW : Ildst_imm_STRVS);
        lgsz = 2;
        break;
    case TCG_TYPE_I64:
        insn = (src < 32 ? Ildst_imm_STRX : Ildst_imm_STRVD);
        lgsz = 3;
        break;
    case TCG_TYPE_V64:
        insn = Ildst_imm_STRVD;
        lgsz = 3;
        break;
    case TCG_TYPE_V128:
        insn = Ildst_imm_STRVQ;
        lgsz = 4;
        break;
    default:
        g_assert_not_reached();
    }
    tcg_out_ldst(s, insn, src, base, ofs, lgsz);
}

static inline bool tcg_out_sti(TCGContext *s, TCGType type, TCGArg val,
                               TCGReg base, intptr_t ofs)
{
    if (type <= TCG_TYPE_I64 && val == 0) {
        tcg_out_st(s, type, TCG_REG_XZR, base, ofs);
        return true;
    }
    return false;
}

static inline void tcg_out_bfm(TCGContext *s, TCGType ext, TCGReg rd,
                               TCGReg rn, unsigned int a, unsigned int b)
{
    tcg_out_insn(s, bitfield, BFM, ext, rd, rn, ext, a, b);
}

static inline void tcg_out_ubfm(TCGContext *s, TCGType ext, TCGReg rd,
                                TCGReg rn, unsigned int a, unsigned int b)
{
    tcg_out_insn(s, bitfield, UBFM, ext, rd, rn, ext, a, b);
}

static inline void tcg_out_sbfm(TCGContext *s, TCGType ext, TCGReg rd,
                                TCGReg rn, unsigned int a, unsigned int b)
{
    tcg_out_insn(s, bitfield, SBFM, ext, rd, rn, ext, a, b);
}

static inline void tcg_out_extr(TCGContext *s, TCGType ext, TCGReg rd,
                                TCGReg rn, TCGReg rm, unsigned int a)
{
    tcg_out_insn(s, extract, EXTR, ext, rd, rn, rm, a);
}

static void tgen_cmp(TCGContext *s, TCGType ext, TCGCond cond,
                     TCGReg a, TCGReg b)
{
    if (is_tst_cond(cond)) {
        tcg_out_insn(s, logic_shift, ANDS, ext, TCG_REG_XZR, a, b);
    } else {
        tcg_out_insn(s, addsub_shift, SUBS, ext, TCG_REG_XZR, a, b);
    }
}

static void tgen_cmpi(TCGContext *s, TCGType ext, TCGCond cond,
                      TCGReg a, tcg_target_long b)
{
    if (is_tst_cond(cond)) {
        tcg_out_logicali(s, Ilogic_imm_ANDSI, ext, TCG_REG_XZR, a, b);
    } else if (b >= 0) {
        tcg_debug_assert(is_aimm(b));
        tcg_out_insn(s, addsub_imm, SUBSI, ext, TCG_REG_XZR, a, b);
    } else {
        tcg_debug_assert(is_aimm(-b));
        tcg_out_insn(s, addsub_imm, ADDSI, ext, TCG_REG_XZR, a, -b);
    }
}

static void tcg_out_cmp(TCGContext *s, TCGType ext, TCGCond cond, TCGReg a,
                        tcg_target_long b, bool const_b)
{
    if (const_b) {
        tgen_cmpi(s, ext, cond, a, b);
    } else {
        tgen_cmp(s, ext, cond, a, b);
    }
}

static void tcg_out_goto(TCGContext *s, const tcg_insn_unit *target)
{
    ptrdiff_t offset = tcg_pcrel_diff(s, target) >> 2;
    tcg_debug_assert(offset == sextract64(offset, 0, 26));
    tcg_out_insn(s, branch, B, offset);
}

/*
 * tcg_tlbpin: load the TB's pinned TLB mask and table, at the TB's start
 * and after every call (a helper may flush or resize the TLB).
 */
static void tcg_out_tlb_pin_load(TCGContext *s)
{
    if (s->tlb_pin_ofs) {
        QEMU_BUILD_BUG_ON(offsetof(CPUTLBDescFast, mask) != 0);
        QEMU_BUILD_BUG_ON(offsetof(CPUTLBDescFast, table) != 8);
        tcg_out_insn(s, ldstpair, LDP, TCG_REG_TLB_MASK, TCG_REG_TLB_TABLE,
                     TCG_AREG0, s->tlb_pin_ofs, 1, 0);
    }
}

static void tcg_out_call_int(TCGContext *s, const tcg_insn_unit *target)
{
    ptrdiff_t offset = tcg_pcrel_diff(s, target) >> 2;

    tcg_cap_prov(s, tcg_cap_kind_of(s, target));
    if (offset == sextract64(offset, 0, 26)) {
        tcg_out_insn(s, branch, BL, offset);
    } else {
        tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0, (intptr_t)target);
        tcg_out_insn(s, bcond_reg, BLR, TCG_REG_TMP0);
    }
    tcg_cap_prov(s, TCG_CAP_NONE);
    tcg_out_tlb_pin_load(s);
}

static void tcg_out_call(TCGContext *s, const tcg_insn_unit *target,
                         const TCGHelperInfo *info)
{
    tcg_out_call_int(s, target);
}

static void tcg_out_br(TCGContext *s, TCGLabel *l)
{
    if (!l->has_value) {
        tcg_out_reloc(s, s->code_ptr, R_AARCH64_JUMP26, l, 0);
        tcg_out_insn(s, branch, B, 0);
    } else {
        tcg_out_goto(s, l->u.value_ptr);
    }
}

static void tgen_brcond(TCGContext *s, TCGType type, TCGCond c,
                        TCGReg a, TCGReg b, TCGLabel *l)
{
    tgen_cmp(s, type, c, a, b);
    tcg_out_reloc(s, s->code_ptr, R_AARCH64_CONDBR19, l, 0);
    tcg_out_insn(s, bcond_imm, B_C, c, 0);
}

static void tgen_brcondi(TCGContext *s, TCGType ext, TCGCond c,
                         TCGReg a, tcg_target_long b, TCGLabel *l)
{
    int tbit = -1;
    bool need_cmp = true;

    switch (c) {
    case TCG_COND_EQ:
    case TCG_COND_NE:
        /* cmp xN,0; b.ne L -> cbnz xN,L */
        if (b == 0) {
            need_cmp = false;
        }
        break;
    case TCG_COND_LT:
    case TCG_COND_GE:
        /* cmp xN,0; b.mi L -> tbnz xN,63,L */
        if (b == 0) {
            c = (c == TCG_COND_LT ? TCG_COND_TSTNE : TCG_COND_TSTEQ);
            tbit = ext ? 63 : 31;
            need_cmp = false;
        }
        break;
    case TCG_COND_TSTEQ:
    case TCG_COND_TSTNE:
        /* tst xN,0xffffffff; b.ne L -> cbnz wN,L */
        if (b == UINT32_MAX) {
            c = tcg_tst_eqne_cond(c);
            ext = TCG_TYPE_I32;
            need_cmp = false;
            break;
        }
        /* tst xN,1<<B; b.ne L -> tbnz xN,B,L */
        if (is_power_of_2(b)) {
            tbit = ctz64(b);
            need_cmp = false;
        }
        break;
    default:
        break;
    }

    if (need_cmp) {
        tgen_cmpi(s, ext, c, a, b);
        tcg_out_reloc(s, s->code_ptr, R_AARCH64_CONDBR19, l, 0);
        tcg_out_insn(s, bcond_imm, B_C, c, 0);
        return;
    }

    if (tbit >= 0) {
        tcg_out_reloc(s, s->code_ptr, R_AARCH64_TSTBR14, l, 0);
        switch (c) {
        case TCG_COND_TSTEQ:
            tcg_out_insn(s, tbz, TBZ, a, tbit, 0);
            break;
        case TCG_COND_TSTNE:
            tcg_out_insn(s, tbz, TBNZ, a, tbit, 0);
            break;
        default:
            g_assert_not_reached();
        }
    } else {
        tcg_out_reloc(s, s->code_ptr, R_AARCH64_CONDBR19, l, 0);
        switch (c) {
        case TCG_COND_EQ:
            tcg_out_insn(s, cbz, CBZ, ext, a, 0);
            break;
        case TCG_COND_NE:
            tcg_out_insn(s, cbz, CBNZ, ext, a, 0);
            break;
        default:
            g_assert_not_reached();
        }
    }
}

static const TCGOutOpBrcond outop_brcond = {
    .base.static_constraint = C_O0_I2(r, rC),
    .out_rr = tgen_brcond,
    .out_ri = tgen_brcondi,
};

static inline void tcg_out_rev(TCGContext *s, int ext, MemOp s_bits,
                               TCGReg rd, TCGReg rn)
{
    /* REV, REV16, REV32 */
    tcg_out_insn_rr_sf(s, Irr_sf_REV | (s_bits << 10), ext, rd, rn);
}

static inline void tcg_out_sxt(TCGContext *s, TCGType ext, MemOp s_bits,
                               TCGReg rd, TCGReg rn)
{
    /* Using ALIASes SXTB, SXTH, SXTW, of SBFM Xd, Xn, #0, #7|15|31 */
    int bits = (8 << s_bits) - 1;
    tcg_out_sbfm(s, ext, rd, rn, 0, bits);
}

static void tcg_out_ext8s(TCGContext *s, TCGType type, TCGReg rd, TCGReg rn)
{
    tcg_out_sxt(s, type, MO_8, rd, rn);
}

static void tcg_out_ext16s(TCGContext *s, TCGType type, TCGReg rd, TCGReg rn)
{
    tcg_out_sxt(s, type, MO_16, rd, rn);
}

static void tcg_out_ext32s(TCGContext *s, TCGReg rd, TCGReg rn)
{
    tcg_out_sxt(s, TCG_TYPE_I64, MO_32, rd, rn);
}

static void tcg_out_exts_i32_i64(TCGContext *s, TCGReg rd, TCGReg rn)
{
    tcg_out_ext32s(s, rd, rn);
}

static inline void tcg_out_uxt(TCGContext *s, MemOp s_bits,
                               TCGReg rd, TCGReg rn)
{
    /* Using ALIASes UXTB, UXTH of UBFM Wd, Wn, #0, #7|15 */
    int bits = (8 << s_bits) - 1;
    tcg_out_ubfm(s, 0, rd, rn, 0, bits);
}

static void tcg_out_ext8u(TCGContext *s, TCGReg rd, TCGReg rn)
{
    tcg_out_uxt(s, MO_8, rd, rn);
}

static void tcg_out_ext16u(TCGContext *s, TCGReg rd, TCGReg rn)
{
    tcg_out_uxt(s, MO_16, rd, rn);
}

static void tcg_out_ext32u(TCGContext *s, TCGReg rd, TCGReg rn)
{
    tcg_out_movr(s, TCG_TYPE_I32, rd, rn);
}

static void tcg_out_extu_i32_i64(TCGContext *s, TCGReg rd, TCGReg rn)
{
    tcg_out_ext32u(s, rd, rn);
}

static void tcg_out_extrl_i64_i32(TCGContext *s, TCGReg rd, TCGReg rn)
{
    tcg_out_mov(s, TCG_TYPE_I32, rd, rn);
}

#define TCG_TARGET_HAS_host_counter
static void tgen_host_counter(TCGContext *s, TCGReg a0, bool ordered)
{
    if (ordered) {
        tcg_out32(s, 0xd5033fdf);           /* isb */
    }
    tcg_out32(s, 0xd53be040 | a0);          /* mrs a0, cntvct_el0 */
}

static const TCGOutOpHostCounter outop_host_counter = {
    .base.static_constraint = C_O1_I0(r),
    .out_r = tgen_host_counter,
};

/*
 * ISB rather than YIELD: on current Apple cores YIELD costs no more than
 * a NOP, while ISB holds the core for some tens of cycles, as x86 PAUSE
 * does.
 */
#define TCG_TARGET_HAS_SPIN_HINT
static void tcg_out_spin_hint(TCGContext *s)
{
    tcg_out32(s, 0xd5033fdf); /* isb */
}

static void tcg_out_mb(TCGContext *s, unsigned a0)
{
    static const uint32_t sync[] = {
        [0 ... TCG_MO_ALL]            = DMB_ISH | DMB_LD | DMB_ST,
        [TCG_MO_ST_ST]                = DMB_ISH | DMB_ST,
        [TCG_MO_LD_LD]                = DMB_ISH | DMB_LD,
        [TCG_MO_LD_ST]                = DMB_ISH | DMB_LD,
        [TCG_MO_LD_ST | TCG_MO_LD_LD] = DMB_ISH | DMB_LD,
    };
    tcg_out32(s, sync[a0 & TCG_MO_ALL]);
}

typedef struct {
    TCGReg base;
    TCGReg index;
    TCGType index_ext;
    TCGAtomAlign aa;
} HostAddress;

bool tcg_target_has_memory_bswap(MemOp memop)
{
    return false;
}

static void tcg_out_qemu_ld_direct(TCGContext *s, MemOp memop, TCGType ext,
                                   TCGReg data_r, HostAddress h);
static void tcg_out_qemu_st_direct(TCGContext *s, MemOp memop,
                                   TCGReg data_r, HostAddress h);

static const TCGLdstHelperParam ldst_helper_param = {
    .ntmp = 1, .tmp = { TCG_REG_TMP0 }
};

/*
 * Around a guest access slow path's helper call: save @regs below SP, or
 * restore them except @keep (the access's outputs) and release the area.
 */
static void tcg_out_ldst_save(TCGContext *s, TCGRegSet regs, bool restore,
                              TCGRegSet keep)
{
    uint64_t vregs = (uint64_t)regs >> TCG_REG_V0;
    uint64_t xregs = regs & MAKE_64BIT_MASK(0, TCG_REG_V0);
    unsigned nv = ctpop64(vregs), nx = ctpop64(xregs), size, off = 0;

    size = nv * 16 + ROUND_UP(nx * 8, 16);
    if (size == 0) {
        return;
    }
    if (!restore) {
        tcg_out_insn(s, addsub_imm, SUBI, TCG_TYPE_I64,
                     TCG_REG_SP, TCG_REG_SP, size);
    }
    for (; vregs; vregs &= vregs - 1) {
        TCGReg r = TCG_REG_V0 + ctz64(vregs);

        if (!restore) {
            tcg_out_st(s, TCG_TYPE_V128, r, TCG_REG_SP, off);
        } else if (!tcg_regset_test_reg(keep, r)) {
            tcg_out_ld(s, TCG_TYPE_V128, r, TCG_REG_SP, off);
        }
        off += 16;
    }
    for (; xregs; xregs &= xregs - 1) {
        TCGReg r = ctz64(xregs);

        if (!restore) {
            tcg_out_st(s, TCG_TYPE_I64, r, TCG_REG_SP, off);
        } else if (!tcg_regset_test_reg(keep, r)) {
            tcg_out_ld(s, TCG_TYPE_I64, r, TCG_REG_SP, off);
        }
        off += 8;
    }
    if (restore) {
        tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64,
                     TCG_REG_SP, TCG_REG_SP, size);
    }
}

/* tcg_lazysync: store the dirty globals before the slow path's call. */
/*
 * Registers for pinned globals (tcg_temp_pin): the callee-saved ones not
 * otherwise reserved (x28 holds guest_base or the return stack), which
 * helpers keep, then caller-saved ones above the argument registers, which
 * are stored around calls and reloaded after them
 * (tcg_out_pinned_clobbered).  On Linux hosts x18 is an ordinary
 * caller-saved register, unless the host code uses it for a shadow call
 * stack: a seventeenth.
 */
#if defined(CONFIG_LINUX) && !__has_feature(shadow_call_stack)
#define TCG_TARGET_NB_PIN_REGS 17
#else
#define TCG_TARGET_NB_PIN_REGS 16
#endif
/*
 * System mode pins only the first seven, x20-x26: callee-saved, so calls
 * need no saves, and clear of x-tlbpin's x27 and x28.
 */
#define TCG_TARGET_NB_PIN_REGS_SYSTEM 7
static const TCGReg tcg_target_pin_regs[TCG_TARGET_NB_PIN_REGS] = {
    TCG_REG_X20, TCG_REG_X21, TCG_REG_X22, TCG_REG_X23,
    TCG_REG_X24, TCG_REG_X25, TCG_REG_X26, TCG_REG_X27,
    TCG_REG_X8, TCG_REG_X9, TCG_REG_X10, TCG_REG_X11,
    TCG_REG_X12, TCG_REG_X13, TCG_REG_X14, TCG_REG_X15,
#if TCG_TARGET_NB_PIN_REGS > 16
    TCG_REG_X18,
#endif
};

/*
 * Registers for boundary globals (tcg_boundary_global_add): argument
 * registers, which the allocator uses between TB boundaries as before.
 */
#define TCG_TARGET_NB_BOUNDARY_REGS 3
static const TCGReg tcg_target_boundary_regs[TCG_TARGET_NB_BOUNDARY_REGS] = {
    TCG_REG_X6, TCG_REG_X7, TCG_REG_X5,
};

/*
 * Vector registers for pinned V128 globals: v8-v23, the ones Arm's vector
 * PCS preserves whole, leaving v0-v7 and v24-v31 to the allocator.  Only
 * with tcg_vregs_all, whose prologue keeps the caller's d8-d15.
 */
#define TCG_TARGET_NB_PIN_VREGS (tcg_vregs_all ? 16 : 0)
static const TCGReg tcg_target_pin_vregs[16] = {
    TCG_REG_V8, TCG_REG_V9, TCG_REG_V10, TCG_REG_V11,
    TCG_REG_V12, TCG_REG_V13, TCG_REG_V14, TCG_REG_V15,
    TCG_REG_V16, TCG_REG_V17, TCG_REG_V18, TCG_REG_V19,
    TCG_REG_V20, TCG_REG_V21, TCG_REG_V22, TCG_REG_V23,
};

/*
 * System mode: store the pinned globals with STP where two of them have
 * adjacent env slots, STR for the rest.  The slow paths share one copy
 * per TB (TCGContext.pin_st_tail), called with BL: LR is TCG_REG_TMP2,
 * free in a slow path.
 */
static void tcg_out_pinned_st_pairs(TCGContext *s)
{
    TCGTemp *t[ARRAY_SIZE(s->pinned)];
    int n = 0;

    for (int i = 0; i < s->nb_pinned; i++) {
        TCGTemp *ts = s->pinned[i];

        if (ts->type == TCG_TYPE_I64 && ts->mem_base->reg == TCG_AREG0 &&
            !(ts->mem_offset & 7) && ts->mem_offset >= -0x200 &&
            ts->mem_offset < 0x1f8) {
            t[n++] = ts;
        } else {
            tcg_out_st(s, ts->type, ts->reg, ts->mem_base->reg,
                       ts->mem_offset);
        }
    }
    /* By env offset; n is small. */
    for (int i = 1; i < n; i++) {
        for (int j = i; j > 0 && t[j]->mem_offset < t[j - 1]->mem_offset; j--) {
            TCGTemp *x = t[j];

            t[j] = t[j - 1];
            t[j - 1] = x;
        }
    }
    for (int i = 0; i < n; i++) {
        if (i + 1 < n && t[i + 1]->mem_offset == t[i]->mem_offset + 8) {
            tcg_out_insn(s, ldstpair, STP, t[i]->reg, t[i + 1]->reg,
                         TCG_AREG0, t[i]->mem_offset, 1, 0);
            i++;
        } else {
            tcg_out_st(s, TCG_TYPE_I64, t[i]->reg, TCG_AREG0,
                       t[i]->mem_offset);
        }
    }
}

/* The slow paths' shared copy: the stores, then return. */
static void tcg_out_pinned_st_tail(TCGContext *s)
{
    tcg_out_pinned_st_pairs(s);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);
}

static void tcg_out_ldst_writeback(TCGContext *s, TCGLabelQemuLdst *lb)
{
    /* The helper may leave generated code: the pinned globals first. */
    if (s->pin_st_tail) {
        /* In the same slow-path code: always within BL's reach. */
        ptrdiff_t offset = tcg_pcrel_diff(s, s->pin_st_tail) >> 2;

        tcg_debug_assert(offset == sextract64(offset, 0, 26));
        tcg_out_insn(s, branch, BL, offset);
    } else {
        tcg_out_pinned_st(s);
    }
    for (unsigned i = 0; i < lb->nb_wb; i++) {
        const TCGLdstWriteback *wb = &lb->wb[i];

        if (wb->is_const) {
            tcg_out_movi(s, wb->type, TCG_REG_TMP0, wb->val);
            tcg_out_st(s, wb->type, TCG_REG_TMP0, wb->base, wb->offset);
        } else {
            tcg_out_st(s, wb->type, wb->reg, wb->base, wb->offset);
        }
    }
}

/* The registers a load's slow path sets, not to be restored over. */
static TCGRegSet ldst_outputs(TCGLabelQemuLdst *lb)
{
    TCGRegSet set = 0;

    if (lb->is_ld || lb->atomic) {
        tcg_regset_set_reg(set, lb->datalo_reg);
        if (lb->type == TCG_TYPE_I128) {
            tcg_regset_set_reg(set, lb->datahi_reg);
        }
    }
    return set;
}

/*
 * tcg_tblayout: a branch to the slow path, which goes to the cold part,
 * where the fast path's conditional branch can reach it.
 */
static bool tcg_out_ldst_veneer(TCGContext *s, TCGLabelQemuLdst *lb)
{
    if (!reloc_pc19(lb->label_ptr[0], tcg_splitwx_to_rx(s->code_ptr))) {
        return false;
    }
    lb->label_ptr[0] = s->code_ptr;
    lb->veneer = true;
    tcg_out_insn(s, branch, B, 0);
    return true;
}

/* Point the fast path's branch, or its veneer, at the slow path. */
static bool tcg_out_ldst_slow_entry(TCGContext *s, TCGLabelQemuLdst *lb)
{
    const tcg_insn_unit *target = tcg_splitwx_to_rx(s->code_ptr);

    return lb->veneer ? reloc_pc26(lb->label_ptr[0], target)
                      : reloc_pc19(lb->label_ptr[0], target);
}

/*
 * The out-of-line path of an MO_ACQ_REL access that crosses a 16-byte
 * boundary (see tcg_out_acqrel_check), and in system mode also of its
 * TLB miss (see prepare_host_addr): call helper_tso_cross_ld/st, which
 * perform the access and, if it crosses, count the crossing and have the
 * insn promoted (retranslated with MO_ACQ_REL_CROSS, whose code has no
 * check).
 *
 * The access goes through a helper rather than out-of-line code because
 * a fault must be unwound to its guest insn, which works from the
 * helper's return address (in the insn's code) but not from a host pc
 * out here.
 */
/*
 * tcg_slowthunk: the thunk at the start of a chunk's cold part, called
 * from an MO_ACQ_REL access's slow path with LR pointing at the access's
 * descriptor (TSO_THUNK_*).  It saves the general registers by number
 * below SP, has helper_tso_cross_thunk perform the access, reloads them
 * (except the scratch x16 and x17; on macOS not x18, the platform
 * register), and with them a load's result; then the pinned TLB mask and
 * table if the descriptor names them, and goes where the helper said.
 * The slow path saves only vector registers: the thunk keeps every
 * general one.
 */
#define TCG_TARGET_HAS_SLOW_THUNK
#define SLOW_THUNK_FRAME 256

static void tcg_out_slow_thunk(TCGContext *s)
{
    tcg_insn_unit *skip;

    tcg_out_insn(s, addsub_imm, SUBI, TCG_TYPE_I64, TCG_REG_SP, TCG_REG_SP,
                 SLOW_THUNK_FRAME);
    for (TCGReg r = TCG_REG_X0; r < TCG_REG_X30; r += 2) {
        tcg_out_insn(s, ldstpair, STP, r, r + 1, TCG_REG_SP, r * 8, 1, 0);
    }
    tcg_out_st(s, TCG_TYPE_I64, TCG_REG_LR, TCG_REG_SP, 30 * 8);
    tcg_out_mov(s, TCG_TYPE_I64, TCG_REG_X0, TCG_AREG0);
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_X1, TCG_REG_SP, 0);
    tcg_out_mov(s, TCG_TYPE_I64, TCG_REG_X2, TCG_REG_LR);
    tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0,
                 (intptr_t)helper_tso_cross_thunk);
    tcg_out_insn(s, bcond_reg, BLR, TCG_REG_TMP0);
    tcg_out_mov(s, TCG_TYPE_I64, TCG_REG_TMP0, TCG_REG_X0);
    for (TCGReg r = TCG_REG_X0; r < TCG_REG_X30; r += 2) {
        if (r == TCG_REG_X16) {
            continue;
        }
#ifdef CONFIG_DARWIN
        if (r == TCG_REG_X18) {
            tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_X19, TCG_REG_SP, 19 * 8);
            continue;
        }
#endif
        tcg_out_insn(s, ldstpair, LDP, r, r + 1, TCG_REG_SP, r * 8, 1, 0);
    }
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_LR, TCG_REG_SP, 30 * 8);
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_SP, TCG_REG_SP,
                 SLOW_THUNK_FRAME);
    /* The TLB descriptor's offset: the flags' upper half. */
    tcg_out_ldst(s, Ildst_imm_LDRSHX, TCG_REG_TMP1, TCG_REG_LR, 4 * 4 + 2, 1);
    skip = s->code_ptr;
    tcg_out_insn(s, cbz, CBZ, TCG_TYPE_I64, TCG_REG_TMP1, 0);
    tcg_out_insn(s, addsub_shift, ADD, 1, TCG_REG_TMP1, TCG_AREG0,
                 TCG_REG_TMP1);
    tcg_out_insn(s, ldstpair, LDP, TCG_REG_TLB_MASK, TCG_REG_TLB_TABLE,
                 TCG_REG_TMP1, 0, 1, 0);
    reloc_pc19(skip, tcg_splitwx_to_rx(s->code_ptr));
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_TMP0);
}

/*
 * tcg_slowthunk: the slow path as a call to the chunk's thunk and the
 * access's descriptor, for 32- and 64-bit values in general registers.
 */
static bool tcg_out_acqrel_thunk(TCGContext *s, TCGLabelQemuLdst *lb)
{
    TCGRegSet vregs = lb->save_regs & ~MAKE_64BIT_MASK(0, TCG_REG_V0);
    const tcg_insn_unit *desc;
    ptrdiff_t offset;
    uint32_t flags;

    if (!tcg_out_ldst_slow_entry(s, lb)) {
        return false;
    }
    tcg_out_ldst_writeback(s, lb);
    tcg_out_ldst_save(s, vregs, false, 0);
    offset = tcg_pcrel_diff(s, s->lay_thunk) >> 2;
    tcg_debug_assert(offset == sextract64(offset, 0, 26));
    tcg_cap_prov(s, TCG_CAP_THUNK);
    tcg_out_insn(s, branch, BL, offset);
    tcg_cap_prov(s, TCG_CAP_NONE);

    desc = tcg_splitwx_to_rx(s->code_ptr);
    /* The descriptor: its first word an offset to the return address. */
    tcg_cap_rec_k(s, s->code_ptr, TCG_CAPF_REL32, TCG_CAP_NONE, 0, 0);
    tcg_cap_rec_k(s, s->code_ptr + 1, TCG_CAPF_DATA, TCG_CAP_NONE, 16, 0);
    flags = lb->addr_reg | lb->datalo_reg << 5
            | (uint32_t)(uint16_t)s->tlb_pin_ofs << 16;
    if (lb->is_ld) {
        flags |= TSO_THUNK_IS_LD;
    }
    if (s->addr_type == TCG_TYPE_I32) {
        flags |= TSO_THUNK_ADDR32;
    }
    if (lb->type == TCG_TYPE_I64) {
        flags |= TSO_THUNK_DATA64;
    }
    if (!vregs) {
        flags |= TSO_THUNK_DIRECT;
    }
    tcg_out32(s, tcg_ptr_byte_diff(lb->raddr, desc));
    tcg_out32(s, lb->oi);
    tcg_out32(s, lb->site);
    tcg_out32(s, lb->site >> 32);
    tcg_out32(s, flags);
    if (vregs) {
        tcg_out_ldst_save(s, vregs, true, 0);
        tcg_out_goto(s, lb->raddr);
    }
    return true;
}

/*
 * tcg_slowthunk: whether the TB may use the thunk, which keeps general
 * registers only: not with pinned vector globals, which the inline path
 * reloads after its call.
 */
static bool tcg_slow_thunk_ok(TCGContext *s)
{
    if (!tcg_slowthunk || !s->lay_thunk || !s->lay_cold_now) {
        return false;
    }
    for (int i = 0; i < s->nb_pinned; i++) {
        if (s->pinned[i]->type == TCG_TYPE_V128) {
            return false;
        }
    }
    return true;
}

static bool tcg_out_acqrel_fallback(TCGContext *s, TCGLabelQemuLdst *lb)
{
    if ((lb->type == TCG_TYPE_I32 || lb->type == TCG_TYPE_I64) &&
        lb->addr_reg < TCG_REG_X30 && lb->datalo_reg < TCG_REG_X30 &&
        tcg_slow_thunk_ok(s)) {
        return tcg_out_acqrel_thunk(s, lb);
    }
    if (!tcg_out_ldst_slow_entry(s, lb)) {
        return false;
    }
    tcg_out_ldst_writeback(s, lb);
    tcg_out_ldst_save(s, lb->save_regs, false, 0);
    if (lb->is_ld) {
        tcg_out_ld_helper_args(s, lb, &ldst_helper_param);
        tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_X4, lb->site);
        tcg_out_call_int(s, (const void *)helper_tso_cross_ld);
        tcg_out_pinned_clobbered(s, false, 0);
        tcg_out_ld_helper_ret(s, lb, false, &ldst_helper_param);
    } else {
        tcg_out_st_helper_args(s, lb, &ldst_helper_param);
        tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_X5, lb->site);
        tcg_out_call_int(s, (const void *)helper_tso_cross_st);
        tcg_out_pinned_clobbered(s, false, 0);
    }
    tcg_out_ldst_save(s, lb->save_regs, true, ldst_outputs(lb));
    tcg_out_goto(s, lb->raddr);
    return true;
}

/* A folded access's slow path: the helper's address argument plus addr_ofs. */
static void tcg_out_ldst_addr_ofs(TCGContext *s, TCGLabelQemuLdst *lb)
{
    TCGReg r = tcg_target_call_iarg_regs[1];
    AArch64Insn insn = lb->addr_ofs < 0 ? Iaddsub_imm_SUBI : Iaddsub_imm_ADDI;
    uint64_t v = lb->addr_ofs < 0 ? -lb->addr_ofs : lb->addr_ofs;

    if (v & 0xfff000) {
        tcg_out_insn_addsub_imm(s, insn, 1, r, r, v & 0xfff000);
    }
    if (v & 0xfff) {
        tcg_out_insn_addsub_imm(s, insn, 1, r, r, v & 0xfff);
    }
}

static bool tcg_out_qemu_ld_slow_path(TCGContext *s, TCGLabelQemuLdst *lb)
{
    MemOp opc = get_memop(lb->oi);

    if (lb->fallback) {
        return tcg_out_acqrel_fallback(s, lb);
    }
    if (!tcg_out_ldst_slow_entry(s, lb)) {
        return false;
    }

    tcg_out_ldst_writeback(s, lb);
    tcg_out_ldst_save(s, lb->save_regs, false, 0);
    tcg_out_ld_helper_args(s, lb, &ldst_helper_param);
    tcg_out_ldst_addr_ofs(s, lb);
    tcg_out_call_int(s, qemu_ld_helpers[opc & MO_SIZE]);
    tcg_out_pinned_clobbered(s, false, 0);
    if (lb->type == TCG_TYPE_V128) {
        /* The Int128 result in X0:X1 goes to the vector. */
        tcg_out_insn(s, fmov, DX, lb->datalo_reg, TCG_REG_X0);
        tcg_out_insn(s, simd_copy, INS, 0, lb->datalo_reg, TCG_REG_X1, 24, 0);
    } else {
        tcg_out_ld_helper_ret(s, lb, false, &ldst_helper_param);
    }
    tcg_out_ldst_save(s, lb->save_regs, true, ldst_outputs(lb));
    tcg_out_goto(s, lb->raddr);
    return true;
}

static bool tcg_out_qemu_st_slow_path(TCGContext *s, TCGLabelQemuLdst *lb)
{
    MemOp opc = get_memop(lb->oi);

    if (lb->fallback) {
        return tcg_out_acqrel_fallback(s, lb);
    }
    if (!tcg_out_ldst_slow_entry(s, lb)) {
        return false;
    }

    tcg_out_ldst_writeback(s, lb);
    tcg_out_ldst_save(s, lb->save_regs, false, 0);
    if (lb->type == TCG_TYPE_V128) {
        /* The vector as an Int128 argument, by way of two scratch registers. */
        TCGLabelQemuLdst l = *lb;

        tcg_out_insn(s, simd_copy, UMOV, 1, TCG_REG_TMP1,
                     lb->datalo_reg, 8, 0);
        tcg_out_insn(s, simd_copy, UMOV, 1, TCG_REG_TMP2,
                     lb->datalo_reg, 24, 0);
        l.type = TCG_TYPE_I128;
        l.datalo_reg = TCG_REG_TMP1;
        l.datahi_reg = TCG_REG_TMP2;
        tcg_out_st_helper_args(s, &l, &ldst_helper_param);
    } else {
        tcg_out_st_helper_args(s, lb, &ldst_helper_param);
    }
    tcg_out_ldst_addr_ofs(s, lb);
    tcg_out_call_int(s, qemu_st_helpers[opc & MO_SIZE]);
    tcg_out_pinned_clobbered(s, false, 0);
    tcg_out_ldst_save(s, lb->save_regs, true, 0);
    tcg_out_goto(s, lb->raddr);
    return true;
}

/* An access that LDAPR or STLR may not do: bigger than a byte, unaligned. */
static bool acqrel_may_cross(MemOp memop)
{
    unsigned s_bits = memop & MO_SIZE;

    return s_bits != MO_8 && memop_alignment_bits(memop) < s_bits;
}

/*
 * In system mode, an MO_ACQ_REL access that may cross 16 bytes tests the
 * TLB and the crossing with one branch, to one out-of-line path.
 */
static bool acqrel_onepath(MemOp memop)
{
    return tcg_use_softmmu && (memop & MO_ACQ_REL)
           && !(memop & MO_ACQ_REL_CROSS) && acqrel_may_cross(memop);
}

/* We expect to use a 7-bit scaled negative offset from ENV.  */
#define MIN_TLB_MASK_TABLE_OFS  -512

/*
 * x-zext32: with no guest base, a 32-bit guest address register is the
 * host address, since the backend keeps it zero-extended (the 32-bit
 * operations zero-extend; tcg.c extends the rest).
 */
#define TCG_TARGET_HAS_ZEXT32

/* BRK's immediate for a failed x-zext32 check: the tag, plus the register. */
#define ZEXT32_BRK_TAG  0x3200
#define ZEXT32_BRK_MASK 0xffe0

/* Set bits 48-63 of @r, for x-zext32's tests (tcg_zext32_poison). */
static void tcg_out_zext32_poison(TCGContext *s, TCGReg r)
{
    tcg_out_insn(s, movw, MOVK, TCG_TYPE_I64, r, 0xdead, 48);
}

/*
 * TCG_ZEXT32_CHECK: trap unless @r is zero-extended from 32 bits, in the
 * access's own code, so the trap's pc unwinds to the guest insn.
 */
static void tcg_out_zext32_check(TCGContext *s, TCGReg r)
{
    /* cmp xr, wr, uxtw */
    tcg_out32(s, 0xeb200000 | r << 16 | 2 << 13 | r << 5 | TCG_REG_XZR);
    /* b.eq .+8 */
    tcg_out32(s, 0x54000000 | 2 << 5 | COND_EQ);
    /* brk #(tag | r) */
    tcg_out32(s, 0xd4200000 | (ZEXT32_BRK_TAG | r) << 5);
}

/* The register a failed check at @pc names, or -1 if @pc isn't one. */
static int tcg_target_zext32_trap_reg(uintptr_t pc)
{
    uint32_t insn = *(const uint32_t *)pc;

    if ((insn & 0xffe0001f) == 0xd4200000 &&
        ((insn >> 5) & ZEXT32_BRK_MASK) == ZEXT32_BRK_TAG) {
        return (insn >> 5) & 31;
    }
    return -1;
}

/* Whether a 32-bit guest address register is the host address. */
static bool zext32_addr(TCGType addr_type)
{
    return addr_type == TCG_TYPE_I32 && tcg_zext32_active;
}

/*
 * For system-mode, perform the TLB load and compare.
 * For user-mode, perform any required alignment tests.
 * In both cases, return a TCGLabelQemuLdst structure if the slow path
 * is required and fill in @h with the host address for the fast path.
 */
static TCGLabelQemuLdst *prepare_host_addr(TCGContext *s, HostAddress *h,
                                           TCGReg addr_reg, MemOpIdx oi,
                                           bool is_ld, bool onepath)
{
    TCGType addr_type = s->addr_type;
    TCGLabelQemuLdst *ldst = NULL;
    MemOp opc = get_memop(oi);
    MemOp s_bits = opc & MO_SIZE;
    unsigned a_mask;

    h->aa = atom_and_align_for_opc(s, opc,
                                   have_lse2 ? MO_ATOM_WITHIN16
                                             : MO_ATOM_IFALIGN,
                                   s_bits == MO_128);
    a_mask = (1 << h->aa.align) - 1;

    if (tcg_use_softmmu) {
        unsigned s_mask = (1u << s_bits) - 1;
        unsigned mem_index = get_mmuidx(oi);
        TCGReg addr_adj;
        uint64_t compare_mask;
        TCGReg mask = TCG_REG_TMP0, table = TCG_REG_TMP1;

        ldst = new_ldst_label(s);
        ldst->is_ld = is_ld;
        ldst->oi = oi;
        ldst->addr_reg = addr_reg;

        if (s->tlb_pin_ofs && mem_index == s->tlb_pin_idx) {
            /* tcg_tlbpin: CPUTLBDescFast.{mask,table} are in registers. */
            mask = TCG_REG_TLB_MASK;
            table = TCG_REG_TLB_TABLE;
        } else {
            /* Load CPUTLBDescFast.{mask,table} into {tmp0,tmp1}. */
            QEMU_BUILD_BUG_ON(offsetof(CPUTLBDescFast, mask) != 0);
            QEMU_BUILD_BUG_ON(offsetof(CPUTLBDescFast, table) != 8);
            tcg_out_insn(s, ldstpair, LDP, TCG_REG_TMP0, TCG_REG_TMP1,
                         TCG_AREG0, tlb_mask_table_ofs(s, mem_index), 1, 0);
        }

        /*
         * Extract the TLB index from the address into X0.  The bits of a
         * 32-bit address's register above bit 31 are undefined: keep them
         * out of the index.
         */
        tcg_out_insn(s, addsub_realshift, AND_LSR, addr_type,
                     TCG_REG_TMP0, mask, addr_reg,
                     TARGET_PAGE_BITS - CPU_TLB_ENTRY_BITS);

        /* Add the tlb_table pointer, forming the CPUTLBEntry address. */
        tcg_out_insn(s, addsub_shift, ADD, 1, TCG_REG_TMP1, table,
                     TCG_REG_TMP0);

        /* Load the tlb comparator into TMP0, and the fast path addend. */
        QEMU_BUILD_BUG_ON(HOST_BIG_ENDIAN);
        tcg_out_ld(s, addr_type, TCG_REG_TMP0, TCG_REG_TMP1,
                   is_ld ? offsetof(CPUTLBEntry, addr_read)
                         : offsetof(CPUTLBEntry, addr_write));
        tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_TMP1, TCG_REG_TMP1,
                   offsetof(CPUTLBEntry, addend));

        /*
         * For aligned accesses, we check the first byte and include
         * the alignment bits within the address.  For unaligned access,
         * we check that we don't cross pages using the address of the
         * last byte of the access.
         */
        if (a_mask >= s_mask || onepath) {
            /*
             * With onepath, an access that stays within 16 bytes stays
             * within the page, so the first byte decides.
             */
            addr_adj = addr_reg;
        } else {
            addr_adj = TCG_REG_TMP2;
            tcg_out_insn(s, addsub_imm, ADDI, addr_type,
                         addr_adj, addr_reg, s_mask - a_mask);
        }
        compare_mask = (uint64_t)TARGET_PAGE_MASK | a_mask;

        /* Store the page mask part of the address into TMP2.  */
        tcg_out_logicali(s, Ilogic_imm_ANDI, addr_type, TCG_REG_TMP2,
                         addr_adj, compare_mask);

        /* Perform the address comparison. */
        tcg_out_cmp(s, addr_type, TCG_COND_NE, TCG_REG_TMP0, TCG_REG_TMP2, 0);

        if (onepath && tcg_tso_fault) {
            /*
             * A miss goes to the out-of-line helper call; a crossing
             * faults, and the fault handler resumes it there too
             * (tcg_target_tso_fault_path).
             */
            ldst->fallback = true;
            ldst->site = s->gen_insn_pc[s->gen_cur_insn];
            ldst->label_ptr[0] = s->code_ptr;
            tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);
        } else if (onepath) {
            /*
             * On a hit, test for a 16-byte crossing; a miss sets C and
             * clears Z, which reads as a crossing.  Both go to the
             * out-of-line helper call (tcg_out_acqrel_fallback).
             */
            tcg_out_logicali(s, Ilogic_imm_ANDI, TCG_TYPE_I32, TCG_REG_TMP2,
                             addr_reg, 15);
            tcg_out_insn(s, ccmp_imm, CCMP, TCG_TYPE_I32, TCG_REG_TMP2,
                         16 - (1 << s_bits), 2, TCG_COND_EQ);
            ldst->fallback = true;
            ldst->site = s->gen_insn_pc[s->gen_cur_insn];
            ldst->label_ptr[0] = s->code_ptr;
            tcg_out_insn(s, bcond_imm, B_C, TCG_COND_GTU, 0);
        } else {
            /* If not equal, we jump to the slow path. */
            ldst->label_ptr[0] = s->code_ptr;
            tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);
        }

        h->base = TCG_REG_TMP1;
        h->index = addr_reg;
        h->index_ext = addr_type;
    } else {
        if (a_mask) {
            ldst = new_ldst_label(s);

            ldst->is_ld = is_ld;
            ldst->oi = oi;
            ldst->addr_reg = addr_reg;

            /* tst addr, #mask */
            tcg_out_logicali(s, Ilogic_imm_ANDSI, 0, TCG_REG_XZR, addr_reg,
                             a_mask);

            /* b.ne slow_path */
            ldst->label_ptr[0] = s->code_ptr;
            tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);
        }

        if (guest_base ||
            (addr_type == TCG_TYPE_I32 && !zext32_addr(addr_type))) {
#ifdef __arm64ec__
            g_assert_not_reached();
#endif
            h->base = TCG_REG_GUEST_BASE;
            h->index = addr_reg;
            h->index_ext = addr_type;
        } else {
            if (tcg_zext32 == TCG_ZEXT32_CHECK && addr_type == TCG_TYPE_I32) {
                tcg_out_zext32_check(s, addr_reg);
            }
            h->base = addr_reg;
            h->index = TCG_REG_XZR;
            h->index_ext = TCG_TYPE_I64;
        }
    }

    return ldst;
}

/*
 * LDAPR and STLR fault on an access that crosses a 16-byte boundary, even
 * with FEAT_LSE2.  Test accesses that may cross (not known aligned, and
 * bigger than a byte) on the guest address, whose low bits the host
 * address shares, and branch to the out-of-line helper call
 * (tcg_out_acqrel_fallback).
 */
static TCGLabelQemuLdst *tcg_out_acqrel_check(TCGContext *s, MemOpIdx oi,
                                              TCGReg addr_reg, bool is_ld)
{
    MemOp memop = get_memop(oi);
    unsigned s_bits = memop & MO_SIZE;
    TCGLabelQemuLdst *lb;

    /*
     * With tcg_tso_cross_faults, the crossing access faults instead and the
     * fault handler promotes it (tcg_target_insn_is_acqrel_ldst).
     */
    if (!acqrel_may_cross(memop) || acqrel_onepath(memop) ||
        tcg_tso_cross_faults) {
        return NULL;
    }
    tcg_out_logicali(s, Ilogic_imm_ANDI, TCG_TYPE_I32, TCG_REG_TMP0,
                     addr_reg, 15);
    tcg_out_cmp(s, TCG_TYPE_I32, TCG_COND_GTU, TCG_REG_TMP0,
                16 - (1 << s_bits), true);

    lb = new_ldst_label(s);
    lb->is_ld = is_ld;
    lb->oi = oi;
    lb->addr_reg = addr_reg;
    lb->site = s->gen_insn_pc[s->gen_cur_insn];
    lb->fallback = true;
    lb->label_ptr[0] = s->code_ptr;
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_GTU, 0);
    return lb;
}

/*
 * The insns an MO_ACQ_REL access of more than a byte is emitted as, which
 * raise an alignment fault when the access crosses 16 bytes: LDAPR and
 * STLR, and LDAPUR, LDAPURS and STLUR (any size).
 */
#define TCG_TARGET_ACQREL_LDST_INSN
static bool tcg_target_insn_is_acqrel_ldst(uint32_t insn)
{
    return (insn & 0x3ffffc00) == 0x38bfc000 ||     /* LDAPR */
           (insn & 0x3ffffc00) == 0x089ffc00 ||     /* STLR */
           (insn & 0x3f200c00) == 0x19000000;       /* LDAPUR*, STLUR */
}

#if defined(CONFIG_DARWIN) || defined(CONFIG_LINUX)
/*
 * tcg_tso_fault (system mode): an MO_ACQ_REL access that may cross 16
 * bytes is "b.ne path; add x30, base, index; ldapr/stlr ..., [x30]"
 * (prepare_host_addr, onepath).  Resume a crossing one at the branch's
 * target, the out-of-line path that handles a TLB miss and a crossing:
 * the state there is the state at the access, but for X30, which the
 * path doesn't read.  0 if the code before @pc isn't that.
 */
#define TCG_TARGET_HAS_TSO_FAULT_PATH
static uintptr_t tcg_target_tso_fault_path(uintptr_t pc)
{
    const uint32_t *p = (const uint32_t *)pc;
    uint32_t b = p[-2], add = p[-1];

    if ((add & 0x1f) != TCG_REG_TMP2 ||
        ((add & 0xff200000) != 0x8b000000 &&      /* ADD, shifted */
         (add & 0xffe00000) != 0x8b200000)) {     /* ADD, extended */
        return 0;
    }
    if ((b & 0xff00001f) != (0x54000000 | COND_NE)) {
        return 0;
    }
    return pc - 8 + ((intptr_t)sextract32(b, 5, 19) << 2);
}

/* The PC of a POSIX signal context (ucontext_t). */
#ifdef CONFIG_DARWIN
#include <sys/ucontext.h>
static uintptr_t tcg_target_signal_pc(void *puc)
{
    return ((ucontext_t *)puc)->uc_mcontext->__ss.__pc;
}

static void tcg_target_set_signal_pc(void *puc, uintptr_t pc)
{
    ((ucontext_t *)puc)->uc_mcontext->__ss.__pc = pc;
}
#else
static uintptr_t tcg_target_signal_pc(void *puc)
{
    return ((ucontext_t *)puc)->uc_mcontext.pc;
}

static void tcg_target_set_signal_pc(void *puc, uintptr_t pc)
{
    ((ucontext_t *)puc)->uc_mcontext.pc = pc;
}
#endif

static sigjmp_buf tso_fault_probe_jmp;
/* volatile: written by the signal handler, read after siglongjmp. */
static volatile int tso_fault_probe_code;

static void tso_fault_probe_handler(int sig, siginfo_t *info, void *puc)
{
    tso_fault_probe_code = sig == SIGBUS ? info->si_code : -1;
    siglongjmp(tso_fault_probe_jmp, 1);
}

/*
 * Whether this host raises the alignment fault the design relies on
 * (SCTLR_ELx.nAA clear): a load-acquire crossing 16 bytes must fault
 * with BUS_ADRALN, and so must a store-release crossing into an
 * inaccessible page, before that fault and without writing the first
 * page.  LDAR stands in for LDAPR, which the assembler may not accept:
 * nAA governs both.
 */
static bool tcg_target_tso_fault_probe(void)
{
    struct sigaction act = { .sa_flags = SA_SIGINFO }, old_bus, old_segv;
    long pg = qemu_real_host_page_size();
    sigset_t set, old_set;
    uint64_t val = 0;
    uint8_t *m;
    bool ok = false;

    m = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) {
        return false;
    }
    if (mprotect(m + pg, pg, PROT_NONE)) {
        munmap(m, 2 * pg);
        return false;
    }
    act.sa_sigaction = tso_fault_probe_handler;
    sigemptyset(&act.sa_mask);
    sigaction(SIGBUS, &act, &old_bus);
    sigaction(SIGSEGV, &act, &old_segv);
    sigemptyset(&set);
    sigaddset(&set, SIGBUS);
    sigaddset(&set, SIGSEGV);
    pthread_sigmask(SIG_UNBLOCK, &set, &old_set);

    tso_fault_probe_code = 0;
    if (!sigsetjmp(tso_fault_probe_jmp, 1)) {
        asm volatile("ldar %0, [%1]" : "+r"(val) : "r"(m + 12) : "memory");
    }
    if (tso_fault_probe_code == BUS_ADRALN) {
        tso_fault_probe_code = 0;
        if (!sigsetjmp(tso_fault_probe_jmp, 1)) {
            asm volatile("stlr %0, [%1]"
                         : : "r"(~val), "r"(m + pg - 4) : "memory");
        }
        ok = tso_fault_probe_code == BUS_ADRALN && m[pg - 4] == 0;
    }

    pthread_sigmask(SIG_SETMASK, &old_set, NULL);
    sigaction(SIGBUS, &old_bus, NULL);
    sigaction(SIGSEGV, &old_segv, NULL);
    munmap(m, 2 * pg);
    return ok;
}
#endif

/* Form the host address in one register, for insns without indexing. */
static TCGReg tcg_out_host_addr_reg(TCGContext *s, HostAddress h)
{
    if (h.index == TCG_REG_XZR) {
        return h.base;
    }
    if (h.index_ext == TCG_TYPE_I32) {
        /* add tmp2, base, index, uxtw */
        tcg_out_insn(s, addsub_ext, ADD, TCG_TYPE_I64, TCG_REG_TMP2,
                     h.base, h.index, MO_32, 0);
    } else {
        tcg_out_insn(s, addsub_shift, ADD, 1, TCG_REG_TMP2, h.base, h.index);
    }
    return TCG_REG_TMP2;
}

static void tcg_out_qemu_ld_acquire(TCGContext *s, MemOp memop, TCGType ext,
                                    TCGReg data_r, TCGReg base)
{
    uint32_t insn;

    switch (memop & MO_SSIZE) {
    case MO_UB:
        insn = Ildapr_B;
        break;
    case MO_UW:
        insn = Ildapr_H;
        break;
    case MO_UL:
        insn = Ildapr_W;
        break;
    case MO_UQ:
        insn = Ildapr_X;
        break;
    case MO_SB:
        if (have_lrcpc2) {
            insn = ext ? Ildapurs_BX : Ildapurs_BW;
            break;
        }
        tcg_out32(s, Ildapr_B | base << 5 | data_r);
        tcg_out_ext8s(s, ext, data_r, data_r);
        return;
    case MO_SW:
        if (have_lrcpc2) {
            insn = ext ? Ildapurs_HX : Ildapurs_HW;
            break;
        }
        tcg_out32(s, Ildapr_H | base << 5 | data_r);
        tcg_out_ext16s(s, ext, data_r, data_r);
        return;
    case MO_SL:
        /* A 32-bit value's register stays zero-extended (x-zext32). */
        tcg_debug_assert(ext == TCG_TYPE_I64);
        if (have_lrcpc2) {
            insn = Ildapurs_WX;
            break;
        }
        tcg_out32(s, Ildapr_W | base << 5 | data_r);
        tcg_out_ext32s(s, data_r, data_r);
        return;
    default:
        g_assert_not_reached();
    }
    tcg_out32(s, insn | base << 5 | data_r);
}

static void tcg_out_qemu_st_release(TCGContext *s, MemOp memop,
                                    TCGReg data_r, TCGReg base)
{
    static const uint32_t insn[4] = { Istlr_B, Istlr_H, Istlr_W, Istlr_X };

    tcg_out32(s, insn[memop & MO_SIZE] | base << 5 | data_r);
}

static void tcg_out_qemu_ld_direct(TCGContext *s, MemOp memop, TCGType ext,
                                   TCGReg data_r, HostAddress h)
{
    switch (memop & MO_SSIZE) {
    case MO_UB:
        tcg_out_insn_ldst_reg(s, Ildst_imm_LDRB, data_r, h.base,
                              h.index_ext, h.index);
        break;
    case MO_SB:
        tcg_out_insn_ldst_reg(s, ext ? Ildst_imm_LDRSBX : Ildst_imm_LDRSBW,
                              data_r, h.base, h.index_ext, h.index);
        break;
    case MO_UW:
        tcg_out_insn_ldst_reg(s, Ildst_imm_LDRH, data_r, h.base, h.index_ext,
                              h.index);
        break;
    case MO_SW:
        tcg_out_insn_ldst_reg(s, ext ? Ildst_imm_LDRSHX : Ildst_imm_LDRSHW,
                              data_r, h.base, h.index_ext, h.index);
        break;
    case MO_UL:
        tcg_out_insn_ldst_reg(s, Ildst_imm_LDRW, data_r, h.base, h.index_ext,
                              h.index);
        break;
    case MO_SL:
        tcg_debug_assert(ext == TCG_TYPE_I64);
        tcg_out_insn_ldst_reg(s, Ildst_imm_LDRSWX, data_r, h.base, h.index_ext,
                              h.index);
        break;
    case MO_UQ:
        tcg_out_insn_ldst_reg(s, Ildst_imm_LDRX, data_r, h.base, h.index_ext,
                              h.index);
        break;
    default:
        g_assert_not_reached();
    }
}

static void tcg_out_qemu_st_direct(TCGContext *s, MemOp memop,
                                   TCGReg data_r, HostAddress h)
{
    switch (memop & MO_SIZE) {
    case MO_8:
        tcg_out_insn_ldst_reg(s, Ildst_imm_STRB, data_r, h.base,
                              h.index_ext, h.index);
        break;
    case MO_16:
        tcg_out_insn_ldst_reg(s, Ildst_imm_STRH, data_r, h.base,
                              h.index_ext, h.index);
        break;
    case MO_32:
        tcg_out_insn_ldst_reg(s, Ildst_imm_STRW, data_r, h.base,
                              h.index_ext, h.index);
        break;
    case MO_64:
        tcg_out_insn_ldst_reg(s, Ildst_imm_STRX, data_r, h.base,
                              h.index_ext, h.index);
        break;
    default:
        g_assert_not_reached();
    }
}

/*
 * An MO_ACQ_REL_CROSS access (of a promoted guest insn) that may cross
 * 16 bytes, which LDAPR and STLR may not do: a plain access, which may,
 * and a barrier.  A load is followed by the barrier a load-acquire
 * stands for, ordering it before every later access; a store follows a
 * barrier.  Neither is single-copy atomic across 16 bytes, which is not
 * required of an access that is not aligned (MO_ATOM_IFALIGN).  In user
 * mode a load that faults on its second page is reported at that page's
 * first byte, where x86 reports it, as the hosts report the first byte
 * that faulted.
 */
static bool acqrel_cross(MemOp memop)
{
    return (memop & MO_ACQ_REL_CROSS) && acqrel_may_cross(memop);
}

static void tgen_qemu_ld(TCGContext *s, TCGType data_type, TCGReg data_reg,
                         TCGReg addr_reg, MemOpIdx oi)
{
    TCGLabelQemuLdst *ldst;
    HostAddress h;

    ldst = prepare_host_addr(s, &h, addr_reg, oi, true,
                             acqrel_onepath(get_memop(oi)));
    if (acqrel_cross(get_memop(oi))) {
        tcg_out_qemu_ld_direct(s, get_memop(oi) &
                               ~(MO_ACQ_REL | MO_ACQ_REL_CROSS),
                               data_type, data_reg, h);
        tcg_out_mb(s, TCG_MO_LD_LD | TCG_MO_LD_ST);
    } else if (get_memop(oi) & MO_ACQ_REL) {
        TCGReg host = tcg_out_host_addr_reg(s, h);
        TCGLabelQemuLdst *fb = tcg_out_acqrel_check(s, oi, addr_reg, true);

        tcg_out_qemu_ld_acquire(s, get_memop(oi), data_type, data_reg, host);
        if (fb) {
            fb->type = data_type;
            fb->datalo_reg = data_reg;
            fb->raddr = tcg_splitwx_to_rx(s->code_ptr);
        }
    } else {
        tcg_out_qemu_ld_direct(s, get_memop(oi), data_type, data_reg, h);
    }

    if (ldst) {
        ldst->type = data_type;
        ldst->datalo_reg = data_reg;
        ldst->raddr = tcg_splitwx_to_rx(s->code_ptr);
    }
}

static const TCGOutOpQemuLdSt outop_qemu_ld = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tgen_qemu_ld,
};

static void tgen_qemu_st(TCGContext *s, TCGType data_type, TCGReg data_reg,
                         TCGReg addr_reg, MemOpIdx oi)
{
    TCGLabelQemuLdst *ldst;
    HostAddress h;

    ldst = prepare_host_addr(s, &h, addr_reg, oi, false,
                             acqrel_onepath(get_memop(oi)));
    if (acqrel_cross(get_memop(oi))) {
        tcg_out_mb(s, TCG_MO_LD_ST | TCG_MO_ST_ST);
        tcg_out_qemu_st_direct(s, get_memop(oi), data_reg, h);
    } else if (get_memop(oi) & MO_ACQ_REL) {
        TCGReg host = tcg_out_host_addr_reg(s, h);
        TCGLabelQemuLdst *fb = tcg_out_acqrel_check(s, oi, addr_reg, false);

        tcg_out_qemu_st_release(s, get_memop(oi), data_reg, host);
        if (fb) {
            fb->type = data_type;
            fb->datalo_reg = data_reg;
            fb->raddr = tcg_splitwx_to_rx(s->code_ptr);
        }
    } else {
        tcg_out_qemu_st_direct(s, get_memop(oi), data_reg, h);
    }

    if (ldst) {
        ldst->type = data_type;
        ldst->datalo_reg = data_reg;
        ldst->raddr = tcg_splitwx_to_rx(s->code_ptr);
    }
}

static const TCGOutOpQemuLdSt outop_qemu_st = {
    .base.static_constraint = C_O0_I2(rz, r),
    .out = tgen_qemu_st,
};

/*
 * qemu_atomic: one FEAT_LSE insn with acquire and release semantics (CASAL,
 * SWPAL, LDADDAL, LDCLRAL, LDSETAL, LDEORAL), the insns the atomic helpers
 * themselves use.  In system mode the fast path takes a main-TLB entry
 * whose read and write comparators both equal the page, without flags (no
 * watchpoint, MMIO, notdirty, discarded write, invalid entry), and an
 * address aligned to the access size, or to the guest's alignment if
 * larger; in user mode it tests the alignment only.  The slow path calls
 * the function the helper calls, cpu_atomic_*_mmu, with the original
 * MemOpIdx.
 */

static TCGLabelQemuLdst *prepare_atomic_addr(TCGContext *s, TCGReg *host,
                                             TCGReg addr_reg, MemOpIdx oi)
{
    TCGType addr_type = s->addr_type;
    MemOp opc = get_memop(oi);
    unsigned a_bits = MAX(memop_alignment_bits(opc), opc & MO_SIZE);
    unsigned a_mask = (1u << a_bits) - 1;
    TCGLabelQemuLdst *ldst = NULL;
    HostAddress h = { };

    if (tcg_use_softmmu) {
        unsigned mem_index = get_mmuidx(oi);
        TCGReg mask = TCG_REG_TMP0, table = TCG_REG_TMP1;

        if (s->tlb_pin_ofs && mem_index == s->tlb_pin_idx) {
            mask = TCG_REG_TLB_MASK;
            table = TCG_REG_TLB_TABLE;
        } else {
            tcg_out_insn(s, ldstpair, LDP, TCG_REG_TMP0, TCG_REG_TMP1,
                         TCG_AREG0, tlb_mask_table_ofs(s, mem_index), 1, 0);
        }
        tcg_out_insn(s, addsub_realshift, AND_LSR, addr_type,
                     TCG_REG_TMP0, mask, addr_reg,
                     TARGET_PAGE_BITS - CPU_TLB_ENTRY_BITS);
        tcg_out_insn(s, addsub_shift, ADD, 1, TCG_REG_TMP1, table,
                     TCG_REG_TMP0);

        /* The read and write comparators into TMP0 and TMP2. */
        QEMU_BUILD_BUG_ON(offsetof(CPUTLBEntry, addr_read) != 0);
        QEMU_BUILD_BUG_ON(offsetof(CPUTLBEntry, addr_write) != 8);
        if (addr_type == TCG_TYPE_I64) {
            tcg_out_insn(s, ldstpair, LDP, TCG_REG_TMP0, TCG_REG_TMP2,
                         TCG_REG_TMP1, 0, 1, 0);
        } else {
            tcg_out_ld(s, TCG_TYPE_I32, TCG_REG_TMP0, TCG_REG_TMP1,
                       offsetof(CPUTLBEntry, addr_read));
            tcg_out_ld(s, TCG_TYPE_I32, TCG_REG_TMP2, TCG_REG_TMP1,
                       offsetof(CPUTLBEntry, addr_write));
        }

        /*
         * Equal to each other, then the page and alignment bits of the
         * address equal to them: ccmp leaves NE if the first test failed.
         */
        tcg_out_cmp(s, addr_type, TCG_COND_NE, TCG_REG_TMP0, TCG_REG_TMP2, 0);
        tcg_out_logicali(s, Ilogic_imm_ANDI, addr_type, TCG_REG_TMP0,
                         addr_reg, (uint64_t)TARGET_PAGE_MASK | a_mask);
        tcg_out32(s, 0x7a400000 | addr_type << 31 | TCG_REG_TMP2 << 16
                  | tcg_cond_to_aarch64[TCG_COND_EQ] << 12
                  | TCG_REG_TMP0 << 5);

        ldst = new_ldst_label(s);
        ldst->label_ptr[0] = s->code_ptr;
        tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);

        tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_TMP1, TCG_REG_TMP1,
                   offsetof(CPUTLBEntry, addend));
        h.base = TCG_REG_TMP1;
        h.index = addr_reg;
        h.index_ext = addr_type;
    } else {
        if (a_mask) {
            tcg_out_logicali(s, Ilogic_imm_ANDSI, 0, TCG_REG_XZR, addr_reg,
                             a_mask);
            ldst = new_ldst_label(s);
            ldst->label_ptr[0] = s->code_ptr;
            tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);
        }
        if (guest_base ||
            (addr_type == TCG_TYPE_I32 && !zext32_addr(addr_type))) {
            h.base = TCG_REG_GUEST_BASE;
            h.index = addr_reg;
            h.index_ext = addr_type;
        } else {
            if (tcg_zext32 == TCG_ZEXT32_CHECK && addr_type == TCG_TYPE_I32) {
                tcg_out_zext32_check(s, addr_reg);
            }
            h.base = addr_reg;
            h.index = TCG_REG_XZR;
            h.index_ext = TCG_TYPE_I64;
        }
    }
    if (ldst) {
        ldst->oi = oi;
        ldst->addr_reg = addr_reg;
    }
    *host = tcg_out_host_addr_reg(s, h);
    return ldst;
}

static void tgen_qemu_atomic(TCGContext *s, TCGType type, TCGReg ret,
                             TCGReg val, TCGReg cmp, TCGReg addr_reg,
                             MemOpIdx oi, TCGAtomicOp aop)
{
    static const uint32_t ldop[TCG_ATOMIC_NB_OPS] = {
        [TCG_ATOMIC_XCHG] = 0x38e08000,     /* SWPAL */
        [TCG_ATOMIC_ADD] = 0x38e00000,      /* LDADDAL */
        [TCG_ATOMIC_AND] = 0x38e01000,      /* LDCLRAL, of ~val */
        [TCG_ATOMIC_OR] = 0x38e03000,       /* LDSETAL */
        [TCG_ATOMIC_XOR] = 0x38e02000,      /* LDEORAL */
        [TCG_ATOMIC_CMPXCHG] = 0x08e0fc00,  /* CASAL */
    };
    uint32_t size = (get_memop(oi) & MO_SIZE) << 30;
    TCGLabelQemuLdst *ldst;
    TCGReg host;

    /*
     * A CASAL whose compare fails may perform no write, so its release
     * ordering can't be assumed: as with the helpers, which use the same
     * insn, ordering that case is the guest front end's concern.
     */
    ldst = prepare_atomic_addr(s, &host, addr_reg, oi);
    switch (aop) {
    case TCG_ATOMIC_CMPXCHG:
        /* CASAL overwrites its compare register with the old value. */
        tcg_out_mov(s, TCG_TYPE_I64, TCG_REG_TMP0, cmp);
        tcg_out32(s, ldop[aop] | size | TCG_REG_TMP0 << 16 | host << 5 | val);
        tcg_out_mov(s, TCG_TYPE_I64, ret, TCG_REG_TMP0);
        break;
    case TCG_ATOMIC_AND:
        tcg_out_insn(s, logic_shift, ORN, TCG_TYPE_I64, TCG_REG_TMP0,
                     TCG_REG_XZR, val);
        tcg_out32(s, ldop[aop] | size | TCG_REG_TMP0 << 16 | host << 5 | ret);
        break;
    default:
        tcg_out32(s, ldop[aop] | size | val << 16 | host << 5 | ret);
        break;
    }
    if (ldst) {
        ldst->type = type;
        ldst->atomic = aop + 1;
        ldst->datalo_reg = ret;
        ldst->datahi_reg = val;
        ldst->cmp_reg = cmp;
        ldst->raddr = tcg_splitwx_to_rx(s->code_ptr);
    }
    /*
     * No barrier after it under x-tso=acqrel: an acquire-release LSE
     * atomic that writes orders every access before it before every
     * access after it.  A compare that fails is the front end's to order
     * (x86's gen_cmpxchg_retry); the slow path's helper ends with its own
     * barrier (cpu_tso_atomic_fence).
     */
}

static TCGConstraintSetIndex cset_qemu_atomic(TCGType type, unsigned flags)
{
    return have_lse ? C_N1_I3(r, r, r, r) : C_NotImplemented;
}

static const TCGOutOpQemuAtomic outop_qemu_atomic = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_qemu_atomic,
    .out = tgen_qemu_atomic,
};

static bool tcg_out_qemu_atomic_slow_path(TCGContext *s, TCGLabelQemuLdst *lb)
{
    const void *fn;

    if (!tcg_out_ldst_slow_entry(s, lb)) {
        return false;
    }
    tcg_out_ldst_writeback(s, lb);
    tcg_out_ldst_save(s, lb->save_regs, false, 0);
    fn = tcg_out_atomic_helper_args(s, lb, &ldst_helper_param);
    tcg_out_call_int(s, fn);
    tcg_out_pinned_clobbered(s, false, 0);
    if ((get_memop(lb->oi) & MO_SIZE) <= MO_32) {
        tcg_out_ext32u(s, lb->datalo_reg, TCG_REG_X0);
    } else {
        tcg_out_mov(s, TCG_TYPE_I64, lb->datalo_reg, TCG_REG_X0);
    }
    tcg_out_ldst_save(s, lb->save_regs, true, ldst_outputs(lb));
    tcg_out_goto(s, lb->raddr);
    return true;
}

/*
 * A 128-bit guest access into or from a vector register: the fast path is
 * one LDR or STR (Q), which is single-copy atomic for each 64-bit half when
 * aligned, as tcg_can_qemu_ldst_vec() requires.
 */
static void tcg_out_qemu_ldst_vec(TCGContext *s, TCGReg data,
                                  TCGReg addr_reg, MemOpIdx oi, bool is_ld)
{
    TCGLabelQemuLdst *ldst;
    HostAddress h;

    ldst = prepare_host_addr(s, &h, addr_reg, oi, is_ld, false);
    if (get_memop(oi) & MO_ACQ_REL) {
        /* FEAT_LRCPC3 LDAPUR / STLUR (SIMD&FP, Q): no barrier. */
        TCGReg base = tcg_out_host_addr_reg(s, h);

        tcg_debug_assert(have_lrcpc3);
        tcg_out32(s, (is_ld ? 0x1dc00800 : 0x1d800800)
                  | base << 5 | (data & 31));
    } else {
        tcg_out_insn_ldst_reg(s, is_ld ? Ildst_imm_LDRVQ : Ildst_imm_STRVQ,
                              data, h.base, h.index_ext, h.index);
    }
    if (ldst) {
        ldst->type = TCG_TYPE_V128;
        ldst->datalo_reg = data;
        ldst->raddr = tcg_splitwx_to_rx(s->code_ptr);
    }
}

/*
 * x-lean: a 128-bit guest access at base + index or base + an offset
 * (qemu_ld_vec_x, qemu_st_vec_x, tcg_ldst_x_arg), where the guest address
 * is the host address (tcg_target_ldst_x_ok).  An offset is a multiple of
 * the access's alignment, whose test then needs only the base; the slow
 * path adds the offset (addr_ofs).  An ordered access is LDAPUR or STLUR
 * (FEAT_LRCPC3), with a 9-bit offset.
 */
static void tcg_out_qemu_ldst_vec_x(TCGContext *s, TCGReg data, TCGReg base,
                                    TCGReg index, TCGArg arg, bool is_ld)
{
    MemOpIdx oi = tcg_ldst_x_oi(arg);
    unsigned shift = tcg_ldst_x_shift(arg);
    int ofs = tcg_ldst_x_ofs(arg);
    AArch64Insn insn = is_ld ? Ildst_imm_LDRVQ : Ildst_imm_STRVQ;
    TCGLabelQemuLdst *ldst;
    HostAddress h;

    ldst = prepare_host_addr(s, &h, base, oi, is_ld, false);
    tcg_debug_assert(h.base == base && h.index == TCG_REG_XZR);
    if (get_memop(oi) & MO_ACQ_REL) {
        tcg_debug_assert(have_lrcpc3 && shift != TCG_LDST_X_SCALED);
        tcg_out32(s, (is_ld ? 0x1dc00800 : 0x1d800800)
                  | (ofs & 0x1ff) << 12 | base << 5 | (data & 31));
    } else if (shift == TCG_LDST_X_SCALED) {
        tcg_out_insn_ldst_uimm(s, insn, data, base, ofs);
        ofs <<= MO_128;
    } else if (index != TCG_REG_XZR && !ofs) {
        tcg_out_insn_ldst_reg(s, insn, data, base, TCG_TYPE_I64, index);
    } else {
        tcg_out_insn_ldst_imm(s, insn, data, base, ofs);
    }
    if (ldst) {
        ldst->type = TCG_TYPE_V128;
        ldst->datalo_reg = data;
        ldst->addr_ofs = ofs;
        ldst->raddr = tcg_splitwx_to_rx(s->code_ptr);
    }
}

/*
 * x-lean: in user mode without a guest base the guest address is the
 * host address, so a guest access can use the host's addressing modes:
 * base + (index << shift), with shift 0 or the access size, or base + a
 * signed 9-bit or unsigned scaled 12-bit offset (qemu_ld_x, qemu_st_x).
 * Ordered accesses take only the 9-bit offset: LDAPUR and STLUR
 * (FEAT_LRCPC2), without a crossing check, which needs
 * tcg_tso_cross_faults.
 */
#define TCG_TARGET_HAS_LDST_X

/* A 32-bit operation zero-extends its result to the 64-bit register. */
#define TCG_TARGET_I32_OPS_ZEXT
static bool tcg_target_ldst_x_ok(void)
{
    return !tcg_use_softmmu && !guest_base;
}

/* LDR/STR (register offset), the index shifted by the access size or 0. */
static void tcg_out_ldst_rx(TCGContext *s, AArch64Insn insn, TCGReg rd,
                            TCGReg base, TCGReg index, unsigned shift)
{
    tcg_out32(s, insn | ldst_imm_to_reg | index << 16 | 0x6000 |
              (shift ? 1 << 12 : 0) | base << 5 | (rd & 0x1f));
}

static AArch64Insn ld_insn(MemOp mop, TCGType ext)
{
    switch (mop & MO_SSIZE) {
    case MO_UB:
        return Ildst_imm_LDRB;
    case MO_SB:
        return ext ? Ildst_imm_LDRSBX : Ildst_imm_LDRSBW;
    case MO_UW:
        return Ildst_imm_LDRH;
    case MO_SW:
        return ext ? Ildst_imm_LDRSHX : Ildst_imm_LDRSHW;
    case MO_UL:
        return Ildst_imm_LDRW;
    case MO_SL:
        tcg_debug_assert(ext);
        return Ildst_imm_LDRSWX;
    case MO_UQ:
        return Ildst_imm_LDRX;
    default:
        g_assert_not_reached();
    }
}

static AArch64Insn st_insn(MemOp mop)
{
    static const AArch64Insn insn[4] = {
        Ildst_imm_STRB, Ildst_imm_STRH, Ildst_imm_STRW, Ildst_imm_STRX
    };
    return insn[mop & MO_SIZE];
}

/* An ordered access at base + @ofs: LDAPUR/STLUR, or add then LDAPR/STLR. */
static TCGReg tcg_out_rcpc_base(TCGContext *s, TCGReg base, int ofs)
{
    if (ofs) {
        tcg_out_insn_addsub_imm(s, ofs < 0 ? Iaddsub_imm_SUBI
                                           : Iaddsub_imm_ADDI,
                                1, TCG_REG_TMP2, base, ofs < 0 ? -ofs : ofs);
        return TCG_REG_TMP2;
    }
    return base;
}

/*
 * The offset form's index is the constant 0, which arrives as XZR, or as a
 * register when an earlier op has loaded the constant into one: an offset
 * means the offset form whatever the index register.  (A register index
 * never comes with an offset; base + a register holding 0 is right too.)
 */
static void tgen_qemu_ld_x(TCGContext *s, TCGType type, TCGReg data,
                           TCGReg base, TCGReg index, bool index_zero,
                           TCGArg arg)
{
    MemOp mop = get_memop(tcg_ldst_x_oi(arg));
    unsigned shift = tcg_ldst_x_shift(arg);
    int ofs = tcg_ldst_x_ofs(arg);

    if ((mop & MO_ACQ_REL) && !(mop & MO_ACQ_REL_CROSS)) {
        static const uint32_t ldapur[4] = {
            0x19400000, 0x59400000, 0x99400000, 0xd9400000
        };
        uint32_t insn = 0;

        tcg_debug_assert(index == TCG_REG_XZR || index_zero);
        if (ofs && have_lrcpc2) {
            switch (mop & MO_SSIZE) {
            case MO_SB:
                insn = type ? Ildapurs_BX : Ildapurs_BW;
                break;
            case MO_SW:
                insn = type ? Ildapurs_HX : Ildapurs_HW;
                break;
            case MO_SL:
                tcg_debug_assert(type == TCG_TYPE_I64);
                insn = Ildapurs_WX;
                break;
            default:
                insn = ldapur[mop & MO_SIZE];
                break;
            }
            tcg_out32(s, insn | (ofs & 0x1ff) << 12 | base << 5 | data);
            return;
        }
        tcg_out_qemu_ld_acquire(s, mop, type, data,
                                tcg_out_rcpc_base(s, base, ofs));
        return;
    }
    if (shift == TCG_LDST_X_SCALED) {
        tcg_out_insn_ldst_uimm(s, ld_insn(mop, type), data, base, ofs);
    } else if (index != TCG_REG_XZR && !ofs) {
        tcg_out_ldst_rx(s, ld_insn(mop, type), data, base, index, shift);
    } else {
        tcg_out_insn_ldst_imm(s, ld_insn(mop, type), data, base, ofs);
    }
    if (mop & MO_ACQ_REL_CROSS) {
        /* A promoted crossing load: the barrier a load-acquire stands for. */
        tcg_out_mb(s, TCG_MO_LD_LD | TCG_MO_LD_ST);
    }
}

static void tgen_qemu_st_x(TCGContext *s, TCGType type, TCGReg data,
                           TCGReg base, TCGReg index, bool index_zero,
                           TCGArg arg)
{
    MemOp mop = get_memop(tcg_ldst_x_oi(arg));
    unsigned shift = tcg_ldst_x_shift(arg);
    int ofs = tcg_ldst_x_ofs(arg);

    if ((mop & MO_ACQ_REL) && !(mop & MO_ACQ_REL_CROSS)) {
        static const uint32_t stlur[4] = {
            0x19000000, 0x59000000, 0x99000000, 0xd9000000
        };

        tcg_debug_assert(index == TCG_REG_XZR || index_zero);
        if (ofs && have_lrcpc2) {
            tcg_out32(s, stlur[mop & MO_SIZE] | (ofs & 0x1ff) << 12 |
                      base << 5 | data);
            return;
        }
        tcg_out_qemu_st_release(s, mop, data, tcg_out_rcpc_base(s, base, ofs));
        return;
    }
    if (mop & MO_ACQ_REL_CROSS) {
        tcg_out_mb(s, TCG_MO_LD_ST | TCG_MO_ST_ST);
    }
    if (shift == TCG_LDST_X_SCALED) {
        tcg_out_insn_ldst_uimm(s, st_insn(mop), data, base, ofs);
    } else if (index != TCG_REG_XZR && !ofs) {
        tcg_out_ldst_rx(s, st_insn(mop), data, base, index, shift);
    } else {
        tcg_out_insn_ldst_imm(s, st_insn(mop), data, base, ofs);
    }
}

/* x-lean: a shift feeding an add as lea, ADD (shifted register). */
#define TCG_TARGET_SHL_ADD_LEA

static const TCGOutOpQemuLdStX outop_qemu_ld_x = {
    .base.static_constraint = C_O1_I2(r, r, rz),
    .out = tgen_qemu_ld_x,
};

static const TCGOutOpQemuLdStX outop_qemu_st_x = {
    .base.static_constraint = C_O0_I3(rz, r, rz),
    .out = tgen_qemu_st_x,
};

static void tcg_out_qemu_ldst_i128(TCGContext *s, TCGReg datalo, TCGReg datahi,
                                   TCGReg addr_reg, MemOpIdx oi, bool is_ld)
{
    TCGLabelQemuLdst *ldst;
    HostAddress h;
    TCGReg base;
    bool use_pair;

    ldst = prepare_host_addr(s, &h, addr_reg, oi, is_ld, false);

    /* Compose the final address, as LDP/STP have no indexing. */
    if (h.index == TCG_REG_XZR) {
        base = h.base;
    } else {
        base = TCG_REG_TMP2;
        if (h.index_ext == TCG_TYPE_I32) {
            /* add base, base, index, uxtw */
            tcg_out_insn(s, addsub_ext, ADD, TCG_TYPE_I64, base,
                         h.base, h.index, MO_32, 0);
        } else {
            /* add base, base, index */
            tcg_out_insn(s, addsub_shift, ADD, 1, base, h.base, h.index);
        }
    }

    if (get_memop(oi) & MO_ACQ_REL) {
        /*
         * x-tso=acqrel, 16-byte aligned (tcg_ldst_i128_acqrel): FEAT_LRCPC3
         * LDIAPP / STILP, a load-acquire / store-release pair that is
         * single-copy atomic with FEAT_LSE2.  No barrier.
         */
        tcg_debug_assert(have_lrcpc3 && have_lse2);
        tcg_out32(s, (is_ld ? 0xd9401800 : 0xd9001800)
                  | datahi << 16 | base << 5 | datalo);
        goto done;
    }

    use_pair = h.aa.atom < MO_128 || have_lse2;

    if (!use_pair) {
        TCGLabel *label = NULL;
        TCGReg ll, lh, sl, sh;
        /*
         * Check for 16-byte alignment, taking into consideration the
         * alignment that has already been checked.
         */
        int a_mask = 16 - (1 << h.aa.align);

        if (a_mask > 0) {
            label = gen_new_label();
            tgen_brcondi(s, TCG_TYPE_I32, TCG_COND_TSTNE,
                         addr_reg, a_mask, label);
            use_pair = true;
        }

        if (is_ld) {
            /*
             * 16-byte atomicity without LSE2 requires LDXP+STXP loop:
             *    ldxp lo, hi, [base]
             *    stxp t0, lo, hi, [base]
             *    cbnz t0, .-8
             * Require no overlap between data{lo,hi} and base.
             */
            if (datalo == base || datahi == base) {
                tcg_out_mov(s, TCG_TYPE_REG, TCG_REG_TMP2, base);
                base = TCG_REG_TMP2;
            }
            ll = sl = datalo;
            lh = sh = datahi;
        } else {
            /*
             * 16-byte atomicity without LSE2 requires LDXP+STXP loop:
             * 1: ldxp t0, t1, [base]
             *    stxp t0, lo, hi, [base]
             *    cbnz t0, 1b
             */
            tcg_debug_assert(base != TCG_REG_TMP0 && base != TCG_REG_TMP1);
            ll = TCG_REG_TMP0;
            lh = TCG_REG_TMP1;
            sl = datalo;
            sh = datahi;
        }

        tcg_out_insn(s, stxp, LDXP, TCG_REG_XZR, ll, lh, base);
        tcg_out_insn(s, stxp, STXP, TCG_REG_TMP0, sl, sh, base);
        tcg_out_insn(s, cbz, CBNZ, 0, TCG_REG_TMP0, -2);

        if (use_pair) {
            /* "b .+8", branching across the one insn of use_pair. */
            tcg_out_insn(s, branch, B, 2);
            tcg_out_label(s, label);
        }
    }

    if (use_pair) {
        if (is_ld) {
            tcg_out_insn(s, ldstpair, LDP, datalo, datahi, base, 0, 1, 0);
        } else {
            tcg_out_insn(s, ldstpair, STP, datalo, datahi, base, 0, 1, 0);
        }
    }

 done:
    if (ldst) {
        ldst->type = TCG_TYPE_I128;
        ldst->datalo_reg = datalo;
        ldst->datahi_reg = datahi;
        ldst->raddr = tcg_splitwx_to_rx(s->code_ptr);
    }
}

static void tgen_qemu_ld2(TCGContext *s, TCGType type, TCGReg datalo,
                          TCGReg datahi, TCGReg addr_reg, MemOpIdx oi)
{
    tcg_out_qemu_ldst_i128(s, datalo, datahi, addr_reg, oi, true);
}

static const TCGOutOpQemuLdSt2 outop_qemu_ld2 = {
    .base.static_constraint = C_O2_I1(r, r, r),
    .out = tgen_qemu_ld2,
};

static void tgen_qemu_st2(TCGContext *s, TCGType type, TCGReg datalo,
                          TCGReg datahi, TCGReg addr_reg, MemOpIdx oi)
{
    tcg_out_qemu_ldst_i128(s, datalo, datahi, addr_reg, oi, false);
}

static const TCGOutOpQemuLdSt2 outop_qemu_st2 = {
    .base.static_constraint = C_O0_I3(rz, rz, r),
    .out = tgen_qemu_st2,
};

static const tcg_insn_unit *tb_ret_addr;

static void tcg_out_exit_tb(TCGContext *s, uintptr_t a0)
{
    const tcg_insn_unit *target;
    ptrdiff_t offset;

    /* Reuse the zeroing that exists for goto_ptr.  */
    if (a0 == 0) {
        target = tcg_code_gen_epilogue;
    } else {
        /* The TB itself, plus the exit index. */
        tcg_cap_prov(s, (a0 & ~(uintptr_t)TB_EXIT_MASK)
                        == (uintptr_t)tcg_splitwx_to_rx(s->gen_tb)
                        ? TCG_CAP_OWN_TB : TCG_CAP_UNSUPPORTED);
        tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_X0, a0);
        target = tb_ret_addr;
    }

    tcg_cap_prov(s, TCG_CAP_STUB);
    offset = tcg_pcrel_diff(s, target) >> 2;
    if (offset == sextract64(offset, 0, 26)) {
        tcg_out_insn(s, branch, B, offset);
    } else {
        /*
         * Only x16/x17 generate BTI type Jump (2),
         * other registers generate BTI type Jump|Call (3).
         */
        QEMU_BUILD_BUG_ON(TCG_REG_TMP0 != TCG_REG_X16);
        tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0, (intptr_t)target);
        tcg_out_insn(s, bcond_reg, BR, TCG_REG_TMP0);
    }
    tcg_cap_prov(s, TCG_CAP_NONE);
}

/*
 * A goto_tb slot whose unlinked path is at the TB's end (goto_tb_cold):
 * one branch, to the reset label until linked.  Right before that label,
 * tcg_out_goto_tb_tramp() leaves the way to a TB out of branch range.
 */
#define TCG_TARGET_HAS_GOTO_TB_COLD

static void tcg_out_goto_tb_cold(TCGContext *s, int which)
{
    set_jmp_insn_offset(s, which);
    s->gen_tb->jmp_cold |= 1u << which;
    tcg_out_reloc(s, s->code_ptr, R_AARCH64_JUMP26,
                  s->call_tb_reset[which], 0);
    tcg_out_insn(s, branch, B, 0);
}

/*
 * A goto_tb slot that continues with the next insn while unlinked
 * (goto_tb_dead in tcg_goto_tb_cold TBs): a NOP, which linking makes a
 * branch.  Not a branch to the next insn: some cores (Qualcomm Oryon)
 * mispredict one taken on every pass.  No trampoline, so a TB out of
 * branch range is never linked to it.
 */
static void tcg_out_goto_tb_next(TCGContext *s, int which)
{
    set_jmp_insn_offset(s, which);
    s->gen_tb->jmp_cold |= 1u << which;
    tcg_out32(s, NOP);
    set_jmp_reset_offset(s, which);
}

/*
 * TB structs and cold code out of the code stream (tcg_tblayout): the
 * trampolines reach a struct anywhere in the region, cold code builds its
 * constants in place.
 */
#define TCG_TARGET_HAS_TBLAYOUT

static void tcg_out_goto_tb_tramp(TCGContext *s, int which)
{
    intptr_t target = get_jmp_target_addr(s, which);
    intptr_t i_off = tcg_pcrel_diff(s, (void *)target);

    tcg_cap_prov(s, TCG_CAP_OWN_TB);
    if (i_off == sextract64(i_off, 0, 21)) {
        tcg_out_insn(s, ldlit, LDR, i_off >> 2, TCG_REG_TMP0);
    } else {
        intptr_t src_rx = (intptr_t)tcg_splitwx_to_rx(s->code_ptr);

        /* The TB struct out of literal range: ADRP and LDR reach it. */
        s->gen_tb->jmp_far |= 1u << which;
        s->cap_adrp = TCG_CAPF_ADRP_LDR;
        tcg_out_insn(s, pcrel, ADRP, TCG_REG_TMP0,
                     (target >> 12) - (src_rx >> 12));
        tcg_out_insn_ldst_uimm(s, Ildst_imm_LDRX, TCG_REG_TMP0, TCG_REG_TMP0,
                               (target & 0xfff) >> 3);
    }
    tcg_cap_prov(s, TCG_CAP_NONE);
    tcg_out_insn(s, bcond_reg, BR, TCG_REG_TMP0);
}

/* The trampoline's distance from the reset label after it. */
static int tramp_size(const TranslationBlock *tb, int n)
{
    return tb->jmp_far & (1u << n) ? 12 : 8;
}

/*
 * The reset label after the trampoline.  A thread in the trampoline when
 * the slot is unlinked loads the reset address and branches there
 * indirectly: like goto_tb's, the label is a BTI landing pad.
 */
static void tcg_out_goto_tb_land(TCGContext *s)
{
    tcg_out_bti(s, BTI_J);
}

static void tcg_out_goto_tb(TCGContext *s, int which)
{
    /*
     * Direct branch, or indirect address load, will be patched
     * by tb_target_set_jmp_target.  Assert indirect load offset
     * in range early, regardless of direct branch distance.
     */
    intptr_t i_off = tcg_pcrel_diff(s, (void *)get_jmp_target_addr(s, which));

    /*
     * The TB struct out of literal range: a slot like goto_tb_cold's, one
     * branch to the reset label while unlinked, with the trampoline right
     * before that label.
     */
    if (i_off != sextract64(i_off, 0, 21)) {
        set_jmp_insn_offset(s, which);
        s->gen_tb->jmp_cold |= 1u << which;
        tcg_out_insn(s, branch, B, 4);
        tcg_out_goto_tb_tramp(s, which);
        set_jmp_reset_offset(s, which);
        tcg_out_goto_tb_land(s);
        return;
    }

    set_jmp_insn_offset(s, which);
    /* Linking may make the slot an LDR of the struct's target_addr. */
    tcg_cap_rec_k(s, s->code_ptr, TCG_CAPF_CON, TCG_CAPC_SLOT_LDRLIT, which, 0);
    tcg_cap_rec(s, s->code_ptr, TCG_CAPF_B26);
    tcg_out32(s, Ibranch_B);
    tcg_out_insn(s, bcond_reg, BR, TCG_REG_TMP0);
    set_jmp_reset_offset(s, which);
    tcg_out_bti(s, BTI_J);
}

/*
 * The return stack (tcg_gen_push_ret): its top in tcg_retstack_reg, a
 * ring with guard pages at both ends (tcg_retstack_fault).
 */
#define TCG_TARGET_HAS_RETSTACK

/*
 * tcg_retstack_env (system mode): the top in env at tcg_retsp_off, 32-byte
 * entries {key, epoch + tag, landing} in a ring aligned to its size, which
 * wraps (BFXIL keeps the ring's base bits).  An entry is good only under
 * the epoch it was pushed in (tcg_retep_off, in steps of
 * TCG_RETSTACK_TAGS) with the same tag, and while the vCPU has no
 * breakpoints (as the jump-cache probes require).  Tags start at 1, so a
 * cleared entry, all zero, is never good.
 */
#define TCG_TARGET_HAS_RETSTACK_ENV
#define RETSTACK_ENV_BITS 14
QEMU_BUILD_BUG_ON(TCG_RETSTACK_SIZE != 1 << RETSTACK_ENV_BITS);

static void tcg_out_push_ret_env(TCGContext *s, TCGReg key, TCGLabel *ret,
                                 unsigned tag)
{
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_TMP0, TCG_AREG0, tcg_retsp_off);
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_TMP1,
                 TCG_REG_TMP0, 32);
    tcg_out_bfm(s, TCG_TYPE_I64, TCG_REG_TMP0, TCG_REG_TMP1, 0,
                RETSTACK_ENV_BITS - 1);
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_TMP1, TCG_AREG0, tcg_retep_off);
    if (tag) {
        tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_TMP1,
                     TCG_REG_TMP1, tag);
    }
    tcg_out_insn(s, ldstpair, STP, key, TCG_REG_TMP1, TCG_REG_TMP0, 0, 1, 0);
    tcg_out_reloc(s, s->code_ptr, R_AARCH64_ADR_PREL_LO21, ret, 0);
    tcg_out_insn(s, pcrel, ADR, TCG_REG_TMP1, 0);
    tcg_out_st(s, TCG_TYPE_I64, TCG_REG_TMP1, TCG_REG_TMP0, 16);
    tcg_out_st(s, TCG_TYPE_I64, TCG_REG_TMP0, TCG_AREG0, tcg_retsp_off);
    s->gen_tb->jmp_call |= TB_JMP_RET_LANDING;
}

static void tcg_out_ccmp_eq(TCGContext *s, TCGReg rn, TCGReg rm)
{
    /* CCMP Rn, Rm, #0, EQ: NE unless EQ before and Rn == Rm. */
    tcg_out32(s, 0x7a400000 | TCG_TYPE_I64 << 31 | rm << 16
              | tcg_cond_to_aarch64[TCG_COND_EQ] << 12 | rn << 5);
}

static void tcg_out_ret_tb_env(TCGContext *s, TCGReg key, unsigned tag)
{
    /*
     * No breakpoints first: their offset may need TMP0 to load, which
     * then holds the top.
     */
    tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_TMP1, TCG_AREG0, tcg_jc_layout.bp_ofs);
    tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_EQ, TCG_REG_TMP1, 0, true);
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_TMP0, TCG_AREG0, tcg_retsp_off);
    tcg_out_insn(s, ldstpair, LDP, TCG_REG_TMP1, TCG_REG_LR, TCG_REG_TMP0,
                 0, 1, 0);
    tcg_out_ccmp_eq(s, TCG_REG_TMP1, key);
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_TMP1, TCG_AREG0, tcg_retep_off);
    if (tag) {
        tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_TMP1,
                     TCG_REG_TMP1, tag);
    }
    tcg_out_ccmp_eq(s, TCG_REG_LR, TCG_REG_TMP1);
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_LR, TCG_REG_TMP0, 16);
    tcg_out_insn(s, addsub_imm, SUBI, TCG_TYPE_I64, TCG_REG_TMP1,
                 TCG_REG_TMP0, 32);
    tcg_out_bfm(s, TCG_TYPE_I64, TCG_REG_TMP0, TCG_REG_TMP1, 0,
                RETSTACK_ENV_BITS - 1);
    tcg_out_st(s, TCG_TYPE_I64, TCG_REG_TMP0, TCG_AREG0, tcg_retsp_off);
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 2);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);
}

static void tcg_out_push_ret(TCGContext *s, TCGReg key, TCGLabel *ret,
                             unsigned tag)
{
    if (tcg_retstack_reg < 0) {
        tcg_out_push_ret_env(s, key, ret, tag);
        return;
    }
    tcg_out_reloc(s, s->code_ptr, R_AARCH64_ADR_PREL_LO21, ret, 0);
    tcg_out_insn(s, pcrel, ADR, TCG_REG_TMP1, 0);
    tcg_out_insn(s, ldstpair, STP, key, TCG_REG_TMP1, tcg_retstack_reg,
                 -16, 1, 1);
    s->gen_tb->jmp_call |= TB_JMP_RET_LANDING;
}

/*
 * A goto_tb slot that leaves by BL, so that the host's return predictor
 * expects the return to the next insn.  Unlinked, a B to the reset label;
 * linked to a TB out of branch range, a BL to the trampoline before it
 * (tcg_out_goto_tb_tramp).
 */
static void tcg_out_call_tb(TCGContext *s, int which)
{
    set_jmp_insn_offset(s, which);
    s->gen_tb->jmp_call |= 1u << which;
    tcg_out_reloc(s, s->code_ptr, R_AARCH64_JUMP26,
                  s->call_tb_reset[which], 0);
    tcg_out_insn(s, branch, B, 0);
}

/* goto_ptr by a call: BL to a BR, so that the return is predicted too. */
static void tcg_out_call_ptr(TCGContext *s, TCGReg a0)
{
    tcg_out_insn(s, branch, B, 2);
    tcg_out_insn(s, bcond_reg, BR, a0);
    tcg_out_insn(s, branch, BL, -1);
}

/*
 * Whether generated code may reach a return stack landing by BR: the
 * landings carry no BTI pad, so not where the code buffer is guarded
 * (host_prot_read_exec).
 */
static bool retstack_br_landing(void)
{
#if defined(CONFIG_LINUX) && defined(PROT_BTI)
    return !((cpuinfo & CPUINFO_BTI) && tcg_bti);
#else
    return true;
#endif
}

/*
 * tcg_retalign: a landing above 1 was pushed in this invocation of
 * generated code and its host call is owed; 1 marks a push that left
 * without its call (tcg_out_ret_cancel), 0 none, and a landing with bit
 * 63 set is old, its call accounted for at an epilogue
 * (tcg_out_retstack_walk).  Only the first kind returns by RET.  On the
 * miss path, an old landing whose key matched is jumped to (a BR leaves
 * the host's return predictor as it is); a real one that didn't match
 * returns once to the next insn, taking its call off the predictor,
 * before the lookup.  With TMP1 the popped key, LR the landing and the
 * flags of their comparison with KEY.
 */
static void tcg_out_ret_tb_align(TCGContext *s, TCGReg key)
{
    /* CCMP LR, #1, #4, EQ: LE unless the key matched and LR > 1. */
    tcg_out32(s, 0xfa400800 | tcg_cond_to_aarch64[TCG_COND_EQ] << 12
              | 1 << 16 | TCG_REG_LR << 5 | 4);
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_LE, 2);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);
    if (retstack_br_landing()) {
        tcg_out_insn(s, tbz, TBZ, TCG_REG_LR, 63, 5);
        tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_EQ, TCG_REG_TMP1, key, false);
        tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 7);
        tcg_out_logicali(s, Ilogic_imm_ANDI, TCG_TYPE_I64, TCG_REG_LR,
                         TCG_REG_LR, INT64_MAX);
        tcg_out_insn(s, bcond_reg, BR, TCG_REG_LR);
    } else {
        tcg_out_insn(s, tbz, TBNZ, TCG_REG_LR, 63, 5);
    }
    tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_LEU, TCG_REG_LR, 1, true);
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_LEU, 3);
    tcg_out_insn(s, pcrel, ADR, TCG_REG_LR, 8);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);
}

/* tcg_retalign: the push on top left without its host call. */
static void tcg_out_ret_cancel(TCGContext *s)
{
    tcg_debug_assert(tcg_retstack_reg >= 0);
    tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0, 1);
    tcg_out_st(s, TCG_TYPE_I64, TCG_REG_TMP0, tcg_retstack_reg, 8);
}

static void patch_bcond(tcg_insn_unit *at, TCGCond c, tcg_insn_unit *to)
{
    ptrdiff_t off = to - at;

    *at = Ibcond_imm_B_C | tcg_cond_to_aarch64[c] | (off & 0x7ffff) << 5;
}

/*
 * tcg_retalign, at the epilogue with only X0 live: the run of landings
 * above 0 from the top are this invocation's live pushes (none is above
 * 0 outside one).  Each real one becomes old and each cancelled one 0;
 * then one return to the next insn for each real one takes their calls
 * off the host's return predictor, which then predicts the epilogue's own
 * return and its callers'.  Past four that would cost more than the
 * mispredicted returns it saves: the landings are marked only.  The ring
 * is aligned to twice its size, so its end follows from the top.
 */
static void tcg_out_retstack_walk(TCGContext *s)
{
    const TCGReg p = TCG_REG_TMP0, v = TCG_REG_TMP1;
    const TCGReg end = TCG_REG_X2, n = TCG_REG_X1;
    tcg_insn_unit *loop, *hs, *lt, *eq, *done, *cbz, *hi, *rep;

    tcg_out_mov(s, TCG_TYPE_I64, p, tcg_retstack_reg);
    tcg_out_logicali(s, Ilogic_imm_ANDI, TCG_TYPE_I64, end, p,
                     ~(uint64_t)(2 * TCG_RETSTACK_SIZE - 1));
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, end, end,
                 TCG_RETSTACK_SIZE);
    tcg_out_movi(s, TCG_TYPE_I64, n, 0);

    loop = s->code_ptr;
    tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_GEU, p, end, false);
    hs = s->code_ptr;
    tcg_out32(s, 0);
    tcg_out_ld(s, TCG_TYPE_I64, v, p, 8);
    tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_LT, v, 1, true);
    lt = s->code_ptr;
    tcg_out32(s, 0);
    eq = s->code_ptr;
    tcg_out32(s, 0);
    tcg_out_logicali(s, Ilogic_imm_ORRI, TCG_TYPE_I64, v, v, INT64_MIN);
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, n, n, 1);
    tcg_out_insn(s, branch, B, 2);
    patch_bcond(eq, TCG_COND_EQ, s->code_ptr);
    tcg_out_movi(s, TCG_TYPE_I64, v, 0);
    tcg_out_st(s, TCG_TYPE_I64, v, p, 8);
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, p, p, 16);
    tcg_out_insn(s, branch, B, loop - s->code_ptr);

    done = s->code_ptr;
    patch_bcond(hs, TCG_COND_GEU, done);
    patch_bcond(lt, TCG_COND_LT, done);
    cbz = s->code_ptr;
    tcg_out32(s, 0);
    tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_GTU, n, 4, true);
    hi = s->code_ptr;
    tcg_out32(s, 0);
    rep = s->code_ptr;
    tcg_out_insn(s, pcrel, ADR, TCG_REG_LR, 8);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);
    tcg_out_insn(s, addsub_imm, SUBSI, TCG_TYPE_I64, n, n, 1);
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, rep - s->code_ptr);
    patch_bcond(hi, TCG_COND_GTU, s->code_ptr);
    *cbz = Icbz_CBZ | 1u << 31 | ((s->code_ptr - cbz) & 0x7ffff) << 5 | n;
}

/*
 * CCMP Rn, #0, #4, EQ: NE only if EQ before and Rn isn't zero.  After a
 * return stack entry's checks, NE predicts: an entry whose landing is
 * zero (never pushed since the ring was cleared) doesn't, whatever guest
 * address it matched.
 */
static void tcg_out_ccmp_nz(TCGContext *s, TCGReg rn)
{
    tcg_out32(s, 0x7a400800 | TCG_TYPE_I64 << 31
              | tcg_cond_to_aarch64[TCG_COND_EQ] << 12 | rn << 5 | 4);
}

static void tcg_out_ret_tb(TCGContext *s, TCGReg key, unsigned tag)
{
    if (tcg_retstack_reg < 0) {
        tcg_out_ret_tb_env(s, key, tag);
        return;
    }
    tcg_out_insn(s, ldstpair, LDP, TCG_REG_TMP1, TCG_REG_LR,
                 tcg_retstack_reg, 16, 0, 1);
    tcg_out_insn(s, addsub_shift, SUBS, TCG_TYPE_I64,
                 TCG_REG_XZR, TCG_REG_TMP1, key);
    if (tcg_retalign) {
        tcg_out_ret_tb_align(s, key);
        return;
    }
    tcg_out_ccmp_nz(s, TCG_REG_LR);
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_EQ, 2);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);
}

/*
 * Whether the insn at @pc, in the code buffer, is one of the return
 * stack's own accesses with its top in tcg_retstack_reg: a push
 * (STP Xt, Xt2, [top, #-16]!) or a pop (LDP Xt, Xt2, [top], #16).
 */
bool tcg_retstack_access(uintptr_t pc)
{
    const uint32_t rn = (uint32_t)tcg_retstack_reg << 5;
    uint32_t insn;

    if (tcg_retstack_reg < 0) {
        return false;
    }
    insn = *(const uint32_t *)pc & 0xffff83e0;
    return insn == (0xa9bf0000 | rn) || insn == (0xa8c10000 | rn);
}

static void tcg_out_goto_ptr(TCGContext *s, TCGReg a0)
{
    tcg_out_insn(s, bcond_reg, BR, a0);
}

/*
 * A conditional branch to a goto_tb slot's insn (TranslationBlock.jmp_cond)
 * is a B.cond, CBZ or CBNZ: it reaches +-1 MiB.
 */
#define TCG_TARGET_HAS_COND_LINK

static bool tcg_cond_link_reloc(int type)
{
    return type == R_AARCH64_CONDBR19;
}

/*
 * Point slot @n's conditional branch at the TB the slot is now linked to
 * (@d_addr), when in range; else, and when unlinked, at the slot.
 */
/*
 * Synchronize the icache with a slot's patched insn: a link (@linked)
 * may wait, its unlinked form still leading to the slot's exit; an
 * unlink may not.
 */
static void tb_jmp_sync(uintptr_t rx, uintptr_t rw, bool linked)
{
    if (linked) {
        flush_idcache_range_lazy(rx, rw, 4);
    } else {
        flush_idcache_range(rx, rw, 4);
    }
}

static void tb_set_cond_link(const TranslationBlock *tb, int n, bool linked,
                             uintptr_t d_addr, uintptr_t jmp_rx,
                             uintptr_t jmp_rw, bool flush)
{
    uintptr_t c_rx = (uintptr_t)tb->tc.ptr + tb->jmp[n].cond - 1;
    uintptr_t c_rw = c_rx + (jmp_rw - jmp_rx);
    ptrdiff_t off = d_addr - c_rx;
    uint32_t insn = qatomic_read((uint32_t *)c_rw);

    if (!linked || off != sextract64(off, 0, 21)) {
        off = jmp_rx - c_rx;
    }
    qatomic_set((uint32_t *)c_rw, deposit32(insn, 5, 19, off >> 2));
    if (flush) {
        tb_jmp_sync(c_rx, c_rw, linked);
    }
}

/*
 * Write slot @n's insns for its target_addr; with @flush, synchronize the
 * icache with each, as a published TB needs.
 */
static void tb_jmp_write(const TranslationBlock *tb, int n,
                         uintptr_t jmp_rx, uintptr_t jmp_rw, bool flush)
{
    uintptr_t d_addr = tb->jmp[n].target_addr;
    ptrdiff_t d_offset = d_addr - jmp_rx;
    tcg_insn_unit insn;

    if (tb->jmp_call & (1u << n)) {
        uintptr_t reset = (uintptr_t)tb->tc.ptr + tb->jmp[n].reset_offset;

        /*
         * A call slot: BL to a TB in range, else BL to the trampoline
         * before the reset label, which branches to it (the return
         * address stays the insn after the slot); unlinked, B to its exit.
         */
        if (d_addr == reset) {
            insn = deposit32(Ibranch_B, 0, 26, (reset - jmp_rx) >> 2);
        } else {
            if (d_offset != sextract64(d_offset, 0, 28)) {
                d_offset = reset - tramp_size(tb, n) - jmp_rx;
            }
            insn = deposit32(Ibranch_BL, 0, 26, d_offset >> 2);
        }
        qatomic_set((uint32_t *)jmp_rw, insn);
        if (flush) {
            tb_jmp_sync(jmp_rx, jmp_rw, d_addr != reset);
        }
        return;
    }

    if (tb->jmp_cold & (1u << n)) {
        uintptr_t reset = (uintptr_t)tb->tc.ptr + tb->jmp[n].reset_offset;

        /*
         * To the TB, or by way of the trampoline before the reset label,
         * or for a slot without one (its reset is the next insn) a NOP.
         */
        if (d_offset != sextract64(d_offset, 0, 28)) {
            d_offset = reset - (reset == jmp_rx + 4 ? 0 : tramp_size(tb, n))
                       - jmp_rx;
        }
        insn = deposit32(Ibranch_B, 0, 26, d_offset >> 2);
        if (reset == jmp_rx + 4 && d_offset == 4) {
            insn = NOP;
        }
        qatomic_set((uint32_t *)jmp_rw, insn);
        if (flush) {
            tb_jmp_sync(jmp_rx, jmp_rw, d_addr != reset);
        }
        if (tb->jmp[n].cond) {
            tb_set_cond_link(tb, n, d_addr != reset, d_addr, jmp_rx, jmp_rw,
                             flush);
        }
        return;
    }

    /* Either directly branch, or indirect branch load. */
    if (d_offset == sextract64(d_offset, 0, 28)) {
        insn = deposit32(Ibranch_B, 0, 26, d_offset >> 2);
    } else {
        uintptr_t i_addr = (uintptr_t)&tb->jmp[n].target_addr;
        ptrdiff_t i_offset = i_addr - jmp_rx;

        /* Note that we asserted this in range in tcg_out_goto_tb. */
        insn = deposit32(Ildlit_LDR | TCG_REG_TMP0, 5, 19, i_offset >> 2);
    }
    qatomic_set((uint32_t *)jmp_rw, insn);
    if (flush) {
        tb_jmp_sync(jmp_rx, jmp_rw,
                    d_addr != (uintptr_t)tb->tc.ptr + tb->jmp[n].reset_offset);
    }
    if (tb->jmp[n].cond) {
        uintptr_t reset = (uintptr_t)tb->tc.ptr + tb->jmp[n].reset_offset;

        tb_set_cond_link(tb, n, d_addr != reset, d_addr, jmp_rx, jmp_rw,
                         flush);
    }
}

void tb_target_set_jmp_target(const TranslationBlock *tb, int n,
                              uintptr_t jmp_rx, uintptr_t jmp_rw)
{
    tb_jmp_write(tb, n, jmp_rx, jmp_rw, true);
}

static void tgen_add(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, addsub_shift, ADD, type, a0, a1, a2);
}

static void tgen_addi(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    if (a2 >= 0) {
        tcg_out_insn(s, addsub_imm, ADDI, type, a0, a1, a2);
    } else {
        tcg_out_insn(s, addsub_imm, SUBI, type, a0, a1, -a2);
    }
}

static const TCGOutOpBinary outop_add = {
    .base.static_constraint = C_O1_I2(r, r, rA),
    .out_rrr = tgen_add,
    .out_rri = tgen_addi,
};

static void tgen_addco(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, addsub_shift, ADDS, type, a0, a1, a2);
}

static void tgen_addco_imm(TCGContext *s, TCGType type,
                           TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    if (a2 >= 0) {
        tcg_out_insn(s, addsub_imm, ADDSI, type, a0, a1, a2);
    } else {
        tcg_out_insn(s, addsub_imm, SUBSI, type, a0, a1, -a2);
    }
}

static const TCGOutOpBinary outop_addco = {
    .base.static_constraint = C_O1_I2(r, r, rA),
    .out_rrr = tgen_addco,
    .out_rri = tgen_addco_imm,
};

static void tgen_addci_rrr(TCGContext *s, TCGType type,
                           TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr_sf, ADC, type, a0, a1, a2);
}

static void tgen_addci_rri(TCGContext *s, TCGType type,
                           TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    /*
     * Note that the only two constants we support are 0 and -1, and
     * that SBC = rn + ~rm + c, so adc -1 is sbc 0, and vice-versa.
     */
    if (a2) {
        tcg_out_insn(s, rrr_sf, SBC, type, a0, a1, TCG_REG_XZR);
    } else {
        tcg_out_insn(s, rrr_sf, ADC, type, a0, a1, TCG_REG_XZR);
    }
}

static const TCGOutOpAddSubCarry outop_addci = {
    .base.static_constraint = C_O1_I2(r, rz, rMZ),
    .out_rrr = tgen_addci_rrr,
    .out_rri = tgen_addci_rri,
};

static void tgen_addcio(TCGContext *s, TCGType type,
                        TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr_sf, ADCS, type, a0, a1, a2);
}

static void tgen_addcio_imm(TCGContext *s, TCGType type,
                            TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    /* Use SBCS w/0 for ADCS w/-1 -- see above. */
    if (a2) {
        tcg_out_insn(s, rrr_sf, SBCS, type, a0, a1, TCG_REG_XZR);
    } else {
        tcg_out_insn(s, rrr_sf, ADCS, type, a0, a1, TCG_REG_XZR);
    }
}

static const TCGOutOpBinary outop_addcio = {
    .base.static_constraint = C_O1_I2(r, rz, rMZ),
    .out_rrr = tgen_addcio,
    .out_rri = tgen_addcio_imm,
};

static void tcg_out_set_carry(TCGContext *s)
{
    tcg_out_insn(s, addsub_shift, SUBS, TCG_TYPE_I32,
                 TCG_REG_XZR, TCG_REG_XZR, TCG_REG_XZR);
}

/*
 * a0 = a1, with an address dependency on a2: a load from a0 is ordered
 * after the load that produced a2.  EOR of a register with itself carries
 * the dependency, though its value is always zero.
 */
static void tgen_addr_dep(TCGContext *s, TCGType type,
                          TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, logic_shift, EOR, TCG_TYPE_I64, TCG_REG_TMP0, a2, a2);
    tcg_out_insn(s, addsub_shift, ADD, type, a0, a1, TCG_REG_TMP0);
}

static const TCGOutOpBinary outop_addr_dep = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_addr_dep,
};

static void tgen_and(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, logic_shift, AND, type, a0, a1, a2);
}

static void tgen_andi(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tcg_out_logicali(s, Ilogic_imm_ANDI, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_and = {
    .base.static_constraint = C_O1_I2(r, r, rL),
    .out_rrr = tgen_and,
    .out_rri = tgen_andi,
};

static void tgen_andc(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, logic_shift, BIC, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_andc = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_andc,
};

static void tgen_clzctz(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                        TCGReg a2, AArch64Insn insn)
{
    tcg_out_cmp(s, type, TCG_COND_NE, a1, 0, true);
    tcg_out_insn_rr_sf(s, insn, type, TCG_REG_TMP0, a1);
    tcg_out_insn(s, csel, CSEL, type, a0, TCG_REG_TMP0, a2, TCG_COND_NE);
}

static void tgen_clz(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tgen_clzctz(s, type, a0, a1, a2, Irr_sf_CLZ);
}

static void tgen_clzctzi(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                         tcg_target_long a2, AArch64Insn insn)
{
    if (a2 == (type == TCG_TYPE_I32 ? 32 : 64)) {
        tcg_out_insn_rr_sf(s, insn, type, a0, a1);
        return;
    }

    tcg_out_cmp(s, type, TCG_COND_NE, a1, 0, true);
    tcg_out_insn_rr_sf(s, insn, type, a0, a1);

    switch (a2) {
    case -1:
        tcg_out_insn(s, csel, CSINV, type, a0, a0, TCG_REG_XZR, TCG_COND_NE);
        break;
    case 0:
        tcg_out_insn(s, csel, CSEL, type, a0, a0, TCG_REG_XZR, TCG_COND_NE);
        break;
    default:
        tcg_out_movi(s, type, TCG_REG_TMP0, a2);
        tcg_out_insn(s, csel, CSEL, type, a0, a0, TCG_REG_TMP0, TCG_COND_NE);
        break;
    }
}

static void tgen_clzi(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tgen_clzctzi(s, type, a0, a1, a2, Irr_sf_CLZ);
}

static const TCGOutOpBinary outop_clz = {
    .base.static_constraint = C_O1_I2(r, r, rAL),
    .out_rrr = tgen_clz,
    .out_rri = tgen_clzi,
};

static TCGConstraintSetIndex cset_ctpop(TCGType type, unsigned flags)
{
    return cpuinfo & CPUINFO_CSSC || tcg_lean ? C_O1_I1(r, r)
                                              : C_NotImplemented;
}

static void tgen_ctpop(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1)
{
    TCGReg t = TCG_VEC_TMP0 & 0x1f;

    if (cpuinfo & CPUINFO_CSSC) {
        tcg_out_insn(s, rr_sf, CNT, type, a0, a1);
        return;
    }
    /*
     * Without FEAT_CSSC: count each byte of the value in the scratch
     * vector register and add the counts.  FMOV from a general register
     * zeroes the rest of the vector register, and ADDV the rest of its
     * result, so FMOV to W gives the count zero-extended.  No flags.
     */
    tcg_out32(s, (type == TCG_TYPE_I32 ? Ifmovg_SW : Ifmovg_DX)
              | (a1 & 0x1f) << 5 | t);
    tcg_out32(s, Isimd_CNT_8B | t << 5 | t);
    tcg_out32(s, Isimd_ADDV_8B | t << 5 | t);
    tcg_out32(s, Ifmovg_WS | t << 5 | (a0 & 0x1f));
}

static const TCGOutOpUnary outop_ctpop = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_ctpop,
    .out_rr = tgen_ctpop,
};

static void tgen_ctz(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    if (cpuinfo & CPUINFO_CSSC) {
        tgen_clzctz(s, type, a0, a1, a2, Irr_sf_CTZ);
    } else {
        tcg_out_insn(s, rr_sf, RBIT, type, TCG_REG_TMP0, a1);
        tgen_clzctz(s, type, a0, TCG_REG_TMP0, a2, Irr_sf_CLZ);
    }
}

static void tgen_ctzi(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    if (cpuinfo & CPUINFO_CSSC) {
        tgen_clzctzi(s, type, a0, a1, a2, Irr_sf_CTZ);
    } else {
        tcg_out_insn(s, rr_sf, RBIT, type, TCG_REG_TMP0, a1);
        tgen_clzctzi(s, type, a0, TCG_REG_TMP0, a2, Irr_sf_CLZ);
    }
}

static const TCGOutOpBinary outop_ctz = {
    .base.static_constraint = C_O1_I2(r, r, rAL),
    .out_rrr = tgen_ctz,
    .out_rri = tgen_ctzi,
};

static TCGConstraintSetIndex cset_crc32c(TCGType type, unsigned flags)
{
    return cpuinfo & CPUINFO_CRC32 ? C_O1_I2(r, r, r) : C_NotImplemented;
}

static void tgen_crc32c(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                        TCGReg a2, MemOp size)
{
    static const AArch64Insn insn[4] = {
        Irrr_CRC32CB, Irrr_CRC32CH, Irrr_CRC32CW, Irrr_CRC32CX
    };

    /* Each writes a W register: the result is zero-extended. */
    tcg_out_insn_rrr(s, insn[size], size == MO_64, a0, a1, a2);
}

static const TCGOutOpCrc32c outop_crc32c = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_crc32c,
    .out_rrr = tgen_crc32c,
};

static void tgen_divs(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, SDIV, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_divs = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_divs,
};

static const TCGOutOpDivRem outop_divs2 = {
    .base.static_constraint = C_NotImplemented,
};

static void tgen_divu(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, UDIV, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_divu = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_divu,
};

static const TCGOutOpDivRem outop_divu2 = {
    .base.static_constraint = C_NotImplemented,
};

static void tgen_eqv(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, logic_shift, EON, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_eqv = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_eqv,
};

static void tgen_extrh_i64_i32(TCGContext *s, TCGType t, TCGReg a0, TCGReg a1)
{
    tcg_out_ubfm(s, TCG_TYPE_I64, a0, a1, 32, 63);
}

static const TCGOutOpUnary outop_extrh_i64_i32 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_extrh_i64_i32,
};

static void tgen_mul(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrrr, MADD, type, a0, a1, a2, TCG_REG_XZR);
}

static const TCGOutOpBinary outop_mul = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_mul,
};

static const TCGOutOpMul2 outop_muls2 = {
    .base.static_constraint = C_NotImplemented,
};

static TCGConstraintSetIndex cset_mulh(TCGType type, unsigned flags)
{
    return type == TCG_TYPE_I64 ? C_O1_I2(r, r, r) : C_NotImplemented;
}

static void tgen_mulsh(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, SMULH, TCG_TYPE_I64, a0, a1, a2);
}

static const TCGOutOpBinary outop_mulsh = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_mulh,
    .out_rrr = tgen_mulsh,
};

static const TCGOutOpMul2 outop_mulu2 = {
    .base.static_constraint = C_NotImplemented,
};

static void tgen_muluh(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, UMULH, TCG_TYPE_I64, a0, a1, a2);
}

static const TCGOutOpBinary outop_muluh = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_mulh,
    .out_rrr = tgen_muluh,
};

static const TCGOutOpBinary outop_nand = {
    .base.static_constraint = C_NotImplemented,
};

static const TCGOutOpBinary outop_nor = {
    .base.static_constraint = C_NotImplemented,
};

static void tgen_or(TCGContext *s, TCGType type,
                    TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, logic_shift, ORR, type, a0, a1, a2);
}

static void tgen_ori(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tcg_out_logicali(s, Ilogic_imm_ORRI, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_or = {
    .base.static_constraint = C_O1_I2(r, r, rL),
    .out_rrr = tgen_or,
    .out_rri = tgen_ori,
};

static void tgen_orc(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, logic_shift, ORN, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_orc = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_orc,
};

static void tgen_rems(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, SDIV, type, TCG_REG_TMP0, a1, a2);
    tcg_out_insn(s, rrrr, MSUB, type, a0, TCG_REG_TMP0, a2, a1);
}

static const TCGOutOpBinary outop_rems = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_rems,
};

static void tgen_remu(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, UDIV, type, TCG_REG_TMP0, a1, a2);
    tcg_out_insn(s, rrrr, MSUB, type, a0, TCG_REG_TMP0, a2, a1);
}

static const TCGOutOpBinary outop_remu = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_remu,
};

static const TCGOutOpBinary outop_rotl = {
    .base.static_constraint = C_NotImplemented,
};

static void tgen_rotr(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, RORV, type, a0, a1, a2);
}

static void tgen_rotri(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    int max = type == TCG_TYPE_I32 ? 31 : 63;
    tcg_out_extr(s, type, a0, a1, a1, a2 & max);
}

static const TCGOutOpBinary outop_rotr = {
    .base.static_constraint = C_O1_I2(r, r, ri),
    .out_rrr = tgen_rotr,
    .out_rri = tgen_rotri,
};

static void tgen_sar(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, ASRV, type, a0, a1, a2);
}

static void tgen_sari(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    int max = type == TCG_TYPE_I32 ? 31 : 63;
    tcg_out_sbfm(s, type, a0, a1, a2 & max, max);
}

static const TCGOutOpBinary outop_sar = {
    .base.static_constraint = C_O1_I2(r, r, ri),
    .out_rrr = tgen_sar,
    .out_rri = tgen_sari,
};

static void tgen_shl(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, LSLV, type, a0, a1, a2);
}

static void tgen_shli(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    int max = type == TCG_TYPE_I32 ? 31 : 63;
    tcg_out_ubfm(s, type, a0, a1, -a2 & max, ~a2 & max);
}

static const TCGOutOpBinary outop_shl = {
    .base.static_constraint = C_O1_I2(r, r, ri),
    .out_rrr = tgen_shl,
    .out_rri = tgen_shli,
};

static void tgen_shr(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, LSRV, type, a0, a1, a2);
}

static void tgen_shri(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    int max = type == TCG_TYPE_I32 ? 31 : 63;
    tcg_out_ubfm(s, type, a0, a1, a2 & max, max);
}

static const TCGOutOpBinary outop_shr = {
    .base.static_constraint = C_O1_I2(r, r, ri),
    .out_rrr = tgen_shr,
    .out_rri = tgen_shri,
};

static void tgen_sub(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, addsub_shift, SUB, type, a0, a1, a2);
}

static const TCGOutOpSubtract outop_sub = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out_rrr = tgen_sub,
};

static void tgen_subbo_rrr(TCGContext *s, TCGType type,
                           TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, addsub_shift, SUBS, type, a0, a1, a2);
}

static void tgen_subbo_rri(TCGContext *s, TCGType type,
                           TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    if (a2 >= 0) {
        tcg_out_insn(s, addsub_imm, SUBSI, type, a0, a1, a2);
    } else {
        tcg_out_insn(s, addsub_imm, ADDSI, type, a0, a1, -a2);
    }
}

static void tgen_subbo_rir(TCGContext *s, TCGType type,
                           TCGReg a0, tcg_target_long a1, TCGReg a2)
{
    tgen_subbo_rrr(s, type, a0, TCG_REG_XZR, a2);
}

static void tgen_subbo_rii(TCGContext *s, TCGType type,
                           TCGReg a0, tcg_target_long a1, tcg_target_long a2)
{
    if (a2 == 0) {
        tgen_subbo_rrr(s, type, a0, TCG_REG_XZR, TCG_REG_XZR);
        return;
    }

    /*
     * We want to allow a1 to be zero for the benefit of negation via
     * subtraction.  However, that leaves open the possibility of
     * adding 0 +/- const, and the immediate add/sub instructions
     * encode XSP not XZR.  Since we have 0 - non-zero, borrow is
     * always set.
     */
    tcg_out_movi(s, type, a0, -a2);
    tcg_out_set_borrow(s);
}

static const TCGOutOpAddSubCarry outop_subbo = {
    .base.static_constraint = C_O1_I2(r, rZ, rA),
    .out_rrr = tgen_subbo_rrr,
    .out_rri = tgen_subbo_rri,
    .out_rir = tgen_subbo_rir,
    .out_rii = tgen_subbo_rii,
};

static void tgen_subbi_rrr(TCGContext *s, TCGType type,
                           TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr_sf, SBC, type, a0, a1, a2);
}

static void tgen_subbi_rri(TCGContext *s, TCGType type,
                           TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tgen_addci_rri(s, type, a0, a1, ~a2);
}

static const TCGOutOpAddSubCarry outop_subbi = {
    .base.static_constraint = C_O1_I2(r, rz, rMZ),
    .out_rrr = tgen_subbi_rrr,
    .out_rri = tgen_subbi_rri,
};

static void tgen_subbio_rrr(TCGContext *s, TCGType type,
                            TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr_sf, SBCS, type, a0, a1, a2);
}

static void tgen_subbio_rri(TCGContext *s, TCGType type,
                            TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tgen_addcio_imm(s, type, a0, a1, ~a2);
}

static const TCGOutOpAddSubCarry outop_subbio = {
    .base.static_constraint = C_O1_I2(r, rz, rMZ),
    .out_rrr = tgen_subbio_rrr,
    .out_rri = tgen_subbio_rri,
};

/*
 * INDEX_op_nzcv_*: ADDS, SUBS and ANDS on W registers (TCG_NZCV_W32: the
 * flags of the low 32 bits, the result zero-extended) or X registers, or
 * ADD, SUB and AND (TCG_NZCV_NOFLAGS); readers of an aarch64 condition
 * code.  A constant that fits no immediate goes through
 * TMP0.  ADDS of -imm sets the same flags as SUBS of imm (and the
 * reverse): the carry of a + (2^n - imm) is that of a - imm.
 */
static void tgen_nzcv_addsub(TCGContext *s, bool sub, TCGReg a0, TCGReg a1,
                             tcg_target_long a2, bool is_const, unsigned fl)
{
    bool w32 = fl & TCG_NZCV_W32;
    TCGType ext = w32 ? TCG_TYPE_I32 : TCG_TYPE_I64;
    uint64_t v = w32 ? (uint32_t)a2 : a2;
    uint64_t nv = w32 ? (uint32_t)-v : -v;
    /* The S bit: ADDS, SUBS (immediate and register) are ADD, SUB | it. */
    AArch64Insn sbit = fl & TCG_NZCV_NOFLAGS ? 0 : 1u << 29;

    if (is_const) {
        if (is_aimm(v) || is_aimm(nv)) {
            bool neg = !is_aimm(v);

            tcg_out_insn_addsub_imm(s, ((sub ^ neg) ? Iaddsub_imm_SUBI
                                                    : Iaddsub_imm_ADDI) | sbit,
                                    ext, a0, a1, neg ? nv : v);
            return;
        }
        tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0, v);
        a2 = TCG_REG_TMP0;
    }
    tcg_out_insn_addsub_shift(s, (sub ? Iaddsub_shift_SUB
                                      : Iaddsub_shift_ADD) | sbit, ext,
                              a0, a1, a2);
}

static void tgen_nzcv_add(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                          TCGReg a2, unsigned fl)
{
    tgen_nzcv_addsub(s, false, a0, a1, a2, false, fl);
}

static void tgen_nzcv_addi(TCGContext *s, TCGType type, TCGReg a0,
                           TCGReg a1, tcg_target_long a2, unsigned fl)
{
    tgen_nzcv_addsub(s, false, a0, a1, a2, true, fl);
}

static const TCGOutOpNzcvBinary outop_nzcv_add = {
    .base.static_constraint = C_O1_I2(r, r, ri),
    .out_rrr = tgen_nzcv_add,
    .out_rri = tgen_nzcv_addi,
};

static void tgen_nzcv_sub(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                          TCGReg a2, unsigned fl)
{
    tgen_nzcv_addsub(s, true, a0, a1, a2, false, fl);
}

static void tgen_nzcv_subi(TCGContext *s, TCGType type, TCGReg a0,
                           TCGReg a1, tcg_target_long a2, unsigned fl)
{
    tgen_nzcv_addsub(s, true, a0, a1, a2, true, fl);
}

static const TCGOutOpNzcvBinary outop_nzcv_sub = {
    .base.static_constraint = C_O1_I2(r, r, ri),
    .out_rrr = tgen_nzcv_sub,
    .out_rri = tgen_nzcv_subi,
};

static void tgen_nzcv_and(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                          TCGReg a2, unsigned fl)
{
    TCGType ext = fl & TCG_NZCV_W32 ? TCG_TYPE_I32 : TCG_TYPE_I64;

    if (fl & TCG_NZCV_NOFLAGS) {
        tcg_out_insn(s, logic_shift, AND, ext, a0, a1, a2);
    } else {
        tcg_out_insn(s, logic_shift, ANDS, ext, a0, a1, a2);
    }
}

static void tgen_nzcv_andi(TCGContext *s, TCGType type, TCGReg a0,
                           TCGReg a1, tcg_target_long a2, unsigned fl)
{
    TCGType ext = fl & TCG_NZCV_W32 ? TCG_TYPE_I32 : TCG_TYPE_I64;
    /* A W register's immediates as TCG_TYPE_I32 takes them: sign-extended. */
    uint64_t v = ext == TCG_TYPE_I32 ? (int64_t)(int32_t)a2 : a2;

    if (is_limm(v)) {
        tcg_out_logicali(s, fl & TCG_NZCV_NOFLAGS ? Ilogic_imm_ANDI
                                                  : Ilogic_imm_ANDSI,
                         ext, a0, a1, v);
        return;
    }
    tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0, v);
    tgen_nzcv_and(s, type, a0, a1, TCG_REG_TMP0, fl);
}

static const TCGOutOpNzcvBinary outop_nzcv_and = {
    .base.static_constraint = C_O1_I2(r, r, ri),
    .out_rrr = tgen_nzcv_and,
    .out_rri = tgen_nzcv_andi,
};

static void tcg_out_nzcv_brcond(TCGContext *s, int acond, TCGLabel *l)
{
    tcg_out_reloc(s, s->code_ptr, R_AARCH64_CONDBR19, l, 0);
    tcg_out32(s, Ibcond_imm_B_C | acond);
}

/* CSET and CSETM: CSINC and CSINV of the zero register, the inverse. */
static void tgen_nzcv_setcond(TCGContext *s, TCGType type, TCGReg ret,
                              int acond, bool neg)
{
    tcg_out32(s, (neg ? Icsel_CSINV : Icsel_CSINC) |
              (type == TCG_TYPE_I64) << 31 | TCG_REG_XZR << 16 |
              (acond ^ 1) << 12 | TCG_REG_XZR << 5 | ret);
}

static const TCGOutOpNzcvSetcond outop_nzcv_setcond = {
    .base.static_constraint = C_O1_I0(r),
    .out = tgen_nzcv_setcond,
};

static void tgen_nzcv_movcond(TCGContext *s, TCGType type, TCGReg ret,
                              int acond, TCGReg vt, TCGReg vf)
{
    tcg_out32(s, Icsel_CSEL | (type == TCG_TYPE_I64) << 31 | vf << 16 |
              acond << 12 | vt << 5 | ret);
}

static const TCGOutOpNzcvMovcond outop_nzcv_movcond = {
    .base.static_constraint = C_O1_I2(r, rz, rz),
    .out = tgen_nzcv_movcond,
};

/* Whether an insn sets NZCV or calls out (tcg_nzcv_check). */
static bool tcg_target_insn_sets_nzcv(const void *insn)
{
    uint32_t w = *(const uint32_t *)insn;
    uint32_t sf = (w >> 29) & 1;

    return (((w >> 23) & 0x3f) == 0x22 && sf) ||        /* ADDS/SUBS imm */
           (((w >> 24) & 0x1f) == 0x0b && sf) ||        /* ADDS/SUBS reg */
           (((w >> 21) & 0xff) == 0xd0 && sf) ||        /* ADCS/SBCS */
           (((w >> 23) & 0x3f) == 0x24 && ((w >> 29) & 3) == 3) || /* ANDS */
           (((w >> 24) & 0x1f) == 0x0a && ((w >> 29) & 3) == 3) ||
           (((w >> 21) & 0xff) == 0xd2 && sf) ||        /* CCMP/CCMN */
           (w & 0xff20fc00) == 0x1e202000 ||            /* FCMP */
           (w & 0xff200c00) == 0x1e200400 ||            /* FCCMP */
           (w & 0xffffffe0) == 0xd51b4200 ||            /* MSR NZCV */
           (w & 0xfffff0ff) == 0xd500401f ||            /* CFINV, X/AXFLAG */
           (w & 0xffe07c10) == 0xba000400 ||            /* RMIF */
           (w & 0xffffbc1f) == 0x3a00080d ||            /* SETF8/16 */
           (w & 0xfc000000) == 0x94000000 ||            /* BL */
           (w & 0xfffffc1f) == 0xd63f0000;              /* BLR */
}

static void tcg_out_set_borrow(TCGContext *s)
{
    tcg_out_insn(s, addsub_shift, ADDS, TCG_TYPE_I32,
                 TCG_REG_XZR, TCG_REG_XZR, TCG_REG_XZR);
}

static TCGConstraintSetIndex cset_sminmax(TCGType type, unsigned flags)
{
    return cpuinfo & CPUINFO_CSSC ? C_O1_I2(r, r, rS) : C_NotImplemented;
}

static void tgen_smax(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, SMAX, type, a0, a1, a2);
}

static void tgen_smaxi(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tcg_out_insn(s, minmax_imm, SMAXI, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_smax = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_sminmax,
    .out_rrr = tgen_smax,
    .out_rri = tgen_smaxi,
};

static void tgen_smin(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, SMIN, type, a0, a1, a2);
}

static void tgen_smini(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tcg_out_insn(s, minmax_imm, SMINI, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_smin = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_sminmax,
    .out_rrr = tgen_smin,
    .out_rri = tgen_smini,
};

static TCGConstraintSetIndex cset_uminmax(TCGType type, unsigned flags)
{
    return cpuinfo & CPUINFO_CSSC ? C_O1_I2(r, r, rU) : C_NotImplemented;
}

static void tgen_umax(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, UMAX, type, a0, a1, a2);
}

static void tgen_umaxi(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tcg_out_insn(s, minmax_imm, UMAXI, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_umax = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_uminmax,
    .out_rrr = tgen_umax,
    .out_rri = tgen_umaxi,
};

static void tgen_umin(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, rrr, UMIN, type, a0, a1, a2);
}

static void tgen_umini(TCGContext *s, TCGType type,
                       TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tcg_out_insn(s, minmax_imm, UMINI, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_umin = {
    .base.static_constraint = C_Dynamic,
    .base.dynamic_constraint = cset_uminmax,
    .out_rrr = tgen_umin,
    .out_rri = tgen_umini,
};

static void tgen_xor(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2)
{
    tcg_out_insn(s, logic_shift, EOR, type, a0, a1, a2);
}

static void tgen_xori(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tcg_out_logicali(s, Ilogic_imm_EORI, type, a0, a1, a2);
}

static const TCGOutOpBinary outop_xor = {
    .base.static_constraint = C_O1_I2(r, r, rL),
    .out_rrr = tgen_xor,
    .out_rri = tgen_xori,
};

static void tgen_bswap16(TCGContext *s, TCGType type,
                         TCGReg a0, TCGReg a1, unsigned flags)
{
    tcg_out_rev(s, TCG_TYPE_I32, MO_16, a0, a1);
    if (flags & TCG_BSWAP_OS) {
        /* Output must be sign-extended. */
        tcg_out_ext16s(s, type, a0, a0);
    } else if ((flags & (TCG_BSWAP_IZ | TCG_BSWAP_OZ)) == TCG_BSWAP_OZ) {
        /* Output must be zero-extended, but input isn't. */
        tcg_out_ext16u(s, a0, a0);
    }
}

static const TCGOutOpBswap outop_bswap16 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_bswap16,
};

static void tgen_bswap32(TCGContext *s, TCGType type,
                         TCGReg a0, TCGReg a1, unsigned flags)
{
    tcg_out_rev(s, TCG_TYPE_I32, MO_32, a0, a1);
    if (flags & TCG_BSWAP_OS) {
        /* A 32-bit value's register stays zero-extended (x-zext32). */
        tcg_debug_assert(type == TCG_TYPE_I64);
        tcg_out_ext32s(s, a0, a0);
    }
}

static const TCGOutOpBswap outop_bswap32 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_bswap32,
};

static void tgen_bswap64(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1)
{
    tcg_out_rev(s, TCG_TYPE_I64, MO_64, a0, a1);
}

static const TCGOutOpUnary outop_bswap64 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_bswap64,
};

static const TCGOutOpUnary outop_revbit8 = {
    .base.static_constraint = C_NotImplemented,
};

static void tgen_revbit32(TCGContext *s, TCGType type,
                          TCGReg a0, TCGReg a1, unsigned flags)
{
    tcg_out_insn(s, rr_sf, RBIT, TCG_TYPE_I32, a0, a1);
    if (flags & TCG_BSWAP_OS) {
        tcg_debug_assert(type == TCG_TYPE_I64);
        tcg_out_ext32s(s, a0, a0);
    }
}

static const TCGOutOpBswap outop_revbit32 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_revbit32,
};

static void tgen_revbit64(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1)
{
    tcg_out_insn(s, rr_sf, RBIT, TCG_TYPE_I64, a0, a1);
}

static const TCGOutOpUnary outop_revbit64 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_revbit64,
};

static void tgen_neg(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1)
{
    tgen_sub(s, type, a0, TCG_REG_XZR, a1);
}

static const TCGOutOpUnary outop_neg = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_neg,
};

static void tgen_not(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1)
{
    tgen_orc(s, type, a0, TCG_REG_XZR, a1);
}

static const TCGOutOpUnary outop_not = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_not,
};

static void tgen_cset(TCGContext *s, TCGCond cond, TCGReg ret)
{
    /* Use CSET alias of CSINC Wd, WZR, WZR, invert(cond).  */
    tcg_out_insn(s, csel, CSINC, TCG_TYPE_I32, ret, TCG_REG_XZR,
                 TCG_REG_XZR, tcg_invert_cond(cond));
}

static void tgen_setcond(TCGContext *s, TCGType type, TCGCond cond,
                         TCGReg a0, TCGReg a1, TCGReg a2)
{
    tgen_cmp(s, type, cond, a1, a2);
    tgen_cset(s, cond, a0);
}

static void tgen_setcondi(TCGContext *s, TCGType type, TCGCond cond,
                          TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tgen_cmpi(s, type, cond, a1, a2);
    tgen_cset(s, cond, a0);
}

static const TCGOutOpSetcond outop_setcond = {
    .base.static_constraint = C_O1_I2(r, r, rC),
    .out_rrr = tgen_setcond,
    .out_rri = tgen_setcondi,
};

static void tgen_csetm(TCGContext *s, TCGType ext, TCGCond cond, TCGReg ret)
{
    /* Use CSETM alias of CSINV Wd, WZR, WZR, invert(cond).  */
    tcg_out_insn(s, csel, CSINV, ext, ret, TCG_REG_XZR,
                 TCG_REG_XZR, tcg_invert_cond(cond));
}

static void tgen_negsetcond(TCGContext *s, TCGType type, TCGCond cond,
                            TCGReg a0, TCGReg a1, TCGReg a2)
{
    tgen_cmp(s, type, cond, a1, a2);
    tgen_csetm(s, type, cond, a0);
}

static void tgen_negsetcondi(TCGContext *s, TCGType type, TCGCond cond,
                             TCGReg a0, TCGReg a1, tcg_target_long a2)
{
    tgen_cmpi(s, type, cond, a1, a2);
    tgen_csetm(s, type, cond, a0);
}

static const TCGOutOpSetcond outop_negsetcond = {
    .base.static_constraint = C_O1_I2(r, r, rC),
    .out_rrr = tgen_negsetcond,
    .out_rri = tgen_negsetcondi,
};

static void tgen_movcond(TCGContext *s, TCGType type, TCGCond cond,
                         TCGReg ret, TCGReg c1, TCGArg c2, bool const_c2,
                         TCGArg vt, bool const_vt, TCGArg vf, bool const_vf)
{
    tcg_out_cmp(s, type, cond, c1, c2, const_c2);
    tcg_out_insn(s, csel, CSEL, type, ret, vt, vf, cond);
}

static const TCGOutOpMovcond outop_movcond = {
    .base.static_constraint = C_O1_I4(r, r, rC, rz, rz),
    .out = tgen_movcond,
};

static void tgen_deposit(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                         TCGReg a2, unsigned ofs, unsigned len)
{
    unsigned mask = type == TCG_TYPE_I32 ? 31 : 63;

    /*
     * Since we can't support "0Z" as a constraint, we allow a1 in
     * any register.  Fix things up as if a matching constraint.
     */
    if (a0 != a1) {
        if (a0 == a2) {
            tcg_out_mov(s, type, TCG_REG_TMP0, a2);
            a2 = TCG_REG_TMP0;
        }
        tcg_out_mov(s, type, a0, a1);
    }
    tcg_out_bfm(s, type, a0, a2, -ofs & mask, len - 1);
}

static void tgen_depositi(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                          tcg_target_long a2, unsigned ofs, unsigned len)
{
    tgen_andi(s, type, a0, a1, ~MAKE_64BIT_MASK(ofs, len));
}

static void tgen_depositz(TCGContext *s, TCGType type, TCGReg a0, TCGReg a2,
                          unsigned ofs, unsigned len)
{
    int max = type == TCG_TYPE_I32 ? 31 : 63;
    tcg_out_ubfm(s, type, a0, a2, -ofs & max, len - 1);
}

static const TCGOutOpDeposit outop_deposit = {
    .base.static_constraint = C_O1_I2(r, rZ, rZ),
    .out_rrr = tgen_deposit,
    .out_rri = tgen_depositi,
    .out_rzr = tgen_depositz,
};

static void tgen_extract(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                         unsigned ofs, unsigned len)
{
    if (ofs == 0) {
        uint64_t mask = MAKE_64BIT_MASK(0, len);
        tcg_out_logicali(s, Ilogic_imm_ANDI, type, a0, a1, mask);
    } else {
        tcg_out_ubfm(s, type, a0, a1, ofs, ofs + len - 1);
    }
}

static const TCGOutOpExtract outop_extract = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_extract,
};

static void tgen_sextract(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                          unsigned ofs, unsigned len)
{
    tcg_out_sbfm(s, type, a0, a1, ofs, ofs + len - 1);
}

static const TCGOutOpExtract outop_sextract = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_sextract,
};

static void tgen_extract2(TCGContext *s, TCGType type, TCGReg a0,
                          TCGReg a1, TCGReg a2, unsigned shr)
{
    tcg_out_extr(s, type, a0, a2, a1, shr);
}

static const TCGOutOpExtract2 outop_extract2 = {
    .base.static_constraint = C_O1_I2(r, rz, rz),
    .out_rrr = tgen_extract2,
};

static void tgen_ld8u(TCGContext *s, TCGType type, TCGReg dest,
                      TCGReg base, ptrdiff_t offset)
{
    tcg_out_ldst(s, Ildst_imm_LDRB, dest, base, offset, 0);
}

static const TCGOutOpLoad outop_ld8u = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tgen_ld8u,
};

static void tgen_ld8s(TCGContext *s, TCGType type, TCGReg dest,
                      TCGReg base, ptrdiff_t offset)
{
    AArch64Insn insn = type == TCG_TYPE_I32 ? Ildst_imm_LDRSBW
                                            : Ildst_imm_LDRSBX;
    tcg_out_ldst(s, insn, dest, base, offset, 0);
}

static const TCGOutOpLoad outop_ld8s = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tgen_ld8s,
};

static void tgen_ld16u(TCGContext *s, TCGType type, TCGReg dest,
                       TCGReg base, ptrdiff_t offset)
{
    tcg_out_ldst(s, Ildst_imm_LDRH, dest, base, offset, 1);
}

static const TCGOutOpLoad outop_ld16u = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tgen_ld16u,
};

static void tgen_ld16s(TCGContext *s, TCGType type, TCGReg dest,
                       TCGReg base, ptrdiff_t offset)
{
    AArch64Insn insn = type == TCG_TYPE_I32 ? Ildst_imm_LDRSHW
                                            : Ildst_imm_LDRSHX;
    tcg_out_ldst(s, insn, dest, base, offset, 1);
}

static const TCGOutOpLoad outop_ld16s = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tgen_ld16s,
};

static void tgen_ld32u(TCGContext *s, TCGType type, TCGReg dest,
                       TCGReg base, ptrdiff_t offset)
{
    tcg_out_ldst(s, Ildst_imm_LDRW, dest, base, offset, 2);
}

static const TCGOutOpLoad outop_ld32u = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tgen_ld32u,
};

static void tgen_ld32s(TCGContext *s, TCGType type, TCGReg dest,
                       TCGReg base, ptrdiff_t offset)
{
    tcg_debug_assert(type == TCG_TYPE_I64);
    tcg_out_ldst(s, Ildst_imm_LDRSWX, dest, base, offset, 2);
}

static const TCGOutOpLoad outop_ld32s = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tgen_ld32s,
};

static void tgen_st8_r(TCGContext *s, TCGType type, TCGReg data,
                       TCGReg base, ptrdiff_t offset)
{
    tcg_out_ldst(s, Ildst_imm_STRB, data, base, offset, 0);
}

static const TCGOutOpStore outop_st8 = {
    .base.static_constraint = C_O0_I2(rz, r),
    .out_r = tgen_st8_r,
};

static void tgen_st16_r(TCGContext *s, TCGType type, TCGReg data,
                        TCGReg base, ptrdiff_t offset)
{
    tcg_out_ldst(s, Ildst_imm_STRH, data, base, offset, 1);
}

static const TCGOutOpStore outop_st16 = {
    .base.static_constraint = C_O0_I2(rz, r),
    .out_r = tgen_st16_r,
};

static const TCGOutOpStore outop_st = {
    .base.static_constraint = C_O0_I2(rz, r),
    .out_r = tcg_out_st,
};

static void tgen_lea(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                     TCGReg a2, unsigned sh, tcg_target_long imm)
{
    tcg_out_insn(s, addsub_realshift, ADD_LSL, type, a0, a1, a2, sh);
}

static const TCGOutOpLea outop_lea = {
    .base.static_constraint = C_O1_I2(r, r, r),
    .out = tgen_lea,
};

/*
 * perm_vec.  The result is described byte by byte, as indices into the
 * 32 bytes of a1:a2.  Every single instruction that permutes a1 and a2
 * is listed with the bytes it gives; the cheapest way to get the result
 * from those is emitted:
 *
 * - one of them (or MOV, or nothing);
 * - the two 64-bit halves from two of them or from the inputs, joined by
 *   ZIP1 .2D;
 * - a copy of one input with up to two elements inserted (INS);
 * - TBL of one input, or TBL of one then TBX of the other, with index
 *   vectors from the constant pool.
 *
 * The list depends only on whether a1 and a2 are one register, so it is
 * built once for each case, with operands named as inputs (0 for a1, 1
 * for a2) and bound to registers when a candidate is emitted.
 */
typedef struct PermCand {
    void (*emit)(TCGContext *s, const struct PermCand *c, TCGReg rd,
                 const TCGReg *reg);
    AArch64Insn insn;
    uint8_t size;               /* log2 of the element size in bytes */
    uint8_t n, m;               /* inputs: 0 for a1, 1 for a2 */
    uint8_t imm;
    uint8_t bytes[16];          /* result, as indices into a1:a2 */
} PermCand;

#define PERM_MAX_CANDS 228

/*
 * The candidates for one or two input registers, in list order, and for
 * each value of a candidate's first result byte, its candidates in list
 * order: idx[first[b]] to idx[first[b + 1] - 1].
 */
typedef struct PermTable {
    PermCand cand[PERM_MAX_CANDS];
    unsigned count;
    uint16_t first[33];
    uint16_t idx[PERM_MAX_CANDS];
} PermTable;

static PermTable perm_tables[2];        /* one input register, two */

static void perm_emit_rrr(TCGContext *s, const PermCand *c, TCGReg rd,
                          const TCGReg *reg)
{
    tcg_out_insn_qrrr_e(s, c->insn, 1, c->size, rd, reg[c->n], reg[c->m]);
}

static void perm_emit_ext(TCGContext *s, const PermCand *c, TCGReg rd,
                          const TCGReg *reg)
{
    tcg_out32(s, Iqrrr_e_EXT | 1 << 30 | (reg[c->m] & 0x1f) << 16
              | c->imm << 11 | (reg[c->n] & 0x1f) << 5 | (rd & 0x1f));
}

static void perm_emit_rr(TCGContext *s, const PermCand *c, TCGReg rd,
                         const TCGReg *reg)
{
    tcg_out_insn_qrr_e(s, c->insn, 1, c->size, rd, reg[c->n]);
}

static void perm_emit_dup(TCGContext *s, const PermCand *c, TCGReg rd,
                          const TCGReg *reg)
{
    tcg_out_insn(s, simd_copy, DUP, 1, rd, reg[c->n],
                 (c->imm << (c->size + 1)) | (1 << c->size), 0);
}

/* The element an instruction takes for element e, from n (0..ne-1) or m. */
static unsigned perm_rrr_src(AArch64Insn insn, unsigned ne, unsigned e)
{
    unsigned h = ne / 2;

    switch (insn) {
    case Iqrrr_e_ZIP1:
        return (e & 1 ? ne : 0) + e / 2;
    case Iqrrr_e_ZIP2:
        return (e & 1 ? ne : 0) + h + e / 2;
    case Iqrrr_e_UZP1:
        return e < h ? 2 * e : ne + 2 * (e - h);
    case Iqrrr_e_UZP2:
        return e < h ? 2 * e + 1 : ne + 2 * (e - h) + 1;
    case Iqrrr_e_TRN1:
        return e & 1 ? ne + e - 1 : e;
    case Iqrrr_e_TRN2:
        return e & 1 ? ne + e : e + 1;
    default:
        g_assert_not_reached();
    }
}

/*
 * Record candidate c, whose result bytes are given in terms of its own
 * operands (0-15 for n, 16-31 for m), in a1:a2 terms.
 */
static void perm_add(PermTable *t, PermCand c, const uint8_t *opbytes)
{
    unsigned nx = 16 * c.n, mx = 16 * c.m;

    for (int i = 0; i < 16; i++) {
        c.bytes[i] = opbytes[i] < 16 ? nx + opbytes[i]
                                     : mx + opbytes[i] - 16;
    }
    tcg_debug_assert(t->count < PERM_MAX_CANDS);
    t->cand[t->count++] = c;
}

static void perm_build(PermTable *t, int nsrc)
{
    static const AArch64Insn rrr[] = {
        Iqrrr_e_ZIP1, Iqrrr_e_ZIP2, Iqrrr_e_UZP1,
        Iqrrr_e_UZP2, Iqrrr_e_TRN1, Iqrrr_e_TRN2,
    };
    static const AArch64Insn rev[] = {
        Iqrr_e_REV64, Iqrr_e_REV32, Iqrr_e_REV16,
    };
    unsigned n[33] = { 0 };
    uint8_t b[16];

    t->count = 0;
    for (int x = 0; x < nsrc; x++) {
        for (unsigned sz = 0; sz < 4; sz++) {
            unsigned w = 1 << sz;

            for (unsigned j = 0; j < 16 / w; j++) {
                for (int i = 0; i < 16; i++) {
                    b[i] = j * w + i % w;
                }
                perm_add(t, (PermCand){
                    .emit = perm_emit_dup, .size = sz, .n = x, .m = x,
                    .imm = j,
                }, b);
            }
        }
        for (int k = 0; k < ARRAY_SIZE(rev); k++) {
            unsigned span = 8 >> k;     /* container: 8, 4, 2 bytes */

            for (unsigned sz = 0; (1u << sz) < span; sz++) {
                unsigned w = 1 << sz;

                for (int i = 0; i < 16; i++) {
                    unsigned base = i / span * span, off = i % span;
                    b[i] = base + (span - w - off / w * w) + off % w;
                }
                perm_add(t, (PermCand){
                    .emit = perm_emit_rr, .insn = rev[k], .size = sz,
                    .n = x, .m = x,
                }, b);
            }
        }
        for (int y = 0; y < nsrc; y++) {
            for (unsigned sz = 0; sz < 4; sz++) {
                unsigned w = 1 << sz, ne = 16 / w;

                for (int k = 0; k < ARRAY_SIZE(rrr); k++) {
                    for (unsigned e = 0; e < ne; e++) {
                        unsigned src = perm_rrr_src(rrr[k], ne, e);

                        for (unsigned i = 0; i < w; i++) {
                            b[e * w + i] = src * w + i;
                        }
                    }
                    perm_add(t, (PermCand){
                        .emit = perm_emit_rrr, .insn = rrr[k], .size = sz,
                        .n = x, .m = y,
                    }, b);
                }
            }
            for (unsigned k = 1; k < 16; k++) {
                for (int i = 0; i < 16; i++) {
                    b[i] = i + k;
                }
                perm_add(t, (PermCand){
                    .emit = perm_emit_ext, .n = x, .m = y, .imm = k,
                }, b);
            }
        }
    }

    /* The buckets by first result byte, each in list order. */
    for (unsigned k = 0; k < t->count; k++) {
        n[t->cand[k].bytes[0] + 1]++;
    }
    t->first[0] = 0;
    for (int v = 0; v < 32; v++) {
        t->first[v + 1] = t->first[v] + n[v + 1];
        n[v + 1] = t->first[v];
    }
    for (unsigned k = 0; k < t->count; k++) {
        t->idx[n[t->cand[k].bytes[0] + 1]++] = k;
    }
}

static void perm_init(void)
{
    perm_build(&perm_tables[0], 1);
    perm_build(&perm_tables[1], 2);
}

/* Whether candidate c gives len bytes of want (len 16 or 8: its low half). */
static bool perm_match(const PermCand *c, const uint8_t *want, int len)
{
    uint64_t c0, w0, c1, w1;

    memcpy(&c0, c->bytes, 8);
    memcpy(&w0, want, 8);
    if (c0 != w0) {
        return false;
    }
    if (len == 8) {
        return true;
    }
    memcpy(&c1, c->bytes + 8, 8);
    memcpy(&w1, want + 8, 8);
    return c1 == w1;
}

/* Load the 16-byte constant idx into TCG_VEC_TMP0. */
static void perm_load_index(TCGContext *s, const uint8_t *idx)
{
    uint64_t lo, hi;

    memcpy(&lo, idx, 8);
    memcpy(&hi, idx + 8, 8);
    new_pool_l2(s, R_AARCH64_CONDBR19, s->code_ptr, 0, lo, hi);
    tcg_out_insn(s, ldlit, LDR_v128, 0, TCG_VEC_TMP0);
}

/*
 * A copy of input bx with the elements (of 1 << sz bytes) that differ
 * inserted: the number of instructions, or UINT_MAX if more than three.
 */
static unsigned perm_ins_cost(const uint8_t *want, unsigned sz, int bx,
                              TCGReg a0, const TCGReg *reg, bool *tmp)
{
    unsigned w = 1 << sz, cost = reg[bx] != a0, nd = 0;

    *tmp = false;
    for (unsigned e = 0; e < 16 / w; e++) {
        unsigned first = want[e * w];

        for (unsigned i = 0; i < w; i++) {
            if (want[e * w + i] != first + i
                || (sz && first % w)) {
                return UINT_MAX;
            }
        }
        if (first != 16 * bx + e * w) {
            nd++;
            /* A source a0 overwrites is read from a copy. */
            if (reg[first >= 16] == a0 && !*tmp) {
                *tmp = true;
                cost++;
            }
        }
    }
    cost += nd;
    return nd <= 2 && cost <= 3 ? cost : UINT_MAX;
}

static void tcg_out_perm_vec(TCGContext *s, unsigned vece, TCGReg a0,
                             TCGReg a1, TCGReg a2, uint32_t pattern)
{
    const PermTable *t;
    unsigned es = 1 << vece, ne = 16 >> vece;
    unsigned best = UINT_MAX, half_cost[2];
    uint8_t want[16];
    TCGReg reg[2] = { a1, a2 };
    bool from[2] = { false, false };
    int half[2] = { -1, -1 };
    int ins_sz = -1, ins_bx = 0;
    bool ins_tmp = false;

    for (unsigned e = 0; e < ne; e++) {
        unsigned idx = (pattern >> (4 * e)) & 15;

        tcg_debug_assert(idx < 2 * ne);
        for (unsigned b = 0; b < es; b++) {
            want[e * es + b] = idx * es + b;
        }
    }
    /* The same register as both inputs: one source. */
    if (a1 == a2) {
        for (int i = 0; i < 16; i++) {
            want[i] &= 15;
        }
    }
    for (int i = 0; i < 16; i++) {
        from[want[i] >= 16] = true;
    }

    /* An input as it is. */
    for (int x = 0; x < 2; x++) {
        bool same = true;

        for (int i = 0; i < 16; i++) {
            same &= want[i] == 16 * x + i;
        }
        if (same) {
            if (reg[x] != a0) {
                tcg_out_mov(s, TCG_TYPE_V128, a0, reg[x]);
            }
            return;
        }
    }

    /* One instruction: the first in list order that gives the result. */
    t = &perm_tables[a1 != a2];
    for (unsigned j = t->first[want[0]]; j < t->first[want[0] + 1]; j++) {
        const PermCand *c = &t->cand[t->idx[j]];

        if (perm_match(c, want, 16)) {
            c->emit(s, c, a0, reg);
            return;
        }
    }

    /*
     * Two halves.  For each, the cheapest register that has it in its low
     * 64 bits: an input (half[h] = -2 - x, free) or a candidate (1), the
     * last in list order that has it.  If the high half is an input that
     * a0 is, and the low half is computed into a0, the high half is copied
     * first.
     */
    for (int h = 0; h < 2; h++) {
        half_cost[h] = UINT_MAX;
        for (int x = 0; x < 2; x++) {
            bool same = true;

            for (int i = 0; i < 8; i++) {
                same &= want[8 * h + i] == 16 * x + i;
            }
            if (same) {
                half_cost[h] = 0;
                half[h] = -2 - x;
            }
        }
        if (half_cost[h]) {
            unsigned v = want[8 * h];

            for (unsigned j = t->first[v + 1]; j-- > t->first[v]; ) {
                if (perm_match(&t->cand[t->idx[j]], want + 8 * h, 8)) {
                    half_cost[h] = 1;
                    half[h] = t->idx[j];
                    break;
                }
            }
        }
    }
    if (half_cost[0] != UINT_MAX && half_cost[1] != UINT_MAX) {
        best = half_cost[0] + half_cost[1] + 1;
        if (half[1] < 0 && reg[-2 - half[1]] == a0 && half[0] >= 0) {
            best++;
        }
    }

    /* INS into a copy of an input, at the widest element size that fits. */
    for (int sz = 3; sz >= 0; sz--) {
        for (int x = 0; x < 2; x++) {
            bool tmp;
            unsigned c = perm_ins_cost(want, sz, x, a0, reg, &tmp);

            if (c < best) {
                best = c;
                ins_sz = sz;
                ins_bx = x;
                ins_tmp = tmp;
            }
        }
    }

    if (best <= 3 && ins_sz >= 0) {
        unsigned w = 1 << ins_sz;
        TCGReg src[2] = { a1, a2 };

        if (ins_tmp) {
            tcg_out_mov(s, TCG_TYPE_V128, TCG_VEC_TMP0, a0);
            for (int x = 0; x < 2; x++) {
                if (src[x] == a0) {
                    src[x] = TCG_VEC_TMP0;
                }
            }
        }
        if (reg[ins_bx] != a0) {
            tcg_out_mov(s, TCG_TYPE_V128, a0, src[ins_bx]);
        }
        for (unsigned e = 0; e < 16 / w; e++) {
            unsigned f = want[e * w];

            if (f != 16 * ins_bx + e * w) {
                tcg_out_insn(s, simd_copy, INSE, 0, a0, src[f >= 16],
                             (e << (ins_sz + 1)) | (1 << ins_sz),
                             (f % 16 / w) << ins_sz);
            }
        }
        return;
    }
    if (best <= 3) {
        /* The high half first, into the scratch register if computed. */
        TCGReg rl, rh;

        if (half[1] >= 0) {
            t->cand[half[1]].emit(s, &t->cand[half[1]], TCG_VEC_TMP0, reg);
            rh = TCG_VEC_TMP0;
        } else {
            rh = reg[-2 - half[1]];
            if (rh == a0 && half[0] >= 0) {
                tcg_out_mov(s, TCG_TYPE_V128, TCG_VEC_TMP0, rh);
                rh = TCG_VEC_TMP0;
            }
        }
        if (half[0] >= 0) {
            t->cand[half[0]].emit(s, &t->cand[half[0]], a0, reg);
            rl = a0;
        } else {
            rl = reg[-2 - half[0]];
        }
        tcg_out_insn(s, qrrr_e, ZIP1, 1, MO_64, a0, rl, rh);
        return;
    }

    /* TBL, one input; TBL then TBX, two (the input a0 overwrites first). */
    if (!(from[0] && from[1])) {
        uint8_t idx[16];

        for (int i = 0; i < 16; i++) {
            idx[i] = want[i] & 15;
        }
        perm_load_index(s, idx);
        tcg_out_insn(s, qrrr_e, TBL, 1, 0, a0, from[0] ? a1 : a2,
                     TCG_VEC_TMP0);
    } else {
        int first = a0 == a2 ? 1 : 0;

        for (int pass = 0; pass < 2; pass++) {
            int x = pass ? !first : first;
            uint8_t idx[16];

            for (int i = 0; i < 16; i++) {
                idx[i] = (want[i] >= 16) == x ? want[i] & 15 : 0xff;
            }
            perm_load_index(s, idx);
            if (pass) {
                tcg_out_insn(s, qrrr_e, TBX, 1, 0, a0, reg[x], TCG_VEC_TMP0);
            } else {
                tcg_out_insn(s, qrrr_e, TBL, 1, 0, a0, reg[x], TCG_VEC_TMP0);
            }
        }
    }
}


/* The old implementation, kept for the check below. */
typedef struct PermCandOld {
    void (*emit)(TCGContext *s, const struct PermCandOld *c, TCGReg rd);
    AArch64Insn insn;
    unsigned size;              /* log2 of the element size in bytes */
    TCGReg n, m;
    unsigned imm;
    uint8_t bytes[16];          /* result, as indices into a1:a2 */
} PermCandOld;

static void perm_old_emit_rrr(TCGContext *s, const PermCandOld *c, TCGReg rd)
{
    tcg_out_insn_qrrr_e(s, c->insn, 1, c->size, rd, c->n, c->m);
}

static void perm_old_emit_ext(TCGContext *s, const PermCandOld *c, TCGReg rd)
{
    tcg_out32(s, Iqrrr_e_EXT | 1 << 30 | (c->m & 0x1f) << 16 | c->imm << 11
              | (c->n & 0x1f) << 5 | (rd & 0x1f));
}

static void perm_old_emit_rr(TCGContext *s, const PermCandOld *c, TCGReg rd)
{
    tcg_out_insn_qrr_e(s, c->insn, 1, c->size, rd, c->n);
}

static void perm_old_emit_dup(TCGContext *s, const PermCandOld *c, TCGReg rd)
{
    tcg_out_insn(s, simd_copy, DUP, 1, rd, c->n,
                 (c->imm << (c->size + 1)) | (1 << c->size), 0);
}

/* The element an instruction takes for element e, from n (0..ne-1) or m. */
static unsigned perm_old_rrr_src(AArch64Insn insn, unsigned ne, unsigned e)
{
    unsigned h = ne / 2;

    switch (insn) {
    case Iqrrr_e_ZIP1:
        return (e & 1 ? ne : 0) + e / 2;
    case Iqrrr_e_ZIP2:
        return (e & 1 ? ne : 0) + h + e / 2;
    case Iqrrr_e_UZP1:
        return e < h ? 2 * e : ne + 2 * (e - h);
    case Iqrrr_e_UZP2:
        return e < h ? 2 * e + 1 : ne + 2 * (e - h) + 1;
    case Iqrrr_e_TRN1:
        return e & 1 ? ne + e - 1 : e;
    case Iqrrr_e_TRN2:
        return e & 1 ? ne + e : e + 1;
    default:
        g_assert_not_reached();
    }
}

/*
 * Record candidate c, whose result bytes are given in terms of its own
 * operands (0-15 for n, 16-31 for m), in a1:a2 terms.
 */
static void perm_old_add(PermCandOld *list, unsigned *count, PermCandOld c,
                     const uint8_t *opbytes, unsigned nx, unsigned mx)
{
    for (int i = 0; i < 16; i++) {
        c.bytes[i] = opbytes[i] < 16 ? nx + opbytes[i]
                                     : mx + opbytes[i] - 16;
    }
    list[(*count)++] = c;
}

static unsigned perm_old_list(PermCandOld *list, TCGReg a1, TCGReg a2)
{
    static const AArch64Insn rrr[] = {
        Iqrrr_e_ZIP1, Iqrrr_e_ZIP2, Iqrrr_e_UZP1,
        Iqrrr_e_UZP2, Iqrrr_e_TRN1, Iqrrr_e_TRN2,
    };
    static const AArch64Insn rev[] = {
        Iqrr_e_REV64, Iqrr_e_REV32, Iqrr_e_REV16,
    };
    TCGReg reg[2] = { a1, a2 };
    int nsrc = a1 == a2 ? 1 : 2;
    unsigned count = 0;
    uint8_t b[16];

    for (int x = 0; x < nsrc; x++) {
        for (unsigned sz = 0; sz < 4; sz++) {
            unsigned w = 1 << sz;

            for (unsigned j = 0; j < 16 / w; j++) {
                for (int i = 0; i < 16; i++) {
                    b[i] = j * w + i % w;
                }
                perm_old_add(list, &count, (PermCandOld){
                    .emit = perm_old_emit_dup, .size = sz, .n = reg[x], .imm = j,
                }, b, 16 * x, 16 * x);
            }
        }
        for (int k = 0; k < ARRAY_SIZE(rev); k++) {
            unsigned span = 8 >> k;     /* container: 8, 4, 2 bytes */

            for (unsigned sz = 0; (1u << sz) < span; sz++) {
                unsigned w = 1 << sz;

                for (int i = 0; i < 16; i++) {
                    unsigned base = i / span * span, off = i % span;
                    b[i] = base + (span - w - off / w * w) + off % w;
                }
                perm_old_add(list, &count, (PermCandOld){
                    .emit = perm_old_emit_rr, .insn = rev[k], .size = sz,
                    .n = reg[x],
                }, b, 16 * x, 16 * x);
            }
        }
        for (int y = 0; y < nsrc; y++) {
            for (unsigned sz = 0; sz < 4; sz++) {
                unsigned w = 1 << sz, ne = 16 / w;

                for (int k = 0; k < ARRAY_SIZE(rrr); k++) {
                    for (unsigned e = 0; e < ne; e++) {
                        unsigned src = perm_old_rrr_src(rrr[k], ne, e);

                        for (unsigned i = 0; i < w; i++) {
                            b[e * w + i] = src * w + i;
                        }
                    }
                    perm_old_add(list, &count, (PermCandOld){
                        .emit = perm_old_emit_rrr, .insn = rrr[k], .size = sz,
                        .n = reg[x], .m = reg[y],
                    }, b, 16 * x, 16 * y);
                }
            }
            for (unsigned k = 1; k < 16; k++) {
                for (int i = 0; i < 16; i++) {
                    b[i] = i + k;
                }
                perm_old_add(list, &count, (PermCandOld){
                    .emit = perm_old_emit_ext, .n = reg[x], .m = reg[y], .imm = k,
                }, b, 16 * x, 16 * y);
            }
        }
    }
    return count;
}

/* Load the 16-byte constant idx into TCG_VEC_TMP0. */
static void perm_old_load_index(TCGContext *s, const uint8_t *idx)
{
    uint64_t lo, hi;

    memcpy(&lo, idx, 8);
    memcpy(&hi, idx + 8, 8);
    new_pool_l2(s, R_AARCH64_CONDBR19, s->code_ptr, 0, lo, hi);
    tcg_out_insn(s, ldlit, LDR_v128, 0, TCG_VEC_TMP0);
}

/*
 * A copy of input bx with the elements (of 1 << sz bytes) that differ
 * inserted: the number of instructions, or UINT_MAX if more than three.
 */
static unsigned perm_old_ins_cost(const uint8_t *want, unsigned sz, int bx,
                              TCGReg a0, const TCGReg *reg, bool *tmp)
{
    unsigned w = 1 << sz, cost = reg[bx] != a0, nd = 0;

    *tmp = false;
    for (unsigned e = 0; e < 16 / w; e++) {
        unsigned first = want[e * w];

        for (unsigned i = 0; i < w; i++) {
            if (want[e * w + i] != first + i
                || (sz && first % w)) {
                return UINT_MAX;
            }
        }
        if (first != 16 * bx + e * w) {
            nd++;
            /* A source a0 overwrites is read from a copy. */
            if (reg[first >= 16] == a0 && !*tmp) {
                *tmp = true;
                cost++;
            }
        }
    }
    cost += nd;
    return nd <= 2 && cost <= 3 ? cost : UINT_MAX;
}

static void tcg_out_perm_vec_old(TCGContext *s, unsigned vece, TCGReg a0,
                             TCGReg a1, TCGReg a2, uint32_t pattern)
{
    PermCandOld list[320];
    unsigned es = 1 << vece, ne = 16 >> vece, count;
    unsigned best = UINT_MAX, half_cost[2];
    uint8_t want[16];
    TCGReg reg[2] = { a1, a2 };
    bool from[2] = { false, false };
    int half[2] = { -1, -1 };
    int ins_sz = -1, ins_bx = 0;
    bool ins_tmp = false;

    for (unsigned e = 0; e < ne; e++) {
        unsigned idx = (pattern >> (4 * e)) & 15;

        tcg_debug_assert(idx < 2 * ne);
        for (unsigned b = 0; b < es; b++) {
            want[e * es + b] = idx * es + b;
        }
    }
    /* The same register as both inputs: one source. */
    if (a1 == a2) {
        for (int i = 0; i < 16; i++) {
            want[i] &= 15;
        }
    }
    for (int i = 0; i < 16; i++) {
        from[want[i] >= 16] = true;
    }

    /* An input as it is. */
    for (int x = 0; x < 2; x++) {
        bool same = true;

        for (int i = 0; i < 16; i++) {
            same &= want[i] == 16 * x + i;
        }
        if (same) {
            if (reg[x] != a0) {
                tcg_out_mov(s, TCG_TYPE_V128, a0, reg[x]);
            }
            return;
        }
    }

    /* One instruction. */
    count = perm_old_list(list, a1, a2);
    tcg_debug_assert(count <= ARRAY_SIZE(list));
    for (unsigned k = 0; k < count; k++) {
        if (!memcmp(list[k].bytes, want, 16)) {
            list[k].emit(s, &list[k], a0);
            return;
        }
    }

    /*
     * Two halves.  For each, the cheapest register that has it in its low
     * 64 bits: an input (half[h] = -2 - x, free) or a candidate (1).  If
     * the high half is an input that a0 is, and the low half is computed
     * into a0, the high half is copied first.
     */
    for (int h = 0; h < 2; h++) {
        half_cost[h] = UINT_MAX;
        for (int x = 0; x < 2; x++) {
            bool same = true;

            for (int i = 0; i < 8; i++) {
                same &= want[8 * h + i] == 16 * x + i;
            }
            if (same) {
                half_cost[h] = 0;
                half[h] = -2 - x;
            }
        }
        for (unsigned k = 0; k < count && half_cost[h]; k++) {
            if (!memcmp(list[k].bytes, want + 8 * h, 8)) {
                half_cost[h] = 1;
                half[h] = k;
            }
        }
    }
    if (half_cost[0] != UINT_MAX && half_cost[1] != UINT_MAX) {
        best = half_cost[0] + half_cost[1] + 1;
        if (half[1] < 0 && reg[-2 - half[1]] == a0 && half[0] >= 0) {
            best++;
        }
    }

    /* INS into a copy of an input, at the widest element size that fits. */
    for (int sz = 3; sz >= 0; sz--) {
        for (int x = 0; x < 2; x++) {
            bool tmp;
            unsigned c = perm_old_ins_cost(want, sz, x, a0, reg, &tmp);

            if (c < best) {
                best = c;
                ins_sz = sz;
                ins_bx = x;
                ins_tmp = tmp;
            }
        }
    }

    if (best <= 3 && ins_sz >= 0) {
        unsigned w = 1 << ins_sz;
        TCGReg src[2] = { a1, a2 };

        if (ins_tmp) {
            tcg_out_mov(s, TCG_TYPE_V128, TCG_VEC_TMP0, a0);
            for (int x = 0; x < 2; x++) {
                if (src[x] == a0) {
                    src[x] = TCG_VEC_TMP0;
                }
            }
        }
        if (reg[ins_bx] != a0) {
            tcg_out_mov(s, TCG_TYPE_V128, a0, src[ins_bx]);
        }
        for (unsigned e = 0; e < 16 / w; e++) {
            unsigned f = want[e * w];

            if (f != 16 * ins_bx + e * w) {
                tcg_out_insn(s, simd_copy, INSE, 0, a0, src[f >= 16],
                             (e << (ins_sz + 1)) | (1 << ins_sz),
                             (f % 16 / w) << ins_sz);
            }
        }
        return;
    }
    if (best <= 3) {
        /* The high half first, into the scratch register if computed. */
        TCGReg rl, rh;

        if (half[1] >= 0) {
            list[half[1]].emit(s, &list[half[1]], TCG_VEC_TMP0);
            rh = TCG_VEC_TMP0;
        } else {
            rh = reg[-2 - half[1]];
            if (rh == a0 && half[0] >= 0) {
                tcg_out_mov(s, TCG_TYPE_V128, TCG_VEC_TMP0, rh);
                rh = TCG_VEC_TMP0;
            }
        }
        if (half[0] >= 0) {
            list[half[0]].emit(s, &list[half[0]], a0);
            rl = a0;
        } else {
            rl = reg[-2 - half[0]];
        }
        tcg_out_insn(s, qrrr_e, ZIP1, 1, MO_64, a0, rl, rh);
        return;
    }

    /* TBL, one input; TBL then TBX, two (the input a0 overwrites first). */
    if (!(from[0] && from[1])) {
        uint8_t idx[16];

        for (int i = 0; i < 16; i++) {
            idx[i] = want[i] & 15;
        }
        perm_old_load_index(s, idx);
        tcg_out_insn(s, qrrr_e, TBL, 1, 0, a0, from[0] ? a1 : a2,
                     TCG_VEC_TMP0);
    } else {
        int first = a0 == a2 ? 1 : 0;

        for (int pass = 0; pass < 2; pass++) {
            int x = pass ? !first : first;
            uint8_t idx[16];

            for (int i = 0; i < 16; i++) {
                idx[i] = (want[i] >= 16) == x ? want[i] & 15 : 0xff;
            }
            perm_old_load_index(s, idx);
            if (pass) {
                tcg_out_insn(s, qrrr_e, TBX, 1, 0, a0, reg[x], TCG_VEC_TMP0);
            } else {
                tcg_out_insn(s, qrrr_e, TBL, 1, 0, a0, reg[x], TCG_VEC_TMP0);
            }
        }
    }
}


/*
 * Check: the old and the new tcg_out_perm_vec emit the same code and pool
 * entries for every pattern, register assignment and alias case.
 * XTCG_PERMCHK=1 runs it at the first translation, then exits.
 */
typedef struct PermEmit {
    uint32_t insn[64];
    unsigned n;
    struct {
        ptrdiff_t at;
        intptr_t addend;
        int rtype;
        unsigned nlong;
        tcg_target_ulong data[2];
    } pool[4];
    unsigned npool;
} PermEmit;

static void perm_capture(TCGContext *s, PermEmit *e, bool old, unsigned vece,
                         TCGReg a0, TCGReg a1, TCGReg a2, uint32_t pattern)
{
    static uint32_t buf[64];
    tcg_insn_unit *save_ptr = s->code_ptr;
    TCGLabelPoolData *save_pool = s->pool_labels;

    memset(buf, 0, sizeof(buf));
    s->code_ptr = (tcg_insn_unit *)buf;
    s->pool_labels = NULL;
    if (old) {
        tcg_out_perm_vec_old(s, vece, a0, a1, a2, pattern);
    } else {
        tcg_out_perm_vec(s, vece, a0, a1, a2, pattern);
    }
    e->n = (uint32_t *)s->code_ptr - buf;
    g_assert(e->n <= 64);
    memcpy(e->insn, buf, e->n * 4);
    e->npool = 0;
    for (TCGLabelPoolData *p = s->pool_labels; p; p = p->next) {
        unsigned k = e->npool++;

        g_assert(k < 4 && p->nlong <= 2);
        e->pool[k].at = (uint32_t *)p->label - buf;
        e->pool[k].addend = p->addend;
        e->pool[k].rtype = p->rtype;
        e->pool[k].nlong = p->nlong;
        memset(e->pool[k].data, 0, sizeof(e->pool[k].data));
        memcpy(e->pool[k].data, p->data, p->nlong * sizeof(p->data[0]));
    }
    s->code_ptr = save_ptr;
    s->pool_labels = save_pool;
}

static uint64_t perm_checked, perm_failed;

static void perm_check1(TCGContext *s, unsigned vece, TCGReg a0, TCGReg a1,
                        TCGReg a2, uint32_t pattern)
{
    PermEmit eo, en;

    perm_capture(s, &eo, true, vece, a0, a1, a2, pattern);
    perm_capture(s, &en, false, vece, a0, a1, a2, pattern);
    perm_checked++;
    if (eo.n != en.n || memcmp(eo.insn, en.insn, eo.n * 4)
        || eo.npool != en.npool
        || memcmp(eo.pool, en.pool, sizeof(eo.pool[0]) * eo.npool)) {
        if (perm_failed++ < 20) {
            fprintf(stderr, "PERMCHK differ: vece %u a0 %d a1 %d a2 %d "
                    "pattern %#x: %u/%u insns, %u/%u pool\n", vece, a0, a1,
                    a2, pattern, eo.n, en.n, eo.npool, en.npool);
        }
    }
}

/* Every alias case of the register triple (r0, r1, r2), all distinct. */
static void perm_check_regs(TCGContext *s, unsigned vece, uint32_t pattern,
                            TCGReg r0, TCGReg r1, TCGReg r2)
{
    perm_check1(s, vece, r0, r1, r2, pattern);
    perm_check1(s, vece, r0, r1, r1, pattern);
    perm_check1(s, vece, r1, r1, r2, pattern);
    perm_check1(s, vece, r2, r1, r2, pattern);
    perm_check1(s, vece, r1, r1, r1, pattern);
}

static void perm_check_pattern(TCGContext *s, unsigned vece, uint32_t pattern)
{
    static const TCGReg sets[][3] = {
        { TCG_REG_V0, TCG_REG_V1, TCG_REG_V2 },
        { TCG_REG_V17, TCG_REG_V3, TCG_REG_V30 },
        { TCG_REG_V30, TCG_REG_V29, TCG_REG_V16 },
    };

    for (int k = 0; k < ARRAY_SIZE(sets); k++) {
        perm_check_regs(s, vece, pattern, sets[k][0], sets[k][1], sets[k][2]);
    }
}

/* The e16 pattern whose bytes are b (pairs 2k, 2k + 1), if there is one. */
static bool perm_e16_of(const uint8_t *b, uint32_t *pattern)
{
    uint32_t p = 0;

    for (int e = 0; e < 8; e++) {
        if (b[2 * e] % 2 || b[2 * e + 1] != b[2 * e] + 1) {
            return false;
        }
        p |= (uint32_t)(b[2 * e] / 2) << (4 * e);
    }
    *pattern = p;
    return true;
}

/* As perm_e16_of, for e32 and e64 (elements of 1 << vece bytes). */
static bool perm_pat_of(const uint8_t *b, unsigned vece, uint32_t *pattern)
{
    unsigned es = 1 << vece, ne = 16 >> vece;
    uint32_t p = 0;

    for (unsigned e = 0; e < ne; e++) {
        if (b[e * es] % es) {
            return false;
        }
        for (unsigned i = 1; i < es; i++) {
            if (b[e * es + i] != b[e * es] + i) {
                return false;
            }
        }
        p |= (uint32_t)(b[e * es] / es) << (4 * e);
    }
    *pattern = p;
    return true;
}

static void perm_check_tables(void)
{
    for (int nsrc = 1; nsrc <= 2; nsrc++) {
        TCGReg a1 = TCG_REG_V5, a2 = nsrc == 2 ? TCG_REG_V9 : TCG_REG_V5;
        TCGReg reg[2] = { a1, a2 };
        PermCandOld list[320];
        const PermTable *t = &perm_tables[nsrc - 1];
        unsigned count = perm_old_list(list, a1, a2);

        g_assert(count == t->count);
        for (unsigned k = 0; k < count; k++) {
            const PermCand *c = &t->cand[k];
            const PermCandOld *o = &list[k];
            bool same_emit =
                (o->emit == perm_old_emit_rrr && c->emit == perm_emit_rrr) ||
                (o->emit == perm_old_emit_ext && c->emit == perm_emit_ext) ||
                (o->emit == perm_old_emit_rr && c->emit == perm_emit_rr) ||
                (o->emit == perm_old_emit_dup && c->emit == perm_emit_dup);

            g_assert(same_emit);
            g_assert(o->insn == c->insn && o->size == c->size
                     && o->imm == c->imm);
            g_assert(o->n == reg[c->n]);
            g_assert(c->emit == perm_emit_rr || c->emit == perm_emit_dup
                     || o->m == reg[c->m]);
            g_assert(!memcmp(o->bytes, c->bytes, 16));
        }
        fprintf(stderr, "PERMCHK tables: %d source(s), %u candidates same\n",
                nsrc, count);
    }
}

static void perm_selfcheck(TCGContext *s)
{
    static bool done;
    const PermTable *t2 = &perm_tables[1];
    uint64_t rnd = 0x9e3779b97f4a7c15ull;
    uint8_t halves[PERM_MAX_CANDS + 4][8];
    unsigned nh = 0;

    if (done || !getenv("XTCG_PERMCHK")) {
        return;
    }
    done = true;
    perm_check_tables();

    /* Every e64 and e32 pattern. */
    for (uint32_t p = 0; p < 16; p++) {
        perm_check_pattern(s, MO_64, p);
    }
    for (uint32_t p = 0; p < 4096; p++) {
        perm_check_pattern(s, MO_32, p);
    }
    fprintf(stderr, "PERMCHK e64, e32: %" PRIu64 " checked, %" PRIu64
            " differ\n", perm_checked, perm_failed);

    /*
     * Patterns built from the candidates: each candidate's whole result,
     * and each pair of 64-bit halves from the candidates' low halves and
     * the inputs' halves, at every element size they are valid for.
     */
    for (unsigned k = 0; k < t2->count; k++) {
        memcpy(halves[nh++], t2->cand[k].bytes, 8);
        for (unsigned vece = MO_16; vece <= MO_64; vece++) {
            uint32_t p;

            if (vece == MO_16 ? perm_e16_of(t2->cand[k].bytes, &p)
                              : perm_pat_of(t2->cand[k].bytes, vece, &p)) {
                perm_check_pattern(s, vece, p);
            }
        }
    }
    for (int x = 0; x < 2; x++) {
        for (int h = 0; h < 2; h++) {
            for (int i = 0; i < 8; i++) {
                halves[nh][i] = 16 * x + 8 * h + i;
            }
            nh++;
        }
    }
    for (unsigned i = 0; i < nh; i++) {
        for (unsigned j = 0; j < nh; j++) {
            uint8_t b[16];

            memcpy(b, halves[i], 8);
            memcpy(b + 8, halves[j], 8);
            for (unsigned vece = MO_16; vece <= MO_64; vece++) {
                uint32_t p;

                if (vece == MO_16 ? perm_e16_of(b, &p)
                                  : perm_pat_of(b, vece, &p)) {
                    perm_check_pattern(s, vece, p);
                }
            }
        }
    }
    fprintf(stderr, "PERMCHK candidate-built: %" PRIu64 " checked, %" PRIu64
            " differ\n", perm_checked, perm_failed);

    /* Random e16 patterns. */
    for (int k = 0; k < 1000000; k++) {
        rnd ^= rnd << 13;
        rnd ^= rnd >> 7;
        rnd ^= rnd << 17;
        perm_check_regs(s, MO_16, (uint32_t)rnd, TCG_REG_V0, TCG_REG_V1,
                        TCG_REG_V2);
    }
    fprintf(stderr, "PERMCHK done: %" PRIu64 " checked, %" PRIu64
            " differ\n", perm_checked, perm_failed);
    exit(perm_failed ? 1 : 0);
}

/*
 * narrow_vec: the low half of the result from a, then the high half from
 * b (the "2" forms keep the low half).  If rd is b, the first write would
 * destroy it: build the result in TCG_VEC_TMP0.
 */
static void tcg_out_narrow_vec(TCGContext *s, unsigned vece, TCGReg rd,
                               TCGReg a, TCGReg b, unsigned k)
{
    static const AArch64Insn xtn[4] = {
        [TCG_NARROW_TRUNC] = Iqrr_e_XTN,
        [TCG_NARROW_SAT_S] = Iqrr_e_SQXTN,
        [TCG_NARROW_SAT_SU] = Iqrr_e_SQXTUN,
        [TCG_NARROW_SAT_U] = Iqrr_e_UQXTN,
    };
    static const AArch64Insn shrn[4][2] = {
        [TCG_NARROW_TRUNC] = { Isimd_shift_imm_SHRN, Isimd_shift_imm_RSHRN },
        [TCG_NARROW_SAT_S] = { Isimd_shift_imm_SQSHRN,
                               Isimd_shift_imm_SQRSHRN },
        [TCG_NARROW_SAT_SU] = { Isimd_shift_imm_SQSHRUN,
                                Isimd_shift_imm_SQRSHRUN },
        [TCG_NARROW_SAT_U] = { Isimd_shift_imm_UQSHRN,
                               Isimd_shift_imm_UQRSHRN },
    };
    unsigned shift = k & 0xff, kind = (k >> 8) & 15, round = (k >> 12) & 1;
    TCGReg d = rd == b ? TCG_VEC_TMP0 : rd;

    for (int q = 0; q < 2; q++) {
        TCGReg n = q ? b : a;

        if (shift) {
            /* immh:immb = 2 * esize - shift, esize the narrow size */
            tcg_out_insn_simd_shift_imm(s, shrn[kind][round], q, d, n,
                                        (16 << vece) - shift);
        } else {
            tcg_out_insn_qrr_e(s, xtn[kind], q, vece, d, n);
        }
    }
    if (d != rd) {
        tcg_out_mov(s, TCG_TYPE_V128, rd, d);
    }
}

static void tcg_out_vec_op(TCGContext *s, TCGOpcode opc,
                           unsigned vecl, unsigned vece,
                           const TCGArg args[TCG_MAX_OP_ARGS],
                           const int const_args[TCG_MAX_OP_ARGS])
{
    static const AArch64Insn cmp_vec_insn[16] = {
        [TCG_COND_EQ] = Iqrrr_e_CMEQ,
        [TCG_COND_GT] = Iqrrr_e_CMGT,
        [TCG_COND_GE] = Iqrrr_e_CMGE,
        [TCG_COND_GTU] = Iqrrr_e_CMHI,
        [TCG_COND_GEU] = Iqrrr_e_CMHS,
    };
    static const AArch64Insn cmp_scalar_insn[16] = {
        [TCG_COND_EQ] = Irrr_e_CMEQ,
        [TCG_COND_GT] = Irrr_e_CMGT,
        [TCG_COND_GE] = Irrr_e_CMGE,
        [TCG_COND_GTU] = Irrr_e_CMHI,
        [TCG_COND_GEU] = Irrr_e_CMHS,
    };
    static const AArch64Insn cmp0_vec_insn[16] = {
        [TCG_COND_EQ] = Iqrr_e_CMEQ0,
        [TCG_COND_GT] = Iqrr_e_CMGT0,
        [TCG_COND_GE] = Iqrr_e_CMGE0,
        [TCG_COND_LT] = Iqrr_e_CMLT0,
        [TCG_COND_LE] = Iqrr_e_CMLE0,
    };
    static const AArch64Insn cmp0_scalar_insn[16] = {
        [TCG_COND_EQ] = Isimd_rr_CMEQ0,
        [TCG_COND_GT] = Isimd_rr_CMGT0,
        [TCG_COND_GE] = Isimd_rr_CMGE0,
        [TCG_COND_LT] = Isimd_rr_CMLT0,
        [TCG_COND_LE] = Isimd_rr_CMLE0,
    };

    TCGType type = vecl + TCG_TYPE_V64;
    unsigned is_q = vecl;
    bool is_scalar = !is_q && vece == MO_64;
    unsigned fsz = vece == MO_64;
    TCGArg a0, a1, a2, a3;
    int cmode, imm8;

    a0 = args[0];
    a1 = args[1];
    a2 = args[2];

    switch (opc) {
    case INDEX_op_ld_vec:
        tcg_out_ld(s, type, a0, a1, a2);
        break;
    case INDEX_op_st_vec:
        tcg_out_st(s, type, a0, a1, a2);
        break;
    case INDEX_op_dupm_vec:
        tcg_out_dupm_vec(s, type, vece, a0, a1, a2);
        break;
    case INDEX_op_tbl_vec:
        tcg_out_insn(s, qrrr_e, TBL, 1, 0, a0, a1, a2);
        break;
    case INDEX_op_zip_vec:
        tcg_out_insn_qrrr_e(s, args[3] ? Iqrrr_e_ZIP2 : Iqrrr_e_ZIP1, 1,
                            vece, a0, a1, a2);
        break;
    case INDEX_op_ext_vec:
        tcg_out32(s, Iqrrr_e_EXT | 1 << 30 | (a2 & 0x1f) << 16
                  | (args[3] & 15) << 11 | (a1 & 0x1f) << 5 | (a0 & 0x1f));
        break;
    case INDEX_op_mulw_vec:
        /* SMULL/UMULL{,2}: Q selects the high halves. */
        tcg_out_insn_qrrr_e(s, args[3] & 1 ? Iqrrr_e_SMULL : Iqrrr_e_UMULL,
                            args[3] >> 1, vece, a0, a1, a2);
        break;
    case INDEX_op_addp_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_ADDP, 1, vece, a0, a1, a2);
        break;
    case INDEX_op_sdot4_vec:
        /* The accumulator is both the first input and the output. */
        tcg_out_insn_qrrr_e(s, Iqrrr_e_SDOT, 1, MO_32, a0, a2, args[3]);
        break;
    case INDEX_op_udot4_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_UDOT, 1, MO_32, a0, a2, args[3]);
        break;
    case INDEX_op_usdot4_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_USDOT, 1, MO_32, a0, a2, args[3]);
        break;
    case INDEX_op_sha1c_vec:
        /* The state is both the first input and the output. */
        tcg_out_insn_qrrr_e(s, Iqrrr_e_SHA1C, 0, 0, a0, a2, args[3]);
        break;
    case INDEX_op_sha1p_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_SHA1P, 0, 0, a0, a2, args[3]);
        break;
    case INDEX_op_sha1m_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_SHA1M, 0, 0, a0, a2, args[3]);
        break;
    case INDEX_op_sha1h_vec:
        /* A scalar result: the upper elements are zeroed. */
        tcg_out_insn_qrr_e(s, Iqrr_e_SHA1H, 0, 0, a0, a1);
        break;
    case INDEX_op_sha1su1_vec:
        /* The words are both the first input and the output. */
        tcg_out_insn_qrr_e(s, Iqrr_e_SHA1SU1, 0, 0, a0, a2);
        break;
    case INDEX_op_aese_vec:
        /* The state is both the first input and the output. */
        tcg_out_insn_qrr_e(s, Iqrr_e_AESE, 0, 0, a0, a2);
        break;
    case INDEX_op_aesd_vec:
        tcg_out_insn_qrr_e(s, Iqrr_e_AESD, 0, 0, a0, a2);
        break;
    case INDEX_op_aesmc_vec:
        tcg_out_insn_qrr_e(s, Iqrr_e_AESMC, 0, 0, a0, a1);
        break;
    case INDEX_op_aesimc_vec:
        tcg_out_insn_qrr_e(s, Iqrr_e_AESIMC, 0, 0, a0, a1);
        break;
    case INDEX_op_sha256h_vec:
        /* The state is both the first input and the output. */
        tcg_out_insn_qrrr_e(s, Iqrrr_e_SHA256H, 0, 0, a0, a2, args[3]);
        break;
    case INDEX_op_sha256h2_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_SHA256H2, 0, 0, a0, a2, args[3]);
        break;
    case INDEX_op_sha256su0_vec:
        tcg_out_insn_qrr_e(s, Iqrr_e_SHA256SU0, 0, 0, a0, a2);
        break;
    case INDEX_op_sha256su1_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_SHA256SU1, 0, 0, a0, a2, args[3]);
        break;
    case INDEX_op_clmul64_vec:
        /*
         * PMULL multiplies the low elements, PMULL2 the high ones; for a
         * high element with a low one, copy the high one down first.
         */
        switch (args[3]) {
        case 0:
            tcg_out_insn_qrrr_e(s, Iqrrr_e_PMULL, 0, MO_64, a0, a1, a2);
            break;
        case 3:
            tcg_out_insn_qrrr_e(s, Iqrrr_e_PMULL, 1, MO_64, a0, a1, a2);
            break;
        case 1:
            tcg_out_insn(s, simd_copy, DUP, 1, TCG_VEC_TMP0, a1,
                         (1 << 4) | (1 << 3), 0);
            tcg_out_insn_qrrr_e(s, Iqrrr_e_PMULL, 0, MO_64, a0,
                                TCG_VEC_TMP0, a2);
            break;
        default:
            tcg_out_insn(s, simd_copy, DUP, 1, TCG_VEC_TMP0, a2,
                         (1 << 4) | (1 << 3), 0);
            tcg_out_insn_qrrr_e(s, Iqrrr_e_PMULL, 0, MO_64, a0, a1,
                                TCG_VEC_TMP0);
            break;
        }
        break;
    case INDEX_op_narrow_vec:
        tcg_out_narrow_vec(s, vece, a0, a1, a2, args[3]);
        break;
    case INDEX_op_abd_vec:
        tcg_out_insn_qrrr_e(s, args[3] ? Iqrrr_e_SABD : Iqrrr_e_UABD, 1,
                            vece, a0, a1, a2);
        break;
    case INDEX_op_addlp_vec:
        tcg_out_insn_qrr_e(s, a2 ? Iqrr_e_SADDLP : Iqrr_e_UADDLP, 1,
                           vece, a0, a1);
        break;
    case INDEX_op_avgr_vec:
        tcg_out_insn_qrrr_e(s, Iqrrr_e_URHADD, 1, vece, a0, a1, a2);
        break;
    case INDEX_op_widen_vec:
        /* SXTL/UXTL{,2}: SSHLL/USHLL by 0; Q selects the high half. */
        tcg_out_insn_simd_shift_imm(s, a2 & 1 ? Isimd_shift_imm_SSHLL
                                    : Isimd_shift_imm_USHLL,
                                    a2 >> 1, a0, a1, 8 << vece);
        break;
    case INDEX_op_qemu_ld_vec:
        tcg_out_qemu_ldst_vec(s, a0, a1, args[2], true);
        break;
    case INDEX_op_qemu_st_vec:
        tcg_out_qemu_ldst_vec(s, a0, a1, args[2], false);
        break;
    case INDEX_op_qemu_ld_vec_x:
    case INDEX_op_qemu_st_vec_x:
        tcg_out_qemu_ldst_vec_x(s, a0, a1, const_args[2] ? TCG_REG_XZR : a2,
                                args[3], opc == INDEX_op_qemu_ld_vec_x);
        break;
    case INDEX_op_perm_vec:
        tcg_out_perm_vec(s, vece, a0, a1, a2, args[3]);
        break;
    case INDEX_op_concat_i64_vec:
        if (const_args[1] && const_args[2]) {
            /* A constant: a replicated one, else LDR Q from the pool. */
            if (a1 == a2) {
                tcg_out_dupi_vec(s, TCG_TYPE_V128, MO_64, a0, a1);
            } else {
                new_pool_l2(s, R_AARCH64_CONDBR19, s->code_ptr, 0, a1, a2);
                tcg_out_insn(s, ldlit, LDR_v128, 0, a0);
            }
            break;
        }
        if (const_args[1] || const_args[2]) {
            tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_TMP0,
                         const_args[1] ? a1 : a2);
            if (const_args[1]) {
                a1 = TCG_REG_TMP0;
            } else {
                a2 = TCG_REG_TMP0;
            }
        }
        /*
         * FMOV into element 0, which writes the whole register and so
         * doesn't depend on its old value, then INS (general) into
         * element 1 (imm5 = index << 4 | 8).
         */
        tcg_out_insn(s, fmov, DX, a0, a1);
        tcg_out_insn(s, simd_copy, INS, 0, a0, a2, 24, 0);
        break;
    case INDEX_op_extract_vec:
        /* UMOV: imm5 = index << (vece + 1) | 1 << vece; Q for doublewords. */
        tcg_out32(s, 0x0e003c00 | (vece == MO_64) << 30
                  | (a2 << (vece + 1) | 1 << vece) << 16
                  | (a1 & 0x1f) << 5 | (a0 & 0x1f));
        break;
    case INDEX_op_movz_vec:
        /* FMOV (general) to S or D zeroes the rest of the register. */
        tcg_out32(s, (vece == MO_64 ? Ifmov_DX : 0x1e270000)
                  | (a1 & 0x1f) << 5 | (a0 & 0x1f));
        break;
    case INDEX_op_insert_vec:
        /* INS from a general register (XZR for zero); a1 is a0. */
        tcg_out32(s, 0x4e001c00
                  | (args[3] << (vece + 1) | 1 << vece) << 16
                  | ((const_args[2] ? TCG_REG_XZR : a2) & 0x1f) << 5
                  | (a0 & 0x1f));
        break;
    case INDEX_op_add_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, ADD, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, ADD, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_sub_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, SUB, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, SUB, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_mul_vec:
        tcg_out_insn(s, qrrr_e, MUL, is_q, vece, a0, a1, a2);
        break;
    case INDEX_op_neg_vec:
        if (is_scalar) {
            tcg_out_insn(s, simd_rr, NEG, vece, a0, a1);
        } else {
            tcg_out_insn(s, qrr_e, NEG, is_q, vece, a0, a1);
        }
        break;
    case INDEX_op_abs_vec:
        if (is_scalar) {
            tcg_out_insn(s, simd_rr, ABS, vece, a0, a1);
        } else {
            tcg_out_insn(s, qrr_e, ABS, is_q, vece, a0, a1);
        }
        break;
    case INDEX_op_and_vec:
        if (const_args[2]) {
            is_shimm1632(~a2, &cmode, &imm8);
            if (a0 == a1) {
                tcg_out_insn(s, simd_imm, BIC, is_q, a0, 0, cmode, imm8);
                return;
            }
            tcg_out_insn(s, simd_imm, MVNI, is_q, a0, 0, cmode, imm8);
            a2 = a0;
        }
        tcg_out_insn(s, qrrr_e, AND, is_q, 0, a0, a1, a2);
        break;
    case INDEX_op_or_vec:
        if (const_args[2]) {
            is_shimm1632(a2, &cmode, &imm8);
            if (a0 == a1) {
                tcg_out_insn(s, simd_imm, ORR, is_q, a0, 0, cmode, imm8);
                return;
            }
            tcg_out_insn(s, simd_imm, MOVI, is_q, a0, 0, cmode, imm8);
            a2 = a0;
        }
        tcg_out_insn(s, qrrr_e, ORR, is_q, 0, a0, a1, a2);
        break;
    case INDEX_op_andc_vec:
        if (const_args[2]) {
            is_shimm1632(a2, &cmode, &imm8);
            if (a0 == a1) {
                tcg_out_insn(s, simd_imm, BIC, is_q, a0, 0, cmode, imm8);
                return;
            }
            tcg_out_insn(s, simd_imm, MOVI, is_q, a0, 0, cmode, imm8);
            a2 = a0;
        }
        tcg_out_insn(s, qrrr_e, BIC, is_q, 0, a0, a1, a2);
        break;
    case INDEX_op_orc_vec:
        if (const_args[2]) {
            is_shimm1632(~a2, &cmode, &imm8);
            if (a0 == a1) {
                tcg_out_insn(s, simd_imm, ORR, is_q, a0, 0, cmode, imm8);
                return;
            }
            tcg_out_insn(s, simd_imm, MVNI, is_q, a0, 0, cmode, imm8);
            a2 = a0;
        }
        tcg_out_insn(s, qrrr_e, ORN, is_q, 0, a0, a1, a2);
        break;
    case INDEX_op_xor_vec:
        tcg_out_insn(s, qrrr_e, EOR, is_q, 0, a0, a1, a2);
        break;
    case INDEX_op_ssadd_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, SQADD, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, SQADD, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_sssub_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, SQSUB, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, SQSUB, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_usadd_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, UQADD, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, UQADD, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_ussub_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, UQSUB, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, UQSUB, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_smax_vec:
        tcg_out_insn(s, qrrr_e, SMAX, is_q, vece, a0, a1, a2);
        break;
    case INDEX_op_smin_vec:
        tcg_out_insn(s, qrrr_e, SMIN, is_q, vece, a0, a1, a2);
        break;
    case INDEX_op_umax_vec:
        tcg_out_insn(s, qrrr_e, UMAX, is_q, vece, a0, a1, a2);
        break;
    case INDEX_op_umin_vec:
        tcg_out_insn(s, qrrr_e, UMIN, is_q, vece, a0, a1, a2);
        break;
    case INDEX_op_not_vec:
        tcg_out_insn(s, qrr_e, NOT, is_q, 0, a0, a1);
        break;
    case INDEX_op_shli_vec:
        if (is_scalar) {
            tcg_out_insn(s, q_shift, SHL, a0, a1, a2 + (8 << vece));
        } else {
            tcg_out_insn(s, simd_shift_imm, SHL, is_q, a0, a1,
                         a2 + (8 << vece));
        }
        break;
    case INDEX_op_shri_vec:
        if (is_scalar) {
            tcg_out_insn(s, q_shift, USHR, a0, a1, (16 << vece) - a2);
        } else {
            tcg_out_insn(s, simd_shift_imm, USHR, is_q, a0, a1,
                         (16 << vece) - a2);
        }
        break;
    case INDEX_op_sari_vec:
        if (is_scalar) {
            tcg_out_insn(s, q_shift, SSHR, a0, a1, (16 << vece) - a2);
        } else {
            tcg_out_insn(s, simd_shift_imm, SSHR, is_q, a0, a1,
                         (16 << vece) - a2);
        }
        break;
    case INDEX_op_aa64_sli_vec:
        if (is_scalar) {
            tcg_out_insn(s, q_shift, SLI, a0, a2, args[3] + (8 << vece));
        } else {
            tcg_out_insn(s, simd_shift_imm, SLI, is_q, a0, a2,
                         args[3] + (8 << vece));
        }
        break;
    case INDEX_op_shlv_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, USHL, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, USHL, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_aa64_sshl_vec:
        if (is_scalar) {
            tcg_out_insn(s, rrr_e, SSHL, vece, a0, a1, a2);
        } else {
            tcg_out_insn(s, qrrr_e, SSHL, is_q, vece, a0, a1, a2);
        }
        break;
    case INDEX_op_cmp_vec:
        {
            TCGCond cond = args[3];
            AArch64Insn insn;

            switch (cond) {
            case TCG_COND_NE:
                if (const_args[2]) {
                    if (is_scalar) {
                        tcg_out_insn(s, rrr_e, CMTST, vece, a0, a1, a1);
                    } else {
                        tcg_out_insn(s, qrrr_e, CMTST, is_q, vece, a0, a1, a1);
                    }
                } else {
                    if (is_scalar) {
                        tcg_out_insn(s, rrr_e, CMEQ, vece, a0, a1, a2);
                    } else {
                        tcg_out_insn(s, qrrr_e, CMEQ, is_q, vece, a0, a1, a2);
                    }
                    tcg_out_insn(s, qrr_e, NOT, is_q, 0, a0, a0);
                }
                break;

            case TCG_COND_TSTNE:
            case TCG_COND_TSTEQ:
                if (const_args[2]) {
                    /* (x & 0) == 0 */
                    tcg_out_dupi_vec(s, type, MO_8, a0,
                                     -(cond == TCG_COND_TSTEQ));
                    break;
                }
                if (is_scalar) {
                    tcg_out_insn(s, rrr_e, CMTST, vece, a0, a1, a2);
                } else {
                    tcg_out_insn(s, qrrr_e, CMTST, is_q, vece, a0, a1, a2);
                }
                if (cond == TCG_COND_TSTEQ) {
                    tcg_out_insn(s, qrr_e, NOT, is_q, 0, a0, a0);
                }
                break;

            default:
                if (const_args[2]) {
                    if (is_scalar) {
                        insn = cmp0_scalar_insn[cond];
                        if (insn) {
                            tcg_out_insn_simd_rr(s, insn, vece, a0, a1);
                            break;
                        }
                    } else {
                        insn = cmp0_vec_insn[cond];
                        if (insn) {
                            tcg_out_insn_qrr_e(s, insn, is_q, vece, a0, a1);
                            break;
                        }
                    }
                    tcg_out_dupi_vec(s, type, MO_8, TCG_VEC_TMP0, 0);
                    a2 = TCG_VEC_TMP0;
                }
                if (is_scalar) {
                    insn = cmp_scalar_insn[cond];
                    if (insn == 0) {
                        TCGArg t;
                        t = a1, a1 = a2, a2 = t;
                        cond = tcg_swap_cond(cond);
                        insn = cmp_scalar_insn[cond];
                        tcg_debug_assert(insn != 0);
                    }
                    tcg_out_insn_rrr_e(s, insn, vece, a0, a1, a2);
                } else {
                    insn = cmp_vec_insn[cond];
                    if (insn == 0) {
                        TCGArg t;
                        t = a1, a1 = a2, a2 = t;
                        cond = tcg_swap_cond(cond);
                        insn = cmp_vec_insn[cond];
                        tcg_debug_assert(insn != 0);
                    }
                    tcg_out_insn_qrrr_e(s, insn, is_q, vece, a0, a1, a2);
                }
                break;
            }
        }
        break;

    case INDEX_op_bitsel_vec:
        a3 = args[3];
        if (a0 == a3) {
            tcg_out_insn(s, qrrr_e, BIT, is_q, 0, a0, a2, a1);
        } else if (a0 == a2) {
            tcg_out_insn(s, qrrr_e, BIF, is_q, 0, a0, a3, a1);
        } else {
            if (a0 != a1) {
                tcg_out_mov(s, type, a0, a1);
            }
            tcg_out_insn(s, qrrr_e, BSL, is_q, 0, a0, a2, a3);
        }
        break;

    case INDEX_op_fadd_vec:
        tcg_out_insn(s, qrrr_e, FADD, is_q, fsz, a0, a1, a2);
        break;
    case INDEX_op_fsub_vec:
        tcg_out_insn(s, qrrr_e, FSUB, is_q, fsz, a0, a1, a2);
        break;
    case INDEX_op_fmul_vec:
        tcg_out_insn(s, qrrr_e, FMUL, is_q, fsz, a0, a1, a2);
        break;
    case INDEX_op_fdiv_vec:
        tcg_out_insn(s, qrrr_e, FDIV, is_q, fsz, a0, a1, a2);
        break;
    case INDEX_op_fmin_vec:
        tcg_out_insn(s, qrrr_e, FMIN, is_q, fsz, a0, a1, a2);
        break;
    case INDEX_op_fmax_vec:
        tcg_out_insn(s, qrrr_e, FMAX, is_q, fsz, a0, a1, a2);
        break;
    case INDEX_op_fsqrt_vec:
        tcg_out_insn(s, qrr_e, FSQRT, is_q, fsz, a0, a1);
        break;
    case INDEX_op_frecpe_vec:
        tcg_out_insn(s, qrr_e, FRECPE, is_q, fsz, a0, a1);
        break;
    case INDEX_op_frsqrte_vec:
        tcg_out_insn(s, qrr_e, FRSQRTE, is_q, fsz, a0, a1);
        break;
    case INDEX_op_fneg_vec:
        tcg_out_insn(s, qrr_e, FNEG, is_q, fsz, a0, a1);
        break;
    case INDEX_op_scvtf_vec:
        tcg_out_insn(s, qrr_e, SCVTF, is_q, fsz, a0, a1);
        break;
    case INDEX_op_fcvtzs_vec:
        tcg_out_insn(s, qrr_e, FCVTZS, is_q, fsz, a0, a1);
        break;
    case INDEX_op_frintx_vec:
        tcg_out_insn(s, qrr_e, FRINTX, is_q, fsz, a0, a1);
        break;
    case INDEX_op_frint32_vec:
        tcg_out_insn_qrr_e(s, a2 == TCG_FRINT_ZERO ? Iqrr_e_FRINT32Z
                                                   : Iqrr_e_FRINT32X,
                           is_q, fsz, a0, a1);
        break;
    case INDEX_op_fcvtl_vec:
        /* FCVTL, or FCVTL2 for the high half. */
        tcg_out_insn(s, qrr_e, FCVTL, a2, vece == MO_32, a0, a1);
        break;
    case INDEX_op_fcvtn_vec:
        tcg_out_insn(s, qrr_e, FCVTN, 0, vece == MO_32, a0, a1);
        break;
    case INDEX_op_fcvtn2_vec:
        tcg_out_insn(s, qrr_e, FCVTN, 1, vece == MO_32, a0, a2);
        break;
    case INDEX_op_frint_vec:
        {
            static const AArch64Insn frint[] = {
                [TCG_FRINT_NEAREST] = Iqrr_e_FRINTN,
                [TCG_FRINT_DOWN] = Iqrr_e_FRINTM,
                [TCG_FRINT_UP] = Iqrr_e_FRINTP,
                [TCG_FRINT_ZERO] = Iqrr_e_FRINTZ,
                [TCG_FRINT_CURRENT] = Iqrr_e_FRINTI,
            };

            /* FRINTX signals inexact for any non-integral input. */
            if (a2 & TCG_FRINT_EXACT) {
                tcg_out_insn(s, qrr_e, FRINTX, is_q, fsz, TCG_VEC_TMP0, a1);
            }
            tcg_out_insn_qrr_e(s, frint[a2 & ~TCG_FRINT_EXACT], is_q, fsz,
                               a0, a1);
        }
        break;
    case INDEX_op_fmla_vec:
        /* The accumulator is both the first input and the output. */
        tcg_out_insn(s, qrrr_e, FMLA, is_q, fsz, a0, a2, args[3]);
        break;
    case INDEX_op_fmls_vec:
        tcg_out_insn(s, qrrr_e, FMLS, is_q, fsz, a0, a2, args[3]);
        break;
    case INDEX_op_fcmp_vec:
        switch (args[3]) {
        case TCG_COND_EQ:
            tcg_out_insn(s, qrrr_e, FCMEQ, is_q, fsz, a0, a1, a2);
            break;
        case TCG_COND_GE:
            tcg_out_insn(s, qrrr_e, FCMGE, is_q, fsz, a0, a1, a2);
            break;
        case TCG_COND_GT:
            tcg_out_insn(s, qrrr_e, FCMGT, is_q, fsz, a0, a1, a2);
            break;
        case TCG_COND_LE:
            tcg_out_insn(s, qrrr_e, FCMGE, is_q, fsz, a0, a2, a1);
            break;
        case TCG_COND_LT:
            tcg_out_insn(s, qrrr_e, FCMGT, is_q, fsz, a0, a2, a1);
            break;
        default:
            g_assert_not_reached();
        }
        break;

    /*
     * The scalar operations rely on FPCR.NEP: the result's other elements
     * are those of Rn (two sources), Ra (three), Rm (compares) or the
     * previous contents of Rd (one source), which the constraints tie to
     * the first input.
     */
    case INDEX_op_fadds_vec:
        tcg_out_insn(s, fp_rrr, FADD, fsz, a0, a1, a2);
        break;
    case INDEX_op_fsubs_vec:
        tcg_out_insn(s, fp_rrr, FSUB, fsz, a0, a1, a2);
        break;
    case INDEX_op_fmuls_vec:
        tcg_out_insn(s, fp_rrr, FMUL, fsz, a0, a1, a2);
        break;
    case INDEX_op_fdivs_vec:
        tcg_out_insn(s, fp_rrr, FDIV, fsz, a0, a1, a2);
        break;
    case INDEX_op_fmins_vec:
        tcg_out_insn(s, fp_rrr, FMIN, fsz, a0, a1, a2);
        break;
    case INDEX_op_fmaxs_vec:
        tcg_out_insn(s, fp_rrr, FMAX, fsz, a0, a1, a2);
        break;
    case INDEX_op_fsqrts_vec:
        tcg_out_insn(s, fp_rr, FSQRT, fsz, a0, a2);
        break;
    case INDEX_op_frintxs_vec:
        tcg_out_insn(s, fp_rr, FRINTX, fsz, a0, a2);
        break;
    case INDEX_op_frints_vec:
        {
            static const AArch64Insn frint[] = {
                [TCG_FRINT_NEAREST] = Ifp_rr_FRINTN,
                [TCG_FRINT_DOWN] = Ifp_rr_FRINTM,
                [TCG_FRINT_UP] = Ifp_rr_FRINTP,
                [TCG_FRINT_ZERO] = Ifp_rr_FRINTZ,
                [TCG_FRINT_CURRENT] = Ifp_rr_FRINTI,
            };

            if (args[3] & TCG_FRINT_EXACT) {
                tcg_out_insn(s, fp_rr, FRINTX, fsz, TCG_VEC_TMP0, a2);
            }
            tcg_out_insn_fp_rr(s, frint[args[3] & ~TCG_FRINT_EXACT], fsz,
                               a0, a2);
        }
        break;
    case INDEX_op_frecpes_vec:
        tcg_out_insn(s, fp_rr, FRECPE, fsz, a0, a2);
        break;
    case INDEX_op_frsqrtes_vec:
        tcg_out_insn(s, fp_rr, FRSQRTE, fsz, a0, a2);
        break;
    case INDEX_op_fcvts_vec:
        if (vece == MO_64) {
            tcg_out_insn(s, fp_rr, FCVT_SD, 0, a0, a2);
        } else {
            tcg_out_insn(s, fp_rr, FCVT_DS, 0, a0, a2);
        }
        break;
    case INDEX_op_movs_vec:
        if (vece == MO_64) {
            tcg_out_insn(s, simd_ins, D, a0, a2);
        } else {
            tcg_out_insn(s, simd_ins, S, a0, a2);
        }
        break;
    case INDEX_op_fmadds_vec:
        tcg_out_insn(s, fp_rrrr, FMADD, fsz, a0, a2, args[3], a1);
        break;
    case INDEX_op_fmsubs_vec:
        tcg_out_insn(s, fp_rrrr, FMSUB, fsz, a0, a2, args[3], a1);
        break;
    case INDEX_op_fnmadds_vec:
        tcg_out_insn(s, fp_rrrr, FNMADD, fsz, a0, a2, args[3], a1);
        break;
    case INDEX_op_fnmsubs_vec:
        tcg_out_insn(s, fp_rrrr, FNMSUB, fsz, a0, a2, args[3], a1);
        break;
    case INDEX_op_fcmp3_vec:
        if (args[3]) {
            tcg_out_insn(s, fp_cmp, FCMPE, fsz, a1, a2);
        } else {
            tcg_out_insn(s, fp_cmp, FCMP, fsz, a1, a2);
        }
        /*
         * NZCV after FCMP: less 1000, equal 0110, greater 0010,
         * unordered 0011.  CSET PL gives 0 for less and 1 for the rest;
         * then +1 for HI (greater, unordered) and +1 for VS (unordered).
         */
        tcg_out32(s, Icsel_CSINC | TCG_REG_XZR << 16 | COND_MI << 12
                  | TCG_REG_XZR << 5 | a0);
        tcg_out32(s, Icsel_CSINC | a0 << 16 | COND_LS << 12 | a0 << 5 | a0);
        tcg_out32(s, Icsel_CSINC | a0 << 16 | COND_VC << 12 | a0 << 5 | a0);
        break;
    case INDEX_op_scvtfs_vec:
        /* The destination is tied to the first input (FPCR.NEP). */
        tcg_out_insn(s, fp_cvt, SCVTF, args[3], fsz, a0, a2);
        break;
    case INDEX_op_fcvtzsi_vec:
        tcg_out_insn(s, fp_cvt, FCVTZS, a2, fsz, a0, a1);
        break;
    case INDEX_op_fcmps_vec:
        switch (args[3]) {
        case TCG_COND_EQ:
            tcg_out_insn(s, rrr_e, FCMEQ, fsz, a0, a2, a1);
            break;
        case TCG_COND_LE:
            tcg_out_insn(s, rrr_e, FCMGE, fsz, a0, a2, a1);
            break;
        case TCG_COND_LT:
            tcg_out_insn(s, rrr_e, FCMGT, fsz, a0, a2, a1);
            break;
        default:
            g_assert_not_reached();
        }
        break;

    case INDEX_op_mov_vec:  /* Always emitted via tcg_out_mov.  */
    case INDEX_op_dup_vec:  /* Always emitted via tcg_out_dup_vec.  */
    default:
        g_assert_not_reached();
    }
}

int tcg_can_emit_vec_op(TCGOpcode opc, TCGType type, unsigned vece)
{
    switch (opc) {
    case INDEX_op_movz_vec:
        return vece == MO_32 || vece == MO_64;
    case INDEX_op_extract_vec:
    case INDEX_op_insert_vec:
    case INDEX_op_add_vec:
    case INDEX_op_sub_vec:
    case INDEX_op_and_vec:
    case INDEX_op_or_vec:
    case INDEX_op_xor_vec:
    case INDEX_op_andc_vec:
    case INDEX_op_orc_vec:
    case INDEX_op_neg_vec:
    case INDEX_op_abs_vec:
    case INDEX_op_not_vec:
    case INDEX_op_cmp_vec:
    case INDEX_op_shli_vec:
    case INDEX_op_shri_vec:
    case INDEX_op_sari_vec:
    case INDEX_op_ssadd_vec:
    case INDEX_op_sssub_vec:
    case INDEX_op_usadd_vec:
    case INDEX_op_ussub_vec:
    case INDEX_op_shlv_vec:
    case INDEX_op_bitsel_vec:
        return 1;
    case INDEX_op_rotli_vec:
    case INDEX_op_shrv_vec:
    case INDEX_op_sarv_vec:
    case INDEX_op_rotlv_vec:
    case INDEX_op_rotrv_vec:
        return -1;
    case INDEX_op_mul_vec:
    case INDEX_op_smax_vec:
    case INDEX_op_smin_vec:
    case INDEX_op_umax_vec:
    case INDEX_op_umin_vec:
        return vece < MO_64;

    case INDEX_op_concat_i64_vec:
        return type == TCG_TYPE_V128 && vece == MO_64;
    case INDEX_op_perm_vec:
        return type == TCG_TYPE_V128 && vece >= MO_16 && vece <= MO_64;
    case INDEX_op_tbl_vec:
    case INDEX_op_ext_vec:
        return type == TCG_TYPE_V128 && vece == MO_8;
    case INDEX_op_zip_vec:
        return type == TCG_TYPE_V128;
    case INDEX_op_widen_vec:
    case INDEX_op_mulw_vec:
    case INDEX_op_narrow_vec:
    case INDEX_op_abd_vec:
    case INDEX_op_addlp_vec:
    case INDEX_op_avgr_vec:
        return type == TCG_TYPE_V128 && vece <= MO_32;
    case INDEX_op_addp_vec:
        return type == TCG_TYPE_V128;
    case INDEX_op_sdot4_vec:
    case INDEX_op_udot4_vec:
        return type == TCG_TYPE_V128 && vece == MO_32 &&
               (cpuinfo & CPUINFO_DOTPROD);
    case INDEX_op_usdot4_vec:
        return type == TCG_TYPE_V128 && vece == MO_32 &&
               (cpuinfo & CPUINFO_I8MM);
    case INDEX_op_sha1c_vec:
    case INDEX_op_sha1p_vec:
    case INDEX_op_sha1m_vec:
    case INDEX_op_sha1h_vec:
    case INDEX_op_sha1su1_vec:
        return type == TCG_TYPE_V128 && (cpuinfo & CPUINFO_SHA1);
    case INDEX_op_aese_vec:
    case INDEX_op_aesd_vec:
    case INDEX_op_aesmc_vec:
    case INDEX_op_aesimc_vec:
        return type == TCG_TYPE_V128 && (cpuinfo & CPUINFO_AES);
    case INDEX_op_sha256h_vec:
    case INDEX_op_sha256h2_vec:
    case INDEX_op_sha256su0_vec:
    case INDEX_op_sha256su1_vec:
        return type == TCG_TYPE_V128 && vece == MO_32 &&
               (cpuinfo & CPUINFO_SHA2);
    case INDEX_op_clmul64_vec:
        return type == TCG_TYPE_V128 && vece == MO_64 &&
               (cpuinfo & CPUINFO_PMULL);

    case INDEX_op_fadd_vec:
    case INDEX_op_fsub_vec:
    case INDEX_op_fmul_vec:
    case INDEX_op_fdiv_vec:
    case INDEX_op_fmin_vec:
    case INDEX_op_fmax_vec:
    case INDEX_op_fsqrt_vec:
    case INDEX_op_fneg_vec:
    case INDEX_op_fmla_vec:
    case INDEX_op_fmls_vec:
    case INDEX_op_fcmp_vec:
    case INDEX_op_scvtf_vec:
    case INDEX_op_fcvtzs_vec:
    case INDEX_op_frintx_vec:
    case INDEX_op_frint_vec:
    case INDEX_op_fadds_vec:
    case INDEX_op_fsubs_vec:
    case INDEX_op_fmuls_vec:
    case INDEX_op_fdivs_vec:
    case INDEX_op_fmins_vec:
    case INDEX_op_fmaxs_vec:
    case INDEX_op_fsqrts_vec:
    case INDEX_op_frintxs_vec:
    case INDEX_op_frints_vec:
    case INDEX_op_fmadds_vec:
    case INDEX_op_fmsubs_vec:
    case INDEX_op_fnmadds_vec:
    case INDEX_op_fnmsubs_vec:
    case INDEX_op_fcmps_vec:
    case INDEX_op_fcvts_vec:
    case INDEX_op_movs_vec:
    case INDEX_op_fcmp3_vec:
    case INDEX_op_scvtfs_vec:
    case INDEX_op_fcvtzsi_vec:
        /*
         * These are for running guest FP in the guest's FP environment,
         * which takes FEAT_AFP (host_fpenv_native).
         */
        return type == TCG_TYPE_V128 && vece >= MO_32
               && (cpuinfo & CPUINFO_AFP);
    case INDEX_op_frint32_vec:
        return type == TCG_TYPE_V128 && vece >= MO_32
               && (cpuinfo & CPUINFO_AFP) && (cpuinfo & CPUINFO_FRINTTS);
    case INDEX_op_fcvtl_vec:
    case INDEX_op_fcvtn_vec:
    case INDEX_op_fcvtn2_vec:
        /* vece is the narrow format's: half or single precision. */
        return type == TCG_TYPE_V128 && (vece == MO_16 || vece == MO_32)
               && (cpuinfo & CPUINFO_AFP);

    case INDEX_op_frecpe_vec:
    case INDEX_op_frsqrte_vec:
    case INDEX_op_frecpes_vec:
    case INDEX_op_frsqrtes_vec:
        /*
         * With FPCR.AH, FEAT_RPRES gives single precision a 12-bit
         * estimate (relative error below 2^-11.5); without it, 8 bits.
         */
        return type == TCG_TYPE_V128 && vece == MO_32
               && (cpuinfo & CPUINFO_AFP) && (cpuinfo & CPUINFO_RPRES);

    default:
        return 0;
    }
}

void tcg_expand_vec_op(TCGOpcode opc, TCGType type, unsigned vece,
                       TCGArg a0, ...)
{
    va_list va;
    TCGv_vec v0, v1, v2, t1, t2, c1;
    TCGArg a2;

    va_start(va, a0);
    v0 = temp_tcgv_vec(arg_temp(a0));
    v1 = temp_tcgv_vec(arg_temp(va_arg(va, TCGArg)));
    a2 = va_arg(va, TCGArg);
    va_end(va);

    switch (opc) {
    case INDEX_op_rotli_vec:
        t1 = tcg_temp_new_vec(type);
        tcg_gen_shri_vec(vece, t1, v1, -a2 & ((8 << vece) - 1));
        vec_gen_4(INDEX_op_aa64_sli_vec, type, vece,
                  tcgv_vec_arg(v0), tcgv_vec_arg(t1), tcgv_vec_arg(v1), a2);
        tcg_temp_free_vec(t1);
        break;

    case INDEX_op_shrv_vec:
    case INDEX_op_sarv_vec:
        /* Right shifts are negative left shifts for AArch64.  */
        v2 = temp_tcgv_vec(arg_temp(a2));
        t1 = tcg_temp_new_vec(type);
        tcg_gen_neg_vec(vece, t1, v2);
        opc = (opc == INDEX_op_shrv_vec
               ? INDEX_op_shlv_vec : INDEX_op_aa64_sshl_vec);
        vec_gen_3(opc, type, vece, tcgv_vec_arg(v0),
                  tcgv_vec_arg(v1), tcgv_vec_arg(t1));
        tcg_temp_free_vec(t1);
        break;

    case INDEX_op_rotlv_vec:
        v2 = temp_tcgv_vec(arg_temp(a2));
        t1 = tcg_temp_new_vec(type);
        c1 = tcg_constant_vec(type, vece, 8 << vece);
        tcg_gen_sub_vec(vece, t1, v2, c1);
        /* Right shifts are negative left shifts for AArch64.  */
        vec_gen_3(INDEX_op_shlv_vec, type, vece, tcgv_vec_arg(t1),
                  tcgv_vec_arg(v1), tcgv_vec_arg(t1));
        vec_gen_3(INDEX_op_shlv_vec, type, vece, tcgv_vec_arg(v0),
                  tcgv_vec_arg(v1), tcgv_vec_arg(v2));
        tcg_gen_or_vec(vece, v0, v0, t1);
        tcg_temp_free_vec(t1);
        break;

    case INDEX_op_rotrv_vec:
        v2 = temp_tcgv_vec(arg_temp(a2));
        t1 = tcg_temp_new_vec(type);
        t2 = tcg_temp_new_vec(type);
        c1 = tcg_constant_vec(type, vece, 8 << vece);
        tcg_gen_neg_vec(vece, t1, v2);
        tcg_gen_sub_vec(vece, t2, c1, v2);
        /* Right shifts are negative left shifts for AArch64.  */
        vec_gen_3(INDEX_op_shlv_vec, type, vece, tcgv_vec_arg(t1),
                  tcgv_vec_arg(v1), tcgv_vec_arg(t1));
        vec_gen_3(INDEX_op_shlv_vec, type, vece, tcgv_vec_arg(t2),
                  tcgv_vec_arg(v1), tcgv_vec_arg(t2));
        tcg_gen_or_vec(vece, v0, t1, t2);
        tcg_temp_free_vec(t1);
        tcg_temp_free_vec(t2);
        break;

    default:
        g_assert_not_reached();
    }
}

static TCGConstraintSetIndex
tcg_target_op_def(TCGOpcode op, TCGType type, unsigned flags)
{
    switch (op) {
    case INDEX_op_add_vec:
    case INDEX_op_sub_vec:
    case INDEX_op_mul_vec:
    case INDEX_op_xor_vec:
    case INDEX_op_ssadd_vec:
    case INDEX_op_sssub_vec:
    case INDEX_op_usadd_vec:
    case INDEX_op_ussub_vec:
    case INDEX_op_smax_vec:
    case INDEX_op_smin_vec:
    case INDEX_op_umax_vec:
    case INDEX_op_umin_vec:
    case INDEX_op_shlv_vec:
    case INDEX_op_shrv_vec:
    case INDEX_op_sarv_vec:
    case INDEX_op_aa64_sshl_vec:
    case INDEX_op_fadd_vec:
    case INDEX_op_fsub_vec:
    case INDEX_op_fmul_vec:
    case INDEX_op_fdiv_vec:
    case INDEX_op_fmin_vec:
    case INDEX_op_fmax_vec:
    case INDEX_op_fcmp_vec:
    case INDEX_op_fadds_vec:
    case INDEX_op_fsubs_vec:
    case INDEX_op_fmuls_vec:
    case INDEX_op_fdivs_vec:
    case INDEX_op_fmins_vec:
    case INDEX_op_fmaxs_vec:
    case INDEX_op_fcmps_vec:
        return C_O1_I2(w, w, w);
    case INDEX_op_fmla_vec:
    case INDEX_op_fmls_vec:
        return C_O1_I3(w, 0, w, w);
    case INDEX_op_fmadds_vec:
    case INDEX_op_fmsubs_vec:
    case INDEX_op_fnmadds_vec:
    case INDEX_op_fnmsubs_vec:
        return C_O1_I3(w, w, w, w);
    case INDEX_op_fsqrts_vec:
    case INDEX_op_frintxs_vec:
    case INDEX_op_frints_vec:
    case INDEX_op_frecpes_vec:
    case INDEX_op_frsqrtes_vec:
    case INDEX_op_fcvts_vec:
    case INDEX_op_movs_vec:
    case INDEX_op_fcvtn2_vec:
        return C_O1_I2(w, 0, w);
    case INDEX_op_fcmp3_vec:
        return C_O1_I2(r, w, w);
    case INDEX_op_scvtfs_vec:
        return C_O1_I2(w, 0, r);
    case INDEX_op_fcvtzsi_vec:
        return C_O1_I1(r, w);
    case INDEX_op_fsqrt_vec:
    case INDEX_op_frecpe_vec:
    case INDEX_op_frsqrte_vec:
    case INDEX_op_fneg_vec:
    case INDEX_op_scvtf_vec:
    case INDEX_op_fcvtzs_vec:
    case INDEX_op_frintx_vec:
    case INDEX_op_frint_vec:
    case INDEX_op_not_vec:
    case INDEX_op_neg_vec:
    case INDEX_op_abs_vec:
    case INDEX_op_shli_vec:
    case INDEX_op_shri_vec:
    case INDEX_op_frint32_vec:
    case INDEX_op_fcvtl_vec:
    case INDEX_op_fcvtn_vec:
    case INDEX_op_sari_vec:
        return C_O1_I1(w, w);
    case INDEX_op_ld_vec:
    case INDEX_op_dupm_vec:
        return C_O1_I1(w, r);
    case INDEX_op_extract_vec:
        return C_O1_I1(r, w);
    case INDEX_op_insert_vec:
        return C_O1_I2(w, 0, rz);
    case INDEX_op_movz_vec:
        return C_O1_I1(w, r);
    case INDEX_op_st_vec:
        return C_O0_I2(w, r);
    case INDEX_op_concat_i64_vec:
        return C_O1_I2(w, ri, ri);
    case INDEX_op_qemu_ld_vec:
        return C_O1_I1(w, r);
    case INDEX_op_qemu_st_vec:
        return C_O0_I2(w, r);
    case INDEX_op_qemu_ld_vec_x:
        return C_O1_I2(w, r, rz);
    case INDEX_op_qemu_st_vec_x:
        return C_O0_I3(w, r, rz);
    case INDEX_op_perm_vec:
    case INDEX_op_tbl_vec:
    case INDEX_op_zip_vec:
    case INDEX_op_ext_vec:
    case INDEX_op_mulw_vec:
    case INDEX_op_addp_vec:
    case INDEX_op_narrow_vec:
    case INDEX_op_abd_vec:
    case INDEX_op_avgr_vec:
        return C_O1_I2(w, w, w);
    case INDEX_op_sdot4_vec:
    case INDEX_op_udot4_vec:
    case INDEX_op_usdot4_vec:
    case INDEX_op_sha1c_vec:
    case INDEX_op_sha1p_vec:
    case INDEX_op_sha1m_vec:
    case INDEX_op_sha256h_vec:
    case INDEX_op_sha256h2_vec:
    case INDEX_op_sha256su1_vec:
        return C_O1_I3(w, 0, w, w);
    case INDEX_op_aese_vec:
    case INDEX_op_aesd_vec:
    case INDEX_op_sha1su1_vec:
    case INDEX_op_sha256su0_vec:
        return C_O1_I2(w, 0, w);
    case INDEX_op_clmul64_vec:
        return C_O1_I2(w, w, w);
    case INDEX_op_aesmc_vec:
    case INDEX_op_aesimc_vec:
    case INDEX_op_sha1h_vec:
        return C_O1_I1(w, w);
    case INDEX_op_widen_vec:
    case INDEX_op_addlp_vec:
        return C_O1_I1(w, w);
    case INDEX_op_dup_vec:
        return C_O1_I1(w, wr);
    case INDEX_op_or_vec:
    case INDEX_op_andc_vec:
        return C_O1_I2(w, w, wO);
    case INDEX_op_and_vec:
    case INDEX_op_orc_vec:
        return C_O1_I2(w, w, wN);
    case INDEX_op_cmp_vec:
        return C_O1_I2(w, w, wZ);
    case INDEX_op_bitsel_vec:
        return C_O1_I3(w, w, w, w);
    case INDEX_op_aa64_sli_vec:
        return C_O1_I2(w, 0, w);

    default:
        return C_NotImplemented;
    }
}

static void tcg_target_init(TCGContext *s)
{
    perm_init();

    tcg_target_available_regs[TCG_TYPE_I32] = 0xffffffffu;
    tcg_target_available_regs[TCG_TYPE_I64] = 0xffffffffu;
    tcg_target_available_regs[TCG_TYPE_V64] = 0xffffffff00000000ull;
    tcg_target_available_regs[TCG_TYPE_V128] = 0xffffffff00000000ull;

    tcg_target_call_clobber_regs = -1ull;
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X19);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X20);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X21);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X22);
    /*
     * ARM64EC code doesn't use x23, x24 or x28, so a helper leaves them
     * alone, and Windows keeps them across system calls, faults and
     * preemption.  It loses them only where it applies an x64 context,
     * which has no place for them, at a point where the thread is
     * consistent: never while the engine runs (the doorbell is answered
     * at a TB's exit).  Under ARM64EC, x23 and x24 still hold nothing
     * across a call: the native-exit path uses x23 as scratch, and
     * keeping them would gain nothing measurable.  x28 does, for the
     * return stack's top, which the prologue reloads on every entry and
     * a guard fault repairs.
     */
#ifndef __arm64ec__
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X23);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X24);
#endif
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X25);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X26);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X27);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X28);
    tcg_regset_reset_reg(tcg_target_call_clobber_regs, TCG_REG_X29);

    /* The guest access slow paths save the vector registers themselves. */
    tcg_target_ldst_clobber_regs = tcg_target_call_clobber_regs;
    for (TCGReg r = TCG_REG_V0; r <= TCG_REG_V31; r++) {
        tcg_regset_reset_reg(tcg_target_ldst_clobber_regs, r);
    }
    /* They also save the integer registers, and store dirty globals. */
    tcg_target_ldst_writeback = true;

    s->reserved_regs = 0;
    tcg_regset_set_reg(s->reserved_regs, TCG_REG_SP);
    tcg_regset_set_reg(s->reserved_regs, TCG_REG_FP);
    tcg_regset_set_reg(s->reserved_regs, TCG_REG_X18); /* platform register */
    tcg_regset_set_reg(s->reserved_regs, TCG_REG_TMP0);
    tcg_regset_set_reg(s->reserved_regs, TCG_REG_TMP1);
    tcg_regset_set_reg(s->reserved_regs, TCG_REG_TMP2);
    tcg_regset_set_reg(s->reserved_regs, TCG_VEC_TMP0);
    if (tcg_use_softmmu && tcg_tlbpin) {
        tcg_regset_set_reg(s->reserved_regs, TCG_REG_TLB_MASK);
        tcg_regset_set_reg(s->reserved_regs, TCG_REG_TLB_TABLE);
    }
    if (!tcg_vregs_all) {
        for (TCGReg r = TCG_REG_V8; r <= TCG_REG_V15; r++) {
            tcg_regset_set_reg(s->reserved_regs, r);
        }
    }
}

/* Saving pairs: (X19, X20) .. (X27, X28), (X29(fp), X30(lr)).  */
/* FP, LR, x19..x28, then d8..d15 (saved with tcg_vregs_all). */
#define PUSH_SIZE  ((30 - 19 + 1) * 8 + 8 * 8)
#define PUSH_D8    ((30 - 19 + 1) * 8)

#define FRAME_SIZE \
    ((PUSH_SIZE \
      + TCG_STATIC_CALL_ARGS_SIZE \
      + CPU_TEMP_BUF_NLONGS * sizeof(long) \
      + TCG_TARGET_STACK_ALIGN - 1) \
     & ~(TCG_TARGET_STACK_ALIGN - 1))

/* We're expecting a 2 byte uleb128 encoded value.  */
QEMU_BUILD_BUG_ON(FRAME_SIZE >= (1 << 14));

/* We're expecting to use a single ADDI insn.  */
QEMU_BUILD_BUG_ON(FRAME_SIZE - PUSH_SIZE > 0xfff);

/* STP or LDP (SIMD&FP, 64-bit, signed offset) of d8..d15 at PUSH_D8. */
static void tcg_out_ld_st_d8_d15(TCGContext *s, bool load)
{
    for (int r = 8; r <= 14; r += 2) {
        int ofs = PUSH_D8 + (r - 8) * 8;

        tcg_out32(s, (load ? 0x6d400000 : 0x6d000000) | (ofs / 8) << 15
                  | (r + 1) << 10 | TCG_REG_SP << 5 | r);
    }
}

/*
 * x-xpage=stub: the shared jump-cache probe of cross-page direct jumps,
 * after the epilogue.  Called as helper_lookup_tb_ptr_jcp is: X0 = env,
 * X1 = pc, X2 = cs_base, W3 = flags; returns the TB's code in X0, or 0.
 * The same checks as that helper, from tcg_jc_layout, with no frame and
 * nothing but caller-saved registers: X4-X12, and X16 for far offsets.
 */
static void tcg_out_xpage_stub(TCGContext *s)
{
    const TCGJumpCacheLayout *l = &tcg_jc_layout;
    ptrdiff_t miss[8];
    int nmiss = 0, fs = l->fold_shift, gs = l->group_shift;
    int ms = l->mix_shift, pb = l->page_bits;
    int cb = l->cache_bits, es = l->entry_shift;
    ptrdiff_t key_ok = -1;

    tcg_xpage_stub = tcg_splitwx_to_rx(s->code_ptr);
    tcg_out_bti(s, BTI_C);

    /* X4 = the jump cache; X6 = the entry's offset (tb_jmp_cache_hash_func) */
    tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_X4, TCG_REG_X0, l->jc_ofs);
    /* X7 = the group: (pc ^ pc >> mix) >> group shift, in place */
    tcg_out_ubfm(s, TCG_TYPE_I64, TCG_REG_X5, TCG_REG_X1, ms, 63);
    tcg_out_insn(s, logic_shift, EOR, TCG_TYPE_I64, TCG_REG_X5, TCG_REG_X5,
                 TCG_REG_X1);
    tcg_out_ubfm(s, TCG_TYPE_I64, TCG_REG_X7, TCG_REG_X5, gs,
                 gs + cb - pb - 1);
    tcg_out_ubfm(s, TCG_TYPE_I64, TCG_REG_X7, TCG_REG_X7,
                 (64 - (pb + es)) & 63, cb - pb - 1);
    /* X6 = the slot: the pc's low bits, folded where a page is larger */
    if (fs) {
        tcg_out_ubfm(s, TCG_TYPE_I64, TCG_REG_X6, TCG_REG_X1, fs, 63);
        tcg_out_insn(s, logic_shift, EOR, TCG_TYPE_I64, TCG_REG_X6,
                     TCG_REG_X6, TCG_REG_X1);
        tcg_out_ubfm(s, TCG_TYPE_I64, TCG_REG_X6, TCG_REG_X6,
                     (64 - es) & 63, pb - 1);
    } else {
        tcg_out_ubfm(s, TCG_TYPE_I64, TCG_REG_X6, TCG_REG_X1,
                     (64 - es) & 63, pb - 1);
    }
    tcg_out_insn(s, logic_shift, ORR, TCG_TYPE_I64, TCG_REG_X6, TCG_REG_X6,
                 TCG_REG_X7);
    tcg_out_insn(s, addsub_shift, ADD, TCG_TYPE_I64, TCG_REG_X8, TCG_REG_X4,
                 TCG_REG_X6);

    /* X9 = the entry's TB; its key against pc ^ salt (or ^ gsalt). */
    tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_X9, TCG_REG_X8, l->entry_tb_ofs);
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_X10, TCG_REG_X8, l->entry_pc_ofs);
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_X11, TCG_REG_X4, l->salt_ofs);
    tcg_out_insn(s, logic_shift, EOR, TCG_TYPE_I64, TCG_REG_X11, TCG_REG_X11,
                 TCG_REG_X1);
    tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_EQ, TCG_REG_X10, TCG_REG_X11, false);
    if (l->global) {
        key_ok = s->code_ptr - s->code_buf;
        tcg_out_insn(s, bcond_imm, B_C, TCG_COND_EQ, 0);
        tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_X11, TCG_REG_X4, l->gsalt_ofs);
        tcg_out_insn(s, logic_shift, EOR, TCG_TYPE_I64, TCG_REG_X11,
                     TCG_REG_X11, TCG_REG_X1);
        tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_EQ, TCG_REG_X10, TCG_REG_X11,
                    false);
    }
    miss[nmiss++] = s->code_ptr - s->code_buf;
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);
    if (key_ok >= 0) {
        reloc_pc19(s->code_buf + key_ok, tcg_splitwx_to_rx(s->code_ptr));
    }

    /* A TB, no breakpoints, and the TB's cs_base, flags and cflags. */
    miss[nmiss++] = s->code_ptr - s->code_buf;
    tcg_out_insn(s, cbz, CBZ, TCG_TYPE_I64, TCG_REG_X9, 0);
    tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_X11, TCG_REG_X0, l->bp_ofs);
    miss[nmiss++] = s->code_ptr - s->code_buf;
    tcg_out_insn(s, cbz, CBNZ, TCG_TYPE_I64, TCG_REG_X11, 0);
    tcg_out_ld(s, TCG_TYPE_I64, TCG_REG_X11, TCG_REG_X9, l->tb_cs_base_ofs);
    tcg_out_cmp(s, TCG_TYPE_I64, TCG_COND_EQ, TCG_REG_X11, TCG_REG_X2, false);
    miss[nmiss++] = s->code_ptr - s->code_buf;
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);
    tcg_out_ld(s, TCG_TYPE_I32, TCG_REG_X11, TCG_REG_X9, l->tb_flags_ofs);
    tcg_out_cmp(s, TCG_TYPE_I32, TCG_COND_EQ, TCG_REG_X11, TCG_REG_X3, false);
    miss[nmiss++] = s->code_ptr - s->code_buf;
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);
    tcg_out_ld(s, TCG_TYPE_I32, TCG_REG_X11, TCG_REG_X9, l->tb_cflags_ofs);
    tcg_out_ld(s, TCG_TYPE_I32, TCG_REG_X12, TCG_REG_X0, l->cflags_ofs);
    tcg_out_cmp(s, TCG_TYPE_I32, TCG_COND_EQ, TCG_REG_X11, TCG_REG_X12, false);
    miss[nmiss++] = s->code_ptr - s->code_buf;
    tcg_out_insn(s, bcond_imm, B_C, TCG_COND_NE, 0);

    /* Hit: the TB's code. */
    tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_X0, TCG_REG_X9, l->tb_ptr_ofs);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);

    /* Miss: 0. */
    for (int i = 0; i < nmiss; i++) {
        reloc_pc19(s->code_buf + miss[i], tcg_splitwx_to_rx(s->code_ptr));
    }
    tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_X0, 0);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);
}

/*
 * tcg_ecinline's two entries (tcg/startup.h), after the epilogue: the
 * call-out, a TB boundary's state stored to env as the epilogue stores it,
 * then tcg_ec_callout_fn(sp, env) on the TB's frame, and a jump to
 * tcg_ec_leave_fn; and the resume, which puts SP and env back and loads
 * the state as the prologue does.  x0-x2 are neither pinned nor boundary
 * globals, and env is in x19, which the call keeps.
 */
static void tcg_out_ec_entries(TCGContext *s)
{
    tcg_insn_unit *leave, *adr, *call;

    tcg_ec_callout_entry = tcg_splitwx_to_rx(s->code_ptr);
    tcg_out_bti(s, BTI_J);
    tcg_out_pinned_st(s);
    if (tcg_retstack_reg >= 0) {
        tcg_out_st(s, TCG_TYPE_I64, tcg_retstack_reg, TCG_AREG0,
                   tcg_retsp_off);
    }
    tcg_out_boundary_ldst(s, false);
    if (tcg_ecfast && tcg_ec_callout_fast_fn) {
        /* The front end's departure first, with x0 the call below. */
        adr = s->code_ptr;
        tcg_out32(s, 0);
        tcg_out_movi(s, TCG_TYPE_PTR, TCG_REG_TMP0,
                     (uintptr_t)tcg_ec_callout_fast_fn);
        tcg_out_insn(s, bcond_reg, BR, TCG_REG_TMP0);
        call = s->code_ptr;
        s->code_ptr = adr;
        tcg_out_insn(s, pcrel, ADR, TCG_REG_X0,
                     tcg_pcrel_diff(s, tcg_splitwx_to_rx(call)));
        s->code_ptr = call;
        tcg_out_bti(s, BTI_J);
    }
    tcg_out_movr_sp(s, TCG_TYPE_I64, TCG_REG_X0, TCG_REG_SP);
    tcg_out_mov(s, TCG_TYPE_PTR, TCG_REG_X1, TCG_AREG0);
    tcg_out_movi(s, TCG_TYPE_PTR, TCG_REG_TMP0, (uintptr_t)tcg_ec_callout_fn);
    tcg_out_insn(s, bcond_reg, BLR, TCG_REG_TMP0);
    /* cbnz x0, the leave; else declined. */
    tcg_out32(s, 0xb5000000 | (0 << 5) | TCG_REG_X0);
    leave = s->code_ptr - 1;
    /* Declined: the state back, and the exit through the epilogue. */
    tcg_out_pinned_ld(s);
    if (tcg_retstack_reg >= 0) {
        tcg_out_ld(s, TCG_TYPE_I64, tcg_retstack_reg, TCG_AREG0,
                   tcg_retsp_off);
    }
    tcg_out_boundary_ldst(s, true);
    tcg_out_goto(s, tcg_code_gen_epilogue);
    *leave |= ((s->code_ptr - leave) & 0x7ffff) << 5;
    tcg_out_mov(s, TCG_TYPE_I64, TCG_REG_X2, TCG_REG_X1);
    tcg_out_mov(s, TCG_TYPE_I64, TCG_REG_X1, TCG_REG_X0);
    tcg_out_mov(s, TCG_TYPE_PTR, TCG_REG_X0, TCG_AREG0);
    tcg_out_movi(s, TCG_TYPE_PTR, TCG_REG_TMP0, (uintptr_t)tcg_ec_leave_fn);
    tcg_out_insn(s, bcond_reg, BR, TCG_REG_TMP0);

    /* (env, code, sp): the frame's sp and fp, env, the state, then code. */
    tcg_ec_resume_entry = tcg_splitwx_to_rx(s->code_ptr);
    tcg_out_bti(s, BTI_C);
    tcg_out_movr_sp(s, TCG_TYPE_I64, TCG_REG_SP, TCG_REG_X2);
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_FP, TCG_REG_SP,
                 FRAME_SIZE - PUSH_SIZE);
    tcg_out_mov(s, TCG_TYPE_PTR, TCG_AREG0, TCG_REG_X0);
    tcg_out_pinned_ld(s);
    if (tcg_retstack_reg >= 0) {
        tcg_out_ld(s, TCG_TYPE_I64, tcg_retstack_reg, TCG_AREG0,
                   tcg_retsp_off);
    }
    tcg_out_boundary_ldst(s, true);
    /* A landing (bit 0) by RET; else cbnz x1, the BR; else the miss. */
    tcg_out_insn(s, tbz, TBNZ, TCG_REG_X1, 0, 4);
    tcg_out32(s, 0xb5000000 | (2 << 5) | TCG_REG_X1);
    tcg_out_goto(s, tcg_code_gen_epilogue);
    tcg_out_insn(s, bcond_reg, BR, TCG_REG_X1);
    tcg_out_insn(s, addsub_imm, SUBI, TCG_TYPE_I64, TCG_REG_LR, TCG_REG_X1, 1);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);

    /*
     * (env, landing, sp), the pinned globals already in their registers:
     * the frame's sp and fp, env, the rest of the state, then the landing.
     */
    tcg_ec_resume_fast_entry = tcg_splitwx_to_rx(s->code_ptr);
    tcg_out_bti(s, BTI_C);
    tcg_out_movr_sp(s, TCG_TYPE_I64, TCG_REG_SP, TCG_REG_X2);
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_FP, TCG_REG_SP,
                 FRAME_SIZE - PUSH_SIZE);
    tcg_out_mov(s, TCG_TYPE_PTR, TCG_AREG0, TCG_REG_X0);
    if (tcg_retstack_reg >= 0) {
        tcg_out_ld(s, TCG_TYPE_I64, tcg_retstack_reg, TCG_AREG0,
                   tcg_retsp_off);
    }
    tcg_out_boundary_ldst(s, true);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_X1);
}

static void tcg_target_qemu_prologue(TCGContext *s)
{
    TCGReg r;

    tcg_out_bti(s, BTI_C);

    /* Push (FP, LR) and allocate space for all saved registers.  */
    tcg_out_insn(s, ldstpair, STP, TCG_REG_FP, TCG_REG_LR,
                 TCG_REG_SP, -PUSH_SIZE, 1, 1);

    /* Set up frame pointer for canonical unwinding.  */
    tcg_out_movr_sp(s, TCG_TYPE_I64, TCG_REG_FP, TCG_REG_SP);

    /* Store callee-preserved regs x19..x28.  */
    for (r = TCG_REG_X19; r <= TCG_REG_X27; r += 2) {
        int ofs = (r - TCG_REG_X19 + 2) * 8;
        tcg_out_insn(s, ldstpair, STP, r, r + 1, TCG_REG_SP, ofs, 1, 0);
    }
    if (tcg_vregs_all) {
        tcg_out_ld_st_d8_d15(s, false);
    }

    /* Make stack space for TCG locals.  */
    tcg_out_insn(s, addsub_imm, SUBI, TCG_TYPE_I64, TCG_REG_SP, TCG_REG_SP,
                 FRAME_SIZE - PUSH_SIZE);

    /* Inform TCG about how to find TCG locals with register, offset, size.  */
    tcg_set_frame(s, TCG_REG_SP, TCG_STATIC_CALL_ARGS_SIZE,
                  CPU_TEMP_BUF_NLONGS * sizeof(long));

    if (!tcg_use_softmmu) {
        /*
         * Note that XZR cannot be encoded in the address base register slot,
         * as that actually encodes SP.  Depending on the guest, we may need
         * to zero-extend the guest address via the address index register slot,
         * therefore we need to load even a zero guest base into a register.
         */
#ifdef __arm64ec__
        /*
         * ARM64EC's only user mode is x64's, with 64-bit addresses and no
         * guest base: x28 holds the return stack's top (see
         * tcg_target_init).
         */
        g_assert(guest_base == 0);
#endif
        if (tcg_retstack && tcg_retsp_off && tcg_retstack_addr64 &&
            !guest_base) {
            /* Guest addresses don't use it: it holds the return stack. */
            tcg_retstack_reg = TCG_REG_X28;
        } else {
            tcg_out_movi(s, TCG_TYPE_PTR, TCG_REG_GUEST_BASE, guest_base);
        }
        tcg_regset_set_reg(s->reserved_regs, TCG_REG_GUEST_BASE);
    }

    tcg_out_mov(s, TCG_TYPE_PTR, TCG_AREG0, tcg_target_call_iarg_regs[0]);
    tcg_out_pinned_ld(s);
    if (tcg_retstack_reg >= 0) {
        tcg_out_ld(s, TCG_TYPE_I64, tcg_retstack_reg, TCG_AREG0,
                   tcg_retsp_off);
    }
    tcg_out_boundary_ldst(s, true);
    tcg_out_insn(s, bcond_reg, BR, tcg_target_call_iarg_regs[1]);

    /*
     * Return path for goto_ptr. Set return value to 0, a-la exit_tb,
     * and fall through to the rest of the epilogue.
     */
    tcg_code_gen_epilogue = tcg_splitwx_to_rx(s->code_ptr);
    tcg_out_bti(s, BTI_J);
    tcg_out_movi(s, TCG_TYPE_REG, TCG_REG_X0, 0);

    /* TB epilogue */
    tb_ret_addr = tcg_splitwx_to_rx(s->code_ptr);
    tcg_out_bti(s, BTI_J);
    tcg_out_pinned_st(s);
    if (tcg_retstack_reg >= 0) {
        tcg_out_st(s, TCG_TYPE_I64, tcg_retstack_reg, TCG_AREG0,
                   tcg_retsp_off);
    }
    tcg_out_boundary_ldst(s, false);
    if (tcg_retstack_reg >= 0 && tcg_retalign) {
        tcg_out_retstack_walk(s);
    }

    /* Remove TCG locals stack space.  */
    tcg_out_insn(s, addsub_imm, ADDI, TCG_TYPE_I64, TCG_REG_SP, TCG_REG_SP,
                 FRAME_SIZE - PUSH_SIZE);

    /* Restore registers x19..x28.  */
    for (r = TCG_REG_X19; r <= TCG_REG_X27; r += 2) {
        int ofs = (r - TCG_REG_X19 + 2) * 8;
        tcg_out_insn(s, ldstpair, LDP, r, r + 1, TCG_REG_SP, ofs, 1, 0);
    }
    if (tcg_vregs_all) {
        tcg_out_ld_st_d8_d15(s, true);
    }

    /* Pop (FP, LR), restore SP to previous frame.  */
    tcg_out_insn(s, ldstpair, LDP, TCG_REG_FP, TCG_REG_LR,
                 TCG_REG_SP, PUSH_SIZE, 0, 1);
    tcg_out_insn(s, bcond_reg, RET, TCG_REG_LR);

    if (tcg_ecinline && tcg_ec_callout_fn) {
        tcg_out_ec_entries(s);
    }
    if (tcg_use_softmmu && tcg_jc_layout.valid) {
        tcg_out_xpage_stub(s);
    }
}

static void tcg_out_tb_start(TCGContext *s)
{
    tcg_out_bti(s, BTI_J);
    tcg_out_tlb_pin_load(s);
}

static void tcg_out_nop_fill(tcg_insn_unit *p, int count)
{
    int i;
    for (i = 0; i < count; ++i) {
        p[i] = NOP;
    }
}

typedef struct {
    DebugFrameHeader h;
    uint8_t fde_def_cfa[4];
    uint8_t fde_reg_ofs[24];
} DebugFrame;

#define ELF_HOST_MACHINE EM_AARCH64

static const DebugFrame debug_frame = {
    .h.cie.len = sizeof(DebugFrameCIE)-4, /* length after .len member */
    .h.cie.id = -1,
    .h.cie.version = 1,
    .h.cie.code_align = 1,
    .h.cie.data_align = 0x78,             /* sleb128 -8 */
    .h.cie.return_column = TCG_REG_LR,

    /* Total FDE size does not include the "len" member.  */
    .h.fde.len = sizeof(DebugFrame) - offsetof(DebugFrame, h.fde.cie_offset),

    .fde_def_cfa = {
        12, TCG_REG_SP,                 /* DW_CFA_def_cfa sp, ... */
        (FRAME_SIZE & 0x7f) | 0x80,     /* ... uleb128 FRAME_SIZE */
        (FRAME_SIZE >> 7)
    },
    .fde_reg_ofs = {
        0x80 + 28, 9,           /* DW_CFA_offset, x28, -72 */
        0x80 + 27, 10,          /* DW_CFA_offset, x27, -80 */
        0x80 + 26, 11,          /* DW_CFA_offset, x26, -88 */
        0x80 + 25, 12,          /* DW_CFA_offset, x25, -96 */
        0x80 + 24, 13,          /* DW_CFA_offset, x24, -104 */
        0x80 + 23, 14,          /* DW_CFA_offset, x23, -112 */
        0x80 + 22, 15,          /* DW_CFA_offset, x22, -120 */
        0x80 + 21, 16,          /* DW_CFA_offset, x21, -128 */
        0x80 + 20, 17,          /* DW_CFA_offset, x20, -136 */
        0x80 + 19, 18,          /* DW_CFA_offset, x1p, -144 */
        0x80 + 30, 19,          /* DW_CFA_offset, lr, -152 */
        0x80 + 29, 20,          /* DW_CFA_offset, fp, -160 */
    }
};

void tcg_register_jit(const void *buf, size_t buf_size)
{
    tcg_register_jit_int(buf, buf_size, &debug_frame, sizeof(debug_frame));
}

/*
 * Translation artifacts (tcg-cache.h): a recorded site's target, zeroing
 * what a relocation controls, and encoding a new value at a new place.
 */
#define TCG_TARGET_HAS_CACHE

/* An ADRP's consumer: ADD (immediate), or LDR (unsigned offset), scaled. */
static bool cache_adrp_consumer(uint32_t adrp, uint32_t next, int form,
                                int *scale)
{
    if (extract32(next, 5, 5) != (adrp & 31)) {
        return false;
    }
    if (form == TCG_CAPF_ADRP_ADD) {
        *scale = 0;
        return (next & 0x7fc00000) == 0x11000000;
    }
    *scale = extract32(next, 30, 2);
    return (next & 0x3fc00000) == 0x39400000;
}

static uint32_t cache_movw_insns(uint16_t aux)
{
    return ctpop32(aux & TCG_CAP_MOVW_MASK);
}

/* The value a MOVZ or MOVN and its MOVKs build. */
static bool cache_movw_value(const uint32_t *p, uint16_t aux, uint64_t *v)
{
    bool x = aux & TCG_CAP_MOVW_X;
    uint32_t n = cache_movw_insns(aux), seen = 0;
    uint64_t val = 0;

    for (uint32_t i = 0; i < n; i++) {
        uint32_t insn = p[i], want;
        unsigned hw = extract32(insn, 21, 2);
        uint64_t imm = extract32(insn, 5, 16);

        if (i == 0) {
            want = aux & TCG_CAP_MOVW_MOVN ? 0x12800000 : 0x52800000;
        } else {
            want = 0x72800000;
        }
        if ((insn & 0x7f800000) != want || extract32(insn, 31, 1) != x
            || (insn & 31) != (p[0] & 31) || !(aux & (1 << hw))
            || (seen & (1 << hw)) || (!x && hw > 1)) {
            return false;
        }
        seen |= 1 << hw;
        if (i == 0) {
            val = aux & TCG_CAP_MOVW_MOVN ? ~(imm << (hw * 16))
                                          : imm << (hw * 16);
        } else {
            val = (val & ~(0xffffull << (hw * 16))) | imm << (hw * 16);
        }
    }
    *v = x ? val : (uint32_t)val;
    return seen == (aux & TCG_CAP_MOVW_MASK);
}

/*
 * The target or value at site @p (RW), at @pc (RX), as @form encodes it;
 * false if the code there isn't that form.
 */
static bool tcg_cache_decode(const void *p, uintptr_t pc, int form,
                             uint16_t aux, uintptr_t *out)
{
    const uint32_t *w = p;
    uint32_t insn = w[0];
    int scale;

    switch (form) {
    case TCG_CAPF_B26:
        if ((insn & 0x7c000000) != 0x14000000) {
            return false;
        }
        *out = pc + sextract64(insn, 0, 26) * 4;
        return true;
    case TCG_CAPF_BCOND19:
        if ((insn & 0xff000010) != 0x54000000
            && (insn & 0x7e000000) != 0x34000000) {
            return false;
        }
        *out = pc + sextract64(insn, 5, 19) * 4;
        return true;
    case TCG_CAPF_LDRLIT19:
        if ((insn & 0x3b000000) != 0x18000000) {
            return false;
        }
        *out = pc + sextract64(insn, 5, 19) * 4;
        return true;
    case TCG_CAPF_TBZ14:
        if ((insn & 0x7e000000) != 0x36000000) {
            return false;
        }
        *out = pc + sextract64(insn, 5, 14) * 4;
        return true;
    case TCG_CAPF_ADR21:
        if ((insn & 0x9f000000) != 0x10000000) {
            return false;
        }
        *out = pc + sextract64(extract32(insn, 5, 19) << 2
                               | extract32(insn, 29, 2), 0, 21);
        return true;
    case TCG_CAPF_ADRP:
    case TCG_CAPF_ADRP_ADD:
    case TCG_CAPF_ADRP_LDR:
    case TCG_CAPF_RAW_ADRP:
        if ((insn & 0x9f000000) != 0x90000000) {
            return false;
        }
        *out = (pc & ~(uintptr_t)0xfff)
               + (sextract64(extract32(insn, 5, 19) << 2
                             | extract32(insn, 29, 2), 0, 21) << 12);
        if (form == TCG_CAPF_ADRP_ADD || form == TCG_CAPF_ADRP_LDR) {
            if (!cache_adrp_consumer(insn, w[1], form, &scale)) {
                return false;
            }
            *out += extract32(w[1], 10, 12) << scale;
        }
        return true;
    case TCG_CAPF_REL32:
        *out = pc + (int32_t)insn;
        return true;
    case TCG_CAPF_MOVW:
        {
            uint64_t v;

            if (!cache_movw_value(w, aux, &v)) {
                return false;
            }
            *out = v;
            return true;
        }
    case TCG_CAPF_POOL64:
        *out = ldq_he_p(p);
        return true;
    default:
        return false;
    }
}

/* Clear the bits a relocation sets, keeping the rest of the encoding. */
static void tcg_cache_zero(void *p, int form, uint16_t aux)
{
    uint32_t *w = p;

    switch (form) {
    case TCG_CAPF_B26:
        w[0] &= ~0x03ffffffu;
        break;
    case TCG_CAPF_BCOND19:
    case TCG_CAPF_LDRLIT19:
        w[0] &= ~(0x7ffffu << 5);
        break;
    case TCG_CAPF_TBZ14:
        w[0] &= ~(0x3fffu << 5);
        break;
    case TCG_CAPF_ADR21:
    case TCG_CAPF_ADRP:
        w[0] &= ~(0x60000000u | 0x7ffffu << 5);
        break;
    case TCG_CAPF_ADRP_ADD:
    case TCG_CAPF_ADRP_LDR:
        w[0] &= ~(0x60000000u | 0x7ffffu << 5);
        w[1] &= ~(0xfffu << 10);
        break;
    case TCG_CAPF_MOVW:
        for (uint32_t i = 0; i < cache_movw_insns(aux); i++) {
            w[i] &= ~(0xffffu << 5);
        }
        break;
    case TCG_CAPF_POOL64:
        stq_he_p(p, 0);
        break;
    case TCG_CAPF_REL32:
        w[0] = 0;
        break;
    default:
        g_assert_not_reached();
    }
}

/* Encode @value at site @p (RW) at @pc (RX); false if it can't hold it. */
static bool tcg_cache_apply(void *p, uintptr_t pc, int form, uint16_t aux,
                            uintptr_t value)
{
    uint32_t *w = p;
    intptr_t off = value - pc;
    int scale;

    switch (form) {
    case TCG_CAPF_B26:
        if ((off & 3) || off != sextract64(off, 0, 28)) {
            return false;
        }
        w[0] = deposit32(w[0], 0, 26, off >> 2);
        return true;
    case TCG_CAPF_BCOND19:
    case TCG_CAPF_LDRLIT19:
        if ((off & 3) || off != sextract64(off, 0, 21)) {
            return false;
        }
        w[0] = deposit32(w[0], 5, 19, off >> 2);
        return true;
    case TCG_CAPF_TBZ14:
        if ((off & 3) || off != sextract64(off, 0, 16)) {
            return false;
        }
        w[0] = deposit32(w[0], 5, 14, off >> 2);
        return true;
    case TCG_CAPF_ADR21:
        if (off != sextract64(off, 0, 21)) {
            return false;
        }
        w[0] = deposit32(deposit32(w[0], 29, 2, off), 5, 19, off >> 2);
        return true;
    case TCG_CAPF_ADRP:
    case TCG_CAPF_ADRP_ADD:
    case TCG_CAPF_ADRP_LDR:
        off = (intptr_t)(value >> 12) - (intptr_t)(pc >> 12);
        if (off != sextract64(off, 0, 21)) {
            return false;
        }
        if (form == TCG_CAPF_ADRP) {
            if (value & 0xfff) {
                return false;
            }
        } else {
            if (!cache_adrp_consumer(w[0], w[1], form, &scale)
                || (value & 0xfff & ((1 << scale) - 1))) {
                return false;
            }
            w[1] = deposit32(w[1], 10, 12, (value & 0xfff) >> scale);
        }
        w[0] = deposit32(deposit32(w[0], 29, 2, off), 5, 19, off >> 2);
        return true;
    case TCG_CAPF_MOVW:
        {
            uint32_t n = cache_movw_insns(aux), tmp[4];
            uint64_t got;

            for (uint32_t i = 0; i < n; i++) {
                unsigned sh = extract32(w[i], 21, 2) * 16;
                uint64_t v = i == 0 && (aux & TCG_CAP_MOVW_MOVN)
                             ? ~(uint64_t)value : value;

                tmp[i] = deposit32(w[i], 5, 16, v >> sh);
            }
            if (!cache_movw_value(tmp, aux, &got) || got != value) {
                return false;
            }
            memcpy(w, tmp, n * 4);
            return true;
        }
    case TCG_CAPF_POOL64:
        stq_he_p(p, value);
        return true;
    case TCG_CAPF_REL32:
        if (off != (int32_t)off) {
            return false;
        }
        w[0] = off;
        return true;
    default:
        return false;
    }
}

/*
 * The verifier: whether the insn at @pc is PC-relative, with its target;
 * and the start of a MOVZ/MOVN group, with its length and value.
 */
static bool tcg_cache_insn_pcrel(const uint32_t *w, uintptr_t pc,
                                 uintptr_t *target)
{
    static const int forms[] = {
        TCG_CAPF_B26, TCG_CAPF_BCOND19, TCG_CAPF_LDRLIT19, TCG_CAPF_TBZ14,
        TCG_CAPF_ADR21, TCG_CAPF_RAW_ADRP,
    };

    for (int i = 0; i < ARRAY_SIZE(forms); i++) {
        if (tcg_cache_decode(w, pc, forms[i], 0, target)) {
            return true;
        }
    }
    return false;
}

static int tcg_cache_insn_movw(const uint32_t *w, int avail, uint64_t *v)
{
    uint32_t insn = w[0];
    bool x = extract32(insn, 31, 1);
    uint16_t aux;
    int n;

    if ((insn & 0x7f800000) == 0x52800000) {
        aux = 0;
    } else if ((insn & 0x7f800000) == 0x12800000) {
        aux = TCG_CAP_MOVW_MOVN;
    } else {
        return 0;
    }
    aux |= (x ? TCG_CAP_MOVW_X : 0) | 1 << extract32(insn, 21, 2);
    for (n = 1; n < avail && n < 4; n++) {
        uint32_t k = w[n];

        if ((k & 0x7f800000) != 0x72800000 || (k & 31) != (insn & 31)
            || extract32(k, 31, 1) != x) {
            break;
        }
        aux |= 1 << extract32(k, 21, 2);
    }
    if (!cache_movw_value(w, aux, v)) {
        return 1;
    }
    return n;
}
