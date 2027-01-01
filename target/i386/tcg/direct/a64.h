/*
 * x86 direct translator: AArch64 instruction encoding
 *
 * Each function returns one instruction word.  Registers are 0-31 (31 is
 * XZR or SP by context); SF selects the 64-bit form.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef XTD_A64_H
#define XTD_A64_H

enum {
    A64_EQ, A64_NE, A64_HS, A64_LO, A64_MI, A64_PL, A64_VS, A64_VC,
    A64_HI, A64_LS, A64_GE, A64_LT, A64_GT, A64_LE, A64_AL, A64_NV,
};

enum { A64_LSL, A64_LSR, A64_ASR };

#define A64_ZR 31

static inline uint32_t a64_sf(bool sf)
{
    return sf ? 1u << 31 : 0;
}

/* ADD/SUB/ADDS/SUBS (shifted register): OP 0 add, 1 adds, 2 sub, 3 subs */
static inline uint32_t a64_addsub_r(int op, bool sf, int rd, int rn, int rm,
                                    int shift, int amount)
{
    static const uint32_t base[4] = {
        0x0b000000, 0x2b000000, 0x4b000000, 0x6b000000,
    };
    return base[op] | a64_sf(sf) | (shift << 22) | (rm << 16) |
           (amount << 10) | (rn << 5) | rd;
}

/* ADD/SUB/ADDS/SUBS (immediate, 0-4095, optionally << 12) */
static inline uint32_t a64_addsub_i(int op, bool sf, int rd, int rn,
                                    uint32_t imm12, bool lsl12)
{
    static const uint32_t base[4] = {
        0x11000000, 0x31000000, 0x51000000, 0x71000000,
    };
    return base[op] | a64_sf(sf) | (lsl12 << 22) | (imm12 << 10) |
           (rn << 5) | rd;
}

/* Logical (shifted register): OP 0 and, 1 orr, 2 eor, 3 ands */
static inline uint32_t a64_logic_r(int op, bool sf, int rd, int rn, int rm)
{
    static const uint32_t base[4] = {
        0x0a000000, 0x2a000000, 0x4a000000, 0x6a000000,
    };
    return base[op] | a64_sf(sf) | (rm << 16) | (rn << 5) | rd;
}

static inline bool a64_is_mask(uint64_t v)
{
    return v && ((v + 1) & v) == 0;
}

static inline bool a64_is_shifted_mask(uint64_t v)
{
    return v && a64_is_mask((v - 1) | v);
}

/*
 * The bitmask-immediate encoding of VALUE at width 32 or 64 (LLVM's
 * algorithm), as N:immr:imms in bits 22:10 of a logical (immediate)
 * instruction; false if VALUE has none.
 */
static inline bool a64_limm(uint64_t value, bool sf, uint32_t *enc)
{
    uint64_t imm = sf ? value : (value & 0xffffffffu) | (value << 32);
    unsigned size = 64, i, cto, immr, n;
    uint64_t mask, nimms;

    if (imm == 0 || imm == ~0ull) {
        return false;
    }
    do {
        size /= 2;
        mask = (1ull << size) - 1;
        if ((imm & mask) != ((imm >> size) & mask)) {
            size *= 2;
            break;
        }
    } while (size > 2);
    mask = ~0ull >> (64 - size);
    imm &= mask;
    if (a64_is_shifted_mask(imm)) {
        i = __builtin_ctzll(imm);
        cto = __builtin_ctzll(~(imm >> i));
    } else {
        unsigned clo;

        imm |= ~mask;
        if (!a64_is_shifted_mask(~imm)) {
            return false;
        }
        clo = __builtin_clzll(~imm);
        i = 64 - clo;
        cto = clo + __builtin_ctzll(~imm) - (64 - size);
    }
    immr = (size - i) & (size - 1);
    nimms = ~(uint64_t)(size - 1) << 1;
    nimms |= cto - 1;
    n = ((nimms >> 6) & 1) ^ 1;
    *enc = (n << 22) | (immr << 16) | ((nimms & 0x3f) << 10);
    return true;
}

/* Logical (immediate), ENC from a64_limm: OP as a64_logic_r */
static inline uint32_t a64_logic_i(int op, bool sf, int rd, int rn,
                                   uint32_t enc)
{
    static const uint32_t base[4] = {
        0x12000000, 0x32000000, 0x52000000, 0x72000000,
    };
    return base[op] | a64_sf(sf) | enc | (rn << 5) | rd;
}

/* MADD rd = ra + rn * rm (ra 31: MUL) */
static inline uint32_t a64_madd(bool sf, int rd, int rn, int rm, int ra)
{
    return 0x1b000000 | a64_sf(sf) | (rm << 16) | (ra << 10) | (rn << 5) |
           rd;
}

/* UBFM / SBFM / BFM: OP 0 sbfm, 1 bfm, 2 ubfm */
static inline uint32_t a64_bitfield(int op, bool sf, int rd, int rn,
                                    unsigned immr, unsigned imms)
{
    static const uint32_t base[3] = { 0x13000000, 0x33000000, 0x53000000 };
    return base[op] | a64_sf(sf) | ((uint32_t)sf << 22) | (immr << 16) |
           (imms << 10) | (rn << 5) | rd;
}

static inline uint32_t a64_lsr_i(bool sf, int rd, int rn, unsigned sh)
{
    return a64_bitfield(2, sf, rd, rn, sh, sf ? 63 : 31);
}

static inline uint32_t a64_asr_i(bool sf, int rd, int rn, unsigned sh)
{
    return a64_bitfield(0, sf, rd, rn, sh, sf ? 63 : 31);
}

static inline uint32_t a64_lsl_i(bool sf, int rd, int rn, unsigned sh)
{
    unsigned w = sf ? 64 : 32;

    return a64_bitfield(2, sf, rd, rn, (w - sh) % w, w - 1 - sh);
}

/* MOVZ / MOVK / MOVN: OP 0 movn, 2 movz, 3 movk */
static inline uint32_t a64_movw(int op, bool sf, int rd, uint16_t imm,
                                int hw)
{
    return 0x12800000 | a64_sf(sf) | (op << 29) | (hw << 21) |
           ((uint32_t)imm << 5) | rd;
}

static inline uint32_t a64_mov_r(bool sf, int rd, int rm)
{
    return a64_logic_r(1, sf, rd, A64_ZR, rm);
}

/* CSINC rd = cond ? rn : rm + 1 (CSET rd, c = CSINC rd, zr, zr, !c) */
static inline uint32_t a64_csinc(bool sf, int rd, int rn, int rm, int cond)
{
    return 0x1a800400 | a64_sf(sf) | (rm << 16) | (cond << 12) | (rn << 5) |
           rd;
}

/* CSNEG rd = cond ? rn : -rm */
static inline uint32_t a64_csneg(bool sf, int rd, int rn, int rm, int cond)
{
    return 0x5a800400 | a64_sf(sf) | (rm << 16) | (cond << 12) | (rn << 5) |
           rd;
}

/* CSEL rd = cond ? rn : rm */
static inline uint32_t a64_csel(bool sf, int rd, int rn, int rm, int cond)
{
    return 0x1a800000 | a64_sf(sf) | (rm << 16) | (cond << 12) | (rn << 5) |
           rd;
}

/* RMIF xn, #rot, #mask (FEAT_FlagM): (xn ROR rot)[3:0] into NZCV under MASK */
static inline uint32_t a64_rmif(int rn, unsigned rot, unsigned mask)
{
    return 0xba000400 | (rot << 15) | (rn << 5) | mask;
}

/*
 * AXFLAG (FEAT_FlagM2): an FP compare's flags into x86's, C as !CF: less
 * 0000, equal 0110, greater 0010, unordered 0100
 */
static inline uint32_t a64_axflag(void)
{
    return 0xd500405f;
}

/* SETF8/SETF16 wn (FEAT_FlagM): N, Z, V of an 8- or 16-bit result; C kept */
static inline uint32_t a64_setf(bool sixteen, int rn)
{
    return 0x3a00080d | ((uint32_t)sixteen << 14) | (rn << 5);
}

/* CCMP xn, #imm5, #nzcv, cond: CMP if COND, else NZCV */
static inline uint32_t a64_ccmp_i(bool sf, int rn, unsigned imm5,
                                  unsigned nzcv, int cond)
{
    return 0x7a400800 | a64_sf(sf) | (imm5 << 16) | (cond << 12) |
           (rn << 5) | nzcv;
}

/* LSLV/LSRV/ASRV: OP 0, 1, 2 (the count is taken modulo the width) */
static inline uint32_t a64_shiftv(int op, bool sf, int rd, int rn, int rm)
{
    return 0x1ac02000 | a64_sf(sf) | (rm << 16) | (op << 10) | (rn << 5) | rd;
}

/* ADC/ADCS/SBC/SBCS: OP as a64_addsub_r (bit 1 subtract, bit 0 S) */
static inline uint32_t a64_adc(int op, bool sf, int rd, int rn, int rm)
{
    return 0x1a000000 | ((uint32_t)op << 29) | a64_sf(sf) | (rm << 16) |
           (rn << 5) | rd;
}

/* ORN rd, rn, rm (MVN rd, rm: rn = zr) */
static inline uint32_t a64_orn(bool sf, int rd, int rn, int rm)
{
    return 0x2a200000 | a64_sf(sf) | (rm << 16) | (rn << 5) | rd;
}

/* BIC rd, rn, rm */
static inline uint32_t a64_bic(bool sf, int rd, int rn, int rm)
{
    return 0x0a200000 | a64_sf(sf) | (rm << 16) | (rn << 5) | rd;
}

/* BICS rd, rn, rm: N and Z of the result, C and V 0 */
static inline uint32_t a64_bics(bool sf, int rd, int rn, int rm)
{
    return 0x6a200000 | a64_sf(sf) | (rm << 16) | (rn << 5) | rd;
}

/* SMULH xd, xn, xm and SMULL xd, wn, wm */
static inline uint32_t a64_smulh(int rd, int rn, int rm)
{
    return 0x9b407c00 | (rm << 16) | (rn << 5) | rd;
}

static inline uint32_t a64_smull(int rd, int rn, int rm)
{
    return 0x9b207c00 | (rm << 16) | (rn << 5) | rd;
}

/* ADD/SUB(S) (extended register): EXT 4 sxtb, 5 sxth, 6 sxtw; RN not zr */
static inline uint32_t a64_addsub_x(int op, bool sf, int rd, int rn, int rm,
                                    int ext)
{
    return 0x0b200000 | ((uint32_t)op << 29) | a64_sf(sf) | (rm << 16) |
           (ext << 13) | (rn << 5) | rd;
}

/* UMULH xd, xn, xm and UMULL xd, wn, wm */
static inline uint32_t a64_umulh(int rd, int rn, int rm)
{
    return 0x9bc07c00 | (rm << 16) | (rn << 5) | rd;
}

static inline uint32_t a64_umull(int rd, int rn, int rm)
{
    return 0x9ba07c00 | (rm << 16) | (rn << 5) | rd;
}

/* MSUB rd = ra - rn * rm */
static inline uint32_t a64_msub(bool sf, int rd, int rn, int rm, int ra)
{
    return 0x1b008000 | a64_sf(sf) | (rm << 16) | (ra << 10) | (rn << 5) |
           rd;
}

/* UDIV/SDIV: SGN for SDIV (a zero divisor gives 0) */
static inline uint32_t a64_div(bool sgn, bool sf, int rd, int rn, int rm)
{
    return 0x1ac00800 | a64_sf(sf) | (rm << 16) | ((uint32_t)sgn << 10) |
           (rn << 5) | rd;
}

/* RORV (the count taken modulo the width) */
static inline uint32_t a64_rorv(bool sf, int rd, int rn, int rm)
{
    return 0x1ac02c00 | a64_sf(sf) | (rm << 16) | (rn << 5) | rd;
}

/* ROR rd, rn, #SH (EXTR rd, rn, rn, #SH) */
static inline uint32_t a64_ror_i(bool sf, int rd, int rn, unsigned sh)
{
    return 0x13800000 | a64_sf(sf) | ((uint32_t)sf << 22) | (rn << 16) |
           (sh << 10) | (rn << 5) | rd;
}

/*
 * One-source data processing: OP 0 rbit, 2 rev (32), 3 rev (64), 4 clz,
 * 7 cnt (CSSC)
 */
static inline uint32_t a64_dp1(int op, bool sf, int rd, int rn)
{
    return 0x5ac00000 | a64_sf(sf) | (op << 10) | (rn << 5) | rd;
}

static inline uint32_t a64_cfinv(void)
{
    return 0xd500401f;
}

/*
 * Ordered loads and stores.  SIZE is log2 of the bytes.
 * LDAPR/STLR: [rn]; LDAPUR/STLUR (FEAT_LRCPC2): [rn, #imm9].
 */
static inline uint32_t a64_ldapr(int size, int rt, int rn)
{
    return 0x38bfc000 | ((uint32_t)size << 30) | (rn << 5) | rt;
}

static inline uint32_t a64_stlr(int size, int rt, int rn)
{
    return 0x089ffc00 | ((uint32_t)size << 30) | (rn << 5) | rt;
}

/* LDAPUR/STLUR, zero-extending: OPC 0 store, 1 load */
static inline uint32_t a64_ldapur(int size, bool load, int rt, int rn,
                                  int imm9)
{
    return 0x19000000 | ((uint32_t)size << 30) | ((uint32_t)load << 22) |
           ((imm9 & 0x1ff) << 12) | (rn << 5) | rt;
}

/* Plain LDUR/STUR (unscaled, imm9) */
static inline uint32_t a64_ldur(int size, bool load, int rt, int rn, int imm9)
{
    return 0x38000000 | ((uint32_t)size << 30) | ((uint32_t)load << 22) |
           ((imm9 & 0x1ff) << 12) | (rn << 5) | rt;
}

/* CRC32CX Wd, Wn, Xm */
static inline uint32_t a64_crc32cx(int rd, int rn, int rm)
{
    return 0x9ac05c00 | (rm << 16) | (rn << 5) | rd;
}

/* CRC32C{B,H,W,X} Wd, Wn, Rm: SIZE 0-3 */
static inline uint32_t a64_crc32c(int size, int rd, int rn, int rm)
{
    return 0x1ac05000 | ((uint32_t)(size == 3) << 31) | (size << 10) |
           (rm << 16) | (rn << 5) | rd;
}

/* PRFUM: prefetch operation PRFOP for [Rn, #imm9] (unscaled) */
static inline uint32_t a64_prfum(int prfop, int rn, int imm9)
{
    return 0xf8800000 | ((imm9 & 0x1ff) << 12) | (rn << 5) | prfop;
}

/* Plain LDR/STR (unsigned offset, scaled by the size), zero-extending */
static inline uint32_t a64_ldst_u(int size, bool load, int rt, int rn,
                                  uint32_t off)
{
    return 0x39000000 | ((uint32_t)size << 30) | ((uint32_t)load << 22) |
           ((off >> size) << 10) | (rn << 5) | rt;
}

/* UMAX Xd, Xn, Xm (CSSC) */
static inline uint32_t a64_umax(int rd, int rn, int rm)
{
    return 0x9ac06400 | (rm << 16) | (rn << 5) | rd;
}

/* MRS Xt, CNTVCT_EL0 */
static inline uint32_t a64_mrs_cntvct(int rt)
{
    return 0xd53be040 | rt;
}

/* MRS Xt, FPSR and MSR FPSR, Xt */
static inline uint32_t a64_mrs_fpsr(int rt)
{
    return 0xd53b4420 | rt;
}

static inline uint32_t a64_msr_fpsr(int rt)
{
    return 0xd51b4420 | rt;
}

/* MSR FPCR, Xt */
static inline uint32_t a64_msr_fpcr(int rt)
{
    return 0xd51b4400 | rt;
}

/* Plain LDR/STR [rn, rm, lsl #size] (register offset, scaled when S) */
static inline uint32_t a64_ldst_rr(int size, bool load, int rt, int rn,
                                   int rm, bool s)
{
    return 0x38206800 | ((uint32_t)size << 30) | ((uint32_t)load << 22) |
           (rm << 16) | ((uint32_t)s << 12) | (rn << 5) | rt;
}

/* LDR (literal), 64-bit, OFFSET in bytes from this instruction */
static inline uint32_t a64_ldr_lit(int rt, int offset)
{
    return 0x58000000 | (((offset >> 2) & 0x7ffff) << 5) | rt;
}

static inline uint32_t a64_b(int offset)
{
    return 0x14000000 | ((offset >> 2) & 0x3ffffff);
}

static inline uint32_t a64_nop(void)
{
    return 0xd503201f;
}

/*
 * A branch to OFFSET, or a NOP where that is the next instruction: an
 * always-taken branch to the next word is mispredicted on some cores.
 */
static inline uint32_t a64_bl(int offset)
{
    return 0x94000000 | ((offset / 4) & 0x3ffffff);
}

static inline uint32_t a64_b_or_nop(int offset)
{
    return offset == 4 ? a64_nop() : a64_b(offset);
}

static inline uint32_t a64_bcond(int cond, int offset)
{
    return 0x54000000 | (((offset >> 2) & 0x7ffff) << 5) | cond;
}

static inline uint32_t a64_tbnz(int rt, int bit, int offset)
{
    return 0x37000000 | ((uint32_t)(bit >> 5) << 31) | ((bit & 31) << 19) |
           (((offset >> 2) & 0x3fff) << 5) | rt;
}

/* STR Xt, [Xn, #imm9]! (pre-index) and LDR Xt, [Xn], #imm9 (post-index) */
static inline uint32_t a64_str_pre(int rt, int rn, int imm9)
{
    return 0xf8000c00 | ((imm9 & 0x1ff) << 12) | (rn << 5) | rt;
}

static inline uint32_t a64_ldr_post(int rt, int rn, int imm9)
{
    return 0xf8400400 | ((imm9 & 0x1ff) << 12) | (rn << 5) | rt;
}

/* STR Wt, [Xn, #imm9]! (pre-index) */
static inline uint32_t a64_str_pre_w(int rt, int rn, int imm9)
{
    return 0xb8000c00 | ((imm9 & 0x1ff) << 12) | (rn << 5) | rt;
}

/* LDR Wt, [Xn], #imm9 (post-index) */
static inline uint32_t a64_ldr_post_w(int rt, int rn, int imm9)
{
    return 0xb8400400 | ((imm9 & 0x1ff) << 12) | (rn << 5) | rt;
}

/* STRB/STRH/STR Wt/STR Xt (SIZE 0-3), [Xn], #imm9 (post-index) */
static inline uint32_t a64_str_post_sz(int size, int rt, int rn, int imm9)
{
    return 0x38000400 | ((uint32_t)size << 30) | ((imm9 & 0x1ff) << 12) |
           (rn << 5) | rt;
}

/* STP Xt, Xt2, [Xn, #imm]! (pre-index) and LDP Xt, Xt2, [Xn], #imm (post) */
static inline uint32_t a64_stp_pre(int rt, int rt2, int rn, int imm)
{
    return 0xa9800000 | (((imm / 8) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) |
           rt;
}

static inline uint32_t a64_ldp_post(int rt, int rt2, int rn, int imm)
{
    return 0xa8c00000 | (((imm / 8) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) |
           rt;
}

/* LDP Xt, Xt2, [Xn] */
static inline uint32_t a64_ldp(int rt, int rt2, int rn)
{
    return 0xa9400000 | (rt2 << 10) | (rn << 5) | rt;
}

/* ADR Xd, OFFSET from this instruction */
static inline uint32_t a64_adr(int rd, int offset)
{
    return 0x10000000 | ((offset & 3) << 29) |
           (((offset >> 2) & 0x7ffff) << 5) | rd;
}

/* EOR/ORR/AND (shifted register) with a shift: OP as a64_logic_r */
static inline uint32_t a64_logic_rs(int op, bool sf, int rd, int rn, int rm,
                                    int shift, int amount)
{
    return a64_logic_r(op, sf, rd, rn, rm) | (shift << 22) | (amount << 10);
}

static inline uint32_t a64_br_ret(int rn)
{
    return 0xd65f0000 | (rn << 5);
}

/* TBZ / TBNZ: NZ selects TBNZ */
static inline uint32_t a64_tb(bool nz, int rt, int bit, int offset)
{
    return (nz ? 0x37000000 : 0x36000000) | ((uint32_t)(bit >> 5) << 31) |
           ((bit & 31) << 19) | (((offset >> 2) & 0x3fff) << 5) | rt;
}

/* CBZ / CBNZ: NZ selects CBNZ */
static inline uint32_t a64_cb(bool nz, bool sf, int rt, int offset)
{
    return (nz ? 0x35000000 : 0x34000000) | a64_sf(sf) |
           (((offset >> 2) & 0x7ffff) << 5) | rt;
}

static inline uint32_t a64_br(int rn)
{
    return 0xd61f0000 | (rn << 5);
}

static inline uint32_t a64_blr(int rn)
{
    return 0xd63f0000 | (rn << 5);
}

/* MRS Xt, NZCV */
static inline uint32_t a64_mrs_nzcv(int rt)
{
    return 0xd53b4200 | rt;
}

static inline uint32_t a64_msr_nzcv(int rt)
{
    return 0xd51b4200 | rt;
}

/*
 * AdvSIMD and FP.  Vector registers are 0-31; .16b and .4s forms, 128 bits.
 */

/* LDR/STR (SIMD&FP, unscaled imm9): SIZE 2 S, 4 Q */
static inline uint32_t a64_vldur(int size, bool load, int vt, int rn, int imm9)
{
    uint32_t opc = size == 4 ? (load ? 3 : 2) : (load ? 1 : 0);
    uint32_t sz = size == 4 ? 0 : size;

    return 0x3c000000 | (sz << 30) | (opc << 22) | ((imm9 & 0x1ff) << 12) |
           (rn << 5) | vt;
}

/* LDR/STR (SIMD&FP, unsigned offset scaled by the size): SIZE 2 S, 4 Q */
static inline uint32_t a64_vldst_u(int size, bool load, int vt, int rn,
                                   uint32_t off)
{
    uint32_t opc = size == 4 ? (load ? 3 : 2) : (load ? 1 : 0);
    uint32_t sz = size == 4 ? 0 : size;

    return 0x3d000000 | (sz << 30) | (opc << 22) | ((off >> size) << 10) |
           (rn << 5) | vt;
}

/* LDR Qt, literal */
static inline uint32_t a64_vldr_lit_q(int vt, int offset)
{
    return 0x9c000000 | (((offset >> 2) & 0x7ffff) << 5) | vt;
}

/* FMOV between a general register and the low element: TO_V, SF 64-bit */
static inline uint32_t a64_fmov_gv(bool to_v, bool sf, int rd, int rn)
{
    return (sf ? 0x9e660000 : 0x1e260000) | (to_v ? 1u << 16 : 0) |
           (rn << 5) | rd;
}

/* FMOV Sd, Sn: the low 32 bits, the rest of Vd zeroed */
static inline uint32_t a64_fmov_s(int rd, int rn)
{
    return 0x1e204000 | (rn << 5) | rd;
}

/* Three-same, 128-bit: OP 0 and, 1 orr (mov), 2 eor, 3 add.4s */
static inline uint32_t a64_v3(int op, int rd, int rn, int rm)
{
    static const uint32_t base[4] = {
        0x4e201c00, 0x4ea01c00, 0x6e201c00, 0x4ea08400,
    };
    return base[op] | (rm << 16) | (rn << 5) | rd;
}

static inline uint32_t a64_vmov(int rd, int rn)
{
    return a64_v3(1, rd, rn, rn);
}

/* TBL Vd.16b, { Vn.16b }, Vm.16b */
static inline uint32_t a64_tbl(int rd, int rn, int rm)
{
    return 0x4e000000 | (rm << 16) | (rn << 5) | rd;
}

/* EXT Vd.16b, Vn.16b, Vm.16b, #IMM: bytes IMM.. of Vn, then Vm's */
static inline uint32_t a64_ext(int rd, int rn, int rm, int imm)
{
    return 0x6e000000 | (rm << 16) | (imm << 11) | (rn << 5) | rd;
}

/* REV64 Vd.4s, Vn.4s */
static inline uint32_t a64_rev64_4s(int rd, int rn)
{
    return 0x4ea00800 | (rn << 5) | rd;
}

/* MOVI Vd.16b, #IMM8 */
static inline uint32_t a64_movi16b(int rd, uint8_t imm)
{
    return 0x4f00e400 | ((uint32_t)(imm >> 5) << 16) | ((imm & 31) << 5) | rd;
}

/* UMOV Wd, Vn.s[LANE] */
static inline uint32_t a64_umov_s(int rd, int rn, int lane)
{
    return 0x0e043c00 | (lane << 19) | (rn << 5) | rd;
}

/* DUP Sd, Vn.s[LANE] (the scalar form: the rest of Vd zeroed) */
static inline uint32_t a64_dup_s(int rd, int rn, int lane)
{
    return 0x5e040400 | (lane << 19) | (rn << 5) | rd;
}

/* FMOV Dd, Dn: the low 64 bits, the rest of Vd zeroed */
static inline uint32_t a64_fmov_d(int rd, int rn)
{
    return 0x1e604000 | (rn << 5) | rd;
}

/* ZIP1/ZIP2 Vd, Vn, Vm: SIZE log2 of the element (0 .16b to 3 .2d) */
static inline uint32_t a64_zip(bool two, int size, int rd, int rn, int rm)
{
    return 0x4e003800 | ((uint32_t)two << 14) | (size << 22) | (rm << 16) |
           (rn << 5) | rd;
}

/* CMEQ Vd, Vn, Vm (register), 128-bit: SIZE as a64_zip */
static inline uint32_t a64_cmeq(int size, int rd, int rn, int rm)
{
    return 0x6e208c00 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/* ADD Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_vadd(int size, int rd, int rn, int rm)
{
    return 0x4e208400 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/* SUB Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_vsub(int size, int rd, int rn, int rm)
{
    return 0x6e208400 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/* BIC Vd.16b, Vn.16b, Vm.16b: Vn & ~Vm */
static inline uint32_t a64_vbic(int rd, int rn, int rm)
{
    return 0x4e601c00 | (rm << 16) | (rn << 5) | rd;
}

/* TBL Vd.16b, { Vn.16b, Vn+1.16b }, Vm.16b */
static inline uint32_t a64_tbl2(int rd, int rn, int rm)
{
    return 0x4e002000 | (rm << 16) | (rn << 5) | rd;
}

/* UMOV Wd, Vn.h[LANE] */
static inline uint32_t a64_umov_h(int rd, int rn, int lane)
{
    return 0x0e023c00 | (lane << 18) | (rn << 5) | rd;
}

/* CMLT Vd, Vn, #0, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_cmlt0(int size, int rd, int rn)
{
    return 0x4e20a800 | (size << 22) | (rn << 5) | rd;
}

/* CMGE Vd, Vn, #0, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_cmge0(int size, int rd, int rn)
{
    return 0x6e208800 | (size << 22) | (rn << 5) | rd;
}

/* LD1 {Vt.s}[LANE], [Xn] (SIZE 2) and LD1 {Vt.d}[LANE], [Xn] (SIZE 3) */
static inline uint32_t a64_ld1_lane(int size, int rt, int lane, int rn)
{
    if (size == 2) {
        return 0x0d408000 | ((uint32_t)(lane >> 1) << 30) |
               ((lane & 1) << 12) | (rn << 5) | rt;
    }
    return 0x0d408400 | ((uint32_t)lane << 30) | (rn << 5) | rt;
}

/* UMOV Wd, Vn.T[LANE] (Xd for SIZE 3): an element of 8 << SIZE bits */
static inline uint32_t a64_umov(int size, int rd, int rn, int lane)
{
    return 0x0e003c00 | ((uint32_t)(size == 3) << 30) |
           ((((lane << 1) | 1) << size) << 16) | (rn << 5) | rd;
}

/* DUP Vd, Vn.T[LANE], scalar: the element alone, the rest of Vd zeroed */
static inline uint32_t a64_dup_e(int size, int rd, int rn, int lane)
{
    return 0x5e000400 | ((((lane << 1) | 1) << size) << 16) | (rn << 5) | rd;
}

/* UMOV Xd, Vn.d[LANE] */
static inline uint32_t a64_umov_d(int rd, int rn, int lane)
{
    return 0x4e083c00 | (lane << 20) | (rn << 5) | rd;
}

/* ADD Xd, Xn, Wm, SXTW #AMT */
static inline uint32_t a64_add_sxtw(int rd, int rn, int rm, int amt)
{
    return 0x8b20c000 | (rm << 16) | (amt << 10) | (rn << 5) | rd;
}

/* ADDV (SIZE 0 b, 1 h, 2 s; 128-bit); ADDP Dd, Vn.2d */
static inline uint32_t a64_addv(int size, int rd, int rn)
{
    return 0x4e31b800 | (size << 22) | (rn << 5) | rd;
}

/* CNT Vd.8b, Vn.8b; ADDV Bd, Vn.8b */
static inline uint32_t a64_cnt_8b(int rd, int rn)
{
    return 0x0e205800 | (rn << 5) | rd;
}

static inline uint32_t a64_addv_8b(int rd, int rn)
{
    return 0x0e31b800 | (rn << 5) | rd;
}

static inline uint32_t a64_addp_d(int rd, int rn)
{
    return 0x5ef1b800 | (rn << 5) | rd;
}

/* INS Vd.d[DI], Vn.d[NI] */
static inline uint32_t a64_ins_d(int rd, int di, int rn, int ni)
{
    return 0x6e000400 | ((uint32_t)(di << 4 | 8) << 16) | (ni << 14) |
           (rn << 5) | rd;
}

/* INS Vd.s[DI], Vn.s[NI] */
static inline uint32_t a64_ins_s(int rd, int di, int rn, int ni)
{
    return 0x6e000400 | ((uint32_t)(di << 3 | 4) << 16) | (ni << 13) |
           (rn << 5) | rd;
}

/*
 * Scalar FP, single or double (DBL).  Under FPCR.NEP the other elements of
 * the destination are those of Rn (two sources) or of Rd (one source).
 */

/* Two sources: OP 0 FMUL, 1 FDIV, 2 FADD, 3 FSUB, 4 FMAX, 5 FMIN */
static inline uint32_t a64_fp2(int op, bool dbl, int rd, int rn, int rm)
{
    return 0x1e200800 | ((uint32_t)dbl << 22) | (rm << 16) | (op << 12) |
           (rn << 5) | rd;
}

/*
 * Three sources: OP 0 FMADD (ra + rn * rm), 1 FMSUB (ra - rn * rm), 2 FNMADD
 * (-ra - rn * rm), 3 FNMSUB (-ra + rn * rm); one rounding.  Under FPCR.NEP
 * the other elements are those of Ra.
 */
static inline uint32_t a64_fp3(int op, bool dbl, int rd, int rn, int rm,
                               int ra)
{
    return 0x1f000000 | ((uint32_t)dbl << 22) | ((op >> 1) << 21) |
           (rm << 16) | ((op & 1) << 15) | (ra << 10) | (rn << 5) | rd;
}

/* One source, of type DBL: OP 3 FSQRT, 4 FCVT to single, 5 to double */
static inline uint32_t a64_fp1(int op, bool dbl, int rd, int rn)
{
    return 0x1e204000 | ((uint32_t)dbl << 22) | (op << 15) | (rn << 5) | rd;
}

/* FCSEL Sd, Sn, Sm, COND, or of Dd (DBL) */
static inline uint32_t a64_fcsel(bool dbl, int rd, int rn, int rm, int cond)
{
    return 0x1e200c00 | ((uint32_t)dbl << 22) | (rm << 16) | (cond << 12) |
           (rn << 5) | rd;
}

/* FCMP / FCMPE (E: signaling) Rn, Rm */
static inline uint32_t a64_fcmp(bool dbl, bool e, int rn, int rm)
{
    return 0x1e202000 | ((uint32_t)dbl << 22) | (rm << 16) | (rn << 5) |
           ((uint32_t)e << 4);
}

/* FCCMP / FCCMPE Rn, Rm, #NZCV, COND: FCMP if COND, else NZCV */
static inline uint32_t a64_fccmp(bool dbl, bool e, int rn, int rm,
                                 unsigned nzcv, int cond)
{
    return 0x1e200400 | ((uint32_t)dbl << 22) | (rm << 16) | (cond << 12) |
           (rn << 5) | ((uint32_t)e << 4) | nzcv;
}

/* SCVTF Sd/Dd, Wn/Xn (SF) */
/* UCVTF Sd/Dd, Xn */
static inline uint32_t a64_ucvtf_x(bool dbl, int rd, int rn)
{
    return 0x9e230000 | dbl << 22 | rn << 5 | rd;
}

static inline uint32_t a64_scvtf(bool sf, bool dbl, int rd, int rn)
{
    return 0x1e220000 | a64_sf(sf) | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/* FCVTZS Wd/Xd (SF), Sn/Dn */
static inline uint32_t a64_fcvtzs(bool sf, bool dbl, int rd, int rn)
{
    return 0x1e380000 | a64_sf(sf) | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/*
 * Vector FP, 128 bits, .4s or .2d (DBL): OP 0 FADD, 1 FSUB, 2 FMUL,
 * 3 FDIV, 4 FMAX, 5 FMIN
 */
static inline uint32_t a64_vfp3(int op, bool dbl, int rd, int rn, int rm)
{
    static const uint32_t base[6] = {
        0x4e20d400, 0x4ea0d400, 0x6e20dc00, 0x6e20fc00, 0x4e20f400,
        0x4ea0f400,
    };

    return base[op] | ((uint32_t)dbl << 22) | (rm << 16) | (rn << 5) | rd;
}

/*
 * FADDP Vd, Vn, Vm, .4s or .2d (DBL): the sums of adjacent pairs, Vn's then
 * Vm's, each the even element plus the odd one
 */
static inline uint32_t a64_faddp(bool dbl, int rd, int rn, int rm)
{
    return 0x6e20d400 | ((uint32_t)dbl << 22) | (rm << 16) | (rn << 5) | rd;
}

/*
 * FCMEQ / FCMGE / FCMGT (OP 0, 1, 2) Vd, Vn, Vm, .4s or .2d (DBL); SCALAR:
 * the scalar form, Sd or Dd, the rest of Vd zeroed
 */
static inline uint32_t a64_fcm(int op, bool scalar, bool dbl, int rd, int rn,
                               int rm)
{
    static const uint32_t base[3] = { 0x0e20e400, 0x2e20e400, 0x2ea0e400 };

    return base[op] | (scalar ? 0x50000000 : 0x40000000) |
           ((uint32_t)dbl << 22) | (rm << 16) | (rn << 5) | rd;
}

/* NOT Vd.16b, Vn.16b */
static inline uint32_t a64_vnot(int rd, int rn)
{
    return 0x6e205800 | (rn << 5) | rd;
}

/* ORN Vd.16b, Vn.16b, Vm.16b: Vn | ~Vm */
static inline uint32_t a64_vorn(int rd, int rn, int rm)
{
    return 0x4ee01c00 | (rm << 16) | (rn << 5) | rd;
}

/*
 * LDADDAL / LDCLRAL / LDEORAL / LDSETAL (OP 0-3), SWPAL (OP 8) Rs, Rt,
 * [Rn]: the atomic read-modify-write of 8 << SIZE bits at Rn with Rs,
 * acquire and release, the old value into Rt (zero-extended)
 */
static inline uint32_t a64_ldopal(int size, int op, int rs, int rt, int rn)
{
    return 0x38e00000 | ((uint32_t)size << 30) | (rs << 16) | (op << 12) |
           (rn << 5) | rt;
}

/*
 * CASALB / CASALH / CASAL (SIZE 0-3) Rs, Rt, [Rn]: compare 8 << SIZE bits
 * at Rn with Rs and, if equal, store Rt; acquire and release; the old
 * value into Rs (zero-extended)
 */
static inline uint32_t a64_casal(int size, int rs, int rt, int rn)
{
    return 0x08e0fc00 | ((uint32_t)size << 30) | (rs << 16) | (rn << 5) | rt;
}

/* FSQRT Vd, Vn, .4s or .2d */
static inline uint32_t a64_vfsqrt(bool dbl, int rd, int rn)
{
    return 0x6ea1f800 | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/* CMGE (signed) / CMHS (unsigned) Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_cmge(bool hs, int size, int rd, int rn, int rm)
{
    return 0x4e203c00 | ((uint32_t)hs << 29) | (size << 22) | (rm << 16) |
           (rn << 5) | rd;
}

/* CMEQ Vd, Vn, #0, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_cmeq0(int size, int rd, int rn)
{
    return 0x4e209800 | (size << 22) | (rn << 5) | rd;
}

/* SHRN Vd.8b, Vn.8h, #4: a nibble of each byte of an all-ones/zero mask */
static inline uint32_t a64_shrn4(int rd, int rn)
{
    return 0x0f0c8400 | (rn << 5) | rd;
}

/* CMGT (signed) / CMHI (unsigned) Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_cmgt(bool hi, int size, int rd, int rn, int rm)
{
    return 0x4e203400 | ((uint32_t)hi << 29) | (size << 22) | (rm << 16) |
           (rn << 5) | rd;
}

/*
 * SQXTN (UN: SQXTUN) Vd, Vn: each element narrowed with saturation to
 * SIZE (0 b, 1 h, 2 s); TWO: SQXTN2, into the upper half (the lower kept);
 * else the lower half, the upper zeroed.
 */
static inline uint32_t a64_sqxtn(bool un, bool two, int size, int rd, int rn)
{
    return (un ? 0x2e212800 : 0x0e214800) | ((uint32_t)two << 30) |
           (size << 22) | (rn << 5) | rd;
}

/*
 * Shifts by an immediate, 128-bit, elements of 8 << SIZE bits: OP 0 SHL,
 * 1 USHR, 2 SSHR; SH below the element size (USHR/SSHR: 1 to its size).
 */
static inline uint32_t a64_vshift_i(int op, int size, int rd, int rn,
                                    unsigned sh)
{
    unsigned es = 8u << size;
    unsigned ib = op == 0 ? es + sh : 2 * es - sh;
    uint32_t base = op == 0 ? 0x4f005400 : op == 1 ? 0x6f000400 : 0x4f000400;

    return base | (ib << 16) | (rn << 5) | rd;
}

/* FCVTZS / SCVTF / FRINTX, vector, 128-bit: DBL 2d, else 4s */
static inline uint32_t a64_vfcvtzs(bool dbl, int rd, int rn)
{
    return 0x4ea1b800 | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

static inline uint32_t a64_vscvtf(bool dbl, int rd, int rn)
{
    return 0x4e21d800 | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/* FRINT32X (X) / FRINT32Z, 128-bit: to an integral value in int32's range */
static inline uint32_t a64_vfrint32(bool x, bool dbl, int rd, int rn)
{
    return 0x4e21e800 | ((uint32_t)x << 29) | ((uint32_t)dbl << 22) |
           (rn << 5) | rd;
}

/* FRINT32X Dd, Dn: to an integral value in int32's range, else -2^31 */
static inline uint32_t a64_frint32x_d(int rd, int rn)
{
    return 0x1e68c000 | (rn << 5) | rd;
}

/* XTN Vd.T, Vn: the halves of 16 << SIZE-bit elements; the upper 64 zeroed */
static inline uint32_t a64_xtn(int size, int rd, int rn)
{
    return 0x0e212800 | (size << 22) | (rn << 5) | rd;
}

static inline uint32_t a64_vfrintx(bool dbl, int rd, int rn)
{
    return 0x6e219800 | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/* FRINTX Sd/Dd, Sn/Dn: to an integer in FPCR's rounding mode, inexact */
static inline uint32_t a64_frintx(bool dbl, int rd, int rn)
{
    return 0x1e274000 | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/* STP Qt, Qt2, [Rn, #IMM] (IMM a multiple of 16, -1024 to 1008) */
static inline uint32_t a64_stp_q(int rt, int rt2, int rn, int imm)
{
    return 0xad000000 | (((imm / 16) & 0x7f) << 15) | (rt2 << 10) |
           (rn << 5) | rt;
}

/* LDP Qt, Qt2, [Rn, #IMM], as a64_stp_q */
static inline uint32_t a64_ldp_q(int rt, int rt2, int rn, int imm)
{
    return a64_stp_q(rt, rt2, rn, imm) | (1u << 22);
}

/* MUL Vd, Vn, Vm, 128-bit: SIZE 1 h, 2 s */
static inline uint32_t a64_vmul(int size, int rd, int rn, int rm)
{
    return 0x4e209c00 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/*
 * SMULL/UMULL (U) Vd, Vn, Vm: the lower half's elements of 8 << SIZE bits
 * multiplied to twice the width; TWO: SMULL2/UMULL2, the upper half's.
 */
static inline uint32_t a64_mull(bool u, bool two, int size, int rd, int rn,
                                int rm)
{
    return 0x0e20c000 | ((uint32_t)two << 30) | ((uint32_t)u << 29) |
           (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/* UZP1/UZP2 (TWO) Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_uzp(bool two, int size, int rd, int rn, int rm)
{
    return (two ? 0x4e005800 : 0x4e001800) | (size << 22) | (rm << 16) |
           (rn << 5) | rd;
}

/* TRN1 (TWO: TRN2) Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_trn(bool two, int size, int rd, int rn, int rm)
{
    return (two ? 0x4e006800 : 0x4e002800) | (size << 22) | (rm << 16) |
           (rn << 5) | rd;
}

/* ADDP Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_addp(int size, int rd, int rn, int rm)
{
    return 0x4e20bc00 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/* PMULL(2) Vd.1Q, Vn.1D, Vm.1D: of the low doublewords, or (HI) the high */
static inline uint32_t a64_pmull_q(bool hi, int rd, int rn, int rm)
{
    return 0x0ee0e000 | (hi << 30) | (rm << 16) | (rn << 5) | rd;
}

/* ABS Vd, Vn, elements of 8 << SIZE bits */
static inline uint32_t a64_vabs(int size, int rd, int rn)
{
    return 0x4e20b800 | (size << 22) | (rn << 5) | rd;
}

/* AESE, AESD, AESMC, AESIMC Vd, Vn (OP 0-3) */
static inline uint32_t a64_aes(int op, int rd, int rn)
{
    return 0x4e284800 | (op << 12) | (rn << 5) | rd;
}

/*
 * USHLL/SSHLL (S) #0, i.e. UXTL/SXTL: the lower half's elements of 8 <<
 * SIZE bits widened to twice the width; TWO: the upper half's.
 */
static inline uint32_t a64_xtl(bool s, bool two, int size, int rd, int rn)
{
    return (s ? 0x0f00a400 : 0x2f00a400) | ((uint32_t)two << 30) |
           ((8u << size) << 16) | (rn << 5) | rd;
}

/* INS Vd.H[I], Wn */
static inline uint32_t a64_ins_hw(int rd, int i, int rn)
{
    return 0x4e001c00 | (((i << 2) | 2) << 16) | (rn << 5) | rd;
}

/* FRSQRTE / FRECPE (RECP) Sd, Sn; vector: .4s */
static inline uint32_t a64_frsqrte(bool recp, bool vec, int rd, int rn)
{
    return (vec ? (recp ? 0x4ea1d800 : 0x6ea1d800)
                : (recp ? 0x5ea1d800 : 0x7ea1d800)) | (rn << 5) | rd;
}

/* FRSQRTS / FRECPS (RECP) Vd.4s, Vn.4s, Vm.4s */
static inline uint32_t a64_frsqrts(bool recp, int rd, int rn, int rm)
{
    return (recp ? 0x4e20fc00 : 0x4ea0fc00) | (rm << 16) | (rn << 5) | rd;
}

/* FMULX Vd.4s, Vn.4s, Vm.4s */
static inline uint32_t a64_fmulx(int rd, int rn, int rm)
{
    return 0x4e20dc00 | (rm << 16) | (rn << 5) | rd;
}

/* CMTST Vd.4s, Vn.4s, Vm.4s */
static inline uint32_t a64_cmtst_4s(int rd, int rn, int rm)
{
    return 0x4ea08c00 | (rm << 16) | (rn << 5) | rd;
}

/* UMIN Vd.4s, Vn.4s, Vm.4s */
static inline uint32_t a64_umin_4s(int rd, int rn, int rm)
{
    return 0x6ea06c00 | (rm << 16) | (rn << 5) | rd;
}

/* EXTR Rd, Rn, Rm, #LSB: (Rn:Rm) >> LSB */
static inline uint32_t a64_extr(bool sf, int rd, int rn, int rm, unsigned lsb)
{
    return 0x13800000 | ((uint32_t)sf << 31) | ((uint32_t)sf << 22) |
           (rm << 16) | (lsb << 10) | (rn << 5) | rd;
}

/* BIT (BIF) Vd, Vn, Vm: Vd's bits replaced by Vn's where Vm is set (clear) */
static inline uint32_t a64_bit(bool bif, int rd, int rn, int rm)
{
    return (bif ? 0x6ee01c00 : 0x6ea01c00) | (rm << 16) | (rn << 5) | rd;
}

/* CMTST Vd, Vn, Vm, 128-bit: SIZE as a64_zip */
static inline uint32_t a64_cmtst(int size, int rd, int rn, int rm)
{
    return 0x4e208c00 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/* SMAX/SMIN/UMAX/UMIN (U, MIN) Vd, Vn, Vm, 128-bit: SIZE 0-2 */
static inline uint32_t a64_minmax(bool u, bool min, int size, int rd, int rn,
                                  int rm)
{
    return 0x4e206400 | ((uint32_t)u << 29) | ((uint32_t)min << 11) |
           (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/* INS Vd.T[I], Rn: elements of 8 << SIZE bits (X for SIZE 3) */
static inline uint32_t a64_ins_g(int size, int rd, int i, int rn)
{
    return 0x4e001c00 | ((((i << 1) | 1) << size) << 16) | (rn << 5) | rd;
}

/* DUP Vd.T, Rn (W, or X for 64-bit elements), 128-bit: 8 << SIZE bits */
static inline uint32_t a64_dupg(int size, int rd, int rn)
{
    return 0x4e000c00 | ((1u << size) << 16) | (rn << 5) | rd;
}

/* UQXTN Vd.2S, Vn.2D: each doubleword saturated to 32 bits, unsigned */
static inline uint32_t a64_uqxtn_2s(int rd, int rn)
{
    return 0x2ea14800 | (rn << 5) | rd;
}

/* MOVI Vd.4S, #IMM: each word IMM */
static inline uint32_t a64_movi_4s(int rd, uint8_t imm)
{
    return 0x4f000400 | ((imm >> 5) << 16) | ((imm & 31) << 5) | rd;
}

/* NEG Vd.4S, Vn.4S */
static inline uint32_t a64_neg_4s(int rd, int rn)
{
    return 0x6ea0b800 | (rn << 5) | rd;
}

/* NEG Vd.2d, Vn.2d */
static inline uint32_t a64_neg_2d(int rd, int rn)
{
    return 0x6ee0b800 | (rn << 5) | rd;
}

/* URHADD, 128-bit: each element (a + b + 1) >> 1, of 8 << SIZE bits */
static inline uint32_t a64_urhadd(int size, int rd, int rn, int rm)
{
    return 0x6e201400 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/*
 * USHL (UN) / SSHL, 128-bit: each element of RN shifted by the signed low
 * byte of RM's: left if positive, right if negative (SSHL arithmetic).
 */
static inline uint32_t a64_vshl(bool un, int size, int rd, int rn, int rm)
{
    return 0x4e204400 | ((uint32_t)un << 29) | (size << 22) | (rm << 16) |
           (rn << 5) | rd;
}

/* DUP Vd, Vn.T[0], 128-bit: elements of 8 << SIZE bits */
static inline uint32_t a64_dup0(int size, int rd, int rn)
{
    return 0x4e000400 | ((1u << size) << 16) | (rn << 5) | rd;
}

/* DUP Vd.T, Vn.T[LANE], 128-bit: elements of 8 << SIZE bits */
static inline uint32_t a64_dupv(int size, int rd, int rn, int lane)
{
    return 0x4e000400 | ((((lane << 1) | 1) << size) << 16) | (rn << 5) | rd;
}

/* FMLA (SUB: FMLS) Vd, Vn, Vm, .4s or .2d (DBL): Vd +/-= Vn * Vm, fused */
static inline uint32_t a64_vfmla(bool sub, bool dbl, int rd, int rn, int rm)
{
    return 0x4e20cc00 | ((uint32_t)sub << 23) | ((uint32_t)dbl << 22) |
           (rm << 16) | (rn << 5) | rd;
}

/* FNEG Vd, Vn, .4s or .2d (DBL) */
static inline uint32_t a64_vfneg(bool dbl, int rd, int rn)
{
    return 0x6ea0f800 | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/* FCVTN Vd.2s, Vn.2d: the upper half zeroed */
static inline uint32_t a64_fcvtn(int rd, int rn)
{
    return 0x0e616800 | (rn << 5) | rd;
}

/* FCVTN2 Vd.4s, Vn.2d: into the upper half, the lower kept */
static inline uint32_t a64_fcvtn2(int rd, int rn)
{
    return 0x4e616800 | (rn << 5) | rd;
}

/* FCVTL Vd.2d, Vn.2s; TWO: FCVTL2, from Vn's upper half (.4s) */
static inline uint32_t a64_fcvtl(bool two, int rd, int rn)
{
    return 0x0e617800 | ((uint32_t)two << 30) | (rn << 5) | rd;
}

/* FCVTL Vd.4s, Vn.4h; TWO: FCVTL2, from Vn's upper half (.8h) */
static inline uint32_t a64_fcvtl_h(bool two, int rd, int rn)
{
    return 0x0e217800 | ((uint32_t)two << 30) | (rn << 5) | rd;
}

/*
 * FCVTN Vd.4h, Vn.4s: the upper half zeroed; TWO: FCVTN2, into the upper
 * half (.8h), the lower kept
 */
static inline uint32_t a64_fcvtn_h(bool two, int rd, int rn)
{
    return 0x0e216800 | ((uint32_t)two << 30) | (rn << 5) | rd;
}

/*
 * RSHRN Vd.4h, Vn.4s, #SH (1-16): each word (x + 2^(SH-1)) >> SH, its low
 * half; TWO: RSHRN2, into the upper half (the lower kept), else the lower
 * half, the upper zeroed.
 */
static inline uint32_t a64_rshrn_h(bool two, int rd, int rn, unsigned sh)
{
    return 0x0f008c00 | ((uint32_t)two << 30) | ((32 - sh) << 16) |
           (rn << 5) | rd;
}

/* UABD Vd.16b, Vn.16b, Vm.16b: each byte |n - m|, unsigned */
static inline uint32_t a64_uabd16b(int rd, int rn, int rm)
{
    return 0x6e207400 | (rm << 16) | (rn << 5) | rd;
}

/* UADDLP Vd, Vn, 128-bit: adjacent elements of 8 << SIZE bits summed wide */
static inline uint32_t a64_uaddlp(int size, int rd, int rn)
{
    return 0x6e202800 | (size << 22) | (rn << 5) | rd;
}

/*
 * USDOT Vd.4s, Vn.16b, Vm.16b (FEAT_I8MM): each word of Vd plus the four
 * products of Vn's unsigned bytes and Vm's signed ones
 */
static inline uint32_t a64_usdot(int rd, int rn, int rm)
{
    return 0x4e809c00 | (rm << 16) | (rn << 5) | rd;
}

/*
 * UABDL, or UABAL (ACC), Vd.8h, Vn.8b, Vm.8b: the low bytes' absolute
 * differences, or Vd plus them
 */
static inline uint32_t a64_uabdl(bool acc, int rd, int rn, int rm)
{
    return (acc ? 0x2e205000 : 0x2e207000) | (rm << 16) | (rn << 5) | rd;
}

/* UMINV Sd, Vn.4s: the least word, the rest of Vd zeroed */
static inline uint32_t a64_uminv_4s(int rd, int rn)
{
    return 0x6eb1a800 | (rn << 5) | rd;
}

/* REV32 Vd.8h, Vn.8h: each word's halves exchanged */
static inline uint32_t a64_rev32_8h(int rd, int rn)
{
    return 0x6e600800 | (rn << 5) | rd;
}

/* SQADD Vd, Vn, Vm, 128-bit: SIZE as a64_zip, signed saturation */
static inline uint32_t a64_sqadd(int size, int rd, int rn, int rm)
{
    return 0x4e200c00 | (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/*
 * SQADD/UQADD/SQSUB/UQSUB (U, SUB) Vd, Vn, Vm, 128-bit: SIZE as a64_zip,
 * saturated to the elements' signed or unsigned range
 */
static inline uint32_t a64_qaddsub(bool u, bool sub, int size, int rd, int rn,
                                   int rm)
{
    return 0x4e200c00 | ((uint32_t)u << 29) | ((uint32_t)sub << 13) |
           (size << 22) | (rm << 16) | (rn << 5) | rd;
}

/*
 * FRINT, of .4s or .2d (VEC, DBL) or Sd/Dd: MODE 0 FRINTN, 1 FRINTM, 2 FRINTP,
 * 3 FRINTZ (x86's rounding control's order), 4 FRINTI (FPCR's mode), 5 FRINTX
 * (FPCR's mode, inexact signalled)
 */
static inline uint32_t a64_frint(int mode, bool vec, bool dbl, int rd, int rn)
{
    static const uint32_t v[6] = {
        0x4e218800, 0x4e219800, 0x4ea18800, 0x4ea19800, 0x6ea19800, 0x6e219800,
    };
    static const uint32_t s[6] = {
        0x1e244000, 0x1e254000, 0x1e24c000, 0x1e25c000, 0x1e27c000, 0x1e274000,
    };

    return (vec ? v[mode] : s[mode]) | ((uint32_t)dbl << 22) | (rn << 5) | rd;
}

/* UMAXP Vd.4s, Vn.4s, Vm.4s */
static inline uint32_t a64_umaxp_4s(int rd, int rn, int rm)
{
    return 0x6ea0a400 | (rm << 16) | (rn << 5) | rd;
}

/*
 * SHA1C/SHA1P/SHA1M Qd, Sn, Vm.4s: OP 0 c, 1 p, 2 m; SHA1SU0 is OP 3.  The
 * same encoding's OP 4 is SHA256H Qd, Qn, Vm.4s, 5 SHA256H2, 6 SHA256SU1
 * Vd.4s, Vn.4s, Vm.4s.
 */
static inline uint32_t a64_sha1_3(int op, int rd, int rn, int rm)
{
    return 0x5e000000 | (rm << 16) | (op << 12) | (rn << 5) | rd;
}

/* SHA1H Sd, Sn */
static inline uint32_t a64_sha1h(int rd, int rn)
{
    return 0x5e280800 | (rn << 5) | rd;
}

/* SHA1SU1 Vd.4s, Vn.4s */
static inline uint32_t a64_sha1su1(int rd, int rn)
{
    return 0x5e281800 | (rn << 5) | rd;
}

/* SHA256SU0 Vd.4s, Vn.4s */
static inline uint32_t a64_sha256su0(int rd, int rn)
{
    return 0x5e282800 | (rn << 5) | rd;
}

/*
 * The 64-bit forms of ZIP2, EXT and ADDP (SIZE as a64_zip), the upper half
 * of Vd zeroed
 */
static inline uint32_t a64_zip2_d(int size, int rd, int rn, int rm)
{
    return a64_zip(true, size, rd, rn, rm) & ~(1u << 30);
}

static inline uint32_t a64_ext_d64(int rd, int rn, int rm, int imm)
{
    return a64_ext(rd, rn, rm, imm) & ~(1u << 30);
}

static inline uint32_t a64_addp_d64(int size, int rd, int rn, int rm)
{
    return a64_addp(size, rd, rn, rm) & ~(1u << 30);
}

/* UADDLV Hd, Vn.8b: the sum of the eight bytes, the rest of Vd zeroed */
static inline uint32_t a64_uaddlv_8b(int rd, int rn)
{
    return 0x2e303800 | (rn << 5) | rd;
}

#endif
