/*
 * x87 values as 80-bit numbers in 32-bit units: 64-bit precision.
 *
 * No host format holds such a value, so a unit for 64-bit precision, all
 * exceptions masked, rounding to nearest or (u->xrz) toward zero, keeps
 * each at home in env as softfloat has it, or in a pair of the registers
 * R8 to R15 have in 64-bit code: the significand, and the sign and
 * exponent.  XtdFpu.reg is then the pair's number.  TOP, the tags and the
 * mode are the unit's as in one that holds doubles (x87-state.c.inc); the
 * homes' marks are always set.  A pair's value is zero or normal, checked
 * where it is loaded, and of the sign and exponent's register the low 16
 * bits count.  XtdFpu.dk is the registers whose homes are known to be so.
 *
 * The arithmetic is x87-fast.S's, on registers: (T2, T3) and (K, X15) in,
 * (T2, T3) out.  What it doesn't do leaves for the slow unit.  An
 * instruction's exits come before it changes a pair or the unit's state.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef XTD_X87_EXT
/* Never reached: no unit is for 64-bit precision (xmode_of). */
static void xp_mov(XtdUnit *u, int to, int from)
{
}

static void xp_home(XtdUnit *u, bool load, int r, int p)
{
}

static void xp_load(XtdUnit *u, int r, int p)
{
}

static void xe_out(XtdUnit *u, const XtdStub *st)
{
}

static int lower_x87e(XtdUnit *u, XtdInsn *in)
{
    return -1;
}
#else
/* Pair FROM into TO. */
static void xp_mov(XtdUnit *u, int to, int from)
{
    if (to != from) {
        emit(u, a64_mov_r(true, xp_m[to], xp_m[from]));
        emit(u, a64_mov_r(false, xp_e[to], xp_e[from]));
    }
}

/* Pair R from or to P's home. */
static void xp_home(XtdUnit *u, bool load, int r, int p)
{
    int at = ENV_OFF(fpregs) + 16 * p;

    xldst(u, 3, load, xp_m[r], at);
    xldst(u, 1, load, xp_e[r], at + 8);
}

/* Pair R zero or normal, or leave.  T1 is a scratch. */
static void xp_check(XtdUnit *u, int r)
{
    int s = xool(u, XO_EXT, r, XE_CHECK, xexit(u));

    emit(u, a64_addsub_i(0, false, XTD_T1, xp_e[r], 1, false));
    emit(u, a64_logic_i(0, false, XTD_T1, XTD_T1, xlimm(0x7ffe, false)));
    xto_stub(u, 1, s, a64_cb(false, false, XTD_T1, 0));
    xto_stub(u, 2, s, a64_tb(false, xp_m[r], 63, 0));
    xback(u, s);
}

/* Pair R from P's home, or leave. */
static void xp_load(XtdUnit *u, int r, int p)
{
    xp_home(u, true, r, p);
    if (!(u->vs.f.dk >> p & 1)) {
        xp_check(u, r);
        u->vs.f.dk |= 1u << p;
    }
}

/* P's value into pair R, one that holds none. */
static void xp_get(XtdUnit *u, int r, int p)
{
    if (u->xat == u->nc && u->xatp == p) {
        xp_mov(u, r, XP_ARG);   /* there still, from the last xp_put */
    } else if (u->vs.f.reg[p]) {
        xp_mov(u, r, u->vs.f.reg[p]);
    } else {
        xp_load(u, r, p);
    }
}

/*
 * P's and Q's into the arguments' pairs, the first and the second, or in
 * the other order if ANY.
 */
static void xp_get2(XtdUnit *u, int p, int q, bool any)
{
    int at = u->xat == u->nc ? u->xatp : -1;

    if (at == p && p != q && any) {
        p = q;
        q = at;
    }
    xp_get(u, XP_ARG1, p);
    if (at != q) {
        xp_get(u, XP_ARG, q);
    }
}

/*
 * A pair that holds nothing: emptied for it, if there is none, of a popped
 * value or else of the deepest, but not of KEEP's.
 */
static int xp_alloc(XtdUnit *u, int keep)
{
    XtdFpu *f = &u->vs.f;
    int r;

    for (r = 1; r <= XP_N; r++) {
        if (!xrefs(f, r)) {
            return r;
        }
    }
    r = 0;
    for (int n = 7; n >= 0; n--) {
        int p = (f->top + n) & 7;

        if (!f->reg[p] || (keep >= 0 && f->reg[p] == f->reg[keep])) {
            continue;
        }
        if (!r || f->tags >> p & 1) {
            r = f->reg[p];
            if (f->tags >> p & 1) {
                break;
            }
        }
    }
    for (int p = 0; p < 8; p++) {
        if (f->reg[p] == r) {
            if (f->dirty >> p & 1) {
                xp_home(u, false, r, p);
                f->dirty &= ~(1u << p);
            }
            f->dk |= 1u << p;
            f->reg[p] = 0;
        }
    }
    return r;
}

/* P's value is (T2, T3). */
static void xp_put(XtdUnit *u, int p)
{
    XtdFpu *f = &u->vs.f;
    int r = f->reg[p] && xrefs(f, f->reg[p]) == 1 ? f->reg[p]
                                                  : xp_alloc(u, -1);

    xp_mov(u, r, XP_ARG);
    f->reg[p] = r;
    f->dirty |= 1u << p;
    u->xat = u->nc;
    u->xatp = p;
}

/* P's value in a pair, not KEEP's. */
static void xp_hold(XtdUnit *u, int p, int keep)
{
    XtdFpu *f = &u->vs.f;

    if (!f->reg[p]) {
        int r = xp_alloc(u, keep);

        xp_load(u, r, p);
        f->reg[p] = r;
        f->dirty &= ~(1u << p);
    }
}

/* After something of x14 or x15, or a call. */
static void xe_clobbered(XtdUnit *u)
{
    u->a_valid = u->k_valid = u->l_valid = false;
    u->zx_reg = -1;
}

/*
 * P's and Q's values in a pair each.  Those not in one are checked before
 * either gets one: what makes room for it is at its home after, and the
 * instruction's exit has it held.
 */
static void xp_hold2(XtdUnit *u, int p, int q)
{
    XtdFpu *f = &u->vs.f;
    int at[2] = { p, q }, arg[2] = { XP_ARG1, XP_ARG };
    bool load[2] = { !f->reg[p], !f->reg[q] };

    if (load[0]) {
        materialize(u);
    }
    for (int i = 0; i < 2; i++) {
        if (load[i]) {
            xp_load(u, arg[i], at[i]);
        }
    }
    for (int i = 0; i < 2; i++) {
        if (load[i]) {
            int r = xp_alloc(u, at[!i]);

            xp_mov(u, r, arg[i]);
            f->reg[at[i]] = r;
            f->dirty &= ~(1u << at[i]);
        }
    }
    if (load[0]) {
        xe_clobbered(u);
    }
}

static void xp_push(XtdUnit *u)
{
    XtdFpu *f = &u->vs.f;

    f->top = (f->top - 1) & 7;
    f->tags &= ~(1u << f->top);
}

/* Whether NZCV has a flag of the guest's that IN, or an exit of it, needs. */
static bool xe_keep(const XtdInsn *in)
{
    return (in->lin | in->flive) & F_NZCV;
}

/*
 * A call of FN, the deferred flags out already.  KEEP: NZCV is the guest's,
 * and in x16 across it.
 */
static void xe_blr(XtdUnit *u, const void *fn, bool keep)
{
    if (keep) {
        emit(u, a64_mrs_nzcv(X87_S1));
    }
    add_fix(u, 3, -1, -1, add_host_lit(u, fn));
    emit(u, a64_ldr_lit(XTD_T1, 0));
    emit(u, a64_blr(XTD_T1));
    xe_clobbered(u);
}

/* To the slow unit if the routine called didn't do it. */
static void xe_done(XtdUnit *u, bool keep)
{
    if (keep) {
        emit(u, a64_msr_nzcv(X87_S1));
    }
    xto_stub(u, 1, xexit(u), a64_cb(false, false, XTD_T1, 0));
    if (!keep) {
        u->c_normal = false;
    }
}

static void xe_call(XtdUnit *u, const XtdInsn *in, const void *fn)
{
    bool keep = xe_keep(in);

    xe_blr(u, fn, keep);
    xe_done(u, keep);
}

#define XE_FN(u, f) ((u)->xrz ? XH(xtd_x87_ext_##f##_z) \
                              : XH(xtd_x87_ext_##f##_n))

/*
 * The double (DBL) or float in T2 into pair R, out of line if it is zero;
 * leaves with one that isn't normal.  T1 is a scratch.
 */
static void xe_from_fp(XtdUnit *u, bool dbl, int r)
{
    int m = xp_m[r], e = xp_e[r], s = xool(u, XO_EXT, r, dbl, xexit(u));

    /* The sign from bit 15 up, the exponent at 0 */
    emit(u, a64_bitfield(0, dbl, e, XTD_T2, dbl ? 52 : 23, dbl ? 63 : 31));
    emit(u, a64_logic_i(0, false, e, e, xlimm(dbl ? 0xffff87ff : 0xffff80ff,
                                              false)));
    emit(u, a64_addsub_i(0, false, XTD_T1, e, 1, false));
    emit(u, a64_logic_i(0, false, XTD_T1, XTD_T1,
                        xlimm(dbl ? 0x7fe : 0xfe, false)));
    xto_stub(u, 1, s, a64_cb(false, false, XTD_T1, 0));
    emit(u, a64_lsl_i(true, m, XTD_T2, dbl ? 11 : 40));
    emit(u, a64_addsub_i(0, false, e, e, 3, true));
    emit(u, a64_logic_i(1, true, m, m, xlimm(1ull << 63, true)));
    emit(u, a64_addsub_i(0, false, e, e, dbl ? 0xc00 : 0xf80, false));
    xback(u, s);
}

/* What xe_from_fp and xp_load have out of line: a zero, or leave. */
static void xe_out(XtdUnit *u, const XtdStub *st)
{
    int m = xp_m[st->oreg], e = xp_e[st->oreg];
    bool dbl = st->oarg;

    if (st->oarg == XE_CHECK) {
        emit(u, a64_bitfield(2, false, XTD_T1, e, 0, 14));
        emit(u, a64_logic_r(1, true, XTD_T1, XTD_T1, m));
        xto_word(u, 1, st->oback, a64_cb(false, true, XTD_T1, 0));
        xto_stub(u, 0, st->oexit, a64_b(0));
        return;
    }
    emit(u, a64_lsl_i(dbl, XTD_T1, XTD_T2, 1));
    xto_stub(u, 1, st->oexit, a64_cb(true, dbl, XTD_T1, 0));
    /* E has the sign, and no exponent. */
    emit(u, a64_mov_r(true, m, A64_ZR));
    xto_word(u, 0, st->oback, a64_b(0));
}

/* The integer in T2, 64 bits, into (T2, T3).  T1 is a scratch. */
static void xe_from_int(XtdUnit *u)
{
    int zero;

    emit(u, a64_asr_i(true, XTD_T1, XTD_T2, 63));
    emit(u, a64_logic_r(2, true, XTD_T2, XTD_T2, XTD_T1));
    emit(u, a64_addsub_r(2, true, XTD_T2, XTD_T2, XTD_T1, A64_LSL, 0));
    emit(u, a64_mov_r(false, XTD_T3, A64_ZR));
    zero = u->nc;
    emit(u, a64_cb(false, true, XTD_T2, 0));
    emit(u, a64_dp1(4, true, XTD_T3, XTD_T2));      /* CLZ */
    emit(u, a64_shiftv(0, true, XTD_T2, XTD_T2, XTD_T3));
    /* 0x3fff + 63 - T3 */
    emit(u, a64_logic_i(2, false, XTD_T3, XTD_T3, xlimm(63, false)));
    emit(u, a64_addsub_i(0, false, XTD_T3, XTD_T3, 4, true));
    emit(u, a64_addsub_i(2, false, XTD_T3, XTD_T3, 1, false));
    emit(u, a64_bitfield(1, false, XTD_T3, XTD_T1, 32 - 15, 0));
    xhere(u, zero);
}

/* The memory operand of kind M (XM_*) into pair R. */
static bool xe_mem(XtdUnit *u, XtdInsn *in, int m, int r)
{
    int size = m == XM_S || m == XM_I32 ? 2 : m == XM_I16 ? 1 : 3;

    if (!x87_access(u, in, size, true, m == XM_I16, false)) {
        return false;
    }
    if (m == XM_S || m == XM_D) {
        xe_from_fp(u, m == XM_D, r);
        return true;
    }
    if (m != XM_I64) {
        emit(u, a64_bitfield(0, true, XTD_T2, XTD_T2, 0, 31));
    }
    xe_from_int(u);
    xp_mov(u, r, XP_ARG);
    return true;
}

static void xe_neg(XtdUnit *u, int r)
{
    emit(u, a64_logic_i(2, false, xp_e[r], xp_e[r], xlimm(0x8000, false)));
}

/* The first operand OP (gen_x87's 0, 1 and 4 to 7) the second, into P. */
static void xe_arith(XtdUnit *u, const XtdInsn *in, int op, int p)
{
    switch (op) {
    case 0:
        xe_call(u, in, XE_FN(u, add));
        break;
    case 1:
        xe_call(u, in, XE_FN(u, mul));
        break;
    case 4: case 5:
        xe_neg(u, XP_ARG);
        xe_call(u, in, XE_FN(u, add));
        break;
    default:
        xe_call(u, in, XE_FN(u, div));
        break;
    }
    xp_put(u, p);
}

/* The first operand with the second: C0, C2, C3, and C1 clear. */
static void xe_com(XtdUnit *u, const XtdInsn *in)
{
    bool keep = xe_keep(in);

    xe_blr(u, XH(xtd_x87_ext_cmp), keep);
    movi(u, XTD_T2, 0x100);
    movi(u, XTD_T3, 0x4000);
    emit(u, a64_csel(false, XTD_T2, XTD_T2, A64_ZR, A64_MI));
    emit(u, a64_csel(false, XTD_T2, XTD_T3, XTD_T2, A64_EQ));
    xe_done(u, keep);
    xldst(u, 2, false, XTD_T2, X87_CC);
    u->vs.f.c1z = true;
}

/* Whether OP is of the other operand and ST0, in that order. */
static bool xe_rev(int op)
{
    return op == 5 || op == 7;
}

/*
 * An x87 instruction in a unit for 64-bit precision, its state known: 1
 * done, 2 one that needs no value (lower_x87d does it), -1 not lowered.
 */
static int lower_x87e(XtdUnit *u, XtdInsn *in)
{
    static const uint64_t csig[2][5] = {
        { 0xd49a784bcd1b8afeull, 0xb8aa3b295c17f0bcull, 0xc90fdaa22168c235ull,
          0x9a209a84fbcff799ull, 0xb17217f7d1cf79acull },
        { 0xd49a784bcd1b8afeull, 0xb8aa3b295c17f0bbull, 0xc90fdaa22168c234ull,
          0x9a209a84fbcff798ull, 0xb17217f7d1cf79abull },
    };
    static const uint16_t cexp[] = { 0x4000, 0x3fff, 0x4000, 0x3ffd, 0x3ffe };
    int op = x87_op(in), rm = in->ds.modrm & 7, i = in - u->insn, o = op & 7;
    XtdFpu *f = &u->vs.f;
    int p = xst(u, 0), q = xst(u, rm), size;

    if (in->ds.modrm < 0xc0) {
        switch (op) {
        case 0x00 ... 0x07: case 0x10 ... 0x17:
        case 0x20 ... 0x27: case 0x30 ... 0x37: {
            int m = op < 0x10 ? XM_S : op < 0x20 ? XM_I32
                    : op < 0x30 ? XM_D : XM_I16;
            bool com = o == 2 || o == 3, rev = xe_rev(o);

            materialize(u);
            if (!com) {
                xmode(u);
            }
            if (!xe_mem(u, in, m, rev ? XP_ARG1 : XP_ARG)) {
                return -1;
            }
            xp_get(u, rev ? XP_ARG : XP_ARG1, p);
            if (com) {
                xe_com(u, in);
                if (o == 3) {
                    xpop(u);
                }
            } else {
                xe_arith(u, in, o, p);
            }
            return 1;
        }
        case 0x08: case 0x18: case 0x28: case 0x38: case 0x3d:
            if (!xe_mem(u, in, op == 0x08 ? XM_S : op == 0x18 ? XM_I32
                               : op == 0x28 ? XM_D : op == 0x38 ? XM_I16
                               : XM_I64, XP_ARG)) {
                return -1;
            }
            xp_push(u);
            xp_put(u, f->top);
            return 1;
        case 0x1d:
            if (!x87_access80(u, in, true)) {
                return -1;
            }
            xp_check(u, XP_ARG);
            xp_push(u);
            xp_put(u, f->top);
            return 1;
        case 0x0a: case 0x0b: case 0x2a: case 0x2b:
            materialize(u);
            xmode(u);
            xp_get(u, XP_ARG, p);
            xe_call(u, in, op < 0x20 ? XE_FN(u, f32) : XE_FN(u, f64));
            if (!x87_access(u, in, op < 0x20 ? 2 : 3, false, false, false)) {
                return -1;
            }
            break;
        case 0x1f:
            xp_get(u, XP_ARG, p);
            if (!x87_access80(u, in, false)) {
                return -1;
            }
            break;
        case 0x19: case 0x29: case 0x39:
        case 0x1a: case 0x1b: case 0x3a: case 0x3b: case 0x3f: {
            /* FISTTP; FIST and FISTP, by FPUC's rounding if not known */
            const void *const fn[3][3] = {
                { XH(xtd_x87_ext_i16_n), XH(xtd_x87_ext_i32_n),
                  XH(xtd_x87_ext_i64_n) },
                { XH(xtd_x87_ext_i16_z), XH(xtd_x87_ext_i32_z),
                  XH(xtd_x87_ext_i64_z) },
                { XH(xtd_x87_ext_i16_r), XH(xtd_x87_ext_i32_r),
                  XH(xtd_x87_ext_i64_r) },
            };

            size = x87_size(op);
            materialize(u);
            xp_get(u, XP_ARG, p);
            xe_call(u, in, fn[(op & 0xf) == 9 ? 1 : f->mode ? u->xrz : 2]
                             [size - 1]);
            if (!x87_access(u, in, size, false, false, false)) {
                return -1;
            }
            break;
        }
        default:
            return 2;
        }
        if (op != 0x0a && op != 0x2a && op != 0x1a && op != 0x3a) {
            xpop(u);
        }
        return 1;
    }
    switch (op) {
    case 0x08:  /* fld sti: the same pair; ST7 is the new ST0 already */
        if (rm < 7) {
            xp_hold(u, q, -1);
            u->xat = -1;
            f->reg[(p - 1) & 7] = f->reg[q];
            f->dirty |= 1u << ((p - 1) & 7);
        }
        xp_push(u);
        break;
    case 0x09: case 0x29: case 0x39:    /* fxch */
        if (p != q) {
            int r;

            xp_hold2(u, p, q);
            u->xatp = u->xatp == p ? q : u->xatp == q ? p : u->xatp;
            r = f->reg[p];
            f->reg[p] = f->reg[q];
            f->reg[q] = r;
            f->dirty |= 1u << p | 1u << q;
        }
        xc1(u);
        f->tags &= ~(1u << p | 1u << q);
        break;
    case 0x10 ... 0x13: case 0x18 ... 0x1b: {
        static const uint8_t cc4[4] = { 2, 4, 6, 10 };
        int cc = cc4[op & 3] | (op >> 3 & 1), cond, odd, at;

        if (!(u->env->features[FEAT_1_EDX] & CPUID_CMOV)) {
            return -1;
        }
        materialize(u);
        if (cc < 10) {
            xp_get2(u, p, q, false);
            if (!a64_cond(u, cc, &cond)) {  /* it may change NZCV */
                return -1;
            }
            emit(u, a64_csel(true, XTD_T2, XTD_T2, xp_m[XP_ARG1], cond));
            emit(u, a64_csel(false, XTD_T3, XTD_T3, xp_e[XP_ARG1], cond));
        } else {
            xp_get2(u, q, p, false);
            odd = pf_odd(u, XTD_T1);    /* after the loads' checks, in T1 */
            at = u->nc;
            emit(u, a64_tb(cc == 10, odd, 0, 0));
            xp_mov(u, XP_ARG, XP_ARG1);
            xhere(u, at);
        }
        xe_clobbered(u);
        xp_put(u, p);
        break;
    }
    case 0x0c:
        if (rm == 4) {          /* ftst */
            materialize(u);
            xp_get(u, XP_ARG1, p);
            emit(u, a64_mov_r(true, XTD_T2, A64_ZR));
            emit(u, a64_mov_r(false, XTD_T3, A64_ZR));
            xe_com(u, in);
            break;
        }
        xp_get(u, XP_ARG, p);   /* fchs, fabs */
        if (rm) {
            emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3,
                                xlimm(0x7fff, false)));
        } else {
            xe_neg(u, XP_ARG);
        }
        xp_put(u, p);
        break;
    case 0x0d:
        if (rm && rm < 6) {
            xmode(u);
        }
        movi(u, XTD_T2, rm == 0 ? 1ull << 63 : rm == 6 ? 0
                        : csig[u->xrz][rm - 1]);
        movi(u, XTD_T3, rm == 0 ? 0x3fff : rm == 6 ? 0 : cexp[rm - 1]);
        xp_push(u);
        xp_put(u, f->top);
        break;
    case 0x0f:                  /* fsqrt, frndint */
        materialize(u);
        xmode(u);
        xp_get(u, XP_ARG, p);
        xe_call(u, in, rm == 2 ? XE_FN(u, sqrt) : XE_FN(u, rndint));
        xp_put(u, p);
        break;
    case 0x00: case 0x01: case 0x04 ... 0x07:
    case 0x20: case 0x21: case 0x24 ... 0x27:
    case 0x30: case 0x31: case 0x34 ... 0x37:
        /* As in lower_x87d: ST0 - STi or STi - ST0 by O, to either. */
        materialize(u);
        xmode(u);
        xp_get2(u, xe_rev(o) ? q : p, xe_rev(o) ? p : q, o < 2);
        xe_arith(u, in, o, op >= 0x20 ? q : p);
        if (op >= 0x30) {
            xpop(u);
        }
        break;
    case 0x02: case 0x03: case 0x22: case 0x23: case 0x32:
    case 0x2c: case 0x2d: case 0x15: case 0x33:
        materialize(u);
        xp_get2(u, p, q, false);
        xe_com(u, in);
        if (op != 0x02 && op != 0x22 && op != 0x2c) {
            xpop(u);
        }
        if (op == 0x15 || op == 0x33) {
            xpop(u);
        }
        break;
    case 0x1d: case 0x3d: case 0x1e: case 0x3e:
        if (!(u->env->features[FEAT_1_EDX] & CPUID_CMOV) ||
            !(cpuinfo & CPUINFO_FLAGM2)) {
            return -1;
        }
        materialize(u);
        xp_get2(u, p, q, false);
        xe_blr(u, XH(xtd_x87_ext_cmp), xe_keep(in));
        size = u->nc;
        emit(u, a64_cb(true, false, XTD_T1, 0));
        if (xe_keep(in)) {
            emit(u, a64_msr_nzcv(X87_S1));
        }
        xto_stub(u, 0, xexit(u), a64_b(0));
        xhere(u, size);
        u->c_normal = false;
        if (op >= 0x30) {
            xpop(u);
        }
        if (in->flive && fcmp_branch(u, i, true)) {
            u->tf_kind = 3;
        } else {
            fcmp_flags(u, in->flive);
        }
        break;
    case 0x2a: case 0x2b: case 0x0b: case 0x3a: case 0x3b:
        if (rm) {
            xp_hold(u, p, -1);
            u->xatp = u->xatp == q ? -1 : u->xatp;
            f->reg[q] = f->reg[p];
            f->dirty |= 1u << q;
        }
        f->tags &= ~(1u << q);
        if (op != 0x2a) {
            xpop(u);
        }
        break;
    default:
        return 2;
    }
    return 1;
}
#endif /* XTD_X87_EXT */
