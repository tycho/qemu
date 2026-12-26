/*
 * x87 values as doubles in 32-bit units: the state.
 *
 * With 53-bit precision, rounding to nearest and the exceptions masked, an
 * x87 operation on doubles gives the bits the host's double operation gives,
 * as long as operands and result are zeros or normal doubles.  So a unit
 * built under that control word holds x87's registers in v8-v15, TOP and
 * the tags being constants of its code:
 *  - while units run, env has TOP, the tags and whether the control word and
 *    SSE's rounding mode (which FPCR has) suit in one word (env->fpkey),
 *    which the first x87 instruction on a path compares with what the unit
 *    was built for (xguard);
 *  - a value from memory or from a register's home is checked where it is
 *    loaded (xcheck).  Its exponent is known to be in a range from then on,
 *    and the ranges of results follow, so that most operations need no
 *    check of their own; an operand is checked again where they don't show
 *    the result to be normal (xfit);
 *  - what fails a check leaves for the slow unit of the instruction's RIP
 *    (XTD_RIP_SLOW), whose x87 instructions call TCG's helpers.
 * With 24-bit precision the same goes for floats, which a value is held as
 * where it is known to be one (XtdFpu.sg); an operation with a double that
 * isn't is the double's, then rounded (xround).
 *
 * A register's home in env is then a double as well, its other 8 bytes 0
 * (what storing a Q register that holds a double leaves there), or still
 * an 80-bit value, with a mark in the bytes a floatx80 doesn't use.
 *
 * xtd_x87_pack makes env's state such a one, xtd_x87_unpack the usual one
 * again before anything else reads it.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifdef TARGET_X86_64
/* 64-bit units keep x87's state in env: none of this is reached. */
#define X87_KEY     0
#define X87_CC      0
#define X87_FPSR    0
#define X87_OWN     0
#else
#define X87_KEY     ENV_OFF(fpkey)
#define X87_CC      ENV_OFF(fpcc)
#define X87_FPSR    ENV_OFF(fpsr_sse)
#define X87_OWN     ENV_OFF(fpown)
#endif

/* The mark of an 80-bit home, in a word of its own. */
#define X87_MARK(p) (ENV_OFF(fpregs) + 16 * (p) + 12)

/* The exponents of a normal double, and float. */
#define XE_MIN      (-1022)
#define XE_MAX      1023
#define XS_MIN      (-126)
#define XS_MAX      127

/* What a check admits besides zero: any normal number, or a range. */
enum { XK_ANY, XK_W, XK_N, XK_RAW };

/* Code out of line (XtdStub.ool). */
enum {
    XO_VALUE = 1,   /* a value outside xcheck's range: zero, any normal */
    XO_HOME,        /* a home that may be an 80-bit value */
    XO_CLAIM,       /* FPSR for x87 */
    XO_RELEASE,     /* FPSR for SSE */
    XO_PE,          /* x87's inexact flag into T2, FPUS */
    XO_FLOAT,       /* whether a double is in a float's range */
    XO_INT,         /* whether one rounds to a 16 or 32-bit integer */
    XO_CONV,        /* xconv */
    XO_OP,          /* whether floats' operation fits (xfit_s) */
    XO_TIE,         /* a double between two floats (xround) */
    XO_ROUND,       /* a home's 80-bit value to be stored rounded */
    XO_EXT,         /* a zero as an 80-bit value, or its check (xe_out) */
};
enum { XV_ZERO = 1, XV_ANY = 2, XV_DBL = 4 };

/*
 * With 64-bit precision, the pairs that hold 80-bit values (x87-ext.c.inc):
 * the significand's register, and the sign and exponent's.
 */
#define XP_N    3
#define XP_ARG  (XP_N + 1)      /* (T2, T3) */
#define XE_CHECK    2           /* xe_out's part for xp_load */
#define XP_ARG1 (XP_N + 2)      /* the first operand of two */

static const uint8_t xp_m[] = { 0, 2, 4, 20, XTD_T2, 14 };
static const uint8_t xp_e[] = { 0, 3, 5, 21, XTD_T3, 15 };

enum { XA_ADD, XA_MUL, XA_DIV, XA_SUB, XA_SQRT };

static void xldst(XtdUnit *u, int size, bool load, int rt, int off)
{
    emit(u, a64_ldst_u(size, load, rt, XTD_ENV, off));
}

/* A branch W (add_fix's KIND) to stub S; one to word TO. */
static void xto_stub(XtdUnit *u, int kind, int s, uint32_t w)
{
    add_fix(u, kind, -1, s, -1);
    emit(u, w);
}

static void xto_word(XtdUnit *u, int kind, int to, uint32_t w)
{
    if (u->nfix < XTD_MAX_CODE) {
        add_fix(u, kind, -1, -1, -1);
        u->fix[u->nfix - 1].to_word = to;
    }
    emit(u, w);
}

/* The forward branch at word AT, to here. */
static void xhere(XtdUnit *u, int at)
{
    int d = u->nc - at;

    if (u->overflow) {
        return;
    }
    if ((u->code[at] & 0x7e000000) == 0x36000000) {
        u->code[at] |= (d & 0x3fff) << 5;
    } else if ((u->code[at] & 0x7c000000) == 0x14000000) {
        u->code[at] |= d & 0x3ffffff;
    } else {
        u->code[at] |= (d & 0x7ffff) << 5;
    }
}

static uint32_t xlimm(uint64_t v, bool sf)
{
    uint32_t enc = 0;

    if (!a64_limm(v, sf, &enc)) {
        g_assert_not_reached();
    }
    return enc;
}

/* Out-of-line code KIND, which goes back to where xback() is next called. */
static int xool(XtdUnit *u, int kind, int reg, int arg, int exit)
{
    int s = add_stub(0, false, false);

    xtd_stub[s].ool = kind;
    xtd_stub[s].oreg = reg;
    xtd_stub[s].oarg = arg;
    xtd_stub[s].oexit = exit;
    return s;
}

static void xback(XtdUnit *u, int s)
{
    xtd_stub[s].oback = u->nc;
}

/*
 * The exit of the instruction being lowered (or the edge into a join) to
 * its RIP's slow unit, one stub for all of its checks: no register that
 * held a value when the first was made is written before the last, but
 * by xform, which starts another.
 */
static int xexit(XtdUnit *u)
{
    if (u->xslow < 0) {
        u->xslow = add_stub(u->xpc | XTD_RIP_SLOW, u->c_normal, false);
    }
    return u->xslow;
}

static int xrefs(const XtdFpu *f, int r)
{
    int n = 0;

    for (int p = 0; p < 8; p++) {
        n += f->reg[p] == r;
    }
    return n;
}

/*
 * A register of v8-v15 holding nothing: there is one where P holds none, or
 * one that another shares.
 */
static int xalloc(XtdUnit *u)
{
    for (int r = 8; r < 16; r++) {
        if (!xrefs(&u->vs.f, r)) {
            return r;
        }
    }
    g_assert_not_reached();
}

/* A register for a new value of P: P's own, unless another has it too. */
static int xdest(XtdUnit *u, int p)
{
    XtdFpu *f = &u->vs.f;

    return f->reg[p] && xrefs(f, f->reg[p]) == 1 ? f->reg[p] : xalloc(u);
}

/*
 * P's value: register R, its exponent in [LO, HI] or it is zero (not NZ);
 * held as a float (S).
 */
static void xset(XtdUnit *u, int p, int r, int lo, int hi, bool nz, bool s)
{
    XtdFpu *f = &u->vs.f;
    uint8_t b = 1u << p;

    f->reg[p] = r;
    f->lo[p] = MAX(lo, s ? XS_MIN : XE_MIN);
    f->hi[p] = MIN(hi, s ? XS_MAX : XE_MAX);
    f->sg = s ? f->sg | b : f->sg & ~b;
    f->nz = nz ? f->nz | b : f->nz & ~b;
    f->dirty |= b;
    f->dk &= ~b;
    f->wide &= ~b;
}

/* env->fpkey for F's TOP and tags, in the mode the unit is for. */
static int xkey(const XtdUnit *u, const XtdFpu *f)
{
    return X86_FPKEY_ON | u->xmodebit | f->top |
           (uint8_t)~f->tags << X86_FPKEY_VALID_SHIFT;
}

/*
 * Register D, for the result of an operation on R (or -1) and RB: zero if it
 * is neither.  Under FPCR.NEP an operation on one register leaves D's upper
 * bits as they were, and one on two makes some cores wait for D's last
 * value.  So a value's register has zeros above it at all times.
 */
static int xclean2(XtdUnit *u, int d, int r, int rb)
{
    if (d != r && d != rb) {
        emit(u, a64_movi16b(d, 0));
    }
    return d;
}

static int xclean(XtdUnit *u, int d, int r)
{
    return xclean2(u, d, r, r);
}

static void xp_home(XtdUnit *u, bool load, int r, int p);
static void xp_load(XtdUnit *u, int r, int p);
static void xp_mov(XtdUnit *u, int to, int from);
static void xe_out(XtdUnit *u, const XtdStub *st);

/*
 * env made what the unit knows: the values' homes, TOP, the tags, FIP.
 * T2, T3 and VT0 are scratches; the values stay held.
 */
static void xflush(XtdUnit *u)
{
    XtdFpu *f = &u->vs.f;
    int key = xkey(u, f);

    if (!f->on) {
        return;
    }
    for (int p = 0; p < 8; p++) {
        int at = ENV_OFF(fpregs) + 16 * p;

        if (!(f->dirty >> p & 1)) {
            continue;
        }
        if (u->xext) {
            xp_home(u, false, f->reg[p], p);
            continue;
        }
        if (f->sg >> p & 1) {
            emit(u, a64_fp1(5, false, xclean(u, XTD_VT0, -1), f->reg[p]));
            emit(u, a64_vldst_u(3, false, XTD_VT0, XTD_ENV, at));
            xldst(u, 2, false, A64_ZR, X87_MARK(p));
        } else {
            emit(u, a64_vldst_u(4, false, f->reg[p], XTD_ENV, at));
        }
    }
    f->dk |= f->dirty;
    f->dirty = 0;
    if (f->ekey != key) {
        if (!f->mode) {
            /* The mode's bit is env's, or bits: of two for 64 bits. */
            int bits = u->xext ? X86_FPKEY_E | X86_FPKEY_Z : u->xmodebit;

            key &= ~bits;
            xldst(u, 1, true, XTD_T3, X87_KEY);
            emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3,
                                xlimm(bits, false)));
        }
        movi(u, XTD_T2, key);
        if (!f->mode) {
            emit(u, a64_logic_r(1, false, XTD_T2, XTD_T2, XTD_T3));
        }
        xldst(u, 1, false, XTD_T2, X87_KEY);
        f->ekey = xkey(u, f);
    }
    if (f->fips) {
        add_fix(u, 3, -1, -1, add_rip_lit(u, f->fip));
        emit(u, a64_ldr_lit(XTD_T2, 0));
        xldst(u, 2, false, XTD_T2, ENV_OFF(fpip));
        f->fips = false;
    }
}

/* TOP, the tags and the mode those the unit's code is for, or leave. */
static void xguard(XtdUnit *u, int top, uint8_t tags)
{
    XtdFpu *f = &u->vs.f;
    int key;

    f->on = f->mode = true;
    f->top = top;
    f->tags = tags;
    f->ekey = key = xkey(u, f);
    f->dirty = f->dk = f->nz = f->sg = 0;
    f->fips = false;
    memset(f->reg, 0, sizeof(f->reg));
    f->wide = 0;
    f->on = false;      /* the exit has nothing to store */
    xldst(u, 1, true, XTD_T2, X87_KEY);
    if (key < 0x1000) {
        emit(u, a64_addsub_i(2, false, XTD_T2, XTD_T2, key, false));
    } else {
        movi(u, XTD_T3, key);
        emit(u, a64_logic_r(2, false, XTD_T2, XTD_T2, XTD_T3));
    }
    xto_stub(u, 1, xexit(u), a64_cb(true, false, XTD_T2, 0));
    f->on = true;
}

/* The mode alone, after an instruction that may have changed it. */
static void xmode(XtdUnit *u)
{
    if (u->vs.f.mode) {
        return;
    }
    xldst(u, 1, true, XTD_T2, X87_KEY);
    xto_stub(u, 2, xexit(u), a64_tb(false, XTD_T2, ctz32(u->xmodebit), 0));
    u->vs.f.mode = true;
}

/*
 * FPSR may take the flags of x87's operations (XOWN_X87) or of SSE's
 * (XOWN_SSE).  T1 to T3 are scratches.
 */
static void xown(XtdUnit *u, int who)
{
    XtdFpu *f = &u->vs.f;
    int s;

    if (!u->xany || (f->own & who)) {
        return;
    }
    xldst(u, 2, true, XTD_T2, X87_OWN);
    if (who == XOWN_X87) {
        s = xool(u, XO_CLAIM, 0, 0, -1);
        xto_stub(u, 1, s, a64_cb(false, false, XTD_T2, 0));
    } else {
        s = xool(u, XO_RELEASE, 0, 0, -1);
        xto_stub(u, 2, s, a64_tb(true, XTD_T2, 0, 0));
    }
    xback(u, s);
    f->own = who;
}

/* After the inexact flag of either was cleared: neither's known set. */
static void xunowned(XtdUnit *u)
{
    if (u->xany) {
        xldst(u, 2, false, A64_ZR, X87_OWN);
    }
}

/*
 * After LDMXCSR: another rounding takes fpkey's mode bit away, but not one
 * for 64 bits.  Nearest again doesn't bring it back: it leaves for a slow
 * unit, once.
 */
static void xmxcsr(XtdUnit *u)
{
    int at;

    if (u->xany) {
        xldst(u, 2, true, XTD_T2, ENV_OFF(mxcsr));
        emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2, xlimm(0x6000, false)));
        at = u->nc;
        emit(u, a64_cb(false, false, XTD_T2, 0));
        xldst(u, 1, true, XTD_T2, X87_KEY);
        emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2,
                            xlimm((uint32_t)~(X86_FPKEY_D | X86_FPKEY_S),
                                  false)));
        xldst(u, 1, false, XTD_T2, X87_KEY);
        xhere(u, at);
        u->vs.f.mode &= u->xext;
    }
}

/* C1 clear. */
static void xc1(XtdUnit *u)
{
    if (!u->vs.f.c1z) {
        xldst(u, 1, false, A64_ZR, X87_CC + 2);
        u->vs.f.c1z = true;
    }
}

/*
 * The 80-bit value T2 (significand), T3 (sign and exponent) into R as a
 * double, if it is zero or a normal double exactly; else to stub EXIT.  The
 * conversion is the unit's one subroutine (xconv), T1 0 if it can be done.
 */
static void x80_to_d(XtdUnit *u, int r, int exit)
{
    if (u->xconv < 0) {
        u->xconv = xool(u, XO_CONV, 0, 0, -1);
    }
    xto_stub(u, 5, u->xconv, a64_bl(0));
    xto_stub(u, 1, exit, a64_cb(true, true, XTD_T1, 0));
    emit(u, a64_fmov_gv(true, true, r, XTD_T2));
}

static void xconv(XtdUnit *u)
{
    int inexact, zero;

    emit(u, a64_logic_i(0, true, XTD_T1, XTD_T2, xlimm(0x7ff, true)));
    inexact = u->nc;
    emit(u, a64_cb(true, true, XTD_T1, 0));
    zero = u->nc;
    emit(u, a64_tb(false, XTD_T2, 63, 0));
    emit(u, a64_bitfield(2, false, XTD_T1, XTD_T3, 0, 14));
    emit(u, a64_addsub_i(2, false, XTD_T1, XTD_T1, 3, true));
    emit(u, a64_addsub_i(2, false, XTD_T1, XTD_T1, 0xc00, false));
    /* The double: fraction, exponent T1, sign. */
    emit(u, a64_bitfield(2, true, XTD_T2, XTD_T2, 11, 62));
    emit(u, a64_bitfield(1, true, XTD_T2, XTD_T1, 64 - 52, 10));
    emit(u, a64_lsr_i(false, XTD_T3, XTD_T3, 15));
    emit(u, a64_bitfield(1, true, XTD_T2, XTD_T3, 1, 0));
    /* 1 <= T1 <= 2046, or T1's sign is left clear in T3 & ~T1. */
    emit(u, a64_addsub_i(2, false, XTD_T3, XTD_T1, 1, false));
    emit(u, a64_addsub_i(2, false, XTD_T1, XTD_T3, 2046, false));
    emit(u, a64_bic(false, XTD_T1, XTD_T1, XTD_T3));
    emit(u, a64_orn(false, XTD_T1, A64_ZR, XTD_T1));
    emit(u, a64_lsr_i(false, XTD_T1, XTD_T1, 31));
    xhere(u, inexact);
    emit(u, a64_br_ret(30));
    xhere(u, zero);
    emit(u, a64_bitfield(2, false, XTD_T1, XTD_T3, 0, 14));
    emit(u, a64_logic_r(1, true, XTD_T1, XTD_T1, XTD_T2));
    emit(u, a64_lsl_i(true, XTD_T2, XTD_T3, 48));
    emit(u, a64_br_ret(30));
}

/*
 * T2 and register R, a double: a float when rounded, neither too large nor
 * too small, or leave.  T3 is a scratch, and T2.
 */
static void xfloat_check(XtdUnit *u)
{
    int s;

    /* -63 to 64 inline: the exponent's five upper bits 01111 or 10000. */
    emit(u, a64_logic_rs(2, true, XTD_T3, XTD_T2, XTD_T2, A64_LSL, 1));
    emit(u, a64_bitfield(2, true, XTD_T3, XTD_T3, 59, 62));
    emit(u, a64_logic_i(2, false, XTD_T3, XTD_T3, xlimm(8, false)));
    s = xool(u, XO_FLOAT, 0, 0, xexit(u));
    xto_stub(u, 1, s, a64_cb(true, false, XTD_T3, 0));
    xback(u, s);
}

/* The double in R is a float exactly, or leave; then it is one there. */
static void xnarrow(XtdUnit *u, int r)
{
    emit(u, a64_fmov_gv(false, true, XTD_T2, r));
    emit(u, a64_lsl_i(true, XTD_T3, XTD_T2, 64 - 29));
    xto_stub(u, 1, xexit(u), a64_cb(true, true, XTD_T3, 0));
    xfloat_check(u);
    emit(u, a64_fp1(4, true, r, r));
}

/* P's value held as a float (S; or leave) or as a double. */
static void xform(XtdUnit *u, int p, bool s)
{
    XtdFpu *f = &u->vs.f;
    int r = f->reg[p];

    if ((f->sg >> p & 1) == s) {
        return;
    }
    if (s) {
        xnarrow(u, r);
    } else {
        emit(u, a64_fp1(5, false, r, r));
    }
    for (int q = 0; q < 8; q++) {
        if (f->reg[q] == r) {
            f->sg ^= 1u << q;
            f->lo[q] = MAX(f->lo[q], XS_MIN);
            f->hi[q] = MIN(f->hi[q], XS_MAX);
        }
    }
    u->xslow = -1;      /* the exits from here on have R's new format */
}

/* P's home into register R, held and clean, as a float if S. */
static void xload(XtdUnit *u, int p, int r, bool s)
{
    XtdFpu *f = &u->vs.f;
    uint8_t b = 1u << p;
    int ool = -1;

    if (u->xext) {
        xp_load(u, r, p);
        f->reg[p] = r;
        f->dirty &= ~b;
        return;
    }
    if (!(f->dk & b)) {
        int exit = xexit(u);

        ool = xool(u, XO_HOME, r, p, exit);
        xldst(u, 2, true, XTD_T2, X87_MARK(p));
        xto_stub(u, 1, ool, a64_cb(true, false, XTD_T2, 0));
    }
    emit(u, a64_vldst_u(3, true, r, XTD_ENV, ENV_OFF(fpregs) + 16 * p));
    if (ool >= 0) {
        xback(u, ool);
    }
    if (s) {
        xnarrow(u, r);
    }
    f->reg[p] = r;
    f->lo[p] = s ? XS_MIN : XE_MIN;
    f->hi[p] = s ? XS_MAX : XE_MAX;
    f->sg = s ? f->sg | b : f->sg & ~b;
    f->nz &= ~b;
    f->dirty &= ~b;
    f->wide &= ~b;
}

static int xval(XtdUnit *u, int p)
{
    if (!u->vs.f.reg[p]) {
        xload(u, p, xalloc(u), u->xsingle);
    }
    return u->vs.f.reg[p];
}

/*
 * The float or (DBL) double whose bits are in G: zero (unless NZ) or, by
 * KIND, any normal one, one of exponent -511 to 512 (W) or -255 to 256 (N);
 * else leave.  A float's is always "any".  T3 is a scratch.
 *
 * The exponent's two upper bits differ just from -511 to 512 (a float's:
 * -63 to 64), and the third is as the second from -255 to 256.
 */
static void xcheck(XtdUnit *u, int g, bool dbl, int kind, bool nz)
{
    int top = dbl ? 62 : 30, exit = xexit(u), how = dbl ? XV_DBL : 0, s;

    if (!dbl) {
        kind = XK_ANY;
    }
    how |= (nz ? 0 : XV_ZERO) | (kind == XK_ANY ? XV_ANY : 0);
    emit(u, a64_logic_rs(2, dbl, XTD_T3, g, g, A64_LSL, 1));
    if (how & (XV_ZERO | XV_ANY)) {
        s = xool(u, XO_VALUE, g, how, exit);
        xto_stub(u, 2, s, a64_tb(false, XTD_T3, top, 0));
        xback(u, s);
    } else {
        xto_stub(u, 2, exit, a64_tb(false, XTD_T3, top, 0));
    }
    if (kind == XK_N) {
        xto_stub(u, 2, exit, a64_tb(true, XTD_T3, top - 1, 0));
    }
}

static const int16_t xk_lo[] = { XE_MIN, -511, -255 };
static const int16_t xk_hi[] = { XE_MAX, 512, 256 };

/* P's held double checked: every register with the same value is known. */
static void xneed(XtdUnit *u, int p, int kind, bool nz)
{
    XtdFpu *f = &u->vs.f;

    emit(u, a64_fmov_gv(false, true, XTD_T2, f->reg[p]));
    xcheck(u, XTD_T2, true, kind, nz);
    for (int q = 0; q < 8; q++) {
        if (f->reg[q] == f->reg[p]) {
            f->lo[q] = MAX(f->lo[q], xk_lo[kind]);
            f->hi[q] = MIN(f->hi[q], xk_hi[kind]);
            f->nz |= nz ? 1u << q : 0;
        }
    }
}

/*
 * Of floats' A OP B, an operand's bits in T2 outside the range that shows
 * the result to be a normal one's: back if the operand is zero (a dividend)
 * or the double result is zero or has an exponent from OLO to OHI, what
 * xfit_s says of it; else leave.  OARG: the operation, B, whether the
 * operand is B and whether it is memory's, any bits.
 */
#define XOP_ARG(op, b, isb, fresh)                                      \
    ((op) | (b) << 4 | (isb) << 10 | (fresh) << 11)

static void xunpack(XtdUnit *u);

static void xop_out(XtdUnit *u, const XtdStub *st)
{
    static const uint8_t fop[] = { 2, 0, 1, 3 };
    int op = st->oarg & 15, a = st->oreg, b = st->oarg >> 4 & 63;
    bool isb = st->oarg >> 10 & 1, fresh = st->oarg >> 11 & 1;
    int da = XTD_VT0, db = XTD_VT1, was = -1;

    emit(u, a64_lsl_i(false, XTD_T3, XTD_T2, 1));
    if (op == XA_DIV && isb) {
        xto_stub(u, 1, st->oexit, a64_cb(false, false, XTD_T3, 0));
    } else {
        xto_word(u, 1, st->oback, a64_cb(false, false, XTD_T3, 0));
    }
    if (fresh) {
        /* A normal one: E + 1 has a bit but 0. */
        emit(u, a64_lsr_i(false, XTD_T3, XTD_T3, 24));
        emit(u, a64_addsub_i(0, false, XTD_T3, XTD_T3, 1, false));
        emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3, xlimm(0xfe, false)));
        xto_stub(u, 1, st->oexit, a64_cb(false, false, XTD_T3, 0));
    }
    if (op == XA_DIV && !isb) {
        emit(u, a64_fmov_gv(false, false, XTD_T3, b));
        emit(u, a64_lsl_i(false, XTD_T3, XTD_T3, 1));
        xto_stub(u, 1, st->oexit, a64_cb(false, false, XTD_T3, 0));
    }
    if (b == XTD_VT0) {
        db = XTD_VT0;
        da = XTD_VT1;
    }
    was = a == XTD_VT0 || b == XTD_VT0 ? XTD_VT0 : -1;
    /* The other first: VT0 may be one of them. */
    emit(u, a64_fp1(5, false, xclean(u, XTD_VT1, -1),
                    da == XTD_VT1 ? a : b));
    emit(u, a64_fp1(5, false, xclean(u, XTD_VT0, was),
                    da == XTD_VT0 ? a : b));
    emit(u, a64_fp2(fop[op], true, XTD_VT1, da, db));
    if (was >= 0) {
        emit(u, a64_fp1(4, true, was, was));
    }
    emit(u, a64_fmov_gv(false, true, XTD_T2, XTD_VT1));
    emit(u, a64_lsl_i(true, XTD_T3, XTD_T2, 1));
    xto_word(u, 1, st->oback, a64_cb(false, true, XTD_T3, 0));
    emit(u, a64_lsr_i(true, XTD_T3, XTD_T3, 53));
    emit(u, a64_addsub_i(2, false, XTD_T3, XTD_T3, 1023 + st->olo, false));
    /* Below OHI: rounding may take it to the next. */
    emit(u, a64_addsub_i(2, false, XTD_T2, XTD_T3, st->ohi - st->olo, false));
    emit(u, a64_bic(false, XTD_T2, XTD_T2, XTD_T3));
    xto_word(u, 2, st->oback, a64_tb(true, XTD_T2, 31, 0));
    xto_stub(u, 0, st->oexit, a64_b(0));
}

/*
 * The double A OP B, in VT1 and its bits in T2, is halfway between two
 * floats.  If it isn't exact, its last bit is moved towards what is, for
 * the float next to that to be the nearest: the sign of the error, or of
 * the remainder of a division or a root, says which way.  T1 and T3 are
 * scratches; no flags, as the guest's may be live.
 */
static void xtie_out(XtdUnit *u, const XtdStub *st)
{
    int op = st->oarg & 15, a = st->oreg, b = st->oarg >> 4 & 63;
    int r = XTD_VT1, exact;
    bool sub = op == XA_SUB;

    switch (op) {
    case XA_MUL:
        emit(u, a64_fp3(3, true, r, a, b, r));      /* a * b - r */
        break;
    case XA_DIV:
        emit(u, a64_fp3(1, true, r, r, b, a));      /* a - r * b */
        break;
    case XA_SQRT:
        emit(u, a64_fp3(1, true, r, r, r, a));
        break;
    default: {
        int small, done;

        emit(u, a64_fmov_gv(false, true, XTD_T1, a));
        emit(u, a64_fmov_gv(false, true, XTD_T3, b));
        emit(u, a64_bitfield(2, true, XTD_T1, XTD_T1, 0, 62));
        emit(u, a64_bitfield(2, true, XTD_T3, XTD_T3, 0, 62));
        emit(u, a64_addsub_r(2, true, XTD_T1, XTD_T1, XTD_T3, A64_LSL,
                             0));
        small = u->nc;
        emit(u, a64_tb(true, XTD_T1, 63, 0));
        /* |A| >= |B|: B - (r - A), or -B - (r - A). */
        emit(u, a64_fp2(3, true, r, r, a));
        if (sub) {
            emit(u, a64_fp2(2, true, r, r, b));
            emit(u, a64_fp1(2, true, r, r));
        } else {
            emit(u, a64_fp2(3, true, r, b, r));
        }
        done = u->nc;
        emit(u, a64_b(0));
        xhere(u, small);
        emit(u, a64_fp2(sub ? 2 : 3, true, r, r, b));
        emit(u, a64_fp2(3, true, r, a, r));
        xhere(u, done);
    }
    }
    emit(u, a64_fmov_gv(false, true, XTD_T1, r));
    emit(u, a64_lsl_i(true, XTD_T3, XTD_T1, 1));
    exact = u->nc;
    emit(u, a64_cb(false, true, XTD_T3, 0));
    if (op == XA_DIV || op == XA_SQRT) {
        emit(u, a64_fmov_gv(false, true, XTD_T3, a));
    }
    emit(u, a64_logic_r(2, true, XTD_T1, XTD_T1,
                        op == XA_DIV || op == XA_SQRT ? XTD_T3 : XTD_T2));
    emit(u, a64_bitfield(0, true, XTD_T1, XTD_T1, 63, 63));
    emit(u, a64_logic_i(1, true, XTD_T1, XTD_T1, xlimm(1, true)));
    emit(u, a64_addsub_r(0, true, XTD_T2, XTD_T2, XTD_T1, A64_LSL, 0));
    xhere(u, exact);
    emit(u, a64_fmov_gv(true, true, r, XTD_T2));
    xto_word(u, 0, st->oback, a64_b(0));
}

/* P's home has now, or likely has, an 80-bit value. */
static void xset_wide(XtdUnit *u, int p)
{
    XtdFpu *f = &u->vs.f;
    uint8_t b = 1u << p;

    f->reg[p] = 0;
    f->dirty &= ~b;
    f->nz &= ~b;
    f->dk &= ~b;
    f->wide |= b;
}

/*
 * The 80-bit value of home P into VT0 as a float or (DBL) double, rounded
 * once, with its inexact flag; or leave, if its exponent is outside -64 to
 * 63 or -511 to 512.  A zero's home is a double's, and a denormal leaves.
 */
static void xround_out(XtdUnit *u, const XtdStub *st)
{
    int at = ENV_OFF(fpregs) + 16 * st->oreg;
    bool dbl = st->oarg;
    int low = dbl ? 512 : 64, bias = dbl ? 1023 : 127, sub;

    xldst(u, 3, true, XTD_T2, at);
    xldst(u, 1, true, XTD_T3, at + 8);
    xto_stub(u, 2, st->oexit, a64_tb(false, XTD_T2, 63, 0));
    /* The result's exponent field, less LOW. */
    sub = 16383 - bias + low;
    emit(u, a64_bitfield(2, false, XTD_T1, XTD_T3, 0, 14));
    emit(u, a64_addsub_i(2, false, XTD_T1, XTD_T1, sub >> 12, true));
    emit(u, a64_addsub_i(2, false, XTD_T1, XTD_T1, sub & 0xfff, false));
    emit(u, a64_logic_i(0, false, XTD_T2, XTD_T1,
                        xlimm((uint32_t)-(dbl ? 1024 : 128), false)));
    xto_stub(u, 1, st->oexit, a64_cb(true, false, XTD_T2, 0));
    /*
     * The significand as an integer: 63 more.  Not before the exponent's
     * check, as a NaN's would set the inexact flag.
     */
    xldst(u, 3, true, XTD_T2, at);
    emit(u, a64_ucvtf_x(dbl, xclean(u, XTD_VT0, -1), XTD_T2));
    emit(u, a64_fmov_gv(false, dbl, XTD_T2, XTD_VT0));
    emit(u, a64_addsub_i(2, true, XTD_T1, XTD_T1, bias + 63 - low, false));
    emit(u, a64_addsub_r(0, dbl, XTD_T2, XTD_T2, XTD_T1, A64_LSL,
                         dbl ? 52 : 23));
    emit(u, a64_lsr_i(false, XTD_T3, XTD_T3, 15));
    emit(u, a64_logic_rs(1, dbl, XTD_T2, XTD_T2, XTD_T3, A64_LSL,
                         dbl ? 63 : 31));
    emit(u, a64_fmov_gv(true, dbl, XTD_VT0, XTD_T2));
    xto_word(u, 0, st->oback, a64_b(0));
}

/* The out-of-line code of stub ST. */
static void xool_emit(XtdUnit *u, const XtdStub *st)
{
    int g = st->oreg, at;
    bool dbl = st->oarg & XV_DBL;

    switch (st->ool) {
    case XO_VALUE:
        emit(u, a64_lsl_i(dbl, XTD_T3, g, 1));
        if (st->oarg & XV_ZERO) {
            xto_word(u, 1, st->oback, a64_cb(false, dbl, XTD_T3, 0));
        } else {
            xto_stub(u, 1, st->oexit, a64_cb(false, dbl, XTD_T3, 0));
        }
        if (st->oarg & XV_ANY) {
            /* The exponent neither 0 nor all ones: E + 1 has a bit but 0. */
            emit(u, a64_lsr_i(dbl, XTD_T3, XTD_T3, dbl ? 53 : 24));
            emit(u, a64_addsub_i(0, false, XTD_T3, XTD_T3, 1, false));
            emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3,
                                xlimm(dbl ? 0x7fe : 0xfe, false)));
            xto_word(u, 1, st->oback, a64_cb(true, false, XTD_T3, 0));
        }
        xto_stub(u, 0, st->oexit, a64_b(0));
        return;
    case XO_HOME:
        xldst(u, 3, true, XTD_T2, ENV_OFF(fpregs) + 16 * st->oarg);
        xldst(u, 1, true, XTD_T3, ENV_OFF(fpregs) + 16 * st->oarg + 8);
        x80_to_d(u, g, st->oexit);
        break;
    case XO_CONV:
        xconv(u);
        return;
    case XO_CLAIM:
        /* Both inexact flags set already: no need to tell them apart. */
        emit(u, a64_mrs_fpsr(XTD_T2));
        xldst(u, 1, true, XTD_T3, ENV_OFF(fpus));
        emit(u, a64_bitfield(2, false, XTD_T1, XTD_T2, 4, 4));
        emit(u, a64_logic_rs(0, false, XTD_T1, XTD_T1, XTD_T3, A64_LSR, 5));
        at = u->nc;
        emit(u, a64_cb(false, false, XTD_T1, 0));
        movi(u, XTD_T1, X86_FPOWN_BOTH);
        xldst(u, 2, false, XTD_T1, X87_OWN);
        xto_word(u, 0, st->oback, a64_b(0));
        xhere(u, at);
        xldst(u, 2, false, XTD_T2, X87_FPSR);
        emit(u, a64_msr_fpsr(A64_ZR));
        movi(u, XTD_T1, X86_FPOWN_X87);
        xldst(u, 2, false, XTD_T1, X87_OWN);
        break;
    case XO_RELEASE:
        emit(u, a64_mrs_fpsr(XTD_T2));
        emit(u, a64_bitfield(2, false, XTD_T2, XTD_T2, 4, 4));
        xldst(u, 1, true, XTD_T3, ENV_OFF(fpus));
        emit(u, a64_logic_rs(1, false, XTD_T3, XTD_T3, XTD_T2, A64_LSL, 5));
        xldst(u, 1, false, XTD_T3, ENV_OFF(fpus));
        xldst(u, 2, true, XTD_T2, X87_FPSR);
        emit(u, a64_msr_fpsr(XTD_T2));
        xldst(u, 2, false, A64_ZR, X87_OWN);
        break;
    case XO_PE:
        xldst(u, 2, true, XTD_T3, X87_OWN);
        xto_word(u, 2, st->oback, a64_tb(false, XTD_T3, 0, 0));
        emit(u, a64_mrs_fpsr(XTD_T3));
        emit(u, a64_bitfield(2, false, XTD_T3, XTD_T3, 4, 4));
        emit(u, a64_logic_rs(1, false, XTD_T2, XTD_T2, XTD_T3, A64_LSL, 5));
        xldst(u, 1, false, XTD_T2, ENV_OFF(fpus));
        break;
    case XO_FLOAT:
        /* T2's exponent from -126 to 126, or zero */
        emit(u, a64_lsl_i(true, XTD_T3, XTD_T2, 1));
        xto_word(u, 1, st->oback, a64_cb(false, true, XTD_T3, 0));
        emit(u, a64_lsr_i(true, XTD_T3, XTD_T3, 53));
        emit(u, a64_addsub_i(2, false, XTD_T3, XTD_T3, 1023 - 126, false));
        emit(u, a64_addsub_i(2, false, XTD_T2, XTD_T3, 253, false));
        emit(u, a64_bic(false, XTD_T2, XTD_T2, XTD_T3));
        xto_word(u, 2, st->oback, a64_tb(true, XTD_T2, 31, 0));
        xto_stub(u, 0, st->oexit, a64_b(0));
        return;
    case XO_OP:
        xop_out(u, st);
        return;
    case XO_TIE:
        xtie_out(u, st);
        return;
    case XO_ROUND:
        xround_out(u, st);
        return;
    case XO_EXT:
        xe_out(u, st);
        return;
    case XO_INT: {
        /* T3: the exponent's field less 1023 + 63 */
        bool zero = st->oarg & 1, half = st->oarg & 2;

        xto_stub(u, 2, st->oexit, a64_tb(false, XTD_T3, 31, 0));
        emit(u, a64_frint(zero ? 3 : 0, false, true,
                          xclean(u, XTD_VT0, g), g));
        emit(u, a64_fcvtzs(true, true, XTD_T2, XTD_VT0));
        emit(u, a64_bitfield(0, true, XTD_T3, XTD_T2, 0, half ? 15 : 31));
        emit(u, a64_logic_r(2, true, XTD_T3, XTD_T3, XTD_T2));
        xto_stub(u, 1, st->oexit, a64_cb(true, true, XTD_T3, 0));
        break;
    }
    default:
        g_assert_not_reached();
    }
    xto_word(u, 0, st->oback, a64_b(0));
}

/* The state a join could expect, made of F, an edge's. */
static XtdFpu xjoin_of(const XtdUnit *u, const XtdFpu *f)
{
    XtdFpu t = *f;

    if (!t.on) {
        memset(t.reg, 0, sizeof(t.reg));
        t.dirty = 0;
    }
    for (int p = 0; p < 8; p++) {
        /* One register each: another edge's values needn't be the same. */
        for (int q = 0; q < p && t.reg[p]; q++) {
            if (t.reg[q] == t.reg[p]) {
                int r = u->xext ? 1 : 8, end = u->xext ? XP_N + 1 : 16;

                while (r < end && xrefs(&t, r)) {
                    r++;
                }
                if (r == end) {         /* at home, then */
                    r = 0;
                    t.dirty &= ~(1u << p);
                }
                t.reg[p] = r;
            }
        }
        t.lo[p] = t.sg >> p & 1 ? XS_MIN : XE_MIN;
        t.hi[p] = t.sg >> p & 1 ? XS_MAX : XE_MAX;
        if (!t.reg[p]) {
            t.sg &= ~(1u << p);
        }
    }
    t.nz = 0;
    if (u->xext && t.on) {
        /* One of a value held is nothing to go by, an empty one no use. */
        t.dk &= ~t.tags;
        for (int p = 0; p < 8; p++) {
            t.dk &= ~((t.reg[p] != 0) << p);
        }
    } else {
        t.dk = 0;
    }
    t.fips = false;
    t.c1z = false;      /* the guest's: no edge can make it so */
    if (t.on && t.ekey != xkey(u, &t)) {
        t.ekey = -1;
    }
    return t;
}

static bool xjoin_eq(const XtdFpu *a, const XtdFpu *b)
{
    if (a->on != b->on || a->own != b->own || a->pk != b->pk) {
        return false;
    }
    return !a->on ||
           (a->mode == b->mode && a->top == b->top && a->tags == b->tags &&
            a->ekey == b->ekey && a->dirty == b->dirty &&
            a->sg == b->sg && a->dk == b->dk &&
            !memcmp(a->reg, b->reg, sizeof(a->reg)));
}

/* Whether the current state is join state T, no code needed. */
static bool xstate_is(const XtdUnit *u, const XtdFpu *f, const XtdFpu *t)
{
    if ((t->own & ~f->own) || (t->pk && t->pk != f->pk)) {
        return false;
    }
    if (!t->on) {
        return !f->on || (!f->dirty && !f->fips && f->ekey == xkey(u, f));
    }
    if (!f->on || (t->mode && !f->mode) || f->fips || f->top != t->top ||
        f->tags != t->tags || (t->ekey >= 0 && f->ekey != t->ekey) ||
        (f->dirty & ~t->dirty) || (t->dk & ~f->dk)) {
        return false;
    }
    for (int p = 0; p < 8; p++) {
        if (t->reg[p] && (t->reg[p] != f->reg[p] ||
                          ((t->sg ^ f->sg) >> p & 1))) {
            return false;
        }
    }
    return true;
}

/* The held values into the registers join state T has them in. */
static void xmoves(XtdUnit *u, const XtdFpu *t)
{
    XtdFpu *f = &u->vs.f;
    int out = u->xext ? XP_ARG : XTD_VT0;

    for (;;) {
        int p, stuck = -1;

        for (p = 0; p < 8; p++) {
            if (!f->reg[p] || f->reg[p] == t->reg[p]) {
                continue;
            }
            stuck = p;
            if (!xrefs(f, t->reg[p])) {
                break;
            }
        }
        if (stuck < 0) {
            return;
        }
        if (p < 8) {
            if (u->xext) {
                xp_mov(u, t->reg[p], f->reg[p]);
            } else {
                emit(u, a64_fmov_d(t->reg[p], f->reg[p]));
            }
            f->reg[p] = t->reg[p];
            continue;
        }
        /* A cycle: one source out of the way. */
        p = f->reg[stuck];
        if (u->xext) {
            xp_mov(u, out, p);
        } else {
            emit(u, a64_fmov_d(out, p));
        }
        for (int q = 0; q < 8; q++) {
            if (f->reg[q] == p) {
                f->reg[q] = out;
            }
        }
    }
}

/*
 * Into the x87 state of join state T, of the join at PC: what T doesn't
 * hold goes home, what it does is loaded; or, T knowing nothing, env made
 * what it is.
 */
static void xnorm(XtdUnit *u, const XtdFpu *t, vaddr pc)
{
    XtdFpu *f = &u->vs.f;

    if (!u->xany) {
        return;
    }
    u->xpc = pc;
    u->xslow = -1;
    if (t->own & ~f->own) {
        xown(u, t->own);
    }
    if (!t->on) {
        xflush(u);
    } else {
        if (f->on && (f->top != t->top || f->tags != t->tags)) {
            /* Not code a compiler makes. */
            xto_stub(u, 0, xexit(u), a64_b(0));
            *f = *t;
            u->xslow = -1;
            return;
        }
        if (!f->on) {
            xguard(u, t->top, t->tags);
        }
        if (t->mode) {
            xmode(u);
        }
        /* xflush of what T has clean. */
        if ((f->dirty & ~t->dirty) || f->fips ||
            (t->ekey >= 0 && t->ekey != f->ekey)) {
            uint8_t keep = f->dirty & t->dirty;
            int ekey = f->ekey;

            f->dirty &= ~keep;
            if (t->ekey < 0) {
                f->ekey = xkey(u, f);
            }
            xflush(u);
            f->dirty = keep;
            if (t->ekey < 0) {
                f->ekey = ekey;
            }
        }
        for (int p = 0; p < 8; p++) {
            if (!t->reg[p] && f->reg[p]) {
                f->reg[p] = 0;
                f->dk |= u->xext << p;
            }
        }
        for (int p = 0; p < 8; p++) {
            if (f->reg[p]) {
                xform(u, p, t->sg >> p & 1);
            }
        }
        for (int p = 0; p < 8; p++) {
            if (f->reg[p] && ((f->sg ^ t->sg) >> p & 1)) {
                /* Two with the same value, wanted as each. */
                xto_stub(u, 0, xexit(u), a64_b(0));
                *f = *t;
                u->xslow = -1;
                return;
            }
        }
        u->xslow = -1;
        xmoves(u, t);
        for (int p = 0; p < 8; p++) {
            if (t->reg[p] && !f->reg[p]) {
                xload(u, p, t->reg[p], t->sg >> p & 1);
            } else if (t->dk & ~f->dk & 1u << p) {
                xp_load(u, XP_ARG, p);
            }
        }
    }
    if (t->pk == XPK_NO) {
        xunpack(u);     /* an entry at a join, its vectors in place */
    }
    u->xslow = -1;
}

/* The first edge into join T settles what x87 state it has. */
static void xclaim(XtdUnit *u, int t)
{
    if (u->x87d && !u->xset[t] && !u->insn[t].landing) {
        u->jv[t].f = xjoin_of(u, &u->vs.f);
        u->xset[t] = true;
    }
}
