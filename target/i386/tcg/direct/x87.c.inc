/*
 * x87 values as doubles in 32-bit units: the instructions (the state is
 * x87-state.c.inc's).
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef TARGET_X86_64
/* Whether units may hold x87's values as doubles under ENV's CPU model. */
static bool xmodel(const CPUX86State *env)
{
    static int off = -1;    /* the units' switches (XTCG_DT_OFF) */
    uint32_t need = CPUID_7_0_EBX_FDP_EXCPTN_ONLY |
                    CPUID_7_0_EBX_ZERO_FCS_FDS;

    if (off < 0) {
        off = dt_off("x87") || dt_off("doubles");
    }
    return !off && (env->features[FEAT_7_0_EBX] & need) == need;
}
#endif

/*
 * The fpkey bit of the control word FPUC and MXCSR's rounding, or 0; the
 * latter is nothing to 64-bit precision, which FPCR has no part in.
 */
static int xmode_of(uint16_t fpuc, uint32_t mxcsr)
{
#ifdef XTD_X87_EXT
    static int noext = -1;

    if (noext < 0) {
        noext = dt_off("ext80");
    }
    if ((fpuc & 0x33f) == 0x33f && !noext) {
        return (fpuc >> 10 & 3) == 0 ? X86_FPKEY_E
               : (fpuc >> 10 & 3) == 3 ? X86_FPKEY_Z : 0;
    }
#endif
    if ((fpuc & 0x3f) != 0x3f || (fpuc >> 10 & 3) || (mxcsr & 0x6000)) {
        return 0;
    }
    return (fpuc >> 8 & 3) == 2 ? X86_FPKEY_D
           : (fpuc >> 8 & 3) == 0 ? X86_FPKEY_S : 0;
}

/*
 * ENV's x87 state made what units that hold doubles have.  Integer
 * operations alone here and below, as the host's FPSR may be the guest's.
 */
#ifndef TARGET_X86_64
static void xtd_x87_pack_any(CPUX86State *env)
{
    int valid = 0;

    if (env->fpkey) {
        return;
    }
    for (int p = 0; p < 8; p++) {
        valid |= (env->fptags[p] == 0) << p;
        stl_he_p((uint8_t *)&env->fpregs[p] + 12, 1);
    }
    env->fpkey = X86_FPKEY_ON | xmode_of(env->fpuc, env->mxcsr) |
                 (env->fpstt & 7) | valid << X86_FPKEY_VALID_SHIFT;
    env->fpcc = (env->fpus & 0x4500) | (env->fpus & 0x200) << 16;
    env->fpus &= ~0x4700;
}
#endif

/* The same if its mode is one of theirs. */
bool xtd_x87_pack(CPUX86State *env)
{
#ifndef TARGET_X86_64
    if (xmodel(env) && xmode_of(env->fpuc, env->mxcsr)) {
        xtd_x87_pack_any(env);
        return true;
    }
#endif
    return false;
}

uint32_t xtd_x87_key(CPUX86State *env)
{
    int key = X86_FPKEY_ON;
#ifndef TARGET_X86_64
    int mode = xmode_of(env->fpuc, env->mxcsr);

    if (!xmodel(env)) {
        return 0;
    }
    if (mode) {
        key |= mode | (env->fpstt & 7);
        for (int p = 0; p < 8; p++) {
            key |= (env->fptags[p] == 0) << (X86_FPKEY_VALID_SHIFT + p);
        }
    }
    return key;
#else
    return key & 0;
#endif
}

void xtd_x87_unpack(CPUX86State *env)
{
#ifndef TARGET_X86_64
    if (!env->fpkey) {
        return;
    }
    for (int p = 0; p < 8; p++) {
        uint64_t v = env->fpregs[p].d.low;

        env->fptags[p] = !(env->fpkey >> (X86_FPKEY_VALID_SHIFT + p) & 1);
        if (ldl_he_p((uint8_t *)&env->fpregs[p] + 12)) {
            continue;
        }
        env->fpregs[p].d.high = v >> 48 & 0x8000;
        if (v << 1) {
            env->fpregs[p].d.low = v << 11 | 1ull << 63;
            env->fpregs[p].d.high |= (v >> 52 & 0x7ff) + (0x3fff - 0x3ff);
        } else {
            env->fpregs[p].d.low = 0;
        }
    }
    env->fpstt = env->fpkey & 7;
    env->fpus |= env->fpcc | env->fpcc >> 16;
    env->fpkey = 0;
#endif
}

/* Units have been left: env's x87 state and FPSR as all other code has them. */
void xtd_x87_release(CPUX86State *env)
{
#ifndef TARGET_X86_64
    xtd_x87_unpack(env);
#ifdef __aarch64__
    if (env->fpown == X86_FPOWN_X87) {
        uint64_t fpsr;

        asm volatile("mrs %0, fpsr" : "=r"(fpsr));
        env->fpus |= (fpsr >> 4 & 1) << 5;
        fpsr = env->fpsr_sse;
        asm volatile("msr fpsr, %0" : : "r"(fpsr));
    }
#endif
    env->fpown = X86_FPOWN_SSE;
#endif
}

/*
 * env's state the usual one, for code other than this file's to read (the
 * vectors out already: call_prep, or an entry).
 */
static void xunpack(XtdUnit *u)
{
    XtdFpu *f = &u->vs.f;
    int at = 0;

    if (!u->xany || f->pk == XPK_NO) {
        return;
    }
    if (f->pk != XPK_YES) {
        xldst(u, 1, true, XTD_T2, X87_KEY);
        at = u->nc;
        emit(u, a64_cb(false, false, XTD_T2, 0));
    }
    emit_call(u, XH(xtd_x87_unpack));
    if (f->pk != XPK_YES) {
        xhere(u, at);
    }
    f->pk = XPK_NO;
    f->dk = 0;
}

/* Packed again, for the instructions that follow or the next unit. */
static void xpack(XtdUnit *u)
{
#ifndef TARGET_X86_64
    emit_call(u, XH(xtd_x87_pack_any));
    u->vs.f.pk = XPK_YES;
#endif
}

/*
 * At an entry, its state canonical, in a unit that doesn't hold doubles:
 * x87's state and FPSR for the instructions it has.
 */
static void xentry(XtdUnit *u)
{
    if (u->x87d) {
        return;
    }
    if (u->has_mm || u->has_x87) {
        xunpack(u);
    }
    if (u->has_fp || u->has_x87) {
        xown(u, XOWN_SSE);
    }
}

/* Whether the unit may hold x87's values as doubles at all. */
static bool xany(const XtdUnit *u)
{
#ifdef TARGET_X86_64
    return false;
#else
    return u->c32 && xmodel(u->env);
#endif
}

/* What the unit's instructions need, and what x87 state it is for. */
static void xplan(XtdUnit *u)
{
    CPUX86State *env = u->env;

    u->xany = xany(u);
    u->x87d = u->has_mm = u->has_fp = u->has_x87 = false;
    for (int i = 0; u->xany && i < u->n; i++) {
        const XtdInsn *in = &u->insn[i];

        u->has_x87 |= in->op == XTD_X87;
        u->has_mm |= is_mm(in);
        u->has_fp |= in->op >= XTD_FP_FIRST;
    }
    u->xmodebit = xmode_of(env->fpuc, env->mxcsr);
    u->x87d = u->has_x87 && !u->has_mm && !xtd_build_slow && xtd_call_stub &&
              u->xmodebit && !(u->hflags & (HF_EM_MASK | HF_TS_MASK));
    u->xsingle = u->xmodebit == X86_FPKEY_S;
    u->xext = u->x87d && (u->xmodebit & (X86_FPKEY_E | X86_FPKEY_Z));
    u->xrz = u->xmodebit == X86_FPKEY_Z;
    u->xfpuc = env->fpuc;
    u->vs.f = (XtdFpu) { };
    if (u->x87d) {
        u->vs.f.top = env->fpstt & 7;
        for (int p = 0; p < 8; p++) {
            u->vs.f.tags |= (env->fptags[p] != 0) << p;
        }
    }
    memset(u->xset, 0, sizeof(u->xset));
}

/* The state join I has until an edge says more (xclaim). */
static XtdFpu xdefault(const XtdUnit *u, int i)
{
    XtdFpu f = { .top = u->vs.f.top, .tags = u->vs.f.tags };

    if (u->xany && !u->x87d && !u->insn[i].landing) {
        f.pk = u->has_mm || u->has_x87 ? XPK_NO : 0;
        f.own = u->has_fp || u->has_x87 ? XOWN_SSE : 0;
    }
    return f;
}

/* What an x87 instruction needs of ST(n), and does to TOP. */
static int xstack_effect(const XtdInsn *in, int *need)
{
    int op = x87_op(in), rm = in->ds.modrm & 7;

    if (in->ds.modrm < 0xc0) {
        switch (op) {
        case 0x00 ... 0x07: case 0x10 ... 0x17:
        case 0x20 ... 0x27: case 0x30 ... 0x37:
            *need = 1;
            return (op & 7) == 3 ? 1 : 0;
        case 0x08: case 0x18: case 0x28: case 0x38: case 0x3d: case 0x1d:
        case 0x3c:
            *need = 0;
            return -1;
        case 0x0a: case 0x1a: case 0x2a: case 0x3a:
            *need = 1;
            return 0;
        case 0x0b: case 0x1b: case 0x2b: case 0x3b: case 0x3f: case 0x19:
        case 0x29: case 0x39: case 0x1f: case 0x3e:
            *need = 1;
            return 1;
        default:
            *need = 0;
            return 0;
        }
    }
    switch (op) {
    case 0x08:
        *need = rm + 1;
        return -1;
    case 0x0d:
        *need = 0;
        return -1;
    case 0x0e:
        *need = rm == 1 || rm == 3 || rm == 5 ? 2 : rm >= 6 ? 0 : 1;
        return rm == 1 || rm == 3 ? 1 : rm == 2 || rm == 4 || rm == 6 ? -1
               : rm == 7 ? 1 : 0;
    case 0x0f:
        *need = rm == 0 || rm == 1 || rm == 5 ? 2 : 1;
        return rm == 1 ? 1 : rm == 3 ? -1 : 0;
    case 0x0a: case 0x1c: case 0x3c:
        *need = 0;
        return 0;
    case 0x0c:
        *need = 1;
        return 0;
    case 0x15: case 0x33:
        *need = 2;
        return 2;
    case 0x28:
        *need = 0;
        return 0;
    case 0x09: case 0x29: case 0x39:
        *need = rm + 1;
        return 0;
    case 0x2a: case 0x2b: case 0x0b: case 0x3a: case 0x3b:
        *need = 1;
        return op == 0x2a ? 0 : 1;
    default:
        *need = rm + 1;
        return op >= 0x30 || op == 0x2d || op == 0x23 || op == 0x03;
    }
}

/*
 * The x87 state to expect at landing T, where the call that F was the
 * state at returns: the same, with ST0 the callee's result if the code
 * there uses more registers than were in use.
 */
static void xlanding(XtdUnit *u, int t, const XtdFpu *f)
{
    int held = 8 - ctpop8(f->tags), depth = 0;
    XtdFpu e = { .top = f->top, .tags = f->tags };

    for (int k = t, n = 0; k >= 0 && n < 64; k = u->insn[k].ft, n++) {
        const XtdInsn *in = &u->insn[k];
        int need, d;

        if (in->op == XTD_X87) {
            d = xstack_effect(in, &need);
            if (need - depth > held) {
                e.top = (e.top - 1) & 7;
                e.tags &= ~(1u << e.top);
                break;
            }
            depth -= d;
        } else if (in->op == XTD_CALL || in->op == XTD_CALLM ||
                   in->op == XTD_JMP || is_mm(in)) {
            break;
        }
    }
    u->jv[t].f = e;
    u->xset[t] = true;
}

/* An operand: x87 register P's value, or (P -1) memory's, in R. */
typedef struct XVal {
    int p, r, lo, hi;
    bool nz, s;
} XVal;

static XVal xget(XtdUnit *u, int p)
{
    const XtdFpu *f = &u->vs.f;
    int r = xval(u, p);

    return (XVal) { p, r, f->lo[p], f->hi[p], f->nz >> p & 1,
                    f->sg >> p & 1 };
}

/*
 * Whether A OP B is zero or a normal double as the ranges have it.  A sum
 * is a multiple of its smaller operand's last place; a product of numbers
 * below 2^(a + 1) and 2^(b + 1) rounds to one below 2^(a + b + 2).
 */
static bool xfits(int op, const XVal *a, const XVal *b)
{
    switch (op) {
    case XA_ADD: case XA_SUB:
        return MIN(a->lo, b->lo) - 52 >= XE_MIN && MAX(a->hi, b->hi) < XE_MAX;
    case XA_MUL:
        return a->lo + b->lo >= XE_MIN && a->hi + b->hi < XE_MAX;
    default:
        return b->nz && a->lo - b->hi - 1 >= XE_MIN &&
               a->hi - b->lo <= XE_MAX;
    }
}

static bool xoutside(const XVal *v, int kind)
{
    return v->lo < xk_lo[kind] || v->hi > xk_hi[kind];
}

static XVal xclip(const XVal *v, int kind)
{
    XVal c = *v;

    c.lo = MAX(c.lo, xk_lo[kind]);
    c.hi = MIN(c.hi, xk_hi[kind]);
    return c;
}

/*
 * The checks that make A OP B fit: one of either operand if one will do.
 * One of them may be memory's (P -1), known to pass a check to come.
 */
static void xfit(XtdUnit *u, int op, XVal *a, XVal *b)
{
    while (!xfits(op, a, b)) {
        bool nz = op == XA_DIV && !b->nz && b->p >= 0;
        int p = nz ? b->p : -1, kind = XK_W;

        for (int n = 0; n < 4 && p < 0; n++) {
            XVal *v = n & 1 ? b : a, c = xclip(v, n < 2 ? XK_W : XK_N);

            if (v->p >= 0 && (n & 1 ? xfits(op, a, &c) : xfits(op, &c, b))) {
                p = v->p;
                kind = n < 2 ? XK_W : XK_N;
            }
        }
        for (int n = 0; n < 4 && p < 0; n++) {
            XVal *v = n & 1 ? b : a;

            kind = n < 2 ? XK_W : XK_N;
            if (v->p >= 0 && xoutside(v, kind)) {
                p = v->p;
            }
        }
        if (p < 0) {
            u->vfail = true;    /* never: any two of kind N fit */
            return;
        }
        xneed(u, p, kind, nz);
        if (a->p >= 0) {
            *a = xget(u, a->p);
        }
        if (b->p >= 0) {
            *b = xget(u, b->p);
        }
    }
}

/* The exponents A OP B can have, zero apart; whether it is never zero. */
static bool xrange(int op, const XVal *a, const XVal *b, int *lo, int *hi)
{
    switch (op) {
    case XA_ADD: case XA_SUB:
        *lo = MIN(a->lo, b->lo) - (a->s && b->s ? 23 : 52);
        *hi = MAX(a->hi, b->hi) + 1;
        return false;
    case XA_MUL:
        *lo = a->lo + b->lo;
        *hi = a->hi + b->hi + 1;
        return a->nz && b->nz;
    default:
        *lo = a->lo - b->hi - 1;
        *hi = a->hi - b->lo;
        return a->nz;
    }
}

/* What a check of a float leaves: any, -63 to 64, -31 to 32. */
static XVal xclip_s(const XVal *v, int kind)
{
    static const int8_t lo[] = { XS_MIN, -63, -31 }, hi[] = { XS_MAX, 64, 32 };
    XVal c = *v;

    c.lo = MAX(c.lo, lo[kind]);
    c.hi = MIN(c.hi, hi[kind]);
    c.nz |= kind != 0;
    return c;
}

/* Before xfit_s, and the load of its FRESH: its operations give flags. */
static void xfit_begin(XtdUnit *u)
{
    xmode(u);
    xown(u, XOWN_X87);
}

/*
 * The checks that make floats' A OP B a normal float or zero, the fewest
 * that do: of an operand's range, and if it is outside, out of line of the
 * operation (xop_out).  A and B are left with the ranges that say what the
 * result's is.  FRESH, A or B, is memory's, in T2 too, which may have any
 * bits: checked in any case.
 */
static void xfit_s(XtdUnit *u, int op, XVal *a, XVal *b, const XVal *fresh)
{
    static const int8_t held[] = { 0, 3, 4 }, mem[] = { 99, 0, 1 };
    int best = 99, ka = 0, kb = 0, lo, hi;
    XVal v[2];

    if (fresh) {
        g_assert(!u->xany || u->vs.f.own == XOWN_X87);  /* T2 is in use */
    } else {
        xfit_begin(u);
    }
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
            int cost = (fresh == a ? mem : held)[i] +
                       (fresh == b ? mem : held)[j];

            v[0] = xclip_s(a, i);
            v[1] = xclip_s(b, j);
            xrange(op, &v[0], &v[1], &lo, &hi);
            if (cost < best && lo >= XS_MIN && hi <= XS_MAX &&
                (op != XA_DIV || v[1].nz)) {
                best = cost;
                ka = i;
                kb = j;
            }
        }
    }
    v[0] = xclip_s(a, ka);
    v[1] = xclip_s(b, kb);
    xrange(op, &v[0], &v[1], &lo, &hi);
    for (int n = 0; n < 2; n++) {
        /* Memory's first, else B: a divisor. */
        bool isb = fresh == a ? n : !n;
        const XVal *w = isb ? b : a;
        int kind = isb ? kb : ka, s;

        if (!kind) {
            continue;
        }
        if (w != fresh) {
            emit(u, a64_fmov_gv(false, false, XTD_T2, w->r));
        }
        s = xool(u, XO_OP, a->r, XOP_ARG(op, b->r, isb, w == fresh),
                 xexit(u));
        xtd_stub[s].olo = lo;
        xtd_stub[s].ohi = hi;
        emit(u, a64_logic_rs(2, false, XTD_T3, XTD_T2, XTD_T2, A64_LSL, 1));
        xto_stub(u, 2, s, a64_tb(false, XTD_T3, 30, 0));
        if (kind == 2) {
            xto_stub(u, 2, s, a64_tb(true, XTD_T3, 29, 0));
        }
        xback(u, s);
    }
    /* A zero passed as a dividend, a factor or a term. */
    v[0].nz = a->nz;
    v[1].nz = b->nz || op == XA_DIV;
    *a = v[0];
    *b = v[1];
}

/*
 * The double in VT1, A OP B of doubles, rounded to a float for P: right
 * but where the first rounding may have made a tie of it (xtie_out).
 */
static void xround(XtdUnit *u, int p, int op, int a, int b, int lo, int hi,
                   bool nz)
{
    int d, s;

    emit(u, a64_fmov_gv(false, true, XTD_T2, XTD_VT1));
    if (lo < XS_MIN || hi >= XS_MAX) {
        /* First: the error of a tiny one could underflow, and say so. */
        xfloat_check(u);
        emit(u, a64_fmov_gv(false, true, XTD_T2, XTD_VT1));
    }
    emit(u, a64_lsl_i(false, XTD_T3, XTD_T2, 3));
    emit(u, a64_logic_i(2, false, XTD_T3, XTD_T3, xlimm(1u << 31, false)));
    s = xool(u, XO_TIE, a, XOP_ARG(op, b, false, false), -1);
    xto_stub(u, 1, s, a64_cb(false, false, XTD_T3, 0));
    xback(u, s);
    d = xdest(u, p);
    emit(u, a64_fp1(4, true, xclean(u, d, -1), XTD_VT1));
    xset(u, p, d, lo, hi + 1, nz, true);
}

/*
 * A OP B into P (A - B, A / B; the operands in either order: A->r, B->r),
 * both floats or neither.
 */
static void xarith(XtdUnit *u, int op, const XVal *a, const XVal *b, int p)
{
    static const uint8_t fop[] = { 2, 0, 1, 3 };
    int d, lo, hi;
    bool nz = xrange(op, a, b, &lo, &hi);

    xmode(u);
    xown(u, XOWN_X87);
    if (u->xsingle && !a->s) {
        emit(u, a64_fp2(fop[op], true, xclean2(u, XTD_VT1, a->r, b->r),
                        a->r, b->r));
        xround(u, p, op, a->r, b->r, lo, hi, nz);
        return;
    }
    d = xdest(u, p);
    emit(u, a64_fp2(fop[op], !a->s, xclean2(u, d, a->r, b->r), a->r, b->r));
    xset(u, p, d, lo, hi, nz, a->s);
}

/* P's value as a double. */
static XVal xget_d(XtdUnit *u, int p)
{
    xval(u, p);
    xform(u, p, false);
    return xget(u, p);
}

/* A double with V's value, in VT1 if V is a float. */
static int xwide(XtdUnit *u, const XVal *v)
{
    if (!v->s) {
        return v->r;
    }
    emit(u, a64_fp1(5, false, xclean(u, XTD_VT1, -1), v->r));
    return XTD_VT1;
}

static int xst(const XtdUnit *u, int n)
{
    return (u->vs.f.top + n) & 7;
}

static void xpop(XtdUnit *u)
{
    XtdFpu *f = &u->vs.f;

    f->tags |= 1u << f->top;
    f->top = (f->top + 1) & 7;
}

static void xpush(XtdUnit *u, int r, int lo, int hi, bool nz, bool s)
{
    XtdFpu *f = &u->vs.f;

    f->top = (f->top - 1) & 7;
    f->tags &= ~(1u << f->top);
    xset(u, f->top, r, lo, hi, nz, s);
}

/* The memory operand of an instruction of OP's group: its kinds. */
enum { XM_S, XM_D, XM_I16, XM_I32, XM_I64 };

static const int16_t xm_lo[] = { -126, XE_MIN, 0, 0, 0 };
static const int16_t xm_hi[] = { 127, XE_MAX, 15, 31, 53 };

/*
 * It into R, as a float if it is one and the unit has them, else a double;
 * checked by KIND (a double's) and, if NZ, not to be zero, or with KIND
 * XK_RAW, a float left to be, in T2 too.
 */
static bool xmem(XtdUnit *u, XtdInsn *in, int m, int kind, bool nz, XVal *v)
{
    int size = m == XM_S || m == XM_I32 ? 2 : m == XM_I16 ? 1 : 3;

    if (!x87_access(u, in, size, true, m == XM_I16, false)) {
        return false;
    }
    v->s = u->xsingle && (m == XM_S || m == XM_I16);
    switch (m) {
    case XM_S:
        if (v->s) {
            if (kind != XK_RAW) {
                xcheck(u, XTD_T2, false, XK_ANY, nz);
            }
            emit(u, a64_fmov_gv(true, false, v->r, XTD_T2));
            break;
        }
        xcheck(u, XTD_T2, false, XK_ANY, nz);
        emit(u, a64_fmov_gv(true, false, v->r, XTD_T2));
        emit(u, a64_fp1(5, false, v->r, v->r));
        break;
    case XM_D:
        xcheck(u, XTD_T2, true, kind, nz);
        emit(u, a64_fmov_gv(true, true, v->r, XTD_T2));
        break;
    case XM_I64:
        /* Under 2^53 in magnitude: exact. */
        emit(u, a64_logic_rs(2, true, XTD_T3, XTD_T2, XTD_T2, A64_ASR, 63));
        emit(u, a64_lsr_i(true, XTD_T3, XTD_T3, 53));
        xto_stub(u, 1, xexit(u), a64_cb(true, true, XTD_T3, 0));
        emit(u, a64_scvtf(true, true, xclean(u, v->r, -1), XTD_T2));
        break;
    default:
        if (nz) {
            xto_stub(u, 1, xexit(u), a64_cb(false, false, XTD_T2, 0));
        }
        emit(u, a64_scvtf(false, !v->s, xclean(u, v->r, -1), XTD_T2));
        break;
    }
    v->p = -1;
    v->lo = m == XM_D ? xk_lo[kind] : xm_lo[m];
    v->hi = m == XM_D ? xk_hi[kind] : xm_hi[m];
    v->nz = nz;
    return true;
}

/*
 * ST0, in A, against B, both floats or doubles (DBL): C0, C2 and C3,
 * neither being a NaN; C1 clear.  By FCMP if no flag is live after IN.
 */
static void xcom(XtdUnit *u, const XtdInsn *in, int a, int b, bool dbl)
{
    if (!in->flive) {
        emit(u, a64_fcmp(dbl, false, a, b));
        movi(u, XTD_T2, 0x100);
        movi(u, XTD_T3, 0x4000);
        emit(u, a64_csel(false, XTD_T2, XTD_T2, A64_ZR, A64_MI));
        emit(u, a64_csel(false, XTD_T2, XTD_T3, XTD_T2, A64_EQ));
        u->c_normal = false;
    } else {
        emit(u, a64_fcm(2, true, dbl, XTD_VT1, b, a));
        emit(u, a64_fcm(0, true, dbl, XTD_VT0, a, b));
        emit(u, a64_fmov_gv(false, false, XTD_T2, XTD_VT1));
        emit(u, a64_fmov_gv(false, false, XTD_T3, XTD_VT0));
        emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2, xlimm(0x100, false)));
        emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3, xlimm(0x4000, false)));
        emit(u, a64_logic_r(1, false, XTD_T2, XTD_T2, XTD_T3));
    }
    xldst(u, 2, false, XTD_T2, X87_CC);
    u->vs.f.c1z = true;
}

/* The float or double in R to IN's memory operand of 1 << SIZE bytes. */
static bool xstore(XtdUnit *u, const XtdInsn *in, int size, int r)
{
    int seg = in->ds.override >= 0 ? in->ds.override : in->d.mem.def_seg;
    int base, off;
    bool ordered;

    if (seg == R_FS || seg == R_GS ||
        !address_s(u, in, &base, &off, &ordered, size, false)) {
        return NO(u);
    }
    if (ordered) {
        emit(u, a64_fmov_gv(false, size == 3, XTD_T2, r));
        x87_ldst(u, size, false, XTD_T2, base, off, true);
    } else {
        record(u);
        emit(u, vldst(size, false, r, base, off));
    }
    return true;
}

/*
 * A held double's bits, in T2, to be a float's when rounded: neither too
 * large nor too small, by its range or by a check.
 */
static void xfloat(XtdUnit *u, const XVal *v)
{
    if (v->lo < XS_MIN || v->hi > 126) {
        emit(u, a64_fmov_gv(false, true, XTD_T2, v->r));
        xfloat_check(u);
    }
}

/*
 * P's value, not held and its home maybe an 80-bit one, into VT0 as a float
 * or double (1 << SIZE bytes), rounded.
 */
static void xwide_out(XtdUnit *u, int p, int size)
{
    XVal x = { p, XTD_VT0, XE_MIN, XE_MAX, false };
    int s;

    xmode(u);
    xown(u, XOWN_X87);
    s = xool(u, XO_ROUND, p, size == 3, xexit(u));
    xldst(u, 2, true, XTD_T2, X87_MARK(p));
    xto_stub(u, 1, s, a64_cb(true, false, XTD_T2, 0));
    emit(u, a64_vldst_u(3, true, XTD_VT0, XTD_ENV, ENV_OFF(fpregs) + 16 * p));
    if (size == 2) {
        xfloat(u, &x);
        emit(u, a64_fp1(4, true, XTD_VT0, XTD_VT0));
    }
    xback(u, s);
}

/* The 80-bit value (or double) of home FROM into home TO. */
static void xhome_copy(XtdUnit *u, int to, int from)
{
    emit(u, a64_vldst_u(4, true, XTD_VT0, XTD_ENV,
                        ENV_OFF(fpregs) + 16 * from));
    emit(u, a64_vldst_u(4, false, XTD_VT0, XTD_ENV,
                        ENV_OFF(fpregs) + 16 * to));
    xset_wide(u, to);
}

/* FXCH of P and Q, one of which at least is not held but likely 80-bit. */
static void xwide_xchg(XtdUnit *u, int p, int q)
{
    XtdFpu *f = &u->vs.f;
    XVal y;

    if (!(f->wide >> p & 1)) {
        int t = p;

        p = q;
        q = t;
    }
    if (f->wide >> q & 1) {
        emit(u, a64_vldst_u(4, true, XTD_VT1, XTD_ENV,
                            ENV_OFF(fpregs) + 16 * q));
        xhome_copy(u, q, p);
        emit(u, a64_vldst_u(4, false, XTD_VT1, XTD_ENV,
                            ENV_OFF(fpregs) + 16 * p));
        return;
    }
    y = xget(u, q);
    xhome_copy(u, q, p);
    xset(u, p, y.r, y.lo, y.hi, y.nz, y.s);
}

/* An arithmetic or comparing operation, gen_x87's 0-7, of ST0 and memory. */
static int xmem_arith(XtdUnit *u, XtdInsn *in, int op)
{
    int m = op < 0x10 ? XM_S : op < 0x20 ? XM_I32 : op < 0x30 ? XM_D : XM_I16;
    static const uint8_t arith[8] = {
        XA_ADD, XA_MUL, 0, 0, XA_SUB, XA_SUB, XA_DIV, XA_DIV,
    };
    int o = op & 7, a = arith[o], p = xst(u, 0), kind = XK_W;
    bool rev = o == 5 || o == 7, nz = o == 6;
    XVal x = xget(u, p), y = { -1, XTD_VT0, xm_lo[m], xm_hi[m], nz };

    if (u->xsingle && x.s != (m == XM_S || m == XM_I16)) {
        x = xget_d(u, p);
    }
    if (o == 2 || o == 3) {
        if (!xmem(u, in, m, XK_ANY, false, &y)) {
            return -1;
        }
        if (y.s && !x.s) {
            emit(u, a64_fp1(5, false, y.r, y.r));
        }
        xcom(u, in, x.r, y.r, !x.s);
        if (o == 3) {
            xpop(u);
        }
        return 1;
    }
    if (x.s) {
        xfit_begin(u);
        if (!xmem(u, in, m, XK_RAW, false, &y)) {
            return -1;
        }
        xfit_s(u, a, rev ? &y : &x, rev ? &x : &y, m == XM_S ? &y : NULL);
        xarith(u, a, rev ? &y : &x, rev ? &x : &y, p);
        return 1;
    }
    /*
     * A double is checked to be of kind W if that will do, X being so too,
     * else N.
     */
    if (m == XM_D) {
        XVal t = { p, x.r, MAX(x.lo, xk_lo[XK_W]), MIN(x.hi, xk_hi[XK_W]),
                   true };

        y.lo = xk_lo[XK_W];
        y.hi = xk_hi[XK_W];
        if (!(rev ? xfits(a, &y, &t) : xfits(a, &t, &y))) {
            kind = XK_N;
            y.lo = xk_lo[XK_N];
            y.hi = xk_hi[XK_N];
        }
    }
    xfit(u, a, rev ? &y : &x, rev ? &x : &y);
    if (!xmem(u, in, m, kind, nz, &y)) {
        return -1;
    }
    if (y.s) {
        emit(u, a64_fp1(5, false, y.r, y.r));
        y.s = false;
    }
    xarith(u, a, rev ? &y : &x, rev ? &x : &y, p);
    return 1;
}

/*
 * Whether the value the FLD at I loads is only moved on: stored or
 * exchanged next, so that any normal number will do.
 */
static bool xmoved(const XtdUnit *u, int i)
{
    for (int k = u->insn[i].ft, n = 0; k >= 0 && n < 8;
         k = u->insn[k].ft, n++) {
        const XtdInsn *in = &u->insn[k];
        int op;

        if (in->op != XTD_X87) {
            continue;
        }
        op = x87_op(in);
        if (in->ds.modrm < 0xc0) {
            return op == 0x2a || op == 0x2b || op == 0x0a || op == 0x0b;
        }
        return false;
    }
    return false;
}

/* FCVTNS Xd, Dn */
static uint32_t xfcvtns(int rd, int rn)
{
    return a64_fcvtzs(true, true, rd, rn) & ~(3u << 19);
}

/*
 * FIST and FISTP (TRUNC: FISTTP) of 1 << SIZE bytes: the integer into T2.
 * FPUC's rounding is the unit's, nearest, or if not known, read now: also
 * toward zero, as compilers set it for C's conversion.
 */
static void xint(XtdUnit *u, const XVal *v, int size, bool trunc)
{
    int bits = size == 1 ? 13 : size == 2 ? 29 : 62, s, near_, done;

    xown(u, XOWN_X87);
    if (!u->vs.f.mode && !trunc) {
        /* FPUC's RC into T1: 0 or 3. */
        xldst(u, 1, true, XTD_T1, ENV_OFF(fpuc));
        emit(u, a64_bitfield(2, false, XTD_T1, XTD_T1, 10, 11));
        emit(u, a64_logic_rs(2, false, XTD_T3, XTD_T1, XTD_T1, A64_LSL, 1));
        xto_stub(u, 2, xexit(u), a64_tb(true, XTD_T3, 1, 0));
    }
    if (v->hi > bits) {
        emit(u, a64_fmov_gv(false, true, XTD_T2, v->r));
        emit(u, a64_bitfield(2, true, XTD_T2, XTD_T2, 52, 62));
        emit(u, a64_addsub_i(2, false, XTD_T3, XTD_T2, 1023 + 63, false));
        if (size == 3) {
            xto_stub(u, 2, xexit(u), a64_tb(false, XTD_T3, 31, 0));
        } else if (!trunc && !u->vs.f.mode) {
            emit(u, a64_addsub_i(2, false, XTD_T3, XTD_T2, 1023 + bits + 1,
                                 false));
            xto_stub(u, 2, xexit(u), a64_tb(false, XTD_T3, 31, 0));
        } else {
            emit(u, a64_addsub_i(2, false, XTD_T2, XTD_T2, 1023 + bits + 1,
                                 false));
            s = xool(u, XO_INT, v->r, trunc | (size == 1) << 1, xexit(u));
            xto_stub(u, 2, s, a64_tb(false, XTD_T2, 31, 0));
            xback(u, s);
        }
    }
    if (trunc) {
        emit(u, a64_fcvtzs(true, true, XTD_T2, v->r));
    } else if (u->vs.f.mode) {
        emit(u, xfcvtns(XTD_T2, v->r));
    } else {
        near_ = u->nc;
        emit(u, a64_cb(false, false, XTD_T1, 0));
        emit(u, a64_fcvtzs(true, true, XTD_T2, v->r));
        done = u->nc;
        emit(u, a64_b(0));
        xhere(u, near_);
        emit(u, xfcvtns(XTD_T2, v->r));
        xhere(u, done);
    }
}

/* The double in R as an 80-bit value: T2, and T3 the sign and exponent. */
static void xd_to_80(XtdUnit *u, int r)
{
    int zero;

    emit(u, a64_fmov_gv(false, true, XTD_T1, r));
    emit(u, a64_bitfield(2, true, XTD_T3, XTD_T1, 52, 62));
    emit(u, a64_lsl_i(true, XTD_T2, XTD_T1, 11));
    zero = u->nc;
    emit(u, a64_cb(false, false, XTD_T3, 0));
    emit(u, a64_logic_i(1, true, XTD_T2, XTD_T2, xlimm(1ull << 63, true)));
    emit(u, a64_addsub_i(0, false, XTD_T3, XTD_T3, 3, true));
    emit(u, a64_addsub_i(0, false, XTD_T3, XTD_T3, 0xc00, false));
    xhere(u, zero);
    emit(u, a64_lsr_i(true, XTD_T1, XTD_T1, 63));
    emit(u, a64_bitfield(1, false, XTD_T3, XTD_T1, 32 - 15, 0));
}

/*
 * FLDCW of a word that differs from the unit's in the rounding alone (or in
 * bits of no effect): FPUC, and the mode softfloat has for TCG's helpers.
 */
static bool xldcw(XtdUnit *u, const XtdInsn *in, int rnd)
{
    int at = ENV_OFF(fp_status) + rnd / 8;

    if (!x87_access(u, in, 1, true, false, false)) {
        return false;
    }
    movi(u, XTD_T3, u->xfpuc);
    emit(u, a64_logic_r(2, false, XTD_T3, XTD_T3, XTD_T2));
    movi(u, XTD_T1, 0x33f);
    emit(u, a64_logic_r(0, false, XTD_T3, XTD_T3, XTD_T1));
    xto_stub(u, 1, xexit(u), a64_cb(true, false, XTD_T3, 0));
    xldst(u, 1, false, XTD_T2, ENV_OFF(fpuc));
    emit(u, a64_bitfield(2, false, XTD_T2, XTD_T2, 10, 11));
    xldst(u, 0, true, XTD_T3, at);
    emit(u, a64_bitfield(1, false, XTD_T3, XTD_T2, (32 - rnd % 8) % 32, 2));
    xldst(u, 0, false, XTD_T3, at);
    if (u->xext) {
        /* The mode's bits: 1, 0, 0 and 2 for the roundings. */
        emit(u, a64_lsl_i(false, XTD_T2, XTD_T2, 1));
        movi(u, XTD_T1, 0x81);
        emit(u, a64_shiftv(1, false, XTD_T2, XTD_T1, XTD_T2));
        xldst(u, 1, true, XTD_T3, X87_KEY);
        emit(u, a64_bitfield(1, false, XTD_T3, XTD_T2,
                             32 - ctz32(X86_FPKEY_E), 1));
        xldst(u, 1, false, XTD_T3, X87_KEY);
        u->vs.f.mode = false;
        return true;
    }
    /* The mode's bit: both roundings nearest. */
    xldst(u, 2, true, XTD_T3, ENV_OFF(mxcsr));
    emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3, xlimm(0x6000, false)));
    emit(u, a64_logic_r(1, false, XTD_T2, XTD_T2, XTD_T3));
    emit(u, a64_addsub_i(2, false, XTD_T2, XTD_T2, 1, false));
    emit(u, a64_lsr_i(false, XTD_T2, XTD_T2, 31));
    xldst(u, 1, true, XTD_T3, X87_KEY);
    emit(u, a64_bitfield(1, false, XTD_T3, XTD_T2,
                         32 - ctz32(u->xmodebit), 0));
    xldst(u, 1, false, XTD_T3, X87_KEY);
    u->vs.f.mode = false;
    return true;
}

/* Whether IN is TCG's helpers' to do in a unit that holds doubles. */
static bool xhelpers(const XtdInsn *in, bool mode)
{
    int op = x87_op(in), rm = in->ds.modrm & 7, a, b, c;

    if (in->ds.modrm < 0xc0) {
        switch (op) {
        case 0x0c: case 0x0e: case 0x2c: case 0x2e: case 0x3c: case 0x3e:
            return true;
        case 0x0d:
            return !xtd_sf_modes(&a, &b, &c);
        }
        return false;
    }
    switch (op) {
    case 0x0a: case 0x1c: case 0x14: case 0x2e: case 0x2f: case 0x3f:
        return true;
    case 0x0c:
        return rm != 0 && rm != 1 && rm != 4;
    case 0x0d:
        return rm == 7;
    case 0x0e:
        return rm < 6;
    case 0x0f:
        return rm != 2 && (rm != 4 || !mode);
    case 0x15: case 0x33:
        return rm != 1;
    case 0x3c:
        return rm != 0;
    }
    return false;
}

/*
 * Whether IN has an operand that is likely an 80-bit value, but to store or
 * move it: TCG's helpers' to do.
 */
static bool xwide_operand(const XtdUnit *u, const XtdInsn *in)
{
    const XtdFpu *f = &u->vs.f;
    int op = x87_op(in), rm = in->ds.modrm & 7;
    int st0 = f->wide >> f->top & 1, sti = f->wide >> ((f->top + rm) & 7) & 1;

    if (!f->on || !f->wide) {
        return false;
    }
    if (in->ds.modrm < 0xc0) {
        switch (op) {
        case 0x00 ... 0x07: case 0x10 ... 0x17:
        case 0x20 ... 0x27: case 0x30 ... 0x37:
        case 0x1a: case 0x1b: case 0x3a: case 0x3b: case 0x3f:
        case 0x19: case 0x29: case 0x39: case 0x1f:
            return st0;
        }
        return false;
    }
    switch (op) {
    case 0x0c: case 0x0f:
        return st0;
    case 0x15: case 0x33:
        return st0 || (f->wide >> ((f->top + 1) & 7) & 1);
    case 0x00 ... 0x07: case 0x22 ... 0x23: case 0x32:
    case 0x20: case 0x21: case 0x24 ... 0x27:
    case 0x30: case 0x31: case 0x34 ... 0x37:
    case 0x10 ... 0x13: case 0x18 ... 0x1b:
    case 0x2c: case 0x2d: case 0x1d: case 0x3d: case 0x1e: case 0x3e:
        return st0 || sti;
    }
    return false;
}

/*
 * Whether x87's state is to be packed after instruction I, which a helper
 * did: unless the next x87 instruction before a branch is a helper's too.
 */
static bool xpack_after(const XtdUnit *u, int i)
{
    if (!u->x87d && !xtd_build_slow) {
        return false;
    }
    for (;; i++) {
        const XtdInsn *in = &u->insn[i + 1];

        if (i + 1 >= u->n || u->insn[i].ft != i + 1 || in->join ||
            in->landing || in->op == XTD_JCC) {
            return true;
        }
        if (is_mm(in)) {
            return false;       /* of a slow unit: it has the usual state */
        }
        if (in->op == XTD_X87) {
            return u->x87d && !xhelpers(in, false);
        }
    }
}

#include "x87-ext.c.inc"

/*
 * An x87 instruction in a unit that holds values: 1 done, 0 for TCG's
 * helpers to do, -1 not lowered.
 */
static int lower_x87d(XtdUnit *u, XtdInsn *in)
{
    static const uint8_t arith[8] = {
        XA_ADD, XA_MUL, 0, 0, XA_SUB, XA_SUB, XA_DIV, XA_DIV,
    };
    int op = x87_op(in), rm = in->ds.modrm & 7, i = in - u->insn, p, d, s;
    int rnd = 0;
    bool mem = in->ds.modrm < 0xc0, trunc = false;
    XtdFpu *f = &u->vs.f;
    XVal x, y;

    if (xhelpers(in, f->mode && f->pk != XPK_NO) || xwide_operand(u, in)) {
        return 0;
    }
    g_assert(f->pk != XPK_NO);      /* xpack_after's part */
    if (mem && op == 0x0d) {
        xtd_sf_modes(&rnd, &d, &s);
    }
    u->xpc = in->pc;
    u->xslow = -1;
    if (mem && op == 0x0f) {        /* fnstcw: no TOP, no value */
        xldst(u, 1, true, XTD_T2, ENV_OFF(fpuc));
        return x87_access(u, in, 1, false, false, false) ? 1 : -1;
    }
    if (!f->on) {
        if (u->xext) {
            /* A recipe's registers are the operands' after the guard. */
            materialize(u);
        }
        xguard(u, f->top, f->tags);
    }
    if (u->xext) {
        d = lower_x87e(u, in);
        if (d < 0) {
            return -1;
        }
        if (d == 1) {
            goto fip;
        }
    }
    p = xst(u, 0);
    if (mem) {
        switch (op) {
        case 0x00 ... 0x07: case 0x10 ... 0x17:
        case 0x20 ... 0x27: case 0x30 ... 0x37:
            d = xmem_arith(u, in, op);
            if (d != 1) {
                return d;
            }
            break;
        case 0x08: case 0x18: case 0x28: case 0x38: case 0x3d:
            y.r = xdest(u, (p - 1) & 7);
            s = op == 0x08 ? XM_S : op == 0x18 ? XM_I32 : op == 0x28 ? XM_D
                : op == 0x38 ? XM_I16 : XM_I64;
            if (!xmem(u, in, s, xmoved(u, i) ? XK_ANY : XK_W, false, &y)) {
                return -1;
            }
            xpush(u, y.r, y.lo, y.hi, false, y.s);
            break;
        case 0x0a: case 0x0b: case 0x2a: case 0x2b:
            s = op < 0x20 ? 2 : 3;
            if (!f->reg[p] && !(f->dk >> p & 1) &&
                ((op & 1) || (f->wide >> p & 1))) {
                xwide_out(u, p, s);
                if (!xstore(u, in, s, XTD_VT0)) {
                    return -1;
                }
                break;
            }
            x = xget(u, p);
            if (s == 3) {
                if (!xstore(u, in, 3, xwide(u, &x))) {
                    return -1;
                }
                break;
            }
            if (x.s) {
                if (!xstore(u, in, 2, x.r)) {
                    return -1;
                }
                break;
            }
            xmode(u);
            xfloat(u, &x);
            xown(u, XOWN_X87);
            emit(u, a64_fp1(4, true, xclean(u, XTD_VT0, x.r), x.r));
            if (!xstore(u, in, 2, XTD_VT0)) {
                return -1;
            }
            break;
        case 0x19: case 0x29: case 0x39:
            trunc = true;
            /* fall through */
        case 0x1a: case 0x1b: case 0x3a: case 0x3b: case 0x3f:
            x = xget(u, p);
            x.r = xwide(u, &x);
            xint(u, &x, x87_size(op), trunc);
            if (!x87_access(u, in, x87_size(op), false, false, false)) {
                return -1;
            }
            break;
        case 0x1d:
            if (!x87_access80(u, in, true)) {
                return -1;
            }
            y.r = xdest(u, (p - 1) & 7);
            x80_to_d(u, y.r, xexit(u));
            xpush(u, y.r, XE_MIN, XE_MAX, false, false);
            break;
        case 0x1f:
            x = xget(u, p);
            xd_to_80(u, xwide(u, &x));
            if (!x87_access80(u, in, false)) {
                return -1;
            }
            break;
        case 0x0d:
            return xldcw(u, in, rnd) ? 1 : -1;
        case 0x2f:
            goto stsw;
        default:
            return -1;
        }
        switch (op) {
        case 0x0b: case 0x2b: case 0x1b: case 0x3b: case 0x3f: case 0x19:
        case 0x29: case 0x39: case 0x1f:
            xpop(u);
        }
        goto fip;
    }
    switch (op) {
    case 0x08:  /* fld sti: the same register */
        if (f->wide >> xst(u, rm) & 1) {
            d = xst(u, rm);
            f->top = (f->top - 1) & 7;
            f->tags &= ~(1u << f->top);
            xhome_copy(u, f->top, d);
            break;
        }
        x = xget(u, xst(u, rm));
        xpush(u, x.r, x.lo, x.hi, x.nz, x.s);
        break;
    case 0x09: case 0x29: case 0x39:    /* fxch */
        d = xst(u, rm);
        if (f->wide & (1u << p | 1u << d)) {
            if (p != d) {
                xwide_xchg(u, p, d);
            }
            xc1(u);
            f->tags &= ~(1u << p | 1u << d);
            break;
        }
        x = xget(u, p);
        y = xget(u, xst(u, rm));
        xc1(u);
        xset(u, p, y.r, y.lo, y.hi, y.nz, y.s);
        xset(u, y.p, x.r, x.lo, x.hi, x.nz, x.s);
        f->tags &= ~(1u << p | 1u << y.p);
        break;
    case 0x10 ... 0x13: case 0x18 ... 0x1b: {
        static const uint8_t cc4[4] = { 2, 4, 6, 10 };
        int cc = cc4[op & 3] | (op >> 3 & 1), cond;

        if (!(u->env->features[FEAT_1_EDX] & CPUID_CMOV)) {
            return -1;
        }
        x = xget(u, p);
        y = xget(u, xst(u, rm));
        if (x.s != y.s) {
            x = xget_d(u, p);
            y = xget_d(u, y.p);
        }
        if (cc < 10) {
            if (!a64_cond(u, cc, &cond)) {
                return -1;
            }
            d = xdest(u, p);
            emit(u, a64_fcsel(!x.s, d, y.r, x.r, cond));
        } else {
            int odd, at;

            d = xdest(u, p);
            if (d != x.r) {
                emit(u, a64_fmov_d(d, x.r));
            }
            odd = pf_odd(u, XTD_T3);
            at = u->nc;
            emit(u, a64_tb(cc == 10, odd, 0, 0));
            emit(u, a64_fmov_d(d, y.r));
            xhere(u, at);
        }
        xset(u, p, d, MIN(x.lo, y.lo), MAX(x.hi, y.hi), x.nz && y.nz, x.s);
        break;
    }
    case 0x0c:
        x = xget(u, p);
        if (rm == 4) {          /* ftst */
            emit(u, a64_movi16b(XTD_VT0, 0));
            xcom(u, in, x.r, XTD_VT0, !x.s);
            break;
        }
        d = xdest(u, p);        /* fchs, fabs */
        emit(u, a64_fp1(rm ? 1 : 2, !x.s, xclean(u, d, x.r), x.r));
        xset(u, p, d, x.lo, x.hi, x.nz, x.s);
        break;
    case 0x0d:
        if (rm && rm < 6) {
            /* As rounding to nearest has them, whatever the precision. */
            static const uint64_t sig[] = {
                0xd49a784bcd1b8afeull, 0xb8aa3b295c17f0bcull,
                0xc90fdaa22168c235ull, 0x9a209a84fbcff799ull,
                0xb17217f7d1cf79acull,
            };
            static const uint16_t exp[] = {
                0x4000, 0x3fff, 0x4000, 0x3ffd, 0x3ffe,
            };

            xmode(u);
            f->top = (f->top - 1) & 7;
            f->tags &= ~(1u << f->top);
            movi(u, XTD_T2, sig[rm - 1]);
            movi(u, XTD_T3, exp[rm - 1] | 1ull << 32);
            xldst(u, 3, false, XTD_T2, ENV_OFF(fpregs) + 16 * f->top);
            xldst(u, 3, false, XTD_T3, ENV_OFF(fpregs) + 16 * f->top + 8);
            xset_wide(u, f->top);
            break;
        }
        d = xdest(u, (p - 1) & 7);
        if (rm == 0) {
            movi(u, XTD_T2, u->xsingle ? 0x3f800000 : 0x3ff0000000000000ull);
        }
        emit(u, a64_fmov_gv(true, !u->xsingle, d, rm ? A64_ZR : XTD_T2));
        xpush(u, d, 0, 0, rm == 0, u->xsingle);
        break;
    case 0x0e:  /* fdecstp, fincstp */
        f->top = (f->top + (rm == 6 ? -1 : 1)) & 7;
        xldst(u, 2, false, A64_ZR, X87_CC);
        f->c1z = true;
        break;
    case 0x0f:
        x = xget(u, p);
        xmode(u);
        if (rm == 2) {          /* fsqrt: a sign set changes the codes */
            emit(u, a64_fmov_gv(false, !x.s, XTD_T2, x.r));
            xto_stub(u, 2, xexit(u), a64_tb(true, XTD_T2, x.s ? 31 : 63, 0));
            xown(u, XOWN_X87);
            if (u->xsingle && !x.s) {
                emit(u, a64_fp1(3, true, xclean(u, XTD_VT1, x.r), x.r));
                xround(u, p, XA_SQRT, x.r, x.r, x.lo / 2 - 1, x.hi / 2 + 1,
                       x.nz);
                break;
            }
            d = xdest(u, p);
            emit(u, a64_fp1(3, !x.s, xclean(u, d, x.r), x.r));
            xset(u, p, d, x.lo / 2 - 1, x.hi / 2 + 1, x.nz, x.s);
        } else {                /* frndint */
            xown(u, XOWN_X87);
            d = xdest(u, p);
            emit(u, a64_frint(5, false, !x.s, xclean(u, d, x.r), x.r));
            xset(u, p, d, 0, MAX(x.hi, 0) + 1, false, x.s);
        }
        break;
    case 0x00: case 0x01: case 0x04 ... 0x07:
    case 0x20: case 0x21: case 0x24 ... 0x27:
    case 0x30: case 0x31: case 0x34 ... 0x37: {
        /* fxxx st, sti: ST0 the first; fxxx sti, st: STi is */
        int o = op & 7, a = arith[o], q = xst(u, rm);
        bool to = op >= 0x20, rev = (o == 5 || o == 7);

        x = xget(u, p);
        y = xget(u, q);
        if (x.s != y.s) {
            x = xget_d(u, p);
            y = xget_d(u, q);
        }
        if (rev) {
            XVal t = x;

            x = y;
            y = t;
        }
        /*
         * D8: ST0 = ST0 - STi (4), STi - ST0 (5).  DC, DE: STi = ST0 - STi
         * (4), STi - ST0 (5): the same operations.
         */
        if (x.s) {
            xfit_s(u, a, &x, &y, NULL);
        } else {
            xfit(u, a, &x, &y);
        }
        xarith(u, a, &x, &y, to ? q : p);
        if (op >= 0x30) {
            xpop(u);
        }
        break;
    }
    case 0x02: case 0x03: case 0x22: case 0x23: case 0x32:
    case 0x2c: case 0x2d: case 0x15: case 0x33:
        /* fcom, fucom and their popping forms */
        x = xget(u, p);
        y = xget(u, xst(u, rm));
        if (x.s != y.s) {
            x = xget_d(u, p);
            y = xget_d(u, y.p);
        }
        xcom(u, in, x.r, y.r, !x.s);
        if (op != 0x02 && op != 0x22 && op != 0x2c) {
            xpop(u);
        }
        if (op == 0x15 || op == 0x33) {
            xpop(u);
        }
        break;
    case 0x1d: case 0x3d: case 0x1e: case 0x3e:
        /* fucomi, fucomip, fcomi, fcomip */
        if (!(u->env->features[FEAT_1_EDX] & CPUID_CMOV) ||
            !(cpuinfo & CPUINFO_FLAGM2)) {
            return -1;
        }
        x = xget(u, p);
        y = xget(u, xst(u, rm));
        if (x.s != y.s) {
            x = xget_d(u, p);
            y = xget_d(u, y.p);
        }
        if (op >= 0x30) {
            xpop(u);
        }
        f->fips = true;
        f->fip = in->pc;
        u->dfr = 0;
        emit(u, a64_fcmp(!x.s, false, x.r, y.r));
        if (in->flive && fcmp_branch(u, i, true)) {
            u->tf_kind = 3;
        } else {
            fcmp_flags(u, in->flive);
        }
        u->c_normal = false;
        return 1;
    case 0x28: case 0x38:   /* ffree, ffreep */
        f->tags |= 1u << xst(u, rm);
        if (op >= 0x30) {
            xpop(u);
        }
        break;
    case 0x2a: case 0x2b: case 0x0b: case 0x3a: case 0x3b:
        /* fst sti, fstp sti; fstp1, fstp8, fstp9 */
        if (rm && (f->wide >> p & 1)) {
            xhome_copy(u, xst(u, rm), p);
        } else if (rm) {
            x = xget(u, p);
            xset(u, xst(u, rm), x.r, x.lo, x.hi, x.nz, x.s);
        }
        f->tags &= ~(1u << xst(u, rm));
        if (op != 0x2a) {
            xpop(u);
        }
        break;
    case 0x3c:
    stsw:
        xldst(u, 1, true, XTD_T2, ENV_OFF(fpus));
        if (f->own != XOWN_SSE) {
            s = xool(u, XO_PE, 0, 0, -1);
            xto_stub(u, 2, s, a64_tb(false, XTD_T2, 5, 0));
            xback(u, s);
        }
        xldst(u, 2, true, XTD_T3, X87_CC);
        emit(u, a64_logic_r(1, false, XTD_T2, XTD_T2, XTD_T3));
        if (!f->c1z) {
            emit(u, a64_logic_rs(1, false, XTD_T2, XTD_T2, XTD_T3, A64_LSR,
                                 16));
        }
        if (f->top) {
            movi(u, XTD_T3, f->top);
        }
        emit(u, a64_bitfield(1, false, XTD_T2, f->top ? XTD_T3 : A64_ZR,
                             32 - 11, 2));
        if (mem) {
            return x87_access(u, in, 1, false, false, false) ? 1 : -1;
        }
        emit(u, a64_bitfield(1, false, xtd_gpr[R_EAX], XTD_T2, 0, 15));
        break;
    default:
        return -1;
    }
fip:
    f->fips = true;
    f->fip = in->pc;
    return 1;
}

/* After TCG's helpers did IN with env's state: what is known of it. */
static void xafter(XtdUnit *u, const XtdInsn *in)
{
    int op = x87_op(in), rm = in->ds.modrm & 7, need, d;
    bool mem = in->ds.modrm < 0xc0;
    XtdFpu *f = &u->vs.f;

    if (!u->x87d) {
        return;
    }
    if (mem && op == 0x0d) {
        f->on = f->mode = false;
        memset(f->reg, 0, sizeof(f->reg));
        return;
    }
    f->c1z = false;
    if (!mem && op == 0x1c && rm == 3) {
        /* fninit */
        *f = (XtdFpu) { .own = XOWN_SSE, .pk = f->pk, .tags = 0xff };
        return;
    }
    if (!mem && op == 0x0e && rm == 4) {
        f->tags &= ~(1u << f->top);     /* fxtract: the exponent's too */
    }
    d = xstack_effect(in, &need);
    if (!f->on) {
        /* Still what a guard could expect. */
    } else if (!mem && ((op == 0x0e && rm == 2) || (op == 0x0f && rm == 3))) {
        /* FPTAN and FSINCOS push or, their operand too large, don't. */
        f->on = false;
    } else {
        if (d <= 0) {
            f->reg[f->top] = 0;
        }
        if (!mem && op >= 0x20) {
            f->reg[(f->top + rm) & 7] = 0;      /* fxxx sti, st */
        }
        f->reg[(f->top + 1) & 7] = 0;
    }
    if (d > 0) {
        for (; d > 0; d--) {
            xpop(u);
        }
        f->reg[f->top] = 0;
    } else if (d < 0) {
        f->top = (f->top - 1) & 7;
        f->tags &= ~(1u << f->top);
        f->reg[f->top] = 0;
    }
    /* What isn't held: an 80-bit value where a helper has just made one. */
    f->wide = 0;
    if (!f->on) {
        memset(f->reg, 0, sizeof(f->reg));
    } else if (!mem && ((op == 0x0e && (rm == 0 || rm == 1 || rm == 3)) ||
                        (op == 0x0f && rm == 1))) {
        f->wide = 1u << f->top;
    }
    if (u->xext) {
        /* The helper may have changed the pairs, and has made no other. */
        memset(f->reg, 0, sizeof(f->reg));
        f->wide = 0;
    }
    f->ekey = xkey(u, f);       /* once packed */
    f->dirty = 0;
    f->dk = 0;
}
