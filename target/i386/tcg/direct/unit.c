/*
 * x86 direct translator: units (discovery, flag liveness, lowering,
 * emission), first form, for CH-105's feasibility emitter
 *
 * A unit is decoded with QEMU's decoder (x86_decode_insn) from its entry,
 * following both edges of conditional branches and direct jumps within the
 * entry's page and the next (CH-105-design §3), and laid out in address
 * order; an edge to an instruction outside it is an exit, and a branch to
 * an instruction at or before its own is a back edge, which polls (as do
 * backward exits and lookups: every way back to code already run).  Guest
 * registers live in ARM64EC's x64 places for the whole unit, the
 * arithmetic flags in NZCV (the carry inverted at boundaries) and x9/x24
 * (PF's and AF's sources), env in x28.  XMM registers are in their places
 * at boundaries; inside a unit, and across a loop's back edge, one may
 * move, be held in Arm's SHA-1 lane order, or be deferred.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/crc32c.h"
#include "qemu/cutils.h"
#include "qemu/units.h"
#include "cpu.h"
#include "tcg/tcg-op.h"
#include "tcg/startup.h"
#include "exec/translator.h"
#include "../decode-new.h"
#include "direct.h"
#include "a64.h"
#include "x87-fast.h"
#include "host/counter.h"
#include "host/cpuinfo.h"
#include "disas/disas.h"
#include "fpu/softfloat-helpers.h"
#include "exec/helper-proto.h"

/* The direct ABI's register map (CH-105-design §1). */
static const int8_t xtd_gpr[16] = {
    [R_EAX] = 8, [R_ECX] = 0, [R_EDX] = 1, [R_EBX] = 27,
    [R_ESP] = 23, [R_EBP] = 29, [R_ESI] = 25, [R_EDI] = 26,
    [8] = 2, [9] = 3, [10] = 4, [11] = 5,
    [12] = 19, [13] = 20, [14] = 21, [15] = 22,
};

enum {
    XTD_ENV = 28,
    XTD_ADDR = 7,           /* an access's address, where units need one */
    XTD_PF = 9,
    XTD_AF = 24,
    XTD_T0 = 10,            /* the emitter's temporaries x10-x13 */
    XTD_T1 = 11,
    XTD_T2 = 12,
    XTD_T3 = 13,
    XTD_K = 14,             /* a wide constant (the constant cache) */
    XTD_CFBIT = 15,         /* a deferred shift's carry-out bit */
    XTD_DOP = 16,           /* a memory operand a deferred recipe reads */
};

/* The arithmetic flags, as bits. */
enum {
    F_C = 1, F_P = 2, F_A = 4, F_Z = 8, F_S = 16, F_O = 32,
    F_NZCV = F_C | F_Z | F_S | F_O,
    F_PA = F_P | F_A,
    F_ALL = F_NZCV | F_PA,
};

#define XTD_WIN         0x2000  /* discovery's window: two pages */
#define XTD_MAX_CODE    8192    /* at most what a TBZ reaches */
#define XTD_MAX_LIT     1024
#define XTD_MAX_STUBS   2048
#define XTD_MAX_REC     1024

/*
 * The vector state (XMM n's place is vn, CH-105-design §1).  Inside a unit
 * XMM n's value may sit in another v-register (LOC), its dwords in x86
 * order (VF_X) or reversed (VF_R: Arm's SHA-1 lane order, x86's dword 3 in
 * lane 0); be a deferred SHA1NEXTE (VK_NEXTE: LOC's value, VF_R, plus E in
 * lane 0, E being lane 0 of v-register E, whose other lanes are zero); or
 * be dead but for the E a later SHA1NEXTE reads (VK_E; E -1: dead).
 */
enum { VF_X, VF_R };
enum { VK_PLAIN, VK_NEXTE, VK_E };
enum { VC_NONE, VC_LIT, VC_MASK };

typedef struct XtdVec {
    int8_t loc, form, kind, e;
} XtdVec;

/*
 * A value kept in a v-register: a constant (VC_LIT), or PSHUFB's index
 * vector made from XMM SRC's mask for data in form SIN, giving form SOUT
 * (VC_MASK, valid while SRC keeps version VER).
 */
typedef struct XtdVCache {
    int8_t what, reg, src, sin, sout;
    uint16_t ver;
    uint32_t used;          /* the instruction that last used it */
    uint64_t lo, hi;
} XtdVCache;

#define XTD_VCACHE 8

/*
 * YMM n's upper half (CH-105-design §1.1): at home in env (YH_HOME, as
 * every boundary has it), held in v-register REG of v18-v31, env's copy
 * the same (YH_CLEAN) or stale (YH_DIRTY), or known zero with env not yet
 * written (YH_ZERO).  USED: the instruction that last used it.
 *
 * Entries XTD_MM0 on are MM0-7 likewise, 64 bits: at home in env's
 * fpregs[].mmx, never YH_ZERO; a register holding one may have anything in
 * its upper half.
 */
/*
 * In 32-bit code: an address formed by an access, kept in host register REG
 * for later ones: guest BASE + (INDEX << SCALE) + DISP and, if FS, the FS
 * base, modulo 2^32.  MV: DISP is a field's that moves with its image.  The
 * unit's words before FROM (which wrote it) say nothing about it.
 */
typedef struct XtdSum {
    bool valid, fs, mv;
    int8_t base, index, scale, reg;
    int from;
    uint32_t used;
    int64_t disp;
} XtdSum;

#define XTD_NSUM 3

#define XTD_MM0 16
#define XTD_NYH (XTD_MM0 + 8)

enum { YH_HOME, YH_CLEAN, YH_DIRTY, YH_ZERO };

typedef struct XtdYh {
    int8_t st, reg;
    uint32_t used;
} XtdYh;

/*
 * x87's state in a 32-bit unit that holds its values as doubles
 * (x87-state.c.inc), by physical register.  Of FPSR's owner, C1 and
 * whether the state is packed it says what is known in every 32-bit unit.
 */
enum { XOWN_SSE = 1, XOWN_X87 = 2 };
enum { XPK_YES = 1, XPK_NO = 2 };

typedef struct XtdFpu {
    /*
     * TOP and the tags are those below; else they are what to expect, and
     * no value is held.
     */
    bool on;
    bool mode;              /* FPUC and MXCSR's rounding are the unit's */
    bool c1z;               /* FPUS's C1 is clear */
    uint8_t pk;             /* env's x87 state is packed: XPK_*, 0 unknown */
    uint8_t own;            /* whose flags FPSR may take: XOWN_* */
    uint8_t top;
    uint8_t tags;           /* by register: empty */
    int ekey;               /* env's fpkey, -1 not known */
    int8_t reg[8];          /* the v-register (v8-v15) with its value, or 0 */
    uint8_t dirty;          /* held, its home stale */
    uint8_t nz;             /* held, not zero */
    uint8_t sg;             /* held, as a float */
    uint8_t dk;             /* its home is a double */
    uint8_t wide;           /* not held, its home likely an 80-bit value */
    int16_t lo[8], hi[8];   /* a held one's exponent, if it isn't zero */
    bool fips;              /* FIP is that below, env's stale */
    vaddr fip;
} XtdFpu;

typedef struct XtdVState {
    XtdVec x[16];
    XtdVCache c[XTD_VCACHE];
    XtdYh y[XTD_NYH];
    XtdFpu f;
} XtdVState;

enum {
    XTD_VT0 = 16,           /* vector scratch */
    XTD_VT1 = 17,
    XTD_VFIRST = 18,        /* moved values, E, caches: v18-v31 */
    XTD_VLAST = 31,
};

/* The sum of K[n] times register n as a loop's turn begins, and C. */
typedef struct XtdSumOf {
    int8_t k[16];
    int64_t c;
    bool bad;
} XtdSumOf;

/* A loop that copies bytes (copy_loop): from insn HEAD, its own end TAIL. */
typedef struct XtdCopy {
    int head, tail, store, byte;    /* insns; the register it goes through */
    int rec, nrec;                  /* the records of its copies of several */
    XtdSumOf src, dst, left;        /* addresses, and turns left */
    int8_t step[16];                /* each register's a turn */
    int8_t past[16];                /* ... and in the turn so far at TAIL */
} XtdCopy;

typedef struct XtdInsn {
    vaddr pc;
    int len;
    XtdOp op;
    XtdExt ext;
    X86DecodeState ds;
    X86DecodedInsn d;
    uint8_t fdef;           /* flags it writes (undefined ones included) */
    uint8_t fuse;           /* flags it reads */
    bool fpass;             /* reads them only to keep its own (count 0) */
    uint8_t flive;          /* flags live after it, exports included */
    uint8_t freal;          /* flags live after it for guest readers */
    int target;             /* JCC/JMP: the target's index, or -1 (an exit) */
    vaddr target_pc;
    int ft;                 /* the fall-through's index, -1 an exit, -2 none */
    bool join;              /* reached other than by falling through */
    bool ft_done;           /* its lowering took the fall-through edge */
    bool landing;           /* a call's return landing: an entry, polls */
    bool past;              /* reached past another unit's join */
    uint8_t lin;            /* flags live into it, exports included */
    int code_start, code_end;       /* its host code, in words */
    uint16_t vfull_out;     /* XMM registers live after it */
    uint16_t ve_out;        /* ... live after it only for SHA1NEXTE's E */
    int8_t vpref[16];       /* the form each XMM's next reader wants, or -1 */
    bool vfused;            /* a PXOR folded into the SHA1MSG1 before it */
    int enter_at;           /* a join: the word an entry at it starts at */
    /*
     * Where in its bytes its displacement and its immediate are, if they
     * are addresses in the unit's image that move with it (mark_fields);
     * else 0.
     */
    uint8_t disp_mv, imm_mv;
    int disp_field, imm_field;      /* their indices, once built */
} XtdInsn;

typedef struct XtdFix {
    int at;                 /* the branch's word */
    int kind;               /* 0 b, 1 imm19, 2 imm14, 3 LDR, 4 ADR, 5 bl */
    int to_insn;            /* the target's insn index, or -1 */
    int to_stub;            /* or an exit stub's index */
    int to_lit;             /* or a literal's index */
    int to_word;            /* or a word of the unit's code (-1: none) */
} XtdFix;

/* A word that loads the upper half of instruction INSN's moving field. */
typedef struct XtdHalf {
    int at;
    uint16_t insn;
    bool imm;               /* its immediate, not its displacement */
} XtdHalf;

#define XTD_MAX_HALF 2048

typedef struct XtdUnit {
    CPUX86State *env;
    uint32_t hflags;
    bool c32;               /* 32-bit code: CS32, SS32, flat segments */
    const uint8_t *bytes;
    vaddr base;
    size_t size;

    XtdInsn insn[XTD_MAX_INSNS];
    /* By byte of the window: 1 + the index of the instruction there, or 0 */
    uint16_t at[XTD_WIN];
    int n;
    vaddr imm32_at[2];      /* the decoder's first and last 4-byte fetch */
    int nimm32;
    vaddr entry;
    int entry_idx;
    vaddr win_lo, win_hi;   /* the discovery window */
    vaddr excl[64];         /* instructions not lowered: exits */
    int nexcl;
    bool redo;              /* one more was excluded: compile again */
    int n_decoded_end;      /* why the unit ended, for the report */
    const char *end_why;
    vaddr end_pc;

    /* The last word is for what is filled in later where the code is full. */
    uint32_t code[XTD_MAX_CODE + 1];
    int nc;
    XtdFix fix[XTD_MAX_CODE];
    int nfix;
    uint64_t lit[XTD_MAX_LIT];
    /*
     * With xtd_build_reloc, whether literal K moves with the unit: the
     * address of the unit's code, an instruction or a branch's target, or
     * a moving displacement, rather than another constant of the guest's
     * bytes.
     */
    bool lit_mv[XTD_MAX_LIT];
    int mov_at[XTD_MAX_LIT];    /* after emission: each moving one's word */
    /*
     * Whether literal K is an address of the host's (the call stub's, a
     * helper's), which another process may have elsewhere.
     */
    bool lit_host[XTD_MAX_LIT];
    int host_at[XTD_MAX_LIT];   /* after emission: each one's word */
    XtdHalf half[XTD_MAX_HALF];
    int nlit, nmov, nhost, nhalf;
    int pool_at;            /* after emission: the pool's first word */
    int records;

    /* The flags' representation while emitting. */
    bool c_normal;          /* NZCV's carry is CF, not !CF */
    bool mat_cn;            /* the last materialization left C = CF */
    /*
     * Flags an export needs but no guest reader does, not computed: the
     * recipe of their producer (CH-105-design §8), materialized only when
     * a source is about to change, or by an exit's or a poll's slow path.
     */
    uint8_t dfr;            /* the deferred flags (0: none) */
    int dfr_kind;           /* materialize_from's */
    bool dfr_sf;
    int dfr_a, dfr_b, dfr_res;      /* host registers (-1 none) */
    bool dfr_bimm;
    uint64_t dfr_imm;
    int dfr_nsh;            /* 8/16-bit: the operands' shift to bit 31 */
    /* x14 holds a wide constant while k_valid (one that moves: k_mv). */
    bool k_valid, k_mv;
    uint64_t k_val;
    /* A MOV elided into the next instruction: read FUSE_SRC for FUSE_REG. */
    int fuse_reg, fuse_src;
    int fused;              /* how many MOVs were elided */
    int deferred_mat;       /* materializations on the main line */
    /* Development maps: each such materialization's word and why. */
    int mat_at[XTD_MAX_INSNS];
    uint8_t mat_why[XTD_MAX_INSNS];
    /* And each CFINV's word and why (CF_*). */
    int ncf;
    int cf_at[XTD_MAX_INSNS];
    uint8_t cf_why[XTD_MAX_INSNS];
    /*
     * Two address caches: XTD_T0 holds base + (index << scale) + a_disp
     * while a_valid (computed by an access); guest register L_DST (host
     * L_REG) holds l_base + (l_index << l_scale) while l_valid (a LEA's
     * result).
     */
    bool a_valid;
    int a_base, a_index, a_scale;
    int a_reg, a_dst;
    /*
     * In 32-bit code T0 also holds the FS base (a_fs).  A_OWN: the words of
     * this instruction (from A_FROM) that wrote T0 as the cache's.
     */
    int64_t a_disp;
    bool a_mv;              /* a_disp is a moving field's */
    bool a_fs;
    int a_from;
    int a_own[8], a_nown;
    bool l_valid;
    int l_base, l_index, l_scale, l_reg, l_dst;
    bool a_new;             /* the LEA just lowered set the second */
    /* 32-bit code's kept addresses, checked against the words before AT. */
    XtdSum sum[XTD_NSUM];
    int sum_at;
    uint32_t sum_tick;
    /* XTD_PF holds 0 (PF set) or 1, as a floating point compare sets it. */
    bool pf_bool;
    /* The XMMs whose upper halves the unit has zeroed in env since a join. */
    uint16_t yz;
    /* A host register known to hold a zero-extended ZX_W-bit value. */
    int zx_reg, zx_w;
    bool zx_set;            /* set by the instruction just lowered */
    /*
     * Fused into the next Jcc: a TEST, 1 by TBZ/TBNZ on TF_BIT, 2 by
     * CBZ/CBNZ; 3 a scalar FP compare, by FCMP's flags.
     */
    int tf_kind, tf_reg, tf_bit;
    bool tf_ordered;        /* kind 3: the compare's operands are */
    bool tf_nz, tf_sf;
    bool skip_next;         /* the next instruction is folded into this one */
    int body_end;           /* words of main-line code, before the stubs */
    /* Link points: stubs' branches to the dispatcher, back edges' fast paths */
    int disp_at[2 * XTD_MAX_STUBS + XTD_MAX_INSNS * 2];
    int ndisp;
    /* Static exits' branches that may link (xtd_build_linkable) */
    int link_at[XTD_MAX_STUBS];
    vaddr link_rip[XTD_MAX_STUBS];
    int nlink;
    int back_fast_at[XTD_MAX_INSNS * 2], back_slow_at[XTD_MAX_INSNS * 2];
    int back_to[XTD_MAX_INSNS * 2];         /* the target's insn index */
    bool back_tbz[XTD_MAX_INSNS * 2];       /* the fast path is a TBZ */
    int nback;
    /* x87 as doubles (x87.c.inc). */
    bool xany;              /* some 32-bit unit may */
    bool x87d;              /* the unit holds them */
    bool xsingle;           /* ... with 24-bit precision */
    bool xext;              /* 80-bit values instead (x87-ext.c.inc) */
    bool xrz;               /* ... which are rounded toward zero */
    int xat, xatp;          /* (T2, T3) is register XATP's at word XAT */
    bool has_x87, has_mm, has_fp;   /* it has x87, MMX, SSE FP instructions */
    uint16_t xfpuc;         /* the control word it is for */
    int xmodebit;           /* ... and its fpkey bit */
    vaddr xpc;              /* the RIP xexit leaves to, and its stub */
    int xslow;
    int xconv;              /* the stub that is its conversion (XO_CONV) */
    bool xhelped;           /* the last x87 instruction called a helper */
    bool xset[XTD_MAX_INSNS];       /* a join's x87 state is settled */
    const char *decline;    /* why lowering stopped early */
    int decline_at;
    int no_line;            /* the first decline's source line (NO) */
    int excl_line[64];      /* by exclusion: the line that declined it */
    /* Where discovery stopped other than at a branch: XTD_STOP_* by PC. */
    int nstop;
    vaddr stop_pc[64];
    uint8_t stop_kind[64];
    int nkept, nkept_insns; /* paths kept past another unit's join */

    /* Vectors: the state while emitting, and each join's. */
    XtdVState vs;
    uint16_t xver[16];      /* each XMM's version: bumped when written */
    uint32_t vstamp;        /* the instruction being lowered */
    bool vfail;             /* no register, or a dropped value: not lowered */
    bool yhold;             /* upper halves held in registers (§1.1) */
    uint32_t vres;          /* v18-v31 taken for the current instruction */
    XtdVState jv[XTD_MAX_INSNS];    /* by insn: a join's state */
    XtdVState bst[XTD_MAX_INSNS];   /* by insn: the state a back edge brings */
    bool bst_set[XTD_MAX_INSNS];
    bool mmx_in;            /* env's TOP and tags as an MMX op leaves them */
    /* Per XMM: the round key still to be added to it (aes_defer), or -1. */
    int8_t aes_key[16];
    /* Loop heads' states, kept across recompilations, by guest PC. */
    vaddr jst_pc[32];
    XtdVState jst[32];
    int njst, jiter;
    int vrecords;           /* records with XMM not in place in x86 order */
    int vmat;               /* deferred SHA1NEXTEs materialized */

    /*
     * Records (CH-105-design §8): each guest access's word, and its
     * recovery stub, which leaves through the fault exit with the state at
     * the instruction's start, as an exit would leave it.
     */
    const XtdInsn *cur;     /* the instruction being lowered */
    int fuse_w;             /* the elided MOV's operand size */
    int rec_at[XTD_MAX_REC], rec_stub[XTD_MAX_REC];
    int rec_word[XTD_MAX_REC];      /* the stub's word, or -1: no code */
    int rec_insn[XTD_MAX_REC];      /* the instruction (its place in insn) */
    uint8_t rec_live[XTD_MAX_REC];  /* flags live into the instruction */
    int8_t rec_elem[XTD_MAX_REC];   /* a masked move's element, or -1 */
    int flt_at[XTD_MAX_REC];        /* recovery stubs' fault-exit branches */
    int nflt;
    bool overflow;          /* code, stubs, fixes or records past a limit */
    int max_insns;          /* at most, as this compile has it */
    int ncopy;              /* byte copy loops (copy_loop) */
    XtdCopy copy[4];
} XtdUnit;

/* Stubs: one per exit (a target RIP, the flags' conversion). */
typedef struct XtdStub {
    vaddr rip;
    vaddr src;              /* the exiting instruction's RIP (or RIP) */
    bool c_normal;
    bool poll;
    bool x10;               /* RIP already in x10 (a lookup's miss or poll) */
    uint8_t dfr;            /* the deferred flags it materializes */
    int dfr_kind, dfr_a, dfr_b, dfr_res;
    bool dfr_sf, dfr_bimm;
    uint64_t dfr_imm;
    int dfr_nsh;
    int to_insn;            /* an edge into a join, converting the vectors */
    XtdVState vs;           /* the vector state at the branch */
    uint16_t xver[16];
    bool rec;               /* a record's recovery: RIP the instruction's */
    int fuse_reg, fuse_src, fuse_w;     /* an elided MOV to complete */
    int ool;                /* code out of line (XO_*), then to word OBACK */
    int oreg, oarg, oexit, oback;
    int olo, ohi;
} XtdStub;

static XtdStub xtd_stub[XTD_MAX_STUBS];
static int xtd_nstub;

static void emit(XtdUnit *u, uint32_t w)
{
    if (u->nc < XTD_MAX_CODE) {
        u->code[u->nc++] = w;
    } else {
        u->overflow = true;
    }
}

/*
 * A literal of value V, moving with the unit if MV (xtd_build_reloc): one
 * slot per value and kind, apart from the lookup table's.
 */
static int add_lit_mv(XtdUnit *u, uint64_t v, bool mv)
{
    mv &= xtd_build_reloc;
    for (int i = 0; i < u->nlit; i++) {
        if (u->lit[i] == v && u->lit_mv[i] == mv &&
            !u->lit_host[i]) {
            return i;
        }
    }
    if (u->nlit == XTD_MAX_LIT) {
        u->overflow = true;
        return 0;
    }
    u->lit[u->nlit] = v;
    u->lit_mv[u->nlit] = mv;
    u->lit_host[u->nlit] = false;
    return u->nlit++;
}

/*
 * The address of P, host code: a slot no guest constant of the same value
 * shares, so that it can be moved alone (xtd_build_host).
 */
static int add_host_lit(XtdUnit *u, const void *p)
{
    uint64_t v = (uintptr_t)p;

    for (int i = 0; i < u->nlit; i++) {
        if (u->lit[i] == v && u->lit_host[i]) {
            return i;
        }
    }
    if (u->nlit == XTD_MAX_LIT) {
        u->overflow = true;
        return 0;
    }
    u->lit[u->nlit] = v;
    u->lit_mv[u->nlit] = false;
    u->lit_host[u->nlit] = true;
    return u->nlit++;
}

/* A constant of the guest's bytes. */
static int add_lit(XtdUnit *u, uint64_t v)
{
    return add_lit_mv(u, v, false);
}

/* An address that moves with the unit: a guest RIP, or RIP-relative. */
static int add_rip_lit(XtdUnit *u, vaddr v)
{
    return add_lit_mv(u, v, true);
}

static void add_fix(XtdUnit *u, int kind, int to_insn, int to_stub,
                    int to_lit)
{
    if (u->nfix == XTD_MAX_CODE) {
        u->overflow = true;
        return;
    }
    u->fix[u->nfix++] = (XtdFix) {
        .at = u->nc, .kind = kind, .to_insn = to_insn, .to_stub = to_stub,
        .to_lit = to_lit, .to_word = -1,
    };
}

static XtdUnit *xtd_cur;
bool xtd_build_linkable;
bool xtd_build_counter;

int xtd_build_policy;

/*
 * Exact flags at a fault: every flag live before every instruction that
 * may fault, so its record recovers the guest's flags exactly.
 */
bool xtd_build_fault_flags;
bool xtd_build_reloc;
vaddr xtd_build_image;
uint64_t xtd_build_image_size;
bool xtd_build_check;
/*
 * The run tool's: report an instruction whose memory operand no access was
 * emitted for.  Its runs compare results, which a dropped load that would
 * only have faulted doesn't change.
 */
static bool xtd_check_reads;
bool xtd_build_slow;

/*
 * Where units poll (CH-105-design §6).  By default as Prism does: back
 * edges, backward exits and lookups, so that every way back to code
 * already run polls; a poll-free run moves forward but for returns to
 * landings pushed before it, which the ring's depth bounds.  With
 * XTCG_DIRECT_POLL=all (development) also every entry, every return
 * landing and every exit.
 */
static bool poll_all(void)
{
    static int all = -1;

    if (all < 0) {
        const char *e = getenv("XTCG_DIRECT_POLL");

        all = e && !strcmp(e, "all");
    }
    return all;
}

/*
 * Development: XTCG_DIRECT_RIP_FIRST=1 loads a linkable exit's RIP before
 * its link branch, where a linked exit runs it too.
 */
static bool rip_first(void)
{
    static int first = -1;

    if (first < 0) {
        first = getenv("XTCG_DIRECT_RIP_FIRST") != NULL;
    }
    return first;
}

/* An exit's state, as its stub starts from it. */
static XtdStub stub_state(vaddr rip, bool c_normal, bool poll)
{
    XtdUnit *u = xtd_cur;
    XtdStub st = (XtdStub) {
        .rip = rip, .src = u && u->cur ? u->cur->pc : rip,
        .c_normal = c_normal, .poll = poll,
        .dfr = u ? u->dfr : 0, .dfr_kind = u ? u->dfr_kind : 0,
        .dfr_a = u ? u->dfr_a : -1, .dfr_b = u ? u->dfr_b : -1,
        .dfr_res = u ? u->dfr_res : -1, .dfr_sf = u ? u->dfr_sf : false,
        .dfr_bimm = u ? u->dfr_bimm : false, .dfr_imm = u ? u->dfr_imm : 0,
        .dfr_nsh = u ? u->dfr_nsh : 0, .to_insn = -1,
        .fuse_reg = -1,
    };

    if (u) {
        st.vs = u->vs;
        memcpy(st.xver, u->xver, sizeof(u->xver));
    }
    return st;
}

static int add_stub(vaddr rip, bool c_normal, bool poll)
{
    if (xtd_nstub == XTD_MAX_STUBS) {
        if (xtd_cur) {
            xtd_cur->overflow = true;
        }
        return 0;
    }
    xtd_stub[xtd_nstub] = stub_state(rip, c_normal, poll);
    return xtd_nstub++;
}

/* A pair of literals (a 128-bit constant): the first one's index. */
static int add_lit2(XtdUnit *u, uint64_t lo, uint64_t hi)
{
    for (int i = 0; i + 1 < u->nlit; i++) {
        if (u->lit[i] == lo && u->lit[i + 1] == hi &&
            !u->lit_mv[i] && !u->lit_mv[i + 1] &&
            !u->lit_host[i] && !u->lit_host[i + 1]) {
            return i;
        }
    }
    if (u->nlit + 2 > XTD_MAX_LIT) {
        u->vfail = u->overflow = true;
        return 0;
    }
    u->lit[u->nlit] = lo;
    u->lit[u->nlit + 1] = hi;
    u->lit_mv[u->nlit] = u->lit_mv[u->nlit + 1] = false;
    u->lit_host[u->nlit] = u->lit_host[u->nlit + 1] = false;
    u->nlit += 2;
    return u->nlit - 2;
}

/* Every XMM in its place, in x86 order, nothing cached: what exits see. */
static void vcanon(XtdVState *s)
{
    memset(s, 0, sizeof(*s));
    for (int n = 0; n < 16; n++) {
        s->x[n] = (XtdVec) { .loc = n, .form = VF_X, .kind = VK_PLAIN,
                             .e = -1 };
    }
}

static bool yheld(const XtdYh *h)
{
    return h->st == YH_CLEAN || h->st == YH_DIRTY;
}

static bool vcache_same(const XtdVCache *a, const XtdVCache *b)
{
    return a->what == b->what && a->reg == b->reg &&
           (a->what == VC_LIT ? a->lo == b->lo && a->hi == b->hi
            : a->src == b->src && a->sin == b->sin && a->sout == b->sout);
}

/* Whether cache K is held, valid, in its register. */
static bool vcache_present(XtdUnit *u, const XtdVCache *k)
{
    for (int c = 0; c < XTD_VCACHE; c++) {
        const XtdVCache *h = &u->vs.c[c];

        if (h->what && vcache_same(h, k) &&
            (h->what != VC_MASK || h->ver == u->xver[h->src])) {
            return true;
        }
    }
    return false;
}

/* Whether H's register must be stored for join state T, which has it clean. */
static bool ystale(const XtdYh *h, const XtdYh *t)
{
    return h->st == YH_DIRTY && t->st == YH_CLEAN;
}

#define ENV_OFF(f)  ((int)offsetof(CPUX86State, f))

static void movi(XtdUnit *u, int t, uint64_t v);

#include "x87-state.c.inc"

/* Whether the current state is join state T (extra caches allowed). */
static bool vstate_is(XtdUnit *u, const XtdVState *t)
{
    if (!xstate_is(u, &u->vs.f, &t->f)) {
        return false;
    }
    for (int n = 0; n < 16; n++) {
        const XtdVec *x = &u->vs.x[n];

        if (x->kind != VK_PLAIN || x->loc != n || x->form != t->x[n].form) {
            return false;
        }
    }
    for (int c = 0; c < XTD_VCACHE; c++) {
        if (t->c[c].what && !vcache_present(u, &t->c[c])) {
            return false;
        }
    }
    /* T's upper halves held where T holds them; the others in env. */
    for (int n = 0; n < XTD_NYH; n++) {
        const XtdYh *h = &u->vs.y[n];

        if (yheld(&t->y[n]) ? !yheld(h) || h->reg != t->y[n].reg ||
                              ystale(h, &t->y[n])
                            : h->st != YH_HOME && h->st != YH_CLEAN) {
            return false;
        }
    }
    return true;
}

static bool vstate_canon(XtdUnit *u)
{
    for (int n = 0; n < 16; n++) {
        const XtdVec *x = &u->vs.x[n];

        if (x->kind != VK_PLAIN || x->loc != n || x->form != VF_X) {
            return false;
        }
    }
    return true;
}

/* Two join states alike: the same forms, the same caches in each register. */
static bool vjoin_eq(const XtdVState *a, const XtdVState *b)
{
    if (!xjoin_eq(&a->f, &b->f)) {
        return false;
    }
    for (int n = 0; n < 16; n++) {
        if (a->x[n].form != b->x[n].form) {
            return false;
        }
    }
    for (int c = 0; c < XTD_VCACHE; c++) {
        const XtdVCache *k = &a->c[c];
        bool found = !k->what;

        for (int d = 0; d < XTD_VCACHE && !found; d++) {
            found = b->c[d].what && vcache_same(k, &b->c[d]);
        }
        if (!found) {
            return false;
        }
    }
    for (int c = 0; c < XTD_VCACHE; c++) {
        const XtdVCache *k = &b->c[c];
        bool found = !k->what;

        for (int d = 0; d < XTD_VCACHE && !found; d++) {
            found = a->c[d].what && vcache_same(k, &a->c[d]);
        }
        if (!found) {
            return false;
        }
    }
    for (int n = 0; n < XTD_NYH; n++) {
        if (yheld(&a->y[n]) != yheld(&b->y[n]) ||
            (yheld(&a->y[n]) && (a->y[n].reg != b->y[n].reg ||
                                 a->y[n].st != b->y[n].st))) {
            return false;
        }
    }
    return true;
}

/* The current state as a join state: values in place, valid caches kept. */
static void vjoin_of(XtdUnit *u, XtdVState *t)
{
    int k = 0;

    vcanon(t);
    t->f = xjoin_of(u, &u->vs.f);
    for (int n = 0; n < 16; n++) {
        const XtdVec *x = &u->vs.x[n];

        t->x[n].form = x->kind == VK_NEXTE ? VF_R
                       : x->kind == VK_PLAIN ? x->form : VF_X;
    }
    for (int c = 0; c < XTD_VCACHE; c++) {
        const XtdVCache *h = &u->vs.c[c];

        if (h->what && (h->what != VC_MASK || h->ver == u->xver[h->src])) {
            t->c[k++] = *h;
        }
    }
    /*
     * Held upper halves stay held, clean ones clean: an edge that brings
     * env stale stores it, so that a loop that only reads one never does.
     * A zero one goes home (an edge holding it elsewhere can't be zero).
     */
    for (int n = 0; n < XTD_NYH; n++) {
        if (yheld(&u->vs.y[n])) {
            t->y[n] = (XtdYh) { .st = u->vs.y[n].st, .reg = u->vs.y[n].reg };
        }
    }
}

/* Whether v-register R holds a value of an XMM but EXCEPT, or a cache. */
static bool vreg_used(XtdUnit *u, int r, int except)
{
    for (int n = 0; n < 16; n++) {
        const XtdVec *x = &u->vs.x[n];

        if (n != except && ((x->kind != VK_E && x->loc == r) ||
                            (x->kind != VK_PLAIN && x->e == r))) {
            return true;
        }
    }
    for (int c = 0; c < XTD_VCACHE; c++) {
        if (u->vs.c[c].what && u->vs.c[c].reg == r) {
            return true;
        }
    }
    for (int n = 0; n < XTD_NYH; n++) {
        if (yheld(&u->vs.y[n]) && u->vs.y[n].reg == r) {
            return true;
        }
    }
    return r >= XTD_VFIRST && (u->vres & (1u << r));
}

static uint32_t yh_ldst(bool load, int vt, int n);
static void mmx_uses(const XtdInsn *in, uint32_t *use, uint32_t *def);
static void vec_uses(const XtdInsn *in, uint16_t *use, uint16_t *def,
                     uint16_t *usee);
static bool is_vec(const XtdInsn *in);
static bool dt_off(const char *name);

#define XTD_YFAR 256        /* ynext: not read before it is written */

/*
 * Each DIST[N]: how many instructions from the current one until XMM N's
 * upper half (from XTD_MM0 on, an MMX register) is read, following jumps,
 * back edges and otherwise the fall-through; XTD_YFAR if it is written
 * first, or not within that many.  Only a guide to what vreg_alloc drops.
 */
static void ynext(XtdUnit *u, int dist[XTD_NYH])
{
    int i = u->cur - u->insn;
    uint32_t todo = (1u << XTD_NYH) - 1;

    for (int n = 0; n < XTD_NYH; n++) {
        dist[n] = XTD_YFAR;
    }
    for (int k = 1; k < XTD_YFAR && todo; k++) {
        const XtdInsn *in = &u->insn[i];
        uint16_t use, def, usee;
        uint32_t muse, mdef;

        i = in->target >= 0 && (in->op == XTD_JMP || in->target <= i)
            ? in->target : in->ft;
        if (i < 0) {
            break;
        }
        in = &u->insn[i];
        mmx_uses(in, &muse, &mdef);
        for (int n = XTD_MM0; n < XTD_NYH && (muse & todo); n++) {
            if (muse & todo & (1u << n)) {
                dist[n] = k;
            }
        }
        todo &= ~(muse | mdef);
        if (!is_vec(in) || !(in->ds.prefix & PREFIX_VEX)) {
            continue;
        }
        if (in->op == XTD_VZEROUPPER) {
            todo &= ~0xffffu;
            continue;
        }
        vec_uses(in, &use, &def, &usee);
        for (int n = 0; n < 16 && in->ds.vex_l; n++) {
            if (use & todo & (1u << n)) {
                dist[n] = k;
            }
        }
        todo &= ~(def | (in->ds.vex_l ? use : 0));
    }
}

/*
 * A free v-register of v18-v31, dropping a cache or a held upper half
 * (stored first if dirty) that the current instruction hasn't used: the
 * upper half read the farthest from here, in a loop too, unless a cache has
 * been left unused for longer than that.
 */
static int vreg_alloc(XtdUnit *u)
{
    bool next = u->cur && !dt_off("ynext");
    int victim = -1, yv = -1;
    uint32_t best = UINT32_MAX;

    for (int r = XTD_VFIRST; r <= XTD_VLAST; r++) {
        if (!vreg_used(u, r, -1)) {
            return r;
        }
    }
    for (int c = 0; c < XTD_VCACHE; c++) {
        const XtdVCache *h = &u->vs.c[c];

        if (h->what && h->used != u->vstamp && h->used < best) {
            victim = c;
            best = h->used;
        }
    }
    if (next) {
        /* Twice the distance; a clean one before a dirty one as far. */
        int most = victim >= 0 ? 2 * MIN(u->vstamp - best, XTD_YFAR) : -1;
        int dist[XTD_NYH];

        ynext(u, dist);
        for (int n = 0; n < XTD_NYH; n++) {
            const XtdYh *h = &u->vs.y[n];

            if (yheld(h) && h->used != u->vstamp &&
                !(u->vres & (1u << h->reg))) {
                int d = 2 * dist[n] + (h->st == YH_CLEAN);

                if (d > most) {
                    yv = n;
                    most = d;
                }
            }
        }
    }
    for (int n = 0; n < XTD_NYH && !next; n++) {
        const XtdYh *h = &u->vs.y[n];

        if (yheld(h) && h->used != u->vstamp &&
            !(u->vres & (1u << h->reg)) && h->used < best) {
            yv = n;
            best = h->used;
        }
    }
    if (yv >= 0) {
        XtdYh *h = &u->vs.y[yv];

        if (h->st == YH_DIRTY) {
            emit(u, yh_ldst(false, h->reg, yv));
        }
        h->st = YH_HOME;
        return h->reg;
    }
    if (victim < 0) {
        u->vfail = true;
        return XTD_VT1;
    }
    u->vs.c[victim].what = VC_NONE;
    return u->vs.c[victim].reg;
}

/* R taken for the instruction being lowered (upper halves held). */
static void vreserve(XtdUnit *u, int r)
{
    if (u->yhold && r >= XTD_VFIRST && r <= XTD_VLAST) {
        u->vres |= 1u << r;
    }
}

/* Where a new value of XMM N goes: its place, unless another holds it. */
static int vdest(XtdUnit *u, int n)
{
    int r = vreg_used(u, n, n) ? vreg_alloc(u) : n;

    vreserve(u, r);
    return r;
}

static void vwrite(XtdUnit *u, int n, int r, int form)
{
    u->vs.x[n] = (XtdVec) { .loc = r, .form = form, .kind = VK_PLAIN,
                            .e = -1 };
    u->xver[n]++;
}

/* Reverse the dwords: x86 order to Arm's SHA-1 order, and back. */
static void vrev(XtdUnit *u, int rd, int rn)
{
    emit(u, a64_rev64_4s(rd, rn));
    emit(u, a64_ext(rd, rd, rd, 8));
}

/* XMM N as a value in a register (a deferred SHA1NEXTE computed). */
static void vplain(XtdUnit *u, int n)
{
    XtdVec *x = &u->vs.x[n];

    if (x->kind == VK_E) {
        u->vfail = true;        /* dropped as dead: a liveness error */
        return;
    }
    if (x->kind == VK_NEXTE) {
        int r = vdest(u, n);

        emit(u, a64_v3(3, r, x->loc, x->e));
        *x = (XtdVec) { .loc = r, .form = VF_R, .kind = VK_PLAIN, .e = -1 };
        u->vmat++;
    }
}

/* XMM N as a value in FORM. */
static void vconv(XtdUnit *u, int n, int form)
{
    XtdVec *x = &u->vs.x[n];
    int r;

    vplain(u, n);
    if (u->vfail || x->form == form) {
        return;
    }
    r = vreg_used(u, x->loc, n) ? vdest(u, n) : x->loc;
    vrev(u, r, x->loc);
    x->loc = r;
    x->form = form;
}

/* XMM N's register, its own (copied if another value shares it). */
static int vown(XtdUnit *u, int n)
{
    XtdVec *x = &u->vs.x[n];

    if (vreg_used(u, x->loc, n)) {
        int r = vdest(u, n);

        emit(u, a64_vmov(r, x->loc));
        x->loc = r;
    }
    return x->loc;
}

/* A 128-bit constant into R: MOVI for a byte splat, else from the pool. */
static void vlit(XtdUnit *u, int r, uint64_t lo, uint64_t hi)
{
    if (lo == hi && lo == 0x0101010101010101ull * (uint8_t)lo) {
        emit(u, a64_movi16b(r, lo & 0xff));
    } else {
        add_fix(u, 3, -1, -1, add_lit2(u, lo, hi));
        emit(u, a64_vldr_lit_q(r, 0));
    }
}

/*
 * PSHUFB's index vector into R, from the mask in MLOC (form MFORM): the
 * mask's bytes & 0x8f (an index, or >= 128 for a zero, as TBL takes it);
 * for data in VF_R each index ^ 12 (the byte's place reversed); for a
 * result in VF_R the indices' dwords reversed.
 */
static void vmask(XtdUnit *u, int r, int mloc, int mform, int sin, int sout)
{
    emit(u, a64_movi16b(XTD_VT0, 0x8f));
    if (mform == VF_R) {
        vrev(u, r, mloc);
        emit(u, a64_v3(0, r, r, XTD_VT0));
    } else {
        emit(u, a64_v3(0, r, mloc, XTD_VT0));
    }
    if (sin == VF_R) {
        emit(u, a64_movi16b(XTD_VT0, 0x0c));
        emit(u, a64_v3(2, r, r, XTD_VT0));
    }
    if (sout == VF_R) {
        vrev(u, r, r);
    }
}

/* A free cache slot (dropping the least recently used one). */
static XtdVCache *vcache_slot(XtdUnit *u)
{
    XtdVCache *v = NULL;

    for (int c = 0; c < XTD_VCACHE; c++) {
        XtdVCache *h = &u->vs.c[c];

        if (!h->what) {
            return h;
        }
        if (h->used != u->vstamp && (!v || h->used < v->used)) {
            v = h;
        }
    }
    if (!v) {
        u->vfail = true;
        return &u->vs.c[0];
    }
    v->what = VC_NONE;
    return v;
}

/* A register holding the 128-bit constant {LO, HI}. */
static int vcache_lit(XtdUnit *u, uint64_t lo, uint64_t hi)
{
    XtdVCache *h;
    int r;

    for (int c = 0; c < XTD_VCACHE; c++) {
        h = &u->vs.c[c];
        if (h->what == VC_LIT && h->lo == lo && h->hi == hi) {
            h->used = u->vstamp;
            return h->reg;
        }
    }
    r = vreg_alloc(u);
    h = vcache_slot(u);
    vlit(u, r, lo, hi);
    *h = (XtdVCache) { .what = VC_LIT, .reg = r, .lo = lo, .hi = hi,
                       .used = u->vstamp };
    return r;
}

/* A register holding PSHUFB's index vector from XMM M (plain). */
static int vcache_mask(XtdUnit *u, int m, int sin, int sout)
{
    XtdVCache *h;
    int r;

    for (int c = 0; c < XTD_VCACHE; c++) {
        h = &u->vs.c[c];
        if (h->what == VC_MASK && h->src == m && h->sin == sin &&
            h->sout == sout && h->ver == u->xver[m]) {
            h->used = u->vstamp;
            return h->reg;
        }
    }
    r = vreg_alloc(u);
    h = vcache_slot(u);
    vmask(u, r, u->vs.x[m].loc, u->vs.x[m].form, sin, sout);
    *h = (XtdVCache) { .what = VC_MASK, .reg = r, .src = m, .sin = sin,
                       .sout = sout, .ver = u->xver[m], .used = u->vstamp };
    return r;
}

/*
 * The upper halves held both now and in join state T, into T's registers: a
 * parallel move.  A cache in one of those isn't T's, and is dropped.
 */
static void vnorm_ymove(XtdUnit *u, const XtdVState *t)
{
    int pending[XTD_NYH], np = 0;

    for (int n = 0; n < XTD_NYH; n++) {
        const XtdYh *h = &u->vs.y[n];

        if (yheld(h) && yheld(&t->y[n]) && h->reg != t->y[n].reg) {
            pending[np++] = n;
        }
    }
    while (np > 0) {
        int from, i;

        for (i = 0; i < np; i++) {
            int to = t->y[pending[i]].reg;
            bool blocked = false;

            for (int j = 0; j < np; j++) {
                blocked |= u->vs.y[pending[j]].reg == to;
            }
            if (!blocked) {
                break;
            }
        }
        if (i == np) {
            /* A cycle: one source out of the way. */
            from = u->vs.y[pending[0]].reg;
            emit(u, a64_vmov(XTD_VT0, from));
            u->vs.y[pending[0]].reg = XTD_VT0;
            continue;
        }
        from = u->vs.y[pending[i]].reg;
        emit(u, a64_vmov(t->y[pending[i]].reg, from));
        u->vs.y[pending[i]].reg = t->y[pending[i]].reg;
        for (int c = 0; c < XTD_VCACHE; c++) {
            if (u->vs.c[c].reg == u->vs.y[pending[i]].reg) {
                u->vs.c[c].what = VC_NONE;
            }
        }
        pending[i] = pending[--np];
    }
}

/*
 * Into join state T: the upper halves T doesn't hold sent home (stored if
 * dirty or zero); every XMM computed and moved to its place in T's form (a
 * parallel move); the upper halves held in other registers than T's moved
 * there; T's caches made in their registers; the upper halves T holds that
 * aren't held now loaded.
 */
static void vnorm(XtdUnit *u, const XtdVState *t)
{
    int pending[16], np = 0;
    bool zero = false;

    xnorm(u, &t->f, t >= u->jv && t < u->jv + XTD_MAX_INSNS
                    ? u->insn[t - u->jv].pc : 0);
    for (int n = 0; n < XTD_NYH; n++) {
        XtdYh *h = &u->vs.y[n];

        if (yheld(h) && yheld(&t->y[n])) {
            if (ystale(h, &t->y[n])) {
                emit(u, yh_ldst(false, h->reg, n));
                h->st = YH_CLEAN;
            }
            continue;           /* moved below, if held elsewhere */
        }
        if (h->st == YH_ZERO && !zero) {
            emit(u, a64_movi16b(XTD_VT0, 0));
            zero = true;
        }
        if (h->st == YH_DIRTY || h->st == YH_ZERO) {
            emit(u, yh_ldst(false, h->st == YH_ZERO ? XTD_VT0 : h->reg,
                            n));
        }
        h->st = YH_HOME;
    }
    for (int n = 0; n < 16; n++) {
        vplain(u, n);
    }
    for (int n = 0; n < 16; n++) {
        if (u->vs.x[n].loc != n || u->vs.x[n].form != t->x[n].form) {
            pending[np++] = n;
        }
    }
    while (np > 0 && !u->vfail) {
        bool moved = false;

        for (int i = 0; i < np && !moved; i++) {
            int n = pending[i];
            XtdVec *x = &u->vs.x[n];
            bool blocked = false;

            for (int j = 0; j < np; j++) {
                blocked |= j != i && u->vs.x[pending[j]].loc == n;
            }
            if (blocked) {
                continue;
            }
            if (x->form != t->x[n].form) {
                vrev(u, n, x->loc);
            } else {
                emit(u, a64_vmov(n, x->loc));
            }
            x->loc = n;
            x->form = t->x[n].form;
            pending[i] = pending[--np];
            moved = true;
        }
        if (!moved) {
            /* A cycle: one source out of the way. */
            int from = u->vs.x[pending[0]].loc, r = vreg_alloc(u);

            emit(u, a64_vmov(r, from));
            for (int j = 0; j < np; j++) {
                if (u->vs.x[pending[j]].loc == from) {
                    u->vs.x[pending[j]].loc = r;
                }
            }
        }
    }
    vnorm_ymove(u, t);
    for (int c = 0; c < XTD_VCACHE; c++) {
        const XtdVCache *k = &t->c[c];

        if (!k->what || vcache_present(u, k)) {
            continue;
        }
        for (int d = 0; d < XTD_VCACHE; d++) {
            if (u->vs.c[d].what && u->vs.c[d].reg == k->reg) {
                u->vs.c[d].what = VC_NONE;
            }
        }
        if (k->what == VC_LIT) {
            vlit(u, k->reg, k->lo, k->hi);
        } else {
            vmask(u, k->reg, k->src, t->x[k->src].form, k->sin, k->sout);
        }
    }
    for (int c = 0; c < XTD_VCACHE; c++) {
        u->vs.c[c] = t->c[c];
        if (t->c[c].what == VC_MASK) {
            u->vs.c[c].ver = u->xver[t->c[c].src];
        }
        u->vs.c[c].used = u->vstamp;
    }
    for (int n = 0; n < XTD_NYH; n++) {
        XtdYh *h = &u->vs.y[n];

        if (yheld(&t->y[n]) && !(yheld(h) && h->reg == t->y[n].reg)) {
            emit(u, yh_ldst(true, t->y[n].reg, n));
        }
        *h = t->y[n];
        h->used = u->vstamp;
    }
}

/* Enter a join: its state, its caches valid. */
static void vjoin_enter(XtdUnit *u, const XtdVState *t)
{
    u->vs = *t;
    for (int c = 0; c < XTD_VCACHE; c++) {
        u->vs.c[c].used = u->vstamp;
        if (t->c[c].what == VC_MASK) {
            u->vs.c[c].ver = u->xver[t->c[c].src];
        }
    }
}

/* Fetch from the region's bytes. */
static bool xtd_load(void *opaque, CPUX86State *env, vaddr pc, int len,
                     uint64_t *val)
{
    XtdUnit *u = opaque;
    uint64_t v = 0;

    if (pc < u->base || pc + len > u->base + u->size) {
        return false;
    }
    for (int i = 0; i < len; i++) {
        v |= (uint64_t)u->bytes[pc - u->base + i] << (8 * i);
    }
    if (len == 4) {
        u->imm32_at[u->nimm32++ != 0] = pc;
    }
    *val = v;
    return true;
}

static const X86FetchOps xtd_fetch = { .load = xtd_load };

/*
 * RCL's and RCR's immediate count (one without), as it turns the operand
 * and CF: a multiple of the two's width does nothing.
 */
static unsigned rc_count(const XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;

    return in->d.op[2].unit == X86_OP_SKIP ? 1
           : ot == MO_64 ? in->d.immediate & 63
           : (in->d.immediate & 31) % ((8 << ot) + 1);
}

/* What each covered operation does to the flags. */
static void flag_effects(XtdInsn *in)
{
    static const uint8_t cc_use[8] = {
        F_O, F_C, F_Z, F_C | F_Z, F_S, F_P, F_S | F_O, F_Z | F_S | F_O,
    };

    switch (in->op) {
    case XTD_ADD: case XTD_SUB: case XTD_CMP: case XTD_NEG:
    case XTD_AND: case XTD_OR: case XTD_XOR: case XTD_TEST:
    case XTD_IMUL3: case XTD_XADD: case XTD_CMPXCHG:
        in->fdef = F_ALL;
        break;
    case XTD_ADC: case XTD_SBB:
        in->fdef = F_ALL;
        in->fuse = F_C;
        break;
    case XTD_INC: case XTD_DEC:
        in->fdef = F_ALL & ~F_C;
        break;
    case XTD_ADCX:
        in->fdef = in->fuse = F_C;
        break;
    case XTD_ADOX:
        in->fdef = in->fuse = F_O;
        break;
    case XTD_BT: case XTD_BTC: case XTD_BTS: case XTD_BTR:
        in->fdef = F_ALL & ~F_Z;        /* ZF kept; all but CF undefined */
        break;
    case XTD_BSF: case XTD_BSR: case XTD_TZCNT: case XTD_LZCNT:
    case XTD_POPCNT:
    case XTD_MUL: case XTD_IMUL1: case XTD_BEXTR: case XTD_BZHI:
    case XTD_ANDN: case XTD_BLSR: case XTD_BLSMSK: case XTD_BLSI:
    case XTD_UCOMI: case XTD_COMI: case XTD_PTEST: case XTD_VTESTP:
    case XTD_PCMPESTRI: case XTD_PCMPISTRI:
        in->fdef = F_ALL;
        break;
    case XTD_ROL: case XTD_ROR:
        if (in->d.op[2].unit == X86_OP_INT) {
            /* By CL: a zero count changes nothing, so both are read too. */
            in->fdef = in->fuse = F_C | F_O;
            in->fpass = true;
        } else if (in->d.op[2].unit == X86_OP_SKIP) {
            in->fdef = F_C | F_O;
        } else {
            in->fdef = (in->d.immediate &
                        (in->d.op[0].ot == MO_64 ? 63 : 31)) ? F_C | F_O : 0;
        }
        break;
    case XTD_RCL: case XTD_RCR:
        /* A zero count, by CL too, keeps both: CF goes into the result. */
        in->fdef = in->d.op[2].unit == X86_OP_INT || rc_count(in)
                   ? F_C | F_O : 0;
        in->fuse = in->d.op[2].unit == X86_OP_INT ? F_C | F_O : F_C;
        break;
    case XTD_SHLD: case XTD_SHRD:
        if (in->d.e.op3 != X86_TYPE_I) {
            in->fdef = in->fuse = F_ALL;        /* by CL */
            in->fpass = true;
        } else {
            in->fdef = (in->d.immediate &
                        (in->d.op[0].ot == MO_64 ? 63 : 31)) ? F_ALL : 0;
        }
        break;
    case XTD_SHL: case XTD_SHR: case XTD_SAR:
        if (in->d.op[2].unit == X86_OP_INT) {
            /* By CL: a zero count changes nothing, so all are read too. */
            in->fdef = in->fuse = F_ALL;
            in->fpass = true;
        } else if (in->d.op[2].unit == X86_OP_SKIP) {
            in->fdef = F_ALL;           /* by one */
        } else {
            /* By an immediate: a zero count changes nothing. */
            in->fdef = (in->d.immediate &
                        (in->d.op[0].ot == MO_64 ? 63 : 31)) ? F_ALL : 0;
        }
        break;
    case XTD_JCC:
    case XTD_CMOV:
    case XTD_SETCC:
        in->fuse = cc_use[(in->d.b & 0xf) >> 1];
        break;
    case XTD_LAHF:
        in->fuse = F_ALL & ~F_O;
        break;
    case XTD_SAHF:
        in->fdef = F_ALL & ~F_O;
        break;
    case XTD_PUSHF:
        in->fuse = F_ALL;
        break;
    case XTD_POPF:
        in->fdef = F_ALL;
        break;
    case XTD_CLC: case XTD_STC:
        in->fdef = F_C;
        break;
    case XTD_CMC:
        in->fdef = in->fuse = F_C;
        break;
    case XTD_CMPXCHG8B:
        in->fdef = F_Z;
        break;
    case XTD_X87:
        /* FCOMI, FCOMIP, FUCOMI, FUCOMIP: ZF, PF, CF; OF, SF, AF cleared. */
        if ((in->ds.modrm >> 6) == 3 && (in->d.b == 0xdb || in->d.b == 0xdf) &&
            ((in->ds.modrm >> 3) & 7) >= 5 && ((in->ds.modrm >> 3) & 7) <= 6) {
            in->fdef = F_ALL;
        }
        /* FCMOVcc's condition: B, E, BE, U and their opposites. */
        if ((in->ds.modrm >> 6) == 3 && (in->d.b == 0xda || in->d.b == 0xdb) &&
            ((in->ds.modrm >> 3) & 7) <= 3) {
            static const uint8_t cc[4] = { 2, 4, 6, 10 };

            in->fuse = cc_use[cc[(in->ds.modrm >> 3) & 3] >> 1];
        }
        break;
    default:
        break;
    }
}

/* U's instruction I in the window's map. */
static void map_insn(XtdUnit *u, int i)
{
    vaddr off = u->insn[i].pc - u->win_lo;

    for (int b = 0; b < u->insn[i].len; b++) {
        u->at[off + b] = i + 1;
    }
}

/* The map again, after the instructions moved. */
static void map_insns(XtdUnit *u)
{
    memset(u->at, 0, sizeof(u->at));
    for (int i = 0; i < u->n; i++) {
        map_insn(u, i);
    }
}

static int find_insn(XtdUnit *u, vaddr pc)
{
    int k;

    if (pc < u->win_lo || pc >= u->win_hi) {
        return -1;
    }
    k = u->at[pc - u->win_lo] - 1;
    return k >= 0 && u->insn[k].pc == pc ? k : -1;
}

/*
 * Whether [PC, PC + LEN) overlaps an instruction that doesn't start at PC
 * (instructions never overlap each other, so the map has each byte's).
 */
static bool overlaps(XtdUnit *u, vaddr pc, int len)
{
    for (vaddr a = MAX(pc, u->win_lo); a < MIN(pc + len, u->win_hi); a++) {
        int k = u->at[a - u->win_lo] - 1;

        if (k >= 0 && u->insn[k].pc != pc) {
            return true;
        }
    }
    return false;
}

static bool excluded(XtdUnit *u, vaddr pc)
{
    for (int i = 0; i < u->nexcl; i++) {
        if (u->excl[i] == pc) {
            return true;
        }
    }
    return false;
}

/* Where discovery stopped other than at a branch (the corpus tool's). */
enum {
    XTD_STOP_OP,            /* an operation with no lowering */
    XTD_STOP_EXCL,          /* an instruction the lowering declined */
    XTD_STOP_WINDOW,        /* outside the two pages */
    XTD_STOP_SIZE,          /* XTD_MAX_INSNS */
    XTD_STOP_DECODE,        /* not decoded, or overlapping another */
    XTD_STOP_UNIT,          /* a join of another unit (xtd_unit_join) */
    XTD_STOP_PAD,           /* padding after a call (call_pad) */
    XTD_STOP__MAX
};

/*
 * When set, discovery ends a path at a RIP other than the entry for which
 * this is true: another unit's join, entered there instead; *HOLDS
 * whether that unit has an instruction at ENTRY.
 */
static bool (*xtd_unit_join)(vaddr pc, vaddr entry, bool *holds);


/* Whether OP, one of the FMAs, is a scalar form. */
static bool fma_scalar(XtdOp op, const XtdInsn *in)
{
    return op <= XTD_FNMSUB132 && (in->d.b & 1);
}

/*
 * The operations as lowered: UNPCKLPx and UNPCKHPx as the integer unpacks
 * of their element size; none of the floating point arithmetic without the
 * guest's FP mode on the host (x-ssefp=native); none of a group its
 * development switch (XTCG_DT_OFF) leaves out.
 */
static XtdOp fp_op(const XtdInsn *in, XtdOp op)
{
    bool pd = in->ds.prefix & PREFIX_DATA;

    if (op >= XTD_FPMOV_FIRST && dt_off("fpmov")) {
        return XTD_NONE;
    }
    if (op >= XTD_FP_FIRST && (!tcg_ssefp_native || dt_off("fp"))) {
        return XTD_NONE;
    }
    if (op == XTD_FCMP && dt_off("lockcmp")) {
        return XTD_NONE;
    }
    if (op >= XTD_FMA_FIRST && op <= XTD_FMA_LAST && dt_off("fma")) {
        return XTD_NONE;
    }
    if ((op == XTD_XADD || (op >= XTD_LFENCE && op <= XTD_MFENCE) ||
         (op >= XTD_PAVGB && op <= XTD_PSRAD_R)) && dt_off("misc")) {
        return XTD_NONE;
    }
    if (op >= XTD_CVTDQ2PD && op <= XTD_CVTPD2DQ && dt_off("cvtpd")) {
        return XTD_NONE;
    }
    if (op >= XTD_FMADDSUB231 && op <= XTD_FMSUBADD132 &&
        dt_off("altsub")) {
        return XTD_NONE;
    }
    if (((op >= XTD_PHSUBW && op <= XTD_PHSUBSW) || op == XTD_PHMINPOSUW) &&
        dt_off("hsub")) {
        return XTD_NONE;
    }
    if ((op == XTD_HSUBP || op == XTD_ADDSUBP) && dt_off("altsub")) {
        return XTD_NONE;
    }
    if (((op >= XTD_PMULHRSW && op <= XTD_BLENDPD) ||
         (op >= XTD_PDPBUSD && op <= XTD_PTEST) || op == XTD_CVTPS2PD ||
         op == XTD_ROUND ||
         (op >= XTD_FMA_FIRST && op <= XTD_FMA_LAST && !fma_scalar(op, in))) &&
        dt_off("imgml")) {
        return XTD_NONE;
    }
    if ((op == XTD_VPGATHERD || op == XTD_VPGATHERQ) && dt_off("gather")) {
        return XTD_NONE;
    }
    if (op >= XTD_PADDSB && op <= XTD_PSUBUSW && dt_off("qaddsub")) {
        return XTD_NONE;
    }
    if (op == XTD_PMADDUBSW && dt_off("maddubs")) {
        return XTD_NONE;
    }
    if (op >= XTD_SHA256RNDS2 && op <= XTD_SHA256MSG2 &&
        (!(cpuinfo & CPUINFO_SHA2) || dt_off("sha256"))) {
        return XTD_NONE;
    }
    if ((op == XTD_STMXCSR || op == XTD_LDMXCSR) && dt_off("mxcsr")) {
        return XTD_NONE;
    }
    if (op >= XTD_MOVSLDUP && op <= XTD_MOVDDUP && dt_off("dup")) {
        return XTD_NONE;
    }
    if ((op == XTD_MASKMOV_LD || op == XTD_MASKMOV_ST) && dt_off("maskmov")) {
        return XTD_NONE;
    }
    if (op == XTD_INSERTPS && dt_off("insertps")) {
        return XTD_NONE;
    }
    if (op == XTD_DPPS && dt_off("dpps")) {
        return XTD_NONE;
    }
    if (op == XTD_CVTPD2PS && dt_off("pd2ps")) {
        return XTD_NONE;
    }
    if ((op == XTD_CVTPH2PS || op == XTD_CVTPS2PH) && dt_off("f16c")) {
        return XTD_NONE;
    }
    if (op == XTD_HADDP && dt_off("hadd")) {
        return XTD_NONE;
    }
    if (op == XTD_VTESTP && dt_off("vtestp")) {
        return XTD_NONE;
    }
    if (((op == XTD_PSHUFD && in->d.b == 0x04) || op == XTD_PERMILPS ||
         op == XTD_PERMILPD) &&
        dt_off("permil")) {
        return XTD_NONE;    /* VPERMILPS (as VPSHUFD), VPERMILPD */
    }
    if (op == XTD_UNPCKLP) {
        return pd ? XTD_PUNPCKLQDQ : XTD_PUNPCKLDQ;
    }
    if (op == XTD_UNPCKHP) {
        return pd ? XTD_PUNPCKHQDQ : XTD_PUNPCKHDQ;
    }
    return op;
}

/*
 * OR r, r and AND r, r of a 64-bit register, as compilers emit for TEST r,
 * r: the same flags, and the register written with its own value.  As a
 * TEST it isn't written (and a following Jcc can take CBZ/CBNZ).  At 32
 * bits the write zero-extends, so those stay.
 */
static XtdOp self_test(XtdInsn *in, XtdOp op)
{
    X86DecodedOp *o = in->d.op;

    if ((op != XTD_OR && op != XTD_AND) || o[0].ot != MO_64 ||
        o[0].unit != X86_OP_INT || o[1].unit != X86_OP_INT ||
        o[2].unit != X86_OP_INT || o[0].has_ea || o[1].has_ea ||
        o[2].has_ea || o[1].n != o[0].n || o[2].n != o[0].n ||
        (in->ds.prefix & PREFIX_LOCK) || dt_off("orself")) {
        return op;
    }
    o[0].unit = X86_OP_SKIP;
    return XTD_TEST;
}

static void stop(XtdUnit *u, vaddr pc, int kind)
{
    for (int i = 0; i < u->nstop; i++) {
        if (u->stop_pc[i] == pc) {
            return;
        }
    }
    if (u->nstop < ARRAY_SIZE(u->stop_pc)) {
        u->stop_pc[u->nstop] = pc;
        u->stop_kind[u->nstop++] = kind;
    }
}

#define XTD_WORK        (XTD_MAX_INSNS * 2 + 1)

/*
 * Whether 32-bit code's IN is one its units take: 32-bit addressing (a
 * 67 prefix's 16-bit forms are declined, memory operand or not), and no
 * operand-size prefix on a control transfer, whose target it would
 * truncate to 16 bits.
 */
static bool c32_ok(const XtdInsn *in)
{
    if (in->ds.aflag != MO_32) {
        return false;
    }
    switch (in->op) {
    case XTD_JCC: case XTD_JMP: case XTD_CALL: case XTD_CALLM:
    case XTD_JMPM: case XTD_RET:
        return !(in->ds.prefix & PREFIX_DATA);
    default:
        return true;
    }
}

/* The operations only 32-bit code's units take: 64-bit code stops there. */
static bool c32_only(XtdOp op)
{
    return op == XTD_CMPXCHG8B;
}

/* A PC as U's code size wraps it. */
static vaddr xtd_pc(const XtdUnit *u, vaddr pc)
{
    return u->c32 ? (uint32_t)pc : pc;
}

/*
 * Whether a checked unit (xtd_build_check) ends with IN: a branch or a
 * call, so that every way on is an exit, into a unit that checks its own
 * code; or an instruction that may store, and so may have changed the code
 * after it.  A destination in memory counts as a store.
 */
static bool check_ends(const XtdInsn *in)
{
    switch (in->op) {
    case XTD_JCC: case XTD_JMP: case XTD_CALL: case XTD_CALLM:
    case XTD_PUSH: case XTD_PUSHF: case XTD_INT: case XTD_XADD:
    case XTD_CMPXCHG:
    case XTD_CMPXCHG8B: case XTD_XCHG: case XTD_STMXCSR: case XTD_STOS:
    case XTD_MOVS: case XTD_MASKMOV_ST:
        return true;
    case XTD_X87:
        return in->d.op[0].has_ea || in->d.op[1].has_ea ||
               in->d.op[2].has_ea;
    default:
        return in->d.op[0].has_ea;
    }
}

/* Whether V is an address in the unit's image. */
static bool in_image(uint32_t v)
{
    return v - (uint32_t)xtd_build_image < xtd_build_image_size;
}

/*
 * Where in IN's bytes the 4-byte field V is, that of the decoder's fetch
 * AT, if V is an address in the unit's image; else 0.
 */
static uint8_t moving_at(const XtdUnit *u, const XtdInsn *in, uint32_t v,
                         vaddr at)
{
    return u->nimm32 && in_image(v) &&
           ldl_le_p(u->bytes + (at - u->base)) == v ? at - in->pc : 0;
}

/*
 * In 32-bit code built to move (xtd_build_reloc): which of IN's fields are
 * addresses that move with its image, by their value.  The decoder fetches
 * a displacement first and an immediate last.  An immediate only of the
 * instructions whose lowering takes one that moves (const_reg_of).
 */
static void mark_fields(const XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o;

    if (!u->c32 || !xtd_build_reloc) {
        return;
    }
    in->disp_mv = moving_at(u, in, in->d.mem.disp, u->imm32_at[0]);
    switch (in->op) {
    case XTD_MOV: case XTD_PUSH:
        o = &in->d.op[1];
        break;
    case XTD_ADD: case XTD_SUB: case XTD_CMP:
        o = &in->d.op[2];
        break;
    default:
        return;
    }
    if (o->unit == X86_OP_IMM && o->ot == MO_32) {
        in->imm_mv = moving_at(u, in, o->imm, u->imm32_at[u->nimm32 > 1]);
    }
}

/*
 * Whether IN, right after a call, is taken for padding: opcode 00, an ADD
 * of a byte register that compilers don't begin a landing with, while
 * zeros commonly follow a call that doesn't return, as in a table of
 * stubs.  Read on, such a table gives each stub a unit as long as a unit
 * can be, of the next ones misread.  If the call returns after all, its
 * landing has its own unit, as after any other end of a path.
 */
static bool call_pad(const XtdInsn *in)
{
    return in->d.b == 0 && !dt_off("callpad");
}

/*
 * Follow the paths from WORK[0 .. NW), WORK holding XTD_WORK, decoding
 * into U; each ends at a branch out, an instruction already decoded or a
 * stop, and if JOINS, at another unit's join, with at most MAX
 * instructions in U.  Such a join is added to HEAD (holding XTD_WORK,
 * *NHEAD in it) unless its unit holds the entry (a unit entered inside
 * another's block): there that unit holds the code leading back, and the
 * path ends at the join (keep_past).
 */
static void walk(XtdUnit *u, vaddr *work, int nw, vaddr entry, bool joins,
                 vaddr *head, int *nhead, int max)
{
    bool holds;

    while (nw > 0) {
        vaddr pc = work[--nw];
        bool called = false;

        for (;;) {
            XtdInsn *in = &u->insn[u->n];
            X86DecodeResult r;

            if (find_insn(u, pc) >= 0) {
                break;
            }
            if (joins && pc != entry && xtd_unit_join &&
                xtd_unit_join(pc, entry, &holds)) {
                stop(u, pc, XTD_STOP_UNIT);
                if (nhead && *nhead < XTD_WORK &&
                    (!holds || dt_off("holds"))) {
                    int k = 0;

                    while (k < *nhead && head[k] != pc) {
                        k++;
                    }
                    if (k == *nhead) {
                        head[(*nhead)++] = pc;
                    }
                }
                break;
            }
            if (pc < u->win_lo || pc >= u->win_hi) {
                stop(u, pc, XTD_STOP_WINDOW);
                break;
            }
            if (excluded(u, pc)) {
                stop(u, pc, XTD_STOP_EXCL);
                break;
            }
            if (overlaps(u, pc, 1)) {
                stop(u, pc, XTD_STOP_DECODE);
                break;
            }
            if (u->n == max) {
                stop(u, pc, XTD_STOP_SIZE);
                break;
            }
            memset(in, 0, sizeof(*in));
            in->pc = pc;
            u->nimm32 = 0;
            r = x86_decode_insn(u->env, pc, u->hflags, &xtd_fetch, u, &in->ds,
                                &in->d, &in->len);
            /* APX's prefixes: R16 to R31 have no host registers here. */
            if (r != X86_DECODE_OK || pc + in->len > u->win_hi ||
                (in->ds.prefix & (PREFIX_REX2 | PREFIX_EVEX)) ||
                overlaps(u, pc, in->len)) {
                stop(u, pc, XTD_STOP_DECODE);
                break;
            }
            if (called && call_pad(in)) {
                stop(u, pc, XTD_STOP_PAD);
                break;
            }
            in->op = self_test(in, fp_op(in, x86_direct_op(&in->d,
                                                           &in->ext)));
            if (in->op == XTD_NONE ||
                (u->c32 ? !c32_ok(in) : c32_only(in->op))) {
                stop(u, pc, XTD_STOP_OP);
                break;
            }
            if (in->op == XTD_X87 && !in->d.op[0].has_ea) {
                /* The R/M field names a stack register, not a GPR. */
                in->d.op[0].unit = X86_OP_SKIP;
            }
            if (u->c32 && in->op >= XTD_BLENDVPS && in->op <= XTD_PBLENDVB) {
                /* VBLENDV's mask register: 32-bit code ignores bit 7. */
                in->d.immediate &= 0x7f;
            }
            in->target = -1;
            mark_fields(u, in);
            flag_effects(in);
            map_insn(u, u->n++);
            pc = xtd_pc(u, pc + in->len);
            called = in->op == XTD_CALL || in->op == XTD_CALLM;
            if (in->op == XTD_JCC || in->op == XTD_JMP) {
                in->target_pc = xtd_pc(u, pc + (target_long)in->d.immediate);
                if (xtd_build_check || xtd_build_slow) {
                    break;
                }
                if (nw < XTD_WORK) {
                    work[nw++] = in->target_pc;
                }
                if (in->op == XTD_JMP) {
                    break;
                }
            }
            if (in->op == XTD_CALL) {
                /* The callee is an exit; the fall-through, its landing. */
                in->target_pc = xtd_pc(u, pc + (target_long)in->d.immediate);
            }
            if (in->op == XTD_RET || in->op == XTD_JMPM ||
                (xtd_build_slow &&
                 (in->op == XTD_CALL || in->op == XTD_CALLM))) {
                break;
            }
            if (xtd_build_check &&
                (check_ends(in) || pc - entry >= XTD_CHECK_MAX)) {
                break;
            }
        }
    }
}

/*
 * U's instructions sorted by address: an insertion sort of their indices
 * (discovery leaves them mostly in order), then each moved once, along
 * the permutation's cycles.  The records are large, and a generic sort
 * may swap them a byte at a time.
 */
static void sort_insns(XtdUnit *u)
{
    uint16_t ord[XTD_MAX_INSNS];
    bool done[XTD_MAX_INSNS];
    XtdInsn tmp;

    for (int i = 0; i < u->n; i++) {
        int j = i;

        while (j > 0 && u->insn[ord[j - 1]].pc > u->insn[i].pc) {
            ord[j] = ord[j - 1];
            j--;
        }
        ord[j] = i;
        done[i] = false;
    }
    /* Position i takes insn[ord[i]]. */
    for (int i = 0; i < u->n; i++) {
        int j = i;

        if (done[i] || ord[i] == i) {
            continue;
        }
        tmp = u->insn[i];
        while (ord[j] != i) {
            u->insn[j] = u->insn[ord[j]];
            done[j] = true;
            j = ord[j];
        }
        u->insn[j] = tmp;
        done[j] = true;
    }
}

/* Sort the instructions by address and link each to its successors. */
static void link_insns(XtdUnit *u)
{
    sort_insns(u);
    map_insns(u);
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];

        in->ft = in->op == XTD_JMP || in->op == XTD_RET || in->op == XTD_JMPM
                 ? -2 : find_insn(u, xtd_pc(u, in->pc + in->len));
        /* A checked or slow unit's branches all leave, one to itself too. */
        if ((in->op == XTD_JCC || in->op == XTD_JMP) &&
            !xtd_build_check && !xtd_build_slow) {
            in->target = find_insn(u, in->target_pc);
        }
    }
}

/* Whether an edge of U's leaves for PC. */
static bool leaves_for(XtdUnit *u, vaddr pc)
{
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];

        if ((in->ft == -1 && xtd_pc(u, in->pc + in->len) == pc) ||
            ((in->op == XTD_JCC || in->op == XTD_JMP) && in->target == -1 &&
             in->target_pc == pc)) {
            return true;
        }
    }
    return false;
}

/* Instructions walked past one join of another unit's, at most. */
#define XTD_PAST_MAX    128

/*
 * Past another unit's join HEAD, walk on (not ending at joins) and keep
 * what leads back into the unit's code, by reachability to a fixed point:
 * a loop isn't split between two units, which would cross between them
 * on every iteration.  Drop the rest, the path ending at HEAD.
 */
static void keep_past(XtdUnit *u, vaddr head)
{
    bool keep[XTD_MAX_INSNS];
    vaddr spc[ARRAY_SIZE(u->stop_pc)];
    uint8_t skind[ARRAY_SIZE(u->stop_pc)];
    vaddr work[XTD_WORK];
    int n0 = u->n, s0 = u->nstop, ns, m = 0;
    bool changed;

    work[0] = head;
    walk(u, work, 1, u->entry, false, NULL, NULL,
         MIN(u->max_insns, n0 + XTD_PAST_MAX));
    for (int i = 0; i < u->n; i++) {
        u->insn[i].past = i >= n0;
    }
    ns = u->nstop - s0;
    memcpy(spc, u->stop_pc + s0, ns * sizeof(vaddr));
    memcpy(skind, u->stop_kind + s0, ns);
    u->nstop = s0;
    link_insns(u);
    for (int i = 0; i < u->n; i++) {
        keep[i] = !u->insn[i].past;
    }
    do {
        changed = false;
        for (int i = u->n - 1; i >= 0; i--) {
            XtdInsn *in = &u->insn[i];

            if (!keep[i] && ((in->ft >= 0 && keep[in->ft]) ||
                             (in->target >= 0 && keep[in->target]))) {
                keep[i] = changed = true;
            }
        }
    } while (changed);
    for (int i = 0; i < u->n; i++) {
        if (keep[i]) {
            u->nkept_insns += u->insn[i].past;
            u->insn[i].past = false;
            u->insn[m++] = u->insn[i];
        }
    }
    u->n = m;
    link_insns(u);
    if (find_insn(u, head) >= 0) {
        u->nkept++;
    } else {
        stop(u, head, XTD_STOP_UNIT);
    }
    for (int k = 0; k < ns; k++) {
        if (leaves_for(u, spc[k])) {
            stop(u, spc[k], skind[k]);
        }
    }
}

#ifdef CONFIG_USER_ONLY
static int count_stops(XtdUnit *u, int kind)
{
    int n = 0;

    for (int i = 0; i < u->nstop; i++) {
        n += u->stop_kind[i] == kind;
    }
    return n;
}
#endif

static bool hbyte(const XtdInsn *in, const X86DecodedOp *o);

static bool sum_add(XtdSumOf *d, const XtdSumOf *a, int k)
{
    d->bad |= a->bad;
    for (int r = 0; r < 16; r++) {
        int v = d->k[r] + a->k[r] * k;

        if (v < -8 || v > 8) {
            d->bad = true;
            return false;
        }
        d->k[r] = v;
    }
    d->c += a->c * k;
    return !d->bad;
}

static XtdSumOf sum_ea(const XtdInsn *in, const XtdSumOf *e)
{
    const AddressParts *m = &in->d.mem;
    XtdSumOf v = { .c = m->disp };

    v.bad = m->base < -1 || in->ds.aflag != MO_64 || in->ds.override >= 0 ||
            in->disp_mv;
    if (m->base >= 0) {
        sum_add(&v, &e[m->base], 1);
    }
    if (m->index >= 0) {
        sum_add(&v, &e[m->index], 1 << m->scale);
    }
    return v;
}

/* What V changes by a turn; false if it isn't of registers with a step. */
static bool sum_step(const XtdSumOf *v, uint16_t temps, const int8_t *step,
                     int *by)
{
    *by = 0;
    for (int r = 0; r < 16; r++) {
        if (v->k[r] && (temps >> r & 1)) {
            return false;
        }
        *by += v->k[r] * step[r];
    }
    return !v->bad;
}

/* Whether V takes few instructions (sum_emit). */
static bool sum_ok(const XtdSumOf *v)
{
    int n = 0;

    for (int r = 0; r < 16; r++) {
        if (v->k[r] < -1 || v->k[r] > 1) {
            return false;
        }
        n += v->k[r] != 0;
    }
    return n && n <= 4 && v->c > -4096 && v->c < 4096;
}

/*
 * Whether the tail of CP, up to insn END, reads one of TEMPS before it makes
 * it: a value of the turn before, which a copy of several doesn't have.  The
 * byte itself it does.
 */
static bool tail_stale(const XtdUnit *u, const XtdCopy *cp, int end,
                       uint16_t temps)
{
    temps &= ~(1u << cp->byte);
    for (int j = cp->tail; j < end; j++) {
        const XtdInsn *in = &u->insn[j];
        const X86DecodedOp *o = in->d.op;
        const AddressParts *m = &in->d.mem;
        uint16_t use = 0;

        if (in->op == XTD_LEA) {
            use |= m->base >= 0 ? 1u << m->base : 0;
            use |= m->index >= 0 ? 1u << m->index : 0;
        } else if (in->op == XTD_INC || in->op == XTD_DEC) {
            use |= 1u << o[0].n;
        } else {
            use |= 1u << o[1].n;
            if (in->op != XTD_MOV && o[2].unit == X86_OP_INT) {
                use |= 1u << o[2].n;
            }
        }
        if (use & temps) {
            return true;
        }
        if (in->op != XTD_CMP) {
            temps &= ~(1u << o[0].n);
        }
    }
    return false;
}

/*
 * Whether the loop from insn H to a JNE back to it copies bytes, one a turn:
 * one load (MOVZX), one store of the register it loaded, and otherwise
 * only 64-bit LEA, ADD, SUB, INC, DEC, MOV and a last CMP between registers
 * that either change by a constant each turn or are made anew from such.
 * Each of these is followed as a sum of the registers' values as the turn
 * begins.  What comes after the store (TAIL on) computes nothing from the
 * byte, so it can end a turn that copied several.
 */
static bool copy_loop(XtdUnit *u, int h, XtdCopy *cp)
{
    XtdSumOf e[16] = {}, at_tail[16], end = {};
    uint16_t temps = 0, wrote = 0;
    uint8_t flags = 0;      /* written before the store */
    int load = -1, test = -1, j, by;

    memset(cp, 0, sizeof(*cp));
    cp->head = h;
    cp->store = -1;
    for (int r = 0; r < 16; r++) {
        e[r].k[r] = 1;
    }
    for (j = h; ; j++) {
        const XtdInsn *in = &u->insn[j];
        const X86DecodedOp *d = &in->d.op[0], *a = &in->d.op[1];
        const X86DecodedOp *b = &in->d.op[2];
        XtdSumOf v = {};
        bool sub = in->op == XTD_SUB || in->op == XTD_CMP;

        if (in->op == XTD_JCC) {
            if ((in->d.b & 0xf) != 5 || in->target != h) {
                return false;
            }
            break;
        }
        if (j - h > 10 || j + 1 >= u->n || in->ft != j + 1 ||
            (j > h && in->join) || in->landing || in->imm_mv ||
            (in->ds.prefix & (PREFIX_LOCK | PREFIX_REPZ | PREFIX_REPNZ))) {
            return false;
        }
        if (cp->store < 0) {
            flags |= in->fdef;
        }
        switch (in->op) {
        case XTD_LEA:
            if (d->ot != MO_64) {
                return false;
            }
            v = sum_ea(in, e);
            break;
        case XTD_MOV:
            if (a->has_ea) {
                if (load >= 0 || a->ot != MO_8 || d->ot < MO_32 ||
                    in->ext != XTD_EXT_ZERO) {
                    return false;
                }
                load = j;
                cp->byte = d->n;
                cp->src = sum_ea(in, e);
                v.bad = true;
                break;
            }
            if (d->has_ea) {
                if (load < 0 || cp->store >= 0 || d->ot != MO_8 ||
                    a->unit != X86_OP_INT || hbyte(in, a) ||
                    a->n != cp->byte || !e[a->n].bad) {
                    return false;
                }
                cp->store = j;
                cp->dst = sum_ea(in, e);
                memcpy(at_tail, e, sizeof(e));
                continue;
            }
            if (d->ot != MO_64 || a->unit != X86_OP_INT || a->ot != MO_64) {
                return false;
            }
            v = e[a->n];
            break;
        case XTD_INC:
        case XTD_DEC:
            if (d->has_ea || d->ot != MO_64) {
                return false;
            }
            v = e[d->n];
            v.c += in->op == XTD_INC ? 1 : -1;
            end = v;
            test = j;
            break;
        case XTD_ADD:
        case XTD_SUB:
        case XTD_CMP:
            if (d->has_ea || a->has_ea || b->has_ea || a->ot != MO_64 ||
                a->unit != X86_OP_INT ||
                (b->unit != X86_OP_INT && b->unit != X86_OP_IMM)) {
                return false;
            }
            v = e[a->n];
            if (b->unit == X86_OP_IMM) {
                v.c += sub ? -b->imm : b->imm;
            } else {
                sum_add(&v, &e[b->n], sub ? -1 : 1);
            }
            end = v;
            test = j;
            if (in->op == XTD_CMP) {
                continue;
            }
            break;
        default:
            return false;
        }
        if (d->n == cp->byte && load >= 0 && load != j && cp->store < 0) {
            return false;       /* not the byte loaded that is stored */
        }
        e[d->n] = v;
        wrote |= 1u << d->n;
    }
    if (cp->store < 0 || test <= cp->store ||
        (flags & ~u->insn[test].fdef)) {
        return false;       /* no end, or its flags are partly the turn's */
    }
    cp->tail = cp->store + 1;
    for (int r = 0; r < 16; r++) {
        XtdSumOf self = {};

        self.k[r] = 1;
        if (!(wrote >> r & 1)) {
            continue;
        }
        if (e[r].bad || memcmp(e[r].k, self.k, sizeof(self.k)) ||
            e[r].c < -64 || e[r].c > 64) {
            temps |= 1u << r;
        } else {
            cp->step[r] = e[r].c;
        }
    }
    for (int r = 0; r < 16; r++) {
        XtdSumOf self = {};

        self.k[r] = 1;
        if (r == cp->byte || !(wrote >> r & 1)) {
            continue;
        }
        /* One made anew must be so in the tail; it isn't known before. */
        if (temps >> r & 1 ? !sum_step(&e[r], temps, cp->step, &by) ||
                             memcmp(at_tail[r].k, self.k, sizeof(self.k)) ||
                             at_tail[r].c || at_tail[r].bad
            : at_tail[r].bad ||
              memcmp(at_tail[r].k, self.k, sizeof(self.k)) ||
              at_tail[r].c < -64 || at_tail[r].c > 64) {
            return false;
        }
        cp->past[r] = at_tail[r].c;
    }
    if (tail_stale(u, cp, j, temps)) {
        return false;
    }
    if (!(temps >> cp->byte & 1) ||
        !sum_step(&cp->src, temps, cp->step, &by) || by != 1 ||
        !sum_step(&cp->dst, temps, cp->step, &by) || by != 1 ||
        !sum_step(&end, temps, cp->step, &by) || (by != 1 && by != -1)) {
        return false;
    }
    /* The turn that finds 0 is the last: 1 more than the turns until it. */
    cp->left.c = 1;
    return sum_add(&cp->left, &end, -by) && sum_ok(&cp->left) &&
           sum_ok(&cp->src) && sum_ok(&cp->dst);
}

/*
 * Heads of loops whose copies of several bytes faulted for the memory's
 * type, which their own accesses don't (xtd_copy_refuse), and how often.
 */
static struct {
    vaddr pc;
    int faults;
} copy_no[64];
static unsigned copy_nno;

bool xtd_copy_refused(vaddr lo, vaddr hi)
{
    for (unsigned i = 0; i < copy_nno; i++) {
        if (copy_no[i].pc >= lo && copy_no[i].pc < hi) {
            return true;
        }
    }
    return false;
}

bool xtd_copy_refuse(vaddr pc)
{
    unsigned i = 0;

    if (!tcg_copyloop) {
        return false;
    }
    while (i < copy_nno && copy_no[i].pc != pc) {
        i++;
    }
    if (i == ARRAY_SIZE(copy_no)) {
        return false;
    }
    if (i == copy_nno) {
        copy_no[copy_nno++].pc = pc;
    }
    /*
     * Threads still in the unit that had the copies may fault once more
     * each; a fault that goes on has another cause.
     */
    return ++copy_no[i].faults <= 64;
}

/*
 * Locked instructions whose operand was seen to cross 16 bytes, where the
 * host's atomics fault (xtd_cross_note), and how often they faulted.
 * Entries are added under the mmap lock and never go.
 */
static struct {
    vaddr pc;
    int faults;
} cross_at[256];
static unsigned cross_n;
static bool cross_all;      /* the run tool's: every locked instruction */

bool xtd_cross_noted(vaddr lo, vaddr hi)
{
    unsigned n = qatomic_load_acquire(&cross_n);

    if (cross_all) {
        return true;
    }
    for (unsigned i = 0; i < n; i++) {
        if (cross_at[i].pc >= lo && cross_at[i].pc < hi) {
            return true;
        }
    }
    return false;
}

static void copy_loops(XtdUnit *u)
{
    u->ncopy = 0;
    if (!tcg_copyloop || u->c32 || xtd_build_check ||
        tcg_tso_mode != TCG_TSO_ACQREL || dt_off("copyloop")) {
        return;
    }
    for (int i = 0; i < u->n && u->ncopy < ARRAY_SIZE(u->copy); i++) {
        vaddr pc = u->insn[i].pc;

        if (u->insn[i].join && !xtd_copy_refused(pc, pc + 1) &&
            copy_loop(u, i, &u->copy[u->ncopy])) {
            u->insn[u->copy[u->ncopy++].tail].join = true;
        }
    }
}

static void discover(XtdUnit *u, vaddr entry)
{
    vaddr work[XTD_WORK], head[XTD_WORK];
    int nhead = 0, nstop = 0;

    u->n = 0;
    u->nstop = 0;
    u->nkept = u->nkept_insns = 0;
    u->end_why = "cfg";
    u->end_pc = 0;
    u->entry = entry;
    u->win_lo = entry & ~(vaddr)0xfff;
    u->win_hi = u->win_lo + XTD_WIN;
    memset(u->at, 0, sizeof(u->at));
    work[0] = entry;
    walk(u, work, 1, entry, true, head, &nhead, u->max_insns);
    if (dt_off("loops")) {
        nhead = 0;
    }
    if (nhead > 0) {
        /* Each head's stop is made again if nothing past it is kept. */
        for (int i = 0; i < u->nstop; i++) {
            bool h = false;

            for (int k = 0; k < nhead; k++) {
                h |= u->stop_pc[i] == head[k];
            }
            if (!h) {
                u->stop_pc[nstop] = u->stop_pc[i];
                u->stop_kind[nstop++] = u->stop_kind[i];
            }
        }
        u->nstop = nstop;
    }
    link_insns(u);
    for (int k = 0; k < nhead; k++) {
        if (find_insn(u, head[k]) < 0) {
            keep_past(u, head[k]);
        }
    }
    u->entry_idx = find_insn(u, entry);
    for (int i = 0; i < u->n; i++) {
        u->insn[i].join = i == u->entry_idx ||
                          !(i > 0 && u->insn[i - 1].ft == i);
    }
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];

        if (in->target >= 0) {
            u->insn[in->target].join = true;
        }
        if (in->ft >= 0 && in->ft != i + 1) {
            u->insn[in->ft].join = true;
        }
        if ((in->op == XTD_CALL || in->op == XTD_CALLM) && in->ft >= 0) {
            u->insn[in->ft].join = u->insn[in->ft].landing = true;
        }
    }
    copy_loops(u);
}

/*
 * Per-flag liveness, backward to a fixed point (CH-105-design §2), twice:
 * EXPORTS true, with exits and polls needing all six flags (the back
 * edges into the entry poll; a guest access adds nothing, the user's
 * ruling on continuing at a changed RIP), giving flive; false, guest
 * readers only, giving freal.
 */
/*
 * Whether x87 instruction IN may leave the unit for TCG to run it: FSTP
 * m80 (a page crossing) and FNOP.
 */
static bool x87_leaves(const XtdInsn *in)
{
    if (in->ds.modrm < 0xc0) {
        return in->d.b == 0xdb && (in->ds.modrm & 0x38) == 0x38;
    }
    return in->d.b == 0xd9 && in->ds.modrm == 0xd0;
}

/* A VCVTPS2PH whose immediate gives the rounding mode (avx_f16c). */
static bool ph_leaves(const XtdInsn *in)
{
    return in->op == XTD_CVTPS2PH && !(in->d.immediate & 4);
}

/*
 * Whether IN may leave the unit before it executes, to its own RIP, with
 * the state before it: DIV/IDIV off their fast path.
 */
/* A locked instruction that leaves where its operand crosses 16 bytes. */
static bool lock_leaves(const XtdInsn *in)
{
    return (in->ds.prefix & PREFIX_LOCK) &&
           xtd_cross_noted(in->pc, in->pc + 1);
}

/* Whether IN's lowering may leave for TCG to run it (XTD_RIP_TCG). */
static bool may_leave(const XtdInsn *in)
{
    return in->op == XTD_DIV || in->op == XTD_IDIV ||
           in->op == XTD_VPGATHERD || in->op == XTD_VPGATHERQ ||
           in->op == XTD_LDMXCSR || in->op == XTD_STOS || in->op == XTD_WAIT ||
           in->op == XTD_MOVS || in->op == XTD_LODS ||
           in->op == XTD_POPF || ph_leaves(in) ||
           (in->op == XTD_X87 && x87_leaves(in)) ||
           lock_leaves(in);
}

/* The code xtd_may_leave_at decodes. */
typedef struct XtdPeek {
    const uint8_t *bytes;
    vaddr pc;
    size_t size;
} XtdPeek;

static bool peek_load(void *opaque, CPUX86State *env, vaddr pc, int len,
                      uint64_t *val)
{
    const XtdPeek *p = opaque;
    uint64_t v = 0;

    if (pc < p->pc || pc + len > p->pc + p->size) {
        return false;
    }
    for (int i = 0; i < len; i++) {
        v |= (uint64_t)p->bytes[pc - p->pc + i] << (8 * i);
    }
    *val = v;
    return true;
}

static bool peek_insn(CPUX86State *env, uint32_t hflags, const uint8_t *bytes,
                      size_t size, XtdInsn *in)
{
    static const X86FetchOps ops = { .load = peek_load };
    XtdPeek p = { .bytes = bytes, .pc = in->pc, .size = size };

    if (x86_decode_insn(env, in->pc, hflags, &ops, &p, &in->ds, &in->d,
                        &in->len) != X86_DECODE_OK) {
        return false;
    }
    in->op = x86_direct_op(&in->d, &in->ext);
    return true;
}

bool xtd_may_leave_at(CPUX86State *env, uint32_t hflags, vaddr pc,
                      const uint8_t *bytes, size_t size)
{
    XtdInsn in = { .pc = pc };

    return peek_insn(env, hflags, bytes, size, &in) && may_leave(&in);
}

bool xtd_cross_note(CPUX86State *env, uint32_t hflags, vaddr pc,
                    const uint8_t *bytes, size_t size)
{
    XtdInsn in = { .pc = pc };
    unsigned i = 0;

    while (i < cross_n && cross_at[i].pc != pc) {
        i++;
    }
    if (i == cross_n) {
        /* XCHG with memory has the prefix, written or not. */
        if (i == ARRAY_SIZE(cross_at) || dt_off("atomcross") ||
            !peek_insn(env, hflags, bytes, size, &in) ||
            !(in.ds.prefix & PREFIX_LOCK)) {
            return false;
        }
        cross_at[i].pc = pc;
        qatomic_store_release(&cross_n, i + 1);
    }
    /*
     * Threads still in a unit without the check may fault once more each;
     * a fault that goes on has another cause.
     */
    return ++cross_at[i].faults <= 64;
}

/*
 * Whether IN is a REP string instruction (REP and REPNZ alike for STOS and
 * MOVS).
 */
static bool is_rep(const XtdInsn *in)
{
    return (in->op == XTD_STOS || in->op == XTD_MOVS) &&
           (in->ds.prefix & (PREFIX_REPZ | PREFIX_REPNZ));
}

/* The guest registers IN writes other than its destination operand. */
static uint16_t implicit_writes(const XtdInsn *in)
{
    switch (in->op) {
    case XTD_DIV: case XTD_IDIV:
        if (in->d.op[1].ot == MO_8) {
            return 1u << R_EAX;     /* AL the quotient, AH the remainder */
        }
        return 1u << R_EAX | 1u << R_EDX;
    case XTD_MUL: case XTD_IMUL1: case XTD_RDTSC:
        return 1u << R_EAX | 1u << R_EDX;
    case XTD_MULX:
        return 1u << in->ds.vex_v;
    case XTD_INT:
        return 1u << R_EAX;
    case XTD_STOS:
        return 1u << R_EDI | (is_rep(in) ? 1u << R_ECX : 0);
    case XTD_LEAVE:
        return 1u << R_EBP | 1u << R_ESP;
    case XTD_X87:
        return in->d.b == 0xdf && in->ds.modrm == 0xe0 ? 1u << R_EAX : 0;
    case XTD_PCMPESTRI: case XTD_PCMPISTRI:
        return 1u << R_ECX;
    case XTD_LAHF:
        return 1u << R_EAX;
    case XTD_LODS:
        return 1u << R_EAX | 1u << R_ESI;
    case XTD_MOVS:
        return 1u << R_ESI | 1u << R_EDI | (is_rep(in) ? 1u << R_ECX : 0);
    case XTD_CMPXCHG8B:
        return 1u << R_EAX | 1u << R_EDX;
    default:
        return 0;
    }
}

/*
 * Development, measurement only: XTCG_DT_OFF=pfaf leaves PF and AF out of
 * the exports' roots (exits, polls, records), as though nothing outside a
 * unit read them; pfret, pfcall, pfjmpm, pfexit, pfback and pfland out of
 * one kind of root each (returns, direct and indirect calls, indirect
 * jumps, static exits, back edges' polls, return landings).  carry, and
 * cfret ... cfland, do the same for CF, and leave out the CFINV that would
 * put it in the convention there.  Wrong wherever something does read
 * them.
 */
enum { PFR_RET, PFR_CALL, PFR_JMPM, PFR_EXIT, PFR_BACK, PFR_LAND, PFR_N };

static uint8_t pf_root(int k)
{
    static const char *const name[PFR_N] = {
        "ret", "call", "jmpm", "exit", "back", "land",
    };
    static int16_t mask[PFR_N] = { -1, -1, -1, -1, -1, -1 };

    if (mask[k] < 0) {
        const char *l = getenv("XTCG_DT_OFF");
        char pf[16], cf[16];

        snprintf(pf, sizeof(pf), "pf%s", name[k]);
        snprintf(cf, sizeof(cf), "cf%s", name[k]);
        mask[k] = F_ALL;
        if (l && (strstr(l, "pfaf") || strstr(l, pf))) {
            mask[k] &= ~(F_P | F_A);
        }
        if (l && (strstr(l, "carry") || strstr(l, cf))) {
            mask[k] &= ~F_C;
        }
    }
    return mask[k];
}

/* Whether CF is left out of root K (pf_root). */
static bool cf_unrooted(int k)
{
    return !(pf_root(k) & F_C);
}

static bool cf_unrooted_any(void)
{
    for (int k = 0; k < PFR_N; k++) {
        if (cf_unrooted(k)) {
            return true;
        }
    }
    return false;
}

/*
 * The flags IN reads, with OUT live after it.  A shift or rotate by CL
 * reads the flags it writes only to keep them for a count of 0: where they
 * are dead after it, so are those reads.  Development, measurement only:
 * XTCG_DT_OFF=clkeep takes them as read everywhere.
 */
static uint8_t flags_read(const XtdInsn *in, uint8_t out)
{
    return in->fpass && !dt_off("clkeep") ? in->fuse & out : in->fuse;
}

/* Whether IN accesses guest memory, so may fault. */
static bool may_fault(const XtdInsn *in)
{
    switch (in->op) {
    case XTD_LEA:
        return false;
    case XTD_PUSH: case XTD_POP: case XTD_CALL: case XTD_CALLM:
    case XTD_RET: case XTD_STOS: case XTD_LEAVE: case XTD_MOVS:
    case XTD_XLAT: case XTD_LODS: case XTD_PUSHF: case XTD_POPF:
        return true;
    default:
        for (int k = 0; k < 3; k++) {
            if (in->d.op[k].has_ea) {
                return true;
            }
        }
        return false;
    }
}

static void liveness_pass(XtdUnit *u, bool exports)
{
    uint8_t live_in[XTD_MAX_INSNS];
    uint8_t root = exports ? F_ALL : 0;
    uint8_t r[PFR_N];
    bool changed = true;
    int rounds = 0;

    for (int k = 0; k < PFR_N; k++) {
        r[k] = root & pf_root(k);
    }
    memset(live_in, root, sizeof(live_in));
    while (changed && rounds++ < 4) {
        changed = false;
        for (int i = u->n - 1; i >= 0; i--) {
            XtdInsn *in = &u->insn[i];
            uint8_t out = 0, li;

            if (in->op == XTD_CALL || in->op == XTD_CALLM) {
                out |= r[PFR_CALL];     /* leaves the unit */
            } else if (in->op == XTD_RET) {
                out |= r[PFR_RET];
            } else if (in->op == XTD_JMPM) {
                out |= r[PFR_JMPM];
            } else if (in->ft != -2) {
                out |= in->ft >= 0 ? live_in[in->ft] : r[PFR_EXIT];
            }
            if (in->op == XTD_JCC || in->op == XTD_JMP) {
                if (in->target < 0) {
                    out |= r[PFR_EXIT];
                } else if (in->target <= i) {
                    /* A back edge: its own poll, then the target. */
                    out |= r[PFR_BACK] | live_in[in->target];
                } else {
                    out |= live_in[in->target];
                }
            }
            if (exports) {
                in->flive = out;
            } else {
                in->freal = out;
            }
            li = (out & ~in->fdef) | flags_read(in, out);
            if (in->landing) {
                li |= r[PFR_LAND];      /* an entry */
            }
            if ((may_leave(in) && in->op != XTD_POPF) ||
                (u->x87d && (in->join || in->op == XTD_X87))) {
                /*
                 * Its exit may leave before it.  POPF, run again there,
                 * needs none of the flags it replaces.
                 */
                li |= root;
            }
            if (xtd_build_fault_flags && may_fault(in)) {
                li |= root;     /* its record recovers every flag */
            }
            if (li != live_in[i]) {
                live_in[i] = li;
                changed = true;
            }
        }
    }
    for (int i = 0; exports && i < u->n; i++) {
        u->insn[i].lin = changed ? F_ALL : live_in[i];
    }
    if (changed) {
        /* Not converged: no deletion in this unit. */
        for (int i = 0; i < u->n; i++) {
            u->insn[i].flive = u->insn[i].freal = F_ALL;
        }
    }
}

static void liveness(XtdUnit *u)
{
    liveness_pass(u, true);
    liveness_pass(u, false);
}

static bool is_vec(const XtdInsn *in)
{
    return in->op >= XTD_VEC_FIRST;
}

/* An XMM register operand's number, or -1. */
static int xreg(const X86DecodedOp *o)
{
    return o->unit == X86_OP_SSE && !o->has_ea ? o->n : -1;
}

static uint16_t xbit(int n)
{
    return n >= 0 ? 1u << n : 0;
}

/* Whether register operand O of IN is a high byte (AH, CH, DH, BH). */
static bool hbyte(const XtdInsn *in, const X86DecodedOp *o)
{
    return o->unit == X86_OP_INT && !o->has_ea && o->ot == MO_8 &&
           o->n >= 4 && o->n < 8 &&
           !(in->ds.prefix & (PREFIX_REX | PREFIX_REX2));
}

/* The guest register register operand O of IN is part of. */
static int gnum(const XtdInsn *in, const X86DecodedOp *o)
{
    return hbyte(in, o) ? o->n - 4 : o->n;
}

/* Whether IN accesses guest memory (a record) or leaves the unit. */
static bool vroot(const XtdInsn *in)
{
    if (in->op == XTD_LEA || in->op == XTD_NOP) {
        return false;
    }
    for (int k = 0; k < 3; k++) {
        if (in->d.op[k].has_ea) {
            return true;
        }
    }
    switch (in->op) {
    case XTD_PUSH: case XTD_POP: case XTD_CALL: case XTD_CALLM:
    case XTD_RET: case XTD_JMPM: case XTD_DIV: case XTD_IDIV:
    case XTD_STOS: case XTD_LEAVE: case XTD_WAIT: case XTD_MOVS:
    case XTD_XLAT: case XTD_LODS: case XTD_PUSHF: case XTD_POPF:
        return true;
    case XTD_X87:       /* its helpers' calls */
        return true;
    default:
        return may_leave(in);
    }
}

/* An SSE floating point instruction's scalar size in bytes (0: packed). */
static int fp_scalar(const XtdInsn *in)
{
    return in->ds.prefix & PREFIX_REPZ ? 4 : in->ds.prefix & PREFIX_REPNZ ? 8
                                                                        : 0;
}

/* Operand O's MMX register as an XtdYh entry's number, or -1. */
static int mreg(const X86DecodedOp *o)
{
    return o->unit == X86_OP_MMX && !o->has_ea ? XTD_MM0 + (o->n & 7) : -1;
}

/* Whether IN is an MMX instruction (EMMS, MOVQ2DQ and MOVDQ2Q included). */
static bool is_mm(const XtdInsn *in)
{
    if (!is_vec(in)) {
        return false;
    }
    for (int k = 0; k < 3; k++) {
        if (in->d.op[k].unit == X86_OP_MMX) {
            return true;
        }
    }
    return in->op == XTD_EMMS;
}

/*
 * The MMX registers IN reads and writes, as XtdYh entries' bits.  An x87
 * instruction and EMMS count as writing all of them: no value is worth
 * holding across either.
 */
static void mmx_uses(const XtdInsn *in, uint32_t *use, uint32_t *def)
{
    *use = *def = 0;
    if (in->op == XTD_X87 || in->op == XTD_EMMS) {
        *def = 0xffu << XTD_MM0;
    } else if (is_mm(in)) {
        for (int k = 0; k < 3; k++) {
            int r = mreg(&in->d.op[k]);

            if (r >= 0) {
                *(k ? use : def) |= 1u << r;
            }
        }
    }
}

/* IN's XMM operands: read fully, written, read for SHA1NEXTE's E only. */
static void vec_uses(const XtdInsn *in, uint16_t *use, uint16_t *def,
                     uint16_t *usee)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]);

    *use = *def = *usee = 0;
    if (in->ds.prefix & PREFIX_VEX) {
        /*
         * Three operands: operand 0 written, 1 and 2 read (an FMA's and a
         * dot product's 0 too).
         */
        *def = in->op != XTD_VZEROUPPER ? xbit(d) : in->ds.vex_l ? 0xffff : 0;
        *use = xbit(xreg(&o[1])) | xbit(xreg(&o[2]));
        if (in->op == XTD_VPGATHERD || in->op == XTD_VPGATHERQ) {
            /* The mask (operand 1) is cleared; the index is VSIB's. */
            *def |= xbit(xreg(&o[1]));
            *use |= xbit(in->d.mem.index);
            return;
        }
        if ((in->op >= XTD_FMA_FIRST && in->op <= XTD_FMA_LAST) ||
            in->op == XTD_PDPBUSD || in->op == XTD_PDPBUSDS) {
            *use |= xbit(d);
        }
        if (in->op >= XTD_BLENDVPS && in->op <= XTD_PBLENDVB) {
            *use |= xbit((in->d.immediate & 0xff) >> 4);
        }
        return;
    }
    switch (in->op) {
    case XTD_MOVDQ:
        *def = xbit(d);
        *use = xbit(xreg(&o[2]));
        break;
    case XTD_PSHUFD: case XTD_PSLLDQ:
        *def = xbit(d);
        *use = xbit(xreg(&o[1]));
        break;
    case XTD_MOVD_TO:
        *def = xbit(d);
        break;
    case XTD_PXOR:
        *def = xbit(d);
        if (xreg(&o[2]) != d) {
            *use = xbit(d) | xbit(xreg(&o[2]));
        }
        break;
    case XTD_PSHUFB: case XTD_PADDD: case XTD_SHA1MSG1: case XTD_SHA1MSG2:
    case XTD_INSERTPS: case XTD_SHA256MSG1: case XTD_SHA256MSG2:
        *def = xbit(d);
        *use = xbit(d) | xbit(xreg(&o[2]));
        break;
    case XTD_SHA256RNDS2:
        *def = xbit(d);
        *use = xbit(d) | xbit(xreg(&o[2])) | xbit(0);
        break;
    case XTD_EXTRACTPS:
        *use = xbit(xreg(&o[1]));
        break;
    case XTD_PTEST: case XTD_PCMPESTRI: case XTD_PCMPISTRI:
        *use = xbit(xreg(&o[1])) | xbit(xreg(&o[2]));
        break;
    case XTD_ROUND:
        /* The scalar forms keep d's other elements. */
        *def = xbit(d);
        *use = in->d.b & 2 ? xbit(d) | xbit(xreg(&o[2])) : xbit(xreg(&o[1]));
        break;
    case XTD_SHA1RNDS4:
        *def = xbit(d);
        *use = xbit(d) | xbit(xreg(&o[1]));
        break;
    case XTD_SHA1NEXTE:
        *def = xbit(d);
        *usee = xbit(d);
        *use = xbit(xreg(&o[2]));
        break;
    case XTD_PUNPCKLBW ... XTD_SHUF:
        *def = xbit(d);
        *use = xbit(d) | xbit(xreg(&o[2]));
        break;
    case XTD_PSHUFLW: case XTD_PSHUFHW:
        *def = xbit(d);
        *use = xbit(xreg(&o[1]));
        break;
    case XTD_MOVQ: case XTD_MOVQ_DQ:
        *def = xbit(d);
        *use = xbit(xreg(&o[2]));
        break;
    case XTD_MOVD_FROM: case XTD_PMOVMSKB: case XTD_MOVMSK:
        *use = xbit(xreg(&o[2]));
        break;
    case XTD_PEXTRW: case XTD_PEXTR:
        *use = xbit(xreg(&o[1]));
        break;
    case XTD_PSRLW_I ... XTD_PSRLDQ:
        *def = xbit(d);
        *use = xbit(xreg(&o[1]));
        break;
    case XTD_PMULLW ... XTD_MPSADBW:
        *def = xbit(d);
        *use = xbit(xreg(&o[1])) | xbit(xreg(&o[2])) |
               (in->op >= XTD_BLENDVPS ? xbit(0) : 0);
        break;
    case XTD_PMOVSXBW ... XTD_PMOVZXDQ:
    case XTD_MOVSLDUP ... XTD_MOVDDUP:
        *def = xbit(d);
        *use = xbit(xreg(&o[2]));
        break;
    case XTD_PINSRW ... XTD_PINSR:
        *def = xbit(d);
        *use = xbit(xreg(&o[1]));
        break;
    case XTD_RSQRT: case XTD_RCP:
        *def = xbit(d);
        *use = xbit(xreg(&o[2])) | (fp_scalar(in) ? xbit(d) : 0);
        break;
    case XTD_CVTDQ2PS ... XTD_CVTPS2PD: case XTD_CVTPD2PS:
    case XTD_CVTPH2PS:
        *def = xbit(d);
        *use = xbit(xreg(&o[2]));
        break;
    case XTD_CVTPS2PH:
        *def = xbit(d);
        *use = xbit(xreg(&o[1]));
        break;
    case XTD_MOVSS_LD: case XTD_MOVSD_LD:
        *def = xbit(d);
        break;
    case XTD_MOVSS_ST: case XTD_MOVLP_ST: case XTD_MOVHP_ST:
    case XTD_CVTTSX2SI: case XTD_CVTSX2SI:
        *use = xbit(xreg(&o[2]));
        break;
    case XTD_UCOMI: case XTD_COMI:
        *use = xbit(xreg(&o[1])) | xbit(xreg(&o[2]));
        break;
    case XTD_FSQRT:
        *def = xbit(d);
        *use = xbit(xreg(&o[2])) | (fp_scalar(in) ? xbit(d) : 0);
        break;
    case XTD_MOVSS_RR ... XTD_MOVHLPS:
    case XTD_FADD ... XTD_FMAX: case XTD_FCMP: case XTD_DPPS: case XTD_HADDP:
    case XTD_HSUBP: case XTD_ADDSUBP:
    case XTD_CVTSI2SX: case XTD_CVTSS2SD: case XTD_CVTSD2SS:
        /* d's other elements are kept (packed: d an operand). */
        *def = xbit(d);
        *use = xbit(d) | xbit(xreg(&o[2]));
        break;
    default:
        break;
    }
    *usee &= ~*use;
}

/*
 * XMM liveness, backward: every XMM is live into a guest access (its
 * record describes them all) and out of a join, an exit, a call or a
 * poll; a SHA1NEXTE's destination is read only for E.  Joins and
 * non-adjacent fall-throughs end blocks, so one pass suffices.
 */
static void vliveness(XtdUnit *u)
{
    uint16_t fin = 0xffff, ein = 0;

    for (int i = u->n - 1; i >= 0; i--) {
        XtdInsn *in = &u->insn[i];
        uint16_t fo = 0, eo = 0, use, def, usee;
        bool leaves = in->op == XTD_CALL || in->op == XTD_CALLM ||
                      in->op == XTD_RET || in->op == XTD_JMPM;

        if (leaves || in->ft == -1 ||
            ((in->op == XTD_JCC || in->op == XTD_JMP) && in->target <= i)) {
            fo = 0xffff;
        }
        if (in->target > i) {
            fo = 0xffff;            /* into a join */
        }
        if (in->ft >= 0) {
            if (in->ft != i + 1 || u->insn[in->ft].join) {
                fo = 0xffff;
            } else {
                fo |= fin;
                eo |= ein;
            }
        }
        eo &= ~fo;
        in->vfull_out = fo;
        in->ve_out = eo;
        vec_uses(in, &use, &def, &usee);
        if (vroot(in)) {
            fin = 0xffff;
            ein = 0;
        } else {
            fin = (fo & ~def) | use;
            ein = ((eo & ~def) | usee) & ~fin;
        }
    }
}

/*
 * Each instruction's vpref: per XMM, the form its value's next reader in
 * the block wants (SHA-1's operands VF_R, a store VF_X), through moves and
 * lane-wise operations, or -1.
 */
static void vprefs(XtdUnit *u)
{
    int8_t cur[16];

    memset(cur, -1, sizeof(cur));
    for (int i = u->n - 1; i >= 0; i--) {
        XtdInsn *in = &u->insn[i];
        const X86DecodedOp *o = in->d.op;
        int d = xreg(&o[0]), s, w;

        if (i + 1 >= u->n || u->insn[i + 1].join || in->ft != i + 1) {
            memset(cur, -1, sizeof(cur));
        }
        memcpy(in->vpref, cur, sizeof(cur));
        if (!is_vec(in)) {
            continue;
        }
        switch (in->ds.prefix & PREFIX_VEX ? XTD_MOVQ : in->op) {
        case XTD_MOVDQ:
            s = xreg(&o[2]);
            if (d >= 0 && s >= 0) {
                w = cur[d];
                cur[d] = -1;
                if (cur[s] < 0) {
                    cur[s] = w;
                }
            } else if (d >= 0) {
                cur[d] = -1;
            } else if (s >= 0) {
                cur[s] = VF_X;
            }
            break;
        case XTD_PSHUFD:
            s = xreg(&o[1]);
            w = cur[d];
            cur[d] = -1;
            if (s >= 0 && w >= 0 && cur[s] < 0 &&
                (in->d.immediate & 0xff) == 0x1b) {
                cur[s] = w ^ 1;
            }
            break;
        case XTD_PSHUFB: case XTD_PSLLDQ: case XTD_MOVD_TO:
            if (d >= 0) {
                cur[d] = -1;
            }
            break;
        case XTD_PADDD: case XTD_PXOR:
            s = xreg(&o[2]);
            if (d < 0) {
                break;
            }
            w = cur[d];
            if (s == d) {
                cur[d] = in->op == XTD_PXOR ? -1 : w;
            } else if (s >= 0 && w >= 0) {
                cur[s] = w;
            }
            break;
        case XTD_SHA1RNDS4:
            if (d >= 0) {
                cur[d] = VF_R;
            }
            if (xreg(&o[1]) >= 0) {
                cur[xreg(&o[1])] = VF_R;
            }
            break;
        case XTD_SHA256RNDS2 ... XTD_SHA256MSG2:
        case XTD_MOVQ ... XTD_FMA_LAST:
            /* In x86 order: what they read is wanted so. */
            if (d >= 0) {
                uint16_t use, def, usee;

                vec_uses(in, &use, &def, &usee);
                cur[d] = use & xbit(d) ? VF_X : -1;
            }
            for (int k = 1; k <= 2; k++) {
                if (xreg(&o[k]) >= 0 && xreg(&o[k]) != d) {
                    cur[xreg(&o[k])] = VF_X;
                }
            }
            break;
        case XTD_SHA1NEXTE: case XTD_SHA1MSG1: case XTD_SHA1MSG2:
            if (d >= 0) {
                cur[d] = VF_R;
            }
            if (xreg(&o[2]) >= 0) {
                cur[xreg(&o[2])] = VF_R;
            }
            break;
        default:
            break;
        }
    }
}

/* A guest register's host register, or -1 (a high byte register). */
static int greg(XtdUnit *u, const XtdInsn *in, int n, MemOp ot)
{
    if (ot == MO_8 && n >= 4 && n < 8 &&
        !(in->ds.prefix & (PREFIX_REX | PREFIX_REX2))) {
        return -1;
    }
    return xtd_gpr[n];
}

static void movi_field(XtdUnit *u, const XtdInsn *in, bool imm, int t,
                       uint32_t v);
static bool a64_cond(XtdUnit *u, int cc, int *out);
static bool fcmp_branch(XtdUnit *u, int i, bool ordered);

/*
 * A decline: the lowering doesn't take this form.  The first (innermost)
 * one's source line is kept, for the corpus tool's histogram.
 */
#define NO(u) xtd_no(u, __LINE__)

static bool xtd_no(XtdUnit *u, int line)
{
    if (!u->no_line) {
        u->no_line = line;
    }
    return false;
}

static bool sf_of(MemOp ot)
{
    return ot == MO_64;
}

/*
 * Whether OFF fits a plain LDR/STR of 1 << SCALE bytes: LDUR/STUR's imm9,
 * or LDR/STR's unsigned offset scaled by the size.
 */
static bool plain_off(int scale, target_long off)
{
    return (off >= -256 && off <= 255) ||
           (scale >= 0 && off >= 0 && !(off & ((1 << scale) - 1)) &&
            (off >> scale) < 4096);
}

/* A plain guest load or store of SIZE (log2) at RN + OFF (plain_off's). */
static uint32_t ldst(int size, bool load, int rt, int rn, int off)
{
    return off >= -256 && off <= 255 ? a64_ldur(size, load, rt, rn, off)
                                     : a64_ldst_u(size, load, rt, rn, off);
}

/* The same of a vector register: SIZE 2 S, 3 D, 4 Q. */
static uint32_t vldst(int size, bool load, int vt, int rn, int off)
{
    return off >= -256 && off <= 255 ? a64_vldur(size, load, vt, rn, off)
                                     : a64_vldst_u(size, load, vt, rn, off);
}

/*
 * The address of a memory operand into a register plus an imm9 offset:
 * returns the base register and sets *OFF, emitting at most a few
 * instructions into XTD_T0 (a RIP-relative address into XTD_K, which the
 * caller doesn't write before the access).  false: not lowered (32-bit
 * addressing, a segment other than FS/GS 0).
 *
 * SCALE >= 0: the caller emits the access by ldst() or vldst(), of
 * 1 << SCALE bytes, when it is plain (PLAIN, or not *ORDERED); then the
 * offset is anything plain_off() takes.
 */
/* The FS base in 32-bit code, loaded at every activation. */
#define XTD_FS 19

/*
 * T0, just written from M (and the FS base if FS) with DISP for M's
 * displacement, as the address cache's; the word is the cache's own
 * (address_check skips it).
 */
static void a_own(XtdUnit *u, const AddressParts *m, int64_t disp, bool fs)
{
    u->a_valid = true;
    u->a_base = m->base;
    u->a_index = m->index;
    u->a_scale = m->scale;
    u->a_reg = XTD_T0;
    u->a_dst = -1;
    u->a_disp = disp;
    u->a_mv = false;
    u->a_fs = fs;
    if (u->a_nown < ARRAY_SIZE(u->a_own)) {
        u->a_own[u->a_nown++] = u->nc - 1;
    } else {
        u->a_valid = false;
    }
}

/* DISP as the immediate of one ADD or SUB. */
static bool add_imm(int64_t disp, bool *sub, int *imm, bool *shift)
{
    uint64_t v = disp < 0 ? -disp : disp;

    *sub = disp < 0;
    *shift = v >= 4096;
    *imm = *shift ? v >> 12 : v;
    return v < 4096 || (!(v & 4095) && v < 4096 * 4096);
}

/* IN's displacement in the constant register, as 32 bits. */
static void disp_const(XtdUnit *u, const XtdInsn *in)
{
    uint32_t v = in->d.mem.disp;

    if (u->k_valid && u->k_val == v && u->k_mv == !!in->disp_mv) {
        return;
    }
    if (in->disp_mv) {
        movi_field(u, in, false, XTD_K, v);
    } else {
        movi(u, XTD_K, v);
    }
    u->k_valid = true;
    u->k_mv = in->disp_mv;
    u->k_val = v;
}

/*
 * V, a zero-extended 32-bit value (IN's base, scaled index and FS base),
 * plus DISP: folded into the access if FOLD and the access takes it as
 * an offset, an X-form ADD if FOLD (exact as the fold is), else W form.
 */
static bool address32_disp(XtdUnit *u, int v, int64_t disp, bool fold,
                           int *base_out, int *off_out, bool *ordered,
                           int scale, bool plain, const XtdInsn *in,
                           bool fs)
{
    *base_out = v;
    *off_out = 0;
    if (disp == 0) {
        return true;
    }
    if (fold && plain_off((plain || !*ordered) ? scale : -1, disp)) {
        *off_out = disp;
        return true;
    }
    *base_out = XTD_T0;
    if (disp > -4096 && disp < 4096) {
        emit(u, a64_addsub_i(disp < 0 ? 2 : 0, fold, XTD_T0, v,
                             disp < 0 ? -disp : disp, false));
    } else {
        disp_const(u, in);
        emit(u, a64_addsub_r(0, fold, XTD_T0, v, XTD_K, A64_LSL, 0));
    }
    a_own(u, &in->d.mem, disp, fs);
    u->a_mv = in->disp_mv;
    return true;
}

/* Whether 32-bit code keeps addresses in the registers of R13-R15. */
static bool sums_on(const XtdUnit *u)
{
    return u->c32 && !dt_off("sums");
}

static void sums_drop(XtdUnit *u)
{
    for (int k = 0; k < XTD_NSUM; k++) {
        u->sum[k].valid = false;
    }
    u->sum_at = u->nc;
}

static bool word_writes(uint32_t x, int r);

/*
 * A kept address ends where the code since has written its register, or one
 * of those it was formed from.
 */
static void sums_check(XtdUnit *u)
{
    for (int k = 0; k < XTD_NSUM; k++) {
        XtdSum *s = &u->sum[k];

        for (int w = MAX(u->sum_at, s->from); w < u->nc && s->valid; w++) {
            uint32_t x = u->code[w];

            s->valid = !(word_writes(x, s->reg) ||
                         (s->base >= 0 && word_writes(x, xtd_gpr[s->base])) ||
                         (s->index >= 0 &&
                          word_writes(x, xtd_gpr[s->index])));
        }
    }
    u->sum_at = u->nc;
}

/* The kept addresses that survive an instruction that writes WR. */
static void sums_after(XtdUnit *u, uint16_t wr)
{
    for (int k = 0; k < XTD_NSUM; k++) {
        XtdSum *s = &u->sum[k];

        if ((s->base >= 0 && (wr >> s->base & 1)) ||
            (s->index >= 0 && (wr >> s->index & 1))) {
            s->valid = false;
        }
    }
    sums_check(u);
}

/*
 * The displacement A less B, modulo 2^32: the same wherever an image that
 * both move with is.
 */
static int64_t disp_less(int64_t a, int64_t b)
{
    return (int32_t)((uint32_t)a - (uint32_t)b);
}

static bool sum_same(const AddressParts *a, const AddressParts *b)
{
    return a->base == b->base && a->index == b->index &&
           (a->index < 0 || a->scale == b->scale);
}

static uint16_t guest_writes(const XtdInsn *in);

/* Whether IN accesses memory at its EA. */
static bool insn_mem(const XtdInsn *in)
{
    if (in->op == XTD_LEA || in->op == XTD_NOP) {
        return false;
    }
    if (in->op == XTD_X87) {
        return in->ds.modrm < 0xc0;
    }
    for (int i = 0; i < ARRAY_SIZE(in->d.op); i++) {
        if (in->d.op[i].has_ea) {
            return true;
        }
    }
    return false;
}

/*
 * The instruction whose displacement IN's address had best be formed with:
 * the lowest of IN's and those of the accesses that follow it with the same
 * registers, IN's being within reach (plain_off's, at SCALE) above it.
 */
static const XtdInsn *sum_lowest(XtdUnit *u, const XtdInsn *in, int scale)
{
    const AddressParts *m = &in->d.mem;
    int i = in - u->insn;
    uint16_t regs = (m->base >= 0 ? 1u << m->base : 0) |
                    (m->index >= 0 ? 1u << m->index : 0);
    const XtdInsn *best = in;
    int64_t reach = 0;

    for (int j = i + 1; j < u->n && j < i + 32; j++) {
        const XtdInsn *x = &u->insn[j], *last = x - 1;
        int64_t off = disp_less(m->disp, x->d.mem.disp);

        if (x->join || last->ft != j || (guest_writes(last) & regs)) {
            break;
        }
        if (insn_mem(x) && x->ds.aflag == MO_32 &&
            x->ds.override != R_GS &&
            (x->ds.override == R_FS) == (in->ds.override == R_FS) &&
            !!x->disp_mv == !!in->disp_mv && sum_same(m, &x->d.mem) &&
            off > reach && off < 65536 - 64 && plain_off(scale, off)) {
            best = x;
            reach = off;
        }
    }
    return best;
}

/*
 * address32 of a base or an index, its sum formed in a register that keeps
 * it for the accesses after it.  FOLD: this displacement may be left to the
 * access.  An offset the access adds to a kept address V, wrapped to 32
 * bits, is never negative and below the 64 KiB - 64 the band above 4 GiB
 * allows, so it is as exact as FOLD's.
 */
static bool address32_kept(XtdUnit *u, const XtdInsn *in, bool fs, bool fold,
                           int scale, int *base_out, int *off_out)
{
    const AddressParts *m = &in->d.mem;
    int64_t disp = (int32_t)m->disp, d;
    bool mv = in->disp_mv, sub, shift;
    int nsum = u->xext ? 1 : XTD_NSUM, v = -1, imm;
    const XtdInsn *low;
    XtdSum *s, *kin = NULL;

    sums_check(u);
    *off_out = 0;
    if (m->index < 0 && !fs &&
        (disp == 0 || (fold && plain_off(scale, disp)))) {
        *base_out = xtd_gpr[m->base];
        *off_out = disp;
        return true;
    }
    for (int k = 0; k < nsum; k++) {
        int64_t off;

        s = &u->sum[k];
        if (!s->valid || s->base != m->base || s->index != m->index ||
            (m->index >= 0 && s->scale != m->scale) || s->fs != fs ||
            s->mv != mv) {
            continue;
        }
        off = disp_less(disp, s->disp);
        if (off == 0 ||
            (xtd_build_policy == XTD_POL_GUARD && off > 0 &&
             off < 65536 - 64 && plain_off(scale, off))) {
            s->used = ++u->sum_tick;
            *base_out = s->reg;
            *off_out = off;
            return true;
        }
    }
    if (fold && plain_off(scale, disp)) {
        low = in;
        d = 0;
        mv = false;
    } else {
        low = xtd_build_policy == XTD_POL_GUARD ? sum_lowest(u, in, scale)
                                                : in;
        d = (int32_t)low->d.mem.disp;
    }
    s = &u->sum[0];
    for (int k = 0; k < nsum; k++) {
        XtdSum *o = &u->sum[k];

        if (o->valid && o->base == m->base && o->index == m->index &&
            (m->index < 0 || o->scale == m->scale) && o->fs == fs &&
            o->mv == mv && add_imm(disp_less(d, o->disp), &sub, &imm, &shift)) {
            kin = o;
        }
        if (s->valid && (!o->valid || o->used < s->used)) {
            s = o;
        }
    }
    s->reg = xtd_gpr[15 - (s - u->sum)];
    if (kin) {
        add_imm(disp_less(d, kin->disp), &sub, &imm, &shift);
        emit(u, a64_addsub_i(sub ? 2 : 0, false, s->reg, kin->reg, imm,
                             shift));
        goto formed;
    }
    if (m->index >= 0 && !fs && u->l_valid && u->l_base == m->base &&
        u->l_index == m->index && u->l_scale == m->scale) {
        v = u->l_reg;       /* a LEA's result */
    } else if (m->index >= 0 && m->base >= 0) {
        v = s->reg;
        emit(u, a64_addsub_r(0, false, v, xtd_gpr[m->base],
                             xtd_gpr[m->index], A64_LSL, m->scale));
    } else if (m->index >= 0 && m->scale == 0) {
        v = xtd_gpr[m->index];
    } else if (m->index >= 0 &&
               (fs || (!mv && add_imm(d, &sub, &imm, &shift)))) {
        v = s->reg;
        emit(u, a64_lsl_i(false, v, xtd_gpr[m->index], m->scale));
    } else if (m->base >= 0) {
        v = xtd_gpr[m->base];
    }
    if (fs) {
        emit(u, a64_addsub_r(0, false, s->reg, v, XTD_FS, A64_LSL, 0));
        v = s->reg;
    }
    if (d == 0 && v >= 0 && v != s->reg) {
        /* A register holds it already. */
        *base_out = v;
        *off_out = disp;
        return true;
    }
    if (d == 0 && v == s->reg) {
        /* no displacement to add */
    } else if (!mv && v >= 0 && add_imm(d, &sub, &imm, &shift)) {
        emit(u, a64_addsub_i(sub ? 2 : 0, false, s->reg, v, imm, shift));
    } else {
        disp_const(u, low);
        if (v < 0) {
            emit(u, a64_addsub_r(0, false, s->reg, XTD_K, xtd_gpr[m->index],
                                 A64_LSL, m->scale));
        } else {
            emit(u, a64_addsub_r(0, false, s->reg, v, XTD_K, A64_LSL, 0));
        }
    }
formed:
    s->valid = true;
    s->base = m->base;
    s->index = m->index;
    s->scale = m->scale;
    s->fs = fs;
    s->mv = mv;
    s->disp = d;
    s->from = u->nc;
    s->used = ++u->sum_tick;
    *base_out = s->reg;
    *off_out = disp_less(disp, d);
    return true;
}

/*
 * address_s in 32-bit code: the sum of the base, the scaled index and the
 * FS base in W form, so that it wraps as x86's does; the displacement
 * folded into the access where xtd_build_policy allows, else added in W
 * form too.  An absolute address is its zero-extended constant, which
 * the constant register's offsets reach exactly.  Segments other than FS
 * are flat; GS declines.
 */
static bool address32(XtdUnit *u, const XtdInsn *in, int *base_out,
                      int *off_out, bool *ordered, int scale, bool plain)
{
    const AddressParts *m = &in->d.mem;
    int64_t disp = (int32_t)m->disp;    /* widened: no overflow below */
    bool fs = in->ds.override == R_FS && in->op != XTD_LEA, fold;
    int v = -1;

    if (in->ds.aflag != MO_32 ||
        (in->ds.override == R_GS && in->op != XTD_LEA)) {
        return NO(u);
    }
    *ordered = !(m->base == R_ESP && m->index < 0);
    if (dt_off("scaled")) {
        scale = -1;
    }
    switch (xtd_build_policy) {
    case XTD_POL_ESP:
        fold = m->base == R_ESP && m->index < 0 && !fs;
        break;
    case XTD_POL_GUARD:
        fold = true;
        break;
    default:
        fold = false;
        break;
    }
    fold = fold && disp >= 0 && disp < 65536 - 64;
    if (in->op != XTD_LEA && (m->base >= 0 || m->index >= 0) && sums_on(u)) {
        return address32_kept(u, in, fs, fold,
                              (plain || !*ordered) ? scale : -1, base_out,
                              off_out);
    }
    if (u->a_valid && u->a_base == m->base && u->a_index == m->index &&
        u->a_scale == m->scale && u->a_fs == fs &&
        (m->base >= 0 || m->index >= 0)) {
        /* Computed by an earlier access: all of it, or all but DISP. */
        if (u->a_disp == disp && u->a_mv == !!in->disp_mv) {
            *base_out = XTD_T0;
            *off_out = 0;
            return true;
        }
        if (u->a_disp == 0) {
            return address32_disp(u, XTD_T0, disp, fold, base_out, off_out,
                                  ordered, scale, plain, in, fs);
        }
    }
    if (m->index >= 0 && !fs && u->l_valid &&
               u->l_base == m->base && u->l_index == m->index &&
               u->l_scale == m->scale) {
        v = u->l_reg;       /* a LEA's result */
    } else if (m->index >= 0) {
        int idx = xtd_gpr[m->index];

        u->a_valid = false;
        if (m->base < 0) {
            emit(u, a64_lsl_i(false, XTD_T0, idx, m->scale));
        } else {
            emit(u, a64_addsub_r(0, false, XTD_T0, xtd_gpr[m->base], idx,
                                 A64_LSL, m->scale));
        }
        v = XTD_T0;
        a_own(u, m, 0, false);
    } else if (m->base >= 0) {
        v = xtd_gpr[m->base];
    }
    if (fs) {
        if (v < 0) {
            v = XTD_FS;
        } else {
            emit(u, a64_addsub_r(0, false, XTD_T0, v, XTD_FS, A64_LSL, 0));
            v = XTD_T0;
            a_own(u, m, 0, true);
        }
    }
    if (v < 0) {
        uint64_t a = (uint32_t)disp;
        int k;

        *ordered = true;
        if (u->k_valid && u->k_mv == !!in->disp_mv &&
            plain_off(plain ? scale : -1, a - u->k_val)) {
            *base_out = XTD_K;
            *off_out = a - u->k_val;
            return true;
        }
        k = add_lit_mv(u, a, in->disp_mv);
        add_fix(u, 3, -1, -1, k);
        emit(u, a64_ldr_lit(XTD_K, 0));
        u->k_valid = true;
        u->k_mv = in->disp_mv;
        u->k_val = a;
        *base_out = XTD_K;
        *off_out = 0;
        return true;
    }
    return address32_disp(u, v, disp, fold, base_out, off_out, ordered,
                          scale, plain, in, fs);
}

/*
 * T0 = BASE + DISP but for *OFF, which the access takes as its offset
 * (plain_off's, at SCALE).  Through the constant register where neither one
 * immediate nor two would do.
 */
static void add_disp(XtdUnit *u, int base, target_long disp, int scale,
                     target_long *off)
{
    *off = 0;
    if (disp > -4096 && disp < 4096) {
        emit(u, a64_addsub_i(disp < 0 ? 2 : 0, true, XTD_T0, base,
                             disp < 0 ? -disp : disp, false));
        return;
    }
    if (!dt_off("adisp")) {
        for (int up = 0; up <= 4096; up += 4096) {
            target_long hi = (disp & ~(target_long)4095) + up;
            target_long n = (hi < 0 ? -hi : hi) >> 12;

            if (n < 4096 && plain_off(scale, disp - hi)) {
                *off = disp - hi;
                emit(u, a64_addsub_i(hi < 0 ? 2 : 0, true, XTD_T0, base, n,
                                     true));
                return;
            }
        }
    }
    if (!u->k_valid || u->k_val != (uint64_t)disp ||
        (u->k_mv && xtd_build_reloc)) {
        movi(u, XTD_K, disp);
        u->k_valid = true;
        u->k_mv = false;
        u->k_val = disp;
    }
    emit(u, a64_addsub_r(0, true, XTD_T0, base, XTD_K, A64_LSL, 0));
}

static void address_check(XtdUnit *u);

static bool address_s(XtdUnit *u, const XtdInsn *in, int *base_out,
                      int *off_out, bool *ordered, int scale, bool plain)
{
    const AddressParts *m = &in->d.mem;
    target_long disp = m->disp;
    bool cache = in->ds.override < 0, hit;
    int base;

    address_check(u);
    if (u->c32) {
        return address32(u, in, base_out, off_out, ordered, scale, plain);
    }

    /*
     * 32-bit addressing: a LEA's alone, which truncates the address.  GS is
     * the TEB, in x18; FS, whose base WRFSBASE sets and hardly any code
     * uses, is TCG's.
     */
    if ((in->ds.aflag != MO_64 && in->op != XTD_LEA) ||
        (in->ds.override >= 0 && in->ds.override != R_GS)) {
        return NO(u);
    }
    *ordered = !(m->base == R_ESP && m->index < 0);
    if (dt_off("scaled")) {
        scale = -1;
    }
    if (m->base == -2) {
        /*
         * RIP-relative: a constant (the decoder has added the RIP), from
         * the pool into x14, the constant register, where a later access
         * whose address is in reach of its offset finds it.  Not with GS,
         * whose base this path doesn't add.
         */
        int k;

        if (in->ds.override == R_GS) {
            return NO(u);
        }
        *ordered = true;
        if (dt_off("ripk")) {
            k = add_rip_lit(u, disp);
            u->a_valid = false;
            add_fix(u, 3, -1, -1, k);
            emit(u, a64_ldr_lit(XTD_T0, 0));
            *base_out = XTD_T0;
            *off_out = 0;
            return true;
        }
        if (u->k_valid && (u->k_mv || !xtd_build_reloc) &&
            plain_off(plain ? scale : -1, disp - (target_long)u->k_val)) {
            *base_out = XTD_K;
            *off_out = disp - (target_long)u->k_val;
            return true;
        }
        k = add_rip_lit(u, disp);
        add_fix(u, 3, -1, -1, k);
        emit(u, a64_ldr_lit(XTD_K, 0));
        u->k_valid = true;
        u->k_mv = true;
        u->k_val = disp;
        *base_out = XTD_K;
        *off_out = 0;
        return true;
    }
    base = m->base >= 0 ? xtd_gpr[m->base] : -1;
    hit = u->a_valid && u->a_base == m->base && u->a_index == m->index &&
          (m->index < 0 || u->a_scale == m->scale);
    if (m->index >= 0 && hit) {
        base = XTD_T0;      /* computed by an earlier access */
        disp -= u->a_disp;
    } else if (m->index >= 0 && u->l_valid && u->l_base == m->base &&
               u->l_index == m->index && u->l_scale == m->scale) {
        base = u->l_reg;    /* a LEA's result */
    } else if (m->index >= 0) {
        int idx = xtd_gpr[m->index];

        u->a_valid = false;
        if (base < 0) {
            emit(u, a64_lsl_i(true, XTD_T0, idx, m->scale));
        } else {
            emit(u, a64_addsub_r(0, true, XTD_T0, base, idx, A64_LSL,
                                 m->scale));
        }
        base = XTD_T0;
        if (cache) {
            a_own(u, m, 0, false);
        }
    } else if (base < 0) {
        int k = add_lit(u, disp);

        u->a_valid = false;

        add_fix(u, 3, -1, -1, k);
        emit(u, a64_ldr_lit(XTD_T0, 0));
        base = XTD_T0;
        disp = 0;
        cache = false;
    } else if (hit && cache &&
               !plain_off((plain || !*ordered) ? scale : -1, disp) &&
               plain_off((plain || !*ordered) ? scale : -1,
                         disp - u->a_disp)) {
        /* In reach of an earlier access's base and displacement. */
        base = XTD_T0;
        disp -= u->a_disp;
    }
    if (in->ds.override == R_GS) {
        u->a_valid = false;
        emit(u, a64_addsub_r(0, true, XTD_T0, base, 18, A64_LSL, 0));
        base = XTD_T0;
    }
    if (!plain_off((plain || !*ordered) ? scale : -1, disp)) {
        target_long off;

        u->a_valid = false;
        add_disp(u, base, disp, (plain || !*ordered) ? scale : -1, &off);
        if (cache && !dt_off("adisp")) {
            a_own(u, m, m->disp - off, false);
        }
        base = XTD_T0;
        disp = off;
    }
    *base_out = base;
    *off_out = disp;
    return true;
}

static bool address(XtdUnit *u, const XtdInsn *in, int *base_out,
                    int *off_out, bool *ordered)
{
    return address_s(u, in, base_out, off_out, ordered, -1, false);
}

/*
 * Whether IN reads and writes its memory operand, by the decoder's rule
 * for TCG's code (X86_INSN_RMW): a memory destination that is also a
 * source, or an instruction that accepts LOCK.
 */
static bool insn_rmw(const XtdInsn *in)
{
    const X86DecodedInsn *d = &in->d;

    if (!d->op[0].has_ea || d->e.op0 == X86_TYPE_nop) {
        return false;
    }
    return d->op[1].has_ea || d->e.special == X86_SPECIAL_Locked ||
           d->e.special == X86_SPECIAL_HasLock ||
           d->e.special == X86_SPECIAL_BitTest;
}

/*
 * A guest access about to be emitted: its record, whose recovery stub
 * leaves with the state at the start of the instruction being lowered
 * (the access hasn't happened; an elided MOV before it has).
 */
static void record(XtdUnit *u)
{
    int s;

    u->vrecords += !vstate_canon(u);
    if (u->records == XTD_MAX_REC || !u->cur) {
        u->overflow = true;
        return;
    }
    s = add_stub(u->cur->pc, u->c_normal, false);
    xtd_stub[s].rec = true;
    if (u->fuse_reg >= 0) {
        xtd_stub[s].fuse_reg = u->fuse_reg;
        xtd_stub[s].fuse_src = u->fuse_src;
        xtd_stub[s].fuse_w = u->fuse_w;
    }
    u->rec_at[u->records] = u->nc;
    u->rec_stub[u->records] = s;
    u->rec_insn[u->records] = u->cur - u->insn;
    u->rec_live[u->records] = u->cur->lin |
                              (insn_rmw(u->cur) ? XTD_REC_RMW : 0);
    u->rec_elem[u->records] = -1;
    u->records++;
}

/*
 * The record of an access whose fault TCG raises, running the instruction
 * again (XTD_REC_REPLAY): one that performs two guest instructions' (a
 * pair of PUSHes or POPs), whose fault may be the second's, or a gather's
 * element.
 */
static void record_replay(XtdUnit *u)
{
    record(u);
    if (!u->overflow) {
        u->rec_live[u->records - 1] |= XTD_REC_REPLAY;
    }
}

/*
 * A guest load or store that keeps its place among the thread's others:
 * LDAPR or STLR, or their forms with an offset; plain with x-tso=none.
 */
static uint32_t ordered_ldst(int size, bool ld, int rt, int base, int off)
{
    if (tcg_tso_mode == TCG_TSO_NONE) {
        return a64_ldur(size, ld, rt, base, off);
    }
    if (off) {
        return a64_ldapur(size, ld, rt, base, off);
    }
    return ld ? a64_ldapr(size, rt, base) : a64_stlr(size, rt, base);
}

/*
 * x-ldapur=off: the base for an ordered load into RT from BASE + *OFF, and
 * no offset left.  In RT itself if it is a temporary, else in x7, which
 * units leave free.  Before the access's record.
 */
static int ldapr_base(XtdUnit *u, int rt, int base, int *off)
{
    int t = rt >= XTD_T0 && rt <= XTD_T3 ? rt : XTD_ADDR;

    if (tcg_ldapur || tcg_tso_mode == TCG_TSO_NONE || !*off) {
        return base;
    }
    emit(u, a64_addsub_i(*off < 0 ? 2 : 0, true, t, base,
                         *off < 0 ? -*off : *off, false));
    *off = 0;
    return t;
}

/*
 * An ordered load of 1 << SIZE bytes at BASE + OFF into RT, sign-extended to
 * 64 bits (SF) or 32, under a record.
 */
static void load_sx_ordered(XtdUnit *u, int size, int rt, bool sf, int base,
                            int off)
{
    if (!tcg_ldapur) {
        base = ldapr_base(u, rt, base, &off);
        record(u);
        emit(u, a64_ldapr(size, rt, base));
        emit(u, a64_bitfield(0, sf, rt, rt, 0, (8 << size) - 1));
        return;
    }
    record(u);
    /* LDAPURS* (FEAT_LRCPC2; LDAPR has no signed form) */
    emit(u, 0x19000000 | ((uint32_t)size << 30) | ((sf ? 2u : 3u) << 22) |
            ((off & 0x1ff) << 12) | (base << 5) | rt);
}

/* A barrier (DMB) for the same order, which x-tso=none leaves out. */
static void order_barrier(XtdUnit *u, uint32_t dmb)
{
    if (tcg_tso_mode != TCG_TSO_NONE) {
        emit(u, dmb);
    }
}

/* A guest load of SIZE (log2) into RT, zero-extended. */
static bool load(XtdUnit *u, const XtdInsn *in, int size, int rt)
{
    int base, off;
    bool ordered;

    if (!address_s(u, in, &base, &off, &ordered, size, false)) {
        return NO(u);
    }
    if (ordered) {
        base = ldapr_base(u, rt, base, &off);
    }
    record(u);
    emit(u, ordered ? ordered_ldst(size, true, rt, base, off)
                    : ldst(size, true, rt, base, off));
    return true;
}

/* A guest load of SIZE (log2) into RT, sign-extended to 64 bits (SF) or 32. */
static bool load_sx(XtdUnit *u, const XtdInsn *in, int size, int rt, bool sf)
{
    uint32_t opc = sf ? 2 : 3;
    int base, off;
    bool ordered;

    if (!address(u, in, &base, &off, &ordered)) {
        return NO(u);
    }
    if (ordered && tcg_tso_mode != TCG_TSO_NONE) {
        load_sx_ordered(u, size, rt, sf, base, off);
        return true;
    }
    record(u);
    /* LDURS* */
    emit(u, 0x38000000 | ((uint32_t)size << 30) | (opc << 22) |
            ((off & 0x1ff) << 12) | (base << 5) | rt);
    return true;
}

/* The stores of IN need no order, by its image's metadata (x-tso-volmeta). */
static bool store_plain(const XtdInsn *in)
{
    return tcg_store_unordered && tcg_store_unordered(in->pc);
}

static bool store(XtdUnit *u, const XtdInsn *in, int size, int rt)
{
    int base, off;
    bool ordered, plain = store_plain(in);

    if (!address_s(u, in, &base, &off, &ordered, size, plain)) {
        return NO(u);
    }
    ordered &= !plain;
    record(u);
    emit(u, ordered ? ordered_ldst(size, false, rt, base, off)
                    : ldst(size, false, rt, base, off));
    return true;
}

/* See direct.h. */
uint64_t xtd_wc_table[XTD_WC_SLOTS];
int (*xtd_store_wc)(vaddr pc);

/*
 * RT to the address in BASE: plain if xtd_wc_table has its page, else as an
 * ordered store, or with WC XTD_WC_UNALIGNED behind a barrier.  x12 and x13
 * are temporaries.
 */
static void store_lookup(XtdUnit *u, int wc, int size, int rt, int base)
{
    int miss, done;

    QEMU_BUILD_BUG_ON(XTD_WC_SLOTS & (XTD_WC_SLOTS - 1));
    /* UBFX */
    emit(u, a64_bitfield(2, true, XTD_T2, base, XTD_WC_SHIFT,
                         XTD_WC_SHIFT + ctz32(XTD_WC_SLOTS) - 1));
    add_fix(u, 3, -1, -1, add_host_lit(u, xtd_wc_table));
    emit(u, a64_ldr_lit(XTD_T3, 0));
    emit(u, a64_ldst_rr(3, true, XTD_T3, XTD_T3, XTD_T2, true));
    /* EOR with the address, LSR #XTD_WC_SHIFT: 0 if it is there */
    emit(u, a64_logic_rs(2, true, XTD_T3, XTD_T3, base, 1,
                         XTD_WC_SHIFT));
    miss = u->nc;
    emit(u, a64_cb(true, true, XTD_T3, 0));
    record(u);
    emit(u, ldst(size, false, rt, base, 0));
    done = u->nc;
    emit(u, a64_b(0));
    if (!u->overflow) {
        u->code[miss] = a64_cb(true, true, XTD_T3, 4 * (u->nc - miss));
    }
    if (wc == XTD_WC_UNALIGNED) {
        order_barrier(u, 0xd5033bbf);           /* DMB ISH */
    }
    record(u);
    emit(u, wc == XTD_WC_UNALIGNED ? ldst(size, false, rt, base, 0)
                                   : ordered_ldst(size, false, rt, base, 0));
    if (!u->overflow) {
        u->code[done] = a64_b(4 * (u->nc - done));
    }
}

/*
 * A MOV's store.  One that may go to write-combining memory
 * (xtd_store_wc): a plain store if the table has its address, else the
 * ordered one.  An address with an offset goes to x7, which units leave
 * free; x12 and x13 are temporaries, and the flags stay.
 */
static bool store_mov(XtdUnit *u, const XtdInsn *in, int size, int rt)
{
    int base, off, wc;
    bool ordered;

    if (!xtd_store_wc || u->c32 || tcg_tso_mode != TCG_TSO_ACQREL ||
        store_plain(in)) {
        return store(u, in, size, rt);
    }
    wc = xtd_store_wc(in->pc);
    if (wc == XTD_WC_NOT) {
        return store(u, in, size, rt);
    }
    if (!address(u, in, &base, &off, &ordered)) {
        return NO(u);
    }
    if (!ordered || off <= -4096 || off >= 4096) {
        record(u);
        emit(u, ordered ? ordered_ldst(size, false, rt, base, off)
                        : ldst(size, false, rt, base, off));
        return true;
    }
    if (off) {
        emit(u, a64_addsub_i(off < 0 ? 2 : 0, true, XTD_ADDR, base,
                             off < 0 ? -off : off, false));
        base = XTD_ADDR;
    }
    store_lookup(u, wc, size, rt, base);
    return true;
}

/*
 * A LOCK read-modify-write of the memory operand: the LSE operation OP
 * (a64_ldopal's: 0 add, 1 bit clear, 2 eor, 3 set, 8 swap) of SRC,
 * acquire and release, which x86's locked instructions' order needs no
 * more than (a fully ordered read-modify-write, as TCG's atomics are on
 * the host); the old value into RT, zero-extended.  The address in x7,
 * which units leave free.  Under a record, as a load: a fault there (one
 * crossing 16 bytes included) leaves with nothing written.
 */
static bool atomic_address(XtdUnit *u, const XtdInsn *in, int *base)
{
    int off;
    bool ordered;

    if (!address(u, in, base, &off, &ordered) || off <= -4096 ||
        off >= 4096) {
        return NO(u);
    }
    if (off) {
        emit(u, a64_addsub_i(off < 0 ? 2 : 0, true, XTD_ADDR, *base,
                             off < 0 ? -off : off, false));
        *base = XTD_ADDR;
    }
    return true;
}

static void self_exit(XtdUnit *u, const XtdInsn *in, int fk, uint32_t w);

/*
 * Where IN's operand was seen to cross 16 bytes, a check before its atomic,
 * which faults on one that does: TCG then runs the instruction.  The
 * operand's 1 << OT bytes at BASE cross if bit 4 differs between its first
 * address and its last.  T, a temporary, is changed; the flags stay.
 */
static void atomic_cross(XtdUnit *u, const XtdInsn *in, MemOp ot, int base,
                         int t)
{
    if (ot == MO_8 || !xtd_cross_noted(in->pc, in->pc + 1)) {
        return;
    }
    emit(u, a64_addsub_i(0, true, t, base, (1 << ot) - 1, false));
    emit(u, a64_logic_r(2, true, t, t, base));
    self_exit(u, in, 2, a64_tbnz(t, 4, 0));
}

static bool atomic_rmw(XtdUnit *u, const XtdInsn *in, MemOp ot, int op,
                       int src, int rt)
{
    int base;

    if (!atomic_address(u, in, &base)) {
        return false;
    }
    atomic_cross(u, in, ot, base, XTD_T2);
    record(u);
    emit(u, a64_ldopal(ot, op, src, rt, base));
    return true;
}

/* Write VAL (a host register holding the result) to guest reg N of OT. */
static bool write_reg(XtdUnit *u, const XtdInsn *in, int n, MemOp ot,
                      int val)
{
    int r = greg(u, in, n, ot);

    if (r < 0) {
        if (dt_off("hbyte")) {
            return NO(u);
        }
        /* A high byte: BFI into bits 8-15. */
        emit(u, a64_bitfield(1, true, xtd_gpr[n - 4], val, 56, 7));
        return true;
    }
    switch (ot) {
    case MO_64:
        if (r != val) {
            emit(u, a64_mov_r(true, r, val));
        }
        break;
    case MO_32:
        /* A W-form write zero-extends, as x86's 32-bit writes do. */
        emit(u, a64_mov_r(false, r, val));
        break;
    default:
        /* BFXIL: the low 8 or 16 bits, the rest kept. */
        emit(u, a64_bitfield(1, true, r, val, 0, ot == MO_8 ? 7 : 15));
        break;
    }
    return true;
}

/*
 * Operand OP's value into a register: its own host register when it is a
 * full-width guest register (*REG), else loaded or computed into T.
 * Immediates: *IMM set and true returned with *ISIMM.
 */
static bool operand(XtdUnit *u, const XtdInsn *in, int i, int t, int *reg,
                    bool *isimm, uint64_t *imm)
{
    const X86DecodedOp *op = &in->d.op[i];

    *isimm = false;
    if (op->unit == X86_OP_IMM) {
        *isimm = true;
        *imm = op->imm;
        return true;
    }
    if (op->unit != X86_OP_INT) {
        return NO(u);
    }
    if (op->has_ea) {
        if (!load(u, in, op->ot, t)) {
            return NO(u);
        }
        *reg = t;
        return true;
    }
    *reg = greg(u, in, op->n, op->ot);
    if (*reg < 0) {
        if (dt_off("hbyte")) {
            return NO(u);
        }
        /* A high byte: UBFX into T. */
        emit(u, a64_bitfield(2, true, t, xtd_gpr[op->n - 4], 8, 15));
        *reg = t;
        return true;
    }
    if (*reg == u->fuse_reg) {
        *reg = u->fuse_src;     /* the elided MOV's source */
    }
    return true;
}

/*
 * V into X register T in the fewest instructions; their number returned,
 * and emitted unless U is NULL.  One MOVZ, one MOVN (its W form when V
 * fits in 32 bits) or an ORR of a logical immediate; else MOVZ or MOVN,
 * whichever leaves fewer halfwords to set, and a MOVK for each.
 */
static int movi_n(XtdUnit *u, int t, uint64_t v)
{
    bool w = !(v >> 32);
    int nh = w ? 2 : 4, z = 0, n = 0, k = 0;
    uint32_t enc = 0;

    for (int hw = 0; hw < 4; hw++) {
        z += ((v >> (16 * hw)) & 0xffff) != 0;
    }
    for (int hw = 0; hw < nh; hw++) {
        n += ((v >> (16 * hw)) & 0xffff) != 0xffff;
    }
    if (z > 1 && n > 1 && !dt_off("movn")) {
        bool sf = a64_limm(v, true, &enc);

        if (sf || (w && a64_limm(v, false, &enc))) {
            if (u) {
                emit(u, a64_logic_i(1, sf, t, A64_ZR, enc));
            }
            return 1;
        }
    }
    if (n < z && !dt_off("movn")) {
        /* MOVN sets every other halfword (of the W form's two) to ones. */
        for (int hw = 0; hw < nh; hw++) {
            uint16_t part = v >> (16 * hw);

            if (part != 0xffff || (hw == nh - 1 && !k)) {
                if (u) {
                    emit(u, a64_movw(k ? 3 : 0, !w, t,
                                     k ? part : (uint16_t)~part, hw));
                }
                k++;
            }
        }
        return k;
    }
    for (int hw = 0; hw < 4; hw++) {
        uint16_t part = v >> (16 * hw);

        if (part || (hw == 3 && !k)) {
            if (u) {
                emit(u, a64_movw(k ? 3 : 2, true, t, part, hw));
            }
            k++;
        }
    }
    return k;
}

/* An immediate into T (sign-extended to 64 bits). */
static void movi(XtdUnit *u, int t, uint64_t v)
{
    movi_n(u, t, v);
}

/*
 * V, the moving field of IN (its immediate if IMM, else its displacement),
 * into T: the lower half, which a move leaves as it is, then the upper one,
 * whose word the module may patch.  Never another form, whatever V.
 */
static void movi_field(XtdUnit *u, const XtdInsn *in, bool imm, int t,
                       uint32_t v)
{
    uint16_t lo = v;

    if (lo) {
        emit(u, a64_movw(2, true, t, lo, 0));
    }
    if (u->nhalf == XTD_MAX_HALF) {
        u->overflow = true;
        return;
    }
    u->half[u->nhalf++] = (XtdHalf){
        .at = u->nc, .insn = in - u->insn, .imm = imm,
    };
    emit(u, a64_movw(lo ? 3 : 2, true, t, v >> 16, 1));
}

/* Why a CFINV is emitted (the development map's). */
enum {
    CF_ADC = 1,         /* ADC/SBB: the carry's polarity for the operation */
    CF_SHIFT,           /* a variable shift or rotate's carry */
    CF_COND,            /* a condition read in the other polarity */
    CF_JOIN,            /* an edge into a join */
    CF_BACK,            /* a back edge, into the loop's head */
    CF_BACK_SLOW,       /* a back edge's poll, leaving */
    CF_JCC,             /* a forward Jcc into a join */
    CF_OUT,             /* a call, return or indirect jump */
    CF_REC,             /* a record's recovery stub */
    CF_STUB,            /* an exit stub */
    CF_MAT = 10,        /* + the recipe's kind: a materialization */
};

static void cfinv(XtdUnit *u, int why)
{
    if (u->ncf < XTD_MAX_INSNS) {
        u->cf_at[u->ncf] = u->nc;
        u->cf_why[u->ncf] = why;
        u->ncf++;
    }
    emit(u, a64_cfinv());
}

/* A materialization's CFINV: left out under XTCG_DT_OFF's carry for no CF. */
static void mat_cfinv(XtdUnit *u, uint8_t mask, int kind)
{
    if (!(mask & F_C) && cf_unrooted_any()) {
        u->mat_cn = true;
        return;
    }
    cfinv(u, CF_MAT + kind);
}

/*
 * A logic result's flags in the convention: CMP R, #0 is NZ of R, C = 1
 * and V = 0, that is CF = OF = 0 (TST would leave C = 0, the other
 * polarity).
 */
static void cmp_zero(XtdUnit *u, bool sf, int r)
{
    emit(u, a64_addsub_i(3, sf, A64_ZR, r, 0, false));
}

/*
 * Development, measurement only: XTCG_DT_OFF=cmpzero emits a logic
 * result's flags with TST, in the other polarity, as before the compare.
 */
static bool tst_logic(void)
{
    static int off = -1;

    if (off < 0) {
        const char *l = getenv("XTCG_DT_OFF");

        off = l && strstr(l, "cmpzero");
    }
    return off;
}

/* CMP R, #0, or TST R, R under tst_logic(): whether C is CF. */
static bool logic_flags(XtdUnit *u, bool sf, int r)
{
    if (tst_logic()) {
        emit(u, a64_logic_r(3, sf, A64_ZR, r, r));
        return true;
    }
    cmp_zero(u, sf, r);
    return false;
}

/*
 * UCOMISD's and COMISD's flags MASK from FCMP's NZCV, by AXFLAG: PF is
 * unordered (x9 its complement), AF 0.
 */
static void fcmp_flags(XtdUnit *u, uint8_t mask)
{
    if (mask & F_PA) {
        emit(u, a64_csinc(false, XTD_PF, A64_ZR, A64_ZR, A64_VS));
    }
    if (mask & F_A) {
        emit(u, a64_mov_r(false, XTD_AF, XTD_PF));
    }
    if (mask & F_NZCV) {
        emit(u, a64_axflag());
    }
}

/*
 * Compute deferred flags MASK into NZCV, x9 and x24 from a recipe: KIND 0
 * sub/cmp, 1 add, 2 logic (RES the result), 3 shift (RES the result, B the
 * carry-out bit), 4 test with the immediate IMM, 5 add and 6 sub whose
 * destination was their first source (A holds the result; PF and AF only,
 * AF's source recovered as res -/+ b), 7 a scalar FP compare whose flags
 * NZCV still holds as FCMP left them; NSH nonzero for 8/16-bit
 * operands, shifted up by NSH (through x13) so that NZCV comes out exact.
 */
static void materialize_from(XtdUnit *u, uint8_t mask, int kind, bool sf,
                             int a, int b, int res, bool bimm, uint64_t imm,
                             int nsh)
{
    uint32_t enc = 0;
    bool pf_done = false;

    u->mat_cn = false;
    if (kind == 7) {
        fcmp_flags(u, mask);
        return;
    }
    if (mask & F_NZCV) {
        switch (kind) {
        case 0:
        case 1:
            if (nsh) {
                int rb = b;

                if (bimm) {
                    /* Shifted as a register: the immediate into x12. */
                    rb = imm ? XTD_T2 : A64_ZR;
                    if (imm) {
                        movi(u, XTD_T2, imm);
                    }
                }
                emit(u, a64_lsl_i(false, XTD_T3, a, nsh));
                emit(u, a64_addsub_r(kind == 0 ? 3 : 1, false, A64_ZR, XTD_T3,
                                     rb, A64_LSL, nsh));
            } else {
                /* With PF wanted, its source from the same SUBS or ADDS. */
                int d = (mask & F_P) && !dt_off("cmppf") ? XTD_PF : A64_ZR;

                if (bimm) {
                    emit(u, a64_addsub_i(kind == 0 ? 3 : 1, sf, d, a,
                                         imm & 0xfff, false));
                } else {
                    emit(u, a64_addsub_r(kind == 0 ? 3 : 1, sf, d, a, b,
                                         A64_LSL, 0));
                }
                pf_done = d == XTD_PF;
            }
            if (kind == 1) {
                mat_cfinv(u, mask, kind);
            }
            break;
        case 2: {
            int t = res;

            if (tst_logic()) {
                if (res < 0 && nsh) {
                    emit(u, a64_logic_r(0, false, XTD_T3, a, b));
                    emit(u, a64_lsl_i(false, XTD_T3, XTD_T3, nsh));
                    emit(u, a64_logic_r(3, false, A64_ZR, XTD_T3, XTD_T3));
                } else if (res < 0) {
                    emit(u, a64_logic_r(3, sf, A64_ZR, a, b));
                } else if (nsh) {
                    emit(u, a64_lsl_i(false, XTD_T3, res, nsh));
                    emit(u, a64_logic_r(3, false, A64_ZR, XTD_T3, XTD_T3));
                } else {
                    emit(u, a64_logic_r(3, sf, A64_ZR, res, res));
                }
                mat_cfinv(u, mask, kind);
                break;
            }
            if (res < 0 && a == b) {
                t = a;                  /* TEST r, r */
            } else if (res < 0) {
                /* TEST: no result register; a & b, PF's source if wanted */
                t = mask & F_P ? XTD_PF : XTD_T3;
                if (bimm) {
                    a64_limm(imm, sf, &enc);
                    emit(u, a64_logic_i(0, sf, t, a, enc));
                } else {
                    emit(u, a64_logic_r(0, sf, t, a, b));
                }
                pf_done = t == XTD_PF;
            }
            if (nsh) {
                emit(u, a64_lsl_i(false, XTD_T3, t, nsh));
                t = XTD_T3;
            }
            if ((mask & F_P) && !pf_done && !nsh && !dt_off("cmppf")) {
                /* The compare with zero writes PF's source: t itself */
                emit(u, a64_addsub_i(3, sf, XTD_PF, t, 0, false));
                pf_done = true;
            } else {
                cmp_zero(u, sf, t);
            }
            break;
        }
        case 3:
            /* With PF wanted, its source from the same ANDS. */
            emit(u, a64_logic_r(3, sf, (mask & F_P) && !dt_off("cmppf")
                                ? XTD_PF : A64_ZR, res, res));
            pf_done = (mask & F_P) && !dt_off("cmppf");
            emit(u, a64_rmif(b, 63, 2));
            mat_cfinv(u, mask, kind);
            break;
        case 4:
            if (nsh && !(imm >> (31 - nsh)) && !dt_off("testlow")) {
                nsh = 0;        /* SF is 0: the bits where they are */
            }
            if ((mask & F_P) && !tst_logic()) {
                /* a & imm into PF's source, its flags from that */
                a64_limm(imm, sf, &enc);
                emit(u, a64_logic_i(0, sf, XTD_PF, a, enc));
                pf_done = true;
                if (nsh) {
                    emit(u, a64_lsl_i(false, XTD_T3, XTD_PF, nsh));
                }
                cmp_zero(u, sf, nsh ? XTD_T3 : XTD_PF);
                break;
            }
            if (nsh) {
                emit(u, a64_lsl_i(false, XTD_T3, a, nsh));
            }
            a64_limm(imm << nsh, sf, &enc);
            emit(u, a64_logic_i(3, sf, A64_ZR, nsh ? XTD_T3 : a, enc));
            mat_cfinv(u, mask, kind);
            break;
        }
    }
    if (kind >= 5) {
        g_assert(!(mask & F_NZCV));
        if (mask & F_P) {
            emit(u, a64_mov_r(sf, XTD_PF, a));
        }
        if (mask & F_A) {
            int o = kind == 5 ? 2 : 0;

            if (bimm) {
                uint64_t ai = dt_off("afbit") ? imm : imm & 0x10;

                emit(u, a64_addsub_i(o, sf, XTD_AF, a, imm & 0xfff, false));
                if (ai && a64_limm(ai, sf, &enc)) {
                    emit(u, a64_logic_i(2, sf, XTD_AF, XTD_AF, enc));
                } else if (ai) {
                    movi(u, XTD_T3, ai);
                    emit(u, a64_logic_r(2, sf, XTD_AF, XTD_AF, XTD_T3));
                }
            } else {
                emit(u, a64_addsub_r(o, sf, XTD_AF, a, b, A64_LSL, 0));
                emit(u, a64_logic_r(2, sf, XTD_AF, XTD_AF, b));
            }
        }
        return;
    }
    if ((mask & F_P) && !pf_done) {
        if (kind == 4) {
            a64_limm(imm, sf, &enc);
            emit(u, a64_logic_i(0, sf, XTD_PF, a, enc));
        } else if (res >= 0) {
            emit(u, a64_mov_r(sf, XTD_PF, res));
        } else if (kind == 2) {
            /* TEST: no result register; a & b again. */
            if (bimm) {
                a64_limm(imm, sf, &enc);
                emit(u, a64_logic_i(0, sf, XTD_PF, a, enc));
            } else {
                emit(u, a64_logic_r(0, sf, XTD_PF, a, b));
            }
        } else if (bimm) {
            emit(u, a64_addsub_i(kind == 0 ? 2 : 0, sf, XTD_PF, a,
                                 imm & 0xfff, false));
        } else {
            emit(u, a64_addsub_r(kind == 0 ? 2 : 0, sf, XTD_PF, a, b,
                                 A64_LSL, 0));
        }
    }
    if ((mask & F_A) && kind <= 1) {
        uint64_t ai = dt_off("afbit") ? imm : imm & 0x10;

        if (bimm && ai == 0) {
            emit(u, a64_mov_r(sf, XTD_AF, a));
        } else if (bimm && a64_limm(ai, sf, &enc)) {
            emit(u, a64_logic_i(2, sf, XTD_AF, a, enc));
        } else if (bimm) {
            movi(u, XTD_T3, ai);
            emit(u, a64_logic_r(2, sf, XTD_AF, a, XTD_T3));
        } else {
            emit(u, a64_logic_r(2, sf, XTD_AF, a, b));
        }
    }
}

/* Why a deferred recipe is materialized on the main line (the map's). */
enum {
    MAT_READ = 1,       /* a reader of a deferred flag */
    MAT_RSP,            /* RSP, a source, written */
    MAT_PARTIAL,        /* a producer of some of its flags */
    MAT_CLOBBER,        /* a source register written */
    MAT_JOIN,           /* an edge into a join */
    MAT_JCC,            /* a forward Jcc into a join: both paths */
    MAT_BACK,           /* a back edge */
    MAT_OUT,            /* a call, return or indirect jump */
};

static void materialize_why(XtdUnit *u, int why)
{
    if (u->dfr) {
        if (u->deferred_mat < XTD_MAX_INSNS) {
            u->mat_at[u->deferred_mat] = u->nc;
            u->mat_why[u->deferred_mat] = why;
        }
        materialize_from(u, u->dfr, u->dfr_kind, u->dfr_sf, u->dfr_a,
                         u->dfr_b, u->dfr_res, u->dfr_bimm, u->dfr_imm,
                         u->dfr_nsh);
        u->deferred_mat++;
        if (u->dfr & F_NZCV) {
            u->c_normal = u->mat_cn;    /* materialized in the convention */
        }
        u->dfr = 0;
    }
}

static void materialize(XtdUnit *u)
{
    materialize_why(u, MAT_OUT);
}

/* Defer flags MASK of a producer as a recipe (after any older ones). */
static void defer(XtdUnit *u, uint8_t mask, int kind, bool sf, int a, int b,
                  int res, bool bimm, uint64_t imm, int nsh)
{
    u->dfr_nsh = nsh;
    u->dfr = mask;
    u->dfr_kind = kind;
    u->dfr_sf = sf;
    u->dfr_a = a;
    u->dfr_b = b;
    u->dfr_res = res;
    u->dfr_bimm = bimm;
    u->dfr_imm = imm;
}

#define XTD_RSP 23

/* Whether IN changes RSP other than as its destination operand. */
static bool writes_rsp(const XtdInsn *in)
{
    switch (in->op) {
    case XTD_PUSH: case XTD_POP: case XTD_CALL: case XTD_CALLM: case XTD_RET:
    case XTD_LEAVE: case XTD_PUSHF: case XTD_POPF:
        return true;
    default:
        return false;
    }
}

/* Before IN: keep the deferred recipe valid, or materialize it. */
static void deferred_before(XtdUnit *u, const XtdInsn *in)
{
    const X86DecodedOp *d = &in->d.op[0];
    int w = d->unit == X86_OP_INT && !d->has_ea ? xtd_gpr[gnum(in, d)] : -1;
    uint16_t imp = implicit_writes(in);

    /* Flags no longer live (exports included) need no recipe. */
    u->dfr &= in->lin;
    if ((u->dfr & flags_read(in, in->flive)) && !u->tf_kind) {
        /*
         * A reader of a deferred flag (a shift by CL, which may keep them
         * all); not a Jcc a TEST is fused into, which tests the register.
         */
        materialize_why(u, MAT_READ);
        return;
    }
    if (u->dfr && writes_rsp(in) &&
        (u->dfr_a == XTD_RSP || u->dfr_b == XTD_RSP ||
         u->dfr_res == XTD_RSP)) {
        materialize_why(u, MAT_RSP);
        return;
    }
    if (!u->dfr) {
        return;
    }
    /* A producer that redefines all of them: the recipe is dead. */
    if ((in->fdef & u->dfr) == u->dfr) {
        if (u->x87d && in->op == XTD_X87) {
            return;     /* not before FCOMI's last exit (lower_x87d) */
        }
        if (lock_leaves(in)) {
            materialize_why(u, MAT_READ);   /* its exit's, before it */
            return;
        }
        u->dfr = 0;
        return;
    }
    /*
     * A recipe writes all of NZCV when materialized: before a producer of
     * some of them (BT, INC, DEC keep others), it is materialized first.
     */
    if ((in->fdef & u->dfr) ||
        ((u->dfr & F_NZCV) && (in->fdef & F_NZCV))) {
        materialize_why(u, MAT_PARTIAL);
        return;
    }
    if (w >= 0 && (w == u->dfr_a || w == u->dfr_b || w == u->dfr_res)) {
        materialize_why(u, MAT_CLOBBER);
        return;
    }
    if (in->op == XTD_XCHG) {
        /* XCHG writes its second operand too. */
        imp |= 1u << gnum(in, &in->d.op[2]);
    }
    for (int n = 0; imp && n < 16; n++) {
        int h = xtd_gpr[n];

        if ((imp & (1u << n)) &&
            (h == u->dfr_a || h == u->dfr_b || h == u->dfr_res)) {
            materialize_why(u, MAT_CLOBBER);
            return;
        }
    }
}

/* A register holding V: T for a one-instruction constant, else x14. */
static int const_reg(XtdUnit *u, int t, uint64_t v)
{
    if (movi_n(NULL, t, v) <= 1) {
        movi(u, t, v);
        return t;
    }
    if (!u->k_valid || u->k_val != v || (u->k_mv && xtd_build_reloc)) {
        movi(u, XTD_K, v);
        u->k_valid = true;
        u->k_mv = false;
        u->k_val = v;
    }
    return XTD_K;
}

/* const_reg of V, IN's immediate, which may move. */
static int const_reg_of(XtdUnit *u, const XtdInsn *in, int t, uint64_t v)
{
    if (!in->imm_mv) {
        return const_reg(u, t, v);
    }
    if (!(uint16_t)v) {
        movi_field(u, in, true, t, v);
        return t;
    }
    if (!u->k_valid || u->k_val != v || !u->k_mv) {
        movi_field(u, in, true, XTD_K, v);
        u->k_valid = true;
        u->k_mv = true;
        u->k_val = v;
    }
    return XTD_K;
}

/* Make PF's and AF's sources for a producer whose P/A are live. */
/* AF's source, a ^ b. */
static void af_source(XtdUnit *u, int a, int b, bool bimm, uint64_t imm,
                      bool sf)
{
    if (bimm) {
        uint32_t enc;

        if (!dt_off("afbit")) {
            imm &= 0x10;    /* AF reads bit 4 alone: a logical immediate */
        }
        if (imm == 0) {
            emit(u, a64_mov_r(sf, XTD_AF, a));
        } else if (a64_limm(imm, sf, &enc)) {
            emit(u, a64_logic_i(2, sf, XTD_AF, a, enc));
        } else {
            emit(u, a64_logic_r(2, sf, XTD_AF, a, const_reg(u, XTD_T3, imm)));
        }
    } else {
        emit(u, a64_logic_r(2, sf, XTD_AF, a, b));
    }
}

static void pa_sources(XtdUnit *u, int res, int a, int b, bool bimm,
                       uint64_t imm, MemOp ot, bool af)
{
    if (res != XTD_PF) {
        emit(u, a64_mov_r(sf_of(ot), XTD_PF, res));
    }
    if (af) {
        af_source(u, a, b, bimm, imm, sf_of(ot));
    }
}

/* A temporary of T0-T2 that is neither A nor B (T0 ends the address cache). */
static int free_temp(XtdUnit *u, int a, int b)
{
    for (int t = XTD_T2; t >= XTD_T0; t--) {
        if (t != a && t != b) {
            if (t == XTD_T0) {
                u->a_valid = false;
            }
            return t;
        }
    }
    g_assert_not_reached();
}

/* Whether a recipe may name host register R until an export. */
static bool stable_reg(int r)
{
    return (r < XTD_T0 || r > XTD_T3) && r != XTD_K;
}

/*
 * TEST r, r of an 8/16-bit register: the register sign-extended (SXTB,
 * SXTH, or SBFX of bits 8-15 for a high byte), then CMP #0: N and Z are
 * the narrow value's, C = 1 and V = 0 (CF = OF = 0 in the convention).
 * The extension goes to x9 where the general form writes the result
 * there: its low byte is the result's, and so is bit 4 (AF's).
 * Development, measurement only: XTCG_DT_OFF=testself leaves it to the
 * general form.
 */
static bool lower_test_self(XtdUnit *u, XtdInsn *in, MemOp ot, uint8_t want,
                            uint8_t real)
{
    const X86DecodedOp *o1 = &in->d.op[1], *o2 = &in->d.op[2];
    uint8_t later = want & ~real & F_PA;
    bool px = (real & F_PA) || (later & F_P);
    int r, rd = px ? XTD_PF : XTD_T3;
    bool isimm;
    uint64_t imm;

    if (dt_off("testself") ||
        o1->unit != X86_OP_INT || o2->unit != X86_OP_INT ||
        o1->has_ea || o2->has_ea || o1->n != o2->n) {
        return false;
    }
    if (!(want & F_NZCV) && !px) {
        return true;
    }
    if (hbyte(in, o1)) {
        if (dt_off("hbyte")) {
            return false;
        }
        emit(u, a64_bitfield(0, false, rd, xtd_gpr[o1->n - 4], 8, 15));
    } else {
        if (!operand(u, in, 1, XTD_T1, &r, &isimm, &imm) || isimm) {
            return false;
        }
        emit(u, a64_bitfield(0, false, rd, r, 0, ot == MO_8 ? 7 : 15));
    }
    if (want & F_NZCV) {
        u->c_normal = logic_flags(u, false, rd);
    }
    return true;
}

/*
 * The 8/16-bit forms with live flags: NZCV from the operands shifted up by
 * NSH (24 or 16) to bit 31, so N, Z, C and V are the narrow operation's;
 * PF from the low byte of the unshifted result, AF from bit 4 of a ^ b.
 * The result into x13, then merged into the destination.
 */
static bool lower_alu_narrow(XtdUnit *u, XtdInsn *in, bool cmp, MemOp ot,
                             uint8_t want, uint8_t real)
{
    unsigned nsh = ot == MO_8 ? 24 : 16;
    uint64_t mask = ot == MO_8 ? 0xff : 0xffff;
    bool nzcv = want & F_NZCV, pa = real & F_PA;
    uint8_t later = want & ~real & F_PA;
    bool sub = in->op == XTD_SUB || in->op == XTD_CMP;
    int a, b, rd = XTD_T3;
    bool aimm, bimm;
    uint64_t aval, bval;
    uint32_t enc, enc2;

    bool may_defer = later || (want & (F_S | F_O));
    bool a_zx, b_zx;

    if (in->op == XTD_TEST && lower_test_self(u, in, ot, want, real)) {
        return true;
    }
    /*
     * A high byte or a memory operand takes a register, and both operands
     * may be one: the second then takes T2, and isn't deferred over.
     */
    if (!operand(u, in, 1, may_defer ? XTD_DOP : XTD_T1, &a, &aimm, &aval) ||
        aimm ||
        !operand(u, in, 2, may_defer && a != XTD_DOP ? XTD_DOP : XTD_T2, &b,
                 &bimm, &bval)) {
        return NO(u);
    }
    bval &= mask;
    /* Zero-extended operands: a MOVZX's result, a load, an immediate. */
    a_zx = (a == u->zx_reg && u->zx_w <= (8 << ot)) ||
           (in->d.op[1].has_ea && (a == XTD_DOP || a == XTD_T1));
    b_zx = bimm || (in->d.op[2].has_ea && (b == XTD_DOP || b == XTD_T2)) ||
           (b == u->zx_reg && u->zx_w <= (8 << ot));
    if (in->op != XTD_TEST && in->op != XTD_AND && in->op != XTD_OR &&
        in->op != XTD_XOR && cmp && nzcv && a_zx && b_zx &&
        !(real & (F_S | F_O | F_PA)) && (!bimm || (bval & 0xfff) == bval) &&
        (!((want & (F_S | F_O)) || later) ||
         (stable_reg(a) && (bimm || stable_reg(b))))) {
        /*
         * CMP of zero-extended values whose readers need only ZF/CF: a
         * 32-bit compare gives them; SF/OF (and PF/AF) for the exports are
         * a narrow recipe.
         */
        if (bimm) {
            emit(u, a64_addsub_i(3, false, A64_ZR, a, bval, false));
        } else {
            emit(u, a64_addsub_r(3, false, A64_ZR, a, b, A64_LSL, 0));
        }
        u->c_normal = false;
        if ((want & (F_S | F_O)) || later) {
            if (bimm && dt_off("cmpimm")) {
                b = bval ? const_reg(u, XTD_T2, bval) : A64_ZR;
                if (!stable_reg(b)) {
                    materialize_from(u, (want & F_NZCV) | later, 0, false, a,
                                     b, -1, false, 0, nsh);
                    return true;
                }
                bimm = false;
            }
            /* An immediate is deferred as one: no register to keep. */
            defer(u, (want & (F_S | F_O)) | later, 0, false, a, bimm ? -1 : b,
                  -1, bimm, bval, nsh);
        }
        return true;
    }
    if (in->op == XTD_TEST && bimm && bval &&
        a64_limm(bval << nsh, false, &enc) && a64_limm(bval, false, &enc2)) {
        /* TEST r/m, imm: from the operand alone. */
        if (nzcv && (!(want & F_S) || !(bval >> (31 - nsh))) &&
            !dt_off("testlow")) {
            /* SF dead, or 0: the bits where they are. */
            bool pf = pa || (later && !stable_reg(a));

            emit(u, a64_logic_i(3, false, pf ? XTD_PF : A64_ZR, a, enc2));
            u->c_normal = true;
            if (pf) {
                return true;
            }
        } else if (nzcv) {
            emit(u, a64_lsl_i(false, XTD_T3, a, nsh));
            emit(u, a64_logic_i(3, false, A64_ZR, XTD_T3, enc));
            u->c_normal = true;
        }
        if (pa || (later && !stable_reg(a))) {
            emit(u, a64_logic_i(0, false, XTD_PF, a, enc2));
        } else if (later) {
            defer(u, later & F_P, 4, false, a, -1, -1, true, bval, nsh);
        }
        return true;
    }
    if (bimm) {
        b = bval ? const_reg(u, XTD_T2, bval) : A64_ZR;
        bimm = false;
    }
    switch (in->op) {
    case XTD_ADD: case XTD_SUB: case XTD_CMP:
        if (nzcv) {
            emit(u, a64_lsl_i(false, XTD_T3, a, nsh));
            emit(u, a64_addsub_r(sub ? 3 : 1, false, A64_ZR, XTD_T3, b,
                                 A64_LSL, nsh));
            u->c_normal = !sub;
        }
        if (!cmp) {
            emit(u, a64_addsub_r(sub ? 2 : 0, false, rd, a, b, A64_LSL, 0));
        }
        if (pa) {
            if (cmp) {
                emit(u, a64_addsub_r(2, false, XTD_PF, a, b, A64_LSL, 0));
            }
            pa_sources(u, cmp ? XTD_PF : rd, a, b, false, 0, MO_32, true);
        }
        if (later) {
            /* Not over a source the result is about to be written to. */
            int dst = cmp ? -1 : greg(u, in, in->d.op[0].n, ot);

            if (stable_reg(a) && stable_reg(b) && a != dst && b != dst) {
                defer(u, later, sub ? 0 : 1, false, a, b, -1, false, 0, nsh);
            } else {
                materialize_from(u, later, sub ? 0 : 1, false, a, b, -1,
                                 false, 0, 0);
            }
        }
        break;
    default: {
        int o = in->op == XTD_AND || in->op == XTD_TEST ? 0
                : in->op == XTD_OR ? 1 : 2;

        emit(u, a64_logic_r(o, false, rd, a, b));
        if (nzcv) {
            int ts = free_temp(u, a, b);

            emit(u, a64_lsl_i(false, ts, rd, nsh));
            u->c_normal = logic_flags(u, false, ts);
        }
        if (pa || (later & F_P)) {
            emit(u, a64_mov_r(false, XTD_PF, rd));
        }
        break;
    }
    }
    if (cmp) {
        return true;
    }
    return write_reg(u, in, in->d.op[0].n, ot, rd);
}

/*
 * TEST followed by JE/JNE/JS/JNS reading nothing else of its flags: the
 * branch tests the bit (TBZ/TBNZ: a one-bit immediate, or the sign of
 * test r, r) or the register (CBZ/CBNZ: test r, r), and every flag the
 * exports need is a recipe.
 */
static bool lower_test_branch(XtdUnit *u, XtdInsn *in, int i, MemOp ot)
{
    XtdInsn *nx = i + 1 < u->n ? &u->insn[i + 1] : NULL;
    const X86DecodedOp *o1 = &in->d.op[1], *o2 = &in->d.op[2];
    unsigned w = 8 << ot;
    uint64_t mask = w == 64 ? ~0ull : (1ull << w) - 1, bval = 0;
    uint8_t want = in->flive & in->fdef & ~F_A;
    int cc, a, bit;
    bool aimm, same, imm = o2->unit == X86_OP_IMM;
    uint64_t aval;

    if (in->op != XTD_TEST || !nx || nx->op != XTD_JCC || in->ft != i + 1 ||
        nx->join || (in->freal & in->fdef & ~nx->fuse)) {
        return false;
    }
    cc = nx->d.b & 0xf;
    if (cc != 4 && cc != 5 && cc != 8 && cc != 9) {
        return false;
    }
    same = !imm && o1->unit == X86_OP_INT && o2->unit == X86_OP_INT &&
           !o1->has_ea && !o2->has_ea && o1->n == o2->n;
    if (imm) {
        bval = o2->imm & mask;
        if (!bval || (bval & (bval - 1))) {
            return false;
        }
        bit = __builtin_ctzll(bval);
        if (cc >= 8 && bit != w - 1) {
            return false;
        }
    } else if (!same || (ot < MO_32 && cc < 8)) {
        return false;
    } else {
        bit = w - 1;
    }
    if (!operand(u, in, 1, XTD_DOP, &a, &aimm, &aval) || aimm) {
        return false;
    }
    u->tf_reg = a;
    u->tf_bit = bit;
    u->tf_sf = ot == MO_64;
    u->tf_nz = cc == 5 || cc == 8;
    u->tf_kind = !imm && cc < 8 ? 2 : 1;
    if (want) {
        int nsh = ot < MO_32 ? 32 - w : 0;

        if (imm) {
            defer(u, want, 4, ot == MO_64, a, -1, -1, true, bval, nsh);
        } else {
            defer(u, want, 2, ot == MO_64, a, a, -1, false, 0, nsh);
        }
    }
    return true;
}

/*
 * Whether the flags IN defines are surely exported: its fall-through chain
 * leaves the unit (a call, a return, an indirect jump, an exit) before any
 * instruction defines a flag or branches.  Then a recipe would only be
 * materialized at the exit, which costs more than computing them now.
 */
static bool exported_soon(XtdUnit *u, int i)
{
    for (int k = 0, j = u->insn[i].ft; k < 32; k++) {
        const XtdInsn *in;

        if (j == -1) {
            return true;
        }
        if (j < 0) {
            return false;
        }
        in = &u->insn[j];
        if (in->op == XTD_CALL || in->op == XTD_CALLM ||
            in->op == XTD_RET || in->op == XTD_JMPM) {
            return true;
        }
        if (in->fdef || in->fuse || in->op == XTD_JCC || in->op == XTD_JMP) {
            return false;
        }
        j = in->ft;
    }
    return false;
}

/*
 * Whether flags MASK of IN would be materialized at a forward Jcc into a
 * join that reads them, before any instruction defines or reads a flag:
 * the recipe would then be computed on the main line after IN's own
 * NZCV, where with IN they cost one instruction less (CMP and TEST write
 * PF's source as SUBS and ANDS do).
 */
static bool joined_soon(XtdUnit *u, int i, uint8_t mask)
{
    for (int k = 0, j = u->insn[i].ft; k < 32 && j >= 0; k++) {
        const XtdInsn *in = &u->insn[j];

        if (in->op == XTD_JCC) {
            return in->target > j && (u->insn[in->target].lin & mask);
        }
        if (in->fdef || in->fuse || in->op == XTD_JMP ||
            in->op == XTD_CALL || in->op == XTD_CALLM ||
            in->op == XTD_RET || in->op == XTD_JMPM) {
            return false;
        }
        j = in->ft;
    }
    return false;
}

/*
 * OP [m], b with flags live: the result is stored before any flag is
 * written (the store's record leaves with the flags as they were), then
 * the flags from the loaded value and B.
 */
static bool lower_alu_rmw(XtdUnit *u, XtdInsn *in, int op, MemOp ot,
                          uint8_t want)
{
    bool sf = ot == MO_64, narrow = ot < MO_32;
    bool lock = in->ds.prefix & PREFIX_LOCK;
    int nsh = narrow ? (ot == MO_8 ? 24 : 16) : 0;
    bool arith = op == XTD_ADD || op == XTD_SUB;
    int as = op == XTD_SUB ? 2 : 0;
    int lo = op == XTD_AND ? 0 : op == XTD_OR ? 1 : 2;
    uint64_t mask = ot == MO_8 ? 0xff : ot == MO_16 ? 0xffff
                    : sf ? ~0ull : 0xffffffffull;
    int a, b, res = XTD_T2;
    bool aimm, bimm;
    uint64_t aval, bval = 0;
    uint32_t enc = 0;

    if (lock) {
        /*
         * LOCK OP [m], b: the atomic operation, the old value in a; SUB as
         * an add of -b, AND as a clear of ~b.
         */
        static const int8_t lse[] = {
            [XTD_ADD] = 0, [XTD_SUB] = 0, [XTD_AND] = 1, [XTD_XOR] = 2,
            [XTD_OR] = 3,
        };
        int src;

        if (!operand(u, in, 2, XTD_T3, &b, &bimm, &bval)) {
            return false;
        }
        bval &= mask;
        src = bimm ? (bval ? const_reg_of(u, in, XTD_T3, bval) : A64_ZR) : b;
        /*
         * Into x6 (which the address doesn't use) from x14, which it may:
         * RIP-relative, or a wide offset.
         */
        if (op == XTD_SUB) {
            emit(u, a64_addsub_r(2, true, 6, A64_ZR, src, A64_LSL, 0));
            src = 6;
        } else if (op == XTD_AND) {
            emit(u, a64_orn(true, 6, A64_ZR, src));
            src = 6;
        } else if (src == XTD_K) {
            emit(u, a64_mov_r(true, 6, XTD_K));
            src = 6;
        }
        if (!atomic_rmw(u, in, ot, lse[op], src, XTD_T1)) {
            return false;
        }
        a = XTD_T1;
    } else if (!operand(u, in, 1, XTD_T1, &a, &aimm, &aval) || aimm ||
               !operand(u, in, 2, XTD_T3, &b, &bimm, &bval)) {
        return false;
    }
    if (!lock) {
        bval &= mask;
    }
    if (arith && bimm && bval < 4096) {
        emit(u, a64_addsub_i(as, sf, res, a, bval, false));
    } else if (!arith && bimm && a64_limm(bval, sf, &enc)) {
        emit(u, a64_logic_i(lo, sf, res, a, enc));
    } else {
        int bb = bimm ? (bval ? const_reg_of(u, in, XTD_T3, bval) : A64_ZR)
                      : b;

        emit(u, arith ? a64_addsub_r(as, sf, res, a, bb, A64_LSL, 0)
                      : a64_logic_r(lo, sf, res, a, bb));
    }
    if (!lock && !store(u, in, ot, res)) {
        return false;
    }
    if (want & F_NZCV) {
        bool cn = false;

        if (arith && (narrow || !bimm || bval >= 4096)) {
            int bb = bimm ? (bval ? const_reg_of(u, in, XTD_T3, bval)
                                  : A64_ZR) : b;

            if (narrow) {
                u->a_valid = false;
                emit(u, a64_lsl_i(false, XTD_T0, a, nsh));
                emit(u, a64_addsub_r(as | 1, false, A64_ZR, XTD_T0, bb,
                                     A64_LSL, nsh));
            } else {
                emit(u, a64_addsub_r(as | 1, sf, A64_ZR, a, bb, A64_LSL, 0));
            }
        } else if (arith) {
            emit(u, a64_addsub_i(as | 1, sf, A64_ZR, a, bval, false));
        } else if (narrow) {
            u->a_valid = false;
            emit(u, a64_lsl_i(false, XTD_T0, res, nsh));
            cn = logic_flags(u, false, XTD_T0);
        } else {
            cn = logic_flags(u, sf, res);
        }
        /* ADDS: C is CF; SUBS and the compare with zero: !CF. */
        u->c_normal = arith ? op == XTD_ADD : cn;
    }
    if (want & F_P) {
        emit(u, a64_mov_r(sf, XTD_PF, res));
    }
    if (arith && (want & F_A)) {
        af_source(u, a, b, bimm, bval, sf);
    }
    return true;
}

/*
 * XADD [m], r: ADD's to memory, with LOCK its atomic, and its flags, the old
 * value in T1, then into r.  The form with two registers is TCG's.
 */
static bool lower_xadd(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *r = &in->d.op[2];
    MemOp ot = in->d.op[0].ot;

    if ((!(in->ds.prefix & PREFIX_LOCK) && dt_off("xadd")) ||
        (ot == MO_8 && dt_off("bxa")) ||
        !in->d.op[0].has_ea || r->unit != X86_OP_INT || r->has_ea) {
        return NO(u);
    }
    if (!lower_alu_rmw(u, in, XTD_ADD, ot, in->flive & in->fdef)) {
        return false;
    }
    return write_reg(u, in, r->n, ot, XTD_T1);
}

/*
 * LOCK CMPXCHG8B m64 in 32-bit code: CASAL of EDX:EAX (both zero-extended)
 * with ECX:EBX, under a record as a read-modify-write's; then ZF alone,
 * set where the old value equals EDX:EAX, and EDX:EAX the old value (the
 * same where the exchange happened, as TCG's).  A failed compare writes
 * nothing and is then only an acquire load, which an earlier plain store
 * may pass: a full barrier first orders every earlier access before it.
 */
static bool lower_cmpxchg8b(XtdUnit *u, XtdInsn *in)
{
    int base;

    if (!u->c32 || !(in->ds.prefix & PREFIX_LOCK) || !in->d.op[0].has_ea ||
        dt_off("cx8")) {
        return NO(u);
    }
    if (!atomic_address(u, in, &base)) {
        return false;
    }
    atomic_cross(u, in, MO_64, base, XTD_T2);
    emit(u, a64_logic_rs(1, true, XTD_T2, xtd_gpr[R_EAX], xtd_gpr[R_EDX],
                         A64_LSL, 32));
    emit(u, a64_logic_rs(1, true, XTD_T3, xtd_gpr[R_EBX], xtd_gpr[R_ECX],
                         A64_LSL, 32));
    emit(u, 0xd5033bbf);                        /* DMB ISH */
    emit(u, a64_mov_r(true, XTD_T1, XTD_T2));
    record(u);
    emit(u, a64_casal(3, XTD_T1, XTD_T3, base));
    if (in->flive & F_Z) {
        /* ZF: CLZ (old ^ EDX:EAX) is 64 where they are equal. */
        emit(u, a64_logic_r(2, true, XTD_T0, XTD_T1, XTD_T2));
        emit(u, a64_dp1(4, true, XTD_T0, XTD_T0));
        emit(u, a64_lsr_i(true, XTD_T0, XTD_T0, 6));
        emit(u, a64_rmif(XTD_T0, 62, 4));
    }
    emit(u, a64_mov_r(false, xtd_gpr[R_EAX], XTD_T1));
    emit(u, a64_lsr_i(true, xtd_gpr[R_EDX], XTD_T1, 32));
    return true;
}

/*
 * LOCK CMPXCHG [m], r: CASAL of rAX's low OT bits with r, the old value in
 * T1, under a record as LOCK ADD's atomic; then the flags as CMP rAX, old,
 * and rAX the old value where they differ.  CASAL's acquire and release
 * order it as LOCK ADD's when the compare succeeds.  A failed compare
 * writes nothing where x86 writes the old value back, and is then only an
 * acquire load, which an earlier plain store (an RSP-relative one, REP
 * STOS's) may pass.  So after a failed compare, a full barrier and a
 * second attempt, as TCG's: the first wrote nothing and its result is
 * dropped; the second, ordered after every earlier access, is the one that
 * counts.  The test for a failed compare leaves NZCV alone, which the
 * second attempt's record may still need.  A failed compare's write check
 * still happens on the Apple and Qualcomm cores this runs on, so a page
 * that isn't writable faults, and TCG raises the guest's fault.  A
 * high-byte register is TCG's.
 */
static bool lower_cmpxchg(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *r = &in->d.op[2];
    MemOp ot = r->ot;
    bool sf = ot == MO_64;
    int nsh = ot == MO_8 ? 24 : ot == MO_16 ? 16 : 0;
    uint8_t want = in->flive & in->fdef;
    int ax = xtd_gpr[R_EAX], src, base, done;

    if (!(in->ds.prefix & PREFIX_LOCK) || !in->d.op[0].has_ea ||
        r->unit != X86_OP_INT || r->has_ea || dt_off("cmpxchg")) {
        return NO(u);
    }
    src = greg(u, in, r->n, ot);
    if (src < 0 || !atomic_address(u, in, &base)) {
        return NO(u);
    }
    atomic_cross(u, in, ot, base, XTD_T2);
    emit(u, a64_mov_r(true, XTD_T1, ax));
    record(u);
    emit(u, a64_casal(ot, XTD_T1, src, base));

    /* A failed compare: DMB ISH, then the second attempt. */
    emit(u, a64_logic_r(2, sf, XTD_T2, ax, XTD_T1));
    if (nsh) {
        emit(u, a64_lsl_i(false, XTD_T2, XTD_T2, nsh));
    }
    done = u->nc;
    emit(u, a64_cb(false, sf, XTD_T2, 0));
    emit(u, 0xd5033bbf);                        /* DMB ISH */
    emit(u, a64_mov_r(true, XTD_T1, ax));
    record(u);
    emit(u, a64_casal(ot, XTD_T1, src, base));
    u->code[done] = a64_cb(false, sf, XTD_T2, 4 * (u->nc - done));

    /* The compare: Z also selects rAX's 32-bit write below. */
    if ((want & F_NZCV) || ot == MO_32) {
        if (nsh) {
            emit(u, a64_lsl_i(false, XTD_T0, ax, nsh));
            emit(u, a64_addsub_r(3, false, A64_ZR, XTD_T0, XTD_T1, A64_LSL,
                                 nsh));
        } else {
            emit(u, a64_addsub_r(3, sf, A64_ZR, ax, XTD_T1, A64_LSL, 0));
        }
        u->c_normal = false;
    }
    if (want & F_P) {
        emit(u, a64_addsub_r(2, sf, XTD_PF, ax, XTD_T1, A64_LSL, 0));
    }
    if (want & F_A) {
        af_source(u, ax, XTD_T1, false, 0, sf);
    }

    /*
     * rAX: where the compare succeeds the old value equals its low OT
     * bits, so a 64-bit or narrow write of it changes nothing; a 32-bit
     * one would clear the upper half, and is made only where it fails.
     */
    switch (ot) {
    case MO_64:
        emit(u, a64_mov_r(true, ax, XTD_T1));
        break;
    case MO_32:
        emit(u, a64_csel(true, ax, ax, XTD_T1, A64_EQ));
        break;
    default:
        emit(u, a64_bitfield(1, true, ax, XTD_T1, 0, ot == MO_8 ? 7 : 15));
        break;
    }
    return true;
}

/*
 * XCHG r/m, r.  With memory (locked, whether or not it has the prefix):
 * SWPAL of r, the old value into T1 and then r, under a record as LOCK
 * ADD's atomic.  Two registers: the first copied to T1, the second written
 * to the first, T1 to the second, each a write of OT (32 bits
 * zero-extending, as XCHG EAX, EAX does).  A high-byte register is TCG's.
 */
static bool lower_xchg(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *a = &in->d.op[0], *b = &in->d.op[2];
    MemOp ot = b->ot;
    int rb = b->unit == X86_OP_INT && !b->has_ea ? greg(u, in, b->n, ot) : -1;

    if (rb < 0 || a->unit != X86_OP_INT || dt_off("xswap")) {
        return NO(u);
    }
    if (a->has_ea) {
        if (!(in->ds.prefix & PREFIX_LOCK)) {
            return NO(u);
        }
        if (!atomic_rmw(u, in, ot, 8, rb, XTD_T1)) {
            return false;
        }
    } else {
        int ra = greg(u, in, a->n, ot);

        if (ra < 0) {
            return NO(u);
        }
        emit(u, a64_mov_r(true, XTD_T1, ra));
        if (!write_reg(u, in, a->n, ot, rb)) {
            return false;
        }
    }
    return write_reg(u, in, b->n, ot, XTD_T1);
}

/*
 * INT 0x81 where it reads the host's counter (xtd_build_counter): MRS of
 * CNTVCT_EL0 into RAX, as the module's own exit for it does, with no
 * barrier; the flags kept.  Every other INT is TCG's.
 */
static bool lower_int(XtdUnit *u, XtdInsn *in)
{
    if (!xtd_build_counter || !(u->hflags & HF_CS64_MASK) ||
        (uint8_t)in->d.immediate != 0x81 || dt_off("cntvct")) {
        return NO(u);
    }
    emit(u, a64_mrs_cntvct(xtd_gpr[R_EAX]));
    return true;
}

/*
 * RDTSC as TCG's inline form (gen_tsc_counter): the host's counter scaled to
 * the guest's TSC, no less than one above the vCPU's last read, which it
 * then is; rDX:rAX its halves, the flags kept.  Right after LFENCE or MFENCE
 * the counter isn't read before earlier instructions complete.
 */
static bool lower_rdtsc(XtdUnit *u, XtdInsn *in)
{
    uint32_t last = offsetof(CPUX86State, tsc_counter_last);

    QEMU_BUILD_BUG_ON(offsetof(CPUX86State, tsc_counter_last) % 8 ||
                      offsetof(CPUX86State, tsc_counter_last) >= 4096 * 8);
    if (!tcg_tsc_counter) {
        return NO(u);
    }
    if (in > u->insn && in[-1].pc + in[-1].len == in->pc &&
        (in[-1].op == XTD_LFENCE || in[-1].op == XTD_MFENCE)) {
        emit(u, 0xd5033fdf);                    /* ISB */
    }
    emit(u, a64_mrs_cntvct(XTD_T1));
    if (host_counter_shift || host_counter_mult != 1) {
        movi(u, XTD_T2, host_counter_mult);
        if (host_counter_shift) {
            emit(u, a64_umulh(XTD_T3, XTD_T1, XTD_T2));
        }
        emit(u, a64_madd(true, XTD_T1, XTD_T1, XTD_T2, A64_ZR));
        if (host_counter_shift) {
            emit(u, a64_lsr_i(true, XTD_T1, XTD_T1, host_counter_shift));
            emit(u, a64_logic_rs(1, true, XTD_T1, XTD_T1, XTD_T3, A64_LSL,
                                 64 - host_counter_shift));
        }
    }
    /*
     * The greater of it and the last plus one, without the flags.  Both are
     * counts since the host started, far below 2^63, so the difference's
     * sign tells which.
     */
    emit(u, a64_ldst_u(3, true, XTD_T2, XTD_ENV, last));
    emit(u, a64_addsub_i(0, true, XTD_T2, XTD_T2, 1, false));
    if ((cpuinfo & CPUINFO_CSSC) && !dt_off("cssc")) {
        emit(u, a64_umax(XTD_T1, XTD_T1, XTD_T2));
    } else {
        emit(u, a64_addsub_r(2, true, XTD_T3, XTD_T1, XTD_T2, A64_LSL, 0));
        emit(u, a64_logic_rs(0, true, XTD_T3, XTD_T3, XTD_T3, A64_ASR, 63));
        emit(u, a64_addsub_r(2, true, XTD_T1, XTD_T1, XTD_T3, A64_LSL, 0));
    }
    emit(u, a64_ldst_u(3, false, XTD_T1, XTD_ENV, last));
    emit(u, a64_mov_r(false, xtd_gpr[R_EAX], XTD_T1));
    emit(u, a64_lsr_i(true, xtd_gpr[R_EDX], XTD_T1, 32));
    return true;
}

/* ADD/SUB/CMP and the logic group. */
static bool lower_alu(XtdUnit *u, XtdInsn *in, int i)
{
    bool is_cmp = in->op == XTD_CMP || in->op == XTD_TEST;
    MemOp ot = is_cmp ? in->d.op[1].ot : in->d.op[0].ot;
    bool sf = sf_of(ot);
    uint8_t want = in->flive & in->fdef, real = in->freal & in->fdef;
    bool nzcv, pa;

    if ((want & ~real & F_PA) &&
        (exported_soon(u, i) ||
         (!dt_off("joined") && joined_soon(u, i, want & ~real & F_PA)))) {
        real |= want & F_PA;
    }
    nzcv = want & F_NZCV;
    pa = real & F_PA;
    uint8_t later = want & ~real & F_PA;     /* PF/AF for exports only */
    bool narrow = ot < MO_32;
    int a, b = A64_ZR, rd;
    bool aimm, bimm;
    uint64_t aval, bval;
    bool cmp = is_cmp;
    bool mem_dst = in->d.op[0].has_ea && !cmp;
    bool af_done = false;
    bool xzero, ones = false;
    bool pf_own;

    if (lower_test_branch(u, in, i, ot)) {
        return true;
    }
    if (mem_dst && (want || (in->ds.prefix & PREFIX_LOCK))) {
        return lower_alu_rmw(u, in, in->op, ot, want);
    }
    if (narrow && (nzcv || pa || later)) {
        return lower_alu_narrow(u, in, is_cmp, ot, want, real);
    }
    if (cmp && !nzcv && !pa && !later) {
        /*
         * Nothing it computes is read, but a memory operand is still
         * loaded, for its fault: a stack probe (TEST [r], r before
         * another compare) has the stack grow by it.
         */
        int m = in->d.op[1].has_ea ? 1 : in->d.op[2].has_ea ? 2 : 0;

        return !m || operand(u, in, m, XTD_T1, &a, &aimm, &aval);
    }
    if (!operand(u, in, 1, later ? XTD_DOP : XTD_T1, &a, &aimm, &aval) ||
        aimm ||
        !operand(u, in, 2, later ? XTD_DOP : XTD_T2, &b, &bimm, &bval)) {
        return NO(u);
    }
    if (bimm && !sf) {
        bval = (uint32_t)bval;      /* a W-form operation's immediate */
    }
    /*
     * A compare whose PF an export may read writes PF's source itself:
     * SUBS or ANDS for CMP or TST, SUBS r, #0 for TEST r, r's compare with
     * zero.  No more instructions, and nothing to make later.
     */
    pf_own = cmp && !pa && (later & F_P) && !dt_off("cmppf");
    if (pf_own) {
        later &= ~F_P;
    }
    rd = cmp ? (pa || pf_own ? XTD_PF : A64_ZR)
             : (in->d.op[0].has_ea || narrow ? (b == XTD_T2 ? XTD_T3 : XTD_T2)
                : greg(u, in, in->d.op[0].n, ot));
    if (rd < 0) {
        return NO(u);
    }
    /*
     * x86's idioms whose result doesn't depend on the register's value:
     * XOR r, r, SUB r, r and AND r, 0 are 0; OR r, -1 is all ones.  The
     * result from the zero register (MOV from WZR, which no core waits on;
     * EOR r, r would wait for r's last writer), or MOVN.  Flags that only
     * an export reads are deferred as the operation's on zero (AF is
     * undefined after a logic operation), so a later producer drops them.
     */
    xzero = in->op == XTD_XOR && !narrow && !bimm && a == b && rd == a &&
            !in->d.op[0].has_ea && !dt_off("xorzero");
    if (!narrow && !in->d.op[0].has_ea && rd == a && !dt_off("zeroops")) {
        uint64_t m = sf ? ~0ull : 0xffffffffull;

        xzero |= (in->op == XTD_SUB && !bimm && a == b) ||
                 (in->op == XTD_AND && bimm && !(bval & m));
        ones = in->op == XTD_OR && bimm && (bval & m) == m;
    }
    if (xzero) {
        a = b = A64_ZR;
        bimm = false;
        if (!(in->freal & in->fdef)) {
            emit(u, a64_mov_r(false, rd, A64_ZR));
            if (in->op == XTD_SUB && want) {
                defer(u, want, 0, sf, A64_ZR, A64_ZR, rd, false, 0, 0);
            } else if (want & ~F_A) {
                defer(u, want & ~F_A, 2, sf, A64_ZR, A64_ZR, rd, false, 0, 0);
            }
            return true;
        }
    }
    if (ones) {
        a = A64_ZR;
    }
    /*
     * A destination that is a source (add r, x): AF's source a ^ b before
     * the operation when it is read, or if B is the destination (add r, r);
     * else a deferred AF recovers a from the result (kinds 5 and 6).
     */
    if ((in->op == XTD_ADD || in->op == XTD_SUB) &&
        ((rd == a && (real & F_A)) ||
         (!bimm && rd == b && ((real | later) & F_A)))) {
        af_source(u, a, b, bimm, bval & (sf ? ~0ull : 0xffffffffull), sf);
        af_done = true;
        later &= ~F_A;
    }
    switch (in->op) {
    case XTD_ADD:
    case XTD_SUB:
    case XTD_CMP: {
        int o = (in->op == XTD_ADD ? 0 : 2) | (nzcv ? 1 : 0);
        uint64_t neg = -bval & (sf ? ~0ull : 0xffffffffull);

        if (bimm && (bval & 0xfff) == bval) {
            emit(u, a64_addsub_i(o, sf, rd, a, bval, false));
        } else if (bimm && (neg & 0xfff) == neg) {
            /*
             * The other operation with the immediate negated (CMN for CMP):
             * the same result and flags for an immediate other than 0 and
             * the most negative value, which don't get here.
             */
            emit(u, a64_addsub_i(o ^ 2, sf, rd, a, neg, false));
        } else if (bimm) {
            b = const_reg_of(u, in, XTD_T3, bval);
            emit(u, a64_addsub_r(o, sf, rd, a, b, A64_LSL, 0));
            bimm = false;
        } else {
            emit(u, a64_addsub_r(o, sf, rd, a, b, A64_LSL, 0));
        }
        if (nzcv) {
            u->c_normal = in->op == XTD_ADD;
        }
        break;
    }
    default: {
        int o = in->op == XTD_AND || in->op == XTD_TEST ? 0
                : in->op == XTD_OR || xzero ? 1 : 2;
        int rr = rd == A64_ZR && in->op != XTD_TEST ? XTD_T2 : rd;
        uint32_t enc;
        bool cz = false;

        if (xzero && !dt_off("zeroops")) {
            o = nzcv ? 0 : 1;   /* zero's logic flags by ANDS, else MOV */
        }
        if (o == 0 && nzcv) {
            o = 3;          /* ANDS */
        }
        if (ones) {
            movi(u, rr, sf ? ~0ull : 0xffffffffull);
        } else if (o == 3 && (rr == A64_ZR || pf_own) && !bimm && a == b &&
                   !tst_logic()) {
            /* TEST r, r; with PF's source, SUBS x9, r, #0 */
            emit(u, a64_addsub_i(3, sf, rr, a, 0, false));
            cz = true;
        } else if (bimm && a64_limm(bval, sf, &enc)) {
            emit(u, a64_logic_i(o, sf, rr, a, enc));
        } else {
            if (bimm) {
                b = const_reg(u, XTD_T3, bval);
                bimm = false;
            }
            emit(u, a64_logic_r(o, sf, rr, a, b));
        }
        if (nzcv && o != 3) {
            cz = !logic_flags(u, sf, rr);
        }
        if (nzcv) {
            u->c_normal = !cz;      /* ANDS: CF = 0 = C */
        }
        rd = rr;
        break;
    }
    }
    if (pa) {
        pa_sources(u, rd == A64_ZR ? XTD_T2 : rd, a, b, bimm, bval, ot,
                   !af_done);
    }
    if (later) {
        /* Its sources must hold until the export: no temporaries. */
        bool stable = (a < XTD_T0 || a > XTD_T3) && a != XTD_K &&
                      (bimm || ((b < XTD_T0 || b > XTD_T3) && b != XTD_K)) &&
                      (rd == A64_ZR || rd < XTD_T0 || rd > XTD_T3);
        int kind = in->op == XTD_ADD ? 1
                   : in->op == XTD_SUB || in->op == XTD_CMP ? 0 : 2;

        if (rd == a && kind <= 1 && !cmp) {
            kind = kind == 1 ? 5 : 6;       /* a is now the result */
        }
        if (!later) {
            /* AF done above; nothing deferred. */
        } else if (stable) {
            defer(u, later, kind, sf, a, b,
                  rd == A64_ZR || pf_own ? -1 : rd, bimm, bval, 0);
        } else {
            materialize_from(u, later, kind, sf, a, b,
                             rd == A64_ZR || pf_own ? -1 : rd, bimm, bval, 0);
        }
    }
    if (cmp) {
        return true;
    }
    if (mem_dst) {
        return store(u, in, ot, rd);
    }
    if (narrow || ot == MO_32) {
        return narrow ? write_reg(u, in, in->d.op[0].n, ot, rd) : true;
    }
    return true;
}

static bool lower_mov(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *d = &in->d.op[0], *s = &in->d.op[1];
    int r, src;
    bool isimm;
    uint64_t imm;

    if (d->has_ea) {
        /* A store: the source is a register or an immediate. */
        if (!operand(u, in, 1, XTD_T1, &src, &isimm, &imm)) {
            return NO(u);
        }
        if (isimm) {
            if (imm == 0) {
                src = A64_ZR;
            } else if (in->imm_mv) {
                movi_field(u, in, true, XTD_T1, imm);
                src = XTD_T1;
            } else {
                movi(u, XTD_T1, imm);
                src = XTD_T1;
            }
        }
        return store_mov(u, in, d->ot, src);
    }
    r = greg(u, in, d->n, d->ot);
    if (r < 0) {
        /* A high-byte destination: the source into T1, then BFI. */
        if (!operand(u, in, 1, XTD_T1, &src, &isimm, &imm)) {
            return NO(u);
        }
        if (isimm) {
            movi(u, XTD_T1, imm);
            src = XTD_T1;
        }
        return write_reg(u, in, d->n, d->ot, src);
    }
    if (s->unit == X86_OP_IMM) {
        if (in->imm_mv) {
            movi_field(u, in, true, r, s->imm);
            return true;
        }
        if (d->ot == MO_64 || d->ot == MO_32) {
            movi(u, r, d->ot == MO_32 ? (uint32_t)s->imm : s->imm);
            return true;
        }
        movi(u, XTD_T1, s->imm);
        return write_reg(u, in, d->n, d->ot, XTD_T1);
    }
    if (s->has_ea && in->ext == XTD_EXT_SIGN && s->ot < d->ot &&
        d->ot >= MO_32) {
        return load_sx(u, in, s->ot, r, d->ot == MO_64);
    }
    if (s->has_ea) {
        /* Loads zero-extend; a full or zero-extended destination takes it. */
        bool direct = (d->ot == MO_64 || d->ot == MO_32) &&
                      (s->ot == d->ot || in->ext != XTD_EXT_SIGN);
        int t = direct ? r : XTD_T1;

        if (!load(u, in, s->ot, t)) {
            return NO(u);
        }
        if (in->ext == XTD_EXT_SIGN && s->ot < d->ot) {
            /* MOVSX r16, m8: the register's upper bits are kept. */
            emit(u, a64_bitfield(0, false, t, t, 0, (8 << s->ot) - 1));
            return write_reg(u, in, d->n, d->ot, t);
        }
        if (direct && s->ot < MO_32) {
            u->zx_reg = r;      /* MOVZX r32/r64, m8/m16 */
            u->zx_w = 8 << s->ot;
            u->zx_set = true;
        }
        return direct ? true : write_reg(u, in, d->n, d->ot, t);
    }
    src = greg(u, in, s->n, s->ot);
    if (src < 0) {
        if (dt_off("hbyte")) {
            return NO(u);
        }
        /* A high-byte source (MOVZX/MOVSX r, AH; MOV r8, AH): into T2. */
        emit(u, a64_bitfield(2, true, XTD_T2, xtd_gpr[s->n - 4], 8, 15));
        src = XTD_T2;
    }
    if (s->ot < d->ot && in->ext != XTD_EXT_NONE) {
        emit(u, a64_bitfield(in->ext == XTD_EXT_SIGN ? 0 : 2,
                             d->ot == MO_64, d->ot >= MO_32 ? r : XTD_T1,
                             src, 0, (8 << s->ot) - 1));
        return d->ot >= MO_32 ? true
                              : write_reg(u, in, d->n, d->ot, XTD_T1);
    }
    return write_reg(u, in, d->n, d->ot, src);
}

/* 32-bit code's LEA of a base or an index, formed in R itself. */
static void lea32(XtdUnit *u, const XtdInsn *in, int r)
{
    const AddressParts *m = &in->d.mem;
    int64_t disp = (int32_t)m->disp;
    int v = m->base >= 0 ? xtd_gpr[m->base] : -1, imm;
    bool sub, shift, one = !in->disp_mv && add_imm(disp, &sub, &imm, &shift);

    if (m->index >= 0 && v >= 0) {
        emit(u, a64_addsub_r(0, false, r, v, xtd_gpr[m->index], A64_LSL,
                             m->scale));
        v = r;
    } else if (m->index >= 0 && m->scale == 0) {
        v = xtd_gpr[m->index];
    } else if (m->index >= 0 && one) {
        emit(u, a64_lsl_i(false, r, xtd_gpr[m->index], m->scale));
        v = r;
    }
    if (!one) {
        disp_const(u, in);
        emit(u, v >= 0 ? a64_addsub_r(0, false, r, v, XTD_K, A64_LSL, 0)
                       : a64_addsub_r(0, false, r, XTD_K, xtd_gpr[m->index],
                                      A64_LSL, m->scale));
    } else if (disp || v != r) {
        emit(u, a64_addsub_i(sub ? 2 : 0, false, r, v, imm, shift));
    }
}

/*
 * LEA of a 16-bit register: the sum's low 16 bits, whatever the address's
 * width.  A constant that moves with its image is TCG's.
 */
static bool lea16(XtdUnit *u, const XtdInsn *in)
{
    const AddressParts *m = &in->d.mem;
    int a = A64_ZR;

    if (m->base == -2 || in->disp_mv || dt_off("lea16")) {
        return NO(u);
    }
    if ((uint16_t)m->disp || (m->base < 0 && m->index < 0)) {
        movi(u, XTD_T2, (uint16_t)m->disp);
        a = XTD_T2;
    }
    if (m->base >= 0) {
        emit(u, a64_addsub_r(0, false, XTD_T2, xtd_gpr[m->base], a, A64_LSL,
                             0));
        a = XTD_T2;
    }
    if (m->index >= 0) {
        emit(u, a64_addsub_r(0, false, XTD_T2, a, xtd_gpr[m->index], A64_LSL,
                             m->scale));
    }
    return write_reg(u, in, in->d.op[0].n, MO_16, XTD_T2);
}

static bool lower_lea(XtdUnit *u, XtdInsn *in)
{
    const AddressParts *m = &in->d.mem;
    /*
     * 32-bit addressing: the address's low 32 bits, zero-extended into a
     * 64-bit destination, which a 32-bit LEA of the 64-bit address gives.
     */
    MemOp ot = in->ds.aflag == MO_32 ? MO_32 : in->d.op[0].ot;
    int r = greg(u, in, in->d.op[0].n, ot);
    int base, off;
    bool ordered;

    /*
     * Declined: 16-bit addressing; in 64-bit code a segment override,
     * whose base address() would add, which LEA doesn't (32-bit code's
     * address32 leaves a LEA's segment out).
     */
    if (r < 0 || in->ds.aflag == MO_16 ||
        (in->ds.override >= 0 && !u->c32)) {
        return NO(u);
    }
    if (in->d.op[0].ot < MO_32) {
        return lea16(u, in);
    }
    if (m->base >= 0 && m->index >= 0 && m->disp == 0) {
        emit(u, a64_addsub_r(0, ot == MO_64, r, xtd_gpr[m->base],
                             xtd_gpr[m->index], A64_LSL, m->scale));
        if ((ot == MO_64 || u->c32) && in->d.op[0].n != m->base &&
            in->d.op[0].n != m->index && m->base != m->index) {
            /*
             * Later accesses at [base + index] use the result (not x + x:
             * arithmetic, not an address).
             */
            u->l_valid = u->a_new = true;
            u->l_base = m->base;
            u->l_index = m->index;
            u->l_scale = m->scale;
            u->l_reg = r;
            u->l_dst = in->d.op[0].n;
        }
        return true;
    }
    if (m->base >= 0 && m->index < 0 && m->disp > -4096 && m->disp < 4096) {
        /* base + disp: one ADD or SUB (a LEA ignores segments). */
        emit(u, a64_addsub_i(m->disp < 0 ? 2 : 0, ot == MO_64, r,
                             xtd_gpr[m->base],
                             m->disp < 0 ? -m->disp : m->disp, false));
        return true;
    }
    if (m->base == -2 && ot == MO_64) {
        /* RIP-relative: the constant, from the pool, straight into r. */
        add_fix(u, 3, -1, -1, add_rip_lit(u, m->disp));
        emit(u, a64_ldr_lit(r, 0));
        return true;
    }
    if (u->c32 && in->ds.aflag == MO_32 && !dt_off("lea32") &&
        (m->base >= 0 || m->index >= 0)) {
        lea32(u, in, r);
        return true;
    }
    if (!address(u, in, &base, &off, &ordered)) {
        return NO(u);
    }
    if (off >= 0) {
        emit(u, a64_addsub_i(0, ot == MO_64, r, base, off, false));
    } else {
        emit(u, a64_addsub_i(2, ot == MO_64, r, base, -off, false));
    }
    return true;
}

static bool lower_imul(XtdUnit *u, XtdInsn *in, int i)
{
    MemOp ot = in->d.op[0].ot;
    int a, b, r = greg(u, in, in->d.op[0].n, ot), ra = A64_ZR;
    bool aimm, bimm;
    uint64_t av, bv;
    XtdInsn *nx = i + 1 < u->n ? &u->insn[i + 1] : NULL;

    if (r < 0 || (ot < MO_32 && dt_off("w16")) ||
        !operand(u, in, 1, XTD_T1, &a, &aimm, &av) || aimm ||
        !operand(u, in, 2, XTD_T2, &b, &bimm, &bv)) {
        return NO(u);
    }
    if (ot == MO_16) {
        /* The words sign-extended: CF = OF = the product isn't one. */
        bool cf = in->flive & in->fdef & (F_C | F_O);

        if (bimm) {
            b = const_reg(u, XTD_T2, (uint32_t)(int16_t)bv);
        } else if (cf) {
            emit(u, a64_bitfield(0, false, XTD_T2, b, 0, 15));
            b = XTD_T2;
        }
        if (cf) {
            emit(u, a64_bitfield(0, false, XTD_T1, a, 0, 15));
            a = XTD_T1;
        }
        emit(u, a64_madd(false, XTD_T3, a, b, A64_ZR));
        if (cf) {
            emit(u, a64_addsub_x(3, false, A64_ZR, XTD_T3, XTD_T3, 5));
            emit(u, a64_ccmp_i(true, A64_ZR, 1, 3, A64_EQ));
            u->c_normal = true;
        }
        return write_reg(u, in, in->d.op[0].n, ot, XTD_T3);
    }
    if (bimm) {
        b = const_reg(u, XTD_T2, ot == MO_32 ? (uint32_t)bv : bv);
    }
    if (in->flive & in->fdef & (F_C | F_O)) {
        /*
         * CF = OF = the product doesn't fit: the high half isn't the low
         * half's sign (64), or the 64-bit product isn't its low 32 bits
         * sign-extended (32); then CCMP sets C and V to that (C is CF).
         * SF, ZF, PF and AF are undefined and left.
         */
        if (ot == MO_64) {
            emit(u, a64_smulh(XTD_T3, a, b));
            emit(u, a64_madd(true, r, a, b, A64_ZR));
            emit(u, a64_addsub_r(3, true, A64_ZR, XTD_T3, r, A64_ASR, 63));
        } else {
            emit(u, a64_smull(XTD_T3, a, b));
            emit(u, a64_addsub_x(3, true, A64_ZR, XTD_T3, XTD_T3, 6));
            emit(u, a64_mov_r(false, r, XTD_T3));
        }
        emit(u, a64_ccmp_i(true, A64_ZR, 1, 3, A64_EQ));
        u->c_normal = true;
        return true;
    }
    /*
     * IMUL r, x; ADD r, y with the ADD's flags dead: one MADD (the
     * product alone is never observable: no access between).
     */
    if (nx && in->ft == i + 1 && nx->op == XTD_ADD && !nx->join &&
        !(nx->flive & nx->fdef) && !nx->d.op[0].has_ea &&
        nx->d.op[0].n == in->d.op[0].n && nx->d.op[0].ot == ot &&
        nx->d.op[1].unit == X86_OP_INT && !nx->d.op[1].has_ea &&
        nx->d.op[1].n == in->d.op[0].n &&
        nx->d.op[2].unit == X86_OP_INT && !nx->d.op[2].has_ea &&
        nx->d.op[2].n != in->d.op[0].n &&
        greg(u, nx, nx->d.op[2].n, ot) >= 0) {
        ra = greg(u, nx, nx->d.op[2].n, ot);
        u->skip_next = true;
    }
    emit(u, a64_madd(ot == MO_64, r, a, b, ra));
    return true;
}

/* Sign-extend the low 8 or 16 bits of RN into RD (W). */
static uint32_t a64_sxt(int rd, int rn, MemOp ot)
{
    return a64_bitfield(0, false, rd, rn, 0, ot == MO_8 ? 7 : 15);
}

/*
 * The source of a one-operand read-modify-write (INC, DEC, NEG, NOT, a
 * shift): loaded into T1 (zero-extended) from memory, a high byte moved
 * there, or the register.
 */
static bool rmw_src(XtdUnit *u, XtdInsn *in, MemOp ot, int *a)
{
    if (in->d.op[0].has_ea) {
        if (!load(u, in, ot, XTD_T1)) {
            return NO(u);
        }
        *a = XTD_T1;
        return true;
    }
    *a = greg(u, in, in->d.op[0].n, ot);
    if (*a < 0) {
        if (dt_off("hbyte")) {
            return NO(u);
        }
        emit(u, a64_bitfield(2, true, XTD_T1, xtd_gpr[in->d.op[0].n - 4], 8,
                             15));
        *a = XTD_T1;
    }
    return true;
}

/* The result of a one-operand read-modify-write, from RES. */
static bool rmw_out(XtdUnit *u, XtdInsn *in, MemOp ot, int res)
{
    if (in->d.op[0].has_ea) {
        return store(u, in, ot, res);
    }
    return write_reg(u, in, in->d.op[0].n, ot, res);
}


/*
 * INC/DEC: CF kept.  8/16 bits: SETF8/SETF16 on the sign-extended operand
 * plus or minus one give N, Z and V and leave C.  32/64: ADDS/SUBS, C saved
 * around them (CSET, RMIF) while CF is live.  A memory operand's result is
 * stored before any flag is written, so that the store's record leaves
 * with the flags as they were.
 */
static bool lower_incdec(XtdUnit *u, XtdInsn *in, int i)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, narrow = ot < MO_32, mem = in->d.op[0].has_ea;
    bool lock = in->ds.prefix & PREFIX_LOCK;
    uint8_t want = in->flive & in->fdef;
    bool nzv = want & (F_Z | F_S | F_O), keep_c = in->flive & F_C;
    int op = in->op == XTD_INC ? 0 : 2;
    uint8_t later = 0;
    uint32_t one = 0;
    int a, r;

    a64_limm(1, sf, &one);
    if (!mem && !narrow && !want) {
        r = greg(u, in, in->d.op[0].n, ot);
        emit(u, a64_addsub_i(op, sf, r, r, 1, false));
        return true;
    }
    if (!mem && !narrow && !dt_off("incpa")) {
        /* PF and AF for the exports alone: a recipe, from the result. */
        later = want & ~in->freal & F_PA;
        if (later && (exported_soon(u, i) || joined_soon(u, i, later))) {
            later = 0;
        }
        want &= ~later;
    }
    if (lock) {
        /* LOCK INC/DEC [m]: an atomic add of 1 or -1, the old value in a. */
        emit(u, a64_movw(op ? 0 : 2, true, 6, op ? 0 : 1, 0));
        if (!atomic_rmw(u, in, ot, 0, 6, XTD_T1)) {
            return false;
        }
        a = XTD_T1;
    } else if (!rmw_src(u, in, ot, &a)) {
        return false;
    }
    if (narrow) {
        /* T3 = the sign-extended operand +/- 1: its low bits the result. */
        emit(u, a64_sxt(XTD_T3, a, ot));
        emit(u, a64_addsub_i(op, false, XTD_T3, XTD_T3, 1, false));
        if (mem && !lock && !store(u, in, ot, XTD_T3)) {
            return false;
        }
        if (want & F_A) {
            emit(u, a64_logic_i(2, false, XTD_AF, a, one));
        }
        if (nzv) {
            emit(u, a64_setf(ot == MO_16, XTD_T3));
        }
        if (want & F_P) {
            emit(u, a64_mov_r(false, XTD_PF, XTD_T3));
        }
        return mem || write_reg(u, in, in->d.op[0].n, ot, XTD_T3);
    }
    r = mem ? XTD_T2 : greg(u, in, in->d.op[0].n, ot);
    if (mem) {
        emit(u, a64_addsub_i(op, sf, r, a, 1, false));
        if (!lock && !store(u, in, ot, r)) {
            return false;
        }
    } else if (want & F_A) {
        emit(u, a64_logic_i(2, sf, XTD_AF, a, one));
    }
    if (nzv) {
        if (keep_c) {
            emit(u, a64_csinc(false, XTD_T3, A64_ZR, A64_ZR, A64_LO));
        }
        emit(u, a64_addsub_i(op | 1, sf, mem ? A64_ZR : r, a, 1, false));
        if (keep_c) {
            emit(u, a64_rmif(XTD_T3, 63, 2));
        }
    } else if (!mem) {
        emit(u, a64_addsub_i(op, sf, r, a, 1, false));
    }
    if (mem && (want & F_A)) {
        emit(u, a64_logic_i(2, sf, XTD_AF, a, one));
    }
    if (want & F_P) {
        emit(u, a64_mov_r(sf, XTD_PF, r));
    }
    if (later) {
        defer(u, later, op ? 6 : 5, sf, r, -1, -1, true, 1, 0);
    }
    return true;
}

/*
 * NEG: the flags of 0 - a (NEGS: C is !CF, the convention's).  NOT: no
 * flags.  Memory operands: stored first, as INC's.
 */
static bool lower_neg(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, narrow = ot < MO_32, mem = in->d.op[0].has_ea;
    uint8_t want = in->flive & in->fdef;
    int nsh = narrow ? (ot == MO_8 ? 24 : 16) : 0;
    int a, r;

    if (!rmw_src(u, in, ot, &a)) {
        return false;
    }
    r = mem || narrow ? XTD_T2 : a;
    if (!mem && (want & F_A)) {
        emit(u, a64_mov_r(sf, XTD_AF, a));      /* AF's source: 0 ^ a */
    }
    if (want & F_NZCV) {
        if (mem) {
            emit(u, a64_addsub_r(2, sf, r, A64_ZR, a, A64_LSL, 0));
            if (!store(u, in, ot, r)) {
                return false;
            }
        }
        if (narrow && a != XTD_T1 && !dt_off("narrowng")) {
            /*
             * NEGS of a, the register itself, at the top of 32 bits: the
             * narrow result's flags and the result in bits NSH-31, merged
             * back from there.
             */
            emit(u, a64_addsub_r(3, false, XTD_T3, A64_ZR, a, A64_LSL, nsh));
            u->c_normal = false;
            if (want & F_P) {
                emit(u, a64_lsr_i(false, XTD_PF, XTD_T3, nsh));
            }
            emit(u, a64_bitfield(1, true, a, XTD_T3, nsh, 31));
            return true;
        }
        if (narrow) {
            emit(u, a64_lsl_i(false, XTD_T3, a, nsh));
            emit(u, a64_addsub_r(3, false, A64_ZR, A64_ZR, XTD_T3, A64_LSL,
                                 0));
            if (!mem) {
                emit(u, a64_addsub_r(2, false, r, A64_ZR, a, A64_LSL, 0));
            }
        } else {
            emit(u, a64_addsub_r(3, sf, mem ? A64_ZR : r, A64_ZR, a, A64_LSL,
                                 0));
        }
        u->c_normal = false;
    } else {
        emit(u, a64_addsub_r(2, sf, r, A64_ZR, a, A64_LSL, 0));
        if (mem && !store(u, in, ot, r)) {
            return false;
        }
    }
    if (mem && (want & F_A)) {
        emit(u, a64_mov_r(sf, XTD_AF, a));
    }
    if (want & F_P) {
        emit(u, a64_mov_r(sf, XTD_PF, r));
    }
    return mem || !narrow || write_reg(u, in, in->d.op[0].n, ot, r);
}

static bool lower_not(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    int a, r;

    if (!rmw_src(u, in, ot, &a)) {
        return false;
    }
    r = in->d.op[0].has_ea || ot < MO_32 ? XTD_T2 : a;
    /* MOV r, s; NOT r: MVN r, s (the MOV fused into it). */
    emit(u, a64_orn(ot == MO_64, r, A64_ZR,
                    r == u->fuse_reg ? u->fuse_src : a));
    return r == a || rmw_out(u, in, ot, r);
}

/* SETcc r/m8. */
/*
 * PF without NZCV, which holds the other flags: into T, the low byte's odd
 * parity in bit 0 (PF's complement), by three EORs; after a floating point
 * compare XTD_PF itself, 0 or 1, is that bit.  The register holding it.
 */
static int pf_odd(XtdUnit *u, int t)
{
    if (u->pf_bool) {
        return XTD_PF;
    }
    emit(u, a64_logic_rs(2, false, t, XTD_PF, XTD_PF, 1, 4));
    emit(u, a64_logic_rs(2, false, t, t, t, 1, 2));
    emit(u, a64_logic_rs(2, false, t, t, t, 1, 1));
    return t;
}

static bool lower_setcc(XtdUnit *u, XtdInsn *in)
{
    int cond, cc = in->d.b & 0xf;

    if (cc == 10 || cc == 11) {
        /* SETP, SETNP: bit 0 of the odd parity, inverted for SETP. */
        uint32_t enc = 0;
        int p = pf_odd(u, XTD_T2);

        a64_limm(1, false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T2, p, enc));
        if (cc == 10) {
            emit(u, a64_logic_i(2, false, XTD_T2, XTD_T2, enc));
        }
        return rmw_out(u, in, MO_8, XTD_T2);
    }
    if (!a64_cond(u, cc, &cond)) {
        return false;
    }
    emit(u, a64_csinc(false, XTD_T2, A64_ZR, A64_ZR, cond ^ 1));
    return rmw_out(u, in, MO_8, XTD_T2);
}

/*
 * BT, BTC, BTS and BTR of memory with the bit a register, whose bits above
 * the operand's width select the word (signed), or, the last three, an
 * immediate; 32 and 64 bits.  Locked: an LSE operation.  The flags last,
 * so that an access's record leaves with them as they were.
 */
static bool lower_bt_mem(XtdUnit *u, XtdInsn *in)
{
    static const int8_t lse[] = {
        [XTD_BTR] = 1, [XTD_BTC] = 2, [XTD_BTS] = 3,
    };
    bool bt = in->op == XTD_BT;
    MemOp ot = in->d.op[bt ? 1 : 0].ot;
    bool sf = ot == MO_64;
    int base, b, lop = in->op == XTD_BTC ? 2 : 1;
    bool bimm;
    uint64_t bval;
    unsigned bit;

    if (ot < MO_32 || (!u->c32 && dt_off("btmem")) ||
        !operand(u, in, 2, XTD_T1, &b, &bimm, &bval) ||
        !atomic_address(u, in, &base) ||
        base == XTD_T2 || base == XTD_T3) {
        return NO(u);
    }
    bit = bval & (sf ? 63 : 31);
    if (!bimm) {
        if (sf) {
            emit(u, a64_asr_i(true, XTD_T2, b, 6));
        } else {
            /* SBFX: bits 5-31, sign-extended to 64 bits. */
            emit(u, a64_bitfield(0, true, XTD_T2, b, 5, 31));
        }
        emit(u, a64_addsub_r(0, !u->c32, XTD_ADDR, base, XTD_T2, A64_LSL,
                             ot));
        base = XTD_ADDR;
    }
    if (bt) {
        record(u);
        emit(u, ordered_ldst(ot, true, XTD_T3, base, 0));
    } else {
        if (bimm) {
            emit(u, a64_movw(2, sf, XTD_T2, 1u << (bit & 15), bit >> 4));
        } else {
            emit(u, a64_movw(2, false, XTD_T2, 1, 0));
            emit(u, a64_shiftv(0, sf, XTD_T2, XTD_T2, b));
        }
        if (in->ds.prefix & PREFIX_LOCK) {
            atomic_cross(u, in, ot, base, XTD_T3);
        }
        record(u);
        if (in->ds.prefix & PREFIX_LOCK) {
            emit(u, a64_ldopal(ot, lse[in->op], XTD_T2, XTD_T3, base));
        } else {
            emit(u, ordered_ldst(ot, true, XTD_T3, base, 0));
            emit(u, in->op == XTD_BTR
                    ? a64_bic(sf, XTD_T2, XTD_T3, XTD_T2)
                    : a64_logic_r(lop, sf, XTD_T2, XTD_T3, XTD_T2));
            record(u);
            emit(u, ordered_ldst(ot, false, XTD_T2, base, 0));
        }
    }
    if (in->flive & F_C) {
        emit(u, bimm ? a64_bitfield(2, sf, XTD_T3, XTD_T3, bit, bit)
                     : a64_shiftv(1, sf, XTD_T3, XTD_T3, b));
        emit(u, a64_rmif(XTD_T3, 63, 2));
        u->c_normal = true;
    }
    return true;
}

/*
 * BT r/m, imm and BT r, r: CF the bit (RMIF: C itself, the carry normal),
 * ZF kept, the rest undefined and left.  A memory operand with a register
 * offset addresses beyond the operand: lower_bt_mem's.
 */
static bool lower_bt(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o1 = &in->d.op[1], *o2 = &in->d.op[2];
    MemOp ot = o1->ot;
    bool sf = ot == MO_64;
    int a, b;
    bool aimm, bimm;
    uint64_t aval, bval;

    if (o1->has_ea && o2->unit != X86_OP_IMM) {
        return lower_bt_mem(u, in);
    }
    if (ot < MO_32 && dt_off("w16")) {
        return NO(u);
    }
    if (!operand(u, in, 1, XTD_T1, &a, &aimm, &aval) || aimm ||
        !operand(u, in, 2, XTD_T2, &b, &bimm, &bval)) {
        return false;
    }
    if (!(in->flive & F_C)) {
        return true;
    }
    if (bimm) {
        unsigned bit = bval & ((8 << ot) - 1);

        emit(u, a64_bitfield(2, sf, XTD_T3, a, bit, bit));
    } else {
        if (ot == MO_16) {
            emit(u, a64_bitfield(2, false, XTD_T2, b, 0, 3));
            b = XTD_T2;
        }
        emit(u, a64_shiftv(1, sf, XTD_T3, a, b));
    }
    emit(u, a64_rmif(XTD_T3, 63, 2));
    u->c_normal = true;
    return true;
}

/* CBW/CWDE/CDQE: rAX sign-extended; CWD/CDQ/CQO: rDX its sign. */
static bool lower_cbw(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    int ax = xtd_gpr[R_EAX], dx = xtd_gpr[R_EDX];

    if (in->op == XTD_CBW) {
        unsigned bits = (8 << ot) / 2;

        if (ot == MO_16) {
            emit(u, a64_sxt(XTD_T1, ax, MO_8));
            return write_reg(u, in, R_EAX, MO_16, XTD_T1);
        }
        emit(u, a64_bitfield(0, ot == MO_64, ax, ax, 0, bits - 1));
        return true;
    }
    if (ot == MO_16) {
        emit(u, a64_bitfield(0, false, XTD_T1, ax, 15, 15));
        return write_reg(u, in, R_EDX, MO_16, XTD_T1);
    }
    emit(u, a64_asr_i(ot == MO_64, dx, ax, ot == MO_64 ? 63 : 31));
    return true;
}

/*
 * ADC/SBB, 32 and 64 bits: ADCS takes the carry as CF, SBCS as !CF (the
 * convention's), so the carry's polarity is set for each first.
 */
/*
 * ADC/SBB of an 8- or 16-bit register: the operands shifted to the top of
 * 32 bits, ADC's second one with ones below, so that the low bits add to
 * all ones plus the carry and pass it into the operation's lowest bit.
 * ADCS/SBCS give x86's N, C and V; Z is set again from the result (the
 * low bits are left nonzero without a carry): RMIF of (result - 1)'s sign.
 */
static bool lower_adc_narrow(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool adc = in->op == XTD_ADC;
    unsigned sh = ot == MO_8 ? 24 : 16;
    uint32_t low = (1u << sh) - 1, enc = 0;
    uint8_t want = in->flive & in->fdef;
    int a, b;
    bool aimm, bimm;
    uint64_t aval, bval;

    /* The second first: an access may use T1, where a high byte goes. */
    if (!operand(u, in, 2, XTD_T2, &b, &bimm, &bval) ||
        !operand(u, in, 1, XTD_T1, &a, &aimm, &aval) || aimm) {
        return NO(u);
    }
    if (!adc && !bimm && !in->d.op[2].has_ea &&
        in->d.op[1].n == in->d.op[2].n && !dt_off("sbbself")) {
        /*
         * SBB r, r is -CF at any width, and every flag follows CF: SBCS
         * from the zero register gives them at 32 bits (N, Z and V as the
         * narrow result's).  AF's source a ^ a is 0, so AF is the
         * result's bit 4, CF; PF's byte is 0 or 0xff, even either way.
         */
        int t = want & F_P ? XTD_PF : XTD_T3;

        if (u->c_normal) {
            cfinv(u, CF_ADC);
        }
        if (want & F_A) {
            emit(u, a64_mov_r(false, XTD_AF, A64_ZR));
        }
        emit(u, a64_adc(want ? 3 : 2, false, t, A64_ZR, A64_ZR));
        u->c_normal = false;
        return write_reg(u, in, in->d.op[0].n, ot, t);
    }
    emit(u, a64_lsl_i(false, XTD_T1, a, sh));
    if (bimm) {
        movi(u, XTD_T2, (uint32_t)(bval << sh) | (adc ? low : 0));
    } else {
        emit(u, a64_lsl_i(false, XTD_T2, b, sh));
        if (adc) {
            a64_limm(low, false, &enc);
            emit(u, a64_logic_i(1, false, XTD_T2, XTD_T2, enc));
        }
    }
    if (u->c_normal != adc) {
        cfinv(u, CF_ADC);
    }
    if (want & F_A) {
        emit(u, a64_logic_r(2, false, XTD_AF, XTD_T1, XTD_T2));
        emit(u, a64_lsr_i(false, XTD_AF, XTD_AF, sh));
    }
    emit(u, a64_adc((adc ? 0 : 2) | (want ? 1 : 0), false, XTD_T3, XTD_T1,
                    XTD_T2));
    u->c_normal = adc;
    emit(u, a64_lsr_i(false, XTD_T3, XTD_T3, sh));
    if (want & F_Z) {
        emit(u, a64_addsub_i(2, true, XTD_T1, XTD_T3, 1, false));
        emit(u, a64_rmif(XTD_T1, 61, 4));
    }
    if (want & F_P) {
        emit(u, a64_mov_r(false, XTD_PF, XTD_T3));
    }
    return write_reg(u, in, in->d.op[0].n, ot, XTD_T3);
}

/*
 * ADC/SBB [m], b, 32 and 64 bits, not locked: the sum by ADC/SBC, which
 * leave the flags, stored first (the store's record leaves with them as
 * they were, the carry's polarity set before it), then the flags by
 * ADCS/SBCS of the same operands into the zero register.
 */
static bool lower_adc_mem(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, adc = in->op == XTD_ADC;
    uint8_t want = in->flive & in->fdef;
    int a, b;
    bool aimm, bimm;
    uint64_t aval, bval;

    if (ot < MO_32 || (in->ds.prefix & PREFIX_LOCK) || dt_off("cymem") ||
        !operand(u, in, 1, XTD_T1, &a, &aimm, &aval) || aimm ||
        !operand(u, in, 2, XTD_T3, &b, &bimm, &bval)) {
        return NO(u);
    }
    if (bimm) {
        bval = sf ? bval : (uint32_t)bval;
        b = bval ? const_reg(u, XTD_T3, bval) : A64_ZR;
    }
    if (u->c_normal != adc) {
        cfinv(u, CF_ADC);
        u->c_normal = adc;
    }
    emit(u, a64_adc(adc ? 0 : 2, sf, XTD_T2, a, b));
    if (!store(u, in, ot, XTD_T2)) {
        return false;
    }
    if (bimm && bval) {
        b = const_reg(u, XTD_T3, bval);     /* the address may have used K */
    }
    if (want) {
        emit(u, a64_adc(adc ? 1 : 3, sf, A64_ZR, a, b));
    }
    if (want & F_P) {
        emit(u, a64_mov_r(sf, XTD_PF, XTD_T2));
    }
    if (want & F_A) {
        emit(u, a64_logic_r(2, sf, XTD_AF, a, b));
    }
    return true;
}

static bool lower_adc(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, adc = in->op == XTD_ADC;
    uint8_t want = in->flive & in->fdef;
    int a, b, r;
    bool aimm, bimm;
    uint64_t aval, bval;

    if (in->d.op[0].has_ea) {
        return lower_adc_mem(u, in);
    }
    if (ot < MO_32) {
        return lower_adc_narrow(u, in);
    }
    r = greg(u, in, in->d.op[0].n, ot);
    if (!operand(u, in, 1, XTD_T1, &a, &aimm, &aval) || aimm ||
        !operand(u, in, 2, XTD_T2, &b, &bimm, &bval)) {
        return false;
    }
    if (bimm) {
        bval = sf ? bval : (uint32_t)bval;
        b = bval ? const_reg(u, XTD_T2, bval) : A64_ZR;
    }
    if (!adc && !bimm && a == b && !dt_off("zeroops")) {
        a = b = A64_ZR;     /* SBB r, r is -CF: from the zero register */
    }
    if (u->c_normal != adc) {
        cfinv(u, CF_ADC);
    }
    if (want & F_A) {
        emit(u, a64_logic_r(2, sf, XTD_AF, a, b));
    }
    emit(u, a64_adc((adc ? 0 : 2) | (want ? 1 : 0), sf, r, a, b));
    u->c_normal = adc;
    if (want & F_P) {
        emit(u, a64_mov_r(sf, XTD_PF, r));
    }
    return true;
}

/*
 * ROL/ROR of an 8- or 16-bit operand, as TCG does it: the value replicated
 * to 32 bits and rotated there; CF and OF as lower_rot's, by CL past a CBZ
 * on the masked count, in the carry's polarity there.
 */
static bool lower_rot_narrow(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    unsigned w = 8 << ot;
    unsigned cnt = in->d.op[2].unit == X86_OP_SKIP ? 1
                   : in->d.immediate & 31;
    bool var = in->d.op[2].unit == X86_OP_INT, pol = u->c_normal;
    bool rol = in->op == XTD_ROL, mem = in->d.op[0].has_ea;
    uint8_t live = in->flive & in->fdef;
    int r, cx = xtd_gpr[R_ECX], skip = -1;
    uint32_t enc = 0;

    if (!rmw_src(u, in, ot, &r)) {
        return false;
    }
    if (cnt == 0 && !var) {
        return !mem || store(u, in, ot, r);
    }
    if (r != XTD_T1) {
        a64_limm(w == 8 ? 0xff : 0xffff, false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T1, r, enc));
    }
    emit(u, a64_logic_rs(1, false, XTD_T1, XTD_T1, XTD_T1, A64_LSL, w));
    if (w == 8) {
        emit(u, a64_logic_rs(1, false, XTD_T1, XTD_T1, XTD_T1, A64_LSL, 16));
    }
    if (var) {
        if (rol) {
            emit(u, a64_addsub_r(2, false, XTD_T3, A64_ZR, cx, A64_LSL, 0));
        }
        emit(u, a64_rorv(false, XTD_T2, XTD_T1, rol ? XTD_T3 : cx));
    } else {
        emit(u, a64_ror_i(false, XTD_T2, XTD_T1,
                          rol ? (32 - cnt) & 31 : cnt));
    }
    if (mem && !store(u, in, ot, XTD_T2)) {
        return false;
    }
    if (var && (live & (F_C | F_O))) {
        a64_limm(31, false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T3, cx, enc));
        skip = u->nc;
        emit(u, a64_cb(false, false, XTD_T3, 0));
    }
    if (live & F_C) {
        emit(u, a64_rmif(XTD_T2, rol ? 63 : 30, 2));
        if (var && !pol) {
            cfinv(u, CF_SHIFT);
        }
        u->c_normal = var ? pol : true;
    }
    if (live & F_O) {
        emit(u, a64_logic_r(2, false, XTD_T3, XTD_T1, XTD_T2));
        emit(u, a64_rmif(XTD_T3, w - 1, 1));
    }
    if (skip >= 0) {
        u->code[skip] = a64_cb(false, false, XTD_T3, 4 * (u->nc - skip));
    }
    return mem || write_reg(u, in, in->d.op[0].n, ot, XTD_T2);
}

/*
 * ROL/ROR, 32 and 64 bits: the result into T2, then CF and OF by RMIF as
 * TCG computes them for any nonzero count (CF ROL's bit 0 or ROR's MSB, OF
 * the MSB of the source XOR the result); SF, ZF, PF and AF kept.  By CL, a
 * zero count changes no flag: they are computed past a CBZ on the masked
 * count, in the carry's polarity there.  A memory operand's result is
 * stored before any flag is written, as lower_incdec's; by a zero count too,
 * as x86 does.
 */
static bool lower_rot(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, rol = in->op == XTD_ROL;
    unsigned w = sf ? 64 : 32;
    bool var = in->d.op[2].unit == X86_OP_INT;
    unsigned cnt = in->d.op[2].unit == X86_OP_SKIP ? 1
                   : in->d.immediate & (w - 1);
    uint8_t live = in->flive & in->fdef;
    bool pol = u->c_normal, mem = in->d.op[0].has_ea;
    int r, res, cx = xtd_gpr[R_ECX], skip = -1;

    if (mem && dt_off("rotmem")) {
        return NO(u);
    }
    if (var && (in->d.op[2].n != R_ECX || in->d.op[2].ot != MO_8)) {
        return NO(u);
    }
    if (ot < MO_32) {
        return var && dt_off("nrcl") ? NO(u) : lower_rot_narrow(u, in);
    }
    if (!rmw_src(u, in, ot, &r)) {
        return false;
    }
    /* OF compares the result with the source; else into the register. */
    res = (live & F_O) || mem || dt_off("shreg") ? XTD_T2 : r;
    if (var && rol) {
        emit(u, a64_addsub_r(2, false, XTD_T3, A64_ZR, cx, A64_LSL, 0));
        emit(u, a64_rorv(sf, res, r, XTD_T3));
    } else if (var) {
        emit(u, a64_rorv(sf, res, r, cx));
    } else if (cnt == 0) {
        if (!sf && !mem) {
            emit(u, a64_mov_r(false, r, r));
        }
        return !mem || store(u, in, ot, r);
    } else {
        emit(u, a64_ror_i(sf, res, r, rol ? w - cnt : cnt));
    }
    if (mem && !store(u, in, ot, XTD_T2)) {
        return false;
    }
    if (live & (F_C | F_O)) {
        if (var) {
            uint32_t enc = 0;

            a64_limm(w - 1, false, &enc);
            emit(u, a64_logic_i(0, false, XTD_T3, cx, enc));
            skip = u->nc;
            emit(u, a64_cb(false, false, XTD_T3, 0));
        }
        if (live & F_C) {
            emit(u, a64_rmif(res, rol ? 63 : w - 2, 2));
        }
        if (live & F_O) {
            emit(u, a64_logic_r(2, sf, XTD_T3, r, XTD_T2));
            emit(u, a64_rmif(XTD_T3, w - 1, 1));
        }
        if (live & F_C) {
            if (var && !pol) {
                cfinv(u, CF_SHIFT);
            }
            u->c_normal = var ? pol : true;
        }
        if (skip >= 0) {
            u->code[skip] = a64_cb(false, false, XTD_T3, 4 * (u->nc - skip));
        }
    }
    if (res != r && !mem) {
        emit(u, a64_mov_r(sf, r, XTD_T2));
    }
    return true;
}

/*
 * RCL/RCR by one, 32 and 64 bits, of a register: the carry shifted in, CF
 * the bit shifted out, OF the two top bits' XOR (RCL's the source's, which
 * are its result's MSB and CF; RCR's the result's); the other flags kept.
 */
static bool lower_rc1(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, left = in->op == XTD_RCL;
    unsigned w = sf ? 64 : 32;
    uint8_t live = in->flive & in->fdef;
    int r;

    if (in->d.op[2].unit != X86_OP_SKIP || in->d.op[0].has_ea ||
        ot < MO_32) {
        return NO(u);
    }
    r = greg(u, in, in->d.op[0].n, ot);
    /* CSET T1, CF */
    emit(u, a64_csinc(sf, XTD_T1, A64_ZR, A64_ZR,
                      u->c_normal ? A64_LO : A64_HS));
    if (left) {
        emit(u, a64_logic_rs(1, sf, XTD_T2, XTD_T1, r, A64_LSL, 1));
    } else {
        emit(u, a64_extr(sf, XTD_T2, XTD_T1, r, 1));
    }
    if (live & F_C) {
        emit(u, a64_rmif(r, left ? w - 2 : 63, 2));
        u->c_normal = true;
    }
    if (live & F_O) {
        int t = left ? r : XTD_T2;

        emit(u, a64_logic_rs(2, sf, XTD_T3, t, t, A64_LSL, 1));
        emit(u, a64_rmif(XTD_T3, w - 1, 1));
    }
    emit(u, a64_mov_r(sf, r, XTD_T2));
    return true;
}

/*
 * RCL/RCR of an 8- or 16-bit register by CNT or CL (VAR): CF above the
 * operand, and the W + 1 bits repeated often enough in 64 for any count to
 * leave them whole after one shift right.  CF is the result's bit W; OF the
 * change of the operand's top bit, as TCG computes it for any count, not
 * by a multiple of W + 1, which changes nothing.
 */
static bool lower_rc_narrow(XtdUnit *u, XtdInsn *in, unsigned cnt, bool var)
{
    MemOp ot = in->d.op[0].ot;
    unsigned w = 8 << ot, all = ot == MO_8 ? 36 : 34;
    bool left = in->op == XTD_RCL;
    uint8_t live = in->flive & in->fdef;
    int r, cx = xtd_gpr[R_ECX], skip;
    uint32_t enc = 0;

    if (!rmw_src(u, in, ot, &r)) {
        return false;
    }
    if (r != XTD_T1) {
        emit(u, a64_bitfield(2, false, XTD_T1, r, 0, w - 1));
    }
    emit(u, a64_csinc(false, XTD_T2, A64_ZR, A64_ZR,
                      u->c_normal ? A64_LO : A64_HS));
    emit(u, a64_logic_rs(1, true, XTD_T1, XTD_T1, XTD_T2, A64_LSL, w));
    emit(u, a64_logic_rs(1, true, XTD_T1, XTD_T1, XTD_T1, A64_LSL, w + 1));
    if (ot == MO_8) {
        emit(u, a64_logic_rs(1, true, XTD_T1, XTD_T1, XTD_T1, A64_LSL, 18));
    }
    emit(u, a64_logic_rs(1, true, XTD_T1, XTD_T1, XTD_T1, A64_LSL, w + 1));
    if (var) {
        a64_limm(31, false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T3, cx, enc));
        if (left) {
            movi(u, XTD_T2, all);
            emit(u, a64_addsub_r(2, false, XTD_T3, XTD_T2, XTD_T3, A64_LSL,
                                 0));
        }
        emit(u, a64_shiftv(1, true, XTD_T2, XTD_T1, XTD_T3));
    } else {
        emit(u, a64_lsr_i(true, XTD_T2, XTD_T1, left ? all - cnt : cnt));
    }
    if (live & F_C) {
        emit(u, a64_rmif(XTD_T2, w - 1, 2));
        u->c_normal = true;
    }
    if (live & F_O) {
        skip = -1;
        emit(u, a64_logic_r(2, false, XTD_T1, XTD_T1, XTD_T2));
        if (var) {
            /* Bit N set: a count of N changes nothing. */
            movi(u, XTD_T3, ot == MO_8 ? 0x08040201 : 0x00020001);
            emit(u, a64_shiftv(1, false, XTD_T3, XTD_T3, cx));
            skip = u->nc;
            emit(u, 0);
        }
        emit(u, a64_rmif(XTD_T1, w - 1, 1));
        if (skip >= 0) {
            u->code[skip] = a64_tb(true, XTD_T3, 0, 4 * (u->nc - skip));
        }
    }
    return write_reg(u, in, in->d.op[0].n, ot, XTD_T2);
}

/*
 * RCL/RCR of a register, any width, by any count: 32 and 64 bits from two
 * parts, the operand shifted by the count, and the operand and CF next to
 * it shifted the other way by the width less the count.  CF is the last bit
 * shifted out, OF as lower_rc_narrow's; by CL all of it past a CBZ on the
 * masked count, in the carry's polarity there.
 */
static bool lower_rc(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, left = in->op == XTD_RCL;
    bool var = in->d.op[2].unit == X86_OP_INT, pol = u->c_normal;
    unsigned w = 8 << ot, cnt = rc_count(in);
    uint8_t live = in->flive & in->fdef;
    int r, cx = xtd_gpr[R_ECX], skip = -1;
    uint32_t enc = 0;

    if (ot >= MO_32 && in->d.op[2].unit == X86_OP_SKIP) {
        return lower_rc1(u, in);
    }
    if (in->d.op[0].has_ea || dt_off("rcany") ||
        (var && (in->d.op[2].n != R_ECX || in->d.op[2].ot != MO_8))) {
        return NO(u);
    }
    if (ot < MO_32) {
        return !var && !cnt ? true : lower_rc_narrow(u, in, cnt, var);
    }
    r = greg(u, in, in->d.op[0].n, ot);
    if (!sf && (var || !cnt)) {
        /* A 32-bit result is zero-extended, one by a zero count too. */
        emit(u, a64_mov_r(false, r, r));
    }
    if (!var && !cnt) {
        return true;
    }
    if (var) {
        a64_limm(w - 1, false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T3, cx, enc));
        skip = u->nc;
        emit(u, a64_cb(false, false, XTD_T3, 0));
    }
    /* The operand and CF: CF below it for RCR, above it for RCL. */
    emit(u, a64_csinc(sf, XTD_T1, A64_ZR, A64_ZR,
                      u->c_normal ? A64_LO : A64_HS));
    if (left) {
        emit(u, a64_extr(sf, XTD_T1, XTD_T1, r, 1));
    } else {
        emit(u, a64_logic_rs(1, sf, XTD_T1, XTD_T1, r, A64_LSL, 1));
    }
    if (var) {
        emit(u, a64_addsub_r(2, false, XTD_T2, A64_ZR, XTD_T3, A64_LSL, 0));
        emit(u, a64_shiftv(left ? 1 : 0, sf, XTD_T1, XTD_T1, XTD_T2));
        emit(u, a64_shiftv(left ? 0 : 1, sf, XTD_T2, r, XTD_T3));
        emit(u, a64_logic_r(1, sf, XTD_T2, XTD_T1, XTD_T2));
    } else {
        emit(u, left ? a64_lsr_i(sf, XTD_T1, XTD_T1, w - cnt)
                     : a64_lsl_i(sf, XTD_T1, XTD_T1, w - cnt));
        emit(u, a64_logic_rs(1, sf, XTD_T2, XTD_T1, r,
                             left ? A64_LSL : A64_LSR, cnt));
    }
    if (live & F_C) {
        if (var) {
            emit(u, left ? a64_addsub_r(2, false, XTD_T3, A64_ZR, XTD_T3,
                                        A64_LSL, 0)
                         : a64_addsub_i(2, false, XTD_T3, XTD_T3, 1, false));
            emit(u, a64_shiftv(1, sf, XTD_T3, r, XTD_T3));
            emit(u, a64_rmif(XTD_T3, 63, 2));
            if (!pol) {
                cfinv(u, CF_SHIFT);
            }
        } else {
            emit(u, a64_rmif(r, ((left ? w - cnt : cnt - 1) - 1) & 63, 2));
        }
        u->c_normal = var ? pol : true;
    }
    if (live & F_O) {
        emit(u, a64_logic_r(2, sf, XTD_T1, r, XTD_T2));
        emit(u, a64_rmif(XTD_T1, w - 1, 1));
    }
    emit(u, a64_mov_r(sf, r, XTD_T2));
    if (skip >= 0) {
        u->code[skip] = a64_cb(false, false, XTD_T3, 4 * (u->nc - skip));
    }
    return true;
}

/*
 * BSF/BSR, TZCNT/LZCNT, 32 and 64 bits.  BSF/BSR keep the destination on a
 * zero source (a 32-bit one zero-extended, as TCG writes it), their flags
 * TCG's logic flags of the source (ZF, SF, PF; CF = OF = 0).  TZCNT/LZCNT
 * give the width on a zero source: CF = (source == 0), ZF = (result ==
 * 0), SF = OF = 0, PF from the result.  AF is left (undefined).
 */
static bool lower_bitscan(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    bool cnt = in->op == XTD_TZCNT || in->op == XTD_LZCNT;
    bool fwd = in->op == XTD_BSF || in->op == XTD_TZCNT;
    uint8_t live = in->flive & in->fdef;
    int r = greg(u, in, in->d.op[0].n, ot), s;
    bool simm;
    uint64_t sval;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, cnt ? 1 : 2, XTD_T1, &s, &simm, &sval) || simm) {
        return NO(u);
    }
    if (fwd) {
        emit(u, a64_dp1(0, sf, XTD_T2, s));         /* RBIT */
        emit(u, a64_dp1(4, sf, XTD_T2, XTD_T2));    /* CLZ */
    } else {
        emit(u, a64_dp1(4, sf, XTD_T2, s));
    }
    if (!cnt) {
        if (!fwd) {
            uint32_t enc = 0;

            a64_limm(sf ? 63 : 31, sf, &enc);
            emit(u, a64_logic_i(2, sf, XTD_T2, XTD_T2, enc));
        }
        u->c_normal = logic_flags(u, sf, s);    /* also Z for the CSEL */
        if (live & F_P) {
            emit(u, a64_mov_r(false, XTD_PF, s));
        }
        emit(u, a64_csel(sf, r, XTD_T2, r, A64_NE));
        return true;
    }
    if (live & F_C) {
        emit(u, a64_addsub_i(3, sf, A64_ZR, s, 0, false));
        emit(u, a64_csinc(false, XTD_T3, A64_ZR, A64_ZR, A64_NE));
    }
    if (live & F_NZCV) {
        emit(u, a64_logic_r(3, false, A64_ZR, XTD_T2, XTD_T2));
        u->c_normal = true;
    }
    if (live & F_C) {
        emit(u, a64_rmif(XTD_T3, 63, 2));
    }
    if (live & F_P) {
        emit(u, a64_mov_r(false, XTD_PF, XTD_T2));
    }
    emit(u, a64_mov_r(sf, r, XTD_T2));
    return true;
}

/*
 * POPCNT, 32 and 64 bits: ZF as the source is 0, which the count is too;
 * the other flags 0.  By CSSC's CNT, or AdvSIMD's of the bytes, summed.
 */
static bool lower_popcnt(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    uint8_t live = in->flive & in->fdef;
    int r = greg(u, in, in->d.op[0].n, ot), s;
    bool simm;
    uint64_t sval;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 1, XTD_T1, &s, &simm, &sval) || simm) {
        return NO(u);
    }
    if ((cpuinfo & CPUINFO_CSSC) && !dt_off("cssc")) {
        emit(u, a64_dp1(7, sf, r, s));
    } else {
        emit(u, a64_fmov_gv(true, sf, XTD_VT0, s));
        emit(u, a64_cnt_8b(XTD_VT0, XTD_VT0));
        emit(u, a64_addv_8b(XTD_VT0, XTD_VT0));
        emit(u, a64_fmov_gv(false, false, r, XTD_VT0));
    }
    if (live & F_NZCV) {
        emit(u, a64_logic_r(3, false, A64_ZR, r, r));
        u->c_normal = true;
    }
    if (live & F_PA) {
        emit(u, a64_movw(2, false, XTD_PF, 1, 0));  /* odd parity: PF 0 */
    }
    if (live & F_A) {
        emit(u, a64_mov_r(false, XTD_AF, XTD_PF));
    }
    return true;
}

/*
 * BEXTR: the source shifted right by the control's START (bits 7:0) and
 * masked to its LEN low bits (15:8); a START of the width or more gives 0,
 * a LEN of the width or more the whole.  The flags as a logic result's (as
 * gen_BEXTR's: CF and OF 0, AF undefined), set by BICS.
 */
static bool lower_bextr(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    uint8_t live = in->flive & in->fdef;
    int r = greg(u, in, in->d.op[0].n, ot), s, c;
    bool simm;
    uint64_t sval;
    uint32_t enc = 0;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 1, XTD_T1, &s, &simm, &sval) || simm ||
        !operand(u, in, 2, XTD_T2, &c, &simm, &sval) || simm || c == XTD_T2) {
        return NO(u);
    }
    u->a_valid = false;     /* T0 is a temporary from here */
    a64_limm(0xff, false, &enc);
    emit(u, a64_logic_i(0, false, XTD_T3, c, enc));
    emit(u, a64_shiftv(1, sf, XTD_T2, s, XTD_T3));
    emit(u, a64_addsub_i(3, false, A64_ZR, XTD_T3, sf ? 63 : 31, false));
    emit(u, a64_csel(sf, XTD_T2, XTD_T2, A64_ZR, A64_LS));
    emit(u, a64_bitfield(2, false, XTD_T3, c, 8, 15));
    emit(u, a64_movw(0, sf, XTD_T0, 0, 0));
    emit(u, a64_shiftv(0, sf, XTD_T0, XTD_T0, XTD_T3));
    emit(u, a64_addsub_i(3, false, A64_ZR, XTD_T3, sf ? 63 : 31, false));
    emit(u, a64_csel(sf, XTD_T0, XTD_T0, A64_ZR, A64_LS));
    if (live & F_NZCV) {
        emit(u, a64_bics(sf, r, XTD_T2, XTD_T0));
        u->c_normal = true;
    } else {
        emit(u, a64_bic(sf, r, XTD_T2, XTD_T0));
    }
    if (live & F_P) {
        emit(u, a64_mov_r(false, XTD_PF, r));
    }
    return true;
}

/*
 * BZHI: the source without its bits from the index (bits 7:0 of the second
 * operand) up; an index of the width or more keeps them all, and sets CF.
 * ZF and SF the result's, OF 0, AF left and PF the result's (undefined; as
 * TCG's CC_OP_BMILG).
 */
static bool lower_bzhi(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    uint8_t live = in->flive & in->fdef;
    int r = greg(u, in, in->d.op[0].n, ot), s, c;
    bool simm;
    uint64_t sval;
    uint32_t enc = 0;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 1, XTD_T1, &s, &simm, &sval) || simm ||
        !operand(u, in, 2, XTD_T2, &c, &simm, &sval) || simm || c == XTD_T2) {
        return NO(u);
    }
    a64_limm(0xff, false, &enc);
    emit(u, a64_logic_i(0, false, XTD_T3, c, enc));
    emit(u, a64_movw(0, sf, XTD_T2, 0, 0));
    emit(u, a64_shiftv(0, sf, XTD_T2, XTD_T2, XTD_T3));
    emit(u, a64_addsub_i(3, false, XTD_T3, XTD_T3, sf ? 64 : 32, false));
    /* T3: the index less the width, negative (and C clear) below it. */
    emit(u, a64_csel(sf, XTD_T2, XTD_T2, A64_ZR, A64_LO));
    if (live & F_NZCV) {
        emit(u, a64_bics(sf, r, s, XTD_T2));
        u->c_normal = true;
    } else {
        emit(u, a64_bic(sf, r, s, XTD_T2));
    }
    if (live & F_C) {
        /* CF: not T3's sign. */
        emit(u, a64_orn(false, XTD_T3, A64_ZR, XTD_T3));
        emit(u, a64_rmif(XTD_T3, 30, 2));
    }
    if (live & F_P) {
        emit(u, a64_mov_r(false, XTD_PF, r));
    }
    return true;
}

/*
 * ANDN: the second source and not the first (VEX.vvvv).  The flags as a
 * logic result's (as gen_ANDN's: CF and OF 0, AF undefined), set by BICS.
 */
static bool lower_andn(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    uint8_t live = in->flive & in->fdef;
    int r = greg(u, in, in->d.op[0].n, ot), a, b;
    bool simm;
    uint64_t sval;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 1, XTD_T1, &a, &simm, &sval) || simm ||
        !operand(u, in, 2, XTD_T2, &b, &simm, &sval) || simm) {
        return NO(u);
    }
    if (live & F_NZCV) {
        emit(u, a64_bics(sf, r, b, a));
        u->c_normal = true;
    } else {
        emit(u, a64_bic(sf, r, b, a));
    }
    if (live & F_P) {
        emit(u, a64_mov_r(false, XTD_PF, r));
    }
    return true;
}

/*
 * BLSR, BLSMSK and BLSI: the source without its lowest set bit, the mask up
 * to that bit, and the bit alone.  ZF and SF the result's, OF 0, CF whether
 * the source is zero (BLSI: isn't), AF left and PF the result's (undefined;
 * as TCG's CC_OP_BMILG and CC_OP_BLSI).
 */
static bool lower_bls(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, blsi = in->op == XTD_BLSI;
    uint8_t live = in->flive & in->fdef;
    int r = greg(u, in, in->d.op[0].n, ot), s;
    bool simm;
    uint64_t sval;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 2, XTD_T1, &s, &simm, &sval) || simm) {
        return NO(u);
    }
    if (blsi) {
        emit(u, a64_addsub_r(2, sf, XTD_T2, A64_ZR, s, A64_LSL, 0));
    } else {
        emit(u, a64_addsub_i(2, sf, XTD_T2, s, 1, false));
    }
    if (live & F_C) {
        /* CF in the top bit: ~S & (S - 1), S being zero; S | -S, not. */
        emit(u, blsi ? a64_logic_r(1, sf, XTD_T3, XTD_T2, s)
                     : a64_bic(sf, XTD_T3, XTD_T2, s));
    }
    if (in->op == XTD_BLSMSK) {
        emit(u, a64_logic_r(2, sf, r, s, XTD_T2));
        if (live & F_NZCV) {
            emit(u, a64_logic_r(3, sf, A64_ZR, r, r));
        }
    } else {
        emit(u, a64_logic_r(live & F_NZCV ? 3 : 0, sf, r, s, XTD_T2));
    }
    if (live & F_NZCV) {
        u->c_normal = true;
    }
    if (live & F_C) {
        emit(u, a64_rmif(XTD_T3, sf ? 62 : 30, 2));
    }
    if (live & F_P) {
        emit(u, a64_mov_r(false, XTD_PF, r));
    }
    return true;
}

/*
 * SHLX, SHRX and SARX: LSLV, LSRV and ASRV, which take the count modulo the
 * width as x86 does; no flags.
 */
static bool lower_shx(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    int r = greg(u, in, in->d.op[0].n, ot), s, c;
    bool simm;
    uint64_t sval;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 1, XTD_T1, &s, &simm, &sval) || simm ||
        !operand(u, in, 2, XTD_T2, &c, &simm, &sval) || simm) {
        return NO(u);
    }
    emit(u, a64_shiftv(in->op - XTD_SHLX, ot == MO_64, r, s, c));
    return true;
}

/*
 * MULX: the product of rDX and r/m, its low half to VEX.vvvv, then its high
 * half to the destination, which may be the same register; no flags.
 */
static bool lower_mulx(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    int r = greg(u, in, in->d.op[0].n, ot), lo = xtd_gpr[in->ds.vex_v], b, d;
    bool simm, direct;
    uint64_t sval;

    if (ot < MO_32 || r < 0 || lo == XTD_RSP ||
        !operand(u, in, 1, XTD_T1, &b, &simm, &sval) || simm ||
        !operand(u, in, 2, XTD_T2, &d, &simm, &sval) || simm) {
        return NO(u);
    }
    if (ot == MO_32) {
        emit(u, a64_umull(XTD_T2, b, d));
        emit(u, a64_mov_r(false, lo, XTD_T2));
        emit(u, a64_lsr_i(true, r, XTD_T2, 32));
        return true;
    }
    direct = r == lo || (r != b && r != d);
    emit(u, a64_umulh(direct ? r : XTD_T2, b, d));
    if (r != lo) {
        emit(u, a64_madd(true, lo, b, d, A64_ZR));
        if (!direct) {
            emit(u, a64_mov_r(true, r, XTD_T2));
        }
    }
    return true;
}

/*
 * ADCX and ADOX: ADC with CF, or OF, as its carry in and out, the other
 * flags kept.  ADCX is ADCS if none of NZCV's others is live, and if only
 * OF is, ADCS between saving V and putting it back.  Otherwise
 * the sum leaves the flags, and the carry out of its top bit, the majority
 * of a, b and the sum's complement there, goes into C or V by RMIF.
 */
static bool lower_adcox(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, cx = in->op == XTD_ADCX;
    bool want = in->flive & in->fdef;
    uint8_t keep = in->flive & F_NZCV & ~in->fdef;
    int r = greg(u, in, in->d.op[0].n, ot), a, b;
    bool simm;
    uint64_t sval;

    if (ot < MO_32 || r < 0 ||
        !operand(u, in, 1, XTD_T1, &a, &simm, &sval) || simm ||
        !operand(u, in, 2, XTD_T2, &b, &simm, &sval) || simm) {
        return NO(u);
    }
    if (cx && !u->c_normal) {
        cfinv(u, CF_ADC);
        u->c_normal = true;
    }
    if (cx && !(want && keep)) {
        emit(u, a64_adc(want ? 1 : 0, sf, r, a, b));
        return true;
    }
    if (cx && !(keep & (F_Z | F_S)) && !dt_off("adcxof")) {
        emit(u, a64_csinc(false, XTD_T3, A64_ZR, A64_ZR, A64_VC));
        emit(u, a64_adc(1, sf, r, a, b));
        emit(u, a64_rmif(XTD_T3, 0, 1));
        return true;
    }
    if (want) {
        emit(u, a64_logic_r(0, sf, XTD_T1, a, b));
        emit(u, a64_logic_r(1, sf, XTD_T3, a, b));
    }
    if (cx) {
        emit(u, a64_adc(0, sf, r, a, b));
    } else {
        emit(u, a64_addsub_r(0, sf, r, a, b, A64_LSL, 0));
        emit(u, a64_csinc(sf, r, r, r, A64_VC));
    }
    if (want) {
        emit(u, a64_bic(sf, XTD_T3, XTD_T3, r));
        emit(u, a64_logic_r(1, sf, XTD_T1, XTD_T1, XTD_T3));
        emit(u, a64_rmif(XTD_T1, (sf ? 63 : 31) - cx, cx ? 2 : 1));
    }
    return true;
}

/* CRC32: the CRC-32C of the source's bytes; no flags. */
static bool lower_crc32(XtdUnit *u, XtdInsn *in)
{
    int r = greg(u, in, in->d.op[0].n, MO_32), s;
    bool simm;
    uint64_t sval;

    if (r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 2, XTD_T1, &s, &simm, &sval) || simm) {
        return NO(u);
    }
    emit(u, a64_crc32c(in->d.op[2].ot, r, r, s));
    return true;
}

/* RORX: the source rotated right by the immediate; no flags. */
static bool lower_rorx(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    int r = greg(u, in, in->d.op[0].n, ot), s;
    bool simm;
    uint64_t sval;

    if (ot < MO_32 || r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 1, XTD_T1, &s, &simm, &sval) || simm) {
        return NO(u);
    }
    emit(u, a64_ror_i(sf, r, s, in->d.immediate & (sf ? 63 : 31)));
    return true;
}

/* BSWAP r32/r64, and MOVBE (gen_MOVBE's other forms): a load or a store. */
static bool lower_bswap(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    int op = ot == MO_64 ? 3 : ot == MO_32 ? 2 : 1, r, s;
    bool simm;
    uint64_t sval;

    if (in->d.op[0].has_ea) {
        if (dt_off("movbe") || in->d.op[1].unit != X86_OP_INT ||
            !operand(u, in, 1, XTD_T1, &s, &simm, &sval)) {
            return NO(u);
        }
        emit(u, a64_dp1(op, ot == MO_64, XTD_T1, s));
        return store(u, in, ot, XTD_T1);
    }
    if (in->d.op[1].has_ea) {
        r = greg(u, in, in->d.op[0].n, ot);
        if (dt_off("movbe") || r < 0 || !load(u, in, ot, XTD_T1)) {
            return NO(u);
        }
        emit(u, a64_dp1(op, ot == MO_64, ot == MO_16 ? XTD_T1 : r, XTD_T1));
        return ot == MO_16 ? write_reg(u, in, in->d.op[0].n, ot, XTD_T1)
                           : true;
    }
    if (ot < MO_32 || in->d.op[0].has_ea || in->d.op[1].has_ea ||
        in->d.op[1].unit != X86_OP_INT || in->d.op[1].n != in->d.op[0].n) {
        return NO(u);
    }
    r = greg(u, in, in->d.op[0].n, ot);
    emit(u, a64_dp1(ot == MO_64 ? 3 : 2, ot == MO_64, r, r));
    return true;
}

/*
 * MUL and one-operand IMUL, 32 and 64 bits: rDX:rAX = rAX * r/m.  CF = OF
 * = the high half isn't zero (MUL) or the low half's sign (IMUL), set by
 * a compare and a CCMP as IMUL3's; SF, ZF, PF and AF undefined and left.
 */
static bool lower_mul(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[1].ot;
    bool sf = ot == MO_64, sgn = in->op == XTD_IMUL1;
    bool want = in->flive & in->fdef & (F_C | F_O);
    int ax = xtd_gpr[R_EAX], dx = xtd_gpr[R_EDX], b;
    bool bimm;
    uint64_t bval;

    if (ot < MO_32 || !operand(u, in, 1, XTD_T1, &b, &bimm, &bval) || bimm) {
        return NO(u);
    }
    if (sf) {
        emit(u, sgn ? a64_smulh(XTD_T2, ax, b) : a64_umulh(XTD_T2, ax, b));
        emit(u, a64_madd(true, ax, ax, b, A64_ZR));
        if (want) {
            emit(u, sgn ? a64_addsub_r(3, true, A64_ZR, XTD_T2, ax, A64_ASR, 63)
                        : a64_addsub_i(3, true, A64_ZR, XTD_T2, 0, false));
        }
        emit(u, a64_mov_r(true, dx, XTD_T2));
    } else {
        emit(u, sgn ? a64_smull(XTD_T2, ax, b) : a64_umull(XTD_T2, ax, b));
        if (want) {
            emit(u, sgn ? a64_addsub_x(3, true, A64_ZR, XTD_T2, XTD_T2, 6)
                        : a64_addsub_r(3, true, A64_ZR, A64_ZR, XTD_T2,
                                       A64_LSR, 32));
        }
        emit(u, a64_mov_r(false, ax, XTD_T2));
        emit(u, a64_lsr_i(true, dx, XTD_T2, 32));
    }
    if (want) {
        emit(u, a64_ccmp_i(true, A64_ZR, 1, 3, A64_EQ));
        u->c_normal = true;
    }
    return true;
}

/*
 * LEAVE: the word at RBP loaded first, as POP's stack access (unordered),
 * then RSP = RBP + 8, or in 32-bit code ESP = EBP + 4 (W form, as x86's
 * wraps), and RBP the word; a fault leaves both as they were.
 */
static bool lower_leave(XtdUnit *u, XtdInsn *in)
{
    int bp = xtd_gpr[R_EBP], size = u->c32 ? 2 : 3;

    if ((in->ds.prefix & PREFIX_DATA) || (!u->c32 && dt_off("leave"))) {
        return NO(u);
    }
    record(u);
    emit(u, a64_ldst_u(size, true, XTD_T1, bp, 0));
    emit(u, a64_addsub_i(0, !u->c32, XTD_RSP, bp, 1 << size, false));
    emit(u, a64_mov_r(!u->c32, bp, XTD_T1));
    return true;
}

/*
 * An exit to IN's own RIP, its state the one before it, for TCG to run
 * the instruction (XTD_RIP_TCG): branch W (FK).
 */
static void self_exit(XtdUnit *u, const XtdInsn *in, int fk, uint32_t w)
{
    int st = add_stub(in->pc | XTD_RIP_TCG, u->c_normal, false);

    add_fix(u, fk, -1, st, -1);
    emit(u, w);
}

/*
 * C calls from units: TCG's x87 helpers, through xtd_call_stub (the
 * platform's: direct-asm.S and direct-asm32.S in the Windows modules, the
 * run tool's own).  The stub keeps the guest state the AAPCS64 lets a
 * callee change (in 64-bit code RAX, RCX, RDX, R8-R11 and XMM0-15; in
 * 32-bit code EAX, ECX, EDX and XMM0-7; in both PF's source, the ring's
 * top and NZCV), calls the helper in x10 with env and x12, x13, and
 * returns its result in x12.  The helpers it calls touch only env's x87
 * state and CC_SRC/CC_OP, make no guest access, don't raise, and are
 * FP-neutral: they leave FPCR and FPSR as they found them.  Units call
 * through BLR, never a BL whose veneer could use x16 or x17.
 */
void *xtd_call_stub;

#define XTD_RES XTD_T2

/*
 * Before an instruction's calls, and before its operands are staged:
 * every deferred recipe materialized (its sources may be in registers a
 * call changes), every XMM in its place, a MOV fused into the instruction
 * completed.
 */
static void vout(XtdUnit *u);

static void call_prep(XtdUnit *u)
{
    materialize(u);
    vout(u);
    if (u->fuse_reg >= 0) {
        emit(u, a64_mov_r(u->fuse_w == MO_64, u->fuse_reg, u->fuse_src));
        u->fuse_reg = u->fuse_src = -1;
    }
}

#define XH(f) ((const void *)(uintptr_t)(f))

#ifdef XTD_X87_FAST
#define XF_ALL(X)                                                       \
    X(fmul_ST0_FT0) X(fadd_ST0_FT0) X(fsub_ST0_FT0) X(fsubr_ST0_FT0)    \
    X(fmul_STN_ST0) X(fadd_STN_ST0) X(fsub_STN_ST0) X(fsubr_STN_ST0)    \
    X(fdiv_ST0_FT0) X(fdivr_ST0_FT0) X(fdiv_STN_ST0) X(fdivr_STN_ST0)   \
    X(fildl_ST0) X(fildll_ST0) X(fildl_FT0) X(fstl_ST0) X(fsts_ST0)     \
    X(fist_ST0) X(fistl_ST0) X(fistll_ST0)                              \
    X(fistt_ST0) X(fisttl_ST0) X(fisttll_ST0) X(fxchg_ST0_STN)          \
    X(fcom_ST0_FT0) X(fucom_ST0_FT0) X(fcomi_ST0_FT0) X(fucomi_ST0_FT0) \
    X(fldcw)
#define X(f) void xtd_x87_##f(void);
XF_ALL(X)
#undef X

#ifdef XTD_X87_EXT
/* The forms on registers: what each does, and its rounding (2: FPUC's). */
enum {
    XT_ADD, XT_MUL, XT_DIV, XT_SQRT, XT_RNDINT, XT_CMP, XT_F64, XT_F32,
    XT_I16, XT_I32, XT_I64,
};

#define XE_ALL(X)                                                       \
    X(add_n, XT_ADD, 0) X(add_z, XT_ADD, 1)                             \
    X(mul_n, XT_MUL, 0) X(mul_z, XT_MUL, 1)                             \
    X(div_n, XT_DIV, 0) X(div_z, XT_DIV, 1)                             \
    X(sqrt_n, XT_SQRT, 0) X(sqrt_z, XT_SQRT, 1)                         \
    X(rndint_n, XT_RNDINT, 0) X(rndint_z, XT_RNDINT, 1)                 \
    X(f64_n, XT_F64, 0) X(f64_z, XT_F64, 1)                             \
    X(f32_n, XT_F32, 0) X(f32_z, XT_F32, 1)                             \
    X(i16_n, XT_I16, 0) X(i16_z, XT_I16, 1)                             \
    X(i32_n, XT_I32, 0) X(i32_z, XT_I32, 1)                             \
    X(i64_n, XT_I64, 0) X(i64_z, XT_I64, 1)                             \
    X(i16_r, XT_I16, 2) X(i32_r, XT_I32, 2) X(i64_r, XT_I64, 2)         \
    X(cmp, XT_CMP, 0)

#define X(f, k, z) void xtd_x87_ext_##f(void);
XE_ALL(X)
#undef X
#endif

QEMU_BUILD_BUG_ON(ENV_OFF(cc_src) != XF_CC_SRC || ENV_OFF(cc_op) != XF_CC_OP ||
                  CC_OP_EFLAGS != 0 || ENV_OFF(fpstt) != XF_FPSTT ||
                  ENV_OFF(fpus) != XF_FPUS || ENV_OFF(fpuc) != XF_FPUC ||
                  ENV_OFF(fptags) != XF_FPTAGS ||
                  ENV_OFF(fpregs) != XF_FPREGS || ENV_OFF(ft0) != XF_FT0 ||
                  ENV_OFF(fp_status) != XF_FP_STATUS ||
                  float_flag_inexact != 0x10 ||
                  float_round_nearest_even != 0 || float_round_down != 1 ||
                  float_round_up != 2 || float_round_to_zero != 3 ||
                  floatx80_precision_x != 0 || floatx80_precision_d != 1 ||
                  floatx80_precision_s != 2);
#endif

/*
 * What a call of FN goes to: its fast form (x87-fast.S), which goes on to
 * the stub itself where it must, or the stub.  Development, measurement
 * only: XTCG_DT_OFF=fast87 leaves the fast forms out.
 */
static const void *call_entry(const void *fn)
{
#ifdef XTD_X87_FAST
    static const struct {
        const void *fn, *fast;
    } tab[] = {
#define X(f) { XH(HELPER(f)), XH(xtd_x87_##f) },
        XF_ALL(X)
#undef X
    };

    for (int i = 0; i < ARRAY_SIZE(tab) && !dt_off("fast87"); i++) {
        if (tab[i].fn == fn) {
            return tab[i].fast;
        }
    }
#endif
    return xtd_call_stub;
}

/*
 * A call of FN (after call_prep), its values in x12 and x13.  After it no
 * cache in a register the call may change is valid: the address, LEA and
 * zero-extension caches and the constant register, as at a join.
 */
static void emit_call(XtdUnit *u, const void *fn)
{
    add_fix(u, 3, -1, -1, add_host_lit(u, call_entry(fn)));
    emit(u, a64_ldr_lit(XTD_T1, 0));
    add_fix(u, 3, -1, -1, add_host_lit(u, fn));
    emit(u, a64_ldr_lit(XTD_T0, 0));
    emit(u, a64_blr(XTD_T1));
    u->a_valid = u->k_valid = u->l_valid = false;
    u->zx_reg = -1;
}

/* A call of FN with one value, a constant. */
static void emit_call_i(XtdUnit *u, const void *fn, uint32_t v)
{
    movi(u, XTD_T2, v);
    emit_call(u, fn);
}

/*
 * TCG's update_fip (gen_x87): FPCS CS's selector, FIP the instruction's
 * RIP (CS's base is 0), in 32-bit units its low 32 bits, as TCG's 32-bit
 * guest writes them.
 */
static void x87_fip(XtdUnit *u, const XtdInsn *in)
{
    QEMU_BUILD_BUG_ON(sizeof(((CPUX86State *)0)->segs[0].selector) != 4 ||
                      sizeof(((CPUX86State *)0)->fpcs) != 2 ||
                      sizeof(((CPUX86State *)0)->fpds) != 2 ||
                      ENV_OFF(fpip) % 8 || ENV_OFF(fpdp) % 8 ||
                      ENV_OFF(fpdp) >= 16384 || ENV_OFF(cc_src) % 4 ||
                      ENV_OFF(segs[R_GS].selector) >= 16384);
    if (!(u->env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_ZERO_FCS_FDS)) {
        emit(u, a64_ldst_u(2, true, XTD_T3, XTD_ENV,
                           ENV_OFF(segs[R_CS].selector)));
        emit(u, a64_ldst_u(1, false, XTD_T3, XTD_ENV, ENV_OFF(fpcs)));
    }
    add_fix(u, 3, -1, -1, add_rip_lit(u, in->pc));
    emit(u, a64_ldr_lit(XTD_T3, 0));
    emit(u, a64_ldst_u(u->c32 ? 2 : 3, false, XTD_T3, XTD_ENV,
                       ENV_OFF(fpip)));
}

/* FDS the selector of segment SEG, unless the CPU keeps none. */
static void x87_fds(XtdUnit *u, int seg)
{
    if (!(u->env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_ZERO_FCS_FDS)) {
        emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV,
                           ENV_OFF(segs[seg].selector)));
        emit(u, a64_ldst_u(1, false, XTD_T1, XTD_ENV, ENV_OFF(fpds)));
    }
}

static bool x87_fdp_waits(const XtdUnit *u)
{
    return u->env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_FDP_EXCPTN_ONLY;
}

/*
 * TCG's update_fdp: FDS the selector of segment SEG, FDP the operand's
 * offset (BASE + OFF, in W form in 32-bit units; the segment's base not
 * in it).  Where FDP is kept but at unmasked exceptions, the offset waits
 * for the instruction to have one or not (x87_fdp_done).  Scratch x11.
 */
static void x87_fdp(XtdUnit *u, const XtdInsn *in, int seg, int base, int off)
{
    bool sf = !u->c32;
    int r = base;
    bool wait = x87_fdp_waits(u);

    if (wait && u->x87d && !u->xhelped) {
        return;     /* nothing is unmasked */
    }
    if (off) {
        r = XTD_T1;
        if (off > -4096 && off < 4096) {
            emit(u, a64_addsub_i(off < 0 ? 2 : 0, sf, r, base,
                                 off < 0 ? -off : off, false));
        } else {
            movi(u, r, sf ? (uint64_t)(int64_t)off : (uint32_t)off);
            emit(u, a64_addsub_r(0, sf, r, base, r, A64_LSL, 0));
        }
    }
    emit(u, a64_ldst_u(sf ? 3 : 2, false, r, XTD_ENV,
                       wait ? ENV_OFF(fpdp_next) : ENV_OFF(fpdp)));
    if (!wait) {
        x87_fds(u, seg);
    }
}

/*
 * After x87 instruction IN with a memory operand: its FDP and FDS, if an
 * exception is pending that isn't masked, as TCG tests it.
 */
static void x87_fdp_done(XtdUnit *u, const XtdInsn *in)
{
    int size = u->c32 ? 2 : 3, at;

    if (!x87_fdp_waits(u)) {
        return;
    }
    emit(u, a64_ldst_u(1, true, XTD_T1, XTD_ENV, ENV_OFF(fpuc)));
    emit(u, a64_ldst_u(1, true, XTD_T2, XTD_ENV, ENV_OFF(fpus)));
    emit(u, a64_bic(false, XTD_T1, XTD_T2, XTD_T1));
    emit(u, a64_logic_i(0, false, XTD_T1, XTD_T1, xlimm(0x3f, false)));
    at = u->nc;
    emit(u, a64_cb(false, false, XTD_T1, 0));
    emit(u, a64_ldst_u(size, true, XTD_T1, XTD_ENV, ENV_OFF(fpdp_next)));
    emit(u, a64_ldst_u(size, false, XTD_T1, XTD_ENV, ENV_OFF(fpdp)));
    x87_fds(u, in->ds.override >= 0 ? in->ds.override : in->d.mem.def_seg);
    xhere(u, at);
}

/* One access of X87_ACCESS's: RT, of 1 << SIZE bytes, at BASE + OFF. */
static void x87_ldst(XtdUnit *u, int size, bool ld, int rt, int base, int off,
                     bool ordered)
{
    if (ordered && ld) {
        base = ldapr_base(u, rt, base, &off);
    }
    record(u);
    emit(u, ordered ? ordered_ldst(size, ld, rt, base, off)
                    : ldst(size, ld, rt, base, off));
}

/*
 * The x87 operand's access, of 1 << SIZE bytes: a load into x12
 * (zero-extended, or SX: a 16-bit value sign-extended to 32 bits), or a
 * store of x12; under a record, ordered as the unit's other accesses.
 * Then FDP and FDS unless !FDP.  Its segment is DS, ES, SS or CS (flat),
 * the offset the address.
 */
static bool x87_access(XtdUnit *u, const XtdInsn *in, int size, bool ld,
                       bool sx, bool fdp)
{
    int seg = in->ds.override >= 0 ? in->ds.override : in->d.mem.def_seg;
    int base, off;
    bool ordered, plain = !ld && store_plain(in);

    if (seg == R_FS || seg == R_GS ||
        !address_s(u, in, &base, &off, &ordered, sx ? -1 : size, plain)) {
        return NO(u);
    }
    ordered &= !plain;
    if (sx) {
        if (ordered && tcg_tso_mode != TCG_TSO_NONE) {
            load_sx_ordered(u, MO_16, XTD_T2, false, base, off);
        } else {
            /* LDURSH into W */
            record(u);
            emit(u, 0x38000000 | (1u << 30) | (3u << 22) |
                    ((off & 0x1ff) << 12) | (base << 5) | XTD_T2);
        }
    } else {
        x87_ldst(u, size, ld, XTD_T2, base, off, ordered);
    }
    if (fdp) {
        x87_fdp(u, in, seg, base, off);
    }
    return true;
}

/*
 * An 80-bit operand's access, x12 its significand and x13 the rest: two,
 * after leaving for TCG if a store crosses a page (whose fault must leave
 * nothing written).
 */
static bool x87_access80(XtdUnit *u, const XtdInsn *in, bool ld)
{
    int seg = in->ds.override >= 0 ? in->ds.override : in->d.mem.def_seg;
    int base, off;
    bool ordered;

    if (seg == R_FS || seg == R_GS ||
        !address_s(u, in, &base, &off, &ordered, -1, false)) {
        return NO(u);
    }
    ordered &= ld || !store_plain(in);
    if (off + 8 > 255 || !ld) {
        /* The whole address in x10, which no later access finds. */
        emit(u, a64_addsub_i(off < 0 ? 2 : 0, true, XTD_T0, base,
                             off < 0 ? -off : off, false));
        base = XTD_T0;
        off = 0;
        u->a_valid = false;
    }
    if (!ld) {
        /* Bit 12 of the last byte's address against the first's. */
        emit(u, a64_addsub_i(0, true, XTD_T1, base, 9, false));
        emit(u, a64_logic_r(2, true, XTD_T1, XTD_T1, base));
        self_exit(u, in, 2, a64_tb(true, XTD_T1, 12, 0));
    }
    x87_ldst(u, 3, ld, XTD_T2, base, off, ordered);
    x87_ldst(u, 1, ld, XTD_T3, base, off + 8, ordered);
    x87_fdp(u, in, seg, base, off);
    return true;
}

/*
 * The register stack inline: x6 holds TOP (x87_top), x7 the entry an
 * operation works on.  Both, x15 and x16 are scratch once the deferred
 * recipes are materialized (call_prep).
 */
enum { X87_TOP = 6, X87_ST = 7, X87_S0 = 15, X87_S1 = 16 };

static void x87_top(XtdUnit *u)
{
    emit(u, a64_ldst_u(2, true, X87_TOP, XTD_ENV, ENV_OFF(fpstt)));
}

/* TOP + N, wrapped, into RD. */
static void x87_idx(XtdUnit *u, int rd, int n)
{
    uint32_t c7 = 0;

    a64_limm(7, false, &c7);
    emit(u, a64_addsub_i(n < 0 ? 2 : 0, false, rd, X87_TOP, n < 0 ? -n : n,
                         false));
    emit(u, a64_logic_i(0, false, rd, rd, c7));
}

/* RD = env + IDX, whose fptags byte is at ENV_OFF(fptags). */
static void x87_tag(XtdUnit *u, int idx, int val)
{
    emit(u, a64_addsub_r(0, true, X87_S1, XTD_ENV, idx, A64_LSL, 0));
    emit(u, a64_ldst_u(0, false, val, X87_S1, ENV_OFF(fptags)));
}

/* The entry of index IDX: x12, x13 loaded from it, or stored to it. */
static void x87_reg(XtdUnit *u, bool ld, int idx)
{
    QEMU_BUILD_BUG_ON(sizeof(((CPUX86State *)0)->fpregs[0]) != 16 ||
                      ENV_OFF(fpregs) % 8 || ENV_OFF(fpregs) >= 4096 ||
                      ENV_OFF(ft0) % 8 || ENV_OFF(ft0) >= 4096 ||
                      ENV_OFF(fptags) >= 4096 || ENV_OFF(fpstt) >= 4096 ||
                      offsetof(floatx80, low) != 0 ||
                      offsetof(floatx80, high) != 8);
    emit(u, a64_addsub_r(0, true, X87_ST, XTD_ENV, idx, A64_LSL, 4));
    emit(u, a64_ldst_u(3, ld, XTD_T2, X87_ST, ENV_OFF(fpregs)));
    emit(u, a64_ldst_u(1, ld, XTD_T3, X87_ST, ENV_OFF(fpregs) + 8));
}

/* fpush, with x6 TOP: x6 the new TOP; its value x12, x13. */
static void x87_push(XtdUnit *u)
{
    x87_idx(u, X87_TOP, -1);
    emit(u, a64_ldst_u(2, false, X87_TOP, XTD_ENV, ENV_OFF(fpstt)));
    x87_reg(u, false, X87_TOP);
    x87_tag(u, X87_TOP, A64_ZR);
}

/* HELPER(fpop), with x6 TOP if TOP; x6 the new TOP. */
static void x87_pop(XtdUnit *u, bool top)
{
    if (!top) {
        x87_top(u);
    }
    movi(u, X87_S0, 1);
    x87_tag(u, X87_TOP, X87_S0);
    x87_idx(u, X87_TOP, 1);
    emit(u, a64_ldst_u(2, false, X87_TOP, XTD_ENV, ENV_OFF(fpstt)));
}

/* HELPER(fmov_FT0_STN) */
static void x87_ft0(XtdUnit *u, int n)
{
    x87_top(u);
    if (n) {
        x87_idx(u, X87_TOP, n);
    }
    x87_reg(u, true, X87_TOP);
    emit(u, a64_ldst_u(3, false, XTD_T2, XTD_ENV, ENV_OFF(ft0)));
    emit(u, a64_ldst_u(1, false, XTD_T3, XTD_ENV, ENV_OFF(ft0) + 8));
}

/*
 * The float (or DBL: double) in x12 pushed, or into FT0 if FT0: inline for
 * a normal number, by SLOW for the rest (zeros too).  Exact at any
 * precision control.  Pushed, IN's FDP is done as well (x87_fdp_done).
 */
static void x87_ld_float(XtdUnit *u, const XtdInsn *in, bool dbl, bool ft0,
                         const void *slow)
{
    int fbits = dbl ? 52 : 23, ebits = dbl ? 11 : 8, at, at2 = -1, done;
    int bias = 0x3fff - (dbl ? 0x3ff : 0x7f);
    uint32_t mask = 0, top = 0, exc = 0;

    a64_limm((1u << ebits) - 2, false, &mask);
    a64_limm(1ull << 63, true, &top);
    a64_limm(0x3f, false, &exc);
    emit(u, a64_bitfield(2, true, X87_S0, XTD_T2, fbits, fbits + ebits - 1));
    /* 0 for the exponents 0 and all ones */
    emit(u, a64_addsub_i(0, false, X87_S1, X87_S0, 1, false));
    emit(u, a64_logic_i(0, false, X87_S1, X87_S1, mask));
    at = u->nc;
    emit(u, a64_cb(false, false, X87_S1, 0));
    if (!ft0) {
        /*
         * An exception pending and now unmasked: SLOW sets FPUS's ES, as
         * the operation on FT0 does itself.
         */
        emit(u, a64_ldst_u(1, true, X87_S1, XTD_ENV, ENV_OFF(fpus)));
        emit(u, a64_ldst_u(1, true, XTD_T3, XTD_ENV, ENV_OFF(fpuc)));
        emit(u, a64_bic(false, X87_S1, X87_S1, XTD_T3));
        emit(u, a64_logic_i(0, false, X87_S1, X87_S1, exc));
        at2 = u->nc;
        emit(u, a64_cb(true, false, X87_S1, 0));
    }
    emit(u, a64_addsub_i(0, false, X87_S0, X87_S0, bias >> 12, true));
    emit(u, a64_addsub_i(0, false, X87_S0, X87_S0, bias & 0xfff, false));
    emit(u, a64_bitfield(2, true, XTD_T3, XTD_T2, fbits + ebits,
                         fbits + ebits));
    emit(u, a64_bitfield(1, false, X87_S0, XTD_T3, 17, 0));
    emit(u, a64_mov_r(false, XTD_T3, X87_S0));
    emit(u, a64_lsl_i(true, XTD_T2, XTD_T2, 63 - fbits));
    emit(u, a64_logic_i(1, true, XTD_T2, XTD_T2, top));
    if (ft0) {
        emit(u, a64_ldst_u(3, false, XTD_T2, XTD_ENV, ENV_OFF(ft0)));
        emit(u, a64_ldst_u(1, false, XTD_T3, XTD_ENV, ENV_OFF(ft0) + 8));
    } else {
        x87_top(u);
        x87_push(u);
    }
    done = u->nc;
    emit(u, a64_b(0));
    if (!u->overflow) {
        u->code[at] = a64_cb(false, false, X87_S1, 4 * (u->nc - at));
        if (at2 >= 0) {
            u->code[at2] = a64_cb(true, false, X87_S1, 4 * (u->nc - at2));
        }
    }
    emit_call(u, slow);
    if (ft0) {
        emit(u, a64_ldst_u(3, true, XTD_T2, XTD_ENV, ENV_OFF(ft0)));
        emit(u, a64_ldst_u(1, true, XTD_T3, XTD_ENV, ENV_OFF(ft0) + 8));
    } else {
        x87_fdp_done(u, in);
    }
    if (!u->overflow) {
        u->code[done] = a64_b(4 * (u->nc - done));
    }
}

/*
 * gen_helper_fp_arith_ST0_FT0's helpers, by the operation (fcomp: fpop).
 * FT0 is in x12 and x13 as well (x87-fast.S).  With a memory operand (IN),
 * its FDP too, which waits for nothing after a fast form.
 */
static void x87_arith_ft0(XtdUnit *u, const XtdInsn *in, int op)
{
    const void *const fn[8] = {
        XH(HELPER(fadd_ST0_FT0)), XH(HELPER(fmul_ST0_FT0)),
        XH(HELPER(fcom_ST0_FT0)), XH(HELPER(fcom_ST0_FT0)),
        XH(HELPER(fsub_ST0_FT0)), XH(HELPER(fsubr_ST0_FT0)),
        XH(HELPER(fdiv_ST0_FT0)), XH(HELPER(fdivr_ST0_FT0)),
    };

    emit_call(u, fn[op]);
    if (in && x87_fdp_waits(u)) {
        int at = u->nc;

        emit(u, a64_cb(false, false, XTD_T1, 0));
        x87_fdp_done(u, in);
        xhere(u, at);
    }
    if (op == 3) {
        x87_pop(u, false);
    }
}

/*
 * After FCOMI, FUCOMI and their popping forms: CC_SRC (ZF, PF, CF as
 * fcomi_ccval sets them) into the flags, OF, SF and AF clear.  Z from bit
 * 6, C = !CF (the convention) from bit 0; PF's source x9 PF's complement
 * (pf_bool), AF's 0 in bit 4.
 */
static void x87_comi_flags(XtdUnit *u, const XtdInsn *in)
{
    uint32_t one;

    a64_limm(1, false, &one);
    if (in->flive & F_PA) {
        emit(u, a64_ldst_u(2, true, XTD_T0, XTD_ENV, ENV_OFF(cc_src)));
        emit(u, a64_bitfield(2, false, XTD_PF, XTD_T0, 2, 2));
        emit(u, a64_logic_i(2, false, XTD_PF, XTD_PF, one));
    }
    if (in->flive & F_A) {
        emit(u, a64_mov_r(false, XTD_AF, XTD_PF));
    }
    if (in->flive & F_NZCV) {
        if (!(in->flive & F_PA)) {
            emit(u, a64_ldst_u(2, true, XTD_T0, XTD_ENV, ENV_OFF(cc_src)));
        }
        emit(u, a64_logic_i(2, false, XTD_T1, XTD_T0, one));
        emit(u, a64_rmif(XTD_T0, 4, 4));
        emit(u, a64_rmif(XTD_T1, 63, 2));
        emit(u, a64_rmif(A64_ZR, 0, 9));
    }
    u->c_normal = false;
}

/* An x87 instruction's operation number, as gen_x87's. */
static int x87_op(const XtdInsn *in)
{
    return ((in->d.b & 7) << 3) | ((in->ds.modrm >> 3) & 7);
}

/* An x87 memory operand's size (log2), by its operation. */
static int x87_size(int op)
{
    switch (op) {
    case 0x30 ... 0x37: case 0x38: case 0x39: case 0x3a: case 0x3b:
    case 0x0d: case 0x0f: case 0x2f:
        return 1;
    case 0x20 ... 0x27: case 0x28: case 0x29: case 0x2a: case 0x2b:
    case 0x3d: case 0x3f:
        return 3;
    case 0x1d: case 0x1f:   /* ten bytes */
        return 4;
    default:
        return 2;
    }
}

/* HELPER(fnstsw)'s value into x12: FPUS with TOP in bits 11-13. */
static void x87_stsw(XtdUnit *u)
{
    emit(u, a64_ldst_u(1, true, XTD_RES, XTD_ENV, ENV_OFF(fpus)));
    x87_top(u);
    emit(u, a64_bitfield(1, false, XTD_RES, X87_TOP, 21, 2));
}

/* x87 memory forms: TCG's gen_x87 sequences. */
static bool lower_x87_mem(XtdUnit *u, XtdInsn *in, int op)
{
    const void *const ld_ft0[4] = {
        XH(HELPER(flds_FT0)), XH(HELPER(fildl_FT0)),
        XH(HELPER(fldl_FT0)), XH(HELPER(fildl_FT0)),
    };
    switch (op) {
    case 0x00 ... 0x07: case 0x10 ... 0x17:
    case 0x20 ... 0x27: case 0x30 ... 0x37:
        /* fxxxs, fixxxl, fxxxl, fixxx */
        if (!x87_access(u, in, x87_size(op), true, op >= 0x30, true)) {
            return false;
        }
        if (op < 0x10 || (op & 0x30) == 0x20) {
            x87_ld_float(u, in, op >= 0x20, true, ld_ft0[op >> 4]);
        } else {
            emit_call(u, ld_ft0[op >> 4]);
        }
        x87_arith_ft0(u, in, op & 7);
        x87_fip(u, in);
        return true;
    case 0x08: case 0x18: case 0x28: case 0x38: case 0x3d: {
        /* flds, fildl, fldl, filds, fildll */
        const void *fn = op == 0x08 ? XH(HELPER(flds_ST0))
                         : op == 0x28 ? XH(HELPER(fldl_ST0))
                         : op == 0x3d ? XH(HELPER(fildll_ST0))
                         : XH(HELPER(fildl_ST0));
        if (!x87_access(u, in, x87_size(op), true, op == 0x38, true)) {
            return false;
        }
        if (op == 0x08 || op == 0x28) {
            x87_ld_float(u, in, op == 0x28, false, fn);
            x87_fip(u, in);
            return true;
        } else {
            emit_call(u, fn);
        }
        break;
    }
    case 0x19: case 0x29: case 0x39:
    case 0x0a: case 0x0b: case 0x1a: case 0x1b:
    case 0x2a: case 0x2b: case 0x3a: case 0x3b: case 0x3f: {
        /*
         * fisttpl, fisttpll, fisttps; fsts, fstps, fistl, fistpl, fstl,
         * fstpl, fists, fistps, fistpll: the value, the store, the pop.
         */
        const void *fn;
        bool pop = (op & 7) == 3 || (op & 7) == 1 || op == 0x3f;

        switch (op) {
        case 0x19:
            fn = XH(HELPER(fisttl_ST0));
            break;
        case 0x29:
            fn = XH(HELPER(fisttll_ST0));
            break;
        case 0x39:
            fn = XH(HELPER(fistt_ST0));
            break;
        case 0x0a: case 0x0b:
            fn = XH(HELPER(fsts_ST0));
            break;
        case 0x1a: case 0x1b:
            fn = XH(HELPER(fistl_ST0));
            break;
        case 0x2a: case 0x2b:
            fn = XH(HELPER(fstl_ST0));
            break;
        case 0x3a: case 0x3b:
            fn = XH(HELPER(fist_ST0));
            break;
        default:
            fn = XH(HELPER(fistll_ST0));
            break;
        }
        emit_call(u, fn);
        if (!x87_access(u, in, x87_size(op), false, false, true)) {
            return false;
        }
        if (pop) {
            x87_pop(u, false);
        }
        break;
    }
    case 0x1d:  /* fldt */
        if (!x87_access80(u, in, true)) {
            return false;
        }
        x87_top(u);
        x87_push(u);
        break;
    case 0x1f:  /* fstpt */
        x87_top(u);
        x87_reg(u, true, X87_TOP);
        if (!x87_access80(u, in, false)) {
            return false;
        }
        x87_pop(u, false);
        break;
    case 0x0d:  /* fldcw */
        if (!x87_access(u, in, 1, true, false, false)) {
            return false;
        }
        emit_call(u, XH(HELPER(fldcw)));
        return true;
    case 0x0f:  /* fnstcw: env->fpuc, as XH(HELPER(fnstcw)) returns it */
        emit(u, a64_ldst_u(1, true, XTD_RES, XTD_ENV, ENV_OFF(fpuc)));
        return x87_access(u, in, 1, false, false, false);
    case 0x2f:  /* fnstsw */
        x87_stsw(u);
        return x87_access(u, in, 1, false, false, false);
    default:
        /*
         * fldenv, fnstenv, frstor, fnsave, fbld, fbstp: their helpers access
         * guest memory.
         */
        return NO(u);
    }
    x87_fdp_done(u, in);
    x87_fip(u, in);
    return true;
}

/*
 * WAIT/FWAIT: XH(HELPER(fwait)) raises #MF with an exception pending
 * (FPUS.ES), so the unit leaves for TCG at the instruction then; otherwise
 * nothing.
 */
static bool lower_wait(XtdUnit *u, XtdInsn *in)
{
    if (dt_off("x87") || (u->hflags & (HF_MP_MASK | HF_TS_MASK))) {
        return NO(u);
    }
    emit(u, a64_ldst_u(1, true, XTD_T3, XTD_ENV, ENV_OFF(fpus)));
    self_exit(u, in, 2, a64_tb(true, XTD_T3, 7, 0));
    return true;
}

/*
 * FCMOVcc: ST0 from ST(RM), or from itself when the condition fails, by
 * the index.  OP's low bits B, E, BE or U, bit 3 the negation.
 */
static bool lower_fcmov(XtdUnit *u, int op, int rm)
{
    static const uint8_t cc4[4] = { 2, 4, 6, 10 };
    int cc = cc4[op & 3] | ((op >> 3) & 1), cond;
    uint32_t c7 = 0, one = 0;

    if (!(u->env->features[FEAT_1_EDX] & CPUID_CMOV)) {
        return NO(u);
    }
    if (cc >= 10) {
        /* RM times the condition added to TOP: no flags for a CSEL. */
        int odd = pf_odd(u, XTD_T2);

        a64_limm(1, false, &one);
        a64_limm(7, false, &c7);
        emit(u, a64_logic_i(0, false, XTD_T2, odd, one));
        if (cc == 10) {
            emit(u, a64_logic_i(2, false, XTD_T2, XTD_T2, one));
        }
        movi(u, XTD_T3, rm);
        x87_top(u);
        emit(u, a64_madd(false, X87_S0, XTD_T2, XTD_T3, X87_TOP));
        emit(u, a64_logic_i(0, false, X87_S0, X87_S0, c7));
    } else {
        if (!a64_cond(u, cc, &cond)) {
            return false;
        }
        x87_top(u);
        x87_idx(u, X87_S0, rm);
        emit(u, a64_csel(false, X87_S0, X87_S0, X87_TOP, cond));
    }
    x87_reg(u, true, X87_S0);
    x87_reg(u, false, X87_TOP);
    return true;
}

static bool xtd_sf_modes(int *rnd, int *ftz, int *daz);

#include "x87.c.inc"

/*
 * x87 instructions: TCG's (gen_x87), its helpers called in its order with
 * the same values, or what they do inline, the unit making the guest
 * access at TCG's point (a load before the helper taking the value, a
 * store after the one returning it) and writing FDP/FDS and FIP/FCS as TCG
 * does.  The x87 state stays in env.  A fault at the access leaves for TCG
 * at the instruction: after a load with nothing changed, at a store with
 * the conversion's exception flags merged and nothing else, as TCG's own
 * fault leaves it.  Declined: the environment's and state's loads and
 * stores, FBLD, FBSTP and MMX's state; the whole instruction with CR0.EM
 * or CR0.TS (never set in user mode).  Development, measurement only:
 * XTCG_DT_OFF=x87 declines x87 and WAIT.
 */
static bool lower_x87(XtdUnit *u, XtdInsn *in)
{
    int modrm = in->ds.modrm, rm = modrm & 7, op = x87_op(in);
    const void *const fn_0e[8] = {
        XH(HELPER(f2xm1)), XH(HELPER(fyl2x)), XH(HELPER(fptan)),
        XH(HELPER(fpatan)), XH(HELPER(fxtract)), XH(HELPER(fprem1)),
        XH(HELPER(fdecstp)), XH(HELPER(fincstp)),
    };
    const void *const fn_0f[8] = {
        XH(HELPER(fprem)), XH(HELPER(fyl2xp1)), XH(HELPER(fsqrt)),
        XH(HELPER(fsincos)), XH(HELPER(frndint)), XH(HELPER(fscale)),
        XH(HELPER(fsin)), XH(HELPER(fcos)),
    };
    bool fip = true;
    uint32_t enc = 0;

    if (!xtd_call_stub || dt_off("x87") ||
        (u->hflags & (HF_EM_MASK | HF_TS_MASK))) {
        return NO(u);
    }
    u->xhelped = false;
    if (u->x87d) {
        int done = lower_x87d(u, in);

        if (done) {
            return done > 0 || NO(u);
        }
    }
    u->xhelped = true;
    call_prep(u);
    xunpack(u);
    u->mmx_in = false;
    if ((modrm >> 6) == 3 ? op == 0x1c : op == 0x0d) {
        /* What FPUS has yet to be given (FNCLEX, FNINIT, FLDCW). */
        xown(u, XOWN_SSE);
    }
    if ((modrm >> 6) != 3) {
        return lower_x87_mem(u, in, op);
    }
    switch (op) {
    case 0x08:  /* fld sti */
        x87_top(u);
        if (rm) {
            x87_idx(u, XTD_T3, rm);
        }
        x87_reg(u, true, rm ? XTD_T3 : X87_TOP);
        x87_push(u);
        break;
    case 0x09: case 0x29: case 0x39:    /* fxch */
        emit_call_i(u, XH(HELPER(fxchg_ST0_STN)), rm);
        break;
    case 0x0a:  /* fnop: WAIT's check */
        if (rm != 0) {
            return NO(u);
        }
        return lower_wait(u, in);
    case 0x10 ... 0x13: case 0x18 ... 0x1b:
        if (!lower_fcmov(u, op, rm)) {
            return false;
        }
        break;
    case 0x0c:
        switch (rm) {
        case 0: case 1:     /* fchs, fabs: the sign */
            a64_limm(rm ? 0x7fff : 0x8000, false, &enc);
            x87_top(u);
            emit(u, a64_addsub_r(0, true, X87_ST, XTD_ENV, X87_TOP, A64_LSL,
                                 4));
            emit(u, a64_ldst_u(1, true, XTD_T3, X87_ST, ENV_OFF(fpregs) + 8));
            emit(u, a64_logic_i(rm ? 0 : 2, false, XTD_T3, XTD_T3, enc));
            emit(u, a64_ldst_u(1, false, XTD_T3, X87_ST, ENV_OFF(fpregs) + 8));
            break;
        case 4:     /* ftst */
            emit_call(u, XH(HELPER(fldz_FT0)));
            movi(u, XTD_T2, 0);
            movi(u, XTD_T3, 0);
            emit_call(u, XH(HELPER(fcom_ST0_FT0)));
            break;
        case 5:
            emit_call(u, XH(HELPER(fxam_ST0)));
            break;
        default:
            return NO(u);
        }
        break;
    case 0x0d: {
        const void *const fn[7] = {
            XH(HELPER(fld1_ST0)), XH(HELPER(fldl2t_ST0)),
            XH(HELPER(fldl2e_ST0)), XH(HELPER(fldpi_ST0)),
            XH(HELPER(fldlg2_ST0)), XH(HELPER(fldln2_ST0)),
            XH(HELPER(fldz_ST0)),
        };

        if (rm == 7) {
            return NO(u);
        }
        x87_top(u);
        if (rm == 0 || rm == 6) {
            movi(u, XTD_T2, rm ? 0 : 1ull << 63);
            movi(u, XTD_T3, rm ? 0 : 0x3fff);
            x87_push(u);
            break;
        }
        x87_push(u);        /* what fpush leaves there is overwritten */
        emit_call(u, fn[rm]);
        break;
    }
    case 0x0e:
        emit_call(u, fn_0e[rm]);
        break;
    case 0x0f:
        emit_call(u, fn_0f[rm]);
        break;
    case 0x00 ... 0x07: case 0x22: case 0x23: case 0x32:
        /* fxxx st, sti; fcom2, fcomp3, fcomp5 */
        x87_ft0(u, rm);
        x87_arith_ft0(u, NULL, op & 7);
        if (op >= 0x30) {
            x87_pop(u, false);
        }
        break;
    case 0x20: case 0x21: case 0x24 ... 0x27:
    case 0x30: case 0x31: case 0x34 ... 0x37: {
        /* fxxx sti, st; fxxxp sti, st (gen_helper_fp_arith_STN_ST0) */
        const void *const fn[8] = {
            XH(HELPER(fadd_STN_ST0)), XH(HELPER(fmul_STN_ST0)), NULL, NULL,
            XH(HELPER(fsubr_STN_ST0)), XH(HELPER(fsub_STN_ST0)),
            XH(HELPER(fdivr_STN_ST0)), XH(HELPER(fdiv_STN_ST0)),
        };

        emit_call_i(u, fn[op & 7], rm);
        if (op >= 0x30) {
            x87_pop(u, false);
        }
        break;
    }
    case 0x15:  /* fucompp */
    case 0x33:  /* fcompp */
        if (rm != 1) {
            return NO(u);
        }
        x87_ft0(u, 1);
        emit_call(u, op == 0x15 ? XH(HELPER(fucom_ST0_FT0))
                                : XH(HELPER(fcom_ST0_FT0)));
        x87_pop(u, false);
        x87_pop(u, true);
        break;
    case 0x1c:
        switch (rm) {
        case 0: case 1: case 4:     /* feni, fdisi, fsetpm: no-ops */
            break;
        case 2:
            emit_call(u, XH(HELPER(fclex)));
            xunowned(u);
            fip = false;
            break;
        case 3:
            emit_call(u, XH(HELPER(fninit)));
            xunowned(u);
            fip = false;
            break;
        default:
            return NO(u);
        }
        break;
    case 0x1d: case 0x3d: case 0x1e: case 0x3e:
        /* fucomi, fucomip, fcomi, fcomip */
        if (!(u->env->features[FEAT_1_EDX] & CPUID_CMOV)) {
            return NO(u);
        }
        x87_ft0(u, rm);
        emit_call(u, (op & 7) == 5 ? XH(HELPER(fucomi_ST0_FT0))
                                   : XH(HELPER(fcomi_ST0_FT0)));
        if (op >= 0x30) {
            x87_pop(u, false);
        }
        x87_comi_flags(u, in);
        break;
    case 0x28: case 0x38:   /* ffree, ffreep */
        emit_call_i(u, XH(HELPER(ffree_STN)), rm);
        if (op >= 0x30) {
            x87_pop(u, false);
        }
        break;
    case 0x2a: case 0x2b: case 0x0b: case 0x3a: case 0x3b:
        /* fst sti, fstp sti; fstp1, fstp8, fstp9 */
        x87_top(u);
        if (rm) {
            x87_reg(u, true, X87_TOP);
            x87_idx(u, X87_S0, rm);
            x87_reg(u, false, X87_S0);
        }
        x87_tag(u, rm ? X87_S0 : X87_TOP, A64_ZR);
        if (op != 0x2a) {
            x87_pop(u, true);
        }
        break;
    case 0x2c: case 0x2d:   /* fucom, fucomp */
        x87_ft0(u, rm);
        emit_call(u, XH(HELPER(fucom_ST0_FT0)));
        if (op == 0x2d) {
            x87_pop(u, false);
        }
        break;
    case 0x3c:  /* fnstsw ax: AX alone */
        if (rm != 0) {
            return NO(u);
        }
        x87_stsw(u);
        emit(u, a64_bitfield(1, !u->c32, xtd_gpr[R_EAX], XTD_RES, 0, 15));
        break;
    default:
        return NO(u);
    }
    if (fip) {
        x87_fip(u, in);
    }
    return true;
}

/* Whether LAHF and SAHF exist in U's code. */
static bool lahf_ok(const XtdUnit *u)
{
    return u->c32 ||
           (u->env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_LAHF_LM);
}

/*
 * EFLAGS' low byte into T0, SF:ZF:0:AF:0:PF:1:CF, from NZCV (the carry in
 * its current polarity), PF's source and AF's (PF the even parity of x9's
 * low byte, AF bit 4 of x24 ^ x9), any recipe materialized first.  T1 to T3
 * are written; the flags are not.
 */
static void eflags_low(XtdUnit *u)
{
    uint32_t c0, c6, c10;
    int odd;

    a64_limm(0xc0, false, &c0);
    a64_limm(6, false, &c6);
    a64_limm(0x10, false, &c10);
    materialize(u);
    emit(u, a64_mrs_nzcv(XTD_T0));
    emit(u, a64_lsr_i(false, XTD_T0, XTD_T0, 24));
    emit(u, a64_logic_i(0, false, XTD_T0, XTD_T0, c0));        /* SF, ZF */
    emit(u, a64_csinc(false, XTD_T1, A64_ZR, A64_ZR,
                      u->c_normal ? A64_LO : A64_HS));          /* CF */
    emit(u, a64_logic_r(1, false, XTD_T0, XTD_T0, XTD_T1));
    odd = pf_odd(u, XTD_T2);
    emit(u, a64_bitfield(1, false, XTD_T0, odd, 30, 0));       /* !PF */
    emit(u, a64_logic_i(2, false, XTD_T0, XTD_T0, c6));        /* PF, 1 */
    emit(u, a64_logic_r(2, false, XTD_T3, XTD_AF, XTD_PF));
    emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3, c10));       /* AF */
    emit(u, a64_logic_r(1, false, XTD_T0, XTD_T0, XTD_T3));
}

/* LAHF: AH the flags' low byte; the flags unchanged, EAX's other bits kept. */
static bool lower_lahf(XtdUnit *u, XtdInsn *in)
{
    if (!lahf_ok(u) || dt_off("lahf")) {
        return NO(u);
    }
    eflags_low(u);
    emit(u, a64_bitfield(1, !u->c32, xtd_gpr[R_EAX], XTD_T0,
                         u->c32 ? 24 : 56, 7));
    return true;
}

/*
 * The flags L from their places in T0's low byte: SF, ZF and CF into NZCV
 * (the carry normal), PF's and AF's sources as an import makes them (x9 =
 * PF ? 0 : 1, x24 = (AF << 4) ^ x9).
 */
static void eflags_from_low(XtdUnit *u, uint8_t l)
{
    uint32_t one, c10;

    a64_limm(1, false, &one);
    a64_limm(0x10, false, &c10);
    if (l & (F_S | F_Z)) {
        emit(u, a64_rmif(XTD_T0, 4, (l & F_S ? 8 : 0) | (l & F_Z ? 4 : 0)));
    }
    if (l & F_C) {
        emit(u, a64_rmif(XTD_T0, 63, 2));
        u->c_normal = true;
    }
    if (l & F_PA) {
        emit(u, a64_bitfield(2, false, XTD_PF, XTD_T0, 2, 2));
        emit(u, a64_logic_i(2, false, XTD_PF, XTD_PF, one));
    }
    if (l & F_A) {
        emit(u, a64_logic_i(0, false, XTD_AF, XTD_T0, c10));
        emit(u, a64_logic_r(2, false, XTD_AF, XTD_AF, XTD_PF));
    }
}

/* SAHF: the flags but OF from AH; those dead after it aren't written. */
static bool lower_sahf(XtdUnit *u, XtdInsn *in)
{
    if (!lahf_ok(u) || dt_off("lahf")) {
        return NO(u);
    }
    materialize(u);
    emit(u, a64_bitfield(2, false, XTD_T0, xtd_gpr[R_EAX], 8, 15));
    eflags_from_low(u, in->flive);
    return true;
}

#define XTD_LONG_SIZE   (TARGET_LONG_BITS == 64 ? MO_64 : MO_32)

/* Load or store env->eflags, from or to T1. */
static void eflags_ldst(XtdUnit *u, bool load)
{
    QEMU_BUILD_BUG_ON(offsetof(CPUX86State, eflags) % sizeof(target_ulong) ||
                      offsetof(CPUX86State, eflags) >=
                      4096 * sizeof(target_ulong));
    emit(u, a64_ldst_u(XTD_LONG_SIZE, load, XTD_T1, XTD_ENV,
                       offsetof(CPUX86State, eflags)));
}

/*
 * CLD and STD.  DF has two places while a unit runs, which agree: env->df,
 * 1 or -1, and its bit in env->eflags, which is EFLAGS as a whole between
 * units (the arithmetic flags there are stale inside one).
 */
static bool lower_df(XtdUnit *u, XtdInsn *in)
{
    uint32_t enc = 0;

    if (dt_off("pushf")) {
        return NO(u);
    }
    eflags_ldst(u, true);
    a64_limm(in->op == XTD_CLD ? ~(uint32_t)DF_MASK : DF_MASK, false, &enc);
    emit(u, a64_logic_i(in->op == XTD_CLD ? 0 : 1, false, XTD_T1, XTD_T1,
                        enc));
    eflags_ldst(u, false);
    movi(u, XTD_T1, in->op == XTD_CLD ? 1 : UINT32_MAX);
    emit(u, a64_ldst_u(2, false, XTD_T1, XTD_ENV,
                       offsetof(CPUX86State, df)));
    return true;
}

/*
 * PUSHF: the arithmetic flags, and the rest from env->eflags without VM and
 * RF, as TCG's helper has it; the flags unchanged.
 */
static bool lower_pushf(XtdUnit *u, XtdInsn *in)
{
    int size = u->c32 ? MO_32 : MO_64;

    if ((in->ds.prefix & PREFIX_DATA) || dt_off("pushf") ||
        (u->hflags & VM_MASK)) {
        return NO(u);
    }
    eflags_low(u);
    emit(u, a64_csinc(false, XTD_T1, A64_ZR, A64_ZR, A64_VC));  /* OF */
    emit(u, a64_logic_rs(1, false, XTD_T0, XTD_T0, XTD_T1, A64_LSL, 11));
    eflags_ldst(u, true);
    movi(u, XTD_T2, CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C | VM_MASK |
                    RF_MASK);
    emit(u, a64_bic(false, XTD_T1, XTD_T1, XTD_T2));
    emit(u, a64_logic_r(1, false, XTD_T0, XTD_T0, XTD_T1));
    record(u);
    emit(u, a64_ldur(size, false, XTD_T0, XTD_RSP, -(1 << size)));
    emit(u, a64_addsub_i(2, !u->c32, XTD_RSP, XTD_RSP, 1 << size, false));
    return true;
}

/*
 * POPF at CPL 3 with IOPL below it: the arithmetic flags and DF.  A value
 * that changes another flag it may (TF, NT, AC, ID) leaves for TCG to run
 * the instruction (XTD_RIP_TCG); the rest of it is ignored, as x86 does.
 */
static bool lower_popf(XtdUnit *u, XtdInsn *in)
{
    int size = u->c32 ? MO_32 : MO_64;
    uint32_t enc = 0;

    if ((in->ds.prefix & PREFIX_DATA) || dt_off("pushf") ||
        (u->hflags & VM_MASK) || (u->hflags & HF_CPL_MASK) != 3 ||
        (u->hflags & IOPL_MASK) == IOPL_MASK) {
        return NO(u);
    }
    materialize(u);
    record(u);
    emit(u, a64_ldst_u(size, true, XTD_T0, XTD_RSP, 0));
    eflags_ldst(u, true);
    emit(u, a64_logic_r(2, false, XTD_T3, XTD_T1, XTD_T0));
    movi(u, XTD_T2, TF_MASK | NT_MASK | AC_MASK | ID_MASK);
    emit(u, a64_logic_r(0, false, XTD_T3, XTD_T3, XTD_T2));
    self_exit(u, in, 1, a64_cb(true, false, XTD_T3, 0));
    /* DF, in both places (lower_df); env->df is 0 or -1, then 1 or -1. */
    emit(u, a64_bitfield(2, false, XTD_T3, XTD_T0, 10, 10));
    emit(u, a64_bitfield(1, false, XTD_T1, XTD_T3, 22, 0));
    eflags_ldst(u, false);
    emit(u, a64_bitfield(0, false, XTD_T1, XTD_T0, 10, 10));
    a64_limm(1, false, &enc);
    emit(u, a64_logic_i(1, false, XTD_T1, XTD_T1, enc));
    emit(u, a64_ldst_u(2, false, XTD_T1, XTD_ENV,
                       offsetof(CPUX86State, df)));
    if (in->flive & F_O) {
        emit(u, a64_rmif(XTD_T0, 11, 1));
    }
    eflags_from_low(u, in->flive);
    emit(u, a64_addsub_i(0, !u->c32, XTD_RSP, XTD_RSP, 1 << size, false));
    return true;
}

/*
 * DIV/IDIV, 8, 16, 32 and 64 bits, on the fast path: DIV 8 when AH is
 * below the divisor, DIV 16 and 32 when DX or EDX is; IDIV 8, 16 and 32
 * when the quotient fits; DIV
 * 64 when RDX is 0, IDIV 64 when RDX is RAX's sign and not INT64_MIN / -1;
 * the divisor not zero.  Otherwise the unit leaves to the instruction's
 * own RIP (no flag touched, nothing written) for TCG to run it
 * (XTD_RIP_TCG): the 128-bit divide or the #DE.  The flags are all
 * undefined after it and left.
 */
static bool lower_div(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[1].ot;
    bool sf = ot == MO_64, sgn = in->op == XTD_IDIV;
    int i = in - u->insn;
    /* Right after CQO or CDQ: the high half is the low one's sign. */
    bool ext = sgn && i && !in->join && !in->landing &&
               u->insn[i - 1].ft == i && u->insn[i - 1].op == XTD_CWD &&
               u->insn[i - 1].d.op[0].ot == ot && !dt_off("signdx");
    int ax = xtd_gpr[R_EAX], dx = xtd_gpr[R_EDX], b;
    bool bimm;
    uint64_t bval;
    uint32_t enc = 0;

    if (!operand(u, in, 1, XTD_T1, &b, &bimm, &bval) || bimm) {
        return NO(u);
    }
    u->k_valid = false;
    if (ot == MO_8 && !dt_off("quot8")) {
        /* T2 = AX, T3 the divisor, in 32 bits. */
        emit(u, sgn ? a64_sxt(XTD_T3, b, MO_8)
                    : a64_bitfield(2, false, XTD_T3, b, 0, 7));
        if (!sgn) {
            /* AH - divisor, both zero-extended: not negative, the exit. */
            emit(u, a64_bitfield(2, false, XTD_K, ax, 8, 15));
            emit(u, a64_addsub_r(2, true, XTD_K, XTD_K, XTD_T3, A64_LSL, 0));
            self_exit(u, in, 2, a64_tb(false, XTD_K, 63, 0));
        } else {
            self_exit(u, in, 1, a64_cb(false, false, XTD_T3, 0));
        }
        emit(u, sgn ? a64_sxt(XTD_T2, ax, MO_16)
                    : a64_bitfield(2, false, XTD_T2, ax, 0, 15));
        emit(u, a64_div(sgn, false, XTD_K, XTD_T2, XTD_T3));
        if (sgn) {
            /* The quotient not its low 8 bits sign-extended: the exit. */
            emit(u, a64_sxt(XTD_T1, XTD_K, MO_8));
            emit(u, a64_addsub_r(2, false, XTD_T1, XTD_T1, XTD_K, A64_LSL, 0));
            self_exit(u, in, 1, a64_cb(true, false, XTD_T1, 0));
        }
        emit(u, a64_msub(false, XTD_T2, XTD_K, XTD_T3, XTD_T2));
        /* AL the quotient, AH the remainder (BFI into bits 8-15). */
        emit(u, a64_bitfield(1, false, XTD_K, XTD_T2, 24, 7));
        return write_reg(u, in, R_EAX, MO_16, XTD_K);
    }
    if (ot == MO_8) {
        return NO(u);
    }
    if (ot == MO_16) {
        /* T2 = DX:AX, T3 the divisor, in 32 bits. */
        emit(u, sgn ? a64_bitfield(0, false, XTD_T3, b, 0, 15)
                    : a64_bitfield(2, false, XTD_T3, b, 0, 15));
        if (!sgn) {
            /* DX - divisor, both zero-extended: not negative, the exit. */
            emit(u, a64_bitfield(2, false, XTD_K, dx, 0, 15));
            emit(u, a64_addsub_r(2, true, XTD_K, XTD_K, XTD_T3, A64_LSL, 0));
            self_exit(u, in, 2, a64_tb(false, XTD_K, 63, 0));
        } else {
            self_exit(u, in, 1, a64_cb(false, false, XTD_T3, 0));
        }
        emit(u, a64_bitfield(2, false, XTD_T2, ax, 0, 15));
        emit(u, a64_bitfield(1, false, XTD_T2, dx, 16, 15));
        emit(u, a64_div(sgn, false, XTD_K, XTD_T2, XTD_T3));
        if (sgn) {
            /* The quotient not its low 16 bits sign-extended: the exit. */
            emit(u, a64_bitfield(0, false, XTD_T1, XTD_K, 0, 15));
            emit(u, a64_addsub_r(2, false, XTD_T1, XTD_T1, XTD_K, A64_LSL, 0));
            self_exit(u, in, 1, a64_cb(true, false, XTD_T1, 0));
        }
        emit(u, a64_msub(false, XTD_T2, XTD_K, XTD_T3, XTD_T2));
        return write_reg(u, in, R_EAX, MO_16, XTD_K) &&
               write_reg(u, in, R_EDX, MO_16, XTD_T2);
    }
    if (!sf && ext) {
        self_exit(u, in, 1, a64_cb(false, false, b, 0));
        /* INT32_MIN / -1: (b + 1) | (EAX ^ INT32_MIN) is zero. */
        a64_limm(1u << 31, false, &enc);
        emit(u, a64_addsub_i(0, false, XTD_T2, b, 1, false));
        emit(u, a64_logic_i(2, false, XTD_T3, ax, enc));
        emit(u, a64_logic_r(1, false, XTD_T2, XTD_T2, XTD_T3));
        self_exit(u, in, 1, a64_cb(false, false, XTD_T2, 0));
        emit(u, a64_div(true, false, XTD_T2, ax, b));
        emit(u, a64_msub(false, dx, XTD_T2, b, ax));
        emit(u, a64_mov_r(false, ax, XTD_T2));
        return true;
    }
    if (!sf) {
        /* T2 = EDX:EAX; T3 the divisor, zero- or sign-extended. */
        emit(u, sgn ? a64_bitfield(0, true, XTD_T3, b, 0, 31)
                    : a64_mov_r(false, XTD_T3, b));
        if (!sgn) {
            /* EDX - divisor, both zero-extended: not negative, the exit. */
            emit(u, a64_mov_r(false, XTD_K, dx));
            emit(u, a64_addsub_r(2, true, XTD_K, XTD_K, XTD_T3, A64_LSL, 0));
            self_exit(u, in, 2, a64_tb(false, XTD_K, 63, 0));
        } else {
            self_exit(u, in, 1, a64_cb(false, true, XTD_T3, 0));
        }
        emit(u, a64_mov_r(false, XTD_T2, ax));
        emit(u, a64_logic_rs(1, true, XTD_T2, XTD_T2, dx, A64_LSL, 32));
        emit(u, a64_div(sgn, true, XTD_K, XTD_T2, XTD_T3));
        if (sgn) {
            /* The quotient not its low half sign-extended: the exit. */
            emit(u, a64_bitfield(0, true, XTD_T1, XTD_K, 0, 31));
            emit(u, a64_addsub_r(2, true, XTD_T1, XTD_T1, XTD_K, A64_LSL, 0));
            self_exit(u, in, 1, a64_cb(true, true, XTD_T1, 0));
        }
        emit(u, a64_msub(true, XTD_T2, XTD_K, XTD_T3, XTD_T2));
        emit(u, a64_mov_r(false, ax, XTD_K));
        emit(u, a64_mov_r(false, dx, XTD_T2));
        return true;
    }
    if (sgn && !ext) {
        emit(u, a64_logic_rs(2, true, XTD_T2, dx, ax, A64_ASR, 63));
        self_exit(u, in, 1, a64_cb(true, true, XTD_T2, 0));
    } else if (!sgn) {
        self_exit(u, in, 1, a64_cb(true, true, dx, 0));
    }
    self_exit(u, in, 1, a64_cb(false, true, b, 0));
    if (sgn) {
        /* INT64_MIN / -1: (b + 1) | (RAX ^ INT64_MIN) is zero. */
        a64_limm(1ull << 63, true, &enc);
        emit(u, a64_addsub_i(0, true, XTD_T2, b, 1, false));
        emit(u, a64_logic_i(2, true, XTD_T3, ax, enc));
        emit(u, a64_logic_r(1, true, XTD_T2, XTD_T2, XTD_T3));
        self_exit(u, in, 1, a64_cb(false, true, XTD_T2, 0));
    }
    emit(u, a64_div(sgn, true, XTD_T2, ax, b));
    emit(u, a64_msub(true, dx, XTD_T2, b, ax));
    emit(u, a64_mov_r(true, ax, XTD_T2));
    return true;
}

/*
 * Whether softfloat's exception flags are a float_status's first halfword
 * and nothing else is (the compiler's bitfield layout), so that units can
 * read and write them as one (lower_mxcsr).
 */
static bool xtd_sf_ok(void)
{
    static int ok = -1;

    if (ok < 0) {
        float_status a, b;
        uint8_t z[sizeof(float_status)] = { 0 };
        uint16_t ha, hb;

        memset(&a, 0, sizeof(a));
        set_float_exception_flags(0xffff, &a);
        memset(&b, 0xff, sizeof(b));
        set_float_exception_flags(0, &b);
        memcpy(&ha, &a, 2);
        memcpy(&hb, &b, 2);
        ok = ha == 0xffff && hb == 0 &&
             !memcmp((uint8_t *)&a + 2, z, sizeof(a) - 2);
    }
    return ok;
}

/*
 * Where a float_status keeps what MXCSR's control bits set, by setting
 * each: *RND, *FTZ, *DAZ the bit numbers (from the structure's start) of
 * the rounding mode, whose three bits are in one byte and x86's RC, and of
 * the two flushes.  False if they aren't kept so.
 */
static int sf_bits(const float_status *a, int *n)
{
    const uint8_t *b = (const uint8_t *)a;
    int first = -1;

    *n = 0;
    for (int i = 0; i < 8 * (int)sizeof(*a); i++) {
        if (b[i / 8] >> (i % 8) & 1) {
            first = first < 0 ? i : first;
            ++*n;
        }
    }
    return first;
}

static bool xtd_sf_modes(int *rnd, int *ftz, int *daz)
{
    static int ok = -1, pos[3];

    if (ok < 0) {
        float_status a;
        int n[5], hi, hi2;

        memset(&a, 0, sizeof(a));
        set_float_rounding_mode(float_round_down, &a);
        pos[0] = sf_bits(&a, &n[0]);
        memset(&a, 0, sizeof(a));
        set_float_rounding_mode(float_round_up, &a);
        hi = sf_bits(&a, &n[1]);
        memset(&a, 0, sizeof(a));
        set_float_rounding_mode(float_round_to_zero, &a);
        hi2 = sf_bits(&a, &n[2]);
        memset(&a, 0, sizeof(a));
        set_flush_to_zero(true, &a);
        pos[1] = sf_bits(&a, &n[3]);
        memset(&a, 0, sizeof(a));
        set_flush_inputs_to_zero(true, &a);
        pos[2] = sf_bits(&a, &n[4]);
        ok = float_round_nearest_even == 0 && n[0] == 1 && n[1] == 1 &&
             n[2] == 2 && n[3] == 1 && n[4] == 1 && hi == pos[0] + 1 &&
             hi2 == pos[0] && pos[0] % 8 < 6 && pos[0] >= 16 &&
             pos[1] >= 16 && pos[2] >= 16;
    }
    *rnd = pos[0];
    *ftz = pos[1];
    *daz = pos[2];
    return ok;
}

/* The bits of MXCSR that LDMXCSR's lowering changes itself (lower_mxcsr). */
#define XTD_MXCSR_MODES 0xe040u
#define XTD_MXCSR_FLAGS 0x003fu

/*
 * MXCSR, in T3, with another rounding mode, FTZ or DAZ: the host's mode, as
 * guest_fpcr() makes it, into env->host_fpcr_guest and FPCR, what native
 * code is given beside it (guest_modes()), and softfloat's mode.  T0, T1
 * and T2 are scratches.
 */
static void mxcsr_modes(XtdUnit *u, int rnd, int ftz, int daz)
{
    const struct { int from, to, n; } f[] = {
        { 13, rnd, 2 }, { 15, ftz, 1 }, { 6, daz, 1 },
    };
    uint32_t go = offsetof(CPUX86State, host_fpcr_guest);
    uint32_t no = offsetof(CPUX86State, host_fpcr_native);
    uint32_t ho = offsetof(CPUX86State, host_fpcr_held);
    uint32_t sfo = offsetof(CPUX86State, sse_status), enc = 0;
    uint32_t done = 0;

    QEMU_BUILD_BUG_ON(offsetof(CPUX86State, host_fpcr_guest) % 4 ||
                      offsetof(CPUX86State, host_fpcr_held) >= 4096 * 4 ||
                      offsetof(CPUX86State, sse_status) +
                      sizeof(float_status) > 4096);
    /* AH and NEP; RMode, RC with its bits exchanged; FZ; FIZ */
    emit(u, a64_movw(2, false, XTD_T0, 6, 0));
    emit(u, a64_lsr_i(false, XTD_T2, XTD_T3, 13));
    emit(u, a64_bitfield(1, false, XTD_T0, XTD_T2, 32 - 23, 0));
    emit(u, a64_lsr_i(false, XTD_T2, XTD_T3, 14));
    emit(u, a64_bitfield(1, false, XTD_T0, XTD_T2, 32 - 22, 0));
    emit(u, a64_lsr_i(false, XTD_T2, XTD_T3, 15));
    emit(u, a64_bitfield(1, false, XTD_T0, XTD_T2, 32 - 24, 0));
    emit(u, a64_lsr_i(false, XTD_T2, XTD_T3, 6));
    emit(u, a64_bitfield(1, false, XTD_T0, XTD_T2, 0, 0));
    switch (tcg_ncfpcr) {
    case TCG_NCFPCR_GUEST:
        /* Bit 19 is DAZ too; native code's mode is this one. */
        emit(u, a64_bitfield(1, false, XTD_T0, XTD_T2, 32 - 19, 0));
        emit(u, a64_ldst_u(2, false, XTD_T0, XTD_ENV, no));
        break;
    case TCG_NCFPCR_NATIVE:
        /* RMode, FZ, DAZ as bit 19; the trap enables, the masks', kept. */
        emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV, no));
        emit(u, a64_bitfield(1, false, XTD_T1, XTD_T2, 32 - 19, 0));
        emit(u, a64_lsr_i(false, XTD_T2, XTD_T0, 22));
        emit(u, a64_bitfield(1, false, XTD_T1, XTD_T2, 32 - 22, 2));
        emit(u, a64_ldst_u(2, false, XTD_T1, XTD_ENV, no));
        break;
    default:
        /* Native code's is QEMU's: SAME (2) if this one is, else GUEST. */
        a64_limm(6, false, &enc);
        emit(u, a64_logic_i(2, false, XTD_T1, XTD_T0, enc));
        emit(u, a64_dp1(4, false, XTD_T1, XTD_T1));
        emit(u, a64_lsr_i(false, XTD_T1, XTD_T1, 5));
        emit(u, a64_lsl_i(false, XTD_T1, XTD_T1, 1));
        emit(u, a64_ldst_u(2, false, XTD_T1, XTD_ENV, ho));
        break;
    }
    emit(u, a64_ldst_u(2, false, XTD_T0, XTD_ENV, go));
    emit(u, a64_msr_fpcr(XTD_T0));
    for (int i = 0; i < ARRAY_SIZE(f); i++) {
        int byte = f[i].to / 8;

        if (done >> byte & 1) {
            continue;
        }
        done |= 1u << byte;
        emit(u, a64_ldst_u(0, true, XTD_T1, XTD_ENV, sfo + byte));
        for (int j = i; j < ARRAY_SIZE(f); j++) {
            if (f[j].to / 8 == byte) {
                emit(u, a64_lsr_i(false, XTD_T2, XTD_T3, f[j].from));
                emit(u, a64_bitfield(1, false, XTD_T1, XTD_T2,
                                     (32 - f[j].to % 8) % 32, f[j].n - 1));
            }
        }
        emit(u, a64_ldst_u(0, false, XTD_T1, XTD_ENV, sfo + byte));
    }
}

/*
 * The bulk of a REP STOS, RCX not 0: 64 bytes at a time while as many are
 * left.
 *   lsr x12, x0, #(6 - size); cbz x12, elements
 *   dup v16, rAX
 *   bulk: ldr w11, [x28, #poll]; tbnz w11, #31, out
 *         stp q16, q16, [x26]; stp q16, q16, [x26, #32]
 *         add x26, x26, #64; sub x0, x0, #(64 >> size)
 *         lsr x12, x0, #(6 - size); cbnz x12, bulk
 *   out: cbz x0, <done, returned>
 *   elements:
 * A poll that fires leaves by the elements' own.  A chunk that faults has
 * changed no register: TCG runs the instruction from there, element by
 * element where it must (XTD_REC_REPLAY).
 */
#define XTD_STOS_BULK_LOG 6

static int stos_bulk(XtdUnit *u, int size)
{
    int cx = xtd_gpr[R_ECX], di = xtd_gpr[R_EDI], few, top, poll, done;
    bool sf = !u->c32;

    emit(u, a64_lsr_i(sf, XTD_T2, cx, XTD_STOS_BULK_LOG - size));
    few = u->nc;
    emit(u, 0);
    emit(u, a64_dupg(size, XTD_VT0, xtd_gpr[R_EAX]));
    top = u->nc;
    emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV,
                     (int)(offsetof(CPUState, neg.icount_decr.u32) -
                           sizeof(CPUState))));
    poll = u->nc;
    emit(u, 0);
    for (int off = 0; off < 64; off += 32) {
        record_replay(u);
        emit(u, a64_stp_q(XTD_VT0, XTD_VT0, di, off));
    }
    emit(u, a64_addsub_i(0, sf, di, di, 64, false));
    emit(u, a64_addsub_i(2, sf, cx, cx, 64 >> size, false));
    emit(u, a64_lsr_i(sf, XTD_T2, cx, XTD_STOS_BULK_LOG - size));
    emit(u, a64_cb(true, sf, XTD_T2, 4 * (top - u->nc)));
    u->code[poll] = a64_tbnz(XTD_T1, 31, 4 * (u->nc - poll));
    done = u->nc;
    emit(u, 0);
    u->code[few] = a64_cb(false, sf, XTD_T2, 4 * (u->nc - few));
    return done;
}

/*
 * STOS and REP STOS (REP and REPNZ alike), 64-bit addressing, or 32-bit
 * in 32-bit code: rAX's low bytes to [RDI], RDI advanced; under REP, RCX
 * times, RCX counted down.  In 32-bit code EDI and ECX change in W form
 * (they wrap at 2^32), and the store takes no write-back.
 * DF set leaves for TCG to run the instruction (XTD_RIP_TCG).  A lone
 * STOS is an ordered store, as a MOV's.  REP:
 *   ldr w11, [x28, #df]; tbnz w11, #31, <TCG>
 *   cbz x0, done; dmb ishst
 *   <the bulk, 64 bytes at a time: stos_bulk>
 *   loop: <poll: RIP the instruction>
 *         <record> str rAX, [x26], #n; sub x0, x0, #1; cbnz x0, loop
 *   done:
 * Every completed iteration is a commit point: a fault at the store, or
 * the poll, leaves with RCX and RDI past the iterations done and RIP the
 * instruction, which continues the rest (CH-105-design §8's REP).  The
 * barrier keeps earlier stores before the string's; the string's stores
 * are unordered among themselves, as fast-string operation allows; later
 * ordered stores (STLR) follow them all.
 */
static bool lower_stos(XtdUnit *u, XtdInsn *in)
{
    int size = in->d.op[1].ot;          /* rAX, read: operand 1 */
    int ax = xtd_gpr[R_EAX], cx = xtd_gpr[R_ECX], di = xtd_gpr[R_EDI];
    int top, done, bulk = -1, s;
    bool sf = !u->c32;              /* EDI and ECX wrap at 2^32 */

    QEMU_BUILD_BUG_ON(offsetof(CPUX86State, df) % 4 ||
                      offsetof(CPUX86State, df) >= 4096 * 4);
    if (in->ds.aflag != (u->c32 ? MO_32 : MO_64) ||
        in->d.op[1].unit != X86_OP_INT) {
        return NO(u);
    }
    emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV,
                       offsetof(CPUX86State, df)));
    self_exit(u, in, 2, a64_tbnz(XTD_T1, 31, 0));
    if (!is_rep(in)) {
        record(u);
        emit(u, ordered_ldst(size, false, ax, di, 0));
        emit(u, a64_addsub_i(0, sf, di, di, 1 << size, false));
        return true;
    }
    done = u->nc;
    emit(u, a64_cb(false, true, cx, 0));
    order_barrier(u, 0xd5033abf);               /* DMB ISHST */
    if (!dt_off("stosbulk")) {
        bulk = stos_bulk(u, size);
    }
    top = u->nc;
    s = add_stub(in->pc, u->c_normal, true);
    emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV,
                     (int)(offsetof(CPUState, neg.icount_decr.u32) -
                           sizeof(CPUState))));
    add_fix(u, 2, -1, s, -1);
    emit(u, a64_tbnz(XTD_T1, 31, 0));
    record(u);
    if (u->c32) {
        emit(u, a64_ldst_u(size, false, ax, di, 0));
        emit(u, a64_addsub_i(0, false, di, di, 1 << size, false));
    } else {
        emit(u, a64_str_post_sz(size, ax, di, 1 << size));
    }
    emit(u, a64_addsub_i(2, sf, cx, cx, 1, false));
    emit(u, a64_cb(true, sf, cx, 4 * (top - u->nc)));
    u->code[done] = a64_cb(false, true, cx, 4 * (u->nc - done));
    if (bulk >= 0) {
        u->code[bulk] = a64_cb(false, sf, cx, 4 * (u->nc - bulk));
    }
    return true;
}

/*
 * The bulk of a REP MOVS, RCX not 0: 64 bytes at a time while as many are
 * left, if there are XTD_MOVS_BULK to begin with and RSI and RDI aren't
 * within 64 bytes of each other, where a chunk would load what an earlier
 * element is to store (or, run again after a fault, what it stored):
 *   lsr x12, x0, #(7 - size); cbz x12, elements
 *   sub x12, x26, x25; add x12, x12, #64; lsr x12, x12, #7
 *   cbz x12, elements
 *   dmb ish
 *   bulk: ldr w11, [x28, #poll]; tbnz w11, #31, out
 *         ldp q16, q17, [x25];      stp q16, q17, [x26]
 *         ldp q16, q17, [x25, #32]; stp q16, q17, [x26, #32]
 *         add x25, x25, #64; add x26, x26, #64; sub x0, x0, #(64 >> size)
 *         lsr x12, x0, #(6 - size); cbnz x12, bulk
 *   out: dmb ishld
 *   cbz x0, <done, returned>
 *   elements:
 * A poll that fires leaves by the elements' own, past the barrier.
 * The string's stores are unordered among themselves, as fast-string
 * operation allows.  So are its loads, among themselves and with its
 * stores, which x86 doesn't allow; helper_rep_fast's bulk copies do the
 * same.  The barriers order the string with what comes before and after,
 * and later ordered stores follow its own.
 * To write-combining memory, such as a mapped buffer of a graphics card,
 * ordered stores go out one by one, and these as whole lines; a barrier
 * in the loop would drain them each time.
 * A chunk that faults has changed no register: TCG runs the instruction
 * from there, element by element where it must (XTD_REC_REPLAY).
 * RSI and RDI are compared as the guest's addresses: two views of the same
 * memory that overlap otherwise are copied by chunks.
 */
#define XTD_MOVS_BULK_LOG 7

static int movs_bulk(XtdUnit *u, XtdInsn *in, int size)
{
    int cx = xtd_gpr[R_ECX], si = xtd_gpr[R_ESI], di = xtd_gpr[R_EDI];
    int few, apart, top, poll, done;
    bool sf = !u->c32;

    emit(u, a64_lsr_i(sf, XTD_T2, cx, XTD_MOVS_BULK_LOG - size));
    few = u->nc;
    emit(u, 0);
    emit(u, a64_addsub_r(2, sf, XTD_T2, di, si, A64_LSL, 0));
    emit(u, a64_addsub_i(0, sf, XTD_T2, XTD_T2, 64, false));
    emit(u, a64_lsr_i(sf, XTD_T2, XTD_T2, 7));
    apart = u->nc;
    emit(u, 0);
    order_barrier(u, 0xd5033bbf);               /* DMB ISH */
    top = u->nc;
    emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV,
                     (int)(offsetof(CPUState, neg.icount_decr.u32) -
                           sizeof(CPUState))));
    poll = u->nc;
    emit(u, 0);
    for (int off = 0; off < 64; off += 32) {
        record_replay(u);
        emit(u, a64_ldp_q(XTD_VT0, XTD_VT1, si, off));
        record_replay(u);
        emit(u, a64_stp_q(XTD_VT0, XTD_VT1, di, off));
    }
    emit(u, a64_addsub_i(0, sf, si, si, 64, false));
    emit(u, a64_addsub_i(0, sf, di, di, 64, false));
    emit(u, a64_addsub_i(2, sf, cx, cx, 64 >> size, false));
    emit(u, a64_lsr_i(sf, XTD_T2, cx, 6 - size));
    emit(u, a64_cb(true, sf, XTD_T2, 4 * (top - u->nc)));
    u->code[poll] = a64_tbnz(XTD_T1, 31, 4 * (u->nc - poll));
    order_barrier(u, 0xd50339bf);               /* DMB ISHLD */
    done = u->nc;
    emit(u, 0);
    u->code[few] = a64_cb(false, sf, XTD_T2, 4 * (u->nc - few));
    u->code[apart] = a64_cb(false, sf, XTD_T2, 4 * (u->nc - apart));
    return done;
}

/*
 * MOVS and REP MOVS (REP and REPNZ alike), 64-bit addressing, or 32-bit in
 * 32-bit code: an element from [RSI] (its segment flat: FS and GS decline)
 * to [RDI] (ES), both advanced; under REP, RCX times, RCX counted down.
 * In 32-bit code the three change in W form (they wrap at 2^32).
 * DF set leaves for TCG to run the instruction
 * (XTD_RIP_TCG).  Each element's load and store are ordered (LDAPR,
 * STLR), as a MOV's, and both come before any register changes:
 *   ldr w11, [x28, #df]; tbnz w11, #31, <TCG>
 *   cbz x0, done
 *   <the bulk, if long: movs_bulk>
 *   loop: <poll: RIP the instruction>
 *         <record> ldapr rT, [x25]; <record> stlr rT, [x26]
 *         add x25, x25, #n; add x26, x26, #n; sub x0, x0, #1; cbnz x0, loop
 *   done:
 * A fault at either access, or the poll, leaves RSI, RDI and RCX past the
 * elements done and RIP the instruction, which continues the rest; the
 * elements in order give an overlapping copy x86's result.  A lone MOVS
 * leaves RCX alone.
 */
static bool lower_movs(XtdUnit *u, XtdInsn *in)
{
    int size = in->d.b & 1 ? in->ds.dflag : MO_8;
    int cx = xtd_gpr[R_ECX], si = xtd_gpr[R_ESI], di = xtd_gpr[R_EDI];
    int top, done, bulk = -1, s;
    bool sf = !u->c32;              /* ESI, EDI and ECX wrap at 2^32 */

    if (in->ds.aflag != (u->c32 ? MO_32 : MO_64) ||
        in->ds.override == R_FS || in->ds.override == R_GS ||
        dt_off("movs")) {
        return NO(u);
    }
    emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV,
                       offsetof(CPUX86State, df)));
    self_exit(u, in, 2, a64_tbnz(XTD_T1, 31, 0));
    if (!is_rep(in)) {
        record(u);
        emit(u, ordered_ldst(size, true, XTD_T2, si, 0));
        record(u);
        emit(u, ordered_ldst(size, false, XTD_T2, di, 0));
        emit(u, a64_addsub_i(0, sf, si, si, 1 << size, false));
        emit(u, a64_addsub_i(0, sf, di, di, 1 << size, false));
        return true;
    }
    done = u->nc;
    emit(u, a64_cb(false, sf, cx, 0));
    if (!dt_off("movsbulk")) {
        bulk = movs_bulk(u, in, size);
    }
    top = u->nc;
    s = add_stub(in->pc, u->c_normal, true);
    emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV,
                     (int)(offsetof(CPUState, neg.icount_decr.u32) -
                           sizeof(CPUState))));
    add_fix(u, 2, -1, s, -1);
    emit(u, a64_tbnz(XTD_T1, 31, 0));
    record(u);
    emit(u, ordered_ldst(size, true, XTD_T2, si, 0));
    record(u);
    emit(u, ordered_ldst(size, false, XTD_T2, di, 0));
    emit(u, a64_addsub_i(0, sf, si, si, 1 << size, false));
    emit(u, a64_addsub_i(0, sf, di, di, 1 << size, false));
    emit(u, a64_addsub_i(2, sf, cx, cx, 1, false));
    emit(u, a64_cb(true, sf, cx, 4 * (top - u->nc)));
    u->code[done] = a64_cb(false, sf, cx, 4 * (u->nc - done));
    if (bulk >= 0) {
        u->code[bulk] = a64_cb(false, sf, cx, 4 * (u->nc - bulk));
    }
    return true;
}

/*
 * XLAT: AL from [rBX + AL zero-extended], the address wrapped at the code's
 * width; FS and GS decline.
 */
static bool lower_xlat(XtdUnit *u, XtdInsn *in)
{
    if (in->ds.aflag != (u->c32 ? MO_32 : MO_64) ||
        in->ds.override == R_FS || in->ds.override == R_GS ||
        dt_off("xlat")) {
        return NO(u);
    }
    u->a_valid = false;
    emit(u, a64_addsub_x(0, !u->c32, XTD_T0, xtd_gpr[R_EBX], xtd_gpr[R_EAX],
                         0 /* UXTB */));
    record(u);
    emit(u, ordered_ldst(MO_8, true, XTD_T2, XTD_T0, 0));
    return write_reg(u, in, R_EAX, MO_8, XTD_T2);
}

/*
 * LODS: rAX's low bytes from [RSI], then RSI advanced, as a lone MOVS (its
 * ordered load, its addressing, DF set left to TCG).  REP LODS is TCG's.
 */
static bool lower_lods(XtdUnit *u, XtdInsn *in)
{
    int size = in->d.b & 1 ? in->ds.dflag : MO_8, si = xtd_gpr[R_ESI];

    if (in->ds.aflag != (u->c32 ? MO_32 : MO_64) ||
        in->ds.override == R_FS || in->ds.override == R_GS ||
        (in->ds.prefix & (PREFIX_REPZ | PREFIX_REPNZ)) || dt_off("lods")) {
        return NO(u);
    }
    emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV,
                       offsetof(CPUX86State, df)));
    self_exit(u, in, 2, a64_tbnz(XTD_T1, 31, 0));
    record(u);
    emit(u, ordered_ldst(size, true, XTD_T2, si, 0));
    emit(u, a64_addsub_i(0, !u->c32, si, si, 1 << size, false));
    return write_reg(u, in, R_EAX, size, XTD_T2);
}

/*
 * CLC, STC and CMC: the host's carry cleared, in the polarity that makes it
 * CF 0 or 1, or its polarity turned; any recipe materialized first, for the
 * other flags.  Nothing if CF is dead after it.
 */
static bool lower_carry(XtdUnit *u, XtdInsn *in)
{
    if (!(in->flive & F_C)) {
        return true;
    }
    materialize(u);
    if (in->op == XTD_CMC) {
        u->c_normal = !u->c_normal;
        return true;
    }
    emit(u, a64_rmif(A64_ZR, 63, 2));
    u->c_normal = in->op == XTD_CLC;
    return true;
}

/*
 * STMXCSR and LDMXCSR m32, with x-ssefp=native: while units run, FPCR
 * holds the guest's FP mode and FPSR's cumulative flags are the guest's,
 * as in TCG's code.  The MXCSR the guest sees is env->mxcsr, plus the
 * flags softfloat raised in TCG's helpers, plus FPSR's
 * (update_mxcsr_from_sse_status).
 *
 * STMXCSR stores that union and leaves it in env->mxcsr, as TCG does.
 * Softfloat's flags and FPSR are left as they are: TCG also folds FPSR's
 * into softfloat's, but every reader takes the union.  FPSR's IOC to IXC
 * and softfloat's invalid to inexact share their bits; DE is FPSR.IDC or
 * softfloat's input_denormal_used, and output_denormal_flushed is UE and
 * PE.
 *
 * LDMXCSR of a value whose other bits are env->mxcsr's (only the flags
 * change): env->mxcsr the value, softfloat's flags and FPSR its flags,
 * FPCR unchanged, as cpu_set_mxcsr leaves them.  One that changes the
 * rounding, DAZ or FTZ loads the new mode too (mxcsr_modes), as Intel's
 * math library does around single operations.  One that changes the masks
 * or the reserved bits leaves for TCG to run the instruction
 * (XTD_RIP_TCG).
 */
static bool lower_mxcsr_op(XtdUnit *u, XtdInsn *in)
{
    uint32_t sfo = offsetof(CPUX86State, sse_status);
    uint32_t mxo = offsetof(CPUX86State, mxcsr);
    uint32_t enc = 0;
    int rnd, ftz, daz, skip;

    QEMU_BUILD_BUG_ON(offsetof(CPUX86State, mxcsr) % 4 ||
                      offsetof(CPUX86State, mxcsr) >= 4096 * 4 ||
                      offsetof(CPUX86State, sse_status) % 2 ||
                      offsetof(CPUX86State, sse_status) >= 4096 * 2);
    /* The m32: STMXCSR's operand 0, LDMXCSR's 1. */
    if (!tcg_ssefp_native || !xtd_sf_ok() ||
        !in->d.op[in->op == XTD_LDMXCSR].has_ea) {
        return NO(u);
    }
    if (in->op == XTD_STMXCSR) {
        emit(u, a64_mrs_fpsr(XTD_T1));
        emit(u, a64_ldst_u(1, true, XTD_T2, XTD_ENV, sfo));
        emit(u, a64_logic_r(1, false, XTD_T3, XTD_T1, XTD_T2));
        /* IE at bit 0; ZE, OE, UE, PE from bits 1-4 to 2-5 (BFI #1, #5) */
        emit(u, a64_bitfield(1, false, XTD_T3, XTD_T3, 31, 4));
        /* DE (BFI #1, #1) */
        emit(u, a64_bitfield(2, false, XTD_T1, XTD_T1, 7, 7));
        emit(u, a64_logic_rs(1, false, XTD_T1, XTD_T1, XTD_T2, A64_LSR, 14));
        emit(u, a64_bitfield(1, false, XTD_T3, XTD_T1, 31, 0));
        a64_limm(0x3f, false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T3, XTD_T3, enc));
        /* UE and PE (SBFX #6, #1) */
        emit(u, a64_bitfield(0, false, XTD_T2, XTD_T2, 6, 6));
        a64_limm(0x30, false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2, enc));
        emit(u, a64_logic_r(1, false, XTD_T3, XTD_T3, XTD_T2));
        emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV, mxo));
        emit(u, a64_logic_r(1, false, XTD_T3, XTD_T3, XTD_T1));
        if (!store(u, in, 2, XTD_T3)) {
            return NO(u);
        }
        emit(u, a64_ldst_u(2, false, XTD_T3, XTD_ENV, mxo));
        return true;
    }
    if (!load(u, in, 2, XTD_T3)) {
        return NO(u);
    }
    emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV, mxo));
    emit(u, a64_logic_r(2, false, XTD_T2, XTD_T3, XTD_T1));
    a64_limm(~XTD_MXCSR_FLAGS, false, &enc);
    emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2, enc));
    u->a_valid = false;
    if (dt_off("mxmode") || !xtd_sf_modes(&rnd, &ftz, &daz)) {
        self_exit(u, in, 1, a64_cb(true, false, XTD_T2, 0));
    } else {
        skip = u->nc;
        emit(u, 0);
        a64_limm(~(XTD_MXCSR_MODES & 0xff00u), false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2, enc));
        a64_limm(~(XTD_MXCSR_MODES & 0xffu), false, &enc);
        emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2, enc));
        self_exit(u, in, 1, a64_cb(true, false, XTD_T2, 0));
        mxcsr_modes(u, rnd, ftz, daz);
        u->code[skip] = a64_cb(false, false, XTD_T2, 4 * (u->nc - skip));
    }
    emit(u, a64_ldst_u(2, false, XTD_T3, XTD_ENV, mxo));
    /* Softfloat's flags and FPSR's: IE, then ZE, OE, UE, PE at bits 1-4 */
    emit(u, a64_lsr_i(false, XTD_T2, XTD_T3, 1));
    emit(u, a64_bitfield(1, false, XTD_T2, XTD_T3, 0, 0));
    a64_limm(0x1f, false, &enc);
    emit(u, a64_logic_i(0, false, XTD_T2, XTD_T2, enc));
    /* DE: FPSR.IDC, softfloat's input_denormal_used */
    emit(u, a64_bitfield(2, false, XTD_T1, XTD_T3, 1, 1));
    emit(u, a64_logic_rs(1, false, XTD_T0, XTD_T2, XTD_T1, A64_LSL, 7));
    emit(u, a64_msr_fpsr(XTD_T0));
    emit(u, a64_logic_rs(1, false, XTD_T2, XTD_T2, XTD_T1, A64_LSL, 14));
    emit(u, a64_ldst_u(1, false, XTD_T2, XTD_ENV, sfo));
    return true;
}

static bool lower_mxcsr(XtdUnit *u, XtdInsn *in)
{
    xown(u, XOWN_SSE);
    if (!lower_mxcsr_op(u, in)) {
        return false;
    }
    if (in->op == XTD_LDMXCSR) {
        xunowned(u);
        xmxcsr(u);
    }
    return true;
}

/*
 * BTC/BTS/BTR of a register, the bit a register or an immediate: BT's
 * flags (CF the old bit by RMIF, ZF kept, the rest undefined and left),
 * then the bit complemented, set or cleared.  Of memory: lower_bt_mem's.
 */
static bool lower_btx(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o2 = &in->d.op[2];
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    unsigned w = sf ? 64 : 32;
    int r, b, lop = in->op == XTD_BTC ? 2 : in->op == XTD_BTS ? 1 : 0;
    bool bimm;
    uint64_t bval;
    uint32_t enc = 0;

    if (in->d.op[0].has_ea) {
        return lower_bt_mem(u, in);
    }
    if (ot < MO_32 || !operand(u, in, 2, XTD_T1, &b, &bimm, &bval)) {
        return NO(u);
    }
    r = greg(u, in, in->d.op[0].n, ot);
    if (o2->unit == X86_OP_IMM) {
        unsigned bit = bval & (w - 1);
        uint64_t m = 1ull << bit;

        if (in->flive & F_C) {
            emit(u, a64_bitfield(2, sf, XTD_T3, r, bit, bit));
            emit(u, a64_rmif(XTD_T3, 63, 2));
            u->c_normal = true;
        }
        a64_limm(lop ? m : ~m & (sf ? ~0ull : 0xffffffffull), sf, &enc);
        emit(u, a64_logic_i(lop ? lop : 0, sf, r, r, enc));
        return true;
    }
    if (in->flive & F_C) {
        emit(u, a64_shiftv(1, sf, XTD_T3, r, b));
        emit(u, a64_rmif(XTD_T3, 63, 2));
        u->c_normal = true;
    }
    emit(u, a64_movw(2, false, XTD_T2, 1, 0));
    emit(u, a64_shiftv(0, sf, XTD_T2, XTD_T2, b));
    emit(u, lop == 0 ? a64_bic(sf, r, r, XTD_T2)
                     : a64_logic_r(lop, sf, r, r, XTD_T2));
    return true;
}

/*
 * The shifts the fast path below doesn't take: by one, by CL, 8 and 16
 * bits, memory operands.  The result into T2 (the operation's width at
 * least 32 bits: 8/16-bit sources zero- or sign-extended as the shift
 * needs), written back, then the flags: CF the last bit out (x15), ZF and
 * SF from the result, OF as a one-bit shift's (undefined otherwise), PF's
 * source the result, AF left (undefined).  By CL, a zero count changes no
 * flag: they are computed only past a CBZ, in the carry's polarity here.
 */
/*
 * SHLD/SHRD of a 32- or 64-bit operand by CL, its value in R (T1, if from
 * memory, which the result is stored to before any flag changes): the count C masked to the
 * width (T3).  SHLD is r << c OR'd with s >> (w - c), that taken as a
 * shift by one and then by c ^ (w - 1), so that a count of 0 leaves r;
 * SHRD the mirror.  The flags as the immediate form's, past a CBZ on the
 * count (a count of 0 changes none) and in the carry's polarity there:
 * CF the last bit out of r, OF SHLD's CF ^ the result's sign, SHRD's the
 * result's sign ^ that of the operands shifted one less (s's bit c - 1 ^
 * bit c - 2, or r's sign when c is 1: bit c - 1 of s ^ EXTR(s, r, w - 1)).
 */
static bool lower_shd_cl(XtdUnit *u, XtdInsn *in, int r)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, shl = in->op == XTD_SHLD;
    unsigned w = sf ? 64 : 32;
    uint8_t live = in->flive & in->fdef;
    bool pol = u->c_normal;
    int s = xtd_gpr[in->d.op[2].n];
    int t = in->d.op[0].has_ea ? XTD_ADDR : XTD_T1;
    uint32_t enc = 0;
    int skip;

    if (dt_off("dblcl")) {
        return NO(u);
    }
    a64_limm(w - 1, false, &enc);
    u->a_valid = false;     /* T0 is a temporary from here */
    emit(u, a64_logic_i(0, false, XTD_T3, xtd_gpr[R_ECX], enc));
    emit(u, a64_logic_i(2, false, XTD_T0, XTD_T3, enc));
    emit(u, a64_shiftv(shl ? 0 : 1, sf, XTD_T2, r, XTD_T3));
    emit(u, shl ? a64_lsr_i(sf, t, s, 1) : a64_lsl_i(sf, t, s, 1));
    emit(u, a64_shiftv(shl ? 1 : 0, sf, t, t, XTD_T0));
    emit(u, a64_logic_r(1, sf, XTD_T2, XTD_T2, t));
    if (in->d.op[0].has_ea) {
        if (!store(u, in, ot, XTD_T2)) {
            return false;
        }
        u->a_valid = false;
    }
    if (live) {
        skip = u->nc;
        emit(u, a64_cb(false, false, XTD_T3, 0));
        if (shl) {
            /* CF: bit w - c of r; OF: CF ^ the result's sign. */
            emit(u, a64_addsub_r(2, false, XTD_CFBIT, A64_ZR, XTD_T3,
                                 A64_LSL, 0));
            emit(u, a64_shiftv(1, sf, XTD_CFBIT, r, XTD_CFBIT));
            if (live & F_O) {
                emit(u, a64_logic_rs(2, sf, XTD_T0, XTD_CFBIT, XTD_T2,
                                     A64_LSR, w - 1));
            }
        } else {
            /* CF: bit c - 1 of r. */
            u->k_valid = false;
            emit(u, a64_addsub_i(2, false, XTD_K, XTD_T3, 1, false));
            emit(u, a64_shiftv(1, sf, XTD_CFBIT, r, XTD_K));
            if (live & F_O) {
                emit(u, a64_extr(sf, XTD_T0, s, r, w - 1));
                emit(u, a64_logic_r(2, sf, XTD_T0, XTD_T0, s));
                emit(u, a64_shiftv(1, sf, XTD_T0, XTD_T0, XTD_K));
            }
        }
        emit(u, a64_logic_r(3, sf, A64_ZR, XTD_T2, XTD_T2));
        emit(u, a64_rmif(XTD_CFBIT, 63, 2));
        if (live & F_O) {
            emit(u, a64_rmif(XTD_T0, 0, 1));
        }
        if (live & F_P) {
            emit(u, a64_mov_r(sf, XTD_PF, XTD_T2));
        }
        if (!pol) {
            cfinv(u, CF_SHIFT);
        }
        u->code[skip] = a64_cb(false, false, XTD_T3, 4 * (u->nc - skip));
        u->c_normal = pol;
    }
    if (!in->d.op[0].has_ea) {
        emit(u, a64_mov_r(sf, r, XTD_T2));
    }
    return true;
}

/*
 * SHLD/SHRD of a 32- or 64-bit register or memory operand by an immediate:
 * EXTR.  The flags
 * as SHL's and SHR's (CF the last bit out, OF the sign's change against
 * the operand shifted one less), AF left; a count of 0 changes nothing,
 * but memory is still written.
 */
static bool lower_shd(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, shl = in->op == XTD_SHLD;
    unsigned w = sf ? 64 : 32, cnt = in->d.immediate & (w - 1);
    uint8_t live = in->flive & in->fdef;
    bool mem = in->d.op[0].has_ea;
    int r, s, bit;

    if (ot < MO_32 || (mem && dt_off("shdmem")) ||
        in->d.op[2].unit != X86_OP_INT ||
        in->d.op[2].has_ea || dt_off("shd")) {
        return NO(u);
    }
    if (in->d.e.op3 != X86_TYPE_I) {
        return rmw_src(u, in, ot, &r) && lower_shd_cl(u, in, r);
    }
    if (!rmw_src(u, in, ot, &r)) {
        return false;
    }
    s = xtd_gpr[in->d.op[2].n];
    if (cnt == 0) {
        if (!sf && !mem) {
            emit(u, a64_mov_r(false, r, r));
        }
        return !mem || store(u, in, ot, r);
    }
    if (!live && !mem && !dt_off("shreg")) {
        emit(u, shl ? a64_extr(sf, r, r, s, w - cnt)
                    : a64_extr(sf, r, s, r, cnt));
        return true;
    }
    emit(u, shl ? a64_extr(sf, XTD_T2, r, s, w - cnt)
                : a64_extr(sf, XTD_T2, s, r, cnt));
    if (mem && !store(u, in, ot, XTD_T2)) {
        return false;
    }
    if (live) {
        u->a_valid = false;     /* T0 is a temporary from here */
        bit = shl ? w - cnt : cnt - 1;
        emit(u, a64_bitfield(2, sf, XTD_CFBIT, r, bit, bit));
        emit(u, a64_logic_r(3, sf, A64_ZR, XTD_T2, XTD_T2));
        emit(u, a64_rmif(XTD_CFBIT, 63, 2));
        if (live & F_O) {
            if (shl) {
                emit(u, a64_logic_rs(2, sf, XTD_T0, XTD_CFBIT, XTD_T2,
                                     A64_LSR, w - 1));
            } else {
                emit(u, cnt > 1 ? a64_extr(sf, XTD_T0, s, r, cnt - 1)
                                : a64_mov_r(sf, XTD_T0, r));
                emit(u, a64_logic_r(2, sf, XTD_T0, XTD_T0, XTD_T2));
                emit(u, a64_lsr_i(sf, XTD_T0, XTD_T0, w - 1));
            }
            emit(u, a64_rmif(XTD_T0, 0, 1));
        }
        if (live & F_P) {
            emit(u, a64_mov_r(sf, XTD_PF, XTD_T2));
        }
        u->c_normal = true;
    }
    if (!mem) {
        emit(u, a64_mov_r(sf, r, XTD_T2));
    }
    return true;
}

static bool lower_shift_gen(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64, narrow = ot < MO_32, mem = in->d.op[0].has_ea;
    unsigned w = 8 << ot, nsh = narrow ? 32 - w : 0;
    bool var = in->d.op[2].unit == X86_OP_INT;
    unsigned cnt = in->d.op[2].unit == X86_OP_SKIP ? 1
                   : in->d.immediate & (sf ? 63 : 31);
    int kind = in->op == XTD_SHL ? 0 : in->op == XTD_SHR ? 1 : 2;
    uint8_t live = in->flive & in->fdef;
    bool pol = u->c_normal;
    int a, src, cx = -1, skip = -1, res = XTD_T2;

    if (var && (in->d.op[2].n != R_ECX || in->d.op[2].ot != MO_8)) {
        return NO(u);
    }
    if (!rmw_src(u, in, ot, &a)) {
        return false;
    }
    src = a;
    if (!live && !mem && !narrow && !dt_off("shreg")) {
        res = a;        /* no flags to take from the source: into it */
    }
    if (narrow && kind == 2) {
        emit(u, a64_sxt(XTD_T1, a, ot));
        src = XTD_T1;
    } else if (narrow && kind == 1 && !mem) {
        emit(u, a64_bitfield(2, false, XTD_T1, a, 0, w - 1));   /* UXT */
        src = XTD_T1;
    }
    if (var) {
        cx = xtd_gpr[R_ECX];
        emit(u, a64_shiftv(kind, sf, res, src, cx));
    } else if (cnt == 0) {
        /* A 32-bit register is zero-extended; memory is written, as on x86. */
        if (!mem && ot == MO_32) {
            emit(u, a64_mov_r(false, a, a));
        }
        return !mem || store(u, in, ot, a);
    } else {
        emit(u, kind == 0 ? a64_lsl_i(sf, res, src, cnt)
             : kind == 1 ? a64_lsr_i(sf, res, src, cnt)
             : a64_asr_i(sf, res, src, cnt));
    }
    if (mem && !store(u, in, ot, XTD_T2)) {
        return false;
    }
    if (live) {
        u->a_valid = false;     /* T0 is a temporary from here */
        if (var) {
            uint32_t enc = 0;

            a64_limm(sf ? 63 : 31, false, &enc);
            emit(u, a64_logic_i(0, false, XTD_T3, cx, enc));
            skip = u->nc;
            emit(u, a64_cb(false, false, XTD_T3, 0));
            /* CF: bit w - c (SHL) or c - 1 of the source. */
            if (kind == 0 && narrow) {
                emit(u, a64_movw(2, false, XTD_CFBIT, w, 0));
                emit(u, a64_addsub_r(2, false, XTD_CFBIT, XTD_CFBIT, XTD_T3,
                                     A64_LSL, 0));
            } else if (kind == 0) {
                emit(u, a64_addsub_r(2, sf, XTD_CFBIT, A64_ZR, XTD_T3,
                                     A64_LSL, 0));
            } else {
                emit(u, a64_addsub_i(2, false, XTD_CFBIT, XTD_T3, 1, false));
            }
            emit(u, a64_shiftv(1, sf, XTD_CFBIT, src, XTD_CFBIT));
        } else {
            int bit = kind == 0 ? (int)w - (int)cnt : (int)cnt - 1;

            if (bit < 0 || bit >= (sf ? 64 : 32)) {
                emit(u, a64_movw(2, false, XTD_CFBIT, 0, 0));
            } else {
                emit(u, a64_bitfield(2, sf, XTD_CFBIT, src, bit, bit));
            }
        }
        if (narrow) {
            emit(u, a64_lsl_i(false, XTD_T0, XTD_T2, nsh));
            emit(u, a64_logic_r(3, false, A64_ZR, XTD_T0, XTD_T0));
        } else {
            emit(u, a64_logic_r(3, sf, A64_ZR, XTD_T2, XTD_T2));
        }
        emit(u, a64_rmif(XTD_CFBIT, 63, 2));
        if ((live & F_O) && kind != 2) {
            /* SHL: MSB(result) ^ CF; SHR: MSB(source).  SAR's is 0. */
            if (kind == 0) {
                emit(u, a64_logic_rs(2, sf, XTD_T0, XTD_CFBIT, XTD_T2,
                                     A64_LSR, w - 1));
            } else {
                emit(u, a64_lsr_i(sf, XTD_T0, src, w - 1));
            }
            emit(u, a64_rmif(XTD_T0, 0, 1));
        }
        if (live & F_P) {
            emit(u, a64_mov_r(sf, XTD_PF, XTD_T2));
        }
        if (var && !pol) {
            cfinv(u, CF_SHIFT);
        }
        u->c_normal = var ? pol : true;
        if (skip >= 0) {
            u->code[skip] = a64_cb(false, false, XTD_T3, 4 * (u->nc - skip));
        }
    }
    if (mem) {
        return true;
    }
    if (ot == MO_64 || ot == MO_32) {
        if (res != a) {
            emit(u, a64_mov_r(sf, a, XTD_T2));
        }
        return true;
    }
    return write_reg(u, in, in->d.op[0].n, ot, XTD_T2);
}

static bool lower_shift(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    bool sf = ot == MO_64;
    unsigned w = sf ? 64 : 32;
    bool one = in->d.op[2].unit == X86_OP_SKIP && !dt_off("shlone");
    unsigned cnt = one ? 1 : in->d.immediate & (w - 1);
    uint8_t live = in->flive & in->fdef;
    /* OF of a shift by one: SHL's from ADDS, SAR's 0 (TST's V), SHR's here. */
    bool of1 = cnt == 1 && (live & F_O) && !dt_off("shlone");
    int r, src;

    if (in->d.op[0].has_ea || ot < MO_32 ||
        (in->d.op[2].unit != X86_OP_IMM && !one) ||
        (cnt == 1 && (live & F_O) && !of1)) {
        return lower_shift_gen(u, in);
    }
    r = greg(u, in, in->d.op[0].n, ot);
    src = r == u->fuse_reg ? u->fuse_src : r;   /* a MOV fused into it */
    if (cnt == 0) {
        /* The zero extension, and the MOV fused into it. */
        if (ot == MO_32 || src != r) {
            emit(u, a64_mov_r(sf, r, src));
        }
        return true;
    }
    if (in->op == XTD_SHL && cnt == 1 && live && !dt_off("shlone")) {
        /*
         * SHL by one is r + r: ADDS gives CF (the bit shifted out), OF
         * (MSB(result) ^ CF), SF and ZF; AF is undefined, its source left.
         * PF only an export reads is deferred.
         */
        emit(u, a64_addsub_r(1, sf, r, src, src, A64_LSL, 0));
        u->c_normal = true;
        if ((live & F_P) && (in->freal & in->fdef & F_P)) {
            emit(u, a64_mov_r(sf, XTD_PF, r));
        } else if (live & F_P) {
            defer(u, F_P, 5, sf, r, -1, -1, false, 0, 0);
        }
        return true;
    }
    if (of1 && in->op == XTD_SHR) {
        /* SHR by one's OF: the source's MSB, taken before the shift. */
        u->a_valid = false;     /* T0 is a temporary from here */
        emit(u, a64_lsr_i(sf, XTD_T0, src, w - 1));
    }
    if (live & (F_C | F_Z | F_S | F_O | F_P)) {
        /* CF: the last bit shifted out, taken before the shift. */
        unsigned bit = in->op == XTD_SHL ? w - cnt : cnt - 1;

        emit(u, a64_bitfield(2, sf, XTD_CFBIT, src, bit, bit));
    }
    if (live && !(in->freal & in->fdef) && !(of1 && in->op == XTD_SHR)) {
        /* For exports only: a recipe of the result and the carry-out. */
        emit(u, in->op == XTD_SHL ? a64_lsl_i(sf, r, src, cnt)
             : in->op == XTD_SHR ? a64_lsr_i(sf, r, src, cnt)
             : a64_asr_i(sf, r, src, cnt));
        defer(u, live & ~F_A, 3, sf, -1, XTD_CFBIT, r, false, 0, 0);
        return true;
    }
    emit(u, in->op == XTD_SHL ? a64_lsl_i(sf, r, src, cnt)
         : in->op == XTD_SHR ? a64_lsr_i(sf, r, src, cnt)
         : a64_asr_i(sf, r, src, cnt));
    if (live & (F_C | F_Z | F_S | F_O)) {
        /* ZF, SF from the result (OF undefined past one bit), CF in C. */
        emit(u, a64_logic_r(3, sf, A64_ZR, r, r));
        emit(u, a64_rmif(XTD_CFBIT, 63, 2));
        if (of1 && in->op == XTD_SHR) {
            emit(u, a64_rmif(XTD_T0, 0, 1));
        }
        u->c_normal = true;
    }
    if (live & F_P) {
        emit(u, a64_mov_r(sf, XTD_PF, r));
    }
    /* AF is undefined after a shift: its source is left as it was. */
    return true;
}

/* x86 condition (0-15) to AArch64, for the carry's current polarity. */
static bool a64_cond(XtdUnit *u, int cc, int *out)
{
    static const int8_t inv_c[16] = {
        A64_VS, A64_VC, A64_LO, A64_HS, A64_EQ, A64_NE, A64_LS, A64_HI,
        A64_MI, A64_PL, -1, -1, A64_LT, A64_GE, A64_LE, A64_GT,
    };

    if (cc == 10 || cc == 11) {
        return NO(u);       /* PF: not yet */
    }
    if (u->c_normal && (cc >= 2 && cc <= 7)) {
        if (cc == 2 || cc == 3) {
            *out = cc == 2 ? A64_HS : A64_LO;
            return true;
        }
        if (cc == 6 || cc == 7) {
            cfinv(u, CF_COND);
            u->c_normal = false;
        }
    }
    *out = inv_c[cc];
    return true;
}

/*
 * The AArch64 condition that FCMP's flags give each x86 condition after
 * UCOMISD or COMISD: unordered takes B, BE and P (LT, LE and VS).  E and NE
 * are right only of operands known to be ordered.
 */
static const int8_t fcmp_cond[16] = {
    -1, -1, A64_LT, A64_GE, A64_EQ, A64_NE, A64_LE, A64_GT,
    -1, -1, A64_VS, A64_VC, -1, -1, -1, -1,
};

/*
 * Whether the instruction after I, a UCOMISD, COMISD or a Jcc on its
 * flags, is a Jcc that can branch on FCMP's own flags; ORDERED: the
 * operands are known to be.  Not one to a join that needs flags, whose
 * other edges bring x86's.  Sets tf_ordered for that Jcc.
 */
static bool fcmp_branch(XtdUnit *u, int i, bool ordered)
{
    const XtdInsn *in = &u->insn[i], *nx;
    int cc;

    if (i + 1 >= u->n || in->ft != i + 1 || !(cpuinfo & CPUINFO_FLAGM2) ||
        dt_off("fcmpbr")) {
        return false;
    }
    nx = &u->insn[i + 1];
    cc = nx->d.b & 0xf;
    /* Past a JP not taken there is no NaN. */
    ordered |= in->op == XTD_JCC && (in->d.b & 0xf) == 10;
    if (nx->op != XTD_JCC || nx->join || nx->landing || fcmp_cond[cc] < 0 ||
        ((cc == 4 || cc == 5) && !ordered) ||
        (nx->target > i + 1 && u->insn[nx->target].lin)) {
        return false;
    }
    u->tf_ordered = ordered;
    return true;
}

/*
 * Before an edge into join T: the flags T needs in the convention, nothing
 * deferred (a join's state is the same on every edge).
 */
static void normalize(XtdUnit *u, int t)
{
    uint8_t m = u->insn[t].lin;

    if (u->dfr & m) {
        materialize_why(u, MAT_JOIN);
    }
    u->dfr = 0;
    if (u->c_normal && (m & F_C)) {
        cfinv(u, CF_JOIN);
    }
    u->c_normal = false;
    xclaim(u, t);
    vnorm(u, &u->jv[t]);
}

/* Canonical vectors: every XMM in its place, in x86 order. */
static void vout(XtdUnit *u)
{
    XtdVState c;

    vcanon(&c);
    vnorm(u, &c);
}

/*
 * A plain exit's stub, from its state ST: the vectors canonical, the
 * deferred flags, the carry to the convention, RIP into x10, to the
 * dispatcher; or, one that may link, its link word first.
 */
static void stub_exit(XtdUnit *u, const XtdStub *st)
{
    int k = add_rip_lit(u, st->rip);

    if (u->ndisp == ARRAY_SIZE(u->disp_at) || u->nlink == XTD_MAX_STUBS) {
        u->overflow = true;
        return;
    }
    vout(u);
    if (st->dfr) {
        materialize_from(u, st->dfr, st->dfr_kind, st->dfr_sf, st->dfr_a,
                         st->dfr_b, st->dfr_res, st->dfr_bimm,
                         st->dfr_imm, st->dfr_nsh);
    }
    if (st->c_normal && !(st->dfr & F_NZCV) &&
        ((st->rip & (XTD_RIP_TCG | XTD_RIP_SLOW)) ||
         !cf_unrooted(PFR_EXIT))) {
        cfinv(u, CF_STUB);
    }
    if (rip_first()) {
        add_fix(u, 3, -1, -1, k);
        emit(u, a64_ldr_lit(XTD_T0, 0));
    }
    if (xtd_build_linkable && !st->poll && !(st->rip & XTD_RIP_SLOW)) {
        /*
         * A static exit that may link, to any unit's code for RIP (none
         * of which polls at its start or reads x10): a backward one
         * polls first, as the dispatcher would; a forward one needn't
         * (§6).  Unlinked, a NOP: on to the RIP's load and the
         * dispatcher.
         */
        if (poll_all() || st->rip <= st->src) {
            emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV,
                             (int)(offsetof(CPUState,
                                            neg.icount_decr.u32) -
                                   sizeof(CPUState))));
            emit(u, a64_tb(true, XTD_T1, 31, 8));
        }
        u->link_at[u->nlink] = u->nc;
        u->link_rip[u->nlink++] = st->rip;
        /* or a branch to the target's unit */
        emit(u, dt_off("nopnext") ? a64_b(4) : a64_nop());
    }
    if (!rip_first()) {
        add_fix(u, 3, -1, -1, k);
        emit(u, a64_ldr_lit(XTD_T0, 0));
    }
    u->disp_at[u->ndisp++] = u->nc;
    emit(u, a64_b(0));          /* the dispatcher: linked at run time */
}

/*
 * An unconditional exit to RIP that may link, as its stub in place (none
 * of it skipped when the exit is taken): linked, the exit is one branch.
 * The state is kept for the code after it, which other edges enter.
 */
static bool stub_in_place(XtdUnit *u, vaddr rip, bool c_normal)
{
    XtdStub st;
    bool cn = u->c_normal, k_valid = u->k_valid, k_mv = u->k_mv;
    uint8_t dfr = u->dfr;
    XtdVState vs = u->vs;
    uint16_t xver[16];
    uint32_t vres = u->vres;

    if (!xtd_build_linkable || dt_off("stubin")) {
        return false;
    }
    st = stub_state(rip, c_normal, false);
    memcpy(xver, u->xver, sizeof(xver));
    u->vres = 0;
    stub_exit(u, &st);
    u->c_normal = cn;
    u->k_valid = k_valid;
    u->k_mv = k_mv;
    u->dfr = dfr;
    u->vs = vs;
    memcpy(u->xver, xver, sizeof(xver));
    u->vres = vres;
    u->a_valid = false;     /* x10 holds RIP on the way out */
    return true;
}

/* An exit to RIP: a branch to its stub, or an unconditional one in place. */
static void branch_exit(XtdUnit *u, int kind, int cond, vaddr rip)
{
    int s;

    if (kind == 0 && stub_in_place(u, rip, u->c_normal)) {
        return;
    }
    s = add_stub(rip, u->c_normal, false);
    add_fix(u, kind, -1, s, -1);
    emit(u, kind == 1 ? a64_bcond(cond, 0) : a64_b(0));
}

/*
 * A back edge's poll, inline on its taken path, then the poll's exit:
 *   [the flags T needs, in the convention]
 *   ldur w11, [x28, #icount]; tbz w11, #31, T
 *   <the deferred flags; the carry to the convention; RIP = T; dispatcher>
 */
static void poll_back(XtdUnit *u, int t)
{
    int k = add_rip_lit(u, u->insn[t].pc);

    if (!u->bst_set[t]) {
        vjoin_of(u, &u->bst[t]);    /* what this loop head could expect */
        u->bst_set[t] = true;
    }
    vnorm(u, &u->jv[t]);
    if (u->dfr & u->insn[t].lin) {
        materialize_why(u, MAT_BACK);
    }
    if (u->c_normal && (u->insn[t].lin & F_C)) {
        cfinv(u, CF_BACK);
        u->c_normal = false;
    }
    emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV,
                     (int)(offsetof(CPUState, neg.icount_decr.u32) -
                           sizeof(CPUState))));
    u->back_fast_at[u->nback] = u->nc;
    u->back_to[u->nback] = t;
    u->back_tbz[u->nback] = true;
    add_fix(u, 2, t, -1, -1);
    emit(u, a64_tb(false, XTD_T1, 31, 0));
    u->back_slow_at[u->nback++] = u->nc;
    vout(u);
    if (u->dfr) {
        materialize_from(u, u->dfr, u->dfr_kind, u->dfr_sf, u->dfr_a,
                         u->dfr_b, u->dfr_res, u->dfr_bimm, u->dfr_imm,
                         u->dfr_nsh);
    }
    if (u->c_normal && !(u->dfr & F_NZCV) && !cf_unrooted(PFR_BACK)) {
        cfinv(u, CF_BACK_SLOW);
    }
    add_fix(u, 3, -1, -1, k);
    emit(u, a64_ldr_lit(XTD_T0, 0));
    u->disp_at[u->ndisp++] = u->nc;
    emit(u, a64_b(0));          /* the dispatcher: linked at run time */
}

/*
 * A Jcc.  Its branch is a B.cond, or the fused TEST's TBZ/TBNZ/CBZ/CBNZ.
 * A back edge is inverted, its poll inline on the taken path:
 *   b.!cond L; <poll_back>; L: <the fall-through edge>
 * (the fall-through costs the same one branch; the taken path saves the
 * branch to an out-of-line poll).
 */
static bool lower_jcc_flags(XtdUnit *u, XtdInsn *in, int i)
{
    int cond = 0, cc = in->d.b & 0xf, t = in->target, fk;
    int tf = u->tf_kind;
    uint32_t w_taken, w_inv;

    u->tf_kind = 0;
    if (t > i && (u->dfr & u->insn[t].lin)) {
        /* Into a join: the flags it needs computed on both paths. */
        materialize_why(u, MAT_JCC);
    }
    if (t > i && u->c_normal && (u->insn[t].lin & F_C)) {
        cfinv(u, CF_JCC);
        u->c_normal = false;
    }
    if (tf == 3) {
        cond = fcmp_cond[cc];
        w_taken = a64_bcond(cond, 0);
        w_inv = a64_bcond(cond ^ 1, 0);
        fk = 1;
    } else if (cc == 10 || cc == 11) {
        /* JP, JNP: a test of the parity's bit, NZCV left as it is. */
        int p = pf_odd(u, XTD_T3);

        if (u->pf_bool) {
            w_taken = a64_cb(cc == 11, false, p, 0);
            w_inv = a64_cb(cc == 10, false, p, 0);
            fk = 1;
        } else {
            w_taken = a64_tb(cc == 11, p, 0, 0);
            w_inv = a64_tb(cc == 10, p, 0, 0);
            fk = 2;
        }
    } else if (!tf && !a64_cond(u, cc, &cond)) {
        return NO(u);
    } else if (tf == 1) {
        w_taken = a64_tb(u->tf_nz, u->tf_reg, u->tf_bit, 0);
        w_inv = a64_tb(!u->tf_nz, u->tf_reg, u->tf_bit, 0);
        fk = 2;
    } else if (tf == 2) {
        w_taken = a64_cb(u->tf_nz, u->tf_sf, u->tf_reg, 0);
        w_inv = a64_cb(!u->tf_nz, u->tf_sf, u->tf_reg, 0);
        fk = 1;
    } else {
        w_taken = a64_bcond(cond, 0);
        w_inv = a64_bcond(cond ^ 1, 0);
        fk = 1;
    }
    if (t >= 0 && t <= i) {
        /* The fall-through state is the state here: saved across. */
        bool c_normal = u->c_normal, k_valid = u->k_valid, k_mv = u->k_mv;
        uint8_t dfr = u->dfr;
        XtdVState vs = u->vs;
        int fix;

        if (in->ft == -1) {
            int st = add_stub(xtd_pc(u, in->pc + in->len), u->c_normal,
                              false);

            add_fix(u, fk, -1, st, -1);
            emit(u, w_inv);
            in->ft_done = true;
            fix = -1;
        } else {
            fix = u->nfix;
            add_fix(u, fk, -1, -1, -1);
            emit(u, w_inv);
        }
        poll_back(u, t);
        if (fix >= 0) {
            u->fix[fix].to_word = u->nc;    /* L: the fall-through edge */
        }
        u->c_normal = c_normal;
        u->dfr = dfr;
        u->k_valid = k_valid;
        u->k_mv = k_mv;
        u->vs = vs;
        u->a_valid = false;     /* the poll's exit used x10 */
        return true;
    }
    if (t >= 0) {
        xclaim(u, t);
    }
    if (t >= 0 && !vstate_is(u, &u->jv[t])) {
        /* The vectors convert on the taken edge only: out of line. */
        int st = add_stub(u->insn[t].pc, false, false);

        xtd_stub[st].to_insn = t;
        add_fix(u, fk, -1, st, -1);
        emit(u, w_taken);
        return true;
    }
    if (t >= 0) {
        add_fix(u, fk, t, -1, -1);
        emit(u, w_taken);
        return true;
    }
    {
        int st = add_stub(in->target_pc, u->c_normal, false);

        add_fix(u, fk, -1, st, -1);
        emit(u, w_taken);
    }
    return true;
}

/*
 * A Jcc whose flags are a scalar FP compare's just before it: branched on
 * as FCMP left them, made x86's only on the edges where something reads
 * them, by the exits' stubs or after the branch.
 */
static bool lower_jcc(XtdUnit *u, XtdInsn *in, int i)
{
    bool raw = u->tf_kind == 3, ordered = u->tf_ordered;

    if (raw) {
        /* An edge into a join after it needs none (fcmp_branch). */
        defer(u, in->target > i ? 0 : F_ALL, 7, false, -1, -1, -1, false, 0,
              0);
    }
    if (!lower_jcc_flags(u, in, i)) {
        return false;
    }
    if (raw) {
        u->dfr = 0;
        if (!in->ft_done && fcmp_branch(u, i, ordered)) {
            u->tf_kind = 3;
        } else if (!in->ft_done) {
            fcmp_flags(u, in->ft >= 0 ? u->insn[in->ft].lin : F_ALL);
        }
    }
    return true;
}

/*
 * Whether the word X writes the general register R, erring on the side of
 * yes.
 */
static bool word_writes(uint32_t x, int r)
{
    bool rd = (x & 31) == r, rn = (x >> 5 & 31) == r;

    if ((x & 0x0a000000) == 0x08000000) {
        bool v = x & 0x04000000;

        if ((x & 0x3a000000) == 0x28000000) {
            /* A pair: a load's two registers; the base, where updated. */
            return (rn && (x & 0x00800000)) ||
                   (!v && (x & 0x00400000) &&
                    (rd || (x >> 10 & 31) == r));
        }
        if ((x & 0x3f000000) == 0x08000000) {
            /* Exclusives, CAS and ordered: Rs too, but in the ordered. */
            return ((x & 0x00400000) && rd) ||
                   ((x & 0x00a00000) != 0x00800000 &&
                    ((x >> 16 & 31) == r || rd));
        }
        if ((x & 0x3b000000) == 0x18000000) {
            return !v && rd;                    /* literal */
        }
        if ((x & 0x3b200400) == 0x38000400 && rn) {
            return true;                        /* the base updated */
        }
        /* A load, or an atomic operation, which returns the old value. */
        return !v && rd && ((x & 0x00c00000) ||
                            (x & 0x3b200c00) == 0x38200000);
    }
    if ((x & 0x1c000000) == 0x14000000) {
        /* Branches: a call's anything; of the system instructions MRS. */
        return (x & 0xfc000000) == 0x94000000 ||
               (x & 0xfffffc1f) == 0xd63f0000 ||
               ((x & 0xfff00000) == 0xd5300000 && rd);
    }
    if ((x & 0x0e000000) == 0x0e000000) {
        /* SIMD and FP: conversions and moves to a general register. */
        return rd && (((x & 0x7f000000) == 0x1e000000 &&
                       (!(x & 0x00200000) || !(x & 0x0000fc00))) ||
                      (x & 0xbfe0ec00) == 0x0e002c00);
    }
    return rd && (x & 0x3fe00000) != 0x3a400000;    /* but CCMP, CCMN */
}

/* Whether the word X ends the address cache. */
static bool word_clobbers(const XtdUnit *u, uint32_t x)
{
    return word_writes(x, XTD_T0) ||
           (u->a_base >= 0 && word_writes(x, xtd_gpr[u->a_base])) ||
           (u->a_index >= 0 && word_writes(x, xtd_gpr[u->a_index]));
}

/*
 * The address cache ends where the code since the last instruction's end has
 * written T0 as data, or the cached address's base or index.
 */
static void address_check(XtdUnit *u)
{
    for (int w = u->a_from; w < u->nc && u->a_valid; w++) {
        bool own = false;

        for (int k = 0; k < u->a_nown; k++) {
            own |= u->a_own[k] == w;
        }
        if (own) {
            continue;
        }
        u->a_valid = !word_clobbers(u, u->code[w]);
    }
}

/* The general registers IN writes. */
static uint16_t guest_writes(const XtdInsn *in)
{
    const X86DecodedOp *d = &in->d.op[0];
    uint16_t wr = implicit_writes(in);

    if (d->unit == X86_OP_INT && !d->has_ea) {
        wr |= 1u << gnum(in, d);
    }
    if (in->op == XTD_XADD || in->op == XTD_XCHG) {
        wr |= 1u << gnum(in, &in->d.op[2]);
    }
    if (in->op == XTD_CMPXCHG) {
        wr |= 1u << R_EAX;
    }
    if (writes_rsp(in)) {
        wr |= 1u << R_ESP;
    }
    return wr;
}

/* Whether the cached address survives IN (run after lowering it). */
static void address_after(XtdUnit *u, const XtdInsn *in)
{
    uint16_t wr = guest_writes(in);

    if (u->c32) {
        sums_after(u, wr);
    }
    if (writes_rsp(in)) {
        if (u->a_base == R_ESP || u->a_index == R_ESP) {
            u->a_valid = false;
        }
        if (u->l_base == R_ESP || u->l_index == R_ESP) {
            u->l_valid = false;
        }
    }
    if (u->a_new) {
        u->a_new = false;   /* its own LEA */
    } else if (u->l_valid &&
               ((u->l_base >= 0 && (wr >> u->l_base & 1)) ||
                (u->l_index >= 0 && (wr >> u->l_index & 1)) ||
                (u->l_dst >= 0 && (wr >> u->l_dst & 1)))) {
        u->l_valid = false;
    }
    if (!u->a_valid) {
        return;
    }
    if ((u->a_base >= 0 && (wr >> u->a_base & 1)) ||
        (u->a_index >= 0 && (wr >> u->a_index & 1))) {
        u->a_valid = false;
        return;
    }
    address_check(u);
}

/*
 * The lookup table: 2^XTD_LUT_BITS entries of {guest RIP, host entry}, its
 * base (env's direct_lut) aligned to its size, indexed by the RIP's low
 * bits.
 */
QEMU_BUILD_BUG_ON(offsetof(CPUX86State, direct_lut) % 8 ||
                  offsetof(CPUX86State, direct_lut) >= 4096 * 8);

/*
 * Every flag computed and in the convention, every XMM in its place in x86
 * order: what any entry expects.
 */
static void flags_out(XtdUnit *u)
{
    int k = !u->cur ? PFR_CALL : u->cur->op == XTD_RET ? PFR_RET
            : u->cur->op == XTD_JMPM ? PFR_JMPM : PFR_CALL;

    materialize(u);
    if (u->c_normal && !cf_unrooted(k)) {
        cfinv(u, CF_OUT);
    }
    u->c_normal = false;
    vout(u);
}

/*
 * The lookup (CH-105-design §7, in Prism's form: the RIP's low bits
 * inserted into the aligned base), target RIP in x10; a miss or a poll
 * leaves with x10 as the continuation RIP.
 *   ldr x12, [x28, #lut]; bfi x12, x10, #4, #bits; ldp x12, x13, [x12]
 *   sub x12, x12, x10; cbnz x12, out; ldur w11, [x28, #icount]
 *   tbnz w11, #31, out; br x13
 */
static void lookup(XtdUnit *u)
{
    int st = add_stub(0, false, false);

    xtd_stub[st].x10 = true;
    emit(u, a64_ldst_u(3, true, XTD_T2, XTD_ENV,
                       offsetof(CPUX86State, direct_lut)));
    emit(u, a64_bitfield(1, true, XTD_T2, XTD_T0, 60, XTD_LUT_BITS - 1));
    emit(u, a64_ldp(XTD_T2, XTD_T3, XTD_T2));
    emit(u, a64_addsub_r(2, true, XTD_T2, XTD_T2, XTD_T0, A64_LSL, 0));
    add_fix(u, 1, -1, st, -1);
    emit(u, a64_cb(true, true, XTD_T2, 0));
    emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV,
                     (int)(offsetof(CPUState, neg.icount_decr.u32) -
                           sizeof(CPUState))));
    add_fix(u, 2, -1, st, -1);
    emit(u, a64_tb(true, XTD_T1, 31, 0));
    emit(u, a64_br(XTD_T3));
    u->a_valid = false;     /* x10 */
}

/* The target of CALL/JMP r/m into x10. */
static bool target_x10(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = &in->d.op[1];
    MemOp ot = u->c32 ? MO_32 : MO_64;

    if (o->unit != X86_OP_INT || o->ot != ot) {
        return NO(u);
    }
    if (o->has_ea) {
        if (!load(u, in, ot, XTD_T0)) {
            return NO(u);
        }
    } else {
        emit(u, a64_mov_r(ot == MO_64, XTD_T0, xtd_gpr[o->n]));
    }
    u->a_valid = false;
    return true;
}

/*
 * A call's pushes: the guest return address onto the guest stack, then
 * {return RIP, host landing} onto the direct ring at x17 (design §7).
 */
static void call_push(XtdUnit *u, XtdInsn *in, int i)
{
    vaddr ret = xtd_pc(u, in->pc + in->len);
    int k = add_rip_lit(u, ret);

    add_fix(u, 3, -1, -1, k);
    emit(u, a64_ldr_lit(XTD_T1, 0));
    record(u);
    emit(u, u->c32 ? a64_str_pre_w(XTD_T1, XTD_RSP, -4)
                   : a64_str_pre(XTD_T1, XTD_RSP, -8));
    if (in->ft >= 0) {
        add_fix(u, 4, in->ft, -1, -1);
    } else {
        /* No landing in the unit: an exit to the return RIP. */
        add_fix(u, 4, -1, add_stub(ret, false, false), -1);
    }
    emit(u, a64_adr(XTD_T2, 0));
    emit(u, a64_stp_pre(XTD_T1, XTD_T2, 17, -16));
    in->ft_done = true;
}

/*
 * The register of a PUSH or POP of a 64-bit register at I + 1 that pairs
 * with IN's, which is R: the same operation, reached only by falling
 * through, neither register RSP, and a POP's two registers distinct (LDP
 * with Rt == Rt2 is unpredictable); or -1.  Development, measurement only:
 * XTCG_DT_OFF=pairs pairs none.
 */
static int stack_pair(XtdUnit *u, const XtdInsn *in, int i, int r)
{
    const XtdInsn *nx = i + 1 < u->n ? &u->insn[i + 1] : NULL;
    const X86DecodedOp *o;
    int r2;

    if (dt_off("pairs") ||
        !nx || in->ft != i + 1 || nx->join || nx->landing ||
        nx->op != in->op || (nx->ds.prefix & PREFIX_DATA)) {
        return -1;
    }
    o = &nx->d.op[in->op == XTD_PUSH ? 1 : 0];
    if (o->unit != X86_OP_INT || o->has_ea || o->ot != MO_64) {
        return -1;
    }
    r2 = xtd_gpr[o->n];
    if (r2 == XTD_RSP || (in->op == XTD_POP && r2 == r)) {
        return -1;
    }
    return r2;
}

/* PUSH and POP of a 16-bit register other than SP: two bytes. */
static bool lower_stack16(XtdUnit *u, XtdInsn *in)
{
    bool push = in->op == XTD_PUSH;
    const X86DecodedOp *o = &in->d.op[push ? 1 : 0];

    if ((!push && in->op != XTD_POP) || o->unit != X86_OP_INT || o->has_ea ||
        o->ot != MO_16 || o->n == R_ESP || dt_off("push16")) {
        return NO(u);
    }
    record(u);
    if (push) {
        emit(u, a64_ldur(1, false, xtd_gpr[o->n], XTD_RSP, -2));
    } else {
        emit(u, a64_ldst_u(1, true, XTD_T1, XTD_RSP, 0));
    }
    emit(u, a64_addsub_i(push ? 2 : 0, !u->c32, XTD_RSP, XTD_RSP, 2, false));
    return push || write_reg(u, in, o->n, MO_16, XTD_T1);
}

static bool lower_stack(XtdUnit *u, XtdInsn *in, int i)
{
    const X86DecodedOp *o;
    int r;
    bool isimm;
    uint64_t imm;

    if (in->ds.prefix & PREFIX_DATA) {
        return lower_stack16(u, in);
    }
    switch (in->op) {
    case XTD_PUSH:
        o = &in->d.op[1];
        if (o->unit == X86_OP_IMM) {
            imm = u->c32 ? (uint32_t)o->imm : (int64_t)(int32_t)o->imm;
            r = A64_ZR;
            if (in->imm_mv) {
                movi_field(u, in, true, XTD_T1, imm);
                r = XTD_T1;
            } else if (imm) {
                movi(u, XTD_T1, imm);
                r = XTD_T1;
            }
        } else if (o->unit != X86_OP_INT) {
            return NO(u);
        } else if (o->has_ea) {
            if (!operand(u, in, 1, XTD_T1, &r, &isimm, &imm)) {
                return NO(u);
            }
        } else {
            int r2;

            r = xtd_gpr[o->n];
            r2 = r == XTD_RSP || o->ot != MO_64 ? -1 : stack_pair(u, in, i, r);
            if (u->c32 && o->ot != MO_32) {
                return NO(u);
            }
            if (r2 >= 0) {
                /* PUSH r; PUSH r2: r2 at the lower address. */
                record_replay(u);
                emit(u, a64_stp_pre(r2, r, XTD_RSP, -16));
                u->skip_next = true;
                return true;
            }
        }
        record(u);
        if (u->c32) {
            /*
             * 4 bytes.  A W-sized write-back still writes the whole base:
             * a push from ESP below 4 faults in the kernel half, which
             * writes no base.
             */
            if (r == XTD_RSP) {
                emit(u, a64_ldur(2, false, XTD_RSP, XTD_RSP, -4));
                emit(u, a64_addsub_i(2, true, XTD_RSP, XTD_RSP, 4, false));
            } else {
                emit(u, a64_str_pre_w(r, XTD_RSP, -4));
            }
            return true;
        }
        if (r == XTD_RSP) {
            /* STR with writeback to its own base is unpredictable. */
            emit(u, a64_ldur(3, false, XTD_RSP, XTD_RSP, -8));
            emit(u, a64_addsub_i(2, true, XTD_RSP, XTD_RSP, 8, false));
        } else {
            emit(u, a64_str_pre(r, XTD_RSP, -8));
        }
        return true;
    case XTD_POP:
        o = &in->d.op[0];
        if (o->unit != X86_OP_INT) {
            return NO(u);
        }
        if (o->has_ea) {
            /*
             * To memory: RSP is moved last, for a store that faults to find
             * it as it was; an address based on it counts the pop already.
             */
            int size = u->c32 ? MO_32 : MO_64;

            if (o->ot != size || dt_off("popm")) {
                return NO(u);
            }
            record(u);
            emit(u, a64_ldst_u(size, true, XTD_T1, XTD_RSP, 0));
            if (!store(u, in, size, XTD_T1)) {
                return false;
            }
            emit(u, a64_addsub_i(0, !u->c32, XTD_RSP, XTD_RSP, 1 << size,
                                 false));
            return true;
        }
        r = xtd_gpr[o->n];
        if (r != XTD_RSP && o->ot == MO_64) {
            int r2 = stack_pair(u, in, i, r);

            if (r2 >= 0) {
                /*
                 * POP r; POP r2: r from the lower address.  What
                 * deferred_before did for r, for r2.
                 */
                if (u->dfr && (r2 == u->dfr_a || r2 == u->dfr_b ||
                               r2 == u->dfr_res)) {
                    materialize_why(u, MAT_CLOBBER);
                }
                record_replay(u);
                emit(u, a64_ldp_post(r, r2, XTD_RSP, 16));
                u->skip_next = true;
                return true;
            }
        }
        record(u);
        if (u->c32) {
            if (o->ot != MO_32) {
                return NO(u);
            }
            emit(u, r == XTD_RSP ? a64_ldur(2, true, XTD_RSP, XTD_RSP, 0)
                                 : a64_ldr_post_w(r, XTD_RSP, 4));
            return true;
        }
        emit(u, r == XTD_RSP ? a64_ldur(3, true, XTD_RSP, XTD_RSP, 0)
                             : a64_ldr_post(r, XTD_RSP, 8));
        return true;
    case XTD_CALL: {
        int st;

        flags_out(u);
        call_push(u, in, i);
        if (stub_in_place(u, in->target_pc, false)) {
            return true;
        }
        st = add_stub(in->target_pc, false, false);
        add_fix(u, 0, -1, st, -1);
        emit(u, a64_b(0));          /* the callee: linked, or the stub */
        return true;
    }
    case XTD_CALLM:
        flags_out(u);
        if (!target_x10(u, in)) {
            return NO(u);
        }
        call_push(u, in, i);
        lookup(u);
        return true;
    case XTD_JMPM:
        flags_out(u);
        if (!target_x10(u, in)) {
            return NO(u);
        }
        lookup(u);
        return true;
    case XTD_RET: {
        uint64_t adjust = in->d.e.op1 == X86_TYPE_I ? in->d.immediate : 0;
        int fix;

        if (adjust > 4095) {
            return NO(u);
        }
        flags_out(u);
        record(u);
        emit(u, u->c32 ? a64_ldr_post_w(XTD_T0, XTD_RSP, 4)
                       : a64_ldr_post(XTD_T0, XTD_RSP, 8));
        if (adjust) {
            emit(u, a64_addsub_i(0, true, XTD_RSP, XTD_RSP, adjust, false));
        }
        /* The ring's top: a hit goes to its landing, else the lookup. */
        emit(u, a64_ldp_post(XTD_T2, XTD_T3, 17, 16));
        emit(u, a64_addsub_r(2, true, XTD_T2, XTD_T2, XTD_T0, A64_LSL, 0));
        fix = u->nfix;
        add_fix(u, 1, -1, -1, -1);
        emit(u, a64_cb(true, true, XTD_T2, 0));
        emit(u, a64_br(XTD_T3));
        u->fix[fix].to_word = u->nc;
        lookup(u);
        return true;
    }
    default:
        return NO(u);
    }
}

static bool lower_cmov(XtdUnit *u, XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;
    int r = greg(u, in, in->d.op[0].n, ot), b, cond;
    bool bimm;
    uint64_t bv;

    if (r < 0 || in->d.op[0].has_ea ||
        !operand(u, in, 2, XTD_T2, &b, &bimm, &bv) || bimm) {
        return NO(u);
    }
    if ((in->d.b & 0xe) == 10) {
        /*
         * CMOVP, CMOVNP: no condition of the host's.  All ones in T1 for an
         * odd parity, which keeps the destination (CMOVP) or takes the
         * source (CMOVNP).
         */
        int from = in->d.b & 1 ? r : b, to = in->d.b & 1 ? b : r;

        if (dt_off("cmovp")) {
            return NO(u);
        }
        emit(u, a64_bitfield(0, true, XTD_T1, pf_odd(u, XTD_T1), 0, 0));
        emit(u, a64_logic_r(2, true, XTD_T3, from, to));
        emit(u, a64_logic_r(0, true, XTD_T3, XTD_T3, XTD_T1));
        emit(u, a64_logic_r(2, true, XTD_T2, from, XTD_T3));
        return write_reg(u, in, in->d.op[0].n, ot, XTD_T2);
    }
    if (!a64_cond(u, in->d.b & 0xf, &cond)) {
        return NO(u);
    }
    if (ot < MO_32) {
        emit(u, a64_csel(false, XTD_T2, b, r, cond));
        return write_reg(u, in, in->d.op[0].n, ot, XTD_T2);
    }
    /* A 32-bit CMOV zero-extends whether or not it moves, as CSEL W does. */
    emit(u, a64_csel(ot == MO_64, r, b, r, cond));
    return true;
}

/*
 * A SHA1MSG1 into D followed in its block by PXOR D, X, with no access,
 * exit or branch between, D neither read nor written, X not written: the
 * PXOR's index (folded into SHA1SU0's third operand), X in *XR; else -1.
 */
static int vfuse_xor(XtdUnit *u, int i, int d, int *xr)
{
    uint16_t written = 0;

    for (int j = i + 1; j < u->n; j++) {
        XtdInsn *nx = &u->insn[j];
        uint16_t use, def, usee;

        if (nx->join || u->insn[j - 1].ft != j || vroot(nx) ||
            nx->op == XTD_JCC || nx->op == XTD_JMP) {
            return -1;
        }
        if (nx->op == XTD_PXOR && xreg(&nx->d.op[0]) == d &&
            xreg(&nx->d.op[1]) == d) {
            int x = xreg(&nx->d.op[2]);

            if (x < 0 || x == d || (written & xbit(x)) ||
                (nx->ds.prefix & PREFIX_VEX)) {
                return -1;
            }
            *xr = x;
            return j;
        }
        vec_uses(nx, &use, &def, &usee);
        if ((use | def | usee) & xbit(d)) {
            return -1;
        }
        written |= def;
    }
    return -1;
}

/*
 * A vector memory operand's address; false if not lowered.  SIZE >= 0:
 * the access is one vldst() of 1 << SIZE bytes at *BASE + *OFF.
 */
static bool vaddress(XtdUnit *u, const XtdInsn *in, int size, int *base,
                     int *off)
{
    bool ordered;

    return address_s(u, in, base, off, &ordered, size, true);
}

/* SHA1RNDS4's round constants and functions (SHA1C, SHA1P, SHA1M, SHA1P). */
static const uint32_t xtd_sha1k[4] = {
    0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6,
};

static void lower_sha1rnds4(XtdUnit *u, XtdInsn *in, int d, int w)
{
    int f = in->d.immediate & 3, wl, e, kr, l;
    uint64_t k = xtd_sha1k[f] * 0x100000001ull;

    if (w == d) {
        vplain(u, w);
    }
    vconv(u, d, VF_R);
    if (u->vs.x[w].kind == VK_NEXTE) {
        wl = u->vs.x[w].loc;
        e = u->vs.x[w].e;
    } else {
        vconv(u, w, VF_R);
        wl = u->vs.x[w].loc;
        e = vcache_lit(u, 0, 0);
    }
    kr = vcache_lit(u, k, k);
    emit(u, a64_v3(3, XTD_VT0, wl, kr));
    l = u->vs.x[d].loc;
    if (vreg_used(u, l, d)) {
        bool copy = false;

        /*
         * Another XMM shares D's register: copy it, unless each sharer is
         * dead or read only for a later SHA1NEXTE's E, which SHA1H takes
         * from its A lane now.
         */
        for (int m = 0; m < 16; m++) {
            const XtdVec *x = &u->vs.x[m];

            if (m != d && x->kind != VK_E && x->loc == l &&
                (x->kind != VK_PLAIN || (in->vfull_out & xbit(m)))) {
                copy = true;
            }
        }
        for (int c = 0; c < XTD_VCACHE; c++) {
            copy |= u->vs.c[c].what && u->vs.c[c].reg == l;
        }
        if (copy) {
            l = vown(u, d);
        } else {
            for (int m = 0; m < 16; m++) {
                XtdVec *x = &u->vs.x[m];
                int er = -1;

                if (m == d || x->kind != VK_PLAIN || x->loc != l) {
                    continue;
                }
                if (in->ve_out & xbit(m)) {
                    er = vreg_alloc(u);
                    if (x->form == VF_R) {
                        emit(u, a64_sha1h(er, l));
                    } else {
                        emit(u, a64_dup_s(XTD_VT1, l, 3));
                        emit(u, a64_sha1h(er, XTD_VT1));
                    }
                }
                *x = (XtdVec) { .loc = -1, .kind = VK_E, .e = er };
            }
        }
    }
    emit(u, a64_sha1_3(f == 3 ? 1 : f, l, e, XTD_VT0));
    vwrite(u, d, l, VF_R);
}

static void lower_sha1nexte(XtdUnit *u, int d, int s)
{
    XtdVec *x = &u->vs.x[d];
    int e;

    if (x->kind != VK_E) {
        vplain(u, d);
    }
    vconv(u, s, VF_R);
    if (x->kind == VK_E) {
        e = x->e;
        if (e < 0) {
            u->vfail = true;
            return;
        }
    } else {
        e = vreg_alloc(u);
        if (x->form == VF_R) {
            emit(u, a64_sha1h(e, x->loc));
        } else {
            emit(u, a64_dup_s(XTD_VT1, x->loc, 3));
            emit(u, a64_sha1h(e, XTD_VT1));
        }
    }
    *x = (XtdVec) { .loc = u->vs.x[s].loc, .form = VF_R, .kind = VK_NEXTE,
                    .e = e };
    u->xver[d]++;
}

/*
 * Operand K of IN in x86 order: an XMM's register, or its m128 (SIZE 4) or
 * m64 (3) loaded into VT0 under its record; -1 if not lowered.
 */
static int vsrc(XtdUnit *u, const XtdInsn *in, int k, int size)
{
    const X86DecodedOp *o = &in->d.op[k];
    int s = xreg(o), base, off;

    if (s >= 0) {
        vconv(u, s, VF_X);
        return u->vs.x[s].loc;
    }
    if (!o->has_ea || !vaddress(u, in, size, &base, &off)) {
        return -1;
    }
    record(u);
    emit(u, vldst(size, true, XTD_VT0, base, off));
    return XTD_VT0;
}

/* PSHUFD's TBL index: IMM's two bits for each dword. */
static void pshufd_idx(unsigned imm, uint64_t *lo64, uint64_t *hi64)
{
    uint8_t idx[16];

    for (int j = 0; j < 16; j++) {
        idx[j] = ((imm >> (2 * (j / 4))) & 3) * 4 + (j & 3);
    }
    memcpy(lo64, idx, 8);
    memcpy(hi64, idx + 8, 8);
}

/* PSHUFLW/PSHUFHW's TBL index: HI the words 4-7 shuffled by IMM. */
static void pshufw_idx(unsigned imm, bool hi, uint64_t *lo64, uint64_t *hi64)
{
    uint8_t idx[16];

    for (int j = 0; j < 8; j++) {
        int wsrc = j;

        if ((j >= 4) == hi) {
            wsrc = (j & 4) + ((imm >> (2 * (j & 3))) & 3);
        }
        idx[2 * j] = 2 * wsrc;
        idx[2 * j + 1] = 2 * wsrc + 1;
    }
    memcpy(lo64, idx, 8);
    memcpy(hi64, idx + 8, 8);
}

/*
 * CVTTSS2SI/CVTTSD2SI's result in T3, the source element in register L
 * (C: L, or for CVTSS2SI/CVTSD2SI L rounded by FRINTX): FCVTZS of C, and
 * x86's integer indefinite (the minimum) for a source whose
 * magnitude reaches 2^31 or 2^63 (NaN included), as TCG's native form
 * finds it, without NZCV: SBFX of the bits' magnitude less that limit
 * gives an all-ones mask for a source in range.
 */
static void cvtt_si(XtdUnit *u, bool dbl, bool sf, int l, int c)
{
    uint32_t enc = 0;
    unsigned w = dbl ? 64 : 32;

    emit(u, a64_fmov_gv(false, dbl, XTD_T1, l));
    a64_limm(dbl ? INT64_MAX : INT32_MAX, dbl, &enc);
    emit(u, a64_logic_i(0, dbl, XTD_T1, XTD_T1, enc));
    if (dbl) {
        emit(u, a64_movw(2, true, XTD_T2, sf ? 0x43e0 : 0x41e0, 3));
    } else {
        emit(u, a64_movw(2, false, XTD_T2, sf ? 0x5f00 : 0x4f00, 1));
    }
    emit(u, a64_addsub_r(2, dbl, XTD_T1, XTD_T1, XTD_T2, 0, 0));
    emit(u, a64_bitfield(0, true, XTD_T1, XTD_T1, w - 1, w - 1));
    emit(u, a64_fcvtzs(sf, dbl, XTD_T3, c));
    emit(u, a64_logic_r(0, sf, XTD_T3, XTD_T3, XTD_T1));
    emit(u, a64_orn(true, XTD_T1, A64_ZR, XTD_T1));
    emit(u, a64_logic_rs(1, sf, XTD_T3, XTD_T3, XTD_T1, 0, sf ? 63 : 31));
}

/*
 * A register for d holding a's value, d's own when a is d: what a
 * one-source scalar form (or an INS) writes element 0 of.  Never L, the
 * other source's register (d's, when that source is d).
 */
static int vtemp(XtdUnit *u, int r);

/*
 * SHA256MSG1 is Arm's SHA256SU0 as it is: both keep W0 to W3 in elements 0
 * to 3 and take W4 from element 0 of the second source.  SHA256MSG2 is
 * SHA256SU1 with a zero second operand and a third of 0, 0, W14, W15: it
 * adds to the first the zero's elements 1-3, the third's element 0 (both
 * zero) and sigma1 of W14, W15 and its own first two results.
 *
 * SHA256RNDS2: x86 keeps A, B, E, F in elements 3 to 0 of the source and
 * C, D, G, H in those of the destination; SHA256H and SHA256H2 take a, b,
 * c, d and e, f, g, h in elements 0 to 3, and four message words from XMM0,
 * whose first two are WK0 and WK1.  Each round makes a new a and e and
 * shifts the others down, so after four rounds the two hold a4, a3, a2, a1
 * and e4, e3, e2, e1; rounds 3 and 4, whatever their message words, can't
 * have changed a2, a1, e2 or e1.  x86's result after two rounds, A, B, E,
 * F, is a2, a1, e2, e1: F, E, B, A in elements 0 to 3 is the upper halves
 * of the e and a results, each half reversed.
 */
static void lower_sha256(XtdUnit *u, const XtdInsn *in, int d, int s)
{
    int r, t, z, wk;

    vconv(u, d, VF_X);
    vconv(u, s, VF_X);
    if (in->op == XTD_SHA256MSG1) {
        r = vown(u, d);
        emit(u, a64_sha256su0(r, u->vs.x[s].loc));
        vwrite(u, d, r, VF_X);
        return;
    }
    if (in->op == XTD_SHA256MSG2) {
        z = vcache_lit(u, 0, 0);
        emit(u, a64_zip(true, 3, XTD_VT0, z, u->vs.x[s].loc));
        r = vown(u, d);
        emit(u, a64_sha1_3(6, r, z, XTD_VT0));
        vwrite(u, d, r, VF_X);
        return;
    }
    vconv(u, 0, VF_X);
    if (u->vfail) {
        return;
    }
    /* VT0 = a, b, c, d; VT1 = e, f, g, h: the halves paired, reversed. */
    emit(u, a64_zip(true, 3, XTD_VT0, u->vs.x[s].loc, u->vs.x[d].loc));
    emit(u, a64_rev64_4s(XTD_VT0, XTD_VT0));
    emit(u, a64_zip(false, 3, XTD_VT1, u->vs.x[s].loc, u->vs.x[d].loc));
    emit(u, a64_rev64_4s(XTD_VT1, XTD_VT1));
    r = vdest(u, d);
    t = vtemp(u, r);
    if (u->vfail) {
        return;
    }
    wk = u->vs.x[0].loc;
    emit(u, a64_vmov(t, XTD_VT0));
    emit(u, a64_sha1_3(4, t, XTD_VT1, wk));
    emit(u, a64_sha1_3(5, XTD_VT1, XTD_VT0, wk));
    emit(u, a64_zip(true, 3, r, XTD_VT1, t));
    emit(u, a64_rev64_4s(r, r));
    vwrite(u, d, r, VF_X);
}

static int vbase(XtdUnit *u, int d, int a, int l)
{
    int r;

    if (a == d) {
        return vown(u, d);
    }
    r = vdest(u, d);
    if (r == l) {
        r = vtemp(u, l);
    }
    emit(u, a64_vmov(r, u->vs.x[a].loc));
    return r;
}

/*
 * RCP (RECP) and RSQRT on a host without FEAT_RPRES, whose estimate E has 8
 * bits: T = the factor that makes E * T the estimate to a relative error
 * below 2^-12.8, a Newton-Raphson step's, as the aarch64 TCG backend's
 * expand_fest has it (its comment says why nothing raises a flag); both
 * give the same bits.  MASK 0x7ffffc00 and, for RSQRT, INF 0x7f800000 in
 * each word (rcp_lits); T2 a scratch, RSQRT's alone.
 */
static void rcp_step(XtdUnit *u, bool recp, int t, int t2, int x, int mask,
                     int inf)
{
    emit(u, a64_frsqrte(recp, true, t, x));
    if (recp) {
        emit(u, a64_frsqrts(true, t, t, x));
    } else {
        emit(u, a64_cmtst_4s(t2, x, inf));
        emit(u, a64_v3(0, t2, t2, x));
        emit(u, a64_v3(0, t2, t2, mask));
        emit(u, a64_umin_4s(t2, t2, inf));
        emit(u, a64_fmulx(t2, t2, t));
        emit(u, a64_frsqrts(false, t, t2, t));
    }
    emit(u, a64_v3(0, t, t, mask));
}

static void rcp_lits(XtdUnit *u, bool recp, int *mask, int *inf)
{
    *mask = vcache_lit(u, 0x7ffffc007ffffc00ull, 0x7ffffc007ffffc00ull);
    *inf = recp ? -1 : vcache_lit(u, 0x7f8000007f800000ull,
                                  0x7f8000007f800000ull);
}

/*
 * DPPS/VDPPS, 128 bits, as TCG's native form: the elements IMM[7:4] leaves
 * out +0.0 in both sources (by AND, so they raise nothing), the products,
 * then x86's order of additions, (p0 + p1) + (p2 + p3), by FADDP twice
 * (every element computes one of the same sums, so the same flags); the
 * sum to the elements IMM[3:0] selects, +0.0 elsewhere.
 */
static bool fp_dpps(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]), a = xreg(&o[1]), ki = -1, ko = -1, l, al, p, t, r;
    unsigned imm = in->d.immediate & 0xff;
    uint64_t m[2][2] = { { 0, 0 }, { 0, 0 } };

    if (d < 0 || a < 0 || (o[2].has_ea && o[2].ot != MO_128)) {
        return NO(u);
    }
    for (int j = 0; j < 4; j++) {
        uint64_t e = 0xffffffffull << (32 * (j & 1));

        if (imm & (16u << j)) {
            m[0][j / 2] |= e;
        }
        if (imm & (1u << j)) {
            m[1][j / 2] |= e;
        }
    }
    if ((imm >> 4) != 15) {
        ki = vcache_lit(u, m[0][0], m[0][1]);
    }
    if ((imm & 15) != 15) {
        ko = vcache_lit(u, m[1][0], m[1][1]);
    }
    vconv(u, a, VF_X);
    l = vsrc(u, in, 2, 4);
    if (l < 0 || u->vfail) {
        return NO(u);
    }
    al = u->vs.x[a].loc;
    p = vtemp(u, -1);
    if (ki >= 0) {
        t = vtemp(u, p);
        emit(u, a64_v3(0, p, al, ki));
        emit(u, a64_v3(0, t, l, ki));
        emit(u, a64_vfp3(2, false, p, p, t));
    } else {
        emit(u, a64_vfp3(2, false, p, al, l));
    }
    emit(u, a64_faddp(false, p, p, p));
    emit(u, a64_faddp(false, p, p, p));
    r = vdest(u, d);
    emit(u, a64_dupv(2, r, p, 0));
    if (ko >= 0) {
        emit(u, a64_v3(0, r, r, ko));
    }
    vwrite(u, d, r, VF_X);
    return !u->vfail;
}

/*
 * The SSE floating point moves and operations (legacy encodings).  The
 * arithmetic runs under the guest's FP mode (the engine holds it while
 * units run), as TCG's native forms do: one host instruction each, whose
 * scalar forms keep the other elements by FPCR.NEP.  Memory operands are
 * loaded before anything is computed, so a record's recovery has raised no
 * FP flag of its instruction.
 */
/* The predicates of VCMP that need the NaN test of both operands. */
static bool fcmp_nan(int k)
{
    int b = k & 15;

    return b == 3 || b == 7 || b == 8 || b == 12 ||
           ((k & 16) && b != 0 && b != 4 && b != 11 && b != 15);
}

/*
 * CMPPS/PD/SS/SD's predicate K (0-31): RD = RN op RM, each element all ones
 * or zeros.  Bits 3:0 are the relation: EQ, LT, LE, UNORD, their
 * complements, then EQ or unordered, the complements of GE and GT, false,
 * and those four's complements.  Bit 4 swaps the kind: LT, LE, GE, GT and
 * their complements signal for a QNaN without it, the others with it.
 * FCMEQ is quiet, FCMGT and FCMGE signal.  A quiet relation: FCMEQ for its
 * flags (an SNaN, a denormal), then FCMGT or FCMGE with zeros for both
 * operands where either is a NaN; a signaling equality: FCMGE's flags too.
 * The NaN test is by the bits, raising nothing: INF is infinity's shifted
 * left by one.  T and T2 are scratches, none of them RD, RN or RM; RD, which
 * may be RN or RM, is written once both are read.
 */
static void fcmp_op(XtdUnit *u, int k, bool sc, bool dbl, int rd, int rn,
                    int rm, int t, int t2, int inf)
{
    int b = k & 15, es = dbl ? 3 : 2;
    bool rel = (b & 3) == 1 || (b & 3) == 2;    /* LT, LE, GE, GT */
    bool swap = b < 8, ge = b == 2 || b == 6 || b == 9 || b == 13;
    bool not = (b >= 4 && b <= 7) || b == 9 || b == 10 || b == 12 || b == 15;

    if (!rel && (k & 16)) {
        emit(u, a64_fcm(1, sc, dbl, t2, rn, rm));
    } else if ((rel && (k & 16)) || b == 3 || b == 7 || b == 11 || b == 15) {
        emit(u, a64_fcm(0, sc, dbl, t2, rn, rm));
    }
    if (fcmp_nan(k)) {
        emit(u, a64_vshift_i(0, es, t, rn, 1));
        emit(u, a64_cmgt(true, es, t, t, inf));
        emit(u, a64_vshift_i(0, es, t2, rm, 1));
        emit(u, a64_cmgt(true, es, t2, t2, inf));
        emit(u, a64_v3(1, t, t, t2));
    }
    if (rel && (k & 16)) {
        emit(u, a64_vbic(t2, rn, t));
        emit(u, a64_vbic(rd, rm, t));
        emit(u, swap ? a64_fcm(ge ? 1 : 2, sc, dbl, rd, rd, t2)
                     : a64_fcm(ge ? 1 : 2, sc, dbl, rd, t2, rd));
        if (ge) {
            emit(u, a64_vbic(rd, rd, t));
        }
    } else if (rel) {
        emit(u, swap ? a64_fcm(ge ? 1 : 2, sc, dbl, rd, rm, rn)
                     : a64_fcm(ge ? 1 : 2, sc, dbl, rd, rn, rm));
    } else if (b == 3 || b == 7) {
        emit(u, a64_vmov(rd, t));
    } else if (b == 11 || b == 15) {
        emit(u, a64_movi16b(rd, 0));
    } else {
        emit(u, a64_fcm(0, sc, dbl, rd, rn, rm));
        if (b >= 8) {
            emit(u, a64_v3(1, rd, rd, t));
        }
    }
    if (not) {
        emit(u, a64_vnot(rd, rd));
    }
}

/*
 * ROUNDPS/PD/SS/SD's rounding of RN into RD, as TCG's native form
 * (fp_native_round_mode): immediate bit 2 rounds in MXCSR's mode (FRINTX,
 * or FRINTI with bit 3), else bits 1:0 give the mode; without bit 3,
 * inexact is signalled (FRINTX into T first, where the mode is given).
 */
static void round_op(XtdUnit *u, const XtdInsn *in, bool vec, bool dbl,
                     int rd, int rn, int t)
{
    unsigned imm = in->d.immediate & 0xff;

    if (imm & 4) {
        emit(u, a64_frint(imm & 8 ? 4 : 5, vec, dbl, rd, rn));
        return;
    }
    if (!(imm & 8)) {
        emit(u, a64_frint(5, vec, dbl, t, rn));
    }
    emit(u, a64_frint(imm & 3, vec, dbl, rd, rn));
}

/* One 128-bit lane of MOVSLDUP, MOVSHDUP (TRN1, TRN2) or MOVDDUP (DUP). */
static void dup_lane(XtdUnit *u, const XtdInsn *in, int rd, int rn)
{
    if (in->op == XTD_MOVDDUP) {
        emit(u, a64_dup0(3, rd, rn));
    } else {
        emit(u, a64_trn(in->op == XTD_MOVSHDUP, 2, rd, rn, rn));
    }
}

/* A register holding ones in the even elements, .4s or .2d (DBL). */
static int even_mask(XtdUnit *u, bool dbl)
{
    return dbl ? vcache_lit(u, ~0ull, 0)
               : vcache_lit(u, 0xffffffffull, 0xffffffffull);
}

static int vtemp2(XtdUnit *u, int r, int r2);

/*
 * One lane of HADDPS/PD, HSUBPS/PD or ADDSUBPS/PD, RD = RN OP RM: FADDP,
 * which adds RN's adjacent pairs, then RM's, each the even element plus the
 * odd one as x86 does; the even elements minus the odd; RM's even elements
 * negated (K ones there), then added (FNEG leaves a NaN alone under
 * FPCR.AH).  T and T2 scratches.
 */
static void altsub_lane(XtdUnit *u, const XtdInsn *in, int rd, int rn, int rm,
                        int t, int t2, int k)
{
    bool dbl = in->ds.prefix & PREFIX_DATA;

    if (in->op == XTD_HADDP) {
        emit(u, a64_faddp(dbl, rd, rn, rm));
    } else if (in->op == XTD_HSUBP) {
        emit(u, a64_uzp(false, dbl ? 3 : 2, t, rn, rm));
        emit(u, a64_uzp(true, dbl ? 3 : 2, t2, rn, rm));
        emit(u, a64_vfp3(1, dbl, rd, t, t2));
    } else {
        emit(u, a64_vfneg(dbl, t, rm));
        emit(u, a64_bit(true, t, rm, k));
        emit(u, a64_vfp3(0, dbl, rd, rn, t));
    }
}

static bool lower_fp(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]), s = xreg(&o[2]), sz = fp_scalar(in);
    int a = xreg(&o[1]);        /* VEX: the first source; legacy: d */
    bool dbl = sz ? sz == 8 : (in->ds.prefix & PREFIX_DATA);
    int lg = sz == 8 ? 3 : sz == 4 ? 2 : 4;
    /* MOVSS's access, or MOVSD's, MOVLPx's, MOVHPx's */
    int ms = in->op == XTD_MOVSS_LD || in->op == XTD_MOVSS_ST ? 2 : 3;
    int base, off, r, l, dl;

    switch (in->op) {
    case XTD_MOVSS_LD: case XTD_MOVSD_LD:
        if (d < 0 || !o[2].has_ea || !vaddress(u, in, ms, &base, &off)) {
            return NO(u);
        }
        r = vdest(u, d);
        record(u);
        emit(u, vldst(ms, true, r, base, off));
        vwrite(u, d, r, VF_X);
        return true;
    case XTD_MOVSS_ST: case XTD_MOVLP_ST: case XTD_MOVHP_ST:
        if (s < 0 || !o[0].has_ea) {
            return NO(u);
        }
        vconv(u, s, VF_X);
        l = u->vs.x[s].loc;
        if (u->vfail || !vaddress(u, in, ms, &base, &off)) {
            return NO(u);
        }
        if (in->op == XTD_MOVHP_ST) {
            emit(u, a64_ext(XTD_VT0, l, l, 8));
            l = XTD_VT0;
        }
        record(u);
        emit(u, vldst(ms, false, l, base, off));
        return true;
    case XTD_MOVSLDUP ... XTD_MOVDDUP:
        /* MOVDDUP's memory operand is 8 bytes. */
        if (d < 0) {
            return NO(u);
        }
        l = vsrc(u, in, 2, in->op == XTD_MOVDDUP ? 3 : 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        r = vdest(u, d);
        dup_lane(u, in, r, l);
        vwrite(u, d, r, VF_X);
        return true;
    case XTD_MOVSS_RR: case XTD_MOVSD_RR: case XTD_MOVLHPS: case XTD_MOVHLPS:
    case XTD_MOVLP_LD: case XTD_MOVHP_LD:
        /* a with one element replaced: INS into d's register. */
        if (d < 0 || a < 0) {
            return NO(u);
        }
        vconv(u, a, VF_X);
        if (o[2].has_ea) {
            if (in->op != XTD_MOVLP_LD && in->op != XTD_MOVHP_LD) {
                return NO(u);
            }
            l = vsrc(u, in, 2, 3);
        } else if (s >= 0 && in->op != XTD_MOVLP_LD &&
                   in->op != XTD_MOVHP_LD) {
            l = vsrc(u, in, 2, 4);
        } else {
            return NO(u);
        }
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        r = vbase(u, d, a, l);
        switch (in->op) {
        case XTD_MOVSS_RR:
            emit(u, a64_ins_s(r, 0, l, 0));
            break;
        case XTD_MOVHLPS:
            emit(u, a64_ins_d(r, 0, l, 1));
            break;
        case XTD_MOVLHPS: case XTD_MOVHP_LD:
            emit(u, a64_ins_d(r, 1, l, 0));
            break;
        default:
            emit(u, a64_ins_d(r, 0, l, 0));
            break;
        }
        vwrite(u, d, r, VF_X);
        return true;
    case XTD_FADD ... XTD_FMAX: {
        static const int8_t sop[] = { 2, 3, 0, 1, 5, 4 };
        static const int8_t vop[] = { 0, 1, 2, 3, 5, 4 };
        int k = in->op - XTD_FADD;

        if (d < 0 || a < 0 ||
            (o[2].has_ea && o[2].ot != (sz ? lg : MO_128))) {
            return NO(u);
        }
        vconv(u, a, VF_X);
        l = vsrc(u, in, 2, lg);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        /*
         * The scalar forms in place, into a copy of a: under FPCR.NEP some
         * cores (Qualcomm Oryon) make a scalar operation wait for its
         * destination's old value even when the other elements come from
         * the first source, which would chain this operation to whatever
         * last wrote the register.
         */
        if (sz && !dt_off("inplace")) {
            r = vbase(u, d, a, l);
            emit(u, a64_fp2(sop[k], dbl, r, r, l));
        } else {
            dl = u->vs.x[a].loc;
            r = vdest(u, d);
            emit(u, sz ? a64_fp2(sop[k], dbl, r, dl, l)
                       : a64_vfp3(vop[k], dbl, r, dl, l));
        }
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_FCMP: {
        /*
         * As TCG's native forms (gen_fcmp_native, gen_fcmp_native_s): EQ,
         * LT or LE by FCMEQ, FCMGT or FCMGE (the operands swapped), then
         * for UNORD and ORD the NaN test of both (by their bits, no FP
         * flag) with EQ's result, for NEQ, NLT and NLE its complement.
         * The scalar forms' result into element 0 of a copy of a.  Into
         * VT1, or for a packed form other than UNORD and ORD into the
         * destination (each instruction reads its sources first); the
         * NaN test's in two v-registers of v18-v31 and VT1.
         */
        int k = in->d.immediate & (in->ds.prefix & PREFIX_VEX ? 31 : 7);
        int c = k & 3, es = dbl ? 3 : 2, t, t1, t2, inf2;
        bool self;

        if ((k >= 8 && dt_off("fcmpx")) || d < 0 || a < 0 ||
            (o[2].has_ea && o[2].ot != (sz ? lg : MO_128))) {
            return NO(u);
        }
        inf2 = -1;
        self = c == 3 && k < 8 && a == xreg(&o[2]) && !dt_off("unself");
        if (k < 8 ? c == 3 && !self : fcmp_nan(k)) {
            inf2 = dbl ? vcache_lit(u, 0xffe0000000000000ull,
                                    0xffe0000000000000ull)
                       : vcache_lit(u, 0xff000000ff000000ull,
                                    0xff000000ff000000ull);
        }
        vconv(u, a, VF_X);
        l = vsrc(u, in, 2, lg);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        dl = u->vs.x[a].loc;
        if (k >= 8) {
            /* VEX's other predicates (fcmp_op). */
            t1 = vtemp(u, -1);
            t2 = vtemp(u, t1);
            if (u->vfail) {
                return NO(u);
            }
            fcmp_op(u, k, sz, dbl, XTD_VT1, dl, l, t1, t2, inf2);
            if (sz) {
                r = vbase(u, d, a, l);
                emit(u, dbl ? a64_ins_d(r, 0, XTD_VT1, 0)
                            : a64_ins_s(r, 0, XTD_VT1, 0));
            } else {
                r = vdest(u, d);
                emit(u, a64_vmov(r, XTD_VT1));
            }
            vwrite(u, d, r, VF_X);
            return true;
        }
        t = XTD_VT1;
        if (!sz && (c != 3 || self) && !dt_off("cmpdst")) {
            t = r = vdest(u, d);
        }
        emit(u, c == 0 || c == 3 ? a64_fcm(0, sz, dbl, t, dl, l)
                                 : a64_fcm(c == 1 ? 2 : 1, sz, dbl, t, l,
                                           dl));
        if (self) {
            /* A value with itself: unordered where it isn't equal. */
            if (k == 3) {
                emit(u, a64_vnot(t, t));
            }
        } else if (c == 3) {
            t1 = vtemp(u, -1);
            t2 = vtemp(u, t1);
            if (u->vfail) {
                return NO(u);
            }
            emit(u, a64_vshift_i(0, es, t1, dl, 1));
            emit(u, a64_cmgt(true, es, t1, t1, inf2));
            emit(u, a64_vshift_i(0, es, t2, l, 1));
            emit(u, a64_cmgt(true, es, t2, t2, inf2));
            emit(u, a64_v3(1, t1, t1, t2));
            emit(u, k == 3 ? a64_vbic(XTD_VT1, t1, XTD_VT1)
                           : a64_vorn(XTD_VT1, XTD_VT1, t1));
        } else if (k >= 4) {
            emit(u, a64_vnot(t, t));
        }
        if (sz) {
            r = vbase(u, d, a, l);
            emit(u, dbl ? a64_ins_d(r, 0, XTD_VT1, 0)
                        : a64_ins_s(r, 0, XTD_VT1, 0));
        } else if (t == XTD_VT1) {
            r = vdest(u, d);
            emit(u, a64_vmov(r, XTD_VT1));
        }
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_ROUND: {
        /*
         * As TCG's native form (gen_fp_native_round): the packed forms'
         * source is operand 1, the scalar forms' operand 2 into a copy of
         * a (one source: Rd's other elements, by FPCR.NEP).
         */
        bool sc = in->d.b & 2;
        int k = sc ? 2 : 1, t;

        dbl = in->d.b & 1;
        lg = dbl ? 3 : 2;
        if (d < 0 || (sc && a < 0) ||
            (o[k].has_ea && o[k].ot != (sc ? lg : MO_128))) {
            return NO(u);
        }
        if (sc) {
            vconv(u, a, VF_X);
        }
        l = vsrc(u, in, k, sc ? lg : 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        t = l == XTD_VT0 ? XTD_VT1 : XTD_VT0;
        r = sc ? vbase(u, d, a, l) : vdest(u, d);
        round_op(u, in, !sc, dbl, r, l, t);
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_CVTPS2PD:
        /* FCVTL: the low two singles widened, NaNs quieted as x86's. */
        if (d < 0 || (o[2].has_ea && o[2].ot != MO_64)) {
            return NO(u);
        }
        l = vsrc(u, in, 2, 3);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        r = vdest(u, d);
        emit(u, a64_fcvtl(false, r, l));
        vwrite(u, d, r, VF_X);
        return true;
    case XTD_CVTPD2PS:
        /*
         * FCVTN: the two doubles narrowed under the guest's FP mode, as
         * CVTSD2SS's FCVT; the upper half zeroed.
         */
        if (d < 0 || (o[2].has_ea && o[2].ot != MO_128)) {
            return NO(u);
        }
        l = vsrc(u, in, 2, 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        r = vdest(u, d);
        emit(u, a64_fcvtn(r, l));
        vwrite(u, d, r, VF_X);
        return true;
    case XTD_DPPS:
        return fp_dpps(u, in);
    case XTD_HADDP: case XTD_HSUBP: case XTD_ADDSUBP: {
        int t = -1, t2 = -1, k = -1;

        dbl = in->ds.prefix & PREFIX_DATA;
        if (d < 0 || a < 0 || (o[2].has_ea && o[2].ot != MO_128)) {
            return NO(u);
        }
        if (in->op == XTD_ADDSUBP) {
            k = even_mask(u, dbl);
        }
        vconv(u, a, VF_X);
        l = vsrc(u, in, 2, 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        dl = u->vs.x[a].loc;
        r = vdest(u, d);
        if (in->op != XTD_HADDP) {
            t = vtemp(u, r);
            t2 = vtemp2(u, r, t);
        }
        altsub_lane(u, in, r, dl, l, t, t2, k);
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_FMA_FIRST ... XTD_FMA_LAST: {
        /*
         * As TCG's native form (gen_fma_native_s): operands A * B + C in
         * x86 order (231: 1, 2, 0; 213: 1, 0, 2; 132: 0, 2, 1), one host
         * instruction by kind (VFMADD: FMADD; VFNMADD, C - A * B: FMSUB;
         * VFMSUB, A * B - C: FNMSUB; VFNMSUB: FNMADD), whose other
         * elements are C's: with C operand 0, into d's place; else into
         * VT1 and INS'd into element 0 of d's own register.
         */
        static const int8_t fa[] = { 1, 1, 0 }, fb[] = { 2, 0, 2 };
        static const int8_t fc[] = { 0, 2, 1 }, kop[] = { 0, 1, 3, 2 };
        int k = in->op - XTD_FMA_FIRST, f = k % 3, v[3];
        bool w = in->ds.vex_w;

        if (d < 0 || a < 0 || !fma_scalar(in->op, in) ||
            (o[2].has_ea && o[2].ot != (w ? MO_64 : MO_32))) {
            return NO(u);
        }
        vconv(u, d, VF_X);
        vconv(u, a, VF_X);
        l = vsrc(u, in, 2, w ? 3 : 2);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        v[0] = u->vs.x[d].loc;
        v[1] = u->vs.x[a].loc;
        v[2] = l;
        if (fc[f] == 0) {
            r = vdest(u, d);
            emit(u, a64_fp3(kop[k / 3], w, r, v[fa[f]], v[fb[f]], v[0]));
        } else {
            emit(u, a64_fp3(kop[k / 3], w, XTD_VT1, v[fa[f]], v[fb[f]],
                            v[fc[f]]));
            r = vown(u, d);
            emit(u, w ? a64_ins_d(r, 0, XTD_VT1, 0)
                      : a64_ins_s(r, 0, XTD_VT1, 0));
        }
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_FSQRT: case XTD_CVTSS2SD: case XTD_CVTSD2SS: {
        bool sdbl = in->op == XTD_FSQRT ? dbl : in->op == XTD_CVTSD2SS;

        if (in->op != XTD_FSQRT) {
            sz = sdbl ? 8 : 4;
            lg = sdbl ? 3 : 2;
        }
        if (d < 0 || (o[2].has_ea && o[2].ot != (sz ? lg : MO_128)) ||
            (sz && a < 0)) {
            return NO(u);
        }
        if (sz) {
            vconv(u, a, VF_X);
        }
        l = vsrc(u, in, 2, lg);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        if (!sz) {
            r = vdest(u, d);
            emit(u, a64_vfsqrt(dbl, r, l));
        } else {
            /* One source: the other elements are Rd's, a copy of a's. */
            r = vbase(u, d, a, l);
            emit(u, a64_fp1(in->op == XTD_FSQRT ? 3 : sdbl ? 4 : 5, sdbl, r,
                            l));
        }
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_CVTSI2SX: {
        bool simm;
        uint64_t sval;

        if (d < 0 || !sz || a < 0 ||
            (o[2].ot != MO_32 && o[2].ot != MO_64)) {
            return NO(u);
        }
        if (o[2].has_ea) {
            /* As the vector accesses are: unordered (ea_ok's rule). */
            bool ordered;

            if (!address(u, in, &base, &off, &ordered)) {
                return NO(u);
            }
            record(u);
            emit(u, a64_ldur(o[2].ot, true, XTD_T1, base, off));
            l = XTD_T1;
        } else if (!operand(u, in, 2, XTD_T1, &l, &simm, &sval) || simm) {
            return NO(u);
        }
        vconv(u, a, VF_X);
        r = vbase(u, d, a, -1);
        emit(u, a64_scvtf(o[2].ot == MO_64, sz == 8, r, l));
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_CVTTSX2SI: case XTD_CVTSX2SI: {
        MemOp ot = o[0].ot;
        bool rnd = in->op == XTD_CVTSX2SI;
        bool sd2si = rnd && sz == 8 && ot == MO_32;
        int c;

        /*
         * CVTSD2SI to 32 bits needs FEAT_FRINTTS: FRINTX can carry a double
         * to 2^31, raising inexact where x86 raises only invalid.
         */
        if (!sz || o[0].unit != X86_OP_INT || o[0].has_ea ||
            (ot != MO_32 && ot != MO_64) || (o[2].has_ea && o[2].ot != lg) ||
            (sd2si && !(cpuinfo & CPUINFO_FRINTTS))) {
            return NO(u);
        }
        l = vsrc(u, in, 2, lg);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        c = l;
        if (sd2si) {
            /*
             * FRINT32X gives x86's integer indefinite, -2^31, for a NaN or
             * a value that rounds out of range, raising invalid alone, and
             * raises inexact for a fraction in range; FCVTZS of its result
             * is exact.  Under FPCR.NEP the scalar FRINT keeps its
             * destination's other elements, so a scratch is zeroed first,
             * not to wait for its last writer.
             */
            if (l != XTD_VT0 && l != XTD_VT1) {
                c = XTD_VT0;
                emit(u, a64_movi16b(c, 0));
            }
            emit(u, a64_frint32x_d(c, l));
            emit(u, a64_fcvtzs(false, true, XTD_T3, c));
            return write_reg(u, in, o[0].n, ot, XTD_T3);
        }
        if (rnd) {
            c = l == XTD_VT0 ? XTD_VT1 : XTD_VT0;
            emit(u, a64_frintx(sz == 8, c, l));
        }
        cvtt_si(u, sz == 8, ot == MO_64, l, c);
        return write_reg(u, in, o[0].n, ot, XTD_T3);
    }
    case XTD_CVTDQ2PS: case XTD_CVTTPS2DQ: case XTD_CVTPS2DQ: {
        /*
         * CVTDQ2PS: SCVTF.  CVT(T)PS2DQ as TCG's native forms: with
         * FEAT_FRINTTS, FRINT32X (FRINT32Z), whose -2^31 for a NaN or an
         * out-of-range value is x86's indefinite, then FCVTZS (exact);
         * else (FRINTX,) FCVTZS, then the indefinite 0x80000000 for a NaN
         * (the source's bits << 1 above 0xff000000) and for an overflow
         * (the saturated INT32_MAX; the saturated INT32_MIN is it already).
         */
        bool f32 = (cpuinfo & CPUINFO_FRINTTS) && !dt_off("frint32");
        int c1, c2, m, t2;

        if (d < 0 || (o[2].has_ea && o[2].ot != MO_128)) {
            return NO(u);
        }
        c1 = c2 = -1;
        if (in->op != XTD_CVTDQ2PS && !f32) {
            c1 = vcache_lit(u, 0xff000000ff000000ull, 0xff000000ff000000ull);
            c2 = vcache_lit(u, 0x7fffffff7fffffffull, 0x7fffffff7fffffffull);
        }
        l = vsrc(u, in, 2, 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        if (in->op == XTD_CVTDQ2PS || f32) {
            r = vdest(u, d);
            if (in->op == XTD_CVTDQ2PS) {
                emit(u, a64_vscvtf(false, r, l));
            } else {
                emit(u, a64_vfrint32(in->op == XTD_CVTPS2DQ, false, r, l));
                emit(u, a64_vfcvtzs(false, r, r));
            }
            vwrite(u, d, r, VF_X);
            return true;
        }
        m = l == XTD_VT0 ? XTD_VT1 : XTD_VT0;
        t2 = m == XTD_VT0 ? XTD_VT1 : XTD_VT0;
        emit(u, a64_vshift_i(0, 2, m, l, 1));
        emit(u, a64_cmgt(true, 2, m, m, c1));
        emit(u, a64_vshift_i(0, 2, m, m, 31));
        r = vdest(u, d);
        if (in->op == XTD_CVTPS2DQ) {
            emit(u, a64_vfrintx(false, r, l));
            emit(u, a64_vfcvtzs(false, r, r));
        } else {
            emit(u, a64_vfcvtzs(false, r, l));
        }
        emit(u, a64_cmeq(2, t2, r, c2));
        emit(u, a64_v3(2, r, r, t2));
        emit(u, a64_v3(1, r, r, m));
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_CVTDQ2PD: case XTD_CVTTPD2DQ: case XTD_CVTPD2DQ: {
        /*
         * As TCG's native forms (gen_cvtdq2pd_native, gen_cvtpd2dq_native):
         * CVTDQ2PD: SXTL and SCVTF of the low two int32s (exact); CVTPD2DQ
         * (CVTTPD2DQ): FRINT32X (FRINT32Z), whose -2^31 for a NaN or an
         * out-of-range value is x86's indefinite, FCVTZS (exact), XTN,
         * whose upper half is zero.
         */
        bool wide = in->op == XTD_CVTDQ2PD;

        if (d < 0 || (o[2].has_ea && o[2].ot != (wide ? MO_64 : MO_128)) ||
            (!wide && !(cpuinfo & CPUINFO_FRINTTS))) {
            return NO(u);
        }
        l = vsrc(u, in, 2, wide ? 3 : 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        r = vdest(u, d);
        if (wide) {
            emit(u, a64_xtl(true, false, 2, r, l));
            emit(u, a64_vscvtf(true, r, r));
        } else {
            emit(u, a64_vfrint32(in->op == XTD_CVTPD2DQ, true, r, l));
            emit(u, a64_vfcvtzs(true, r, r));
            emit(u, a64_xtn(2, r, r));
        }
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_RSQRT: case XTD_RCP: {
        /*
         * The host's estimates, as TCG's native form takes them: with
         * FEAT_RPRES, as precise as x86's, else refined by rcp_step.  The
         * scalar form keeps d's other elements (by FPCR.NEP, the estimate
         * Rd's and the product Rn's).
         */
        bool recp = in->op == XTD_RCP, step = !(cpuinfo & CPUINFO_RPRES);

        if (d < 0 || (step && dt_off("rcpstep")) ||
            (in->ds.prefix & (PREFIX_DATA | PREFIX_REPNZ)) ||
            (o[2].has_ea && o[2].ot != (sz ? MO_32 : MO_128)) ||
            (sz && a < 0)) {
            return NO(u);
        }
        if (sz) {
            vconv(u, a, VF_X);
        }
        l = vsrc(u, in, 2, sz ? 2 : 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        if (step) {
            int mask, inf, t2 = -1;

            rcp_lits(u, recp, &mask, &inf);
            if (!recp) {
                t2 = vtemp(u, l);
            }
            if (u->vfail) {
                return NO(u);
            }
            rcp_step(u, recp, XTD_VT1, t2, l, mask, inf);
        }
        r = sz ? vbase(u, d, a, l) : vdest(u, d);
        emit(u, a64_frsqrte(recp, !sz, r, l));
        if (step) {
            emit(u, sz ? a64_fp2(0, false, r, r, XTD_VT1)
                       : a64_vfp3(2, false, r, r, XTD_VT1));
        }
        vwrite(u, d, r, VF_X);
        return true;
    }
    case XTD_UCOMI: case XTD_COMI: {
        /*
         * FCMP gives less 1000, equal 0110, greater 0010, unordered 0011.
         * In the convention (C = !CF) the ordered results are x86's ZF and
         * CF already; unordered becomes ZF = CF = 1 (Z, not C) by FCCMP's
         * constant, then N is cleared (SF = OF = 0).  PF: unordered.  AF 0.
         */
        bool e = in->op == XTD_COMI;

        dbl = in->ds.prefix & PREFIX_DATA;
        lg = dbl ? 3 : 2;
        if (a < 0 || (o[2].has_ea && o[2].ot != lg)) {
            return NO(u);
        }
        vconv(u, a, VF_X);
        l = vsrc(u, in, 2, lg);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        dl = u->vs.x[a].loc;
        emit(u, a64_fcmp(dbl, e, dl, l));
        if (in->flive && fcmp_branch(u, in - u->insn, false)) {
            u->tf_kind = 3;     /* the Jcc after it branches on these flags */
            u->c_normal = false;
            return true;
        }
        if (cpuinfo & CPUINFO_FLAGM2) {
            fcmp_flags(u, in->flive);
            u->c_normal = false;
            return true;
        }
        if (in->flive & F_PA) {
            emit(u, a64_csinc(false, XTD_PF, A64_ZR, A64_ZR, A64_VS));
        }
        if (in->flive & F_A) {
            emit(u, a64_mov_r(false, XTD_AF, XTD_PF));
        }
        if (in->flive & F_NZCV) {
            emit(u, a64_fccmp(dbl, e, dl, l, 4, A64_VC));
            emit(u, a64_rmif(A64_ZR, 0, 8));
        }
        u->c_normal = false;
        return true;
    }
    default:
        return NO(u);
    }
}

/*
 * PMOVMSKB's, MOVMSKPS's and MOVMSKPD's element size (log2), and the
 * register of the weights msk_bits ANDs the elements' signs with.
 */
static int msk_size(const XtdInsn *in)
{
    return in->op == XTD_PMOVMSKB ? 0 : in->ds.prefix & PREFIX_DATA ? 3 : 2;
}

static int msk_weights(XtdUnit *u, int sz)
{
    switch (sz) {
    case 0:
        return vcache_lit(u, 0x8040201008040201ull, 0x8040201008040201ull);
    case 2:
        return vcache_lit(u, 0x0000000200000001ull, 0x0000000800000004ull);
    default:
        return vcache_lit(u, 1, 2);
    }
}

/*
 * The sign bits of L's elements of SZ (log2) into RT, zero-extended: CMLT,
 * AND with their weights (W, msk_weights), summed.  VT0 and VT1 scratch.
 */
static void msk_bits(XtdUnit *u, int sz, int l, int w, int rt)
{
    emit(u, a64_cmlt0(sz, XTD_VT0, l));
    emit(u, a64_v3(0, XTD_VT0, XTD_VT0, w));
    switch (sz) {
    case 0:
        emit(u, a64_ext(XTD_VT1, XTD_VT0, XTD_VT0, 8));
        emit(u, a64_zip(false, 0, XTD_VT0, XTD_VT0, XTD_VT1));
        emit(u, a64_addv(1, XTD_VT0, XTD_VT0));
        break;
    case 2:
        emit(u, a64_addv(2, XTD_VT0, XTD_VT0));
        break;
    default:
        emit(u, a64_addp_d(XTD_VT0, XTD_VT0));
        break;
    }
    emit(u, a64_fmov_gv(false, false, rt, XTD_VT0));
}

/* PCMPEQ, PSUB and PXOR: of a register with itself, constants. */
static bool vself_op(int op)
{
    return !dt_off("vself") &&
           ((op >= XTD_PCMPEQB && op <= XTD_PCMPEQQ) ||
            (op >= XTD_PSUBB && op <= XTD_PSUBQ) || op == XTD_PXOR);
}

/*
 * An operation on two copies of one register whose result doesn't depend
 * on it: PCMPEQ (all ones), PSUB and PXOR (zero), by MOVI into RD, which
 * waits for nothing, where CMEQ, SUB or EOR would wait for the register's
 * last writer.  Whether it was one.
 */
static bool vself_idiom(XtdUnit *u, int op, int rd, int rn, int rm)
{
    if (rn != rm || !vself_op(op)) {
        return false;
    }
    emit(u, a64_movi16b(rd, op >= XTD_PCMPEQB && op <= XTD_PCMPEQQ ? 0xff : 0));
    return true;
}

/*
 * The SSE instructions (legacy encodings, 128-bit).  The aligned forms'
 * memory operands are accessed as the unaligned forms' are: a misaligned
 * one doesn't raise #GP.
 */
static bool avx_binop(XtdUnit *u, XtdInsn *in, bool vex);
static bool avx_mpsad(XtdUnit *u, XtdInsn *in, bool vex);
static bool avx_ptest(XtdUnit *u, XtdInsn *in, bool vex);
static bool lower_pcmpstri(XtdUnit *u, XtdInsn *in);
static bool avx_pmovx(XtdUnit *u, XtdInsn *in, bool vex);
static bool avx_pinsrw(XtdUnit *u, XtdInsn *in, bool vex);

/*
 * INSERTPS/VINSERTPS: d = a with one element replaced, by the element of
 * a register IMM[7:6] selects or a dword from memory, at the place
 * IMM[5:4] selects; then the elements IMM[3:0] selects zeroed.
 */
static bool sse_insertps(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]), a = xreg(&o[1]), r, l;
    unsigned imm = in->d.immediate & 0xff;
    int from = o[2].has_ea ? 0 : (imm >> 6) & 3;

    if (d < 0 || a < 0 || (o[2].has_ea && o[2].ot != MO_32)) {
        return NO(u);
    }
    vconv(u, a, VF_X);
    l = vsrc(u, in, 2, 2);
    if (l < 0 || u->vfail) {
        return NO(u);
    }
    r = vbase(u, d, a, l);
    emit(u, a64_ins_s(r, (imm >> 4) & 3, l, from));
    for (int j = 0; j < 4; j++) {
        if (imm & (1u << j)) {
            emit(u, a64_ins_g(2, r, j, A64_ZR));
        }
    }
    vwrite(u, d, r, VF_X);
    return !u->vfail;
}

/*
 * Whether the round key XMM K, the last step of instruction IN (an AES
 * round or a PXOR into XMM D), can be left to the next AES round on D: Arm's
 * AESE and AESD add a key first, where x86's rounds add it last.  Only over
 * AES rounds and PXORs of registers, which neither fault nor leave the unit,
 * so nothing can see D without its key: up to the round, none may name D or
 * write K.  Of 128 bits, IN too: the round may keep D's upper half.
 */
static bool aes_defer(XtdUnit *u, const XtdInsn *in, int d, int k)
{
    int i = in - u->insn;

    if (k < 0 || k == d || !(cpuinfo & CPUINFO_AES) ||
        ((in->ds.prefix & PREFIX_VEX) && in->ds.vex_l) || dt_off("aeschain")) {
        return false;
    }
    for (int j = i + 1; j < u->n && j <= i + 32; j++) {
        const XtdInsn *nx = &u->insn[j];
        const X86DecodedOp *o = nx->d.op;
        bool aes = nx->op >= XTD_AESENC && nx->op <= XTD_AESDECLAST;
        int nd, na, nb;

        if (u->insn[j - 1].ft != j || nx->join || nx->landing ||
            (!aes && nx->op != XTD_PXOR) || nx->vfused ||
            ((nx->ds.prefix & PREFIX_VEX) && nx->ds.vex_l)) {
            return false;
        }
        nd = xreg(&o[0]);
        na = xreg(&o[1]);
        nb = xreg(&o[2]);
        if (nd < 0 || na < 0 || nb < 0) {
            return false;
        }
        if (aes && na == d) {
            return nd == d && nb != d;
        }
        if (nd == d || na == d || nb == d || nd == k) {
            return false;
        }
    }
    return false;
}

static bool lower_sse(XtdUnit *u, XtdInsn *in, int i)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]), s, base, off, r, l;

    for (int k = 0; k < 3; k++) {
        if (o[k].unit == X86_OP_MMX) {
            return NO(u);
        }
    }
    u->vstamp++;
    u->vfail = false;
    switch (in->op) {
    case XTD_MOVDQ:
        s = xreg(&o[2]);
        if (o[0].ot != MO_128 || o[2].ot != MO_128) {
            return NO(u);
        }
        if (d >= 0 && s >= 0) {
            if (d != s) {
                if (u->vs.x[s].kind == VK_E) {
                    return NO(u);
                }
                u->vs.x[d] = u->vs.x[s];
                u->xver[d]++;
            }
            break;
        }
        if (d >= 0) {
            if (!vaddress(u, in, 4, &base, &off)) {
                return NO(u);
            }
            r = vdest(u, d);
            record(u);
            emit(u, vldst(4, true, r, base, off));
            vwrite(u, d, r, VF_X);
            break;
        }
        if (s < 0) {
            return NO(u);
        }
        vplain(u, s);
        r = u->vs.x[s].loc;
        if (u->vs.x[s].form == VF_R) {
            vrev(u, XTD_VT0, r);
            r = XTD_VT0;
        }
        if (!vaddress(u, in, 4, &base, &off)) {
            return NO(u);
        }
        record(u);
        emit(u, vldst(4, false, r, base, off));
        break;
    case XTD_PSHUFD: {
        unsigned imm = in->d.immediate & 0xff;
        int sout = in->vpref[d] >= 0 ? in->vpref[d] : VF_X;
        uint8_t idx[16];
        uint64_t lo, hi;

        s = xreg(&o[1]);
        if (d >= 0 && s < 0 && o[1].has_ea && !dt_off("shufm")) {
            pshufd_idx(imm, &lo, &hi);
            l = vcache_lit(u, lo, hi);
            if (!vaddress(u, in, 4, &base, &off)) {
                return NO(u);
            }
            r = vdest(u, d);
            record(u);
            emit(u, vldst(4, true, XTD_VT0, base, off));
            emit(u, a64_tbl(r, XTD_VT0, l));
            vwrite(u, d, r, VF_X);
            break;
        }
        if (d < 0 || s < 0) {
            return NO(u);
        }
        vplain(u, s);
        if (imm == 0x1b || imm == 0xe4) {
            /* The dwords reversed is the same value in the other form. */
            u->vs.x[d] = u->vs.x[s];
            u->vs.x[d].form ^= imm == 0x1b;
            u->xver[d]++;
            break;
        }
        for (int j = 0; j < 16; j++) {
            int jx = sout == VF_R ? j ^ 12 : j;
            int bx = ((imm >> (2 * (jx / 4))) & 3) * 4 + (jx & 3);

            idx[j] = u->vs.x[s].form == VF_R ? bx ^ 12 : bx;
        }
        memcpy(&lo, idx, 8);
        memcpy(&hi, idx + 8, 8);
        l = vcache_lit(u, lo, hi);
        r = vdest(u, d);
        emit(u, a64_tbl(r, u->vs.x[s].loc, l));
        vwrite(u, d, r, sout);
        break;
    }
    case XTD_PSHUFB: {
        int sin, sout;

        s = xreg(&o[2]);
        if (s < 0 && o[2].has_ea && !dt_off("shufm")) {
            return avx_binop(u, in, false);
        }
        if (d < 0 || s < 0) {
            return NO(u);
        }
        vplain(u, d);
        vplain(u, s);
        sin = u->vs.x[d].form;
        sout = in->vpref[d] >= 0 ? in->vpref[d] : sin;
        l = vcache_mask(u, s, sin, sout);
        r = vdest(u, d);
        emit(u, a64_tbl(r, u->vs.x[d].loc, l));
        vwrite(u, d, r, sout);
        break;
    }
    case XTD_PSLLDQ: {
        unsigned n = in->d.immediate & 0xff;

        s = xreg(&o[1]);
        if (d < 0 || s < 0) {
            return NO(u);
        }
        if (n == 0) {
            if (d != s) {
                vplain(u, s);
                u->vs.x[d] = u->vs.x[s];
                u->xver[d]++;
            }
            break;
        }
        if (n >= 16) {
            r = vdest(u, d);
            emit(u, a64_movi16b(r, 0));
            vwrite(u, d, r, VF_X);
            break;
        }
        vconv(u, s, VF_X);
        l = u->vs.x[s].loc;
        if (n == 12 && in->vpref[d] == VF_R) {
            /* Only x86's dword 3 is nonzero, s's dword 0: lane 0 in VF_R. */
            r = vdest(u, d);
            emit(u, a64_fmov_s(r, l));
            vwrite(u, d, r, VF_R);
            break;
        }
        base = vcache_lit(u, 0, 0);
        r = vdest(u, d);
        emit(u, a64_ext(r, base, u->vs.x[s].loc, 16 - n));
        vwrite(u, d, r, VF_X);
        break;
    }
    case XTD_MOVD_TO: {
        MemOp ot = o[2].ot;

        if (d < 0 || (ot != MO_32 && ot != MO_64)) {
            return NO(u);
        }
        if (o[2].has_ea) {
            if (!vaddress(u, in, ot == MO_64 ? 3 : 2, &base, &off)) {
                return NO(u);
            }
            r = vdest(u, d);
            record(u);
            emit(u, vldst(ot == MO_64 ? 3 : 2, true, r, base, off));
        } else if (o[2].unit == X86_OP_INT) {
            r = vdest(u, d);
            emit(u, a64_fmov_gv(true, ot == MO_64, r, xtd_gpr[o[2].n]));
        } else {
            return NO(u);
        }
        vwrite(u, d, r, VF_X);
        break;
    }
    case XTD_PADDD: case XTD_PXOR: {
        int want;

        s = xreg(&o[2]);
        if (d >= 0 && s < 0 && xreg(&o[1]) == d && o[2].has_ea &&
            o[2].ot == MO_128) {
            /* A memory source: in x86 order, from VT0. */
            vconv(u, d, VF_X);
            l = vsrc(u, in, 2, 4);
            if (l < 0 || u->vfail) {
                return NO(u);
            }
            base = u->vs.x[d].loc;
            r = vdest(u, d);
            emit(u, a64_v3(in->op == XTD_PXOR ? 2 : 3, r, base, l));
            vwrite(u, d, r, VF_X);
            break;
        }
        if (d < 0 || s < 0 || xreg(&o[1]) != d) {
            return NO(u);
        }
        if (in->vfused) {
            break;              /* folded into the SHA1MSG1 before it */
        }
        if (in->op == XTD_PXOR && s == d) {
            r = vdest(u, d);
            emit(u, a64_movi16b(r, 0));
            vwrite(u, d, r, in->vpref[d] >= 0 ? in->vpref[d] : VF_X);
            break;
        }
        vplain(u, d);
        vplain(u, s);
        want = u->vs.x[d].form;
        if (u->vs.x[s].form != want && in->vpref[d] >= 0) {
            want = in->vpref[d];
        }
        vconv(u, d, want);
        vconv(u, s, want);
        if (in->op == XTD_PXOR && want == VF_X && aes_defer(u, in, d, s)) {
            u->aes_key[d] = s;
            break;
        }
        r = vdest(u, d);
        emit(u, a64_v3(in->op == XTD_PXOR ? 2 : 3, r, u->vs.x[d].loc,
                       u->vs.x[s].loc));
        vwrite(u, d, r, want);
        break;
    }
    case XTD_EXTRACTPS: {
        int lane;

        s = xreg(&o[1]);
        if (s < 0 || o[0].unit != X86_OP_INT) {
            return NO(u);
        }
        vplain(u, s);
        lane = in->d.immediate & 3;
        if (u->vs.x[s].form == VF_R) {
            lane = 3 - lane;
        }
        l = u->vs.x[s].loc;
        if (o[0].has_ea) {
            if (!vaddress(u, in, 2, &base, &off)) {
                return NO(u);
            }
            if (lane) {
                emit(u, a64_dup_s(XTD_VT0, l, lane));
                l = XTD_VT0;
            }
            record(u);
            emit(u, vldst(2, false, l, base, off));
        } else {
            r = xtd_gpr[o[0].n];
            emit(u, lane ? a64_umov_s(r, l, lane)
                         : a64_fmov_gv(false, false, r, l));
        }
        break;
    }
    case XTD_SHA1RNDS4:
        s = xreg(&o[1]);
        if (d < 0 || s < 0) {
            return NO(u);
        }
        lower_sha1rnds4(u, in, d, s);
        break;
    case XTD_SHA1NEXTE:
        s = xreg(&o[2]);
        if (d < 0 || s < 0 || xreg(&o[1]) != d) {
            return NO(u);
        }
        lower_sha1nexte(u, d, s);
        break;
    case XTD_SHA1MSG1: {
        int j, x = -1, m;

        s = xreg(&o[2]);
        if (d < 0 || s < 0 || xreg(&o[1]) != d) {
            return NO(u);
        }
        vconv(u, d, VF_R);
        vconv(u, s, VF_R);
        j = vfuse_xor(u, i, d, &x);
        if (j >= 0) {
            vconv(u, x, VF_R);
            m = u->vs.x[x].loc;
        } else {
            m = vcache_lit(u, 0, 0);
        }
        l = vown(u, d);
        emit(u, a64_sha1_3(3, l, u->vs.x[s].loc, m));
        vwrite(u, d, l, VF_R);
        if (j >= 0 && !u->vfail) {
            u->insn[j].vfused = true;
        }
        break;
    }
    case XTD_SHA1MSG2:
        s = xreg(&o[2]);
        if (d < 0 || s < 0 || xreg(&o[1]) != d) {
            return NO(u);
        }
        vconv(u, d, VF_R);
        vconv(u, s, VF_R);
        l = vown(u, d);
        emit(u, a64_sha1su1(l, u->vs.x[s].loc));
        vwrite(u, d, l, VF_R);
        break;
    case XTD_SHA256RNDS2 ... XTD_SHA256MSG2:
        s = xreg(&o[2]);
        if (d < 0 || s < 0 || xreg(&o[1]) != d) {
            return NO(u);
        }
        lower_sha256(u, in, d, s);
        break;
    case XTD_PUNPCKLBW ... XTD_SHUF: {
        /*
         * d = d OP s, in x86 order: ZIP1/ZIP2, CMEQ, CMGT, SQXTN/SQXTUN,
         * ADD, SHUFPD's forms.
         */
        int op = in->op, dl, imm = in->d.immediate & 3, idx = -1;
        int bcast = -1, tab = XTD_VT0, uzp = -1, pzip = -1;
        bool one = false;

        if (d < 0 || xreg(&o[1]) != d || o[2].ot != MO_128) {
            return NO(u);
        }
        vconv(u, d, VF_X);
        l = vsrc(u, in, 2, 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        dl = u->vs.x[d].loc;
        if (op == XTD_SHUF && !(in->ds.prefix & PREFIX_DATA)) {
            /*
             * SHUFPS's TBL index, two dwords of d then two of s: held
             * before the destination is chosen, which mustn't be its
             * register.  Of one register (d and s the same value), a
             * TBL of it, or a DUP where every selector is the same.  Of
             * two: SHUFPD's forms where it takes 64-bit halves, UZP1 or
             * UZP2 where it takes the even or odd elements, two ZIPs
             * where every selector is the same; else a TBL of the two,
             * in place when they are consecutive registers (either
             * way), a memory operand's (VT0) beside a copy of d.
             */
            uint8_t ix[16];
            unsigned i8 = in->d.immediate & 0xff;
            unsigned dlo = i8 & 15, shi = i8 >> 4;
            bool sfirst = false, two = l != dl && !dt_off("shuf2");
            uint64_t lo, hi;

            one = l == dl && !dt_off("shuf1");
            if (one && i8 == (i8 & 3) * 0x55) {
                bcast = i8 & 3;
            } else if (two && (dlo == 4 || dlo == 14) &&
                       (shi == 4 || shi == 14)) {
                imm = (dlo == 14) | (shi == 14) << 1;
            } else if (two && (i8 == 0x88 || i8 == 0xdd)) {
                uzp = i8 == 0xdd;
            } else if (two && i8 == (i8 & 3) * 0x55) {
                pzip = i8 & 3;
            } else {
                if (one) {
                    tab = dl;
                } else if (two && dl + 1 == l && dl < 31) {
                    tab = dl;
                } else if (two && l + 1 == dl && l < 31) {
                    tab = l;
                    sfirst = true;
                } else if (two && l == XTD_VT0) {
                    sfirst = true;
                }
                for (int j = 0; j < 16; j++) {
                    ix[j] = (!one && (j >= 8) != sfirst ? 16 : 0) +
                            4 * ((i8 >> (2 * (j / 4))) & 3) + (j & 3);
                }
                memcpy(&lo, ix, 8);
                memcpy(&hi, ix + 8, 8);
                idx = vcache_lit(u, lo, hi);
            }
        }
        r = vdest(u, d);
        if (vself_idiom(u, op, r, dl, l)) {
            /* PCMPEQ x, x or PSUB x, x: a constant */
        } else if (op <= XTD_PUNPCKHQDQ) {
            emit(u, a64_zip(op >= XTD_PUNPCKHBW, (op - XTD_PUNPCKLBW) & 3,
                            r, dl, l));
        } else if (op <= XTD_PCMPEQQ) {
            emit(u, a64_cmeq(op - XTD_PCMPEQB, r, dl, l));
        } else if (op <= XTD_PCMPGTQ) {
            emit(u, a64_cmgt(false, op - XTD_PCMPGTB, r, dl, l));
        } else if (op <= XTD_PACKUSDW) {
            /* d's elements narrowed into the low half, s's the high. */
            bool un = op >= XTD_PACKUSWB;
            int nsz = (op - XTD_PACKSSWB) & 1;

            emit(u, a64_sqxtn(un, false, nsz, r, dl));
            emit(u, l == r ? a64_ins_d(r, 1, r, 0)
                           : a64_sqxtn(un, true, nsz, r, l));
        } else if (op == XTD_PADDQ) {
            emit(u, a64_vadd(3, r, dl, l));
        } else if (op <= XTD_PADDW) {
            emit(u, a64_vadd(op - XTD_PADDB, r, dl, l));
        } else if (op <= XTD_PSUBQ) {
            emit(u, a64_vsub(op - XTD_PSUBB, r, dl, l));
        } else if (op == XTD_PAND || op == XTD_POR) {
            emit(u, a64_v3(op == XTD_PAND ? 0 : 1, r, dl, l));
        } else if (op == XTD_PANDN) {
            emit(u, a64_vbic(r, l, dl));
        } else if (bcast >= 0) {
            emit(u, a64_dupv(2, r, dl, bcast));
        } else if (one) {
            emit(u, a64_tbl(r, dl, idx));
        } else if (uzp >= 0) {
            emit(u, a64_uzp(uzp, 2, r, dl, l));
        } else if (pzip >= 0) {
            /* a ZIP pairs d's element with s's, a ZIP of that repeats them */
            emit(u, a64_zip(pzip >= 2, 2, XTD_VT1, dl, l));
            emit(u, a64_zip(pzip & 1, 2, r, XTD_VT1, XTD_VT1));
        } else if (idx >= 0 && tab != XTD_VT0) {
            /* SHUFPS: by TBL of both in place */
            emit(u, a64_tbl2(r, tab, idx));
        } else if (idx >= 0 && l == XTD_VT0 && tab == XTD_VT0 &&
                   !dt_off("shuf2")) {
            /* ... of the memory operand's (VT0) and a copy of d */
            emit(u, a64_vmov(XTD_VT1, dl));
            emit(u, a64_tbl2(r, XTD_VT0, idx));
        } else if (idx >= 0) {
            /* SHUFPS: by TBL of copies of both. */
            if (l != XTD_VT1) {
                emit(u, a64_vmov(XTD_VT1, l));
            }
            emit(u, a64_vmov(XTD_VT0, dl));
            emit(u, a64_tbl2(r, XTD_VT0, idx));
        } else if (imm == 0 || imm == 3) {
            emit(u, a64_zip(imm == 3, 3, r, dl, l));     /* {d0,s0}, {d1,s1} */
        } else if (imm == 1) {
            emit(u, a64_ext(r, dl, l, 8));              /* {d1, s0} */
        } else {
            if (r != dl) {
                emit(u, a64_vmov(r, dl));
            }
            emit(u, a64_ins_d(r, 1, l, 1));             /* {d0, s1} */
        }
        vwrite(u, d, r, VF_X);
        break;
    }
    case XTD_PSHUFLW: case XTD_PSHUFHW: {
        uint64_t lo, hi;

        if (d < 0 || o[1].ot != MO_128) {
            return NO(u);
        }
        l = vsrc(u, in, 1, 4);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        pshufw_idx(in->d.immediate & 0xff, in->op == XTD_PSHUFHW, &lo, &hi);
        base = vcache_lit(u, lo, hi);
        r = vdest(u, d);
        emit(u, a64_tbl(r, l, base));
        vwrite(u, d, r, VF_X);
        break;
    }
    case XTD_MOVQ:
        s = xreg(&o[2]);
        if (d >= 0 && s >= 0) {
            vconv(u, s, VF_X);
            l = u->vs.x[s].loc;
            r = vdest(u, d);
            emit(u, a64_fmov_d(r, l));
            vwrite(u, d, r, VF_X);
        } else if (d >= 0) {
            if (!o[2].has_ea || !vaddress(u, in, 3, &base, &off)) {
                return NO(u);
            }
            r = vdest(u, d);
            record(u);
            emit(u, vldst(3, true, r, base, off));
            vwrite(u, d, r, VF_X);
        } else {
            if (s < 0 || !o[0].has_ea) {
                return NO(u);
            }
            vconv(u, s, VF_X);
            if (!vaddress(u, in, 3, &base, &off)) {
                return NO(u);
            }
            record(u);
            emit(u, vldst(3, false, u->vs.x[s].loc, base, off));
        }
        break;
    case XTD_MOVD_FROM: {
        MemOp ot = o[0].ot;

        s = xreg(&o[2]);
        if (s < 0 || (ot != MO_32 && ot != MO_64)) {
            return NO(u);
        }
        vconv(u, s, VF_X);
        l = u->vs.x[s].loc;
        if (o[0].has_ea) {
            if (!vaddress(u, in, ot == MO_64 ? 3 : 2, &base, &off)) {
                return NO(u);
            }
            record(u);
            emit(u, vldst(ot == MO_64 ? 3 : 2, false, l, base, off));
        } else if (o[0].unit == X86_OP_INT) {
            emit(u, a64_fmov_gv(false, ot == MO_64, xtd_gpr[o[0].n], l));
        } else {
            return NO(u);
        }
        break;
    }
    case XTD_PEXTRW: case XTD_PEXTR: {
        /*
         * PEXTRB, W, D, Q: the element the immediate selects (modulo the
         * count) into a register, zero-extended, or stored.
         */
        int sz = in->op == XTD_PEXTRW ? MO_16
                 : in->d.b == 0x14 ? MO_8 : o[0].ot;
        int lane = in->d.immediate & ((16 >> sz) - 1);

        s = xreg(&o[1]);
        if (s < 0 || o[0].unit != X86_OP_INT || sz > MO_64 ||
            ((in->ds.prefix & PREFIX_VEX) && in->ds.vex_l) ||
            ((in->op == XTD_PEXTR || o[0].has_ea) && dt_off("pextr"))) {
            return NO(u);
        }
        vconv(u, s, VF_X);
        l = u->vs.x[s].loc;
        if (o[0].has_ea) {
            if (!vaddress(u, in, sz, &base, &off)) {
                return NO(u);
            }
            if (lane) {
                emit(u, a64_dup_e(sz, XTD_VT0, l, lane));
                l = XTD_VT0;
            }
            record(u);
            emit(u, vldst(sz, false, l, base, off));
        } else {
            emit(u, a64_umov(sz, xtd_gpr[o[0].n], l, lane));
        }
        break;
    }
    case XTD_PSRLW_I ... XTD_PSLLQ_I: {
        /*
         * USHR, SSHR, SHL: a count past the element size gives zeros, or
         * for PSRA the sign (SSHR by the size).
         */
        static const int8_t esz[] = { 1, 2, 3, 1, 2, 1, 2, 3 };
        static const int8_t kind[] = { 1, 1, 1, 2, 2, 0, 0, 0 };
        int k = in->op - XTD_PSRLW_I;
        unsigned es = 8u << esz[k], n = in->d.immediate & 0xff;

        s = xreg(&o[1]);
        if (d < 0 || s < 0) {
            return NO(u);
        }
        if (kind[k] == 2 && n > es) {
            n = es;
        }
        if (kind[k] != 2 && n >= es) {
            r = vdest(u, d);
            emit(u, a64_movi16b(r, 0));
            vwrite(u, d, r, VF_X);
            break;
        }
        vconv(u, s, VF_X);
        if (n == 0) {
            if (d != s) {
                u->vs.x[d] = u->vs.x[s];
                u->xver[d]++;
            }
            break;
        }
        l = u->vs.x[s].loc;
        r = vdest(u, d);
        emit(u, a64_vshift_i(kind[k], esz[k], r, l, n));
        vwrite(u, d, r, VF_X);
        break;
    }
    case XTD_PSRLDQ: {
        unsigned n = in->d.immediate & 0xff;

        s = xreg(&o[1]);
        if (d < 0 || s < 0) {
            return NO(u);
        }
        if (n >= 16) {
            r = vdest(u, d);
            emit(u, a64_movi16b(r, 0));
            vwrite(u, d, r, VF_X);
            break;
        }
        vconv(u, s, VF_X);
        if (n == 0) {
            if (d != s) {
                u->vs.x[d] = u->vs.x[s];
                u->xver[d]++;
            }
            break;
        }
        base = vcache_lit(u, 0, 0);
        l = u->vs.x[s].loc;
        r = vdest(u, d);
        emit(u, a64_ext(r, l, base, n));
        vwrite(u, d, r, VF_X);
        break;
    }
    case XTD_PMOVMSKB: case XTD_MOVMSK: {
        int sz = msk_size(in);

        s = xreg(&o[2]);
        if (s < 0 || o[0].unit != X86_OP_INT || o[0].has_ea) {
            return NO(u);
        }
        base = msk_weights(u, sz);
        vconv(u, s, VF_X);
        msk_bits(u, sz, u->vs.x[s].loc, base, xtd_gpr[o[0].n]);
        break;
    }
    case XTD_MOVSS_LD ... XTD_FMA_LAST:
        return lower_fp(u, in) && !u->vfail;
    case XTD_MPSADBW:
        return avx_mpsad(u, in, false);
    case XTD_PMULLW ... XTD_PBLENDVB:
        return avx_binop(u, in, false);
    case XTD_PMOVSXBW ... XTD_PMOVZXDQ:
        return avx_pmovx(u, in, false);
    case XTD_PINSRW ... XTD_PINSR:
        return avx_pinsrw(u, in, false);
    case XTD_PTEST:
        return avx_ptest(u, in, false);
    case XTD_PCMPESTRI: case XTD_PCMPISTRI:
        return lower_pcmpstri(u, in);
    case XTD_INSERTPS:
        return sse_insertps(u, in);
    default:
        return NO(u);
    }
    return !u->vfail;
}

/*
 * The VEX encodings.  The YMM upper halves (bits 128-255) are at home in
 * env, where TCG keeps them, and held in v18-v31 between boundaries
 * (XtdYh, CH-105-design §1.1): a 256-bit operation does its low half as
 * the 128-bit one does, then its upper half on the sources' held
 * registers (yr) into the destination's (yw, ydone).  A VEX.128 write
 * makes the destination's upper half zero.  Memory operands are loaded
 * before anything is written, so that a record's recovery leaves with the
 * instruction undone.
 */
/* The load or store of VT from or to entry N's home: XtdYh's. */
static uint32_t yh_ldst(bool load, int vt, int n)
{
    QEMU_BUILD_BUG_ON(offsetof(CPUX86State, xmm_regs) % 16 ||
                      offsetof(CPUX86State, xmm_regs) +
                      16 * sizeof(ZMMReg) > 4095 * 16);
    if (n >= XTD_MM0) {
        return a64_vldst_u(3, load, vt, XTD_ENV,
                           offsetof(CPUX86State, fpregs[0].mmx) +
                           (n - XTD_MM0) * sizeof(FPReg));
    }
    return a64_vldst_u(4, load, vt, XTD_ENV,
                       offsetof(CPUX86State, xmm_regs) + n * sizeof(ZMMReg) +
                       offsetof(ZMMReg, ZMM_X(1)));
}

/* VT = XMM N's upper half; and its upper half = VT. */
static void yld(XtdUnit *u, int vt, int n)
{
    emit(u, yh_ldst(true, vt, n));
}

static void yst(XtdUnit *u, int vt, int n)
{
    emit(u, yh_ldst(false, vt, n));
    u->yz &= ~xbit(n);
}

/* XMM N's upper half zeroed. */
static void yzero(XtdUnit *u, int n)
{
    int z;

    if (u->yhold) {
        u->vs.y[n].st = YH_ZERO;
        return;
    }
    if (u->yz & xbit(n)) {
        return;
    }
    z = vcache_lit(u, 0, 0);
    emit(u, yh_ldst(false, z, n));
    u->yz |= xbit(n);
}

/*
 * A register holding XMM N's upper half, to read: held, loaded (held
 * clean), or the zero constant.  Not holding them: loaded into VT.
 */
static int yr(XtdUnit *u, int n, int vt)
{
    XtdYh *h = &u->vs.y[n];
    int r;

    if (!u->yhold) {
        yld(u, vt, n);
        return vt;
    }
    if (h->st == YH_ZERO) {
        r = vcache_lit(u, 0, 0);
        vreserve(u, r);
        return r;
    }
    if (h->st == YH_HOME) {
        r = vreg_alloc(u);
        if (u->vfail) {
            return XTD_VT1;
        }
        yld(u, r, n);
        *h = (XtdYh) { .st = YH_CLEAN, .reg = r };
    }
    h->used = u->vstamp;
    vreserve(u, h->reg);
    return h->reg;
}

/*
 * The register for XMM N's new upper half, which ydone then makes it: its
 * held one, or a free one.  Not holding them: VT.
 */
static int yw(XtdUnit *u, int n, int vt)
{
    int r;

    if (!u->yhold) {
        return vt;
    }
    r = yheld(&u->vs.y[n]) ? u->vs.y[n].reg : vreg_alloc(u);
    vreserve(u, r);
    return r;
}

/* As yw, but never the held one: for a value written before a record. */
static int yfresh(XtdUnit *u, int n, int vt)
{
    int r;

    if (!u->yhold) {
        return vt;
    }
    r = vreg_alloc(u);
    vreserve(u, r);
    return r;
}

/* XMM N's upper half is now R (not holding them: stored from R). */
static void ydone(XtdUnit *u, int n, int r)
{
    if (!u->yhold) {
        yst(u, r, n);
        return;
    }
    u->vs.y[n] = (XtdYh) { .st = YH_DIRTY, .reg = r, .used = u->vstamp };
}

/* XMM D's upper half = XMM S's (D != S); VT the scratch when not holding. */
static void ycopy(XtdUnit *u, int d, int s, int vt)
{
    const XtdYh *h = &u->vs.y[s];
    int r;

    if (!u->yhold) {
        yld(u, vt, s);
        yst(u, vt, d);
        return;
    }
    if (h->st == YH_ZERO) {
        yzero(u, d);
        return;
    }
    r = yw(u, d, vt);
    if (yheld(h)) {
        emit(u, a64_vmov(r, h->reg));
    } else {
        yld(u, r, s);
    }
    ydone(u, d, r);
}

/* RD = XMM N's upper half, a copy. */
static void yget(XtdUnit *u, int rd, int n)
{
    const XtdYh *h = &u->vs.y[n];

    if (u->yhold && h->st == YH_ZERO) {
        emit(u, a64_movi16b(rd, 0));
    } else if (u->yhold && yheld(h)) {
        emit(u, a64_vmov(rd, h->reg));
    } else {
        yld(u, rd, n);
    }
}

/*
 * A memory operand of 16 or 32 (Y) bytes: its address as BASE + OFF, both
 * halves in reach of an imm9 (T1 = the address otherwise).
 */
static bool yaddress(XtdUnit *u, const XtdInsn *in, bool y, int *base,
                     int *off)
{
    if (!vaddress(u, in, -1, base, off)) {
        return false;
    }
    if (y && *off > 255 - 16) {
        emit(u, a64_addsub_i(0, true, XTD_T1, *base, *off, false));
        *base = XTD_T1;
        *off = 0;
    }
    return true;
}

/*
 * A memory operand of 16 or 32 (Y) bytes at yaddress's BASE + OFF into LO
 * and, if Y, HI: both by one LDP where its offset allows.  Neither holds
 * anything of the guest's: a fault of the second access, or of the LDP, may
 * leave with either written.
 */
static void yload(XtdUnit *u, bool y, int lo, int hi, int base, int off)
{
    record(u);
    if (y && !(off & 15) && !dt_off("yldp")) {
        emit(u, a64_ldp_q(lo, hi, base, off));
        return;
    }
    emit(u, a64_vldur(4, true, lo, base, off));
    if (y) {
        record(u);
        emit(u, a64_vldur(4, true, hi, base, off + 16));
    }
}

/*
 * One 128-bit lane of a lane-wise operation (PADDD, PXOR, PSHUFB and the
 * group PUNPCKLBW to POR): RD = RN OP RM, in x86 order.  T is RM or free:
 * PSHUFB's index, RM & 0x8f (K holds 0x8f), is made in it, and a PACK
 * whose RM is RD but not RN is made in it.
 */
static void lane_op2(XtdUnit *u, const XtdInsn *in, int rd, int rn, int rm,
                     int z, int t2);

/*
 * One lane of SHUFPS (K its TBL index, T2 a scratch) or SHUFPD (by LANE's
 * two bits of the immediate): two elements of RN, then two of RM.
 */
static void lane_shuf(XtdUnit *u, const XtdInsn *in, int rd, int rn, int rm,
                      int k, int t2, int lane)
{
    unsigned imm = in->d.immediate & 0xff;

    if (in->ds.prefix & PREFIX_DATA) {
        imm = (imm >> (2 * lane)) & 3;
        if (imm == 0 || imm == 3) {
            emit(u, a64_zip(imm == 3, 3, rd, rn, rm));  /* {n0,m0}, {n1,m1} */
        } else if (imm == 1) {
            emit(u, a64_ext(rd, rn, rm, 8));            /* {n1, m0} */
        } else if (rd == rm) {
            emit(u, a64_ins_d(rd, 0, rn, 0));           /* {n0, m1} */
        } else {
            if (rd != rn) {
                emit(u, a64_vmov(rd, rn));
            }
            emit(u, a64_ins_d(rd, 1, rm, 1));
        }
        return;
    }
    switch (imm) {
    case 0x88: case 0xdd:                               /* the even, odd */
        emit(u, a64_uzp(imm == 0xdd, 2, rd, rn, rm));
        break;
    case 0x44: case 0xee:                               /* the low, high */
        emit(u, a64_zip(imm == 0xee, 3, rd, rn, rm));
        break;
    default:
        emit(u, a64_tbl(t2, rm, k));
        emit(u, a64_tbl(rd, rn, k));
        emit(u, a64_ins_d(rd, 1, t2, 1));
        break;
    }
}

static void lane_op(XtdUnit *u, const XtdInsn *in, int rd, int rn, int rm,
                    int t, int k, int t2, int lane)
{
    int op = in->op;

    if (vself_idiom(u, op, rd, rn, rm)) {
        /* VPCMPEQ, VPSUB, VPXOR of a register with itself: a constant */
    } else if (op >= XTD_PMULLW && op <= XTD_PBLENDVB) {
        lane_op2(u, in, rd, rn, rm, k, t2);
    } else if (op == XTD_PADDD) {
        emit(u, a64_vadd(2, rd, rn, rm));
    } else if (op == XTD_PXOR) {
        emit(u, a64_v3(2, rd, rn, rm));
    } else if (op == XTD_PSHUFB) {
        emit(u, a64_v3(0, t, rm, k));
        emit(u, a64_tbl(rd, rn, t));
    } else if (op <= XTD_PUNPCKHQDQ) {
        emit(u, a64_zip(op >= XTD_PUNPCKHBW, (op - XTD_PUNPCKLBW) & 3,
                        rd, rn, rm));
    } else if (op <= XTD_PCMPEQQ) {
        emit(u, a64_cmeq(op - XTD_PCMPEQB, rd, rn, rm));
    } else if (op <= XTD_PCMPGTQ) {
        emit(u, a64_cmgt(false, op - XTD_PCMPGTB, rd, rn, rm));
    } else if (op <= XTD_PACKUSDW) {
        bool un = op >= XTD_PACKUSWB;
        int nsz = (op - XTD_PACKSSWB) & 1;

        if (rm == rd && rn != rm) {
            emit(u, a64_sqxtn(un, false, nsz, t, rn));
            emit(u, a64_sqxtn(un, true, nsz, t, rm));
            emit(u, a64_vmov(rd, t));
        } else {
            emit(u, a64_sqxtn(un, false, nsz, rd, rn));
            emit(u, rm == rd ? a64_ins_d(rd, 1, rd, 0)
                             : a64_sqxtn(un, true, nsz, rd, rm));
        }
    } else if (op == XTD_PADDQ) {
        emit(u, a64_vadd(3, rd, rn, rm));
    } else if (op <= XTD_PADDW) {
        emit(u, a64_vadd(op - XTD_PADDB, rd, rn, rm));
    } else if (op <= XTD_PSUBQ) {
        emit(u, a64_vsub(op - XTD_PSUBB, rd, rn, rm));
    } else if (op == XTD_PAND || op == XTD_POR) {
        emit(u, a64_v3(op == XTD_PAND ? 0 : 1, rd, rn, rm));
    } else if (op == XTD_SHUF) {
        lane_shuf(u, in, rd, rn, rm, k, t2, lane);
    } else {
        emit(u, a64_vbic(rd, rm, rn));                  /* PANDN */
    }
}

/* PHSUBW, PHSUBD, PHADDSW, PHSUBSW: the pairs' lower elements OP the upper. */
static uint32_t hpair_op(int op, int rd, int rn, int rm)
{
    if (op == XTD_PHSUBW || op == XTD_PHSUBD) {
        return a64_vsub(op == XTD_PHSUBD ? 2 : 1, rd, rn, rm);
    }
    return a64_qaddsub(false, op == XTD_PHSUBSW, 1, rd, rn, rm);
}

/*
 * The multiplies, the AES rounds and PALIGNR: RD = RN OP RM, T2 a free
 * register (none of the three), Z the zero constant.  x86's AESENC is
 * MixColumns(SubBytes(ShiftRows(s))) ^ k: Arm's AESE with a zero key (or
 * the one the round before left: Z then), then AESMC, then the key; the
 * decryption likewise by AESD and AESIMC.
 */
static void lane_op2(XtdUnit *u, const XtdInsn *in, int rd, int rn, int rm,
                     int z, int t2)
{
    unsigned n = in->d.immediate & 0xff;
    int op = in->op;

    switch (op) {
    case XTD_PMULLW: case XTD_PMULLD:
        emit(u, a64_vmul(op == XTD_PMULLW ? 1 : 2, rd, rn, rm));
        break;
    case XTD_PMULHW: case XTD_PMULHUW: case XTD_PMADDWD: {
        bool un = op == XTD_PMULHUW;

        emit(u, a64_mull(un, true, 1, t2, rn, rm));
        emit(u, a64_mull(un, false, 1, rd, rn, rm));
        emit(u, op == XTD_PMADDWD ? a64_addp(2, rd, rd, t2)
                                  : a64_uzp(true, 1, rd, rd, t2));
        break;
    }
    case XTD_PMULUDQ: case XTD_PMULDQ:
        /* The even dwords of each, multiplied to quadwords. */
        emit(u, a64_uzp(false, 2, t2, rm, rm));
        emit(u, a64_uzp(false, 2, rd, rn, rn));
        emit(u, a64_mull(op == XTD_PMULUDQ, false, 2, rd, rd, t2));
        break;
    case XTD_PCLMULQDQ: {
        /* Bit 0 of the immediate chooses RN's quadword, bit 4 RM's. */
        bool hn = n & 1, hm = n & 16;

        if (hn != hm) {
            int s = hn ? rn : rm;

            emit(u, a64_ext(t2, s, s, 8));
            rn = hn ? t2 : rn;
            rm = hm ? t2 : rm;
        }
        emit(u, a64_pmull_q(hn && hm, rd, rn, rm));
        break;
    }
    case XTD_PABSB ... XTD_PABSD:
        emit(u, a64_vabs(op - XTD_PABSB, rd, rm));
        break;
    case XTD_AESIMC:
        emit(u, a64_aes(3, rd, rm));
        break;
    case XTD_AESENC ... XTD_AESDECLAST: {
        bool dec = op >= XTD_AESDEC;
        int d = xreg(&in->d.op[0]), k = xreg(&in->d.op[2]);
        int t = rd == rm || dt_off("aeschain") ? t2 : rd;

        if (t != rn) {
            emit(u, a64_vmov(t, rn));
        }
        emit(u, a64_aes(dec, t, z));
        if (op == XTD_AESENC || op == XTD_AESDEC) {
            emit(u, a64_aes(dec ? 3 : 2, t, t));
        }
        if (t == rd && aes_defer(u, in, d, k)) {
            u->aes_key[d] = k;
        } else {
            emit(u, a64_v3(2, rd, t, rm));
        }
        break;
    }
    case XTD_PMAXSB ... XTD_PMINUD: {
        int j = op - XTD_PMAXSB;

        emit(u, a64_minmax((j % 6) >= 3, j >= 6, j % 3, rd, rn, rm));
        break;
    }
    case XTD_PSIGNB ... XTD_PSIGND: {
        /* rn negated where rm < 0 ((rn ^ m) - m), zeroed where rm = 0. */
        int sz = op - XTD_PSIGNB, t3 = z;

        emit(u, a64_cmlt0(sz, t2, rm));
        emit(u, a64_cmtst(sz, t3, rm, rm));
        emit(u, a64_v3(2, rd, rn, t2));
        emit(u, a64_vsub(sz, rd, rd, t2));
        emit(u, a64_v3(0, rd, rd, t3));
        break;
    }
    case XTD_PADDSB ... XTD_PSUBUSW: {
        int j = op - XTD_PADDSB;

        emit(u, a64_qaddsub(j & 2, j >= 4, j & 1, rd, rn, rm));
        break;
    }
    case XTD_PMADDUBSW:
        /*
         * RN's unsigned bytes times RM's signed ones, each product a word,
         * the even and odd products added with signed saturation: the odd
         * bytes by a word shift right (USHR, SSHR), the even by a shift
         * left and right; each product fits the word.  Z is a second free
         * register.  RM is read before RD is written.
         */
        emit(u, a64_vshift_i(1, 1, t2, rn, 8));
        emit(u, a64_vshift_i(2, 1, z, rm, 8));
        emit(u, a64_vmul(1, t2, t2, z));
        emit(u, a64_vshift_i(0, 1, z, rm, 8));
        emit(u, a64_vshift_i(2, 1, z, z, 8));
        emit(u, a64_vshift_i(0, 1, rd, rn, 8));
        emit(u, a64_vshift_i(1, 1, rd, rd, 8));
        emit(u, a64_vmul(1, rd, rd, z));
        emit(u, a64_sqadd(1, rd, rd, t2));
        break;
    case XTD_PAVGB: case XTD_PAVGW:
        emit(u, a64_urhadd(op - XTD_PAVGB, rd, rn, rm));
        break;
    case XTD_PSLLW_R ... XTD_PSRAD_R: {
        /*
         * By RM's low quadword, unsigned: a count of the element's width or
         * more gives 0 (PSRA: the sign).  USHL/SSHL by the count saturated
         * to 32 bits and clamped to the width (negated for a right shift),
         * in every element of T2; VT1 (free in a 128-bit form) holds it.
         * No NZCV: the guest's flags may be live across.  The upper lane
         * (RM < 0) is shifted by the same count, still in T2.
         */
        static const int8_t esz[] = { 1, 2, 3, 1, 2, 3, 1, 2 };
        int j = op - XTD_PSLLW_R, sz = esz[j];

        if (rm >= 0) {
            emit(u, a64_uqxtn_2s(XTD_VT1, rm));
            emit(u, a64_movi_4s(t2, 8 << sz));
            emit(u, a64_minmax(true, true, 2, XTD_VT1, XTD_VT1, t2));
            if (j >= 3) {
                emit(u, a64_neg_4s(XTD_VT1, XTD_VT1));
            }
            emit(u, a64_dup0(sz, t2, XTD_VT1));
        }
        emit(u, a64_vshl(j < 6, sz, rd, rn, t2));
        break;
    }
    case XTD_PMULHRSW:
        /* The word products, then (p + 2^14) >> 15 of each, truncated. */
        emit(u, a64_mull(false, true, 1, t2, rn, rm));
        emit(u, a64_mull(false, false, 1, rd, rn, rm));
        emit(u, a64_rshrn_h(false, rd, rd, 15));
        emit(u, a64_rshrn_h(true, rd, t2, 15));
        break;
    case XTD_PSADBW:
        /* Per quadword, the sum of its bytes' absolute differences. */
        emit(u, a64_uabd16b(rd, rn, rm));
        emit(u, a64_uaddlp(0, rd, rd));
        emit(u, a64_uaddlp(1, rd, rd));
        emit(u, a64_uaddlp(2, rd, rd));
        break;
    case XTD_PHADDW: case XTD_PHADDD:
        emit(u, a64_addp(op == XTD_PHADDW ? 1 : 2, rd, rn, rm));
        break;
    case XTD_PHSUBW ... XTD_PHSUBSW:
        /* The pairs' lower elements, and their upper ones. */
        emit(u, a64_uzp(false, op == XTD_PHSUBD ? 2 : 1, t2, rn, rm));
        emit(u, a64_uzp(true, op == XTD_PHSUBD ? 2 : 1, rd, rn, rm));
        emit(u, hpair_op(op, rd, t2, rd));
        break;
    case XTD_PHMINPOSUW:
        /* The least of {word, its index}, as dwords; Z holds the indices. */
        emit(u, a64_zip(false, 1, t2, z, rm));
        emit(u, a64_zip(true, 1, rd, z, rm));
        emit(u, a64_minmax(true, true, 2, rd, rd, t2));
        emit(u, a64_uminv_4s(rd, rd));
        emit(u, a64_rev32_8h(rd, rd));
        break;
    case XTD_PSLLV ... XTD_PSRAV:
        /*
         * Each element by RM's, unsigned; Z holds the element size in each
         * (VPSRAV's: one less).  Dwords: USHL/SSHL by the count clamped to
         * it, negated for a right shift.  Quadwords (VPSLLV, VPSRLV): USHL
         * by the count's low byte, or its negation's, zeroed where the count
         * is above 63.
         */
        if (in->ds.vex_w && op == XTD_PSRLV) {
            emit(u, a64_neg_2d(t2, rm));
            emit(u, a64_vshl(true, 3, t2, rn, t2));
            emit(u, a64_cmgt(true, 3, rd, rm, z));
            emit(u, a64_vbic(rd, t2, rd));
            break;
        }
        if (in->ds.vex_w) {
            emit(u, a64_cmgt(true, 3, t2, rm, z));
            emit(u, a64_vshl(true, 3, rd, rn, rm));
            emit(u, a64_vbic(rd, rd, t2));
            break;
        }
        emit(u, a64_minmax(true, true, 2, t2, rm, z));
        if (op != XTD_PSLLV) {
            emit(u, a64_neg_4s(t2, t2));
        }
        emit(u, a64_vshl(op != XTD_PSRAV, 2, rd, rn, t2));
        break;
    case XTD_PBLENDW ... XTD_BLENDPD:
        t2 = z;                 /* the immediate's elements as all-ones */
        /* fall through */
    case XTD_BLENDVPS ... XTD_PBLENDVB:
        /* t2 holds the mask's sign as all-ones elements (blend_mask). */
        if (rd == rm) {
            emit(u, a64_bit(true, rd, rn, t2));
        } else {
            if (rd != rn) {
                emit(u, a64_vmov(rd, rn));
            }
            emit(u, a64_bit(false, rd, rm, t2));
        }
        break;
    default:                                            /* PALIGNR */
        if (n >= 32) {
            emit(u, a64_movi16b(rd, 0));
        } else if (n >= 16) {
            emit(u, a64_ext(rd, rn, z, n - 16));
        } else if (n == 0) {
            emit(u, a64_vmov(rd, rm));
        } else {
            emit(u, a64_ext(rd, rm, rn, n));
        }
        break;
    }
}

/*
 * A free v-register of v18-v31 other than R and R2: a scratch for one
 * instruction.
 */
static int vtemp2(XtdUnit *u, int r, int r2)
{
    int t;

    for (t = XTD_VFIRST; t <= XTD_VLAST; t++) {
        if (t != r && t != r2 && !vreg_used(u, t, -1)) {
            vreserve(u, t);
            return t;
        }
    }
    if (u->yhold) {
        /* A held upper half or a cache given up (R and R2 are taken). */
        vreserve(u, r);
        vreserve(u, r2);
        t = vreg_alloc(u);
        vreserve(u, t);
        return t;
    }
    u->vfail = true;
    return XTD_VT1;
}

static int vtemp(XtdUnit *u, int r)
{
    return vtemp2(u, r, r);
}

/*
 * The mask of an immediate blend's LANE: the elements PBLENDW's 8 bits,
 * BLENDPS's (VPBLENDD's) 4 a lane or BLENDPD's 2 a lane select, all-ones.
 */
static void blend_imm(const XtdInsn *in, int lane, uint64_t *lo, uint64_t *hi)
{
    unsigned imm = in->d.immediate & 0xff;
    int sz = in->op == XTD_PBLENDW ? 1 : in->op == XTD_BLENDPS ? 2 : 3;
    int n = 16 >> sz;
    uint64_t q[2] = { 0, 0 };

    if (sz > 1) {
        imm >>= n * lane;
    }
    for (int j = 0; j < n; j++) {
        if (imm & (1u << j)) {
            int b = j << sz;

            q[b / 8] |= (sz == 3 ? ~0ull : ((1ull << (8 << sz)) - 1))
                        << (8 * (b % 8));
        }
    }
    *lo = q[0];
    *hi = q[1];
}

/*
 * d = a OP b, lane by lane (lane_op's); VEX: the three-operand form, whose
 * 128-bit form zeroes the upper half, else the legacy one (a is d).
 */
static bool avx_binop(XtdUnit *u, XtdInsn *in, bool vex)
{
    const X86DecodedOp *o = in->d.op;
    bool y = vex && in->ds.vex_l;
    bool aes = in->op >= XTD_AESENC && in->op <= XTD_AESDECLAST;
    bool blend = in->op >= XTD_BLENDVPS && in->op <= XTD_PBLENDVB;
    bool sign = in->op >= XTD_PSIGNB && in->op <= XTD_PSIGND;
    bool two = sign || in->op == XTD_PMADDUBSW;
    bool shiftv = in->op >= XTD_PSLLV && in->op <= XTD_PSRAV;
    /* Both lanes by the count in b's low quadword, b 128 bits. */
    bool shiftr = in->op >= XTD_PSLLW_R && in->op <= XTD_PSRAD_R;
    bool shufps = in->op == XTD_SHUF && !(in->ds.prefix & PREFIX_DATA);
    bool one = in->op >= XTD_PABSB && in->op <= XTD_AESIMC;
    unsigned i8 = in->d.immediate & 0xff;
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[2]);
    int k = -1, k1 = -1, t2 = -1, m = -1, key = -1, base, off, al, bl, r;
    static const int8_t bsz[] = { 2, 3, 0 };
    uint64_t lo, hi;

    if (d < 0 || (a < 0 && !one) || (b < 0 && !o[2].has_ea) ||
        o[2].ot != (y && !shiftr ? MO_256 : MO_128) ||
        ((aes || in->op == XTD_AESIMC) && !(cpuinfo & CPUINFO_AES)) ||
        (in->op == XTD_PCLMULQDQ && !(cpuinfo & CPUINFO_PMULL)) ||
        (in->op == XTD_PSRLV && in->ds.vex_w && dt_off("srlvq"))) {
        return NO(u);
    }
    if (!vex) {
        u->vstamp++;
        u->vfail = false;
    }
    if (in->op == XTD_PSHUFB) {
        k = vcache_lit(u, 0x8f8f8f8f8f8f8f8full, 0x8f8f8f8f8f8f8f8full);
    } else if (aes && u->aes_key[a] >= 0) {
        key = u->aes_key[a];
        u->aes_key[a] = -1;
        vconv(u, key, VF_X);
    } else if (aes || in->op == XTD_PALIGNR) {
        k = vcache_lit(u, 0, 0);
    } else if (in->op == XTD_PHMINPOSUW) {
        k = vcache_lit(u, 0x0003000200010000ull, 0x0007000600050004ull);
    } else if (shiftv) {
        lo = in->ds.vex_w ? 63
             : (in->op == XTD_PSRAV ? 31 : 32) * 0x100000001ull;
        k = vcache_lit(u, lo, lo);
    } else if (in->op >= XTD_PBLENDW && in->op <= XTD_BLENDPD) {
        blend_imm(in, 0, &lo, &hi);
        k = vcache_lit(u, lo, hi);
        if (y) {
            blend_imm(in, 1, &lo, &hi);
            k1 = vcache_lit(u, lo, hi);
        }
    } else if (shufps && i8 != 0x88 && i8 != 0xdd && i8 != 0x44 &&
               i8 != 0xee) {
        /* SHUFPS's TBL index: each dword's four bytes as the bits select. */
        uint8_t ix[16];

        for (int j = 0; j < 16; j++) {
            ix[j] = 4 * ((i8 >> (2 * (j / 4))) & 3) + (j & 3);
        }
        memcpy(&lo, ix, 8);
        memcpy(&hi, ix + 8, 8);
        k = vcache_lit(u, lo, hi);
    }
    if (blend) {
        m = vex ? (in->d.immediate & 0xff) >> 4 : 0;
        vconv(u, m, VF_X);
    }
    if (!one) {
        vconv(u, a, VF_X);
    }
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        yload(u, y && !shiftr, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    if (key >= 0) {
        k = u->vs.x[key].loc;   /* the round before left its key (aes_defer) */
    }
    if (vex && !y && in->op == XTD_PXOR && d == a && aes_defer(u, in, d, b)) {
        u->aes_key[d] = b;
        yzero(u, d);
        return !u->vfail;
    }
    al = one ? bl : u->vs.x[a].loc;
    r = vdest(u, d);
    if ((in->op >= XTD_PMULHW && in->op <= XTD_AESDECLAST) || two || blend ||
        shiftr || in->op == XTD_PMULHRSW || shiftv || (shufps && k >= 0) ||
        (in->op >= XTD_PHSUBW && in->op <= XTD_PHSUBSW) ||
        in->op == XTD_PHMINPOSUW) {
        t2 = vtemp(u, r);
        if (two) {
            k = vtemp(u, r);    /* PSIGN's, PMADDUBSW's second scratch */
            if (k == t2) {
                for (k = XTD_VFIRST; k <= XTD_VLAST; k++) {
                    if (k != r && k != t2 && !vreg_used(u, k, -1)) {
                        break;
                    }
                }
                if (k > XTD_VLAST) {
                    u->vfail = true;
                }
            }
        }
        if (u->vfail) {
            return NO(u);
        }
    }
    if (blend) {
        /* The mask's sign bits as all-ones elements, before d is written. */
        emit(u, a64_cmlt0(bsz[in->op - XTD_BLENDVPS], t2, u->vs.x[m].loc));
    }
    lane_op(u, in, r, al, bl, XTD_VT0, k, t2, 0);
    vwrite(u, d, r, VF_X);
    if (y) {
        int ah = one ? -1 : yr(u, a, XTD_VT0), dh;
        int bh = shiftr ? -1 : b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1;

        if (blend) {
            emit(u, a64_cmlt0(bsz[in->op - XTD_BLENDVPS], t2,
                              yr(u, m, t2)));
        }
        dh = yw(u, d, XTD_VT0);
        lane_op(u, in, dh, ah, bh, XTD_VT1, k1 >= 0 ? k1 : k, t2, 1);
        ydone(u, d, dh);
    } else if (vex) {
        yzero(u, d);
    }
    return !u->vfail;
}

/*
 * A lane of MPSADBW into ACC: each word the sum of the absolute differences
 * of four adjacent bytes of RN, from the lane's offset on, and RM's selected
 * dword.  IMM has the lane's three bits; T and T2 scratches.
 */
static void mpsad_lane(XtdUnit *u, int acc, int rn, int rm, unsigned imm,
                       int t, int t2)
{
    int off = imm & 4;

    for (int j = 0; j < 4; j++) {
        int n = rn;

        if (off + j) {
            emit(u, a64_ext(t, rn, rn, off + j));
            n = t;
        }
        emit(u, a64_dupv(0, t2, rm, (imm & 3) * 4 + j));
        emit(u, a64_uabdl(j > 0, acc, n, t2));
    }
}

static bool avx_mpsad(XtdUnit *u, XtdInsn *in, bool vex)
{
    const X86DecodedOp *o = in->d.op;
    bool y = vex && in->ds.vex_l;
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[2]);
    int base, off, bl, r, t, t2, acc;

    /* The three scratches are kept apart by the reservations of yhold. */
    if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea) || dt_off("mpsad") ||
        !u->yhold) {
        return NO(u);
    }
    if (!vex) {
        u->vstamp++;
        u->vfail = false;
    }
    vconv(u, a, VF_X);
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        yload(u, y, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    r = vdest(u, d);
    t = vtemp(u, r);
    t2 = vtemp(u, r);
    acc = vtemp(u, r);
    if (u->vfail) {
        return NO(u);
    }
    mpsad_lane(u, acc, u->vs.x[a].loc, bl, in->d.immediate, t, t2);
    if (y) {
        int ah = yr(u, a, XTD_VT0), bh = b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1;
        int dh;

        if (u->vfail) {
            return NO(u);
        }
        /* d's lower half only now: a and b may be d, for which yr asks. */
        emit(u, a64_vmov(r, acc));
        vwrite(u, d, r, VF_X);
        mpsad_lane(u, acc, ah, bh, in->d.immediate >> 3, t, t2);
        dh = yw(u, d, XTD_VT0);
        emit(u, a64_vmov(dh, acc));
        ydone(u, d, dh);
        return !u->vfail;
    }
    emit(u, a64_vmov(r, acc));
    vwrite(u, d, r, VF_X);
    if (vex) {
        yzero(u, d);
    }
    return !u->vfail;
}

/*
 * PMOVSX/PMOVZX: the source's low elements widened (UXTL/SXTL, chained for
 * a factor of 4 or 8); a 256-bit form's upper half from the next ones.
 */
static bool avx_pmovx(XtdUnit *u, XtdInsn *in, bool vex)
{
    static const int8_t sv[] = { 0, 0, 0, 1, 1, 2 };
    static const int8_t dv[] = { 1, 2, 3, 2, 3, 3 };
    const X86DecodedOp *o = in->d.op;
    bool y = vex && in->ds.vex_l;
    int k = in->op - XTD_PMOVSXBW, d = xreg(&o[0]), s = xreg(&o[2]);
    bool sg = k < 6;
    int steps, lg, base, off, c, r, dh = -1;

    k %= 6;
    steps = dv[k] - sv[k];
    lg = 4 - steps + y;         /* the source's bytes, log2 */
    if (d < 0 || (s < 0 && (!o[2].has_ea || o[2].ot != lg))) {
        return NO(u);
    }
    if (!vex) {
        u->vstamp++;
        u->vfail = false;
    }
    if (s >= 0) {
        vconv(u, s, VF_X);
        c = u->vs.x[s].loc;
    } else {
        if (!vaddress(u, in, lg, &base, &off)) {
            return NO(u);
        }
        record(u);
        emit(u, vldst(lg, true, XTD_VT0, base, off));
        c = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    for (int e = sv[k]; e < dv[k] - 1; e++) {
        emit(u, a64_xtl(sg, false, e, XTD_VT0, c));
        c = XTD_VT0;
    }
    if (y) {
        dh = yw(u, d, XTD_VT1);
        emit(u, a64_xtl(sg, true, dv[k] - 1, dh, c));
    }
    r = vdest(u, d);
    emit(u, a64_xtl(sg, false, dv[k] - 1, r, c));
    vwrite(u, d, r, VF_X);
    if (y) {
        ydone(u, d, dh);
    } else if (vex) {
        yzero(u, d);
    }
    return !u->vfail;
}

/*
 * PINSRB/PINSRW/PINSRD/PINSRQ: d = a with the element IMM selects from a
 * register or memory.
 */
static bool avx_pinsrw(XtdUnit *u, XtdInsn *in, bool vex)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]), a = xreg(&o[1]), g, r, base, off;
    int sz = in->op == XTD_PINSRB ? 0 : in->op == XTD_PINSRW ? 1
             : o[2].ot == MO_64 ? 3 : 2;
    bool ordered;

    if (d < 0 || a < 0 || (in->op == XTD_PINSR && o[2].ot < MO_32)) {
        return NO(u);
    }
    if (!vex) {
        u->vstamp++;
        u->vfail = false;
    }
    if (o[2].has_ea) {
        /* As the vector accesses are: unordered. */
        if (!address(u, in, &base, &off, &ordered)) {
            return NO(u);
        }
        record(u);
        emit(u, a64_ldur(sz, true, XTD_T1, base, off));
        g = XTD_T1;
    } else if (o[2].unit == X86_OP_INT) {
        g = xtd_gpr[o[2].n];
    } else {
        return NO(u);
    }
    vconv(u, a, VF_X);
    if (u->vfail) {
        return NO(u);
    }
    if (d == a) {
        r = vown(u, d);
    } else {
        r = vdest(u, d);
        emit(u, a64_vmov(r, u->vs.x[a].loc));
    }
    emit(u, a64_ins_g(sz, r, in->d.immediate & (15 >> sz), g));
    vwrite(u, d, r, VF_X);
    if (vex) {
        yzero(u, d);
    }
    return !u->vfail;
}

/*
 * One lane of d = f(s): the shifts by an immediate (a count past the
 * element size zeroes, or for PSRA gives the sign), PSLLDQ/PSRLDQ, and
 * PSHUFD/PSHUFLW/PSHUFHW by the TBL index K (Z: the zero constant).
 * VPERMILPD: K is the lane's two bits of the immediate.
 */
static void lane_un(XtdUnit *u, XtdInsn *in, int rd, int rn, int k, int z)
{
    static const int8_t esz[] = { 1, 2, 3, 1, 2, 1, 2, 3 };
    static const int8_t kind[] = { 1, 1, 1, 2, 2, 0, 0, 0 };
    unsigned n = in->d.immediate & 0xff;

    switch (in->op) {
    case XTD_PSRLW_I ... XTD_PSLLQ_I: {
        int j = in->op - XTD_PSRLW_I;
        unsigned es = 8u << esz[j];

        if (kind[j] != 2 && n >= es) {
            emit(u, a64_movi16b(rd, 0));
        } else {
            n = MIN(n, es);
            emit(u, a64_vshift_i(n ? kind[j] : 0, esz[j], rd, rn, n));
        }
        break;
    }
    case XTD_PSLLDQ: case XTD_PSRLDQ:
        if (n >= 16) {
            emit(u, a64_movi16b(rd, 0));
        } else if (n == 0) {
            emit(u, a64_vmov(rd, rn));
        } else if (in->op == XTD_PSLLDQ) {
            emit(u, a64_ext(rd, z, rn, 16 - n));
        } else {
            emit(u, a64_ext(rd, rn, z, n));
        }
        break;
    case XTD_PERMILPD:
        if (k == 0 || k == 3) {
            emit(u, a64_zip(k == 3, 3, rd, rn, rn));    /* one of them twice */
        } else {
            emit(u, k == 2 ? a64_vmov(rd, rn) : a64_ext(rd, rn, rn, 8));
        }
        break;
    default:
        emit(u, a64_tbl(rd, rn, k));
        break;
    }
}

static bool avx_unop(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l;
    int d = xreg(&o[0]), s = xreg(&o[1]), k = -1, z = -1;
    int base, off, sl, r;

    if (d < 0 || (s < 0 && !o[1].has_ea)) {
        return NO(u);
    }
    if (in->op == XTD_PSHUFD) {
        uint64_t lo, hi;

        pshufd_idx(in->d.immediate & 0xff, &lo, &hi);
        k = vcache_lit(u, lo, hi);
    } else if (in->op == XTD_PERMILPD) {
        k = in->d.immediate & 3;
    } else if (in->op == XTD_PSHUFLW || in->op == XTD_PSHUFHW) {
        uint64_t lo, hi;

        pshufw_idx(in->d.immediate & 0xff, in->op == XTD_PSHUFHW, &lo, &hi);
        k = vcache_lit(u, lo, hi);
    } else if (in->op == XTD_PSLLDQ || in->op == XTD_PSRLDQ) {
        z = vcache_lit(u, 0, 0);
    }
    if (s >= 0) {
        vconv(u, s, VF_X);
        sl = u->vs.x[s].loc;
    } else {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        yload(u, y, XTD_VT0, XTD_VT1, base, off);
        sl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    r = vdest(u, d);
    lane_un(u, in, r, sl, k, z);
    vwrite(u, d, r, VF_X);
    if (y) {
        int sh = s >= 0 ? yr(u, s, XTD_VT1) : XTD_VT1, dh = yw(u, d, XTD_VT0);

        if (in->op == XTD_PERMILPD) {
            k = (in->d.immediate >> 2) & 3;
        }
        lane_un(u, in, dh, sh, k, z);
        ydone(u, d, dh);
    } else {
        yzero(u, d);
    }
    return !u->vfail;
}

/* VMOVDQA/VMOVDQU/VMOVAPS/VMOVUPS: register, load or store. */
static bool avx_mov(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l;
    int d = xreg(&o[0]), s = xreg(&o[2]), base, off, r, l, dh = -1, sh;

    if (o[0].ot != (y ? MO_256 : MO_128) || o[2].ot != o[0].ot) {
        return NO(u);
    }
    if (d >= 0 && s >= 0) {
        vplain(u, s);
        if (d != s) {
            u->vs.x[d] = u->vs.x[s];
            u->xver[d]++;
            if (y) {
                ycopy(u, d, s, XTD_VT0);
            }
        }
        if (!y) {
            yzero(u, d);
        }
        return !u->vfail;
    }
    if (d >= 0) {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        /*
         * The low half last: into XMM D's own register, which a record of
         * the upper half's access has as it was.
         */
        if (y) {
            dh = yfresh(u, d, XTD_VT1);
            record(u);
            emit(u, a64_vldur(4, true, dh, base, off + 16));
        }
        r = vdest(u, d);
        record(u);
        emit(u, a64_vldur(4, true, r, base, off));
        vwrite(u, d, r, VF_X);
        if (y) {
            ydone(u, d, dh);
        } else {
            yzero(u, d);
        }
        return !u->vfail;
    }
    if (s < 0) {
        return NO(u);
    }
    vconv(u, s, VF_X);
    l = u->vs.x[s].loc;
    if (u->vfail || !vaddress(u, in, y ? -1 : 4, &base, &off)) {
        return NO(u);
    }
    if (!y) {
        record(u);
        emit(u, vldst(4, false, l, base, off));
        return true;
    }
    /* Both halves by one STP: one access, so a record's leaves none done. */
    sh = yr(u, s, XTD_VT0);
    if (off & 15) {
        emit(u, off < 0 ? a64_addsub_i(2, true, XTD_T1, base, -off, false)
                        : a64_addsub_i(0, true, XTD_T1, base, off, false));
        base = XTD_T1;
        off = 0;
    }
    record(u);
    emit(u, a64_stp_q(l, sh, base, off));
    return true;
}

/*
 * VPMOVMSKB, VMOVMSKPS and VMOVMSKPD r32, ymm: the low half's sign bits,
 * then the upper's, summed as one vector's.
 */
static bool avx_movmsk(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    int s = xreg(&o[2]), sz = msk_size(in), w, g, h;

    if (s < 0 || o[0].unit != X86_OP_INT || o[0].has_ea) {
        return NO(u);
    }
    /* PS's signs packed into halfwords, PD's into words. */
    w = sz == 2 ? vcache_lit(u, 0x0008000400020001ull, 0x0080004000200010ull)
                : msk_weights(u, sz ? 2 : 0);
    vconv(u, s, VF_X);
    if (u->vfail) {
        return NO(u);
    }
    g = xtd_gpr[o[0].n];
    h = yr(u, s, XTD_VT0);
    if (sz) {
        emit(u, a64_uzp(true, sz - 1, XTD_VT0, u->vs.x[s].loc, h));
        emit(u, a64_cmlt0(sz - 1, XTD_VT0, XTD_VT0));
        emit(u, a64_v3(0, XTD_VT0, XTD_VT0, w));
        emit(u, a64_addv(sz - 1, XTD_VT0, XTD_VT0));
    } else {
        emit(u, a64_cmlt0(0, XTD_VT1, h));
        emit(u, a64_cmlt0(0, XTD_VT0, u->vs.x[s].loc));
        emit(u, a64_v3(0, XTD_VT1, XTD_VT1, w));
        emit(u, a64_v3(0, XTD_VT0, XTD_VT0, w));
        emit(u, a64_addp(0, XTD_VT0, XTD_VT0, XTD_VT1));
        emit(u, a64_addp(0, XTD_VT0, XTD_VT0, XTD_VT0));
        emit(u, a64_addp(0, XTD_VT0, XTD_VT0, XTD_VT0));
    }
    emit(u, a64_fmov_gv(false, false, g, XTD_VT0));
    return !u->vfail;
}

/*
 * VPERM2X128's lane source SEL (0-3: a's low and upper halves, b's; bit 3:
 * zero) into T.  b's halves are in the registers MEM when B < 0.
 */
static void perm2_src(XtdUnit *u, int t, unsigned sel, int a, int b,
                      const int *mem)
{
    int n = sel & 2 ? b : a, l;

    if (sel & 8) {
        emit(u, a64_movi16b(t, 0));
    } else if (n >= 0 && (sel & 1)) {
        yget(u, t, n);
    } else {
        l = n < 0 ? mem[sel & 1] : u->vs.x[n].loc;
        if (l != t) {
            emit(u, a64_vmov(t, l));
        }
    }
}

/*
 * The AVX-only forms: VZEROUPPER and VZEROALL, the 128-bit lane moves,
 * broadcasts.
 */
static bool avx_only(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l;
    unsigned imm = in->d.immediate & 0xff;
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[2]);
    int base = 0, off = 0, r, l, k0, k1, dh;

    switch (in->op) {
    case XTD_VZEROUPPER:
        if (y && (u->c32 || dt_off("vzeroall"))) {
            return NO(u);
        }
        for (int n = 0; n < 16; n++) {
            if (y) {
                r = vdest(u, n);        /* VZEROALL */
                emit(u, a64_movi16b(r, 0));
                vwrite(u, n, r, VF_X);
            }
            yzero(u, n);
        }
        return !u->vfail;
    case XTD_VBROADCAST128:
        if (d < 0 || !o[2].has_ea || !vaddress(u, in, 4, &base, &off)) {
            return NO(u);
        }
        r = vdest(u, d);
        record(u);
        emit(u, vldst(4, true, r, base, off));
        vwrite(u, d, r, VF_X);
        dh = yw(u, d, r);
        if (dh != r) {
            emit(u, a64_vmov(dh, r));
        }
        ydone(u, d, dh);
        return !u->vfail;
    case XTD_VINSERT128:
        if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea)) {
            return NO(u);
        }
        vconv(u, a, VF_X);
        if (b >= 0) {
            vconv(u, b, VF_X);
            l = u->vs.x[b].loc;
        } else {
            if (!vaddress(u, in, 4, &base, &off)) {
                return NO(u);
            }
            record(u);
            emit(u, vldst(4, true, XTD_VT1, base, off));
            l = XTD_VT1;
        }
        if (u->vfail) {
            return NO(u);
        }
        if (imm & 1) {
            /* b into the upper half; the low half a's. */
            dh = yw(u, d, l);
            if (dh != l) {
                emit(u, a64_vmov(dh, l));
            }
            ydone(u, d, dh);
            if (d != a) {
                u->vs.x[d] = u->vs.x[a];
                u->xver[d]++;
            }
        } else {
            if (d != a) {
                ycopy(u, d, a, XTD_VT0);
            }
            if (b < 0) {
                r = vdest(u, d);
                emit(u, a64_vmov(r, l));
                vwrite(u, d, r, VF_X);
            } else if (d != b) {
                u->vs.x[d] = u->vs.x[b];
                u->xver[d]++;
            }
        }
        return !u->vfail;
    case XTD_VEXTRACT128:
        if (a < 0 || (d < 0 && !o[0].has_ea)) {
            return NO(u);
        }
        vconv(u, a, VF_X);
        if (u->vfail) {
            return NO(u);
        }
        if (d >= 0) {
            if (imm & 1) {
                r = vdest(u, d);
                yget(u, r, a);
                vwrite(u, d, r, VF_X);
            } else if (d != a) {
                u->vs.x[d] = u->vs.x[a];
                u->xver[d]++;
            }
            yzero(u, d);
            return !u->vfail;
        }
        l = u->vs.x[a].loc;
        if (imm & 1) {
            l = yr(u, a, XTD_VT0);
        }
        if (!vaddress(u, in, 4, &base, &off)) {
            return NO(u);
        }
        record(u);
        emit(u, vldst(4, false, l, base, off));
        return true;
    case XTD_VPERM2X128: {
        /* The upper result into VT1, then the low one; every read first. */
        int mem[2] = { XTD_VT0, XTD_VT1 };

        if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea) || !y) {
            return NO(u);
        }
        vconv(u, a, VF_X);
        if (b >= 0) {
            vconv(u, b, VF_X);
        } else {
            if (!yaddress(u, in, true, &base, &off)) {
                return NO(u);
            }
            /*
             * All of memory is read, for its faults, whatever is taken.
             * Its upper half goes to VT0 if only the low result takes it,
             * as making the upper one overwrites VT1.
             */
            if ((imm & 11) == 3 && ((imm >> 4) & 11) != 3) {
                mem[0] = XTD_VT1;
                mem[1] = XTD_VT0;
            }
            yload(u, true, mem[0], mem[1], base, off);
        }
        if (u->vfail) {
            return NO(u);
        }
        perm2_src(u, XTD_VT1, imm >> 4, a, b, mem);
        perm2_src(u, XTD_VT0, imm & 15, a, b, mem);
        r = vdest(u, d);
        emit(u, a64_vmov(r, XTD_VT0));
        vwrite(u, d, r, VF_X);
        dh = yw(u, d, XTD_VT1);
        if (dh != XTD_VT1) {
            emit(u, a64_vmov(dh, XTD_VT1));
        }
        ydone(u, d, dh);
        return !u->vfail;
    }
    case XTD_VPERMQ: {
        /* {VT0, VT1} = the source, by TBL of both: the upper half first. */
        uint8_t ix[2][16];
        uint64_t lo, hi;

        a = xreg(&o[1]);
        if (d < 0 || (a < 0 && !o[1].has_ea) || !y) {
            return NO(u);
        }
        for (int j = 0; j < 32; j++) {
            ix[j / 16][j % 16] = 8 * ((imm >> (2 * (j / 8))) & 3) + (j & 7);
        }
        memcpy(&lo, ix[0], 8);
        memcpy(&hi, ix[0] + 8, 8);
        k0 = vcache_lit(u, lo, hi);
        memcpy(&lo, ix[1], 8);
        memcpy(&hi, ix[1] + 8, 8);
        k1 = vcache_lit(u, lo, hi);
        if (a >= 0) {
            vconv(u, a, VF_X);
            if (u->vfail) {
                return NO(u);
            }
            emit(u, a64_vmov(XTD_VT0, u->vs.x[a].loc));
            yget(u, XTD_VT1, a);
        } else {
            if (!yaddress(u, in, true, &base, &off)) {
                return NO(u);
            }
            yload(u, true, XTD_VT0, XTD_VT1, base, off);
        }
        if (u->vfail) {
            return NO(u);
        }
        r = vdest(u, d);
        dh = yw(u, d, r);
        emit(u, a64_tbl2(dh, XTD_VT0, k1));
        ydone(u, d, dh);
        emit(u, a64_tbl2(r, XTD_VT0, k0));
        vwrite(u, d, r, VF_X);
        return !u->vfail;
    }
    case XTD_VPERMD: {
        /*
         * Dword i of the result is b's dword (a's dword i & 7): a TBL of
         * b's 32 bytes in {VT0, VT1}, each byte's index 4 * (a & 7) plus
         * its place in the dword, as AND 7, MUL by 0x04040404 (the index
         * in every byte), ORR 0x03020100.  Every read before the writes.
         */
        int k2, i0, i1, ah;

        if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea) || !y ||
            dt_off("vpermd")) {
            return NO(u);
        }
        k0 = vcache_lit(u, 0x0000000700000007ull, 0x0000000700000007ull);
        k1 = vcache_lit(u, 0x0404040404040404ull, 0x0404040404040404ull);
        k2 = vcache_lit(u, 0x0302010003020100ull, 0x0302010003020100ull);
        vconv(u, a, VF_X);
        if (b >= 0) {
            vconv(u, b, VF_X);
        } else if (!yaddress(u, in, true, &base, &off)) {
            return NO(u);
        }
        if (u->vfail) {
            return NO(u);
        }
        if (b >= 0) {
            emit(u, a64_vmov(XTD_VT0, u->vs.x[b].loc));
            yget(u, XTD_VT1, b);
        } else {
            yload(u, true, XTD_VT0, XTD_VT1, base, off);
        }
        i0 = vtemp(u, -1);
        i1 = vtemp2(u, i0, i0);
        if (u->vfail) {
            return NO(u);
        }
        ah = yr(u, a, i1);
        emit(u, a64_v3(0, i1, ah, k0));
        emit(u, a64_vmul(2, i1, i1, k1));
        emit(u, a64_v3(1, i1, i1, k2));
        emit(u, a64_v3(0, i0, u->vs.x[a].loc, k0));
        emit(u, a64_vmul(2, i0, i0, k1));
        emit(u, a64_v3(1, i0, i0, k2));
        r = vdest(u, d);
        dh = yw(u, d, i1);
        emit(u, a64_tbl2(dh, XTD_VT0, i1));
        ydone(u, d, dh);
        emit(u, a64_tbl2(r, XTD_VT0, i0));
        vwrite(u, d, r, VF_X);
        return !u->vfail;
    }
    case XTD_VPBROADCASTB ... XTD_VPBROADCASTQ: {
        int sz = in->op - XTD_VPBROADCASTB;

        if (d < 0 || (b < 0 && !o[2].has_ea)) {
            return NO(u);
        }
        if (b >= 0) {
            vconv(u, b, VF_X);
            l = u->vs.x[b].loc;
        } else {
            if (!vaddress(u, in, sz, &base, &off)) {
                return NO(u);
            }
            record(u);
            emit(u, vldst(sz, true, XTD_VT0, base, off));
            l = XTD_VT0;
        }
        if (u->vfail) {
            return NO(u);
        }
        r = vdest(u, d);
        emit(u, a64_dup0(sz, r, l));
        vwrite(u, d, r, VF_X);
        if (y) {
            dh = yw(u, d, r);
            if (dh != r) {
                emit(u, a64_vmov(dh, r));
            }
            ydone(u, d, dh);
        } else {
            yzero(u, d);
        }
        return !u->vfail;
    }
    default:
        return NO(u);
    }
}

/*
 * PTEST/VPTEST: ZF = (a & b) == 0, CF = (b & ~a) == 0, the others 0;
 * VTESTPS/VTESTPD the same of the elements' sign bits alone, each element
 * of a & b and b & ~a made all-ones or zero by its sign (CMLT).  Both
 * reduced to their largest dword (UMAXP twice; a 256-bit form's upper
 * halves ORed in first): T3's low word a & b's, its high b & ~a's.  In the
 * convention (C = !CF): ANDS of the low word for N, Z, C and V clear, then
 * C from the high word (RMIF).  PF and AF as a floating point compare's
 * (XTD_PF 1, PF clear; AF's source equal to it, AF clear).
 */
static bool avx_ptest(XtdUnit *u, XtdInsn *in, bool vex)
{
    const X86DecodedOp *o = in->d.op;
    bool y = vex && in->ds.vex_l;
    int a = xreg(&o[1]), b = xreg(&o[2]), base, off, bl, p, q, t;
    uint32_t lo, hi;

    if (a < 0 || (b < 0 && !o[2].has_ea) ||
        o[2].ot != (y ? MO_256 : MO_128) ||
        !a64_limm(0xffffffffull, true, &lo) ||
        !a64_limm(0xffffffff00000000ull, true, &hi)) {
        return NO(u);
    }
    if (!vex) {
        u->vstamp++;
        u->vfail = false;
    }
    vconv(u, a, VF_X);
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        yload(u, y, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    p = vtemp(u, -1);
    q = vtemp2(u, p, p);
    t = y ? vtemp2(u, p, q) : -1;
    if (u->vfail) {
        return NO(u);
    }
    emit(u, a64_v3(0, p, u->vs.x[a].loc, bl));
    emit(u, a64_vbic(q, bl, u->vs.x[a].loc));
    if (y) {
        int ah = yr(u, a, XTD_VT0);
        int bh = b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1;

        emit(u, a64_v3(0, t, ah, bh));
        emit(u, a64_v3(1, p, p, t));
        emit(u, a64_vbic(t, bh, ah));
        emit(u, a64_v3(1, q, q, t));
    }
    if (in->op == XTD_VTESTP) {
        int sz = in->d.b & 1 ? 3 : 2;

        emit(u, a64_cmlt0(sz, p, p));
        emit(u, a64_cmlt0(sz, q, q));
    }
    emit(u, a64_umaxp_4s(p, p, q));
    emit(u, a64_umaxp_4s(p, p, p));
    if (in->flive & F_PA) {
        emit(u, a64_movw(2, false, XTD_PF, 1, 0));
    }
    if (in->flive & F_A) {
        emit(u, a64_mov_r(false, XTD_AF, XTD_PF));
    }
    if (in->flive & F_NZCV) {
        emit(u, a64_fmov_gv(false, true, XTD_T3, p));
        emit(u, a64_logic_i(3, true, A64_ZR, XTD_T3, hi));
        emit(u, a64_csinc(false, XTD_T1, A64_ZR, A64_ZR, A64_EQ));
        emit(u, a64_logic_i(3, true, A64_ZR, XTD_T3, lo));
        emit(u, a64_rmif(XTD_T1, 63, 2));
    }
    u->c_normal = false;
    return !u->vfail;
}

/* The lanes of a compare's result V as a 64-bit mask in RD (V changed). */
static void lane_mask(XtdUnit *u, int sz, int rd, int v)
{
    emit(u, sz ? a64_xtn(0, v, v) : a64_shrn4(v, v));
    emit(u, a64_fmov_gv(false, true, rd, v));
}

/* RD = a mask of the first COUNT lanes (0 to all of them); T a scratch. */
static void lane_first(XtdUnit *u, int sz, int rd, int count, int t)
{
    /* Two shifts by half as much: one by 64 would do nothing. */
    emit(u, a64_lsl_i(false, t, count, 1 + sz));
    emit(u, a64_movw(0, true, rd, 0, 0));
    emit(u, a64_shiftv(0, true, rd, rd, t));
    emit(u, a64_shiftv(0, true, rd, rd, t));
    emit(u, a64_orn(true, rd, A64_ZR, rd));
}

/*
 * The valid elements of one of PCMPxSTRI's strings, their count in COUNT and
 * their mask in MASK (-1: not wanted): those before the first zero of V, or
 * for PCMPESTRI as many as the magnitude of guest register G says (all 64
 * bits of it with REX.W or VEX.W, which 32-bit code's VEX.W doesn't mean).
 */
static void string_length(XtdUnit *u, const XtdInsn *in, int sz, int v, int g,
                          int count, int mask, int t)
{
    int n = 16 >> sz;

    if (in->op == XTD_PCMPISTRI) {
        emit(u, a64_cmeq0(sz, XTD_VT1, v));
        lane_mask(u, sz, t, XTD_VT1);
        if (mask >= 0) {
            emit(u, a64_addsub_i(2, true, mask, t, 1, false));
            emit(u, a64_bic(true, mask, mask, t));
        }
        if (count >= 0) {
            emit(u, a64_dp1(0, true, count, t));
            emit(u, a64_dp1(4, true, count, count));
            emit(u, a64_lsr_i(true, count, count, 2 + sz));
        }
    } else {
        bool sf = in->ds.vex_w && !u->c32;
        int c = count >= 0 ? count : mask;

        emit(u, a64_addsub_i(3, sf, A64_ZR, xtd_gpr[g], 0, false));
        emit(u, a64_csneg(sf, c, xtd_gpr[g], xtd_gpr[g], A64_GE));
        emit(u, a64_movw(2, false, t, n, 0));
        emit(u, a64_addsub_r(3, sf, A64_ZR, c, t, A64_LSL, 0));
        emit(u, a64_csel(false, c, c, t, A64_LS));
        if (mask >= 0) {
            lane_first(u, sz, mask, c, t);
        }
    }
}

/*
 * PCMPESTRI/PCMPISTRI (VEX: the same): A the first operand, B the second,
 * R each element of B's result, as masks of 4 (bytes) or 8 bits (words) an
 * element.  The aggregations that look at A's elements one by one do so up
 * to its length, which hardly ever changes from one to the next, leaving by
 * a branch.  B is loaded before anything is written; all six flags are.
 */
static bool lower_pcmpstri(XtdUnit *u, XtdInsn *in)
{
    enum { LA = XTD_T0, LB = XTD_T1, R = XTD_T2, VB = XTD_T3,
           X = 6, Y = 7, Z = XTD_K };
    const X86DecodedOp *o = in->d.op;
    unsigned imm = in->d.immediate & 0x7f, pol = (imm >> 4) & 3;
    int sz = imm & 1, n = 16 >> sz, agg = (imm >> 2) & 3, ls = 2 + sz;
    int a = xreg(&o[1]), al, bl, r, k, t = XTD_VT1, nout = 0, out[16];
    int full = agg == 2 ? 63 : 4 - sz, bfull;
    bool masks = agg != 3 || pol == 3;

    if (a < 0 || dt_off("pcmpstr")) {
        return NO(u);
    }
    vconv(u, a, VF_X);
    bl = vsrc(u, in, 2, 4);
    if (bl < 0) {
        return NO(u);
    }
    al = u->vs.x[a].loc;
    r = vtemp(u, -1);
    k = vtemp2(u, r, r);
    if (u->vfail) {
        return NO(u);
    }
    u->a_valid = u->k_valid = u->l_valid = false;
    u->zx_reg = -1;

    /* LA: A's length, or for equal each its elements' mask. */
    string_length(u, in, sz, al, R_EAX, agg == 2 ? -1 : LA,
                  agg == 2 ? LA : -1, X);
    string_length(u, in, sz, bl, R_EDX, agg == 3 ? LB : -1,
                  masks ? VB : -1, X);
    bfull = agg == 3 ? 4 - sz : 63;

    switch (agg) {
    case 0:
        /* Equal any: B's elements equal to one of A's. */
        emit(u, a64_movi16b(r, 0));
        for (int i = 0; i < n; i++) {
            emit(u, a64_addsub_i(3, false, A64_ZR, LA, i, false));
            out[nout++] = u->nc;
            emit(u, a64_bcond(A64_EQ, 0));
            emit(u, a64_dupv(sz, t, al, i));
            emit(u, a64_cmeq(sz, t, t, bl));
            emit(u, a64_v3(1, r, r, t));
        }
        break;
    case 1:
        /* Ranges: B's elements between the two of one of A's pairs. */
        emit(u, a64_movi16b(r, 0));
        for (int i = 0; i < n; i += 2) {
            emit(u, a64_addsub_i(3, false, A64_ZR, LA, i + 2, false));
            out[nout++] = u->nc;
            emit(u, a64_bcond(A64_LO, 0));
            emit(u, a64_dupv(sz, k, al, i));
            emit(u, a64_dupv(sz, t, al, i + 1));
            emit(u, a64_cmge(!(imm & 2), sz, k, bl, k));
            emit(u, a64_cmge(!(imm & 2), sz, t, t, bl));
            emit(u, a64_v3(0, k, k, t));
            emit(u, a64_v3(1, r, r, k));
        }
        break;
    case 2:
        emit(u, a64_cmeq(sz, r, al, bl));
        break;
    case 3:
        /*
         * Equal ordered: where A, as far as the vector goes, begins in B.
         * B moved down by I elements, A's element I coming in at the top.
         */
        emit(u, a64_movi16b(r, 0xff));
        for (int i = 0; i < n; i++) {
            emit(u, a64_addsub_i(3, false, A64_ZR, LA, i, false));
            out[nout++] = u->nc;
            emit(u, a64_bcond(A64_EQ, 0));
            emit(u, a64_dupv(sz, k, al, i));
            if (i) {
                emit(u, a64_ext(t, bl, k, i << sz));
            }
            emit(u, a64_cmeq(sz, t, i ? t : bl, k));
            emit(u, a64_v3(0, r, r, t));
        }
        break;
    }
    for (int i = 0; i < nout && !u->overflow; i++) {
        u->code[out[i]] |= a64_bcond(0, (u->nc - out[i]) * 4) & 0x00ffffe0;
    }
    lane_mask(u, sz, R, r);

    switch (agg) {
    case 0: case 1:
        emit(u, a64_logic_r(0, true, R, R, VB));
        break;
    case 2:
        /* Both valid and equal, or neither valid. */
        emit(u, a64_logic_r(1, true, X, LA, VB));
        emit(u, a64_logic_r(0, true, R, R, LA));
        emit(u, a64_logic_r(0, true, R, R, VB));
        emit(u, a64_orn(true, R, R, X));
        break;
    case 3:
        /*
         * An element of A past B's end doesn't match unless it is past the
         * vector's too: with B not full and A not empty, the places up to
         * LB - LA only.
         */
        emit(u, a64_addsub_r(2, false, Z, LB, LA, A64_LSL, 0));
        emit(u, a64_addsub_i(0, false, Z, Z, 1, false));
        lane_first(u, sz, Y, Z, X);
        emit(u, a64_logic_r(0, true, Y, Y, R));
        emit(u, a64_addsub_r(3, false, A64_ZR, LB, LA, A64_LSL, 0));
        emit(u, a64_csel(true, Y, Y, A64_ZR, A64_HS));
        emit(u, a64_addsub_i(3, false, A64_ZR, LB, n, false));
        emit(u, a64_ccmp_i(false, LA, 0, 4, A64_NE));
        emit(u, a64_csel(true, R, R, Y, A64_EQ));
        break;
    }
    if (pol == 1) {
        emit(u, a64_orn(true, R, A64_ZR, R));
    } else if (pol == 3) {
        emit(u, a64_logic_r(2, true, R, R, VB));
    }

    /* ECX: the first (or last) element of the result, or N if none is. */
    if (imm & 0x40) {
        emit(u, a64_dp1(4, true, X, R));
        emit(u, a64_movw(2, false, Y, 63, 0));
        emit(u, a64_addsub_r(2, false, X, Y, X, A64_LSL, 0));
        emit(u, a64_lsr_i(false, X, X, ls));
        emit(u, a64_movw(2, false, Y, n, 0));
        emit(u, a64_addsub_i(3, true, A64_ZR, R, 0, false));
        emit(u, a64_csel(false, xtd_gpr[R_ECX], X, Y, A64_NE));
    } else {
        emit(u, a64_dp1(0, true, X, R));
        emit(u, a64_dp1(4, true, X, X));
        emit(u, a64_lsr_i(false, xtd_gpr[R_ECX], X, ls));
    }

    /* CF: a result; ZF, SF: B, A not full; OF: element 0; AF, PF: 0. */
    if (in->flive & F_PA) {
        emit(u, a64_movw(2, false, XTD_PF, 1, 0));
    }
    if (in->flive & F_A) {
        emit(u, a64_mov_r(false, XTD_AF, XTD_PF));
    }
    if (in->flive & F_C) {
        emit(u, a64_addsub_r(3, true, A64_ZR, A64_ZR, R, A64_LSL, 0));
    }
    if (in->flive & F_Z) {
        emit(u, a64_orn(true, X, A64_ZR, bfull == 63 ? VB : LB));
        emit(u, a64_rmif(X, bfull - 2, 4));
    }
    if (in->flive & F_S) {
        emit(u, a64_orn(true, X, A64_ZR, LA));
        emit(u, a64_rmif(X, (full - 3) & 63, 8));
    }
    if (in->flive & F_O) {
        emit(u, a64_rmif(R, 0, 1));
    }
    u->c_normal = false;
    return !u->vfail;
}

/*
 * VPDPBUSD/VPDPBUSDS: each dword of d plus the four products of a's
 * unsigned bytes and b's signed ones, as TCG's native form: USDOT into
 * zero, then added (VPDPBUSDS: with saturation; four products can't
 * overflow).
 */
static bool avx_vnni(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l, sat = in->op == XTD_PDPBUSDS;
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[2]);
    int base, off, bl, t, r, ah, bh, dold, dh;

    if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea) ||
        o[2].ot != (y ? MO_256 : MO_128) || !(cpuinfo & CPUINFO_I8MM)) {
        return NO(u);
    }
    vconv(u, d, VF_X);
    vconv(u, a, VF_X);
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        yload(u, y, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    r = vdest(u, d);
    t = vtemp(u, r);
    if (u->vfail) {
        return NO(u);
    }
    emit(u, a64_movi16b(t, 0));
    emit(u, a64_usdot(t, u->vs.x[a].loc, bl));
    emit(u, sat ? a64_sqadd(2, r, u->vs.x[d].loc, t)
                : a64_vadd(2, r, u->vs.x[d].loc, t));
    vwrite(u, d, r, VF_X);
    if (!y) {
        yzero(u, d);
        return !u->vfail;
    }
    ah = yr(u, a, XTD_VT0);
    bh = b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1;
    emit(u, a64_movi16b(t, 0));
    emit(u, a64_usdot(t, ah, bh));
    /* d's upper half: read already if d is a source. */
    dold = d == a ? ah : d == b ? bh : yr(u, d, XTD_VT0);
    dh = yw(u, d, XTD_VT0);
    emit(u, sat ? a64_sqadd(2, dh, dold, t) : a64_vadd(2, dh, dold, t));
    ydone(u, d, dh);
    return !u->vfail;
}

/*
 * The packed FMAs, as TCG's native form (gen_fma_native): A * B + C with
 * the operands as the scalar forms' (lower_fp), into a copy of C: FMLA for
 * VFMADD, FMLS for VFNMADD; VFMSUB and VFNMSUB with C negated (FNEG leaves
 * a NaN alone under FPCR.AH), VFMADDSUB with C's even elements negated,
 * VFMSUBADD with its odd ones.
 */
static void fma_lane(XtdUnit *u, int kind, bool w, int x, const int *v, int f,
                     int k)
{
    static const int8_t fa[] = { 1, 1, 0 }, fb[] = { 2, 0, 2 };
    static const int8_t fc[] = { 0, 2, 1 };
    int c = v[fc[f]];

    if (kind >= 2) {
        emit(u, a64_vfneg(w, x, c));
        if (kind >= 4) {
            emit(u, a64_bit(kind == 4, x, c, k));
        }
    } else if (x != c) {
        emit(u, a64_vmov(x, c));
    }
    emit(u, a64_vfmla(kind == 1 || kind == 3, w, x, v[fa[f]], v[fb[f]]));
}

static bool avx_fma(XtdUnit *u, XtdInsn *in)
{
    static const int8_t fa[] = { 1, 1, 0 }, fb[] = { 2, 0, 2 };
    static const int8_t fc[] = { 0, 2, 1 };
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l, w = in->ds.vex_w;
    int k = in->op - XTD_FMA_FIRST, f = k % 3;
    bool alt = k / 3 >= 4;
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[2]);
    int v[3], base, off, r, t, t2 = -1, m = -1, x;

    if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea) ||
        o[2].ot != (y ? MO_256 : MO_128)) {
        return NO(u);
    }
    if (alt) {
        m = even_mask(u, w);
    }
    vconv(u, d, VF_X);
    vconv(u, a, VF_X);
    if (b >= 0) {
        vconv(u, b, VF_X);
        v[2] = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        yload(u, y, XTD_VT0, XTD_VT1, base, off);
        v[2] = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    v[0] = u->vs.x[d].loc;
    v[1] = u->vs.x[a].loc;
    r = vdest(u, d);
    t = vtemp(u, r);
    if (alt && y) {
        t2 = vtemp2(u, r, t);
    }
    if (u->vfail) {
        return NO(u);
    }
    /* Into d's place, unless it holds a factor (or ALT's C): then T. */
    x = r == v[fa[f]] || r == v[fb[f]] || (alt && r == v[fc[f]]) ? t : r;
    fma_lane(u, k / 3, w, x, v, f, m);
    if (x != r) {
        emit(u, a64_vmov(r, x));
    }
    vwrite(u, d, r, VF_X);
    if (!y) {
        yzero(u, d);
        return !u->vfail;
    }
    /*
     * The upper halves (not holding them: d's in T, a's in VT0, b's in
     * VT1), into d's new one unless that's a factor's register (or ALT's
     * C's): then VT0.
     */
    v[0] = yr(u, d, t);
    v[1] = yr(u, a, XTD_VT0);
    v[2] = b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1;
    r = yw(u, d, alt ? t2 : v[fc[f]]);
    x = r == v[fa[f]] || r == v[fb[f]] || (alt && r == v[fc[f]]) ? XTD_VT0
                                                                 : r;
    fma_lane(u, k / 3, w, x, v, f, m);
    if (x != r) {
        emit(u, a64_vmov(r, x));
    }
    ydone(u, d, r);
    return !u->vfail;
}

/* The 256-bit HADDPS/PD, HSUBPS/PD and ADDSUBPS/PD, by altsub_lane. */
static bool avx_altsub(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[2]);
    int base, off, al, bl, ah, bh, dh, r, t, t2, k = -1;

    if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea) || o[2].ot != MO_256) {
        return NO(u);
    }
    if (in->op == XTD_ADDSUBP) {
        k = even_mask(u, in->ds.prefix & PREFIX_DATA);
    }
    vconv(u, a, VF_X);
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, true, &base, &off)) {
            return NO(u);
        }
        yload(u, true, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    al = u->vs.x[a].loc;
    r = vdest(u, d);
    t = vtemp(u, r);
    t2 = vtemp2(u, r, t);
    if (u->vfail) {
        return NO(u);
    }
    altsub_lane(u, in, r, al, bl, t, t2, k);
    vwrite(u, d, r, VF_X);
    ah = yr(u, a, XTD_VT0);
    bh = b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1;
    dh = yw(u, d, XTD_VT0);
    altsub_lane(u, in, dh, ah, bh, t, t2, k);
    ydone(u, d, dh);
    return !u->vfail;
}

/*
 * One lane of a packed floating point operation as lower_fp's: FADD to
 * FMAX and FCMP (RD = RN OP RM), FSQRT, CVTDQ2PS, CVT(T)PS2DQ and ROUND
 * (RD = f(RM)); T and T2 scratches, C1 and C2 constants (CVT(T)PS2DQ's
 * without FEAT_FRINTTS; C1 FCMP's NaN bound; RCP's and RSQRT's rcp_lits
 * without FEAT_RPRES, else -1).
 */
static void fp_lane(XtdUnit *u, const XtdInsn *in, int rd, int rn, int rm,
                    int t, int t2, int c1, int c2)
{
    static const int8_t vop[] = { 0, 1, 2, 3, 5, 4 };
    bool dbl = in->ds.prefix & PREFIX_DATA;

    switch (in->op) {
    case XTD_FADD ... XTD_FMAX:
        emit(u, a64_vfp3(vop[in->op - XTD_FADD], dbl, rd, rn, rm));
        break;
    case XTD_FSQRT:
        emit(u, a64_vfsqrt(dbl, rd, rm));
        break;
    case XTD_CVTDQ2PS:
        emit(u, a64_vscvtf(false, rd, rm));
        break;
    case XTD_RSQRT: case XTD_RCP:
        if (c1 >= 0) {
            rcp_step(u, in->op == XTD_RCP, t, t2, rm, c1, c2);
        }
        emit(u, a64_frsqrte(in->op == XTD_RCP, true, rd, rm));
        if (c1 >= 0) {
            emit(u, a64_vfp3(2, false, rd, rd, t));
        }
        break;
    case XTD_ROUND:
        round_op(u, in, true, in->d.b & 1, rd, rm, t);
        break;
    case XTD_FCMP: {
        /* As lower_fp's; the NaN test first, as RD may be RN or RM. */
        int k = in->d.immediate & 31, c = k & 3, es = dbl ? 3 : 2;

        if (k >= 8) {
            fcmp_op(u, k, false, dbl, rd, rn, rm, t, t2, c1);
            break;
        }
        if (c == 3) {
            emit(u, a64_vshift_i(0, es, t, rn, 1));
            emit(u, a64_cmgt(true, es, t, t, c1));
            emit(u, a64_vshift_i(0, es, t2, rm, 1));
            emit(u, a64_cmgt(true, es, t2, t2, c1));
            emit(u, a64_v3(1, t, t, t2));
        }
        emit(u, c == 0 || c == 3 ? a64_fcm(0, false, dbl, rd, rn, rm)
                                 : a64_fcm(c == 1 ? 2 : 1, false, dbl, rd,
                                           rm, rn));
        if (c == 3) {
            emit(u, k == 3 ? a64_vbic(rd, t, rd) : a64_vorn(rd, rd, t));
        } else if (k >= 4) {
            emit(u, a64_vnot(rd, rd));
        }
        break;
    }
    default:
        if ((cpuinfo & CPUINFO_FRINTTS) && !dt_off("frint32")) {
            emit(u, a64_vfrint32(in->op == XTD_CVTPS2DQ, false, rd, rm));
            emit(u, a64_vfcvtzs(false, rd, rd));
            break;
        }
        emit(u, a64_vshift_i(0, 2, t, rm, 1));
        emit(u, a64_cmgt(true, 2, t, t, c1));
        emit(u, a64_vshift_i(0, 2, t, t, 31));
        if (in->op == XTD_CVTPS2DQ) {
            emit(u, a64_vfrintx(false, rd, rm));
            emit(u, a64_vfcvtzs(false, rd, rd));
        } else {
            emit(u, a64_vfcvtzs(false, rd, rm));
        }
        emit(u, a64_cmeq(2, t2, rd, c2));
        emit(u, a64_v3(2, rd, rd, t2));
        emit(u, a64_v3(1, rd, rd, t));
        break;
    }
}

/*
 * The 256-bit packed floating point operations: a lane at a time as the
 * 128-bit ones (fp_lane); VCVTPS2PD widens b's low half into d and its
 * upper half into d's upper half.  Under the guest's FP mode, each lane's
 * host operations raise its MXCSR flags.
 */
static bool avx_fp(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool fcmp = in->op == XTD_FCMP, dbl = in->ds.prefix & PREFIX_DATA;
    bool two = (in->op >= XTD_FADD && in->op <= XTD_FMAX) || fcmp;
    bool cvt = in->op == XTD_CVTTPS2DQ || in->op == XTD_CVTPS2DQ;
    bool step = (in->op == XTD_RCP || in->op == XTD_RSQRT) &&
                !(cpuinfo & CPUINFO_RPRES);
    int pred = in->d.immediate & 31;
    bool nan = fcmp && (pred < 8 ? (pred & 3) == 3 : fcmp_nan(pred));
    bool wide = in->op == XTD_CVTPS2PD;
    int k = in->op == XTD_ROUND ? 1 : 2;        /* the (second) source */
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[k]);
    int c1 = -1, c2 = -1, t = -1, t2 = -1, al = -1, base, off, bl, r;

    if (d < 0 || (two && a < 0) || (b < 0 && !o[k].has_ea) ||
        o[k].ot != (wide ? MO_128 : MO_256) ||
        (fcmp && pred >= 8 && dt_off("fcmpx"))) {
        return NO(u);
    }
    if (cvt && (cpuinfo & CPUINFO_FRINTTS) && !dt_off("frint32")) {
        cvt = false;            /* no constants or scratches */
    } else if (cvt) {
        c1 = vcache_lit(u, 0xff000000ff000000ull, 0xff000000ff000000ull);
        c2 = vcache_lit(u, 0x7fffffff7fffffffull, 0x7fffffff7fffffffull);
    } else if (nan) {
        c1 = dbl ? vcache_lit(u, 0xffe0000000000000ull, 0xffe0000000000000ull)
                 : vcache_lit(u, 0xff000000ff000000ull, 0xff000000ff000000ull);
    } else if (step) {
        rcp_lits(u, in->op == XTD_RCP, &c1, &c2);
    }
    if (two) {
        vconv(u, a, VF_X);
    }
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, !wide, &base, &off)) {
            return NO(u);
        }
        yload(u, !wide, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    if (wide) {
        int dh = yw(u, d, XTD_VT1);

        emit(u, a64_fcvtl(true, dh, bl));
        r = vdest(u, d);
        emit(u, a64_fcvtl(false, r, bl));
        vwrite(u, d, r, VF_X);
        ydone(u, d, dh);
        return !u->vfail;
    }
    if (two) {
        al = u->vs.x[a].loc;
    }
    r = vdest(u, d);
    if (cvt || (fcmp && (nan || pred >= 8)) || in->op == XTD_ROUND || step) {
        t = vtemp(u, r);
        t2 = vtemp2(u, r, t);
        if (u->vfail) {
            return NO(u);
        }
    }
    fp_lane(u, in, r, al, bl, t, t2, c1, c2);
    vwrite(u, d, r, VF_X);
    {
        int ah = two ? yr(u, a, XTD_VT0) : XTD_VT0;
        int bh = b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1, dh = yw(u, d, XTD_VT0);

        fp_lane(u, in, dh, ah, bh, t, t2, c1, c2);
        ydone(u, d, dh);
    }
    return !u->vfail;
}

/*
 * VEX.256's conversions between int32 or single and double (each lane as
 * lower_fp's): VCVTDQ2PD widens b's low half into d and its upper half into
 * d's upper half; VCVTTPD2DQ, VCVTPD2DQ and VCVTPD2PS narrow b's halves
 * into d's 128 bits, the upper half zeroed.
 */
static bool avx_cvtpd(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool wide = in->op == XTD_CVTDQ2PD, ps = in->op == XTD_CVTPD2PS;
    int d = xreg(&o[0]), b = xreg(&o[2]), base, off, bl, bh = XTD_VT1, r, t;

    if (d < 0 || (b < 0 && !o[2].has_ea) ||
        o[2].ot != (wide ? MO_128 : MO_256) || dt_off("ycvtpd") ||
        (!wide && !ps && !(cpuinfo & CPUINFO_FRINTTS))) {
        return NO(u);
    }
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, !wide, &base, &off)) {
            return NO(u);
        }
        yload(u, !wide, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    if (wide) {
        int dh = yw(u, d, XTD_VT1);

        emit(u, a64_xtl(true, true, 2, dh, bl));
        emit(u, a64_vscvtf(true, dh, dh));
        r = vdest(u, d);
        emit(u, a64_xtl(true, false, 2, r, bl));
        emit(u, a64_vscvtf(true, r, r));
        vwrite(u, d, r, VF_X);
        ydone(u, d, dh);
        return !u->vfail;
    }
    if (b >= 0) {
        bh = yr(u, b, XTD_VT1);
    }
    r = vdest(u, d);
    if (ps) {
        emit(u, a64_fcvtn(r, bl));
        emit(u, a64_fcvtn2(r, bh));
    } else {
        bool x = in->op == XTD_CVTPD2DQ;

        t = XTD_VT1;
        emit(u, a64_vfrint32(x, true, r, bl));
        emit(u, a64_vfcvtzs(true, r, r));
        emit(u, a64_vfrint32(x, true, t, bh));
        emit(u, a64_vfcvtzs(true, t, t));
        emit(u, a64_uzp(false, 2, r, r, t));
    }
    vwrite(u, d, r, VF_X);
    yzero(u, d);
    return !u->vfail;
}

/*
 * VCVTPH2PS and VCVTPS2PH, of 128 and 256 bits, as TCG's native forms: a
 * half denormal is neither flushed nor reported, as x86 ignores DAZ and FTZ
 * for it.  A rounding mode in VCVTPS2PH's immediate that isn't MXCSR's,
 * which the host's is, leaves for TCG to run the instruction (XTD_RIP_TCG).
 */
static bool avx_f16c(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l, st = in->op == XTD_CVTPS2PH && o[0].has_ea;
    int k = in->op == XTD_CVTPS2PH ? 1 : 2, ms = y ? 4 : 3, imm, l, r, dh;
    int d = xreg(&o[0]), a = xreg(&o[k]), base, off;

    if ((d < 0 && !st) || (a < 0 && (k == 1 || !o[k].has_ea))) {
        return NO(u);
    }
    if (k == 2) {
        l = vsrc(u, in, 2, ms);
        if (l < 0 || u->vfail) {
            return NO(u);
        }
        if (y) {
            dh = yw(u, d, XTD_VT1);
            emit(u, a64_fcvtl_h(true, dh, l));
        }
        r = vdest(u, d);
        emit(u, a64_fcvtl_h(false, r, l));
        vwrite(u, d, r, VF_X);
        if (y) {
            ydone(u, d, dh);
        } else {
            yzero(u, d);
        }
        return !u->vfail;
    }

    if (ph_leaves(in)) {
        imm = in->d.immediate & 3;
        emit(u, a64_ldst_u(2, true, XTD_T1, XTD_ENV,
                           offsetof(CPUX86State, mxcsr)));
        emit(u, a64_bitfield(2, false, XTD_T1, XTD_T1, 13, 14));
        if (imm) {
            emit(u, a64_addsub_i(2, false, XTD_T1, XTD_T1, imm, false));
        }
        self_exit(u, in, 1, a64_cb(true, false, XTD_T1, 0));
    }
    vconv(u, a, VF_X);
    if (u->vfail) {
        return NO(u);
    }
    l = u->vs.x[a].loc;
    dh = y ? yr(u, a, XTD_VT1) : -1;
    if (st && !vaddress(u, in, ms, &base, &off)) {
        return NO(u);
    }
    r = st ? XTD_VT0 : vdest(u, d);
    emit(u, a64_fcvtn_h(false, r, l));
    if (y) {
        emit(u, a64_fcvtn_h(true, r, dh));
    }
    if (st) {
        record(u);
        emit(u, vldst(ms, false, r, base, off));
        return !u->vfail;
    }
    vwrite(u, d, r, VF_X);
    yzero(u, d);
    return !u->vfail;
}

/*
 * The gathers (VPGATHERDD/DQ/QD/QQ, VGATHERDPS/DPD/QPS/QPD) when every
 * mask element's sign bit is set, as after VPCMPEQD of the mask with
 * itself; any other mask leaves for TCG to run the instruction
 * (XTD_RIP_TCG), as TCG's own fast path leaves it to the helper.  All or
 * nothing: each element is loaded into a scratch under its own record
 * before anything is written, so that a fault leaves with the instruction
 * undone, and TCG runs it from the start, giving x86's partial state and
 * the fault at the lowest faulting element (XTD_REC_REPLAY: the engine
 * has TCG raise it).  Then the destination is the
 * scratch and the mask zero; a destination or mask narrower than 256 bits
 * has its upper half zeroed.  The elements are plain loads, as the
 * helper's are.
 */
static bool avx_gather(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    const AddressParts *m = &in->d.mem;
    bool y = in->ds.vex_l, qidx = in->op == XTD_VPGATHERQ;
    int esz = in->ds.vex_w ? 3 : 2, isz = qidx ? 3 : 2;
    int n = (y ? 32 : 16) >> MAX(esz, isz);
    int per = 16 >> esz, iper = 16 >> isz, bytes = n << esz;
    int d = xreg(&o[0]), k = xreg(&o[1]), x = m->index;
    int b, src, lo, hi = -1, ih = -1, r;
    target_long disp = m->disp;

    if (d < 0 || k < 0 || x < 0 || d == k || d == x || k == x ||
        !o[2].has_ea || in->ds.aflag != MO_64 || in->ds.override >= 0 ||
        m->base == -2) {
        return NO(u);
    }
    vconv(u, k, VF_X);
    vconv(u, x, VF_X);
    if (u->vfail) {
        return NO(u);
    }

    /* Each mask element's sign: any clear, TCG runs the instruction. */
    src = u->vs.x[k].loc;
    if (bytes == 32) {
        emit(u, a64_v3(0, XTD_VT0, src, yr(u, k, XTD_VT0)));
        src = XTD_VT0;
    }
    emit(u, a64_cmge0(esz, XTD_VT0, src));
    if (bytes > 8) {
        emit(u, a64_umaxp_4s(XTD_VT0, XTD_VT0, XTD_VT0));
    }
    emit(u, a64_fmov_gv(false, true, XTD_T1, XTD_VT0));
    self_exit(u, in, 1, a64_cb(true, true, XTD_T1, 0));

    /* The base plus the displacement. */
    u->a_valid = false;
    if (m->base >= 0 && disp == 0) {
        b = xtd_gpr[m->base];
    } else {
        b = XTD_T0;
        if (m->base < 0) {
            movi(u, XTD_T0, disp);
        } else if (disp > 0 && disp < 4096) {
            emit(u, a64_addsub_i(0, true, XTD_T0, xtd_gpr[m->base], disp,
                                 false));
        } else if (disp < 0 && -disp < 4096) {
            emit(u, a64_addsub_i(2, true, XTD_T0, xtd_gpr[m->base], -disp,
                                 false));
        } else {
            movi(u, XTD_T0, disp);
            emit(u, a64_addsub_r(0, true, XTD_T0, XTD_T0, xtd_gpr[m->base],
                                 A64_LSL, 0));
        }
    }

    lo = vtemp(u, -1);
    if (bytes > 16) {
        hi = yfresh(u, d, XTD_VT1);
    }
    if (n > iper) {
        ih = yr(u, x, XTD_VT0);
    }
    if (u->vfail) {
        return NO(u);
    }
    for (int i = 0; i < n; i++) {
        int v = i < iper ? u->vs.x[x].loc : ih, j = i % iper;
        int rt = i < per ? lo : hi, l = i % per;

        if (isz == 2) {
            emit(u, a64_umov_s(XTD_T1, v, j));
            emit(u, a64_add_sxtw(XTD_T2, b, XTD_T1, m->scale));
        } else {
            emit(u, a64_umov_d(XTD_T1, v, j));
            emit(u, a64_addsub_r(0, true, XTD_T2, b, XTD_T1, A64_LSL,
                                 m->scale));
        }
        record_replay(u);
        /* An element 0 by LDR, which zeroes the rest of the register. */
        emit(u, l ? a64_ld1_lane(esz, rt, l, XTD_T2)
                  : a64_vldst_u(esz, true, rt, XTD_T2, 0));
    }

    vwrite(u, d, lo, VF_X);
    if (hi >= 0) {
        ydone(u, d, hi);
    } else {
        yzero(u, d);
    }
    r = vdest(u, k);
    emit(u, a64_movi16b(r, 0));
    vwrite(u, k, r, VF_X);
    yzero(u, k);
    return !u->vfail;
}

/* VMOVSLDUP, VMOVSHDUP and VMOVDDUP ymm, ymm/m256: each lane as dup_lane. */
static bool avx_dup(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    int d = xreg(&o[0]), s = xreg(&o[2]), base, off, sl, sh = XTD_VT1, r;
    int dh;

    if (d < 0) {
        return NO(u);
    }
    if (s >= 0) {
        vconv(u, s, VF_X);
        sl = u->vs.x[s].loc;
    } else {
        if (!o[2].has_ea || !yaddress(u, in, true, &base, &off)) {
            return NO(u);
        }
        yload(u, true, XTD_VT0, XTD_VT1, base, off);
        sl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    r = vdest(u, d);
    dup_lane(u, in, r, sl);
    vwrite(u, d, r, VF_X);
    if (s >= 0) {
        sh = yr(u, s, XTD_VT1);
    }
    dh = yw(u, d, XTD_VT0);
    dup_lane(u, in, dh, sh);
    ydone(u, d, dh);
    return !u->vfail;
}

/* A record for a masked move's element I, reached only with its mask set. */
static void rec_elem(XtdUnit *u, int i)
{
    record(u);
    if (!u->overflow) {
        u->rec_elem[u->records - 1] = i;
    }
}

/*
 * VPMASKMOVD/Q and VMASKMOVPS/PD, loads and stores: only the elements
 * whose mask element's sign bit is set are accessed, so that the others
 * can't fault (the vector may reach into an unmapped page), as the
 * helper's.  The mask's sign bits are gathered into T2 (as VMOVMSKPS/PD's)
 * and each element tested (TBZ) around its access, in ascending order,
 * each access under its own record.  A load's elements go into a scratch,
 * zero where not loaded, which becomes the destination after the last:
 * a fault leaves the destination unchanged.  A store's are stored one by
 * one, as the helper's: a fault leaves the elements before it stored,
 * which x86 allows.  The accesses are plain, as the helper's are.
 */
static bool avx_maskmov(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l, st = in->op == XTD_MASKMOV_ST;
    int esz = (in->d.b & 0xfd) == 0x8c ? (in->ds.vex_w ? 3 : 2)
                                       : (in->d.b & 1 ? 3 : 2);
    int n = (y ? 32 : 16) >> esz, per = 16 >> esz;
    int d = xreg(&o[0]), v = xreg(&o[st ? 1 : 2]), k = xreg(&o[st ? 2 : 1]);
    int w, base, off, lo, hi = -1, vl = -1, vh = -1;

    if (k < 0 || (st ? v < 0 : d < 0) || !o[st ? 0 : 2].has_ea) {
        return NO(u);
    }
    w = msk_weights(u, esz);
    vconv(u, k, VF_X);
    if (st) {
        vconv(u, v, VF_X);
    }
    if (u->vfail) {
        return NO(u);
    }

    /* The mask's sign bits, element I's bit I. */
    msk_bits(u, esz, u->vs.x[k].loc, w, XTD_T2);
    if (y) {
        msk_bits(u, esz, yr(u, k, XTD_VT0), w, XTD_T1);
        emit(u, a64_logic_rs(1, false, XTD_T2, XTD_T2, XTD_T1, A64_LSL,
                             per));
    }

    /* Each element's offset in reach of an imm9. */
    if (!vaddress(u, in, -1, &base, &off)) {
        return NO(u);
    }
    if (off + ((n - 1) << esz) > 255) {
        emit(u, a64_addsub_i(0, true, XTD_T3, base, off, false));
        base = XTD_T3;
        off = 0;
    }

    if (st) {
        vl = u->vs.x[v].loc;
        if (y) {
            vh = yr(u, v, XTD_VT1);
        }
    } else {
        lo = vtemp(u, -1);
        emit(u, a64_movi16b(lo, 0));
        if (y) {
            hi = yfresh(u, d, XTD_VT1);
            emit(u, a64_movi16b(hi, 0));
        }
    }
    if (u->vfail) {
        return NO(u);
    }
    for (int i = 0; i < n; i++) {
        int l = i % per, at = off + (i << esz), skip = u->nc;

        emit(u, a64_tb(false, XTD_T2, i, 0));
        if (st) {
            int r = i < per ? vl : vh;

            if (l) {
                emit(u, esz == 3 ? a64_umov_d(XTD_T1, r, l)
                                 : a64_umov_s(XTD_T1, r, l));
                rec_elem(u, i);
                emit(u, a64_ldur(esz, false, XTD_T1, base, at));
            } else {
                rec_elem(u, i);
                emit(u, a64_vldur(esz, false, r, base, at));
            }
        } else {
            rec_elem(u, i);
            emit(u, a64_ldur(esz, true, XTD_T1, base, at));
            emit(u, a64_ins_g(esz, i < per ? lo : hi, l, XTD_T1));
        }
        u->code[skip] = a64_tb(false, XTD_T2, i, 4 * (u->nc - skip));
    }
    if (!st) {
        vwrite(u, d, lo, VF_X);
        if (y) {
            ydone(u, d, hi);
        } else {
            yzero(u, d);
        }
    }
    return !u->vfail;
}

/*
 * VPERMILPS by a register's controls, a lane of RD from RN's by RM's: each
 * element's TBL bytes 4 * (control & 3) + 0, 1, 2, 3, as the product of the
 * control's two bits and 0x04040404 plus 0x03020100 (K3, KM, KB); T2 a
 * scratch.
 */
static void permil_lane(XtdUnit *u, int rd, int rn, int rm, int t2, int k3,
                        int km, int kb)
{
    emit(u, a64_v3(0, t2, rm, k3));
    emit(u, a64_vmul(2, t2, t2, km));
    emit(u, a64_v3(1, t2, t2, kb));
    emit(u, a64_tbl(rd, rn, t2));
}

/* VPERMILPS by a register's controls, 128 or 256 bits (lane by lane). */
static bool avx_permilps(XtdUnit *u, XtdInsn *in)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l;
    int d = xreg(&o[0]), a = xreg(&o[1]), b = xreg(&o[2]);
    int k3, km, kb, base, off, bl, r, t2;

    if (d < 0 || a < 0 || (b < 0 && !o[2].has_ea) ||
        o[2].ot != (y ? MO_256 : MO_128)) {
        return NO(u);
    }
    k3 = vcache_lit(u, 0x0000000300000003ull, 0x0000000300000003ull);
    km = vcache_lit(u, 0x0404040404040404ull, 0x0404040404040404ull);
    kb = vcache_lit(u, 0x0302010003020100ull, 0x0302010003020100ull);
    vconv(u, a, VF_X);
    if (b >= 0) {
        vconv(u, b, VF_X);
        bl = u->vs.x[b].loc;
    } else {
        if (!yaddress(u, in, y, &base, &off)) {
            return NO(u);
        }
        yload(u, y, XTD_VT0, XTD_VT1, base, off);
        bl = XTD_VT0;
    }
    if (u->vfail) {
        return NO(u);
    }
    r = vdest(u, d);
    t2 = vtemp(u, r);
    if (u->vfail) {
        return NO(u);
    }
    permil_lane(u, r, u->vs.x[a].loc, bl, t2, k3, km, kb);
    vwrite(u, d, r, VF_X);
    if (y) {
        int ah = yr(u, a, XTD_VT0), dh;
        int bh = b >= 0 ? yr(u, b, XTD_VT1) : XTD_VT1;

        dh = yw(u, d, XTD_VT0);
        permil_lane(u, dh, ah, bh, t2, k3, km, kb);
        ydone(u, d, dh);
    } else {
        yzero(u, d);
    }
    return !u->vfail;
}

static bool lower_avx(XtdUnit *u, XtdInsn *in, int i)
{
    const X86DecodedOp *o = in->d.op;
    bool y = in->ds.vex_l, ok;
    int d = xreg(&o[0]);

    if ((in->ds.prefix & PREFIX_EVEX) || dt_off("avx")) {
        return NO(u);
    }
    u->vstamp++;
    u->vfail = false;
    switch (in->op) {
    case XTD_PADDD: case XTD_PXOR: case XTD_PSHUFB:
    case XTD_PUNPCKLBW ... XTD_POR:
    case XTD_PMULLW ... XTD_PBLENDVB:
        return avx_binop(u, in, true);
    case XTD_MPSADBW:
        return avx_mpsad(u, in, true);
    case XTD_SHUF:
        if (!dt_off("imgml")) {
            return avx_binop(u, in, true);
        }
        break;
    case XTD_PDPBUSD: case XTD_PDPBUSDS:
        return avx_vnni(u, in);
    case XTD_PTEST: case XTD_VTESTP:
        return avx_ptest(u, in, true);
    case XTD_PCMPESTRI: case XTD_PCMPISTRI:
        return lower_pcmpstri(u, in);
    case XTD_PERMILPS:
        return avx_permilps(u, in);
    case XTD_VPGATHERD: case XTD_VPGATHERQ:
        return avx_gather(u, in);
    case XTD_FMA_FIRST ... XTD_FMA_LAST:
        if (!fma_scalar(in->op, in)) {
            return avx_fma(u, in);
        }
        break;
    case XTD_HADDP: case XTD_HSUBP: case XTD_ADDSUBP:
        if (y && !dt_off("altsub")) {
            return avx_altsub(u, in);
        }
        break;
    case XTD_FADD ... XTD_FSQRT: case XTD_FCMP: case XTD_ROUND:
        if (fp_scalar(in) || (in->op == XTD_ROUND && (in->d.b & 2))) {
            break;              /* the scalar forms */
        }
        /* fall through */
    case XTD_CVTDQ2PS ... XTD_CVTPS2DQ: case XTD_CVTPS2PD:
        if (y && !dt_off("imgml")) {
            return avx_fp(u, in);
        }
        break;
    case XTD_RSQRT: case XTD_RCP:
        if (y && !fp_scalar(in) && !dt_off("yrcp") &&
            ((cpuinfo & CPUINFO_RPRES) || !dt_off("rcpstep"))) {
            return avx_fp(u, in);
        }
        break;
    case XTD_CVTDQ2PD ... XTD_CVTPD2DQ: case XTD_CVTPD2PS:
        if (y) {
            return avx_cvtpd(u, in);
        }
        break;
    case XTD_CVTPH2PS: case XTD_CVTPS2PH:
        return avx_f16c(u, in);
    case XTD_PMOVSXBW ... XTD_PMOVZXDQ:
        return avx_pmovx(u, in, true);
    case XTD_PINSRW ... XTD_PINSR:
        return avx_pinsrw(u, in, true);
    case XTD_PSRLW_I ... XTD_PSRLDQ: case XTD_PSLLDQ:
    case XTD_PSHUFD: case XTD_PSHUFLW: case XTD_PSHUFHW: case XTD_PERMILPD:
        return avx_unop(u, in);
    case XTD_MOVDQ:
        return avx_mov(u, in);
    case XTD_VZEROUPPER ... XTD_VPBROADCASTQ:
        return avx_only(u, in);
    case XTD_PMOVMSKB: case XTD_MOVMSK:
        if (y && (in->op == XTD_PMOVMSKB || !dt_off("movmsky"))) {
            return avx_movmsk(u, in);
        }
        break;
    case XTD_MOVSLDUP ... XTD_MOVDDUP:
        if (y) {
            return avx_dup(u, in);
        }
        break;
    case XTD_MASKMOV_LD: case XTD_MASKMOV_ST:
        return avx_maskmov(u, in);
    default:
        break;
    }
    if (y) {
        return NO(u);
    }
    /* A VEX.128 form as the legacy one, the destination's upper zeroed. */
    ok = lower_sse(u, in, i);
    if (ok && d >= 0 && !u->vfail) {
        yzero(u, d);
    }
    return ok && !u->vfail;
}

/*
 * The MMX instructions, 64 bits (the counterparts of the legacy SSE forms).
 * MM0-7 are held in v18-v31 as the YMM upper halves are (XtdYh, from entry
 * XTD_MM0 on), so spills, joins, exits and faults treat them alike.  What
 * is above a value's 64 bits in its register is of no meaning.
 *
 * Each zeroes TOP and the tags (mmx_enter) after its memory access, so that
 * a fault leaves both as they were, and as TCG's leaves the registers'
 * exponents alone.
 */
static void mmx_enter(XtdUnit *u)
{
    QEMU_BUILD_BUG_ON(ENV_OFF(fptags) % 8 || ENV_OFF(fpstt) % 4);
    if (!u->mmx_in) {
        emit(u, a64_ldst_u(2, false, A64_ZR, XTD_ENV, ENV_OFF(fpstt)));
        emit(u, a64_ldst_u(3, false, A64_ZR, XTD_ENV, ENV_OFF(fptags)));
        u->mmx_in = true;
    }
}

/*
 * Operand K of IN: an MMX register's, or its memory's 1 << SIZE bytes in
 * VT0 under its record; -1 if not lowered.
 */
static int mmx_src(XtdUnit *u, const XtdInsn *in, int k, int size)
{
    const X86DecodedOp *o = &in->d.op[k];
    int base, off;

    if (mreg(o) >= 0) {
        return yr(u, mreg(o), XTD_VT0);
    }
    if (!o->has_ea || !vaddress(u, in, size, &base, &off)) {
        return -1;
    }
    record(u);
    emit(u, vldst(size, true, XTD_VT0, base, off));
    return XTD_VT0;
}

/*
 * RD = RN OP RM.  VT1 is free, and VT0 if RM isn't in it; RD may be RN or
 * RM.  false if not lowered.
 */
static bool mmx_op(XtdUnit *u, const XtdInsn *in, int rd, int rn, int rm)
{
    unsigned n = in->d.immediate & 0xff;
    int op = in->op, t;

    switch (op) {
    case XTD_PADDD: case XTD_PXOR:
    case XTD_PUNPCKLBW: case XTD_PUNPCKLWD: case XTD_PUNPCKLDQ:
    case XTD_PCMPEQB: case XTD_PCMPEQW: case XTD_PCMPEQD:
    case XTD_PCMPGTB: case XTD_PCMPGTW: case XTD_PCMPGTD:
    case XTD_PADDQ ... XTD_POR:
    case XTD_PMULLW: case XTD_PAVGB: case XTD_PAVGW:
    case XTD_PABSB: case XTD_PABSW: case XTD_PABSD:
    case XTD_PADDSB ... XTD_PSUBUSW:
    case XTD_PMAXSW: case XTD_PMAXUB: case XTD_PMINSW: case XTD_PMINUB:
        /* Each element by itself, or from the low halves: SSE's. */
        lane_op(u, in, rd, rn, rm, -1, -1, -1, 0);
        break;
    case XTD_PSIGNB: case XTD_PSIGNW: case XTD_PSIGND:
        lane_op2(u, in, rd, rn, rm, vtemp(u, rd), XTD_VT1);
        break;
    case XTD_PSLLW_R ... XTD_PSRAD_R:
        lane_op2(u, in, rd, rn, rm, -1, vtemp(u, rd));
        break;
    case XTD_PUNPCKHBW: case XTD_PUNPCKHWD: case XTD_PUNPCKHDQ:
        emit(u, a64_zip2_d(op - XTD_PUNPCKHBW, rd, rn, rm));
        break;
    case XTD_PACKSSWB: case XTD_PACKSSDW: case XTD_PACKUSWB:
        emit(u, a64_zip(false, 3, XTD_VT1, rn, rm));
        emit(u, a64_sqxtn(op == XTD_PACKUSWB, false, op == XTD_PACKSSDW, rd,
                          XTD_VT1));
        break;
    case XTD_PSHUFB:
        t = vcache_lit(u, 0x8787878787878787ull, 0x8787878787878787ull);
        emit(u, a64_v3(0, XTD_VT1, rm, t));
        emit(u, a64_tbl(rd, rn, XTD_VT1));
        break;
    case XTD_PHADDW: case XTD_PHADDD:
        emit(u, a64_addp_d64(op == XTD_PHADDW ? 1 : 2, rd, rn, rm));
        break;
    case XTD_PHSUBW ... XTD_PHSUBSW:
        /* Both operands in VT1, then as for SSE. */
        emit(u, a64_zip(false, 3, XTD_VT1, rn, rm));
        t = op == XTD_PHSUBD ? 2 : 1;
        emit(u, a64_uzp(true, t, rd, XTD_VT1, XTD_VT1));
        emit(u, a64_uzp(false, t, XTD_VT1, XTD_VT1, XTD_VT1));
        emit(u, hpair_op(op, rd, XTD_VT1, rd));
        break;
    case XTD_PMULHW: case XTD_PMULHUW:
        emit(u, a64_mull(op == XTD_PMULHUW, false, 1, XTD_VT1, rn, rm));
        emit(u, a64_uzp(true, 1, rd, XTD_VT1, XTD_VT1));
        break;
    case XTD_PMADDWD:
        emit(u, a64_mull(false, false, 1, XTD_VT1, rn, rm));
        emit(u, a64_addp(2, rd, XTD_VT1, XTD_VT1));
        break;
    case XTD_PMULUDQ:
        emit(u, a64_mull(true, false, 2, rd, rn, rm));
        break;
    case XTD_PMULHRSW:
        emit(u, a64_mull(false, false, 1, XTD_VT1, rn, rm));
        emit(u, a64_rshrn_h(false, rd, XTD_VT1, 15));
        break;
    case XTD_PMADDUBSW:
        /* RN's unsigned bytes by RM's signed ones, the pairs' sums. */
        t = vtemp(u, rd);
        emit(u, a64_xtl(false, false, 0, XTD_VT1, rn));
        emit(u, a64_xtl(true, false, 0, t, rm));
        emit(u, a64_vmul(1, XTD_VT1, XTD_VT1, t));
        emit(u, a64_uzp(false, 1, t, XTD_VT1, XTD_VT1));
        emit(u, a64_uzp(true, 1, XTD_VT1, XTD_VT1, XTD_VT1));
        emit(u, a64_sqadd(1, rd, t, XTD_VT1));
        break;
    case XTD_PSADBW:
        emit(u, a64_uabd16b(XTD_VT1, rn, rm));
        emit(u, a64_uaddlv_8b(rd, XTD_VT1));
        break;
    case XTD_PALIGNR:
        if (n >= 16) {
            emit(u, a64_movi16b(rd, 0));
        } else if (n > 8) {
            emit(u, a64_vshift_i(1, 3, rd, rn, 8 * (n - 8)));
        } else if (n == 8) {
            emit(u, a64_vmov(rd, rn));
        } else {
            emit(u, a64_ext_d64(rd, rm, rn, n));
        }
        break;
    default:
        return NO(u);
    }
    return true;
}

/* PSHUFW: RD's words those of RN that IMM selects. */
static void mmx_pshufw(XtdUnit *u, int rd, int rn, unsigned imm)
{
    uint64_t lo, hi;

    if (imm == (imm & 3) * 0x55) {
        emit(u, a64_dupv(1, rd, rn, imm & 3));
        return;
    }
    pshufw_idx(imm, false, &lo, &hi);
    emit(u, a64_tbl(rd, rn, vcache_lit(u, lo, hi)));
}

static bool lower_mmx(XtdUnit *u, XtdInsn *in)
{
    static const int8_t esz[] = { 1, 2, 3, 1, 2, 1, 2, 3 };
    static const int8_t kind[] = { 1, 1, 1, 2, 2, 0, 0, 0 };
    const X86DecodedOp *o = in->d.op;
    int d = mreg(&o[0]), a = mreg(&o[1]), b = mreg(&o[2]);
    int op = in->op, base, off, r, rn, rm, sz;
    unsigned n = in->d.immediate & 0xff;
    bool ordered;

    if (!u->yhold || dt_off("mmx") ||
        (u->hflags & (HF_EM_MASK | HF_TS_MASK))) {
        return NO(u);
    }
    u->vstamp++;
    u->vfail = false;
    if (op == XTD_EMMS) {
        movi(u, XTD_T1, 0x0101010101010101ull);     /* all empty */
        emit(u, a64_ldst_u(3, false, XTD_T1, XTD_ENV, ENV_OFF(fptags)));
        u->mmx_in = false;
        return true;
    }

    switch (op) {
    case XTD_MOVDQ: case XTD_MOVD_TO:           /* MOVQ, MOVD */
        sz = op == XTD_MOVDQ || o[2].ot == MO_64 ? 3 : 2;
        if (d < 0) {
            rm = mmx_src(u, in, 2, 3);
            if (rm < 0 || !o[0].has_ea || !vaddress(u, in, 3, &base, &off)) {
                return NO(u);
            }
            record(u);
            emit(u, vldst(3, false, rm, base, off));
            break;
        }
        if (o[2].has_ea) {
            if (!vaddress(u, in, sz, &base, &off)) {
                return NO(u);
            }
            r = yw(u, d, XTD_VT0);
            record(u);
            emit(u, vldst(sz, true, r, base, off));
        } else if (b >= 0) {
            if (d == b) {
                break;
            }
            rm = yr(u, b, XTD_VT0);
            r = yw(u, d, XTD_VT0);
            emit(u, a64_vmov(r, rm));
        } else if (o[2].unit == X86_OP_INT) {
            r = yw(u, d, XTD_VT0);
            emit(u, a64_fmov_gv(true, sz == 3, r, xtd_gpr[o[2].n]));
        } else {
            return NO(u);
        }
        ydone(u, d, r);
        break;
    case XTD_MOVD_FROM:
        sz = o[0].ot == MO_64 ? 3 : 2;
        if (b < 0) {
            return NO(u);
        }
        rm = yr(u, b, XTD_VT0);
        if (o[0].has_ea) {
            if (!vaddress(u, in, sz, &base, &off)) {
                return NO(u);
            }
            record(u);
            emit(u, vldst(sz, false, rm, base, off));
        } else {
            emit(u, a64_fmov_gv(false, sz == 3, xtd_gpr[o[0].n], rm));
        }
        break;
    case XTD_MOVQ_DQ:
        if (d >= 0) {
            int s = xreg(&o[2]);                /* MOVDQ2Q */

            vconv(u, s, VF_X);
            r = yw(u, d, XTD_VT0);
            emit(u, a64_fmov_d(r, u->vs.x[s].loc));
            ydone(u, d, r);
        } else {
            rm = yr(u, b, XTD_VT0);
            r = vdest(u, xreg(&o[0]));
            emit(u, a64_fmov_d(r, rm));
            vwrite(u, xreg(&o[0]), r, VF_X);
        }
        break;
    case XTD_PMOVMSKB:
        rm = yr(u, b, XTD_VT0);
        emit(u, a64_cmlt0(0, XTD_VT0, rm));
        emit(u, a64_v3(0, XTD_VT0, XTD_VT0, msk_weights(u, 0)));
        emit(u, a64_addv_8b(XTD_VT0, XTD_VT0));
        emit(u, a64_fmov_gv(false, false, xtd_gpr[o[0].n], XTD_VT0));
        break;
    case XTD_PEXTRW:
        rn = yr(u, a, XTD_VT0);
        emit(u, a64_umov(1, xtd_gpr[o[0].n], rn, n & 3));
        break;
    case XTD_PINSRW:
        if (o[2].has_ea) {
            /* As the vector accesses are: unordered. */
            if (!address(u, in, &base, &off, &ordered)) {
                return NO(u);
            }
            record(u);
            emit(u, a64_ldur(1, true, XTD_T1, base, off));
            rm = XTD_T1;
        } else {
            rm = xtd_gpr[o[2].n];
        }
        r = yr(u, a, XTD_VT0);
        emit(u, a64_ins_g(1, r, n & 3, rm));
        ydone(u, d, r);
        break;
    case XTD_PSRLW_I ... XTD_PSLLQ_I: {
        int k = op - XTD_PSRLW_I;
        unsigned es = 8u << esz[k];

        /* A count past the element's size: zeros, or PSRA's sign. */
        n = kind[k] == 2 ? MIN(n, es) : n;
        if (n > 0 && n < es + (kind[k] == 2)) {
            rn = yr(u, a, XTD_VT0);
            r = yw(u, d, XTD_VT0);
            emit(u, a64_vshift_i(kind[k], esz[k], r, rn, n));
            ydone(u, d, r);
        } else if (n > 0) {
            r = yw(u, d, XTD_VT0);
            emit(u, a64_movi16b(r, 0));
            ydone(u, d, r);
        }
        break;
    }
    case XTD_PSHUFW:
        rn = mmx_src(u, in, 1, 3);
        if (rn < 0) {
            return NO(u);
        }
        r = yw(u, d, XTD_VT0);
        mmx_pshufw(u, r, rn, n);
        ydone(u, d, r);
        break;
    default:
        if (d < 0) {
            return NO(u);
        }
        if (a == b && vself_op(op)) {
            r = yw(u, d, XTD_VT0);  /* a constant: nothing is read */
            vself_idiom(u, op, r, r, r);
            ydone(u, d, r);
            break;
        }
        rn = a >= 0 ? yr(u, a, XTD_VT1) : -1;
        /* PUNPCKL's memory operand is 32 bits. */
        rm = mmx_src(u, in, 2, op >= XTD_PUNPCKLBW && op <= XTD_PUNPCKLDQ
                               ? 2 : 3);
        if (rm < 0) {
            return NO(u);
        }
        r = yw(u, d, XTD_VT0);
        if (u->vfail || !mmx_op(u, in, r, rn, rm)) {
            return NO(u);
        }
        ydone(u, d, r);
        break;
    }
    mmx_enter(u);
    return !u->vfail;
}

/* The MMX, SSE and AVX instructions. */
static bool lower_vec(XtdUnit *u, XtdInsn *in, int i)
{
    if (is_mm(in)) {
        return lower_mmx(u, in);
    }
    if (in->ds.prefix & PREFIX_VEX) {
        return lower_avx(u, in, i);
    }
    return lower_sse(u, in, i);
}

/* XTCG_DT_OFF=a,b (development): the lowerings named left out. */
static bool dt_off(const char *name)
{
    const char *l = getenv("XTCG_DT_OFF");

    return l && strstr(l, name);
}

/*
 * A NOP; PREFETCH (0F 18 /0-/3, and 0F 0D's 3DNow! and PREFETCHW forms)
 * as PRFUM with the same hint: T0, T1, T2 to L1, L2, L3, NTA streaming,
 * PREFETCHW, which allocators issue ahead of memory they fill in order,
 * a NOP: the host's own prefetcher does as much for less.  A prefetch never
 * faults, so it needs no record;
 * an address the units don't form (32-bit, a segment) stays a NOP.  Among
 * the NOPs the opcode's low byte is enough: 18 and 0D are 0F's alone.
 */
static bool lower_nop(XtdUnit *u, XtdInsn *in)
{
    static const uint8_t pld[4] = { 1, 0, 2, 4 };   /* NTA, T0, T1, T2 */
    int reg = (in->ds.modrm >> 3) & 7, base, off, prfop;
    bool ordered;

    if (in->len == 1 && tcg_nop_barrier && tcg_nop_barrier(in->pc)) {
        /*
         * A compiler barrier: every store before it stays before every one
         * after it, which a store-release for the next would do for that
         * one alone.  Loads are ordered as they are.
         */
        order_barrier(u, 0xd5033abf);           /* DMB ISHST */
        return true;
    }
    if (!in->d.op[0].has_ea || dt_off("prfm") || in->ds.aflag != MO_64 ||
        (in->ds.override >= 0 && in->ds.override != R_GS)) {
        return true;
    }
    if (in->d.b == 0x18 && reg < 4) {                 /* 0F 18 */
        prfop = pld[reg];
    } else if (in->d.b == 0x0d) {                      /* 0F 0D */
        if ((reg == 1 || reg == 2) && !dt_off("noprfw")) {
            return true;
        }
        prfop = reg == 1 || reg == 2 ? 0x10 : 0;     /* PSTL1KEEP, PLDL1KEEP */
    } else {
        return true;
    }
    if (dt_off("prfhint")) {
        prfop = (prfop & 0x18) | 2;     /* every hint as L2, KEEP */
    }
    if (!address(u, in, &base, &off, &ordered)) {
        return false;
    }
    emit(u, a64_prfum(prfop, base, off));
    return true;
}

/*
 * The forms that ended loops once TCG residency was off: 16-bit DIV, 8-
 * and 16-bit ADC/SBB, PCMPGT, PACK, the shifts by an immediate, the
 * rounding and packed conversions (XTCG_DT_OFF=list leaves them out).
 */
static bool list_form(const XtdInsn *in)
{
    MemOp ot = in->d.op[0].ot;

    switch (in->op) {
    case XTD_DIV: case XTD_IDIV:
        return in->d.op[1].ot == MO_16;
    case XTD_ADC: case XTD_SBB:
        return ot < MO_32;
    case XTD_PCMPGTB ... XTD_PACKUSDW:
    case XTD_PSRLW_I ... XTD_PSRLDQ:
    case XTD_CVTSX2SI ... XTD_CVTPS2DQ:
        return true;
    default:
        return false;
    }
}

static bool lower(XtdUnit *u, XtdInsn *in, int i)
{
    static const char *const off_name[] = {
        [XTD_NEG] = "neg", [XTD_NOT] = "not", [XTD_SETCC] = "setcc",
        [XTD_BT] = "bt", [XTD_CBW] = "cbw", [XTD_CWD] = "cbw",
        [XTD_ADC] = "adc", [XTD_SBB] = "adc", [XTD_INC] = "incdec",
        [XTD_DEC] = "incdec", [XTD_SHL] = "shift", [XTD_SHR] = "shift",
        [XTD_SAR] = "shift", [XTD_IMUL3] = "imul",
        [XTD_ROL] = "rot", [XTD_ROR] = "rot", [XTD_RCL] = "rot",
        [XTD_RCR] = "rot", [XTD_BSF] = "bitscan",
        [XTD_BSR] = "bitscan", [XTD_TZCNT] = "bitscan",
        [XTD_LZCNT] = "bitscan", [XTD_POPCNT] = "popcnt",
        [XTD_BSWAP] = "bswap", [XTD_MUL] = "muldx",
        [XTD_IMUL1] = "muldx", [XTD_DIV] = "div", [XTD_IDIV] = "div",
        [XTD_BTC] = "bitop", [XTD_BTS] = "bitop", [XTD_BTR] = "bitop",
        [XTD_BEXTR] = "bextr", [XTD_BZHI] = "bzhi", [XTD_PAUSE] = "pause",
        [XTD_RDTSC] = "rdtsc",
        [XTD_RORX] = "rorx", [XTD_ANDN] = "andn",
        [XTD_BLSR] = "bls", [XTD_BLSMSK] = "bls", [XTD_BLSI] = "bls",
        [XTD_SHLX] = "shx", [XTD_SHRX] = "shx", [XTD_SARX] = "shx",
        [XTD_MULX] = "mulx", [XTD_ADCX] = "adcox", [XTD_ADOX] = "adcox",
        [XTD_CRC32] = "crc32", [XTD_CLC] = "cmc",
        [XTD_STC] = "cmc", [XTD_CMC] = "cmc",
    };

    if (in->op < ARRAY_SIZE(off_name) && off_name[in->op] &&
        dt_off(off_name[in->op])) {
        return NO(u);
    }
    if (in->op >= XTD_MOVQ && in->op < XTD_FPMOV_FIRST && dt_off("sse2")) {
        return NO(u);
    }
    if (dt_off("list") && list_form(in)) {
        return NO(u);
    }
    if (dt_off("list2") &&
        (in->op == XTD_SHLD || in->op == XTD_SHRD || in->op == XTD_RSQRT ||
         in->op == XTD_RCP || (in->op >= XTD_PMULLW && in->op <= XTD_PALIGNR) ||
         (in->op >= XTD_PMOVSXBW && in->op <= XTD_PINSRW))) {
        return NO(u);
    }
    if (dt_off("list3") &&
        ((in->op >= XTD_PMAXSB && in->op <= XTD_PSIGND) ||
         (in->op >= XTD_BLENDVPS && in->op <= XTD_PBLENDVB) ||
         in->op == XTD_PINSRB || in->op == XTD_PINSR)) {
        return NO(u);
    }
    if (dt_off("rmw") && in->d.op[0].has_ea && in->op >= XTD_ADD &&
        in->op <= XTD_XOR) {
        return NO(u);
    }
    if (in->ds.prefix & PREFIX_LOCK) {
        /*
         * Atomic: LSE's read-modify-writes for INC, DEC and the ALU group
         * on memory (the fourth list), BTC, BTS and BTR (lower_bt_mem), and
         * in 32-bit code CMPXCHG8B; the rest TCG's.
         */
        if (dt_off("lockcmp") || !in->d.op[0].has_ea ||
            !(in->op == XTD_INC || in->op == XTD_DEC || in->op == XTD_ADD ||
              in->op == XTD_SUB || in->op == XTD_AND || in->op == XTD_OR ||
              in->op == XTD_XOR || in->op == XTD_XADD ||
              in->op == XTD_CMPXCHG || in->op == XTD_XCHG ||
              in->op == XTD_BTC || in->op == XTD_BTS || in->op == XTD_BTR ||
              (u->c32 && in->op == XTD_CMPXCHG8B))) {
            return NO(u);
        }
    }

    for (int k = 0; k < 3 && !is_vec(in); k++) {
        /* Segment, control and debug registers (MOV Sreg): TCG's. */
        if (in->d.op[k].unit != X86_OP_SKIP &&
            in->d.op[k].unit != X86_OP_INT && in->d.op[k].unit != X86_OP_IMM) {
            return NO(u);
        }
    }
    switch (in->op) {
    case XTD_MOV:
        return lower_mov(u, in);
    case XTD_LEA:
        return lower_lea(u, in);
    case XTD_ADD: case XTD_SUB: case XTD_CMP:
    case XTD_AND: case XTD_OR: case XTD_XOR: case XTD_TEST:
        return lower_alu(u, in, i);
    case XTD_IMUL3:
        return lower_imul(u, in, i);
    case XTD_INC: case XTD_DEC:
        return lower_incdec(u, in, i);
    case XTD_XADD:
        return lower_xadd(u, in);
    case XTD_CMPXCHG:
        return lower_cmpxchg(u, in);
    case XTD_CMPXCHG8B:
        return lower_cmpxchg8b(u, in);
    case XTD_XCHG:
        return lower_xchg(u, in);
    case XTD_INT:
        return lower_int(u, in);
    case XTD_LFENCE: case XTD_SFENCE: case XTD_MFENCE:
        /* As TCG's barriers on the host: DMB ISHLD, ISHST, ISH. */
        emit(u, in->op == XTD_LFENCE ? 0xd50339bf
                : in->op == XTD_SFENCE ? 0xd5033abf : 0xd5033bbf);
        if (in->op != XTD_SFENCE &&
            (i + 1 >= u->n || in[1].pc != in->pc + in->len)) {
            /* What comes next, elsewhere, may be RDTSC: lower_rdtsc. */
            emit(u, 0xd5033fdf);                /* ISB */
        }
        return true;
    case XTD_PAUSE:
        /* As TCG's spin hint, where it doesn't leave the run loop. */
        if (!tcg_pause_hint) {
            return NO(u);
        }
        emit(u, 0xd5033fdf);                    /* ISB */
        return true;
    case XTD_RDTSC:
        return lower_rdtsc(u, in);
    case XTD_SHL: case XTD_SHR: case XTD_SAR:
        return lower_shift(u, in);
    case XTD_JCC:
        return lower_jcc(u, in, i);
    case XTD_JMP:
        if (in->target >= 0 && in->target <= i) {
            poll_back(u, in->target);
            return true;
        }
        if (in->target > i) {
            normalize(u, in->target);
        }
        if (in->target >= 0) {
            add_fix(u, 0, in->target, -1, -1);
            emit(u, a64_b(0));
        } else {
            branch_exit(u, 0, 0, in->target_pc);
        }
        return true;
    case XTD_NOP:
        return lower_nop(u, in);
    case XTD_PUSH: case XTD_POP: case XTD_CALL: case XTD_CALLM:
    case XTD_RET: case XTD_JMPM:
        return lower_stack(u, in, i);
    case XTD_CMOV:
        return lower_cmov(u, in);
    case XTD_NEG:
        return lower_neg(u, in);
    case XTD_NOT:
        return lower_not(u, in);
    case XTD_SETCC:
        return lower_setcc(u, in);
    case XTD_BT:
        return lower_bt(u, in);
    case XTD_CBW: case XTD_CWD:
        return lower_cbw(u, in);
    case XTD_ADC: case XTD_SBB:
        return lower_adc(u, in);
    case XTD_ROL: case XTD_ROR:
        return lower_rot(u, in);
    case XTD_RCL: case XTD_RCR:
        return lower_rc(u, in);
    case XTD_BSF: case XTD_BSR: case XTD_TZCNT: case XTD_LZCNT:
        return lower_bitscan(u, in);
    case XTD_POPCNT:
        return lower_popcnt(u, in);
    case XTD_BSWAP:
        return lower_bswap(u, in);
    case XTD_BEXTR:
        return lower_bextr(u, in);
    case XTD_BZHI:
        return lower_bzhi(u, in);
    case XTD_RORX:
        return lower_rorx(u, in);
    case XTD_ANDN:
        return lower_andn(u, in);
    case XTD_BLSR: case XTD_BLSMSK: case XTD_BLSI:
        return lower_bls(u, in);
    case XTD_SHLX: case XTD_SHRX: case XTD_SARX:
        return lower_shx(u, in);
    case XTD_MULX:
        return lower_mulx(u, in);
    case XTD_ADCX: case XTD_ADOX:
        return lower_adcox(u, in);
    case XTD_CRC32:
        return lower_crc32(u, in);
    case XTD_MUL: case XTD_IMUL1:
        return lower_mul(u, in);
    case XTD_DIV: case XTD_IDIV:
        return lower_div(u, in);
    case XTD_BTC: case XTD_BTS: case XTD_BTR:
        return lower_btx(u, in);
    case XTD_SHLD: case XTD_SHRD:
        return lower_shd(u, in);
    case XTD_STMXCSR: case XTD_LDMXCSR:
        return lower_mxcsr(u, in);
    case XTD_STOS:
        return lower_stos(u, in);
    case XTD_LEAVE:
        return lower_leave(u, in);
    case XTD_X87:
        if (!lower_x87(u, in)) {
            return false;
        }
        if (u->xhelped) {
            xafter(u, in);
            if (xpack_after(u, i)) {
                xpack(u);
            }
        }
        return true;
    case XTD_LAHF:
        return lower_lahf(u, in);
    case XTD_MOVS:
        return lower_movs(u, in);
    case XTD_XLAT:
        return lower_xlat(u, in);
    case XTD_LODS:
        return lower_lods(u, in);
    case XTD_CLC: case XTD_STC: case XTD_CMC:
        return lower_carry(u, in);
    case XTD_CLD: case XTD_STD:
        return lower_df(u, in);
    case XTD_PUSHF:
        return lower_pushf(u, in);
    case XTD_POPF:
        return lower_popf(u, in);
    case XTD_SAHF:
        return lower_sahf(u, in);
    case XTD_WAIT:
        return lower_wait(u, in);
    default:
        if (in->op >= XTD_FP_FIRST) {
            xown(u, XOWN_SSE);
        }
        return is_vec(in) ? lower_vec(u, in, i) : NO(u);
    }
}

/* The poll (CH-105-design §6): TCG's own exit check, scratch x11. */
static void poll(XtdUnit *u, vaddr rip)
{
    int off = (int)(offsetof(CPUState, neg.icount_decr.u32) -
                    sizeof(CPUState));
    int s = add_stub(rip, false, true);

    emit(u, a64_ldur(2, true, XTD_T1, XTD_ENV, off));
    add_fix(u, 2, -1, s, -1);
    emit(u, a64_tbnz(XTD_T1, 31, 0));
}

/*
 * MOV r, s followed by an operation that reads r as its first operand and
 * writes r (ADD r, x; IMUL r, x; NOT r ...): elide the MOV and let the
 * operation read s (its intermediate r is never observable: a fault in the
 * second restores r = s, the record's one recipe).
 */
static bool fusable(XtdUnit *u, int i)
{
    XtdInsn *mv = &u->insn[i], *nx;
    const X86DecodedOp *d, *s;
    int dst, other = -1;

    if (mv->op != XTD_MOV || i + 1 >= u->n) {
        return false;
    }
    d = &mv->d.op[0];
    s = &mv->d.op[1];
    if (d->has_ea || s->has_ea || s->unit != X86_OP_INT ||
        d->unit != X86_OP_INT || d->ot != s->ot || d->ot < MO_32 ||
        mv->ext != XTD_EXT_NONE) {
        return false;
    }
    nx = &u->insn[i + 1];
    if (mv->ft != i + 1 || nx->join) {
        return false;       /* the next one is a join */
    }
    switch (nx->op) {
    case XTD_ADD: case XTD_SUB: case XTD_AND: case XTD_OR: case XTD_XOR:
    case XTD_IMUL3:
        break;
    case XTD_SHL: case XTD_SHR: case XTD_SAR:
        if (nx->d.op[2].unit != X86_OP_IMM) {
            return false;
        }
        break;
    case XTD_NOT:
        if (dt_off("mvnfuse")) {
            return false;
        }
        break;
    default:
        return false;
    }
    if (nx->d.op[0].has_ea || nx->d.op[0].n != d->n ||
        nx->d.op[0].ot != d->ot) {
        return false;
    }
    /* The copy of r must be one operand; the other must not read r. */
    for (int k = 1; k <= 2; k++) {
        const X86DecodedOp *o = &nx->d.op[k];

        if (o->unit == X86_OP_INT && !o->has_ea && o->n == d->n) {
            continue;
        }
        if (o->has_ea &&
            (nx->d.mem.base == d->n || nx->d.mem.index == d->n)) {
            return false;       /* also where an immediate follows it */
        }
        other = k;
    }
    if (other > 0) {
        const X86DecodedOp *o = &nx->d.op[other];

        if (o->unit == X86_OP_INT && !o->has_ea && o->n == d->n) {
            return false;
        }
    }
    dst = greg(u, mv, d->n, d->ot);
    if (dst < 0 || greg(u, mv, s->n, s->ot) < 0 ||
        (nx->op == XTD_SUB && nx->d.op[2].unit == X86_OP_INT &&
         !nx->d.op[2].has_ea && nx->d.op[2].n == d->n)) {
        return false;
    }
    u->fuse_reg = dst;
    u->fuse_src = greg(u, mv, s->n, s->ot);
    u->fuse_w = d->ot;
    u->fused++;
    return true;
}

static int stub_word[XTD_MAX_STUBS];

/*
 * A checked unit's check (xtd_build_check), at its entry: the guest bytes
 * of its instructions against those it was built from, up to 8 as they
 * are, more by their CRC32C.  The flags stay as they arrive.  A change
 * leaves for TCG to run the first instruction, as does a fault of the
 * reads (records that replay it): TCG raises the guest's own.
 */
static void check_code(XtdUnit *u)
{
    const XtdInsn *last = &u->insn[u->n - 1];
    vaddr lo = u->insn[0].pc;
    unsigned len = last->pc + last->len - lo;
    const uint8_t *b = u->bytes + (lo - u->base);
    uint8_t sum[XTD_CHECK_MAX + 32];
    unsigned n = 0;
    int k = add_rip_lit(u, lo);

    u->cur = &u->insn[0];
    add_fix(u, 3, -1, -1, k);
    emit(u, a64_ldr_lit(XTD_T0, 0));
    record_replay(u);
    if (len < 8) {
        unsigned sh = 64 - 8 * len;
        uint64_t want = 0;

        for (unsigned i = 0; i < len; i++) {
            want |= (uint64_t)b[i] << (8 * i);
        }
        if ((lo & 0xfff) <= 0x1000 - 8) {
            emit(u, a64_ldur(3, true, XTD_T1, XTD_T0, 0));
            emit(u, a64_lsl_i(true, XTD_T1, XTD_T1, sh));
            want <<= sh;
        } else {
            emit(u, a64_ldur(3, true, XTD_T1, XTD_T0, (int)len - 8));
            emit(u, a64_lsr_i(true, XTD_T1, XTD_T1, sh));
        }
        movi(u, XTD_T2, want);
    } else if (len == 8) {
        emit(u, a64_ldur(3, true, XTD_T1, XTD_T0, 0));
        movi(u, XTD_T2, ldq_le_p(b));
    } else {
        movi(u, XTD_T1, UINT32_MAX);
        for (unsigned off = 0; off < len; off += 8) {
            unsigned at = MIN(off, len - 8);

            if (off) {
                record_replay(u);
            }
            emit(u, a64_ldur(3, true, XTD_T2, XTD_T0, at));
            emit(u, a64_crc32cx(XTD_T1, XTD_T1, XTD_T2));
            memcpy(sum + n, b + at, 8);
            n += 8;
        }
        /* crc32c()'s final inversion undone. */
        movi(u, XTD_T2, crc32c(UINT32_MAX, sum, n) ^ UINT32_MAX);
    }
    emit(u, a64_logic_r(2, true, XTD_T1, XTD_T1, XTD_T2));
    add_fix(u, 1, -1, add_stub(lo | XTD_RIP_TCG, false, false), -1);
    emit(u, a64_cb(true, true, XTD_T1, 0));
    u->cur = NULL;
}

/*
 * The stubs from FROM on.  An exit or the entry poll's slow path: the
 * deferred flags from their recipe, the carry to the convention, RIP into
 * x10, to the dispatcher.  (Back edges poll inline: poll_back.)
 */
static void stubs_out(XtdUnit *u, int from)
{
    for (int s = from; s < xtd_nstub; s++) {
        XtdStub *st = &xtd_stub[s];
        int k;

        u->vs = st->vs;
        memcpy(u->xver, st->xver, sizeof(u->xver));
        u->vres = 0;
        if (st->to_insn >= 0) {
            /* An edge into a join: the vectors into its state. */
            stub_word[s] = u->nc;
            u->dfr = 0;
            u->c_normal = false;
            vnorm(u, &u->jv[st->to_insn]);
            add_fix(u, 0, st->to_insn, -1, -1);
            emit(u, a64_b(0));
            continue;
        }
        if (st->ool) {
            stub_word[s] = u->nc;
            xool_emit(u, st);
            continue;
        }
        if (st->rec) {
            /*
             * A record's recovery: as an exit to the instruction's own RIP,
             * the elided MOV before it completed, to the fault exit.  With
             * nothing to recover it has no code: who takes the fault loads
             * the RIP, and goes to the fault exit.
             */
            stub_word[s] = u->nc;
            vout(u);
            if (st->dfr) {
                materialize_from(u, st->dfr, st->dfr_kind, st->dfr_sf,
                                 st->dfr_a, st->dfr_b, st->dfr_res,
                                 st->dfr_bimm, st->dfr_imm, st->dfr_nsh);
            }
            if (st->c_normal && !(st->dfr & F_NZCV)) {
                cfinv(u, CF_REC);
            }
            if (st->fuse_reg >= 0) {
                emit(u, a64_mov_r(st->fuse_w == MO_64, st->fuse_reg,
                                  st->fuse_src));
            }
            if (u->nc == stub_word[s]) {
                stub_word[s] = -1;
                continue;
            }
            k = add_rip_lit(u, st->rip);
            add_fix(u, 3, -1, -1, k);
            emit(u, a64_ldr_lit(XTD_T0, 0));
            if (u->nflt < XTD_MAX_REC) {
                u->flt_at[u->nflt++] = u->nc;
            }
            emit(u, a64_b(0));      /* the fault exit: linked at run time */
            continue;
        }
        if (st->x10) {
            /* RIP already in x10, the flags out: to the dispatcher. */
            stub_word[s] = u->nc;
            u->disp_at[u->ndisp++] = u->nc;
            emit(u, a64_b(0));
            continue;
        }
        stub_word[s] = u->nc;
        stub_exit(u, st);
    }
}

/* V into RD, or the register that holds it already.  Leaves the flags. */
static int sum_emit(XtdUnit *u, int rd, const XtdSumOf *v)
{
    int at = -1;

    for (int pass = 1; pass >= -1; pass -= 2) {
        for (int r = 0; r < 16; r++) {
            if (v->k[r] != pass) {
                continue;
            }
            if (at < 0 && pass > 0) {
                at = xtd_gpr[r];
                continue;
            }
            emit(u, a64_addsub_r(pass > 0 ? 0 : 2, true, rd,
                                 at < 0 ? A64_ZR : at, xtd_gpr[r],
                                 A64_LSL, 0));
            at = rd;
        }
    }
    if (v->c) {
        emit(u, a64_addsub_i(v->c < 0 ? 2 : 0, true, rd, at,
                             v->c < 0 ? -v->c : v->c, false));
        at = rd;
    }
    return at;
}

/* A branch, whose word it returns, if the 1 << SIZE bytes at R cross 16. */
static int copy_crosses(XtdUnit *u, int r, int size)
{
    emit(u, a64_bitfield(2, true, XTD_T3, r, 0, 3));
    emit(u, a64_addsub_i(0, true, XTD_T3, XTD_T3, (1 << size) - 1, false));
    emit(u, 0);
    return u->nc - 1;
}

/* The branch at word AT, a TBNZ of bit BIT of R, to here. */
static void copy_tbnz(XtdUnit *u, int at, int r, int bit)
{
    u->code[at] = a64_tbnz(r, bit, 4 * (u->nc - at));
}

/*
 * The rest of N turns at once, the N bytes loaded in x11: to DST, and the
 * registers as the last of these turns leaves them at the tail.
 */
static void copy_finish(XtdUnit *u, const XtdCopy *cp, int size, int wc,
                        int dst)
{
    int n = 1 << size;

    if (wc != XTD_WC_NOT) {
        store_lookup(u, XTD_WC_UNALIGNED, size, XTD_T1, dst);
    } else {
        record(u);
        emit(u, ordered_ldst(size, false, XTD_T1, dst, 0));
    }
    for (int r = 0; r < 16; r++) {
        int by = (n - 1) * cp->step[r] + cp->past[r];

        if (by) {
            emit(u, a64_addsub_i(by < 0 ? 2 : 0, true, xtd_gpr[r],
                                 xtd_gpr[r], by < 0 ? -by : by, false));
        }
    }
    emit(u, a64_lsr_i(size == MO_64, xtd_gpr[cp->byte], XTD_T1, 8 * (n - 1)));
    add_fix(u, 0, cp->tail, -1, -1);
    emit(u, a64_b(0));
}

/*
 * At the start of a turn of the byte copy loop CP: 8 turns at once, or 4, if
 * so many are left, and on to the loop's own end, whose test and branch
 * bring it back here.  Each access is a single one: as x86 may show 8 stores
 * in a row, and the loads likewise.  To other than write-back memory, as the
 * loop's bytes may go, an ordered access that isn't aligned faults: so the
 * store is aligned, and a load of 8 that isn't is two that are, in order.  A
 * load of 4 that isn't may fault, if the program reads such memory: then the
 * loop is to have no copies (xtd_copy_refuse).  Not if a byte stored is one
 * that a later of these turns loads:
 *   <x7: to>; tbnz x7, #0, turn; tbnz x7, #1, turn
 *   <x12: turns left>; lsr x13, x12, #2; cbz x13, turn
 *   <x10: from>; sub x13, x7, x10; sub x13, x13, #1
 *   lsr x13, x13, #3; cbz x13, turn
 *   lsr x13, x12, #3; cbz x13, four; tbnz x7, #2, four
 *   ubfx x13, x10, #0, #3; cbnz x13, two
 *   ldapr x11, [x10]
 *   store: stlr x11, [x7]; <the registers>; b tail
 *   four: <x10 crosses 16: turn>
 *         ldapr w11, [x10]; stlr w11, [x7]; <the registers>; b tail
 *   two: sub x13, x10, x13; ldapr x11, [x13]; ldapur x12, [x13, #8]
 *        lsl x13, x10, #3; lsr x11, x11, x13; neg x13, x13
 *        lsl x12, x12, x13; orr x11, x11, x12; b store
 *   turn:
 * Two loads read bytes beyond the 8 only in the words that hold some of
 * them.  A store whose address is looked up may be anywhere within 16 bytes.
 * The flags are the loop's, and stay.  A fault has changed nothing: TCG runs
 * the turn's first instruction and the rest goes byte by byte.
 */
static void copy_chunks(XtdUnit *u, XtdCopy *cp)
{
    int wc = xtd_store_wc ? xtd_store_wc(u->insn[cp->store].pc) : XTD_WC_NOT;
    int odd = -1, apart, few, less, four, two, store, cross, cross_dst = -1;
    int left, src, dst, base, off = 8;

    cp->nrec = 0;
    if (!vjoin_eq(&u->vs, &u->jv[cp->tail])) {
        return;
    }
    cp->rec = u->records;
    dst = sum_emit(u, XTD_ADDR, &cp->dst);
    if (wc == XTD_WC_NOT) {
        odd = u->nc;
        emit(u, 0);
        emit(u, 0);
    }
    left = sum_emit(u, XTD_T2, &cp->left);
    emit(u, a64_lsr_i(true, XTD_T3, left, 2));
    few = u->nc;
    emit(u, 0);
    src = sum_emit(u, XTD_T0, &cp->src);
    emit(u, a64_addsub_r(2, true, XTD_T3, dst, src, A64_LSL, 0));
    emit(u, a64_addsub_i(2, true, XTD_T3, XTD_T3, 1, false));
    emit(u, a64_lsr_i(true, XTD_T3, XTD_T3, 3));
    apart = u->nc;
    emit(u, 0);

    emit(u, a64_lsr_i(true, XTD_T3, left, 3));
    less = u->nc;
    emit(u, 0);
    if (wc == XTD_WC_NOT) {
        four = u->nc;
        emit(u, 0);
    } else {
        four = copy_crosses(u, dst, MO_64);
    }
    emit(u, a64_bitfield(2, true, XTD_T3, src, 0, 2));
    two = u->nc;
    emit(u, 0);
    record(u);
    emit(u, ordered_ldst(MO_64, true, XTD_T1, src, 0));
    store = u->nc;
    copy_finish(u, cp, MO_64, wc, dst);

    u->code[less] = a64_cb(false, true, XTD_T3, 4 * (u->nc - less));
    if (wc == XTD_WC_NOT) {
        copy_tbnz(u, four, dst, 2);
    } else {
        copy_tbnz(u, four, XTD_T3, 4);
        cross_dst = copy_crosses(u, dst, MO_32);
    }
    cross = copy_crosses(u, src, MO_32);
    record(u);
    emit(u, ordered_ldst(MO_32, true, XTD_T1, src, 0));
    copy_finish(u, cp, MO_32, wc, dst);

    u->code[two] = a64_cb(true, true, XTD_T3, 4 * (u->nc - two));
    emit(u, a64_addsub_r(2, true, XTD_T3, src, XTD_T3, A64_LSL, 0));
    record(u);
    emit(u, ordered_ldst(MO_64, true, XTD_T1, XTD_T3, 0));
    base = ldapr_base(u, XTD_T2, XTD_T3, &off);
    record(u);
    emit(u, ordered_ldst(MO_64, true, XTD_T2, base, off));
    emit(u, a64_lsl_i(true, XTD_T3, src, 3));
    emit(u, a64_shiftv(1, true, XTD_T1, XTD_T1, XTD_T3));
    emit(u, a64_addsub_r(2, true, XTD_T3, A64_ZR, XTD_T3, A64_LSL, 0));
    emit(u, a64_shiftv(0, true, XTD_T2, XTD_T2, XTD_T3));
    emit(u, a64_logic_r(1, true, XTD_T1, XTD_T1, XTD_T2));
    emit(u, a64_b(4 * (store - u->nc)));
    if (u->overflow) {
        return;
    }

    cp->nrec = u->records - cp->rec;
    for (int k = cp->rec; k < u->records; k++) {
        u->rec_live[k] |= XTD_REC_REPLAY;
    }
    if (odd >= 0) {
        copy_tbnz(u, odd, dst, 0);
        copy_tbnz(u, odd + 1, dst, 1);
    }
    if (cross_dst >= 0) {
        copy_tbnz(u, cross_dst, XTD_T3, 4);
    }
    copy_tbnz(u, cross, XTD_T3, 4);
    u->code[few] = a64_cb(false, true, XTD_T3, 4 * (u->nc - few));
    u->code[apart] = a64_cb(false, true, XTD_T3, 4 * (u->nc - apart));
}

static void compile(XtdUnit *u, vaddr entry)
{
    int lit_word, nstub;

    xtd_nstub = 0;
    xtd_cur = u;
    u->fuse_reg = u->fuse_src = -1;
    u->nc = u->nfix = u->nlit = u->nmov = u->nhost = u->nhalf = 0;
    u->records = 0;
    u->ndisp = u->nback = u->nflt = u->nlink = 0;
    u->cur = NULL;
    u->overflow = false;
    u->fused = u->deferred_mat = u->ncf = 0;
    u->dfr = 0;
    u->a_valid = u->k_valid = u->a_new = u->l_valid = false;
    u->a_nown = u->a_from = 0;
    sums_drop(u);
    u->zx_reg = -1;
    u->zx_set = false;
    u->pf_bool = false;
    u->yz = 0;
    u->mmx_in = false;
    memset(u->aes_key, -1, sizeof(u->aes_key));
    u->yhold = !dt_off("ymmhold");
    u->vres = 0;
    u->tf_kind = 0;
    u->skip_next = false;
    u->decline = NULL;
    u->redo = false;
    vcanon(&u->vs);
    memset(u->xver, 0, sizeof(u->xver));
    memset(u->bst_set, 0, sizeof(u->bst_set));
    u->vstamp = 0;
    u->vfail = false;
    u->vrecords = u->vmat = 0;
    discover(u, entry);
    xplan(u);
    u->xconv = u->xslow = u->xat = -1;
    liveness(u);
    vliveness(u);
    vprefs(u);
    /* Joins expect canonical vectors; loop heads, their back edges' state. */
    for (int i = 0; i < u->n; i++) {
        vcanon(&u->jv[i]);
        u->jv[i].f = xdefault(u, i);
        for (int j = 0; j < u->njst && u->insn[i].join &&
                        !u->insn[i].landing; j++) {
            if (u->jst_pc[j] == u->insn[i].pc) {
                u->jv[i] = u->jst[j];
                u->xset[i] = true;
            }
        }
    }

    /*
     * The entry polls; flags arrive in the convention, vectors canonical,
     * converted to the entry's join state.
     */
    u->c_normal = false;
    if (poll_all()) {
        poll(u, entry);
    }
    if (xtd_build_check && u->entry_idx >= 0) {
        check_code(u);
    }
    if (u->entry_idx >= 0) {
        xentry(u);
        xclaim(u, u->entry_idx);
        vnorm(u, &u->jv[u->entry_idx]);
    }
    if (u->entry_idx < 0) {
        branch_exit(u, 0, 0, entry);
    } else if (u->entry_idx > 0) {
        add_fix(u, 0, u->entry_idx, -1, -1);
        emit(u, a64_b(0));
    }
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];
        int records;
        bool folded;

        if (in->join) {
            /* Every edge in arrives normalized; the caches hold for none. */
            u->c_normal = false;
            u->dfr = 0;
            u->a_valid = u->k_valid = u->l_valid = false;
            sums_drop(u);
            u->fuse_reg = u->fuse_src = -1;
            u->zx_reg = -1;
            u->pf_bool = false;
            u->yz = 0;
            u->mmx_in = false;
            vjoin_enter(u, &u->jv[i]);
            u->xset[i] = true;
            u->xat = -1;
        }
        in->code_start = u->nc;
        u->cur = in;
        if (in->landing) {
            xentry(u);
        }
        if ((in->op == XTD_CALL || in->op == XTD_CALLM) && in->ft > i &&
            u->x87d) {
            xlanding(u, in->ft, &u->vs.f);
        }
        if (in->landing && poll_all()) {
            poll(u, in->pc);        /* XTCG_DIRECT_POLL=all: landings poll */
        }
        deferred_before(u, in);
        for (int k = 0; k < u->ncopy; k++) {
            if (u->copy[k].head == i) {
                copy_chunks(u, &u->copy[k]);
            }
        }
        u->no_line = 0;
        u->vres = 0;
        records = u->records;
        folded = u->skip_next;
        if (u->skip_next) {
            u->skip_next = false;       /* folded into the previous one */
        } else if (fusable(u, i)) {
            in->code_end = u->nc;
            continue;
        } else if (!lower(u, in, i) && !u->overflow) {
            /* Not lowered: an exit from now on; compile again without it. */
            u->decline = "not lowered";
            u->decline_at = i;
            if (u->nexcl < ARRAY_SIZE(u->excl)) {
                u->excl_line[u->nexcl] = u->no_line;
                u->excl[u->nexcl++] = in->pc;
                u->redo = true;
            } else {
                /* An unfinished unit must not be used: decline it. */
                u->overflow = true;
            }
            return;
        }
        if (u->overflow) {
            return;             /* compile_fit takes fewer instructions */
        }
        if (unlikely(xtd_check_reads) && u->records == records && !folded &&
            in->op != XTD_LEA && in->op != XTD_NOP &&
            (in->d.op[0].has_ea || in->d.op[1].has_ea ||
             in->d.op[2].has_ea)) {
            fprintf(stderr, "MISMATCH no access for the memory operand at %"
                    VADDR_PRIx " (op %d)\n", in->pc, in->op);
        }
        in->code_end = u->nc;
        u->fuse_reg = u->fuse_src = -1;
        u->vres = 0;
        if (in->fdef & F_P) {
            u->pf_bool = in->op == XTD_UCOMI || in->op == XTD_COMI ||
                         in->op == XTD_SAHF || in->op == XTD_POPF ||
                         in->op == XTD_X87 ||
                         in->op == XTD_POPCNT ||
                         in->op == XTD_PTEST || in->op == XTD_VTESTP ||
                         in->op == XTD_PCMPESTRI ||
                         in->op == XTD_PCMPISTRI;
        }
        address_after(u, in);
        u->a_nown = 0;
        u->a_from = u->nc;
        if (!u->zx_set) {
            u->zx_reg = -1;
        }
        u->zx_set = false;
        /* The fall-through edge. */
        if (in->ft_done) {
            /* taken by its lowering */
        } else if (in->ft >= 0) {
            if (u->insn[in->ft].join) {
                normalize(u, in->ft);
            }
            if (in->ft != i + 1) {
                add_fix(u, 0, in->ft, -1, -1);
                emit(u, a64_b(0));
            }
        } else if (in->ft == -1) {
            branch_exit(u, 0, 0, xtd_pc(u, in->pc + in->len));
        }
        in->code_end = u->nc;
    }
    u->body_end = u->nc;

    stubs_out(u, 0);
    nstub = xtd_nstub;
    /*
     * Entries at joins other than the unit's (the run tool's): canonical
     * vectors into the join's state.
     */
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];
        XtdVState c;

        vcanon(&c);
        in->enter_at = i != u->entry_idx ? in->code_start
                       : poll_all() ? 2 : 0;
        if (i == u->entry_idx || !in->join || vjoin_eq(&c, &u->jv[i])) {
            continue;
        }
        in->enter_at = u->nc;
        u->vs = c;
        u->dfr = 0;
        u->c_normal = false;
        vnorm(u, &u->jv[i]);
        add_fix(u, 0, i, -1, -1);
        emit(u, a64_b(0));
    }
    stubs_out(u, nstub);        /* those entries' */
    if (u->vfail) {
        fprintf(stderr, "xtd: a vector state error outside lowering\n");
    }
    for (int r = 0; r < u->records; r++) {
        u->rec_word[r] = stub_word[u->rec_stub[r]];
    }
    if (u->nc & 1) {
        emit(u, 0xd503201f);        /* NOP, to align the pool */
    }
    lit_word = u->pool_at = u->nc;
    for (int k = 0; k < u->nlit; k++) {
        if (u->lit_mv[k]) {
            u->mov_at[u->nmov++] = u->nc;
        }
        if (u->lit_host[k]) {
            u->host_at[u->nhost++] = u->nc;
        }
        emit(u, (uint32_t)u->lit[k]);
        emit(u, (uint32_t)(u->lit[k] >> 32));
    }

    /* Resolve the branches and literal loads. */
    for (int f = 0; f < u->nfix; f++) {
        XtdFix *x = &u->fix[f];
        int to = x->to_insn >= 0 ? u->insn[x->to_insn].code_start
                 : x->to_stub >= 0 ? stub_word[x->to_stub]
                 : x->to_word >= 0 ? x->to_word
                 : lit_word + 2 * x->to_lit;
        int disp = (to - x->at) * 4;
        uint32_t w = u->code[x->at];

        switch (x->kind) {
        case 0:
            u->code[x->at] = dt_off("nopnext") ? a64_b(disp)
                             : a64_b_or_nop(disp);
            break;
        case 1:
        case 3:
            u->code[x->at] = (w & ~(0x7ffffu << 5)) |
                             (((disp >> 2) & 0x7ffff) << 5);
            break;
        case 2:
            u->code[x->at] = (w & ~(0x3fffu << 5)) |
                             (((disp >> 2) & 0x3fff) << 5);
            break;
        case 4:
            u->code[x->at] = a64_adr(w & 31, disp);
            break;
        case 5:
            u->code[x->at] = a64_bl(disp);
            break;
        }
    }

    /* A loop head whose back edge brings another vector state: take it. */
    for (int t = 0; t < u->n && u->jiter < 4; t++) {
        int j;

        if (!u->bst_set[t] || u->insn[t].landing ||
            vjoin_eq(&u->bst[t], &u->jv[t])) {
            continue;
        }
        for (j = 0; j < u->njst && u->jst_pc[j] != u->insn[t].pc; j++) {
            continue;
        }
        if (j == u->njst) {
            if (j == ARRAY_SIZE(u->jst_pc)) {
                continue;
            }
            u->jst_pc[u->njst++] = u->insn[t].pc;
        }
        u->jst[j] = u->bst[t];
        u->redo = true;
    }
    u->jiter += u->redo;
}


#if defined(CONFIG_USER_ONLY) || defined(CONFIG_LINUX)
/*
 * A build's fresh state: U zeroed, but for the arrays a build writes
 * before it reads them, which are most of U's size: the instructions
 * (each cleared when decoded), the code, fixes, literals and link points
 * (appended to, behind counts that compile resets), the join states (each
 * set for every instruction first; the back edges' behind bst_set) and
 * the records (appended to).
 */
static void unit_reset(XtdUnit *u)
{
    static const struct {
        size_t lo, hi;
    } keep[] = {
        { offsetof(XtdUnit, insn), offsetof(XtdUnit, n) },
        { offsetof(XtdUnit, code), offsetof(XtdUnit, nc) },
        { offsetof(XtdUnit, fix), offsetof(XtdUnit, nfix) },
        { offsetof(XtdUnit, lit), offsetof(XtdUnit, nlit) },
        { offsetof(XtdUnit, disp_at), offsetof(XtdUnit, ndisp) },
        { offsetof(XtdUnit, back_fast_at), offsetof(XtdUnit, nback) },
        { offsetof(XtdUnit, jv), offsetof(XtdUnit, bst_set) },
        { offsetof(XtdUnit, rec_at), offsetof(XtdUnit, nflt) },
    };
    size_t at = 0;

    for (int i = 0; i < ARRAY_SIZE(keep); i++) {
        memset((char *)u + at, 0, keep[i].lo - at);
        at = keep[i].hi;
    }
    memset((char *)u + at, 0, sizeof(*u) - at);
}
#endif

/*
 * Compile, excluding each instruction that isn't lowered, until none is.
 * Some instructions take many words (x87's above all), so that far fewer
 * than XTD_MAX_INSNS of them can go over one of the other limits: then
 * compile half as many, until they fit.  The rest gets units of its own.
 */
static void compile_fit(XtdUnit *u, vaddr entry)
{
    u->max_insns = XTD_MAX_INSNS;
    for (;;) {
        u->njst = u->jiter = 0;
        do {
            compile(u, entry);
        } while (u->redo);
        if (!u->overflow || u->n < 2) {
            break;
        }
        u->max_insns = MIN(u->max_insns, u->n) / 2;
    }
}

static void compile_unit(XtdUnit *u, vaddr entry)
{
    u->nexcl = 0;
    compile_fit(u, entry);
}

#ifdef CONFIG_USER_ONLY
/*
 * The module's interface: one unit at a time (the translation lock
 * serializes builds), built from BYTES (guest BASE .. BASE + SIZE).
 */
static XtdUnit xtd_built;

bool xtd_build(CPUX86State *env, uint32_t hflags, vaddr entry,
               const uint8_t *bytes, vaddr base, size_t size,
               const vaddr *excl, int nexcl,
               bool (*is_join)(vaddr pc, vaddr entry, bool *holds),
               XtdBuild *b)
{
    XtdUnit *u = &xtd_built;

    unit_reset(u);
    u->env = env;
    u->hflags = hflags;
    u->c32 = (hflags & HF_CS32_MASK) && !(hflags & HF_CS64_MASK);
    u->bytes = bytes;
    u->base = base;
    u->size = size;
    u->nexcl = MIN(nexcl, (int)ARRAY_SIZE(u->excl));
    memcpy(u->excl, excl, u->nexcl * sizeof(vaddr));
    xtd_unit_join = is_join;
    compile_fit(u, entry);
    xtd_unit_join = NULL;
    memset(b, 0, sizeof(*b));
    b->why = u->entry_idx < 0 ? "entry" : u->overflow ? "size"
             : u->vfail ? "vector" : NULL;
    if (b->why) {
        return false;
    }
    b->words = u->nc;
    b->insns = u->n;
    b->nrec = u->records;
    b->lo = u->insn[0].pc;
    b->x87 = u->has_x87 && !u->has_mm && !xtd_build_slow ? xtd_x87_key(env) : 0;
    b->hi = u->insn[u->n - 1].pc + u->insn[u->n - 1].len;
    for (int i = 0; i < u->n; i++) {
        b->nland += u->insn[i].landing;
        b->njoin += u->insn[i].join;
    }
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];

        /* Of the two, the displacement comes first. */
        in->disp_field = b->nfield;
        b->nfield += in->disp_mv != 0;
        in->imm_field = b->nfield;
        b->nfield += in->imm_mv != 0;
    }
    b->nhalf = u->nhalf;
    b->nlink = u->nlink;
    b->nstop_unit = count_stops(u, XTD_STOP_UNIT);
    b->nkept = u->nkept;
    return true;
}

int xtd_build_stores(CPUX86State *env, uint32_t hflags, vaddr entry,
                     const uint8_t *bytes, vaddr base, size_t size,
                     XtdStore st[XTD_STORES_MAX])
{
    XtdUnit *u = &xtd_built;
    int n = 0;

    if (!(hflags & HF_CS64_MASK)) {
        return 0;
    }
    xtd_build_check = xtd_build_slow = xtd_build_reloc = false;
    unit_reset(u);
    u->env = env;
    u->hflags = hflags;
    u->bytes = bytes;
    u->base = base;
    u->size = size;
    u->max_insns = XTD_MAX_INSNS;
    xtd_unit_join = NULL;
    discover(u, entry);
    for (int i = 0; i < u->n && n < XTD_STORES_MAX; i++) {
        const XtdInsn *in = &u->insn[i];
        const AddressParts *m = &in->d.mem;
        uint64_t addr = m->disp;

        if (in->op != XTD_MOV || !in->d.op[0].has_ea ||
            in->ds.aflag != MO_64 || in->ds.override >= 0 ||
            (m->base == R_ESP && m->index < 0)) {
            continue;
        }
        if (m->base >= 0) {
            addr += env->regs[m->base];
        }
        if (m->index >= 0) {
            addr += (uint64_t)env->regs[m->index] << m->scale;
        }
        st[n++] = (XtdStore) { .pc = in->pc, .addr = addr };
    }
    return n;
}

/* The unit just built, at DST: its branches to DISP and FAULT linked. */
bool xtd_build_emit(uint32_t *dst, uintptr_t disp, uintptr_t fault)
{
    XtdUnit *u = &xtd_built;
    intptr_t reach = 128 * MiB - 4;

    memcpy(dst, u->code, 4 * u->nc);
    for (int i = 0; i < u->ndisp + u->nflt; i++) {
        int at = i < u->ndisp ? u->disp_at[i] : u->flt_at[i - u->ndisp];
        intptr_t d = (intptr_t)(i < u->ndisp ? disp : fault) -
                     (intptr_t)(dst + at);

        if (d < -reach || d > reach) {
            return false;
        }
        dst[at] = a64_b(d);
    }
    return true;
}

/*
 * The unit just built, as compiled (xtd_build_emit's source): its code, the
 * words xtd_build_emit points at the dispatcher (*DISP) and at the fault
 * exit (*FLT).
 */
const uint32_t *xtd_build_code(const int **disp, int *ndisp,
                               const int **flt, int *nflt)
{
    XtdUnit *u = &xtd_built;

    *disp = u->disp_at;
    *ndisp = u->ndisp;
    *flt = u->flt_at;
    *nflt = u->nflt;
    return u->code;
}

/*
 * The words of the moving literals of the unit just built (*N of them),
 * and its literal pool's first word (*POOL), which ends the code.
 */
const int *xtd_build_moving(int *n, int *pool)
{
    *n = xtd_built.nmov;
    *pool = xtd_built.pool_at;
    return xtd_built.mov_at;
}

/* The words of its literals that are the host's addresses, *N of them. */
const int *xtd_build_host(int *n)
{
    *n = xtd_built.nhost;
    return xtd_built.host_at;
}

int xtd_build_fields(int insn, int *at)
{
    const XtdInsn *in = &xtd_built.insn[insn];
    int n = 0;

    if (in->disp_mv) {
        at[n++] = in->disp_mv;
    }
    if (in->imm_mv) {
        at[n++] = in->imm_mv;
    }
    return n;
}

void xtd_build_half(int k, int *word, int *field)
{
    const XtdHalf *h = &xtd_built.half[k];
    const XtdInsn *in = &xtd_built.insn[h->insn];

    *word = h->at;
    *field = h->imm ? in->imm_field : in->disp_field;
}

/* Record K of the unit just built. */
void xtd_build_record(int k, int *at, int *stub, int *insn, uint8_t *live)
{
    XtdUnit *u = &xtd_built;

    *at = u->rec_at[k];
    *stub = u->rec_word[k];
    *insn = u->rec_insn[k];
    *live = u->rec_live[k];
}

/* Linkable exit K of the unit just built: its branch's word, its RIP. */
void xtd_build_link(int k, int *word, vaddr *rip)
{
    XtdUnit *u = &xtd_built;

    *word = u->link_at[k];
    *rip = u->link_rip[k];
}

/* Return landing K of the unit just built: its RIP and word. */
void xtd_build_landing(int k, vaddr *rip, int *word)
{
    XtdUnit *u = &xtd_built;

    for (int i = 0; i < u->n; i++) {
        if (u->insn[i].landing && k-- == 0) {
            *rip = u->insn[i].pc;
            *word = u->insn[i].code_start;
            return;
        }
    }
    g_assert_not_reached();
}

/*
 * Join K of the unit just built (its entry, its landings and every other
 * join): its RIP and the word an entry at it starts at, the poll's for
 * the unit's own entry.
 */
vaddr xtd_build_insn(int k)
{
    return xtd_built.insn[k].pc;
}

int xtd_build_insn_len(int k)
{
    return xtd_built.insn[k].len;
}

int xtd_build_insn_word(int k)
{
    return xtd_built.insn[k].code_start;
}

int xtd_build_nmats(void)
{
    return MIN(xtd_built.deferred_mat, XTD_MAX_INSNS);
}

void xtd_build_mat(int k, int *word, int *why)
{
    *word = xtd_built.mat_at[k];
    *why = xtd_built.mat_why[k];
}

int xtd_build_ncfinv(void)
{
    return xtd_built.ncf;
}

void xtd_build_cfinv(int k, int *word, int *why)
{
    *word = xtd_built.cf_at[k];
    *why = xtd_built.cf_why[k];
}

int xtd_build_nexits(void)
{
    return xtd_nstub;
}

bool xtd_build_exit(int k, int *word, vaddr *rip, vaddr *src)
{
    const XtdStub *st = &xtd_stub[k];

    if (st->to_insn >= 0 || st->rec || st->x10) {
        return false;
    }
    *word = stub_word[k];
    *rip = st->rip;
    *src = st->src;
    return true;
}

void xtd_build_join(int k, vaddr *rip, int *word)
{
    XtdUnit *u = &xtd_built;

    for (int i = 0; i < u->n; i++) {
        if (u->insn[i].join && k-- == 0) {
            *rip = u->insn[i].pc;
            *word = i == u->entry_idx ? 0 : u->insn[i].enter_at;
            return;
        }
    }
    g_assert_not_reached();
}
#endif

static void report(XtdUnit *u, const char *name, vaddr entry)
{
    int body = u->body_end;
    int prev = 0;

    fprintf(stderr, "== unit %s at %" VADDR_PRIx ": %d guest insns, entry"
            " insn %d\n", name, entry, u->n, u->entry_idx);
    for (int i = 0; i < u->nexcl; i++) {
        fprintf(stderr, "   not lowered (an exit): %" VADDR_PRIx " (L%d)\n",
                u->excl[i], u->excl_line[i]);
    }
    fprintf(stderr, "   exits:");
    for (int i = 0; i < xtd_nstub; i++) {
        if (!xtd_stub[i].poll) {
            fprintf(stderr, " %" VADDR_PRIx, xtd_stub[i].rip);
        }
    }
    fprintf(stderr, "\n");
    fprintf(stderr, "   host words: main line %d (poll %d), stubs and pool %d;"
            " literals %d; records %d; MOVs fused %d; deferred flags"
            " materialized on the main line %d%s\n", body,
            poll_all() ? 2 : 0, u->nc - body,
            u->nlit, u->records, u->fused, u->deferred_mat,
            u->overflow ? "; OVER A LIMIT" : "");
    fprintf(stderr, "   vectors: records with XMM moved or reversed %d;"
            " SHA1NEXTEs materialized %d\n", u->vrecords, u->vmat);
    for (int i = 0; i < u->n; i++) {
        const XtdVState *t = &u->jv[i];
        XtdVState c;

        vcanon(&c);
        if (!u->insn[i].join || vjoin_eq(t, &c)) {
            continue;
        }
        fprintf(stderr, "   join %" VADDR_PRIx " state: xmm0-15 ",
                u->insn[i].pc);
        for (int n = 0; n < 16; n++) {
            fputc(t->x[n].form == VF_R ? 'R' : 'X', stderr);
        }
        for (int k = 0; k < XTD_VCACHE; k++) {
            if (t->c[k].what == VC_LIT) {
                fprintf(stderr, "; v%d {%" PRIx64 ", %" PRIx64 "}",
                        t->c[k].reg, t->c[k].lo, t->c[k].hi);
            } else if (t->c[k].what == VC_MASK) {
                fprintf(stderr, "; v%d pshufb mask of xmm%d (%c to %c)",
                        t->c[k].reg, t->c[k].src,
                        t->c[k].sin ? 'R' : 'X', t->c[k].sout ? 'R' : 'X');
            }
        }
        fprintf(stderr, "; entered at word %d\n", u->insn[i].enter_at);
    }
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];

        if (in->code_start > prev) {
            disas(stderr, u->code + prev, (in->code_start - prev) * 4);
        }
        fprintf(stderr, "  -- %" VADDR_PRIx "%s op %d live-after %02x: %d\n",
                in->pc, in->join ? " (join)" : "", in->op, in->flive,
                in->code_end - in->code_start);
        if (in->code_end > in->code_start) {
            disas(stderr, u->code + in->code_start,
                  (in->code_end - in->code_start) * 4);
        }
        prev = in->code_end;
    }
    fprintf(stderr, "  -- stubs, pool\n");
    disas(stderr, u->code + prev, (u->nc - prev) * 4);
}

void xtd_compile_tool(CPUX86State *env, uint32_t hflags, const char *file)
{
    FILE *f = fopen(file, "r");
    static char line[40000];
    static XtdUnit u;

    if (!f) {
        fprintf(stderr, "xtd: can't open %s\n", file);
        exit(1);
    }
    /* XTCG_DT_LINKABLE: static exits as the module builds them. */
    xtd_build_linkable = getenv("XTCG_DT_LINKABLE") != NULL;
    /* XTCG_DT_COUNTER: INT 0x81 as the Windows module builds it. */
    xtd_build_counter = getenv("XTCG_DT_COUNTER") != NULL;
    /*
     * XTCG_DT_CODE32=w|esp|guard: the regions are 32-bit code (CS32, SS32,
     * flat), built under that address policy; XTCG_DT_FAULTFLAGS: with
     * exact flags at a fault.
     */
    if (getenv("XTCG_DT_CODE32")) {
        const char *p = getenv("XTCG_DT_CODE32");

        hflags &= ~(HF_CS64_MASK | HF_LMA_MASK | HF_ADDSEG_MASK);
        hflags |= HF_CS32_MASK | HF_SS32_MASK | HF_PE_MASK;
        xtd_build_policy = !strcmp(p, "guard") ? XTD_POL_GUARD
                           : !strcmp(p, "esp") ? XTD_POL_ESP : XTD_POL_W;
    }
#if defined(CONFIG_LINUX) && defined(CONFIG_USER_ONLY)
    xtd_call_stub = (void *)(uintptr_t)xtd_call_asm;
#endif
    xtd_build_fault_flags = getenv("XTCG_DT_FAULTFLAGS") != NULL;
    while (fgets(line, sizeof(line), f)) {
        static char name[64], hex[36000];
        uint64_t base, entry;
        static uint8_t bytes[16384];
        size_t n = 0;

        if (sscanf(line, "%63s %" SCNx64 " %" SCNx64 " %35999s", name, &base,
                   &entry, hex) != 4) {
            continue;
        }
        for (const char *p = hex; p[0] && p[1] && n < sizeof(bytes);
             p += 2) {
            unsigned v;

            sscanf(p, "%2x", &v);
            bytes[n++] = v;
        }
        memset(&u, 0, sizeof(u));
        u.env = env;
        u.hflags = hflags;
        u.bytes = bytes;
        u.base = base;
        u.size = n;
        u.c32 = (hflags & HF_CS32_MASK) && !(hflags & HF_CS64_MASK);
        compile_unit(&u, entry);
        report(&u, name, entry);
    }
    fclose(f);
    exit(0);
}

#ifdef CONFIG_LINUX
/*
 * SUM (FNV-1a) folded over what a build made: the unit's words, its
 * records' places and stubs, its instructions' addresses and landings.
 * Two builders that agree on every unit agree on it.
 */
static uint64_t code_sum(uint64_t sum, const XtdUnit *u)
{
    const uint8_t *p;
    size_t n;

#define SUM(x, len) \
    for (p = (const uint8_t *)(x), n = (len); n; n--) { \
        sum = (sum ^ *p++) * 0x100000001b3ull; \
    }
    SUM(&u->nc, sizeof(u->nc));
    SUM(u->code, u->nc * sizeof(u->code[0]));
    SUM(&u->records, sizeof(u->records));
    SUM(u->rec_at, u->records * sizeof(u->rec_at[0]));
    SUM(u->rec_word, u->records * sizeof(u->rec_word[0]));
    SUM(u->rec_live, u->records * sizeof(u->rec_live[0]));
    for (int i = 0; i < u->n; i++) {
        SUM(&u->insn[i].pc, sizeof(u->insn[i].pc));
        SUM(&u->insn[i].landing, sizeof(u->insn[i].landing));
    }
#undef SUM
    return sum;
}

/*
 * The corpus tool (XTCG_DT_CORPUS=FILE, development): every entry of a
 * corpus (direct.h) built again; where units stop, and which lowering
 * declined, by instruction form, counted and weighted by the activations
 * of the unit the module built there.
 */
static bool has_modrm(const uint8_t *op, int n)
{
    uint8_t b = op[n - 1];

    if (n == 1) {
        return (b < 0x40 && (b & 7) < 4) || b == 0x63 || b == 0x69 ||
               b == 0x6b || (b >= 0x80 && b <= 0x8f) || b == 0xc0 ||
               b == 0xc1 || b == 0xc6 || b == 0xc7 ||
               (b >= 0xd0 && b <= 0xd3) || (b >= 0xd8 && b <= 0xdf) ||
               b == 0xf6 || b == 0xf7 || b == 0xfe || b == 0xff;
    }
    if (n == 3) {
        return true;
    }
    return !((b >= 0x05 && b <= 0x09) || b == 0x0b || b == 0x0e ||
             (b >= 0x30 && b <= 0x37) || b == 0x77 ||
             (b >= 0x80 && b <= 0x8f) || (b >= 0xa0 && b <= 0xa2) ||
             (b >= 0xa8 && b <= 0xaa) || (b >= 0xc8 && b <= 0xcf));
}

static bool is_group(const uint8_t *op, int n)
{
    static const uint8_t g1[] = {
        0x80, 0x81, 0x83, 0x8f, 0xc0, 0xc1, 0xc6, 0xc7, 0xd0, 0xd1, 0xd2,
        0xd3, 0xf6, 0xf7, 0xfe, 0xff,
    };
    static const uint8_t g2[] = {
        0x00, 0x01, 0x18, 0x71, 0x72, 0x73, 0xae, 0xba, 0xc7,
    };

    if (n == 1) {
        return memchr(g1, op[0], sizeof(g1));
    }
    return n == 2 && memchr(g2, op[1], sizeof(g2));
}

/* The form of the instruction at P: prefixes kept, REX.W, opcode, /reg. */
static void insn_key(const uint8_t *p, size_t avail, GString *k)
{
    size_t i = 0;
    bool w = false;
    int n;

    while (i < avail && i < 14) {
        uint8_t b = p[i];

        if (b == 0x66 || b == 0xf2 || b == 0xf3 || b == 0xf0 || b == 0x64 ||
            b == 0x65) {
            g_string_append_printf(k, "%02x ", b);
        } else if (TARGET_LONG_BITS == 64 && (b & 0xf0) == 0x40) {
            w = b & 8;
        } else if (b != 0x2e && b != 0x3e && b != 0x26 && b != 0x36) {
            break;
        }
        i++;
    }
    if (w) {
        g_string_append(k, "W ");
    }
    if (i + 3 >= avail) {
        g_string_append(k, "?");
        return;
    }
    n = p[i] != 0x0f ? 1 : p[i + 1] == 0x38 || p[i + 1] == 0x3a ? 3 : 2;
    for (int j = 0; j < n; j++) {
        g_string_append_printf(k, "%02x", p[i + j]);
    }
    if (has_modrm(p + i, n)) {
        uint8_t m = p[i + n];

        if (is_group(p + i, n)) {
            g_string_append_printf(k, "/%d", (m >> 3) & 7);
        }
        g_string_append(k, (m >> 6) == 3 ? " r" : " m");
    }
}

typedef struct XtdTally {
    uint64_t n, w;
    vaddr pc;
    uint8_t bytes[15];
} XtdTally;

/*
 * XTCG_DT_CORPUS_REGIONS=FILE: for each form lowered inside a unit, the
 * XTD_PICK units with the most activations that hold it, written to FILE
 * as the run tool's regions (each unit once).
 */
#define XTD_PICK 3

typedef struct XtdPick {
    uint64_t w[XTD_PICK];
    guint e[XTD_PICK];          /* the entry's index */
    int n;
} XtdPick;

static void pick(GHashTable *h, const char *key, uint64_t w, guint e)
{
    XtdPick *p = g_hash_table_lookup(h, key);
    int k;

    if (!p) {
        p = g_new0(XtdPick, 1);
        g_hash_table_insert(h, g_strdup(key), p);
    }
    for (k = 0; k < p->n; k++) {
        if (p->e[k] == e) {
            return;
        }
    }
    if (p->n < XTD_PICK) {
        k = p->n++;
    } else {
        k = 0;
        for (int j = 1; j < XTD_PICK; j++) {
            if (p->w[j] < p->w[k]) {
                k = j;
            }
        }
        if (p->w[k] >= w) {
            return;
        }
    }
    p->w[k] = w;
    p->e[k] = e;
}

static void tally(GHashTable *h, const char *key, uint64_t w, vaddr pc,
                  const uint8_t *p, size_t avail)
{
    XtdTally *t = g_hash_table_lookup(h, key);

    if (!t) {
        t = g_new0(XtdTally, 1);
        t->pc = pc;
        memcpy(t->bytes, p, MIN(avail, sizeof(t->bytes)));
        g_hash_table_insert(h, g_strdup(key), t);
    }
    t->n++;
    t->w += w;
}

static gint tally_cmp(gconstpointer a, gconstpointer b, gpointer h)
{
    const XtdTally *x = g_hash_table_lookup(h, *(char *const *)a);
    const XtdTally *y = g_hash_table_lookup(h, *(char *const *)b);

    return x->n < y->n ? 1 : x->n > y->n ? -1 : 0;
}

static void tally_print(GHashTable *h, const char *title, int top)
{
    guint n;
    gpointer *keys = g_hash_table_get_keys_as_array(h, &n);

    g_qsort_with_data(keys, n, sizeof(gpointer), tally_cmp, h);
    fprintf(stderr, "%s (%u forms): count, weighted, form, reason, a"
            " sample\n", title, n);
    for (guint i = 0; i < n && i < top; i++) {
        const XtdTally *t = g_hash_table_lookup(h, keys[i]);

        fprintf(stderr, "  %7" PRIu64 " %12" PRIu64 "  %-28s %" VADDR_PRIx
                " ", t->n, t->w, (char *)keys[i], t->pc);
        for (int j = 0; j < sizeof(t->bytes); j++) {
            fprintf(stderr, "%02x", t->bytes[j]);
        }
        fprintf(stderr, "\n");
    }
    g_free(keys);
}

/*
 * The corpus tool's overlap analysis (XTCG_DT_CORPUS_OVERLAP): the joins
 * and instructions of the units built so far, and where they stopped.
 */
static GHashTable *ov_joins, *ov_cover, *ov_stops, *ov_prev;

static GHashTable **ov_ins;   /* by corpus entry: the unit's instructions */

static bool ov_is_join(vaddr pc, vaddr entry, bool *holds)
{
    uint64_t k = pc;
    guint e = GPOINTER_TO_UINT(g_hash_table_lookup(ov_joins, &k));

    if (e) {
        k = entry;
        *holds = g_hash_table_contains(ov_ins[e - 1], &k);
    }
    return e != 0;
}

static void ov_add(GHashTable *h, vaddr pc, guint v)
{
    uint64_t k = pc, *key;

    if (!g_hash_table_contains(h, &k)) {
        key = g_new(uint64_t, 1);
        *key = pc;
        g_hash_table_insert(h, key, GUINT_TO_POINTER(v));
    }
}

void xtd_corpus_tool(CPUX86State *env, const char *file)
{
    static const char *const cls_name[5] = {
        "fresh", "an earlier unit's join", "inside an earlier unit's block",
        "an earlier unit's size stop", "an earlier unit's other stop",
    };
    const char *ov = getenv("XTCG_DT_CORPUS_OVERLAP");
    bool ov_join = ov && !strcmp(ov, "join");
    uint64_t cls[5] = { 0 }, cls_w[5] = { 0 }, dup = 0, side = 0, side_w = 0;
    uint64_t kept = 0, kept_insns = 0;
    bool holds;
    GHashTable *ov_mid = g_hash_table_new(g_str_hash, g_str_equal);
    static const char *const stop_name[XTD_STOP__MAX] = {
        "op", "declined", "window", "size", "decode", "unit", "pad",
    };
    FILE *f = fopen(file, "rb");
    GHashTable *pages = g_hash_table_new(g_int64_hash, g_int64_equal);
    GHashTable *acts = g_hash_table_new(g_int64_hash, g_int64_equal);
    GHashTable *seen = g_hash_table_new(g_int64_hash, g_int64_equal);
    GHashTable *at_entry = g_hash_table_new(g_str_hash, g_str_equal);
    GHashTable *inside = g_hash_table_new(g_str_hash, g_str_equal);
    GArray *ents = g_array_new(false, false, sizeof(XtdCorpusRec));
    static uint8_t bytes[2 * 4096];
    static XtdUnit u;
    uint64_t stops[XTD_STOP__MAX] = { 0 }, built = 0, insns = 0, words = 0;
    uint64_t why[4] = { 0 }, us = 0, sum = 0xcbf29ce484222325ull;
    XtdCorpusRec r;
    GString *k = g_string_new(NULL);
    const char *rfile = getenv("XTCG_DT_CORPUS_REGIONS");
    const char *pc_env = getenv("XTCG_DT_CORPUS_PC");
    vaddr pc_only = pc_env ? g_ascii_strtoull(pc_env, NULL, 16) : 0;
    GHashTable *picks = g_hash_table_new(g_str_hash, g_str_equal);

    /* XTCG_DT_LINKABLE: static exits as the module builds them. */
    xtd_build_linkable = getenv("XTCG_DT_LINKABLE") != NULL;
    /* XTCG_DT_COUNTER: INT 0x81 as the Windows module builds it. */
    xtd_build_counter = getenv("XTCG_DT_COUNTER") != NULL;
    if (!f) {
        fprintf(stderr, "xtd: can't open %s\n", file);
        exit(1);
    }
    while (fread(&r, sizeof(r), 1, f) == 1) {
        if (r.tag == 'P') {
            uint64_t *key = g_new(uint64_t, 2);
            uint8_t *pg = g_malloc(4096);

            if (fread(pg, 4096, 1, f) != 1) {
                break;
            }
            key[0] = r.addr;
            g_hash_table_insert(pages, key, pg);
        } else if (r.tag == 'E') {
            if (!g_hash_table_contains(seen, &r.addr)) {
                uint64_t *key = g_new(uint64_t, 1);

                *key = r.addr;
                g_hash_table_add(seen, key);
                g_array_append_val(ents, r);
            }
        } else if (r.tag == 'A') {
            uint64_t *key = g_new(uint64_t, 2);
            uint64_t *old = g_hash_table_lookup(acts, &r.addr);

            if (old) {
                *old += r.n;
            } else {
                key[0] = r.addr;
                key[1] = r.n;
                g_hash_table_insert(acts, key, key + 1);
            }
        }
    }
    fclose(f);
    if (ov) {
        ov_joins = g_hash_table_new(g_int64_hash, g_int64_equal);
        ov_ins = g_new0(GHashTable *, ents->len);
        ov_cover = g_hash_table_new(g_int64_hash, g_int64_equal);
        ov_stops = g_hash_table_new(g_int64_hash, g_int64_equal);
        ov_prev = g_hash_table_new(g_int64_hash, g_int64_equal);
        xtd_unit_join = ov_join ? ov_is_join : NULL;
    }
    for (guint e = 0; e < ents->len; e++) {
        XtdCorpusRec *er = &g_array_index(ents, XtdCorpusRec, e);
        vaddr base = er->addr & ~(vaddr)4095;
        uint64_t second = base + 4096;
        uint8_t *p0 = g_hash_table_lookup(pages, &base);
        uint8_t *p1 = g_hash_table_lookup(pages, &second);
        size_t size = er->n + (er->addr - base);
        uint64_t *a = g_hash_table_lookup(acts, &er->addr);
        uint64_t wgt = a ? *a : 0;
        int64_t t0;

        if (!p0 || (size > 4096 && !p1)) {
            continue;
        }
        memcpy(bytes, p0, 4096);
        if (size > 4096) {
            memcpy(bytes + 4096, p1, 4096);
        }
        if (ov_join && ov_is_join(er->addr, 0, &holds)) {
            /* Entered at the earlier unit's join: nothing built. */
            side++;
            side_w += wgt;
            continue;
        }
        t0 = g_get_monotonic_time();
        unit_reset(&u);
        u.env = env;
        u.hflags = er->hflags;
        u.bytes = bytes;
        u.base = base;
        u.size = size;
        compile_unit(&u, er->addr);
        us += g_get_monotonic_time() - t0;
        if (u.entry_idx < 0 || u.overflow || u.vfail) {
            /* Declined: the form at the entry, if that's why. */
            why[u.entry_idx < 0 ? 0 : u.overflow ? 1 : 2]++;
            if (u.entry_idx < 0) {
                int line = -1;

                for (int i = 0; i < u.nexcl; i++) {
                    if (u.excl[i] == er->addr) {
                        line = u.excl_line[i];
                    }
                }
                g_string_truncate(k, 0);
                insn_key(bytes + (er->addr - base), base + size - er->addr,
                         k);
                g_string_append_printf(k, line >= 0 ? " L%d" : " op", line);
                tally(at_entry, k->str, 1, er->addr,
                      bytes + (er->addr - base), base + size - er->addr);
            }
            continue;
        }
        if (pc_only && !rfile && find_insn(&u, pc_only) >= 0) {
            /* XTCG_DT_CORPUS_PC without regions: each unit holding it */
            fprintf(stderr, "unit %u at %" VADDR_PRIx ": %d insns %"
                    VADDR_PRIx "-%" VADDR_PRIx ", kept %d (%d insns);"
                    " stops:", e, er->addr, u.n, u.insn[0].pc,
                    u.insn[u.n - 1].pc + u.insn[u.n - 1].len, u.nkept,
                    u.nkept_insns);
            for (int i = 0; i < u.nstop; i++) {
                fprintf(stderr, " %" VADDR_PRIx ":%s", u.stop_pc[i],
                        stop_name[u.stop_kind[i]]);
            }
            fprintf(stderr, "\n");
        }
        built++;
        sum = code_sum(sum, &u);
        insns += u.n;
        kept += u.nkept;
        kept_insns += u.nkept_insns;
        words += u.nc;
        if (ov) {
            uint64_t ok = er->addr;
            gpointer sv;
            int c = ov_is_join(er->addr, 0, &holds) ? 1
                    : g_hash_table_contains(ov_cover, &ok) ? 2
                    : (sv = g_hash_table_lookup(ov_stops, &ok)) == NULL ? 0
                    : GPOINTER_TO_UINT(sv) == XTD_STOP_SIZE + 1 ? 3 : 4;

            cls[c]++;
            cls_w[c] += wgt;
            if (c == 2) {
                /* What falls through to it in the earlier unit. */
                vaddr pp = GPOINTER_TO_UINT(g_hash_table_lookup(ov_prev, &ok));
                vaddr ppc = er->addr - pp, pb = ppc & ~(vaddr)4095;
                uint8_t *pg = g_hash_table_lookup(pages, &pb);

                g_string_truncate(k, 0);
                if (pp && pg) {
                    insn_key(pg + (ppc - pb), 4096 - (ppc - pb), k);
                    if ((er->addr & 4095) < pp) {
                        g_string_append(k, " (crosses a page)");
                    }
                } else {
                    g_string_append(k, "?");
                }
                if (pp && pg) {
                    tally(ov_mid, k->str, wgt, ppc, pg + (ppc - pb),
                          4096 - (ppc - pb));
                } else {
                    tally(ov_mid, k->str, wgt, er->addr,
                          bytes + (er->addr - base), base + size - er->addr);
                }
            }
            ov_ins[e] = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                              g_free, NULL);
            for (int i = 0; i < u.n; i++) {
                ok = u.insn[i].pc;
                ov_add(ov_ins[e], ok, 1);
                dup += g_hash_table_contains(ov_cover, &ok);
                ov_add(ov_cover, u.insn[i].pc, e + 1);
                if (i > 0 && u.insn[i - 1].ft == i) {
                    ov_add(ov_prev, u.insn[i].pc, u.insn[i - 1].len);
                }
                if (u.insn[i].join) {
                    ov_add(ov_joins, u.insn[i].pc, e + 1);
                }

            }
            for (int i = 0; i < u.nstop; i++) {
                ov_add(ov_stops, u.stop_pc[i], u.stop_kind[i] + 1);
            }
        }
        for (int i = 0; rfile && i < u.n; i++) {
            vaddr pc = u.insn[i].pc;

            g_string_truncate(k, 0);
            if (pc_only) {
                /* XTCG_DT_CORPUS_PC: every unit holding that instruction */
                if (pc != pc_only) {
                    continue;
                }
                g_string_printf(k, "%u", e);
            } else {
                insn_key(bytes + (pc - base), base + size - pc, k);
            }
            pick(picks, k->str, wgt, e);
        }
        for (int i = 0; i < u.nstop; i++) {
            vaddr pc = u.stop_pc[i];
            int kind = u.stop_kind[i];

            stops[kind]++;
            if (kind != XTD_STOP_OP && kind != XTD_STOP_EXCL) {
                continue;
            }
            g_string_truncate(k, 0);
            insn_key(bytes + (pc - base), base + size - pc, k);
            if (kind == XTD_STOP_EXCL) {
                for (int j = 0; j < u.nexcl; j++) {
                    if (u.excl[j] == pc) {
                        g_string_append_printf(k, " L%d", u.excl_line[j]);
                    }
                }
            } else {
                g_string_append(k, " op");
            }
            tally(inside, k->str, wgt, pc, bytes + (pc - base),
                  base + size - pc);
        }
    }
    fprintf(stderr, "corpus: %u entries; built %" PRIu64 " (guest insns %"
            PRIu64 ", words %" PRIu64 "); declined: entry %" PRIu64
            ", size %" PRIu64 ", vector %" PRIu64 "; compiling %" PRIu64
            " ms; code sum %016" PRIx64 "\n", ents->len, built, insns, words,
            why[0], why[1], why[2], us / 1000, sum);
    fprintf(stderr, "stops inside units:");
    for (int i = 0; i < XTD_STOP__MAX; i++) {
        fprintf(stderr, " %s %" PRIu64, stop_name[i], stops[i]);
    }
    fprintf(stderr, "\n");
    if (ov) {
        uint64_t distinct = g_hash_table_size(ov_cover);

        fprintf(stderr, "overlap (%s): units %" PRIu64 ", guest insns %" PRIu64
                ", distinct %" PRIu64 " (%.2f each), already covered %" PRIu64
                "; entered at an earlier unit's join instead %" PRIu64
                " (activations %" PRIu64 "); joins %u\n",
                ov_join ? "join" : "as built", built, insns, distinct,
                distinct ? (double)insns / distinct : 0, dup, side, side_w,
                g_hash_table_size(ov_joins));
        fprintf(stderr, "  paths kept past a join, leading back: %" PRIu64
                " (guest insns %" PRIu64 ")\n", kept, kept_insns);
        for (int c = 0; c < 5; c++) {
            fprintf(stderr, "  entries at %s: %" PRIu64 " (activations %"
                    PRIu64 ")\n", cls_name[c], cls[c], cls_w[c]);
        }
        tally_print(ov_mid, "entries inside a block: the instruction before",
                    40);
    }
    tally_print(at_entry, "declined at the entry", 60);
    tally_print(inside, "stops inside units (op, declined)", 80);
    if (rfile) {
        FILE *o = fopen(rfile, "w");
        GHashTableIter it;
        gpointer key, val;
        GHashTable *done = g_hash_table_new(g_direct_hash, g_direct_equal);

        g_hash_table_iter_init(&it, picks);
        while (o && g_hash_table_iter_next(&it, &key, &val)) {
            const XtdPick *p = val;

            for (int j = 0; j < p->n; j++) {
                XtdCorpusRec *er = &g_array_index(ents, XtdCorpusRec,
                                                  p->e[j]);
                vaddr base = er->addr & ~(vaddr)4095;
                uint64_t second = base + 4096;
                size_t size = er->n + (er->addr - base);
                uint8_t *p0 = g_hash_table_lookup(pages, &base);
                uint8_t *p1 = g_hash_table_lookup(pages, &second);

                if (g_hash_table_contains(done, GUINT_TO_POINTER(p->e[j]))) {
                    continue;
                }
                g_hash_table_add(done, GUINT_TO_POINTER(p->e[j]));
                fprintf(o, "c%" VADDR_PRIx " %" VADDR_PRIx " %" VADDR_PRIx
                        " ", er->addr, base, er->addr);
                for (size_t b = 0; b < size; b++) {
                    fprintf(o, "%02x", b < 4096 ? p0[b] : p1[b - 4096]);
                }
                fprintf(o, "\n");
            }
        }
        fprintf(stderr, "regions: %u units for %u forms\n",
                g_hash_table_size(done), g_hash_table_size(picks));
        if (o) {
            fclose(o);
        }
    }
    exit(0);
}
#endif

#if defined(CONFIG_LINUX) && defined(CONFIG_USER_ONLY)
#include <sys/mman.h>
#include "user/guest-host.h"
#include "user/mmap.h"
#include "accel/tcg/cpu-loop.h"
#include "exec/target_page.h"
#include "qemu/memalign.h"
#include "fpu/softfloat.h"
#include "../host-fpenv.h"

/*
 * The run tool (XTCG_DT_RUN=FILE, a development aid; qemu-x86_64 for
 * 64-bit code, qemu-i386 for 32-bit):
 * each region's unit run from random states and compared with TCG, which
 * single-steps the same instructions from the same state.  Three runs per
 * state: the entry poll firing (nothing executes); the first back edge's
 * poll firing; N back edges taken (N 2-16, counted by a thunk in place of
 * each back edge's fast-path branch, so the loop head is reached with the
 * flags as the back edge leaves them).  Compared: the 16 GPRs, XMM0-15,
 * RIP, the flags the executed path left defined, and the scratch memory.
 */

/*
 * Softfloat's exception flags as MXCSR shows them to the guest (as
 * update_mxcsr_from_sse_status maps them): a helper's detail flags (an
 * input flushed, an SNaN's invalid) aren't guest state.
 */
/* Softfloat's rounding mode and flush modes, for comparison. */
static int fp_mode(const float_status *s)
{
    return get_float_rounding_mode(s) | get_flush_to_zero(s) << 3 |
           get_flush_inputs_to_zero(s) << 4;
}

static int fx_mxcsr(int f)
{
    enum { IE = 1, DE = 2, ZE = 4, OE = 8, UE = 16, PE = 32 };

    return (f & float_flag_invalid ? IE : 0) |
           (f & float_flag_input_denormal_used ? DE : 0) |
           (f & float_flag_divbyzero ? ZE : 0) |
           (f & float_flag_overflow ? OE : 0) |
           (f & float_flag_underflow ? UE : 0) |
           (f & float_flag_inexact ? PE : 0) |
           (f & float_flag_output_denormal_flushed ? UE | PE : 0);
}

typedef struct XtdState {
    uint64_t r[16];
    uint64_t rip, nzcv, pf, af;
    uint64_t ring;                  /* x17, the direct ring's top */
    uint64_t pad;
    uint64_t x[32];                 /* XMM0-15, low quadword first (+176) */
    uint64_t y[32];                 /* their upper halves (env's) */
} XtdState;


/* Set by xtd_exit_hit_asm: the run left through a landing (a hit). */
uint32_t xtd_hit;

/*
 * Enter a unit: X0 the state, X1 the code, X2 env (x28).  A stub leaves
 * through xtd_exit_asm with the next RIP in x10.  sp is the unit's
 * untouched; the state's address is kept at [sp, #112], d8-d15 at
 * [sp, #128].
 */
asm(
    "   .text\n"
    "   .p2align 4\n"
    "   .globl xtd_enter_asm\n"
    "   .hidden xtd_enter_asm\n"
    "   .type xtd_enter_asm, %function\n"
    "xtd_enter_asm:\n"
    "   hint #34\n"
    "   stp x29, x30, [sp, #-192]!\n"
    "   stp x19, x20, [sp, #16]\n"
    "   stp x21, x22, [sp, #32]\n"
    "   stp x23, x24, [sp, #48]\n"
    "   stp x25, x26, [sp, #64]\n"
    "   stp x27, x28, [sp, #80]\n"
    "   str x0, [sp, #112]\n"
    "   stp d8, d9, [sp, #128]\n"
    "   stp d10, d11, [sp, #144]\n"
    "   stp d12, d13, [sp, #160]\n"
    "   stp d14, d15, [sp, #176]\n"
    "   ldp q0, q1, [x0, #176]\n"
    "   ldp q2, q3, [x0, #208]\n"
    "   ldp q4, q5, [x0, #240]\n"
    "   ldp q6, q7, [x0, #272]\n"
    "   ldp q8, q9, [x0, #304]\n"
    "   ldp q10, q11, [x0, #336]\n"
    "   ldp q12, q13, [x0, #368]\n"
    "   ldp q14, q15, [x0, #400]\n"
    "   mov x28, x2\n"
    "   mov x16, x1\n"
    "   ldr x10, [x0, #136]\n"
    "   msr nzcv, x10\n"
    "   ldr x9, [x0, #144]\n"
    "   ldr x24, [x0, #152]\n"
    "   ldr x17, [x0, #160]\n"
    "   ldr x8, [x0, #0]\n"
    "   ldr x1, [x0, #16]\n"
    "   ldr x27, [x0, #24]\n"
    "   ldr x23, [x0, #32]\n"
    "   ldr x29, [x0, #40]\n"
    "   ldr x25, [x0, #48]\n"
    "   ldr x26, [x0, #56]\n"
    "   ldp x2, x3, [x0, #64]\n"
    "   ldp x4, x5, [x0, #80]\n"
    "   ldp x19, x20, [x0, #96]\n"
    "   ldp x21, x22, [x0, #112]\n"
    "   ldr x0, [x0, #8]\n"
    "   br x16\n"
    "   .size xtd_enter_asm, . - xtd_enter_asm\n"
    "   .p2align 4\n"
    "   .globl xtd_exit_asm\n"
    "   .hidden xtd_exit_asm\n"
    "   .type xtd_exit_asm, %function\n"
    "xtd_exit_asm:\n"
    "   hint #36\n"
    "   ldr x11, [sp, #112]\n"
    "   str x8, [x11, #0]\n"
    "   str x0, [x11, #8]\n"
    "   str x1, [x11, #16]\n"
    "   str x27, [x11, #24]\n"
    "   str x23, [x11, #32]\n"
    "   str x29, [x11, #40]\n"
    "   str x25, [x11, #48]\n"
    "   str x26, [x11, #56]\n"
    "   stp x2, x3, [x11, #64]\n"
    "   stp x4, x5, [x11, #80]\n"
    "   stp x19, x20, [x11, #96]\n"
    "   stp x21, x22, [x11, #112]\n"
    "   str x10, [x11, #128]\n"
    "   mrs x12, nzcv\n"
    "   str x12, [x11, #136]\n"
    "   str x9, [x11, #144]\n"
    "   str x24, [x11, #152]\n"
    "   str x17, [x11, #160]\n"
    "   stp q0, q1, [x11, #176]\n"
    "   stp q2, q3, [x11, #208]\n"
    "   stp q4, q5, [x11, #240]\n"
    "   stp q6, q7, [x11, #272]\n"
    "   stp q8, q9, [x11, #304]\n"
    "   stp q10, q11, [x11, #336]\n"
    "   stp q12, q13, [x11, #368]\n"
    "   stp q14, q15, [x11, #400]\n"
    "   ldp d8, d9, [sp, #128]\n"
    "   ldp d10, d11, [sp, #144]\n"
    "   ldp d12, d13, [sp, #160]\n"
    "   ldp d14, d15, [sp, #176]\n"
    "   ldp x19, x20, [sp, #16]\n"
    "   ldp x21, x22, [sp, #32]\n"
    "   ldp x23, x24, [sp, #48]\n"
    "   ldp x25, x26, [sp, #64]\n"
    "   ldp x27, x28, [sp, #80]\n"
    "   ldp x29, x30, [sp], #192\n"
    "   ret\n"
    "   .size xtd_exit_asm, . - xtd_exit_asm\n"
    "   .p2align 4\n"
    "   .globl xtd_exit_hit_asm\n"
    "   .hidden xtd_exit_hit_asm\n"
    "   .type xtd_exit_hit_asm, %function\n"
    "xtd_exit_hit_asm:\n"
    "   hint #36\n"
    "   adrp x11, xtd_hit\n"
    "   mov w12, #1\n"
    "   str w12, [x11, :lo12:xtd_hit]\n"
    "   b xtd_exit_asm\n"
    "   .size xtd_exit_hit_asm, . - xtd_exit_hit_asm\n"
    /*
     * The call stub (xtd_call_stub): direct-asm.S's (whose registers
     * include direct-asm32.S's), then every other register the AAPCS64
     * lets a callee change poisoned, so that a unit relying on one fails.
     */
    "   .p2align 4\n"
    "   .globl xtd_call_asm\n"
    "   .hidden xtd_call_asm\n"
    "   .type xtd_call_asm, %function\n"
    "xtd_call_asm:\n"
    "   hint #34\n"
    "   stp x29, x30, [sp, #-352]!\n"
    "   stp x0, x1, [sp, #16]\n"
    "   stp x8, x9, [sp, #32]\n"
    "   mrs x8, nzcv\n"
    "   stp x17, x8, [sp, #48]\n"
    "   stp q0, q1, [sp, #64]\n"
    "   stp q2, q3, [sp, #96]\n"
    "   stp q4, q5, [sp, #128]\n"
    "   stp q6, q7, [sp, #160]\n"
    "   stp q8, q9, [sp, #192]\n"
    "   stp q10, q11, [sp, #224]\n"
    "   stp q12, q13, [sp, #256]\n"
    "   stp q14, q15, [sp, #288]\n"
    "   stp x2, x3, [sp, #320]\n"
    "   stp x4, x5, [sp, #336]\n"
    "   mov x0, x28\n"
    "   mov x1, x12\n"
    "   mov x2, x13\n"
    "   blr x10\n"
    "   mov x12, x0\n"
    "   mov x2, #0x5a5a\n"
    "   movk x2, #0xdead, lsl #48\n"
    "   .irp r, 6, 7, 10, 11, 13, 14, 15, 16\n"
    "   mov x\\r, x2\n"
    "   .endr\n"
    "   .irp r, 16, 17, 18, 19, 20, 21, 22, 23\n"
    "   movi v\\r\\().16b, #0xa5\n"
    "   .endr\n"
    "   .irp r, 24, 25, 26, 27, 28, 29, 30, 31\n"
    "   movi v\\r\\().16b, #0xa5\n"
    "   .endr\n"
    "   ldp q8, q9, [sp, #192]\n"
    "   ldp q10, q11, [sp, #224]\n"
    "   ldp q12, q13, [sp, #256]\n"
    "   ldp q14, q15, [sp, #288]\n"
    "   ldp x2, x3, [sp, #320]\n"
    "   ldp x4, x5, [sp, #336]\n"
    "   ldp q0, q1, [sp, #64]\n"
    "   ldp q2, q3, [sp, #96]\n"
    "   ldp q4, q5, [sp, #128]\n"
    "   ldp q6, q7, [sp, #160]\n"
    "   ldp x17, x8, [sp, #48]\n"
    "   msr nzcv, x8\n"
    "   ldp x8, x9, [sp, #32]\n"
    "   ldp x0, x1, [sp, #16]\n"
    "   ldp x29, x30, [sp], #352\n"
    "   ret\n"
    "   .size xtd_call_asm, . - xtd_call_asm\n"
);

/*
 * The scratch memory, guest: at 8 GiB, or at 1 GiB for 32-bit code.
 * Under qemu-i386 the regions are 32-bit code, built under the address
 * policy XTCG_DT_CODE32=w|esp|guard (guard by default): EAX-EDI and
 * pointers 32 bits wide, the stack's slots 4 bytes, XMM0-7.  The state's
 * other registers are loaded as zero and not compared: in 32-bit units
 * their host registers hold no guest state.
 */
static uint64_t xtd_scr = 0x200000000ull;
static bool xtd_rt32;
#define XTD_SCR         xtd_scr
#define XTD_SCR_SIZE    (1u << 20)
#define XTD_ARITH       (CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C)
/* x28 within the fake env, after a CPUState as env_cpu() has it */
#define XTD_FENV_AT     ROUND_UP(sizeof(CPUState), 64)
#define XTD_FENV_COUNT  8                   /* the back-edge counter */

static uint64_t xtd_rng;

static uint64_t rnd(void)
{
    xtd_rng ^= xtd_rng >> 12;
    xtd_rng ^= xtd_rng << 25;
    xtd_rng ^= xtd_rng >> 27;
    return xtd_rng * 0x2545f4914f6cdd1dull;
}

/*
 * A value: a pointer into the scratch (PTR percent, mostly 16-byte
 * aligned), else mostly small integers.  MEM: a memory word, whose small
 * values are two 32-bit halves (fields as well as pointers).
 */
static uint64_t rnd_val(unsigned ptr, bool mem)
{
    /* Sign and width boundaries, where overflow and carries change. */
    static const uint64_t edge[] = {
        0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000,
        0xffffffff, 0x7fffffffffffffffull, 0x8000000000000000ull, 0,
    };
    unsigned k = rnd() % 100;

    if (k < ptr) {
        uint64_t p = XTD_SCR + 0x1000 + rnd() % (XTD_SCR_SIZE - 0x2000);

        return rnd() % 4 ? p & ~15ull : p;
    } else if (!mem && k < ptr + (100 - ptr) * 15 / 100) {
        return edge[rnd() % ARRAY_SIZE(edge)] + rnd() % 3 - 1;
    } else if (k < ptr + (100 - ptr) * 6 / 10) {
        return mem ? (rnd() % 16) | (rnd() % 16) << 32 : rnd() % 64;
    } else if (k < ptr + (100 - ptr) * 7 / 10) {
        return mem ? (uint32_t)-(rnd() % 16) : -(rnd() % 64);
    } else if (k < ptr + (100 - ptr) * 85 / 100) {
        return (uint32_t)rnd();
    }
    return rnd();
}

/*
 * A floating point value's bits: a double (half the time) or two floats,
 * mostly the values where results and flags change: zeros, infinities,
 * quiet and signaling NaNs, denormals, the integer conversions' limits,
 * halves (rounding); else of moderate magnitude.
 */
static uint64_t rnd_fp32(void)
{
    static const uint32_t edge[] = {
        0, 0x80000000, 0x3f800000, 0xbfc00000, 0x40200000, 0x3f000000,
        0x7f800000, 0xff800000, 0x7fc00000, 0xffc00000, 0x7f800001,
        0x7fa00000, 1, 0x007fffff, 0x00800000, 0x80000001, 0x7f7fffff,
        0x4f000000, 0xcf000000, 0x4effffff, 0xcf000001, 0x5f000000,
        0xdf000000, 0x5effffff,
    };

    if (rnd() % 2) {
        return edge[rnd() % ARRAY_SIZE(edge)];
    }
    return (rnd() & 0x807fffff) | (uint32_t)(127 - 30 + rnd() % 61) << 23;
}

static uint64_t rnd_fp(void)
{
    static const uint64_t edge[] = {
        0, 0x8000000000000000ull, 0x3ff0000000000000ull,
        0xbff8000000000000ull, 0x4004000000000000ull, 0x3fe0000000000000ull,
        0x7ff0000000000000ull, 0xfff0000000000000ull, 0x7ff8000000000000ull,
        0xfff8000000000000ull, 0x7ff0000000000001ull, 0x7ff4000000000000ull,
        1, 0x000fffffffffffffull, 0x0010000000000000ull,
        0x8000000000000001ull, 0x7fefffffffffffffull, 0x41e0000000000000ull,
        0xc1e0000000000000ull, 0x41dfffffffe00000ull, 0xc1e0000000200000ull,
        0x43e0000000000000ull, 0xc3e0000000000000ull, 0x43dfffffffffffffull,
        0x3fd5555555555555ull, 0x36a0000000000000ull,
    };

    if (rnd() % 2) {
        return rnd_fp32() | rnd_fp32() << 32;
    }
    if (rnd() % 2) {
        return edge[rnd() % ARRAY_SIZE(edge)];
    }
    return (rnd() & 0x800fffffffffffffull) |
           (uint64_t)(1023 - 60 + rnd() % 121) << 52;
}

static const char *const xtd_reg_name[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
};

static uint64_t f2ef(uint8_t f)
{
    return (f & F_C ? CC_C : 0) | (f & F_P ? CC_P : 0) |
           (f & F_A ? CC_A : 0) | (f & F_Z ? CC_Z : 0) |
           (f & F_S ? CC_S : 0) | (f & F_O ? CC_O : 0);
}

/* EFLAGS' arithmetic flags into the direct ABI's form, and back. */
static void ef_to_direct(uint64_t ef, XtdState *st)
{
    uint64_t pf = rnd(), af = rnd();

    st->nzcv = (ef & CC_S ? 1ull << 31 : 0) | (ef & CC_Z ? 1ull << 30 : 0) |
               (ef & CC_C ? 0 : 1ull << 29) | (ef & CC_O ? 1ull << 28 : 0);
    /* PF: even parity of x9's low byte; AF: bit 4 of x24 ^ x9. */
    if (!__builtin_parity(pf & 0xff) != !!(ef & CC_P)) {
        pf ^= 1;
    }
    if ((((af ^ pf) >> 4) & 1) != !!(ef & CC_A)) {
        af ^= 16;
    }
    st->pf = pf;
    st->af = af;
}

static uint64_t ef_from_direct(const XtdState *st)
{
    return (st->nzcv & (1ull << 31) ? CC_S : 0) |
           (st->nzcv & (1ull << 30) ? CC_Z : 0) |
           (st->nzcv & (1ull << 29) ? 0 : CC_C) |
           (st->nzcv & (1ull << 28) ? CC_O : 0) |
           (__builtin_parity(st->pf & 0xff) ? 0 : CC_P) |
           ((st->af ^ st->pf) & 16 ? CC_A : 0);
}

/* The flags undefined after IN executes, from those undefined before. */
static uint8_t undef_after(const XtdInsn *in, uint8_t undef, uint64_t rcx)
{
    MemOp ot = in->d.op[0].ot;
    unsigned cnt;

    switch (in->op) {
    case XTD_ADD: case XTD_SUB: case XTD_CMP: case XTD_NEG:
    case XTD_ADC: case XTD_SBB:
        return 0;
    case XTD_BT: case XTD_BTC: case XTD_BTS: case XTD_BTR:
        return (undef & F_Z) | (F_ALL & ~F_Z & ~F_C);
    case XTD_BSF: case XTD_BSR: case XTD_TZCNT: case XTD_LZCNT:
        return F_A;
    case XTD_POPCNT:
        return 0;
    case XTD_MUL: case XTD_IMUL1:
        return F_S | F_Z | F_A | F_P;
    case XTD_DIV: case XTD_IDIV:
        return F_ALL;
    case XTD_ROL: case XTD_ROR:
        cnt = in->d.op[2].unit == X86_OP_SKIP ? 1
              : (in->d.op[2].unit == X86_OP_INT ? rcx : in->d.immediate) &
                (ot == MO_64 ? 63 : 31);
        return cnt ? undef & ~(F_C | F_O) : undef;
    case XTD_RCL: case XTD_RCR:
        cnt = in->d.op[2].unit == X86_OP_INT
              ? (ot == MO_64 ? rcx & 63 : (rcx & 31) % ((8 << ot) + 1))
              : rc_count(in);
        return cnt ? undef & ~(F_C | F_O) : undef;
    case XTD_CLC: case XTD_STC: case XTD_CMC:
        return undef & ~F_C;
    case XTD_AND: case XTD_OR: case XTD_XOR: case XTD_TEST: case XTD_BEXTR:
    case XTD_ANDN:
        return F_A;
    case XTD_BLSR: case XTD_BLSMSK: case XTD_BLSI: case XTD_BZHI:
        return F_A | F_P;
    case XTD_INC: case XTD_DEC:
        return undef & F_C;
    case XTD_ADCX: case XTD_ADOX:
        return undef & ~(in->op == XTD_ADCX ? F_C : F_O);
    case XTD_IMUL3:
        return F_S | F_Z | F_A | F_P;
    case XTD_SHLD: case XTD_SHRD:
        cnt = (in->d.e.op3 != X86_TYPE_I ? rcx : in->d.immediate) &
              (ot == MO_64 ? 63 : 31);
        return cnt ? F_A | (cnt != 1 ? F_O : 0) : undef;
    case XTD_SHL: case XTD_SHR: case XTD_SAR:
        cnt = in->d.op[2].unit == X86_OP_SKIP ? 1
              : (in->d.op[2].unit == X86_OP_INT ? rcx : in->d.immediate) &
                (ot == MO_64 ? 63 : 31);
        if (!cnt) {
            return undef;
        }
        return F_A | (cnt != 1 ? F_O : 0) |
               (ot < MO_32 && cnt >= (8u << ot) ? F_C : 0);
    default:
        return undef;
    }
}

enum { RUN_OK, RUN_OOB, RUN_FAULT, RUN_LONG, RUN_CROSS, RUN_EQUAL };

/*
 * A CMPXCHG8B's compare made to succeed: this state's coin, and the m64
 * and the EDX:EAX it is set to before the run is repeated (RUN_EQUAL).
 */
static bool xtd_cx_eq;
static uint64_t xtd_cx_addr, xtd_cx_val;

/*
 * Pages the unit reads at constant addresses (RIP-relative accesses, a
 * RIP-relative LEA's table): mapped at their guest addresses, filled per
 * state, compared like the scratch.
 */
#define XTD_XPAGES 16
static vaddr xtd_xpage[XTD_XPAGES];
static int xtd_nxpage;

/* The unit's code window: its bytes may be read (jump tables), not written. */
static vaddr xtd_code_lo, xtd_code_hi;

static bool in_xpage(uint64_t a, unsigned size)
{
    for (int i = 0; i < xtd_nxpage; i++) {
        if (a - xtd_xpage[i] <= 4096 - size) {
            return true;
        }
    }
    return false;
}

/* The bytes PUSH, POP or CALL moves RSP by. */
static int stack_size(const XtdInsn *in)
{
    return in->ds.prefix & PREFIX_DATA ? 2 : xtd_rt32 ? 4 : 8;
}

/* The implicit stack access of a stack operation: its address, or false. */
static bool stack_ea(CPUX86State *env, const XtdInsn *in, uint64_t *a)
{
    switch (in->op) {
    case XTD_PUSH: case XTD_PUSHF: case XTD_CALL: case XTD_CALLM:
        *a = env->regs[R_ESP] - stack_size(in);
        if (xtd_rt32) {
            *a = (uint32_t)*a;
        }
        return true;
    case XTD_POP: case XTD_POPF: case XTD_RET:
        *a = env->regs[R_ESP];
        return true;
    case XTD_LEAVE:
        *a = env->regs[R_EBP];
        return true;
    default:
        return false;
    }
}

/*
 * Whether IN's memory access, if any, lies in the scratch memory: RUN_OK,
 * RUN_OOB, or RUN_CROSS for one across a 16-byte boundary (an ordered
 * access's alignment fault, the runtime's CROSSING record).
 */
/* IN's memory operand's index (-1: none) and address. */
static bool is_gather(const XtdInsn *in)
{
    return in->op == XTD_VPGATHERD || in->op == XTD_VPGATHERQ;
}

/*
 * A gather's element count, element and index sizes (log2), and element
 * I's address in ENV, or its mask element's sign.
 */
static int gather_n(const XtdInsn *in, int *esz, int *isz)
{
    *esz = in->ds.vex_w ? 3 : 2;
    *isz = in->op == XTD_VPGATHERQ ? 3 : 2;
    return (in->ds.vex_l ? 32 : 16) >> MAX(*esz, *isz);
}

static uint64_t gather_ea(CPUX86State *env, const XtdInsn *in, int i)
{
    const AddressParts *m = &in->d.mem;
    const ZMMReg *x = &env->xmm_regs[m->index];
    int esz, isz;
    uint64_t a = m->disp;

    gather_n(in, &esz, &isz);
    if (m->base >= 0) {
        a += env->regs[m->base];
    }
    return a + ((isz == 2 ? (int64_t)(int32_t)x->ZMM_L(i)
                          : (int64_t)x->ZMM_Q(i)) << m->scale);
}

static bool gather_active(CPUX86State *env, const XtdInsn *in, int i)
{
    const ZMMReg *k = &env->xmm_regs[xreg(&in->d.op[1])];
    int esz, isz;

    gather_n(in, &esz, &isz);
    return esz == 2 ? (int32_t)k->ZMM_L(i) < 0 : (int64_t)k->ZMM_Q(i) < 0;
}

/*
 * A masked move's element size (log2), as avx_maskmov's, and whether
 * element I's mask sign is set in ENV.
 */
static int maskmov_esz(const XtdInsn *in)
{
    return (in->d.b & 0xfd) == 0x8c ? (in->ds.vex_w ? 3 : 2)
                                    : (in->d.b & 1 ? 3 : 2);
}

static bool maskmov_active(CPUX86State *env, const XtdInsn *in, int i)
{
    bool st = in->op == XTD_MASKMOV_ST;
    const ZMMReg *k = &env->xmm_regs[xreg(&in->d.op[st ? 2 : 1])];

    return maskmov_esz(in) == 2 ? (int32_t)k->ZMM_L(i) < 0
                                : (int64_t)k->ZMM_Q(i) < 0;
}

static int ea_of(CPUX86State *env, const XtdInsn *in, uint64_t *addr);

/*
 * A masked store's elements before element J stored, where enabled, as
 * the helper stores them before a fault at J.
 */
static void maskmov_before(CPUX86State *env, const XtdInsn *in, int j)
{
    const ZMMReg *v = &env->xmm_regs[xreg(&in->d.op[1])];
    int esz = maskmov_esz(in);
    uint64_t a;

    ea_of(env, in, &a);
    for (int i = 0; i < j; i++) {
        if (!maskmov_active(env, in, i)) {
            continue;
        }
        if (esz == 2) {
            stl_le_p(g2h_untagged(a + 4 * i), v->ZMM_L(i));
        } else {
            stq_le_p(g2h_untagged(a + 8 * i), v->ZMM_Q(i));
        }
    }
}

/*
 * A bit test of memory by a register: the address moves by the register's
 * byte offset, aligned to the operand (gen_lea_modrm's rule).
 */
static bool bt_reg(const XtdInsn *in)
{
    return in->d.e.special == X86_SPECIAL_BitTest &&
           in->d.op[2].unit == X86_OP_INT &&
           (in->d.op[0].has_ea || in->d.op[1].has_ea);
}

static int64_t bt_ofs(CPUX86State *env, const XtdInsn *in)
{
    MemOp ot = in->d.op[1].ot;

    return sextract64(env->regs[in->d.op[2].n], 3, (8 << ot) - 3) &
           (-1ll << ot);
}

static int ea_of(CPUX86State *env, const XtdInsn *in, uint64_t *addr)
{
    const AddressParts *m = &in->d.mem;
    uint64_t a;
    int i;

    if (in->op == XTD_LEA || in->op == XTD_NOP) {
        return -1;
    }
    for (i = 0; i < 3 && !in->d.op[i].has_ea; i++) {
        continue;
    }
    if (i == 3) {
        return -1;
    }
    a = m->disp;
    if (m->base >= 0) {
        a += env->regs[m->base];
    }
    if (m->index >= 0 && !is_gather(in)) {
        a += env->regs[m->index] << m->scale;
    }
    if (bt_reg(in)) {
        a += bt_ofs(env, in);
    }
    if (in->ds.aflag == MO_32) {
        a = (uint32_t)a;
    }
    *addr = a;
    return i;
}

/* The size (log2) of IN's memory operand K: x87's by its operation. */
static int mem_ot(const XtdInsn *in, int k)
{
    return in->op == XTD_X87 ? x87_size(x87_op(in)) : in->d.op[k].ot;
}

/* XLAT's address. */
static uint64_t xlat_ea(CPUX86State *env)
{
    uint64_t a = env->regs[R_EBX] + (uint8_t)env->regs[R_EAX];

    return xtd_rt32 ? (uint32_t)a : a;
}

static int ea_ok(CPUX86State *env, const XtdInsn *in)
{
    uint64_t a;
    int i;

    if (in->op == XTD_MOVS) {
        /*
         * Every element left, from ESI and EDI (as STOS's); an element
         * across 16 bytes is a crossing (ordered accesses).
         */
        uint64_t n = is_rep(in) ? env->regs[R_ECX] : 1;
        int sz = in->d.b & 1 ? in->ds.dflag : MO_8;

        if (!n) {
            return RUN_OK;
        }
        for (int k = 0; k < 2; k++) {
            a = env->regs[k ? R_EDI : R_ESI];
            if (n > XTD_SCR_SIZE || a - XTD_SCR >= XTD_SCR_SIZE ||
                a + (n << sz) > XTD_SCR + XTD_SCR_SIZE - 16) {
                return RUN_OOB;
            }
            for (uint64_t e = 0; e < MIN(n, 16); e++) {
                if (((a + (e << sz)) & 15) + (1u << sz) > 16) {
                    return RUN_CROSS;
                }
            }
        }
        return RUN_OK;
    }
    if (in->op == XTD_STOS) {
        /*
         * Every store left, from RDI: TCG may run a REP's iterations in
         * one step.  None when REP's RCX is 0.
         */
        uint64_t n = is_rep(in) ? env->regs[R_ECX] : 1;

        a = env->regs[R_EDI];
        if (!n) {
            return RUN_OK;
        }
        if (n > XTD_SCR_SIZE || a - XTD_SCR >= XTD_SCR_SIZE ||
            a + (n << in->d.op[1].ot) > XTD_SCR + XTD_SCR_SIZE - 16) {
            return RUN_OOB;
        }
        return !is_rep(in) && (a & 15) + (1u << in->d.op[1].ot) > 16
               ? RUN_CROSS : RUN_OK;
    }

    if (in->op == XTD_LODS) {
        a = env->regs[R_ESI];
        if (a < XTD_SCR || a > XTD_SCR + XTD_SCR_SIZE - 16) {
            return RUN_OOB;
        }
        return (a & 15) + (1u << (in->d.b & 1 ? in->ds.dflag : MO_8)) > 16
               ? RUN_CROSS : RUN_OK;
    }
    if (in->op == XTD_XLAT) {
        a = xlat_ea(env);
        return a < XTD_SCR || a > XTD_SCR + XTD_SCR_SIZE - 16 ? RUN_OOB
                                                              : RUN_OK;
    }
    if (stack_ea(env, in, &a) &&
        (a < XTD_SCR || a > XTD_SCR + XTD_SCR_SIZE - 16)) {
        return RUN_OOB;
    }
    i = ea_of(env, in, &a);
    if (i < 0) {
        return RUN_OK;
    }
    if (is_gather(in)) {
        /* Each element's address (the base the one to repair). */
        int esz, isz, n = gather_n(in, &esz, &isz);

        for (int e = 0; e < n; e++) {
            uint64_t ea = gather_ea(env, in, e);

            if (ea < XTD_SCR || ea > XTD_SCR + XTD_SCR_SIZE - 16) {
                return RUN_OOB;
            }
        }
        return RUN_OK;
    }
    if (!in_xpage(a, 1u << mem_ot(in, i)) &&
        !(i > 0 && a - xtd_code_lo <= xtd_code_hi - xtd_code_lo - 8)) {
        if (in->ds.override == R_FS || in->ds.override == R_GS) {
            return RUN_OOB;
        }
        if (a < XTD_SCR || a > XTD_SCR + XTD_SCR_SIZE - 16) {
            return RUN_OOB;
        }
    }
    if (mem_ot(in, i) == 4 && !is_vec(in)) {
        /* x87's ten bytes: eight, then two. */
        return (a & 15) > 8 || (a & 15) == 7 ? RUN_CROSS : RUN_OK;
    }
    if (!is_vec(in) && (a & 15) + (1u << mem_ot(in, i)) > 16 &&
        !lock_leaves(in)) {
        return RUN_CROSS;       /* vector accesses are unordered */
    }
    return RUN_OK;
}

/*
 * Whether IN, about to run in ENV, is off the fast path its lowering
 * takes: a DIV/IDIV (lower_div), a gather (avx_gather), an LDMXCSR
 * (lower_mxcsr), a WAIT, an FNOP, an FSTP m80 or a locked instruction
 * (atomic_cross); the unit leaves to it.
 */
static bool leaves_slow(CPUX86State *env, const XtdInsn *in)
{
    bool sf = in->d.op[1].ot == MO_64;
    uint64_t ax = env->regs[R_EAX], dx = env->regs[R_EDX], b, a;

    if (is_gather(in)) {
        /* A gather with a mask element's sign clear (avx_gather). */
        int esz, isz, n = gather_n(in, &esz, &isz);

        for (int e = 0; e < n; e++) {
            if (!gather_active(env, in, e)) {
                return true;
            }
        }
        return false;
    }
    if (in->op == XTD_STOS || in->op == XTD_MOVS || in->op == XTD_LODS) {
        return env->df < 0;     /* DF set (lower_stos, lower_movs) */
    }
    if (in->op == XTD_POPF) {
        /* A change of TF, NT, AC or ID (lower_popf). */
        return (ldl_le_p(g2h_untagged(env->regs[R_ESP])) ^ env->eflags) &
               (TF_MASK | NT_MASK | AC_MASK | ID_MASK);
    }
    if (ph_leaves(in)) {
        /* Another rounding mode than MXCSR's (avx_f16c). */
        return extract32(env->mxcsr, 13, 2) != (in->d.immediate & 3);
    }
    if (in->op == XTD_LDMXCSR) {
        /* A change of the masks or the reserved bits (lower_mxcsr). */
        int rnd, ftz, daz;
        uint32_t own = XTD_MXCSR_FLAGS;

        if (!dt_off("mxmode") && xtd_sf_modes(&rnd, &ftz, &daz)) {
            own |= XTD_MXCSR_MODES;
        }
        return ea_of(env, in, &a) >= 0 &&
               ((ldl_le_p(g2h_untagged(a)) ^ env->mxcsr) & ~own);
    }
    if (in->op == XTD_WAIT || (in->op == XTD_X87 && x87_leaves(in))) {
        /* An exception pending; FSTP m80 across two pages. */
        return ea_of(env, in, &a) >= 0
               ? ((a + 9) ^ a) & TARGET_PAGE_SIZE : env->fpus & 0x80;
    }
    if (lock_leaves(in)) {
        /* An operand across 16 bytes (atomic_cross). */
        int i = ea_of(env, in, &a);

        return i >= 0 && (a & 15) + (1u << mem_ot(in, i)) > 16;
    }
    if (in->op != XTD_DIV && in->op != XTD_IDIV) {
        return false;
    }
    if (ea_of(env, in, &a) == 1) {
        b = sf ? ldq_le_p(g2h_untagged(a))
            : in->d.op[1].ot == MO_8 ? ldub_p(g2h_untagged(a))
            : in->d.op[1].ot == MO_16 ? lduw_le_p(g2h_untagged(a))
                                      : ldl_le_p(g2h_untagged(a));
    } else if (hbyte(in, &in->d.op[1])) {
        b = env->regs[in->d.op[1].n - 4] >> 8;      /* AH, CH, DH, BH */
    } else {
        b = env->regs[in->d.op[1].n];
    }
    if (in->d.op[1].ot == MO_8) {
        int32_t n = (int16_t)ax;

        if (in->op == XTD_DIV) {
            return (uint8_t)(ax >> 8) >= (uint8_t)b;
        }
        return (int8_t)b == 0 || n / (int8_t)b != (int8_t)(n / (int8_t)b);
    }
    if (in->d.op[1].ot == MO_16) {
        int64_t n = (int32_t)((uint32_t)(uint16_t)dx << 16 | (uint16_t)ax);

        if (in->op == XTD_DIV) {
            return (uint16_t)dx >= (uint16_t)b;
        }
        return (int16_t)b == 0 || n / (int16_t)b != (int16_t)(n / (int16_t)b);
    }
    if (!sf) {
        int64_t n = (int64_t)((uint64_t)(uint32_t)dx << 32 | (uint32_t)ax);

        if (in->op == XTD_DIV) {
            return (uint32_t)dx >= (uint32_t)b;
        }
        return (int32_t)b == 0 || (n == INT64_MIN && (int32_t)b == -1) ||
               n / (int32_t)b != (int32_t)(n / (int32_t)b);
    }
    if (in->op == XTD_DIV) {
        return dx != 0 || b == 0;
    }
    return dx != (uint64_t)((int64_t)ax >> 63) || b == 0 ||
           (ax == 1ull << 63 && b == ~0ull);
}

/*
 * Where each GPR's value came from, during a TCG run: initial registers
 * and memory words, so that a state whose access leaves the scratch can be
 * repaired at its sources and run again.
 */
typedef struct XtdSrc {
    int n;
    struct {
        int8_t reg;             /* an initial register, or -1: memory */
        uint8_t size;
        uint64_t addr;
    } e[8];
} XtdSrc;

static XtdSrc xtd_src[16];

/* Memory the run stored to: a later load's sources are the stored value's. */
static struct {
    uint64_t addr;
    XtdSrc src;
} xtd_stored[64];
static int xtd_nstored;

static void src_add(XtdSrc *acc, int reg, int size, uint64_t addr)
{
    for (int i = 0; i < acc->n; i++) {
        if (acc->e[i].reg == reg && acc->e[i].addr == addr) {
            return;
        }
    }
    if (acc->n < 8) {
        acc->e[acc->n].reg = reg;
        acc->e[acc->n].size = size;
        acc->e[acc->n++].addr = addr;
    }
}

static void src_union(XtdSrc *acc, const XtdSrc *b)
{
    for (int i = 0; i < b->n; i++) {
        src_add(acc, b->e[i].reg, b->e[i].size, b->e[i].addr);
    }
}

static void src_mem(XtdSrc *acc, uint64_t a, int size)
{
    for (int i = xtd_nstored - 1; i >= 0; i--) {
        if (xtd_stored[i].addr == a) {
            src_union(acc, &xtd_stored[i].src);
            return;
        }
    }
    src_add(acc, -1, size, a);
}

/* Before IN executes: its destination's sources. */
static void src_track(CPUX86State *env, const XtdInsn *in)
{
    const X86DecodedOp *o0 = &in->d.op[0];
    XtdSrc acc = { 0 };
    uint64_t a;

    if (in->op == XTD_STOS || in->op == XTD_MOVS) {
        return;     /* the pointers still what they were; nothing loaded */
    }
    if (in->op == XTD_X87 || in->op == XTD_WAIT || in->op == XTD_LAHF ||
        in->op == XTD_SAHF || in->op == XTD_RDTSC) {
        /* Written from the flags, the x87 state or the time alone. */
        return;
    }

    if (in->op == XTD_LODS) {
        src_mem(&xtd_src[R_EAX], env->regs[R_ESI],
                1 << (in->d.b & 1 ? in->ds.dflag : MO_8));
        return;     /* the pointer still what it was */
    }
    if (in->op == XTD_XLAT) {
        src_mem(&xtd_src[R_EAX], xlat_ea(env), 1);
        return;
    }

    if (in->op == XTD_PUSH || in->op == XTD_PUSHF || in->op == XTD_CALL ||
        in->op == XTD_CALLM) {
        int k = xtd_nstored < ARRAY_SIZE(xtd_stored) ? xtd_nstored++
                : ARRAY_SIZE(xtd_stored) - 1;

        xtd_stored[k].addr = env->regs[R_ESP] - stack_size(in);
        xtd_stored[k].src.n = 0;
        if (in->op == XTD_PUSH && in->d.op[1].unit == X86_OP_INT &&
            !in->d.op[1].has_ea) {
            xtd_stored[k].src = xtd_src[in->d.op[1].n];
        }
        return;
    }
    if (in->op == XTD_POPF || in->op == XTD_CLD || in->op == XTD_STD) {
        return;
    }
    if (in->op == XTD_POP) {
        if (o0->unit == X86_OP_INT && !o0->has_ea && o0->n != R_ESP) {
            XtdSrc pacc = { 0 };

            src_mem(&pacc, env->regs[R_ESP], stack_size(in));
            xtd_src[o0->n] = pacc;
        }
        return;
    }
    if (is_vec(in)) {
        if (o0->unit == X86_OP_INT && !o0->has_ea) {
            xtd_src[o0->n].n = 0;
        }
        return;
    }
    if (in->op == XTD_MOV && o0->has_ea && in->d.op[1].unit == X86_OP_INT &&
        ea_of(env, in, &a) == 0) {
        /* A register stored: remember where its value came from. */
        int k = xtd_nstored < ARRAY_SIZE(xtd_stored) ? xtd_nstored++
                : ARRAY_SIZE(xtd_stored) - 1;

        xtd_stored[k].addr = a;
        xtd_stored[k].src = xtd_src[in->d.op[1].n];
        return;
    }
    if (implicit_writes(in)) {
        /* rDX:rAX from both and the operand. */
        int m = ea_of(env, in, &a);

        src_union(&acc, &xtd_src[R_EAX]);
        src_union(&acc, &xtd_src[R_EDX]);
        if (m == 1) {
            src_mem(&acc, a, 1 << in->d.op[1].ot);
        } else if (in->d.op[1].unit == X86_OP_INT) {
            src_union(&acc, &xtd_src[in->d.op[1].n]);
        }
        xtd_src[R_EAX] = xtd_src[R_EDX] = acc;
        return;
    }
    if (in->op == XTD_CMP || in->op == XTD_TEST || in->op == XTD_JCC ||
        in->op == XTD_JMP || in->op == XTD_NOP ||
        o0->unit != X86_OP_INT || o0->has_ea) {
        return;
    }
    if (in->op == XTD_LEA) {
        if (in->d.mem.base >= 0) {
            src_union(&acc, &xtd_src[in->d.mem.base]);
        }
        if (in->d.mem.index >= 0) {
            src_union(&acc, &xtd_src[in->d.mem.index]);
        }
    } else {
        int m = ea_of(env, in, &a);

        if (in->op != XTD_MOV || hbyte(in, o0) || o0->ot < MO_32) {
            src_union(&acc, &xtd_src[gnum(in, o0)]);
        }
        for (int k = 1; k < 3; k++) {
            if (k == m) {
                src_mem(&acc, a, 1 << in->d.op[k].ot);
            } else if (in->d.op[k].unit == X86_OP_INT) {
                src_union(&acc, &xtd_src[gnum(in, &in->d.op[k])]);
            }
        }
    }
    xtd_src[gnum(in, o0)] = acc;
}

static void src_set(const XtdSrc *sr, int i, uint64_t v, XtdState *st,
                    uint8_t *pre)
{
    if (sr->e[i].reg >= 0) {
        st->r[sr->e[i].reg] = v;
    } else if (sr->e[i].addr >= XTD_SCR &&
               sr->e[i].addr + sr->e[i].size <= XTD_SCR + XTD_SCR_SIZE) {
        memcpy(pre + sr->e[i].addr - XTD_SCR, &v, sr->e[i].size);
    }
}

/*
 * IN's access left the scratch or crossed 16 bytes: an index from small
 * values, a base from a new aligned pointer (its other sources small).
 * False if there is nothing to repair.
 */
static bool src_repair(CPUX86State *env, const XtdInsn *in, XtdState *st,
                       uint8_t *pre, bool cross)
{
    const AddressParts *m = &in->d.mem;
    bool done = false;
    int base = m->base, index = is_gather(in) ? -1 : m->index;
    uint64_t sa;

    if (in->op == XTD_STOS) {
        base = R_EDI;       /* its implicit pointer */
        index = -1;
    }
    if (in->op == XTD_MOVS) {
        /* The pointer out of the scratch or misaligned: ESI first. */
        uint64_t esi = env->regs[R_ESI];
        int sz = in->d.b & 1 ? in->ds.dflag : MO_8;

        base = esi - XTD_SCR >= XTD_SCR_SIZE - 4096 ||
               (esi & ((1u << sz) - 1)) ? R_ESI : R_EDI;
        index = -1;
    }
    if (in->op == XTD_LODS) {
        base = R_ESI;
        index = -1;
    }
    if (in->op == XTD_XLAT) {
        base = R_EBX;
        index = -1;
    }
    if (bt_reg(in) && (bt_ofs(env, in) < -0x100 || bt_ofs(env, in) > 0x100)) {
        /* A bit test's offset register: small. */
        const XtdSrc *sr = &xtd_src[in->d.op[2].n];

        for (int i = 0; i < sr->n; i++) {
            src_set(sr, i, rnd() % 256, st, pre);
        }
        done = sr->n > 0;
    }

    if (stack_ea(env, in, &sa) &&
        (sa < XTD_SCR || sa > XTD_SCR + XTD_SCR_SIZE - 16)) {
        base = in->op == XTD_LEAVE ? R_EBP : R_ESP;     /* the stack */
        index = -1;
    }

    /*
     * Which of base and index is the pointer: the one already in the
     * scratch, else either (an unscaled index can be the pointer).
     */
    if (base >= 0 && index >= 0 && m->scale == 0 && !is_gather(in)) {
        bool bp = env->regs[base] - XTD_SCR < XTD_SCR_SIZE ||
                  in_xpage(env->regs[base], 1) ||
                  env->regs[base] - xtd_code_lo < xtd_code_hi - xtd_code_lo;
        bool ip = env->regs[index] - XTD_SCR < XTD_SCR_SIZE;

        if ((ip && !bp) || (!ip && !bp && rnd() % 2)) {
            base = m->index;
            index = m->base;
        }
    }
    if (index >= 0) {
        int64_t v = env->regs[index] << m->scale;

        if (cross || v < -0x8000 || v > 0x8000) {
            /* Small; for a crossing, multiples of 16 (aligned). */
            for (int i = 0; i < xtd_src[index].n; i++) {
                src_set(&xtd_src[index], i,
                        cross ? (rnd() % 4) * 16 : rnd() % 8, st, pre);
            }
            done = xtd_src[index].n > 0;
        }
    }
    if (base >= 0 && !in_xpage(env->regs[base], 1) &&
        env->regs[base] - xtd_code_lo >= xtd_code_hi - xtd_code_lo &&
        (!done || cross || env->regs[base] < XTD_SCR + 0x1000 ||
         env->regs[base] > XTD_SCR + XTD_SCR_SIZE - 0x1000)) {
        const XtdSrc *sr = &xtd_src[base];
        uint64_t p = (XTD_SCR + 0x4000 +
                      rnd() % (XTD_SCR_SIZE - 0x8000)) & ~15ull;

        for (int i = 0; i < sr->n; i++) {
            src_set(sr, i, i == 0 && (sr->e[i].reg >= 0 ||
                                      sr->e[i].size == (xtd_rt32 ? 4 : 8))
                           ? p : rnd() % 8, st, pre);
        }
        done |= sr->n > 0;
    }
    return done;
}

static int lowered_index(XtdUnit *u, int nlow, vaddr pc)
{
    for (int i = 0; i < nlow; i++) {
        if (u->insn[i].pc == pc) {
            return i;
        }
    }
    return -1;
}

/* The registers at tcg_run's last arrival at a byte copy loop's head. */
static uint64_t xtd_copy_r[16];

static uint64_t sum_of(const XtdSumOf *v, const uint64_t *r)
{
    uint64_t x = v->c;

    for (int k = 0; k < 16; k++) {
        x += (int64_t)v->k[k] * r[k];
    }
    return x;
}

/*
 * Whether record K may be tested, in a unit with byte copy loops: a copy
 * of several bytes is tried first, where the first turn makes one, and else
 * the loop's own accesses.  *ALONE: only that record can be the one.
 */
static bool copy_first(const XtdUnit *u, int k, bool *alone)
{
    for (int c = 0; c < u->ncopy; c++) {
        const XtdCopy *cp = &u->copy[c];
        uint64_t src = sum_of(&cp->src, xtd_copy_r);
        uint64_t dst = sum_of(&cp->dst, xtd_copy_r);
        uint64_t left = sum_of(&cp->left, xtd_copy_r);
        bool own = k >= cp->rec && k < cp->rec + cp->nrec;
        int size = 0;

        if (!own && (u->rec_insn[k] < cp->head ||
                     u->rec_insn[k] > cp->store)) {
            continue;
        }
        if (cp->nrec && (dst - src - 1) >> 3) {
            for (size = 8; size >= 4; size >>= 1) {
                if (left >= size && (size == 8 || (src & 15) <= 12) &&
                    (xtd_store_wc ? (dst & 15) <= 16 - size
                                  : !(dst & (size - 1)))) {
                    break;
                }
            }
            size = size < 4 ? 0 : size;
        }
        /* load, store; the 4 bytes' load, store; the two loads. */
        *alone = own && cp->nrec == 6 &&
                 (k == cp->rec + (size == 8 ? 1 : 3) ||
                  (size == 8 && (src & 7) && k >= cp->rec + 4));
        return own == (size != 0);
    }
    return true;
}

/*
 * TCG, one instruction at a time from IN (EF its flags) until an exit (an
 * instruction not in the unit) or the NBACK'th back edge (a step to an
 * instruction at or before the last).
 */
static int tcg_run(CPUState *cs, XtdUnit *u, int nlow, vaddr start,
                   const XtdState *in, uint64_t ef, int nback, XtdState *out,
                   uint64_t *ef_out, uint8_t *undef, uint64_t *hits,
                   int *fail, int *last_out, vaddr stop_pc, int stop_elem,
                   bool *stopped)
{
    CPUX86State *env = cpu_env(cs);
    int backs = 0, steps;
    uint64_t rcx = 0;

    xtd_nstored = 0;
    for (int i = 0; i < 16; i++) {
        xtd_src[i].n = 1;
        xtd_src[i].e[0].reg = i;
        xtd_src[i].e[0].size = 8;
        xtd_src[i].e[0].addr = 0;
    }

    for (int i = 0; i < CPU_NB_REGS; i++) {
        env->regs[i] = in->r[i];
    }
    for (int i = 0; i < CPU_NB_REGS; i++) {
        env->xmm_regs[i].ZMM_Q(0) = in->x[2 * i];
        env->xmm_regs[i].ZMM_Q(1) = in->x[2 * i + 1];
        env->xmm_regs[i].ZMM_Q(2) = in->y[2 * i];
        env->xmm_regs[i].ZMM_Q(3) = in->y[2 * i + 1];
    }
    env->eip = start;
    env->eflags = (env->eflags & ~XTD_ARITH) | ef;
    *undef = 0;
    steps = 0;
    *stopped = false;
    for (int last = -1; steps < 100000; steps++) {
        int idx = lowered_index(u, nlow, env->eip), r;

        if (idx < 0) {
            break;
        }
        /*
         * A back edge polls; with XTCG_DIRECT_POLL=all so does a landing
         * reached from inside the run (its poll fires in the poll run,
         * NBACK 1).
         */
        /* A REP's next iteration is no back edge: the unit loops inside. */
        if (last >= 0 &&
            (idx < last || (idx == last && !is_rep(&u->insn[idx])) ||
             (nback == 1 && poll_all() && u->insn[idx].landing)) &&
            (++backs == nback || xtd_build_check || xtd_build_slow)) {
            break;          /* a checked or slow unit's branches leave it */
        }
        last = idx;
        for (int c = 0; c < u->ncopy; c++) {
            if (idx == u->copy[c].head) {
                memcpy(xtd_copy_r, env->regs, sizeof(xtd_copy_r));
            }
        }
        if (nback == 1 && is_rep(&u->insn[idx]) && env->regs[R_ECX] &&
            env->df > 0) {
            break;          /* the poll run: a REP polls before iterating */
        }
        r = ea_ok(env, &u->insn[idx]);
        if (r != RUN_OK) {
            *fail = idx;
            return r;
        }
        if (xtd_cx_eq && u->insn[idx].op == XTD_CMPXCHG8B &&
            ea_of(env, &u->insn[idx], &xtd_cx_addr) >= 0) {
            xtd_cx_val = (uint32_t)env->regs[R_EAX] |
                         (uint64_t)env->regs[R_EDX] << 32;
            if (xtd_cx_addr - XTD_SCR <= XTD_SCR_SIZE - 8 &&
                ldq_le_p(g2h_untagged(xtd_cx_addr)) != xtd_cx_val) {
                *fail = idx;
                return RUN_EQUAL;
            }
        }
        if (leaves_slow(env, &u->insn[idx])) {
            /* The unit leaves to it, with the state before it. */
            break;
        }
        if (stop_pc && env->eip == stop_pc &&
            (stop_elem < 0 || maskmov_active(env, &u->insn[idx], stop_elem)) &&
            (!is_rep(&u->insn[idx]) || env->regs[R_ECX])) {
            /*
             * The record's instruction, not executed: its accesses before
             * the record's are the direct side's, checked above.  A masked
             * move's record is reached where its element's mask is set,
             * a store's earlier elements stored.  A REP's, where it
             * iterates (RCX not 0).
             */
            if (stop_elem > 0 && u->insn[idx].op == XTD_MASKMOV_ST) {
                maskmov_before(env, &u->insn[idx], stop_elem);
            }
            *stopped = true;
            break;
        }
        src_track(env, &u->insn[idx]);
        rcx = env->regs[R_ECX];
        /* An exit request (EXCP_INTERRUPT) executes nothing: again. */
        for (int k = 0; k < 4; k++) {
            cpu_exec_start(cs);
            r = cpu_exec(cs);
            cpu_exec_end(cs);
            qemu_process_cpu_events(cs);
            if (r != EXCP_INTERRUPT) {
                break;
            }
        }
        if (r != EXCP_DEBUG) {
            if (getenv("XTCG_DT_VERBOSE")) {
                fprintf(stderr, "xtd: tcg stopped with 0x%x at %" PRIx64
                        " (step %d, cr2 %" PRIx64 ")\n", r,
                        (uint64_t)env->eip, steps, (uint64_t)env->cr[2]);
            }
            return RUN_FAULT;
        }
        *undef = undef_after(&u->insn[idx], *undef, rcx);
        hits[idx]++;
        *last_out = idx;
        if (u->insn[idx].op == XTD_CALL || u->insn[idx].op == XTD_CALLM ||
            u->insn[idx].op == XTD_RET || u->insn[idx].op == XTD_JMPM) {
            steps++;
            break;          /* the direct side leaves the unit here */
        }
    }
    if (steps == 100000) {
        return RUN_LONG;
    }
    *out = *in;
    for (int i = 0; i < CPU_NB_REGS; i++) {
        out->r[i] = env->regs[i];
    }
    for (int i = 0; i < CPU_NB_REGS; i++) {
        out->x[2 * i] = env->xmm_regs[i].ZMM_Q(0);
        out->x[2 * i + 1] = env->xmm_regs[i].ZMM_Q(1);
        out->y[2 * i] = env->xmm_regs[i].ZMM_Q(2);
        out->y[2 * i + 1] = env->xmm_regs[i].ZMM_Q(3);
    }
    out->rip = env->eip;
    *ef_out = env->eflags & XTD_ARITH;
    return RUN_OK;
}

typedef struct XtdRunStats {
    uint64_t states, oob, fault, longrun, cross, compared, bad, repairs,
             unrepaired, hits_owed, hits_seen, slow_compared,
             slow_unseen;
    uint64_t hits[XTD_MAX_INSNS];
    uint64_t exit_rip[16], exit_n[4][16];   /* poll, count, join, record */
    uint64_t rec_reached, rec_compared;
    uint64_t x87d, resumed;                 /* runs, those TCG ended */
    uint64_t resumed_at[XTD_MAX_INSNS];
    uint64_t rec_hit[XTD_MAX_REC];
    uint64_t fail_at[XTD_MAX_INSNS];        /* skipped runs' last insn */
    int nexit;
} XtdRunStats;

/* Whether a run's states and scratch agree, but for the flags UNDEF. */
static bool same_state(const XtdState *t, uint64_t ef_t, uint8_t undef,
                       const XtdState *d, const uint8_t *tmem,
                       const uint8_t *dmem)
{
    uint64_t mask = XTD_ARITH & ~f2ef(undef);

    return t->rip == d->rip && (ef_t & mask) == (ef_from_direct(d) & mask) &&
           !memcmp(t->r, d->r, CPU_NB_REGS * sizeof(t->r[0])) &&
           !memcmp(t->x, d->x, 2 * CPU_NB_REGS * sizeof(t->x[0])) &&
           !memcmp(t->y, d->y, 2 * CPU_NB_REGS * sizeof(t->y[0])) &&
           !memcmp(tmem, dmem, XTD_SCR_SIZE);
}

/* Compare and report one run; true if they agree. */
static bool compare(const char *name, const char *mode, uint64_t state,
                    int nback, const XtdState *in, uint64_t ef_in,
                    const XtdState *t, uint64_t ef_t, uint8_t undef,
                    const XtdState *d, const uint8_t *tmem,
                    const uint8_t *dmem, XtdRunStats *rs, bool xok)
{
    uint64_t mask = XTD_ARITH & ~f2ef(undef);
    uint64_t ef_d = ef_from_direct(d);
    bool ok = same_state(t, ef_t, undef, d, tmem, dmem) && xok;

    rs->compared++;
    if (ok) {
        return true;
    }
    if (rs->bad++ >= 8) {
        return false;
    }
    fprintf(stderr, "MISMATCH %s %s state %" PRIu64 " n %d: rip tcg %"
            PRIx64 " direct %" PRIx64 "; flags in %03" PRIx64 " tcg %03"
            PRIx64 " direct %03" PRIx64 " (compared %03" PRIx64 ")\n",
            name, mode, state, nback, t->rip, d->rip, ef_in, ef_t, ef_d,
            mask);
    for (int i = 0; i < 16; i++) {
        fprintf(stderr, "   %-3s in %016" PRIx64 " tcg %016" PRIx64
                " direct %016" PRIx64 "%s\n", xtd_reg_name[i], in->r[i],
                t->r[i], d->r[i], t->r[i] != d->r[i] ? "  <<" : "");
    }
    for (int i = 0; i < 16; i++) {
        if (t->x[2 * i] != d->x[2 * i] || t->x[2 * i + 1] != d->x[2 * i + 1]) {
            fprintf(stderr, "   xmm%-2d in %016" PRIx64 "%016" PRIx64
                    " tcg %016" PRIx64 "%016" PRIx64 " direct %016" PRIx64
                    "%016" PRIx64 "  <<\n", i, in->x[2 * i + 1], in->x[2 * i],
                    t->x[2 * i + 1], t->x[2 * i], d->x[2 * i + 1], d->x[2 * i]);
        }
    }
    for (int i = 0; i < 16; i++) {
        if (t->y[2 * i] != d->y[2 * i] || t->y[2 * i + 1] != d->y[2 * i + 1]) {
            fprintf(stderr, "   ymm%-2dh in %016" PRIx64 "%016" PRIx64
                    " tcg %016" PRIx64 "%016" PRIx64 " direct %016" PRIx64
                    "%016" PRIx64 "  <<\n", i, in->y[2 * i + 1], in->y[2 * i],
                    t->y[2 * i + 1], t->y[2 * i], d->y[2 * i + 1], d->y[2 * i]);
        }
    }
    if (!xok) {
        fprintf(stderr, "   an extra page differs\n");
    }
    for (size_t o = 0; o < XTD_SCR_SIZE; o++) {
        if (tmem[o] != dmem[o]) {
            fprintf(stderr, "   memory differs first at %" PRIx64
                    ": tcg %02x direct %02x\n", (uint64_t)(XTD_SCR + o),
                    tmem[o], dmem[o]);
            break;
        }
    }
    return false;
}

/* The exit glue: to xtd_exit_asm with RIP in x10 (an empty entry's hit). */
static uint32_t *xtd_glue;
/* What takes a fault with no recovery stub: its RIP (word 2) into x10. */
static uint32_t *xtd_fault_glue;

/*
 * Landings for lookup-table entries and ring seeds, one per RIP: each
 * leaves with its own key as the RIP (ldr x10, key; ldr x11, exit; br x11),
 * so a hit on the wrong entry shows as the wrong RIP.
 */
#define XTD_LANDINGS 4096
static uint32_t *xtd_land;
static int xtd_nland;

static uintptr_t landing_for(uint64_t rip)
{
    uint32_t *l;

    for (int i = 0; i < xtd_nland; i++) {
        uint64_t k;

        memcpy(&k, xtd_land + 8 * i + 4, 8);
        if (k == rip) {
            return (uintptr_t)(xtd_land + 8 * i);
        }
    }
    if (xtd_nland == XTD_LANDINGS) {
        return (uintptr_t)xtd_glue;
    }
    l = xtd_land + 8 * xtd_nland++;
    l[0] = a64_ldr_lit(XTD_T0, 16);
    l[1] = a64_ldr_lit(XTD_T1, 20);
    l[2] = a64_br(XTD_T1);
    l[3] = 0xd503201f;
    memcpy(l + 4, &rip, 8);
    l[6] = (uint32_t)(uintptr_t)xtd_exit_hit_asm;
    l[7] = (uint32_t)((uintptr_t)xtd_exit_hit_asm >> 32);
    __builtin___clear_cache((char *)l, (char *)(l + 8));
    return (uintptr_t)l;
}

/* The extra pages' contents per state, and after TCG's run. */
static uint8_t xpre[XTD_XPAGES][4096], xpost[XTD_XPAGES][4096];

static void xpages_set(uint8_t (*from)[4096])
{
    for (int i = 0; i < xtd_nxpage; i++) {
        memcpy(g2h_untagged(xtd_xpage[i]), from[i], 4096);
    }
}

static void xpages_get(uint8_t (*to)[4096])
{
    for (int i = 0; i < xtd_nxpage; i++) {
        memcpy(to[i], g2h_untagged(xtd_xpage[i]), 4096);
    }
}

static bool xpages_are(uint8_t (*want)[4096])
{
    for (int i = 0; i < xtd_nxpage; i++) {
        if (memcmp(want[i], g2h_untagged(xtd_xpage[i]), 4096)) {
            return false;
        }
    }
    return true;
}

/* Map the pages the unit reads at constant addresses (not its code's). */
static void xpages_map(XtdUnit *u, vaddr code_lo, vaddr code_hi)
{
    xtd_nxpage = 0;
    for (int i = 0; i < u->n; i++) {
        const XtdInsn *in = &u->insn[i];
        bool has = false;

        for (int k = 0; k < 3; k++) {
            has |= in->d.op[k].has_ea;
        }
        /* RIP-relative, or in 32-bit code absolute (no base or index). */
        if (!has || !(in->d.mem.base == -2 ||
                      (xtd_rt32 && in->d.mem.base == -1 &&
                       in->d.mem.index == -1))) {
            continue;
        }
        for (int k = 0; k < (in->op == XTD_LEA ? 2 : 1); k++) {
            vaddr pg = (in->d.mem.disp & TARGET_PAGE_MASK) + 4096 * k;
            bool dup = pg >= code_lo && pg < code_hi;

            for (int j = 0; j < xtd_nxpage; j++) {
                dup |= xtd_xpage[j] == pg;
            }
            if (dup || xtd_nxpage == XTD_XPAGES ||
                target_mmap(pg, 4096, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1,
                            0) == -1) {
                continue;
            }
            xtd_xpage[xtd_nxpage++] = pg;
        }
    }
}

/* The unit's code, linked for the run tool, in an executable buffer. */
static uint32_t *link_unit(XtdUnit *u)
{
    size_t sz = 4 * (u->nc + 12 + 6 * u->nback) + 64;
    uint32_t *b = mmap(NULL, sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t exit_addr = (uintptr_t)xtd_exit_asm;
    int w = u->nc, glue;

    if (b == MAP_FAILED) {
        fprintf(stderr, "xtd: no code buffer\n");
        exit(1);
    }
    memcpy(b, u->code, 4 * u->nc);
    if (w & 1) {
        b[w++] = 0xd503201f;
    }
    glue = w;
    xtd_glue = b + glue;
    b[w++] = a64_ldr_lit(XTD_T1, 8);
    b[w++] = a64_br(XTD_T1);
    b[w++] = (uint32_t)exit_addr;
    b[w++] = (uint32_t)(exit_addr >> 32);
    xtd_fault_glue = b + w;
    b[w++] = a64_ldr_lit(XTD_T0, 8);
    b[w] = a64_b((glue - w) * 4);
    w += 3;
    for (int i = 0; i < u->ndisp; i++) {
        b[u->disp_at[i]] = a64_b((glue - u->disp_at[i]) * 4);
    }
    for (int i = 0; i < u->nflt; i++) {
        b[u->flt_at[i]] = a64_b((glue - u->flt_at[i]) * 4);
    }
    for (int k = 0; k < u->nback; k++) {
        int thunk = w;

        b[w++] = a64_ldur(3, true, XTD_T1, XTD_ENV, XTD_FENV_COUNT);
        b[w++] = a64_addsub_i(2, true, XTD_T1, XTD_T1, 1, false);
        b[w++] = a64_ldur(3, false, XTD_T1, XTD_ENV, XTD_FENV_COUNT);
        b[w] = 0xb4000000 | (((u->back_slow_at[k] - w) & 0x7ffff) << 5) |
               XTD_T1;                          /* CBZ x11 */
        w++;
        b[w] = a64_b((u->insn[u->back_to[k]].code_start - w) * 4);
        w++;
        if (u->back_tbz[k]) {
            int at = u->back_fast_at[k];

            b[at] = (b[at] & ~(0x3fffu << 5)) |
                    (((thunk - at) & 0x3fff) << 5);
        } else {
            b[u->back_fast_at[k]] = a64_b((thunk - u->back_fast_at[k]) * 4);
        }
    }
    /*
     * XTCG_DT_MUTATE, the harness's own check: "cfinv" makes every CFINV a
     * NOP; a number N flips bit 0 of word N's Rd field (the main line's
     * word N: another register written).
     */
    if (getenv("XTCG_DT_MUTATE")) {
        const char *m = getenv("XTCG_DT_MUTATE");

        if (!strcmp(m, "cfinv")) {
            for (int i = 0; i < u->nc; i++) {
                if (b[i] == a64_cfinv()) {
                    b[i] = 0xd503201f;
                }
            }
        } else {
            b[atoi(m)] ^= 1;
        }
    }
    __builtin___clear_cache((char *)b, (char *)(b + w));
    return b;
}

/*
 * The word a run in MODE enters at START: the entry (mode 1), or the join's
 * entry; the poll run enters a landing past its own poll (two words, from
 * its code: the unit's entry, entered past the entry poll, may be one), so
 * the next poll is the one that fires.
 */
static int enter_word(XtdUnit *u, int start, int mode)
{
    if (mode == 1) {
        return 0;
    }
    if (mode == 0 && u->insn[start].landing && poll_all()) {
        return u->insn[start].code_start + 2;
    }
    return u->insn[start].enter_at;
}

/* The YMM upper halves, which units keep in env, into and out of ENV. */
static void ymm_to_env(void *env, const XtdState *st)
{
    CPUX86State *e = env;

    for (int i = 0; i < CPU_NB_REGS; i++) {
        e->xmm_regs[i].ZMM_Q(2) = st->y[2 * i];
        e->xmm_regs[i].ZMM_Q(3) = st->y[2 * i + 1];
    }
}

static void ymm_from_env(const void *env, XtdState *st)
{
    const CPUX86State *e = env;

    for (int i = 0; i < CPU_NB_REGS; i++) {
        st->y[2 * i] = e->xmm_regs[i].ZMM_Q(2);
        st->y[2 * i + 1] = e->xmm_regs[i].ZMM_Q(3);
    }
}

/* The x87 state, as env holds it (the run tool's comparison). */
typedef struct XtdX87 {
    floatx80 st[8], ft0;
    uint8_t tags[8];
    unsigned int top;
    uint16_t fpus, fpuc, fpop, fpcs, fpds;
    uint64_t fpip, fpdp;
    float_status fs;
} XtdX87;

static void x87_save(const CPUX86State *env, XtdX87 *x)
{
    memset(x, 0, sizeof(*x));
    for (int i = 0; i < 8; i++) {
        x->st[i].low = env->fpregs[i].d.low;
        x->st[i].high = env->fpregs[i].d.high;
        x->tags[i] = env->fptags[i];
    }
    x->ft0.low = env->ft0.low;
    x->ft0.high = env->ft0.high;
    x->top = env->fpstt;
    x->fpus = env->fpus;
    x->fpuc = env->fpuc;
    x->fpop = env->fpop;
    x->fpcs = env->fpcs;
    x->fpds = env->fpds;
    x->fpip = env->fpip;
    x->fpdp = env->fpdp;
    x->fs = env->fp_status;
}

static void x87_load(CPUX86State *env, const XtdX87 *x)
{
    for (int i = 0; i < 8; i++) {
        env->fpregs[i].d = x->st[i];
        env->fptags[i] = x->tags[i];
    }
    env->ft0 = x->ft0;
    env->fpstt = x->top;
    env->fpus = x->fpus;
    env->fpuc = x->fpuc;
    env->fpop = x->fpop;
    env->fpcs = x->fpcs;
    env->fpds = x->fpds;
    env->fpip = x->fpip;
    env->fpdp = x->fpdp;
    env->fp_status = x->fs;
}

static void x87_copy(CPUX86State *to, const CPUX86State *from)
{
    XtdX87 x;

    x87_save(from, &x);
    x87_load(to, &x);
}

/*
 * An x87 value: an integer, a double's, a special one (zeros, infinities,
 * NaNs, denormals, pseudo-denormals, an unnormal), or random bits.
 */
static floatx80 rnd_x80(void)
{
    static const struct {
        uint16_t high;
        uint64_t low;
    } edge[] = {
        { 0, 0 }, { 0x8000, 0 }, { 0x7fff, 1ull << 63 },
        { 0xffff, 1ull << 63 }, { 0x7fff, 3ull << 62 }, { 0xffff, 3ull << 62 },
        { 0x7fff, (1ull << 63) | 1 }, { 0, 1 },
        { 0x8000, 0x7fffffffffffffffull },
        { 0, 1ull << 63 }, { 0x3fff, 0x4000000000000000ull },
        { 0x3fff, 1ull << 63 }, { 0x403e, 1ull << 63 }, { 0xc03e, 1ull << 63 },
    };
    float_status st = { 0 };
    floatx80 f;

    switch (rnd() % 8) {
    case 0:
        f.low = rnd();
        f.high = rnd();
        return f;
    case 1:
        f.low = edge[rnd() % ARRAY_SIZE(edge)].low;
        f.high = edge[rnd() % ARRAY_SIZE(edge)].high;
        return f;
    case 2:
        return int64_to_floatx80((int64_t)(rnd() % 2001) - 1000, &st);
    default:
        set_floatx80_rounding_precision(floatx80_precision_x, &st);
        return float64_to_floatx80(make_float64(rnd_fp()), &st);
    }
}

/*
 * Whether a state's numbers are chosen to end results near the ends of a
 * format's range, and the doubles' to make ties of floats.
 */
static bool rnd_edge;

/*
 * Or, if [0] isn't 0, a state's doubles are these, the last two floats: of
 * a float with one of the others the product, quotient or sum, or of one
 * the root, is often inexact and rounds to a double halfway between two
 * floats, which chance alone never makes.
 */
static uint64_t rnd_tie[8];

static void rnd_tie_set(void)
{
    float_status st = { 0 };
    float64 t = make_float64((rnd() & 0x000fffffe0000000ull) | 1u << 28 |
                             (1003 + rnd() % 40) << 52);
    float64 a = make_float64((rnd() & 0x000fffffe0000000ull) |
                             (1003 + rnd() % 40) << 52);

    set_float_2nan_prop_rule(float_2nan_prop_x87, &st);
    rnd_tie[0] = float64_val(t);
    rnd_tie[1] = float64_val(float64_div(t, a, &st));
    rnd_tie[2] = float64_val(float64_div(a, t, &st));
    rnd_tie[3] = float64_val(float64_mul(t, a, &st));
    rnd_tie[4] = float64_val(float64_mul(t, t, &st)) + 1;
    rnd_tie[5] = rnd_tie[4] - 2;
    rnd_tie[6] = float64_val(a);
    rnd_tie[7] = (float64_val(t) - (60ull << 52)) & ~0x1fffffffull;
}

/* A number a unit's doubles can hold, of a modest size mostly. */
static uint64_t rnd_double(void)
{
    static const uint32_t low[] = { 1u << 28, (1u << 28) + 1, (1u << 28) - 1,
                                    0 };

    if (rnd_tie[0]) {
        return rnd_tie[rnd() % 8] ^ (rnd() % 4 == 0) * (1ull << 63);
    }
    if (rnd_edge && rnd() % 2) {
        uint64_t e = 1023 + (rnd() % 2 ? rnd() % 6 : 120 + rnd() % 12) *
                            (rnd() % 2 ? 1 : -1);

        return (rnd() & 0x800fffffe0000000ull) | e << 52 | low[rnd() % 4];
    }
    unsigned k = rnd() % 32, span = k < 24 ? 20 : k < 28 ? 300 : 1000;
    uint64_t e = 1023 + rnd() % (2 * span + 1) - span;

    if (k == 31) {
        return rnd() << 63;
    }
    return (rnd() & 0x800fffffffffffffull) | e << 52;
}

/* A float a unit can hold, the same way. */
static uint32_t rnd_float(void)
{
    static const uint8_t at[] = { 1, 24, 32, 62, 64, 66, 95, 127, 159, 190,
                                  192, 222, 230, 252 };

    if (rnd_edge && rnd() % 4) {
        uint32_t e = at[rnd() % ARRAY_SIZE(at)] + rnd() % 3;

        return (rnd() & (rnd() % 2 ? 0x807fffff : 0x80400000)) | e << 23;
    }
    unsigned k = rnd() % 32, span = k < 24 ? 12 : k < 28 ? 60 : 126;
    uint32_t e = 127 + rnd() % (2 * span + 1) - span;

    if (k == 31) {
        return rnd() << 31;
    }
    return (rnd() & (k & 1 ? 0x807fffff : 0x80700000)) | e << 23;
}

/*
 * A normal 80-bit value that is mostly no double: its low bits, below a
 * double's or a float's, at or next to halfway, or none or all of them.
 */
static floatx80 rnd_wide(void)
{
    static const int span[] = { 8, 70, 600, 1100 };
    unsigned n = rnd() % 2 ? 11 : 40, s = span[rnd() % 4];
    uint64_t half = 1ull << (n - 1), low = 2 * half - 1, v = rnd();
    const uint64_t at[] = {
        half, half - 1, half + 1, 0, 1, low, half, v & low
    };

    if (rnd() % 4 == 0) {
        v = UINT64_MAX;     /* rounded up to a power of two */
    }
    return make_floatx80((16383 + rnd() % (2 * s + 1) - s) | (rnd() % 2) << 15,
                         1ull << 63 | (v & ~low) | at[rnd() % 8]);
}

/*
 * A state unit U's doubles are for at join START: the control word, TOP
 * and the tags, values it can hold.
 */
static void rnd_x87d(XtdUnit *u, int start, CPUX86State *env, XtdX87 *x)
{
    const XtdFpu *f = &u->jv[start].f;
    float_status st = { 0 };

    bool wide = rnd() % 8 == 0, any = rnd() % 6 == 0;

    x87_load(env, x);
    set_floatx80_rounding_precision(floatx80_precision_x, &st);
    for (int i = 0; i < 8; i++) {
        env->fpregs[i].d = (wide || u->xext) && rnd() % 2 ? rnd_wide() :
            rnd_tie[0] && rnd() % 8
            ? float64_to_floatx80(make_float64(rnd_tie[6 + rnd() % 2]), &st) :
            u->xsingle && !rnd_tie[0] && rnd() % 16
            ? float32_to_floatx80(make_float32(rnd_float()), &st)
            : float64_to_floatx80(make_float64(rnd_double()), &st);
        if (any && rnd() % 3 == 0) {
            env->fpregs[i].d = rnd_x80();   /* infinity, NaN and so on */
        }
        env->fptags[i] = f->tags >> i & 1;
    }
    env->fpstt = f->top;
    cpu_set_fpuc(env, u->xfpuc);
    x87_save(env, x);
}

/*
 * A random x87 state into ENV: TOP, tags and values, every rounding and
 * precision control (the reserved one included), exceptions sometimes
 * unmasked and pending (FWAIT's exit), the pointers.
 */
static void rnd_x87(CPUX86State *env, XtdX87 *x)
{
    uint16_t fpuc = 0x40 | (rnd() % 4) << 8 | (rnd() % 4) << 10 |
                    (rnd() % 8 ? 0x3f : rnd() & 0x3f);

    for (int i = 0; i < 8; i++) {
        env->fpregs[i].d = rnd_x80();
        env->fptags[i] = rnd() % 2;
    }
    env->ft0 = rnd_x80();
    env->fpstt = rnd() % 8;
    env->fpus = rnd() % 4 ? rnd() & 0x4700 : rnd();
    env->fpop = rnd();
    env->fpcs = rnd();
    env->fpds = rnd();
    env->fpip = rnd();
    env->fpdp = rnd();
    cpu_set_fpuc(env, fpuc);
    set_float_exception_flags(rnd() % 4 ? 0 : rnd() & 0x3f, &env->fp_status);
    x87_save(env, x);
}

/*
 * Whether two x87 states are the same.  At a record (FAULT) the unit's
 * store faults after the conversion merged its exception flags, as TCG's
 * own does; TCG's run stops before the instruction, so those aren't
 * compared there.
 */
static bool x87_same(const XtdX87 *t, const XtdX87 *d, bool fault)
{
    XtdX87 a = *t, b = *d;

    if (fault) {
        a.fpus &= ~0x80bf;
        b.fpus &= ~0x80bf;
        set_float_exception_flags(0, &a.fs);
        set_float_exception_flags(0, &b.fs);
    }
    return !memcmp(&a, &b, sizeof(a));
}

static void x87_print(const char *who, const XtdX87 *x)
{
    fprintf(stderr, "   x87 %s: top %u tags", who, x->top);
    for (int i = 0; i < 8; i++) {
        fprintf(stderr, "%d", x->tags[i]);
    }
    fprintf(stderr, " fpus %04x fpuc %04x fpop %04x fcs %04x fds %04x fip %"
            PRIx64 " fdp %" PRIx64 " flags %02x\n      ", x->fpus, x->fpuc,
            x->fpop, x->fpcs, x->fpds, x->fpip, x->fpdp,
            get_float_exception_flags(&x->fs));
    for (int i = 0; i < 8; i++) {
        fprintf(stderr, " %04x:%016" PRIx64, x->st[i].high, x->st[i].low);
    }
    fprintf(stderr, " ft0 %04x:%016" PRIx64 "\n", x->ft0.high, x->ft0.low);
}

/* The host FP mode held (host-fpenv.h): FPCR, and env's modes. */
typedef struct FpHeld {
    uint32_t fpcr, guest, native, held;
} FpHeld;

static FpHeld fp_held(const CPUX86State *env)
{
    uint64_t fpcr;

    asm volatile("mrs %0, fpcr" : "=r"(fpcr));
    return (FpHeld) { fpcr, env->host_fpcr_guest, env->host_fpcr_native,
                      env->host_fpcr_held };
}

/* The modes for MXCSR as cpu_set_mxcsr leaves them. */
static FpHeld fp_held_for(CPUX86State *env, uint32_t mxcsr)
{
    FpHeld h;

    cpu_set_mxcsr(env, mxcsr);
    x86_host_fp_enter(env);
    h = fp_held(env);
    x86_host_fp_exit(env);
    return h;
}

/*
 * MXCSR, softfloat's state, the x87 state and the segment registers into
 * the fake env the unit runs on, and back (but the segments): the units
 * read and write them there (lower_mxcsr, lower_x87).
 */
static void fp_to_fenv(void *fenv, const CPUX86State *env)
{
    CPUX86State *e = fenv;

    e->mxcsr = env->mxcsr;
#ifndef TARGET_X86_64
    memcpy(e->features, env->features, sizeof(env->features));
    e->fpkey = 0;
    e->fpown = X86_FPOWN_SSE;
#endif
    e->sse_status = env->sse_status;
    e->host_fpcr_guest = env->host_fpcr_guest;
    e->host_fpcr_native = env->host_fpcr_native;
    e->host_fpcr_held = env->host_fpcr_held;
    e->direct_lut = env->direct_lut;
    x87_copy(e, env);
    memcpy(e->segs, env->segs, sizeof(env->segs));
}

static void fp_from_fenv(const void *fenv, CPUX86State *env)
{
    const CPUX86State *e = fenv;

    env->mxcsr = e->mxcsr;
    env->sse_status = e->sse_status;
    x87_copy(env, e);
}

/*
 * Whether the instruction at PC is an FSTP m80, whose two stores lie in one
 * page (it leaves the unit otherwise), or a LOCK CMPXCHG, whose second
 * atomic runs only where the first's compare failed: the second never
 * faults alone.
 */
static bool stores_two(const XtdUnit *u, vaddr pc)
{
    for (int k = 0; k < u->n; k++) {
        const XtdInsn *in = &u->insn[k];

        if (in->pc == pc) {
            return in->op == XTD_CMPXCHG ||
                   (in->op == XTD_X87 && x87_op(in) == 0x1f &&
                    (in->ds.modrm >> 6) != 3);
        }
    }
    return false;
}

/*
 * A REP MOVS or REP STOS with registers R, about to iterate: whether record
 * K is its first load (*STORE false) or its first store (true), in bulk or
 * by element (movs_bulk, stos_bulk).  The others are reached with some of
 * it done, which TCG's state, stopped at the instruction, doesn't have.
 */
static bool string_first(const XtdUnit *u, int k, const uint64_t *r,
                         bool *store)
{
    const XtdInsn *in = &u->insn[u->rec_insn[k]];
    int size = in->d.b & 1 ? in->ds.dflag : MO_8, n = 0, at;
    uint64_t mask = u->c32 ? UINT32_MAX : UINT64_MAX;
    bool bulk;

    while (n < k && u->rec_insn[k - n - 1] == u->rec_insn[k]) {
        n++;
    }
    if (in->op == XTD_STOS) {
        bulk = !dt_off("stosbulk") &&
               ((r[R_ECX] & mask) >> (XTD_STOS_BULK_LOG - size));
        *store = true;
        return n == (bulk || dt_off("stosbulk") ? 0 : 2);
    }
    bulk = !dt_off("movsbulk") &&
           ((r[R_ECX] & mask) >> (XTD_MOVS_BULK_LOG - size)) &&
           ((r[R_EDI] - r[R_ESI] + 64) & mask) >= 128;
    at = bulk || dt_off("movsbulk") ? 0 : 4;    /* the bulk's four first */
    *store = n == at + 1;
    return n == at || n == at + 1;
}

/*
 * A unit left with state D (its x87 and SSE state in CS's env) for code
 * that isn't in it: TCG runs on from there, as it ran for T, BACKS back
 * edges to go, one of them perhaps the one the exit was on.
 */
static bool resume(CPUState *cs, XtdUnit *u, int nlow, const char *name,
                   uint64_t backs, XtdState *d, uint8_t *dscr, uint8_t *tscr,
                   vaddr stop_pc, int stop_elem, const XtdState *t,
                   const uint8_t *post, const XtdX87 *xt)
{
    static uint64_t hits[XTD_MAX_INSNS];
    static uint8_t mem[XTD_SCR_SIZE];
    vaddr rip = d->rip & ~(XTD_RIP_TCG | XTD_RIP_SLOW);
    uint32_t mxcsr = cpu_env(cs)->mxcsr;
    float_status sse = cpu_env(cs)->sse_status;
    XtdState from = *d, to;
    uint64_t ef;
    uint8_t undef;
    int fail, last, r;
    bool stopped;
    XtdX87 x, now;

    from.rip = rip;
    x87_save(cpu_env(cs), &x);
    memcpy(mem, dscr, XTD_SCR_SIZE);
    for (int skip = 0; skip < 2; skip++) {
        memcpy(tscr, mem, XTD_SCR_SIZE);
        x87_load(cpu_env(cs), &x);
        cpu_set_mxcsr(cpu_env(cs), mxcsr);
        cpu_env(cs)->sse_status = sse;
        if (backs == skip) {
            *d = from;
            return true;
        }
        last = -1;
        r = tcg_run(cs, u, nlow, rip, &from, ef_from_direct(&from),
                    backs - skip, &to, &ef, &undef, hits, &fail, &last,
                    stop_pc, stop_elem, &stopped);
        if (r != RUN_OK && !skip) {
            /* Perhaps past the end, the last back edge taken already. */
            continue;
        }
        if (r != RUN_OK) {
            fprintf(stderr, "   %s: TCG's end of the run failed (%d) from %"
                    VADDR_PRIx "\n", name, r, rip);
            *d = from;
            return true;
        }
        ef_to_direct(ef, &to);
        x87_save(cpu_env(cs), &now);
        now.ft0 = xt->ft0;
        set_float_exception_flags(get_float_exception_flags(&xt->fs),
                                  &now.fs);
        if (to.rip == t->rip && !memcmp(to.r, t->r, sizeof(to.r)) &&
            !memcmp(tscr, post, XTD_SCR_SIZE) &&
            x87_same(xt, &now, stop_pc != 0)) {
            break;
        }
    }
    *d = to;
    memcpy(dscr, tscr, XTD_SCR_SIZE);
    return true;
}

static bool leaves_at(XtdUnit *u, vaddr pc)
{
    int k = find_insn(u, pc);

    return k >= 0 && may_leave(&u->insn[k]);
}

/*
 * A run from START to its first back edge that ended at RIP for the slow
 * unit: the state D there against TCG's past the back edge or, unless
 * that is the same, where it first gets to RIP.
 */
static void slow_exit_check(CPUState *cs, XtdUnit *u, int nlow,
                            const char *name, uint64_t state, vaddr start,
                            const XtdState *in, uint64_t ef, uint32_t mx,
                            const XtdX87 *xin, const XtdState *d,
                            const uint8_t *pre,
                            uint8_t *tscr, uint8_t *dscr,
                            XtdRunStats *rs)
{
    static uint64_t hits[XTD_MAX_INSNS];
    static uint8_t xnow[XTD_XPAGES][4096];
    static uint8_t mem[XTD_SCR_SIZE];
    static CPUX86State keep;
    CPUX86State *env = cpu_env(cs);
    XtdState at = *d, t;
    XtdX87 xt, xd;
    uint64_t ef_t;
    uint8_t undef;
    int fail, last = -1;
    bool stopped, xok = false, found = false, same = false;

    at.rip &= ~XTD_RIP_SLOW;
    keep = *env;
    x87_save(env, &xd);
    xpages_get(xnow);
    memcpy(mem, dscr, XTD_SCR_SIZE);    /* TSCR may be the same memory */
    /* Where TCG never gets to RIP before the back edge: past it again. */
    for (int try = 0; try < 3 && !same && !(try == 2 && found); try++) {
        bool back = try != 1;

        memcpy(tscr, pre, XTD_SCR_SIZE);
        xpages_set(xpre);
        cpu_set_mxcsr(env, mx);
        x87_load(env, xin);
        found = tcg_run(cs, u, nlow, start, in, ef, 1, &t, &ef_t, &undef,
                        hits, &fail, &last, back ? 0 : at.rip, -1,
                        &stopped) == RUN_OK &&
                (back ? t.rip == at.rip && last >= 0 &&
                        !memcmp(t.r, at.r, sizeof(t.r)) : stopped);
        if (!found) {
            continue;
        }
        x87_save(env, &xt);
        xt.ft0 = xd.ft0;
        set_float_exception_flags(0, &xt.fs);
        set_float_exception_flags(0, &xd.fs);
        if (u->xsingle) {
            /*
             * The host's inexact flag of what was tried in doubles: the
             * slow unit's own try is inexact too.
             */
            xt.fpus |= xd.fpus & 0x20;
        }
        xok = x87_same(&xt, &xd, false) && xpages_are(xnow);
        same = xok && same_state(&t, ef_t, undef, &at, tscr, mem);
    }
    rs->slow_unseen += !found;
    if (found) {
        if (!xok && rs->bad < 8) {
            x87_print("tcg", &xt);
            x87_print("direct", &xd);
        }
        compare(name, "slow exit", state, 1, in, ef, &t, ef_t, undef, &at,
                tscr, mem, rs, xok);
        rs->slow_compared++;
    }
    memcpy(dscr, mem, XTD_SCR_SIZE);
    xpages_set(xnow);
    *env = keep;
}

static void run_region(CPUState *cs, XtdUnit *u, const char *name,
                       uint64_t nstates, uint8_t *tscr, uint8_t *dscr)
{
    static uint8_t pre[XTD_SCR_SIZE], post[XTD_SCR_SIZE];
    static uint8_t fenv[XTD_FENV_AT + sizeof(CPUX86State)] QEMU_ALIGNED(64);
    static XtdRunStats rs;
    int poll_off = (int)(offsetof(CPUState, neg.icount_decr.u32) -
                         sizeof(CPUState));
    uint32_t *pollw = (uint32_t *)(fenv + XTD_FENV_AT + poll_off);
    uint64_t *count = (uint64_t *)(fenv + XTD_FENV_AT + XTD_FENV_COUNT);
    int nlow = u->n;
    uint32_t *code = link_unit(u);
    vaddr pg = u->base & TARGET_PAGE_MASK;
    size_t span = TARGET_PAGE_ALIGN(u->base + u->size) - pg;
    bool fp = false, stos = false, x87 = false, mmx = false;
    XtdX87 xin, xt, xd;

    memset(&rs, 0, sizeof(rs));
    /* FPCR and FPSR are the guest's: a helper that uses them keeps them. */
    env_cpu((CPUX86State *)(fenv + XTD_FENV_AT))->host_fp_guest = true;
    for (int i = 0; i < u->n; i++) {
        fp |= u->insn[i].op >= XTD_FPMOV_FIRST;
        stos |= u->insn[i].op == XTD_STOS || u->insn[i].op == XTD_MOVS ||
                (u->insn[i].op >= XTD_LODS && u->insn[i].op <= XTD_POPF);
        mmx |= is_mm(&u->insn[i]);
        x87 |= u->insn[i].op == XTD_X87 || u->insn[i].op == XTD_WAIT ||
               is_mm(&u->insn[i]);
    }
    if (target_mmap(pg, span, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == -1) {
        fprintf(stderr, "xtd: can't map %s's code\n", name);
        exit(1);
    }
    memset(g2h_untagged(pg), 0xcc, span);
    memcpy(g2h_untagged(u->base), u->bytes, u->size);
    xpages_map(u, pg, pg + span);
    xtd_code_lo = pg;
    xtd_code_hi = pg + span;

    /*
     * The lookup table (aligned to its size) and the ring, in the fake
     * env.  Every RIP a run leaves to is entered in the table, mapped to the
     * exit glue, so later lookups of it hit; the ring is seeded half the
     * time with the return a RET will pop, so it takes the ring's hit path.
     */
    static uint64_t *ring;
    uint64_t *lut = (uint64_t *)(uintptr_t)cpu_env(cs)->direct_lut;

    if (!ring) {
        ring = g_malloc0(1 << 16);
        xtd_land = mmap(NULL, XTD_LANDINGS * 32, PROT_READ | PROT_WRITE |
                        PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    xtd_nland = 0;
    /*
     * Empty entries are {0, the miss path}: a lookup of RIP 0 must not
     * branch to 0 (here the miss path is the exit glue).
     */
    for (int i = 0; i < 2 << XTD_LUT_BITS; i += 2) {
        lut[i] = 0;
        lut[i + 1] = (uintptr_t)xtd_glue;
    }

    for (uint64_t s = 0; s < nstates; s++) {
        XtdState in, t, d;
        XtdX87 xgen;
        vaddr out_rip;
        bool resumed;
        bool nice, plain;
        uint64_t ef, ef_t;
        uint32_t mx;
        int fx_t, fx_d, fm_t, fm_d;
        uint32_t mx_t, mx_d;
        FpHeld fh_t, fh_d;
        bool x_ok;
        uint8_t undef;
        int nback, r, fail, last = -1;
        uint64_t ring0;
        bool owed;
        unsigned ptr = 20 + rnd() % 41;

        rs.states++;
        xtd_cx_eq = rnd() % 2;
        for (int i = 0; i < 16; i++) {
            in.r[i] = rnd_val(ptr, false);
            if (xtd_rt32) {
                in.r[i] = i < CPU_NB_REGS ? (uint32_t)in.r[i] : 0;
            }
        }
        for (int i = 0; i < 32; i++) {
            unsigned k = rnd() % 8;

            in.x[i] = k == 0 ? rnd_val(ptr, false) : k < 4 ? rnd_fp() : rnd();
            in.y[i] = k < 2 ? rnd_fp() : rnd();
        }
        /* MXCSR: every rounding mode, FTZ and DAZ, some flags set. */
        mx = 0x1f80 | (rnd() % 4) << 13 | (rnd() % 4 ? 0 : 0x8000) |
             (rnd() % 4 ? 0 : 0x40) | (rnd() % 2 ? rnd() & 0x3f : 0);
        x87_save(cpu_env(cs), &xin);
        if (x87) {
            rnd_x87(cpu_env(cs), &xin);
            for (int i = 0; i < 8 && mmx; i++) {
                /* Integers of every size too, as MMX's operands. */
                if (rnd() % 4) {
                    xin.st[i].low = rnd() % 4 ? rnd() : rnd_val(ptr, false);
                }
            }
        }
        xgen = xin;
        nice = u->x87d && rnd() % 8;
        rnd_edge = nice && rnd() % 3 == 0;
        rnd_tie[0] = 0;
        if (nice && u->xsingle && rnd() % 3 == 0) {
            rnd_tie_set();
            rnd_edge = true;
        }
        plain = nice && !rnd_edge && rnd() % 2;
        for (int i = R_ESP; i <= R_EDI && (plain || rnd_edge); i++) {
            in.r[i] &= ~7ull;       /* its memory: doubles where aligned */
        }
        if (nice && rnd() % 8) {
            mx &= ~0x6000;
        }
        in.rip = u->entry;
        ef = rnd() & XTD_ARITH;
        ef_to_direct(ef, &in);
        for (size_t o = 0; o < XTD_SCR_SIZE; o += 8) {
            uint64_t v = rnd() % 8 >= (fp || x87 ? 4 : 1)
                         ? rnd_val(ptr, true) : rnd_fp();

            if (plain && rnd() % 256) {
                v = (rnd() & 0x800fffffffffffffull) |
                    (1003 + rnd() % 40) << 52;
            } else if (nice && u->xsingle && !rnd_tie[0] &&
                       rnd() % (rnd_edge ? 2 : 4)) {
                v = (uint64_t)rnd_float() << 32 | rnd_float();
            } else if (nice && rnd() % 32) {
                v = rnd() % 8 ? rnd_double() : (int64_t)rnd() >> rnd() % 64;
            }
            memcpy(pre + o, &v, 8);
        }
        for (int i = 0; i < xtd_nxpage; i++) {
            for (int o = 0; o < 4096; o += 8) {
                uint64_t v = rnd_val(ptr, true);

                memcpy(&xpre[i][o], &v, 8);
            }
        }
        if (xtd_nland > XTD_LANDINGS - 64) {
            /* The landings are used up: start the table and them again. */
            for (int i = 0; i < 2 << XTD_LUT_BITS; i += 2) {
                lut[i] = 0;
                lut[i + 1] = (uintptr_t)xtd_glue;
            }
            xtd_nland = 0;
        }
        for (int i = 0; i < (1 << 16) / 8; i += 2) {
            ring[i] = 0;                        /* empty: {0, the miss path} */
            ring[i + 1] = (uintptr_t)xtd_glue;
        }
        in.ring = (uintptr_t)ring + (1 << 15);
        if (stos) {
            /*
             * DF set a quarter of the time: TCG reads env's (cpu_exec
             * takes it from EFLAGS), units fenv's.
             */
            int df = rnd() % 4 ? 1 : -1;

            cpu_env(cs)->df = df;
            cpu_env(cs)->eflags = (cpu_env(cs)->eflags & ~DF_MASK) |
                                  (df < 0 ? DF_MASK : 0);
            ((CPUX86State *)(fenv + XTD_FENV_AT))->df = df;
            ((CPUX86State *)(fenv + XTD_FENV_AT))->eflags =
                cpu_env(cs)->eflags;
        }

        if (poll_all()) {
            /* The entry poll fires: nothing runs, the state comes back. */
            memcpy(dscr, pre, XTD_SCR_SIZE);
            xpages_set(xpre);
            d = in;
            *pollw = 0xffff0000;
            ymm_to_env(fenv + XTD_FENV_AT, &d);
            fp_to_fenv(fenv + XTD_FENV_AT, cpu_env(cs));
            xtd_enter_asm(&d, code, fenv + XTD_FENV_AT);
            fp_from_fenv(fenv + XTD_FENV_AT, cpu_env(cs));
            ymm_from_env(fenv + XTD_FENV_AT, &d);
            compare(name, "entry", s, 0, &in, ef, &in, ef, 0, &d, pre,
                    dscr, &rs, xpages_are(xpre));
        }

        /*
         * Mode 0: the first back edge's poll firing, from the entry or (half
         * the time) a join; 1: N back edges from the entry, through the
         * entry poll; 2: N back edges from a join chosen at random.  A join's
         * state is the same on every edge in, so it is an entry for the test.
         */
        for (int mode = 0; mode < (u->records ? 4 : 3); mode++) {
            /* Mode 3: one record alone, the accesses before it done. */
            bool alone = false;
            int start = u->entry_idx;
            int rk = -1;
            static uint32_t rec_was[XTD_MAX_REC];
            vaddr stop_pc = 0;
            bool stopped = false;

            if (mode == 3) {
                /*
                 * Mode 3: a fault at a record chosen at random.  Its access
                 * branches to its recovery stub instead, and so do the
                 * instruction's other accesses that aren't elements (a
                 * failed LOCK CMPXCHG's second attempt): whichever is
                 * reached first faults, as on a page that faults them all.
                 * TCG runs from the entry, or half the time a join, to that
                 * instruction's first execution.  The flags dead into the
                 * instruction aren't compared: a handler sees env's last
                 * exported ones there (CH-105-design §8).
                 */
                rk = rnd() % u->records;
                stop_pc = xtd_stub[u->rec_stub[rk]].rip;
            }
            if (u->ncopy && mode == 0) {
                continue;       /* its back edges aren't TCG's */
            }
            if (!u->ncopy && (mode == 2 || (mode != 1 && rnd() % 2))) {
                do {
                    start = rnd() % nlow;
                } while (!u->insn[start].join);
            }
            nback = mode == 0 ? 1 : mode == 3 || u->ncopy ? 1000
                    : 2 + rnd() % 15;
            xin = xgen;
            if (nice) {
                rnd_x87d(u, start, cpu_env(cs), &xin);
            }
            for (int tries = 0;; tries++) {
                memcpy(tscr, pre, XTD_SCR_SIZE);
                xpages_set(xpre);
                last = -1;
                cpu_set_mxcsr(cpu_env(cs), mx);
                x87_load(cpu_env(cs), &xin);
                r = tcg_run(cs, u, nlow, u->insn[start].pc, &in, ef, nback,
                            &t, &ef_t, &undef, rs.hits, &fail, &last,
                            stop_pc, rk >= 0 ? u->rec_elem[rk] : -1,
                            &stopped);
                if (r == RUN_EQUAL && tries < 32) {
                    stq_le_p(pre + (xtd_cx_addr - XTD_SCR), xtd_cx_val);
                    continue;
                }
                if ((r != RUN_OOB && r != RUN_CROSS) || tries == 32 ||
                    !src_repair(cpu_env(cs), &u->insn[fail], &in, pre,
                                r == RUN_CROSS)) {
                    break;
                }
                rs.repairs++;
            }
            if (r != RUN_OK) {
                rs.unrepaired++;
                if (r == RUN_OOB || r == RUN_CROSS) {
                    rs.fail_at[fail]++;
                }
                rs.oob += r == RUN_OOB;
                rs.fault += r == RUN_FAULT;
                rs.longrun += r == RUN_LONG;
                rs.cross += r == RUN_CROSS;
                continue;
            }
            memcpy(post, tscr, XTD_SCR_SIZE);
            xpages_get(xpost);
            memcpy(dscr, pre, XTD_SCR_SIZE);
            xpages_set(xpre);
            d = in;
            if (mode == 1 || (mode == 2 && rnd() % 2)) {
                uint64_t *top = (uint64_t *)(uintptr_t)in.ring - 2;

                top[0] = t.rip;     /* the RIP a RET will pop, if one ends it */
                top[1] = landing_for(t.rip);
                d.ring = (uintptr_t)top;
            }
            /* The poll alone stops the poll run: the counter can't. */
            *pollw = mode == 0 ? 0xffff0000 : 0;
            *count = mode == 0 ? 1000 : nback;
            if (mode == 3) {
                int at = u->rec_at[rk];

                bool store, first = true;

                /* A MOV's store with a lookup has two, and runs one. */
                alone = rnd() % 2 && !stores_two(u, stop_pc) &&
                        !(xtd_store_wc &&
                          u->insn[u->rec_insn[rk]].op == XTD_MOV);
                if ((u->insn[u->rec_insn[rk]].op == XTD_MOVS ||
                     u->insn[u->rec_insn[rk]].op == XTD_STOS) &&
                    is_rep(&u->insn[u->rec_insn[rk]])) {
                    first = string_first(u, rk, t.r, &store);
                    alone = first && store;
                }
                if (u->ncopy && stopped && !copy_first(u, rk, &alone)) {
                    continue;
                }
                if (getenv("XTCG_DT_VERBOSE")) {
                    fprintf(stderr, "xtd: state %" PRIu64 " record %d at"
                            " word %d (%08x), stub %d, rip %" VADDR_PRIx
                            ", stopped %d\n", s, rk, at, code[at],
                            u->rec_word[rk], stop_pc, stopped);
                }
                {
                    uint64_t rip = u->insn[u->rec_insn[rk]].pc;

                    memcpy(xtd_fault_glue + 2, &rip, 8);
                }
                for (int k = 0; k < u->records; k++) {
                    int ak = u->rec_at[k];

                    if (k != rk &&
                        (alone || u->rec_elem[k] >= 0 || u->rec_elem[rk] >= 0 ||
                         xtd_stub[u->rec_stub[k]].rip != stop_pc)) {
                        continue;
                    }
                    rec_was[k] = code[ak];
                    code[ak] = a64_b(((u->rec_word[k] < 0
                                       ? xtd_fault_glue - code
                                       : u->rec_word[k]) - ak) * 4);
                    __builtin___clear_cache((char *)(code + ak),
                                            (char *)(code + ak + 1));
                }
                rs.rec_reached += stopped;
                rs.rec_hit[rk] += stopped && first;
                undef |= stopped ? F_ALL & ~u->rec_live[rk] : 0;
            }
            in.rip = d.rip = u->insn[start].pc;
            ring0 = d.ring;
            /*
             * A hit is owed when the run ends in a lookup of a RIP the table
             * holds, or a RET whose ring top was seeded with its return, and
             * no poll is pending.
             */
            {
                const XtdInsn *li = last >= 0 ? &u->insn[last] : NULL;
                uint64_t *e = lut + 2 * (t.rip & ((1u << XTD_LUT_BITS) - 1));

                owed = (mode == 1 || mode == 2) && li && t.rip != 0 &&
                       ((li->op == XTD_RET && d.ring != in.ring) ||
                        ((li->op == XTD_JMPM || li->op == XTD_CALLM ||
                          li->op == XTD_RET) && e[0] == t.rip));
            }
            xtd_hit = 0;
            /* MXCSR's flags as TCG's run left them, then the unit's. */
            fx_t = get_float_exception_flags(&cpu_env(cs)->sse_status);
            mx_t = cpu_env(cs)->mxcsr;
            fm_t = fp_mode(&cpu_env(cs)->sse_status);
            fh_t = fp_held_for(cpu_env(cs), mx_t);
            x87_save(cpu_env(cs), &xt);
            x87_load(cpu_env(cs), &xin);
            cpu_set_mxcsr(cpu_env(cs), mx);
            x86_host_fp_enter(cpu_env(cs));
            ymm_to_env(fenv + XTD_FENV_AT, &d);
            fp_to_fenv(fenv + XTD_FENV_AT, cpu_env(cs));
            if (u->xany) {
                xtd_x87_pack((CPUX86State *)(fenv + XTD_FENV_AT));
            }
            /* What units must not take for zeros. */
            asm volatile("movi v8.16b, #255; movi v9.16b, #255;"
                         "movi v10.16b, #255; movi v11.16b, #255;"
                         "movi v12.16b, #255; movi v13.16b, #255;"
                         "movi v14.16b, #255; movi v15.16b, #255"
                         : : : "v8", "v9", "v10", "v11", "v12", "v13", "v14",
                         "v15");
            xtd_enter_asm(&d, code + enter_word(u, start, mode),
                          fenv + XTD_FENV_AT);
            xtd_x87_release((CPUX86State *)(fenv + XTD_FENV_AT));
            if (xtd_rt32) {
                /* No guest register's: units hold 80-bit values there. */
                memset(d.r + 8, 0, 8 * sizeof(d.r[0]));
            }
            fh_d = fp_held((CPUX86State *)(fenv + XTD_FENV_AT));
            fp_from_fenv(fenv + XTD_FENV_AT, cpu_env(cs));
            ymm_from_env(fenv + XTD_FENV_AT, &d);
            x86_host_fp_exit(cpu_env(cs));
            x87_save(cpu_env(cs), &xd);
            fx_d = get_float_exception_flags(&cpu_env(cs)->sse_status);
            mx_d = cpu_env(cs)->mxcsr;
            fm_d = fp_mode(&cpu_env(cs)->sse_status);
            in.rip = u->entry;
            if (mode == 0 && (d.rip & XTD_RIP_SLOW) && u->x87d) {
                slow_exit_check(cs, u, nlow, name, s, u->insn[start].pc, &in,
                                ef, mx, &xin, &d, pre, tscr, dscr, &rs);
            }
            resumed = false;
            out_rip = d.rip & ~(XTD_RIP_TCG | XTD_RIP_SLOW);
            if (((d.rip & XTD_RIP_SLOW) && u->xany) ||
                ((d.rip & XTD_RIP_TCG) && u->xany &&
                 ((d.rip & ~XTD_RIP_TCG) != t.rip || !leaves_at(u, t.rip) ||
                  memcmp(d.r, t.r, sizeof(d.r))))) {
                resumed = resume(cs, u, nlow, name, mode == 0 ? 1 : *count,
                                 &d, dscr, tscr,
                                 stop_pc, rk >= 0 ? u->rec_elem[rk] : -1, &t,
                                 post, &xt);
                x87_save(cpu_env(cs), &xd);
                fx_d = get_float_exception_flags(&cpu_env(cs)->sse_status);
                mx_d = cpu_env(cs)->mxcsr;
                fm_d = fp_mode(&cpu_env(cs)->sse_status);
                fh_d = fp_held_for(cpu_env(cs), mx_d);
                rs.resumed++;
                rs.resumed_at[MAX(find_insn(u, out_rip), 0)]++;
            }
            rs.x87d += u->x87d;
            if (u->xany) {
                /*
                 * TCG's temporary, and the flags its helpers gather, which
                 * nothing reads: FPUS has each one's own.
                 */
                xd.ft0 = xt.ft0;
                set_float_exception_flags(0, &xt.fs);
                set_float_exception_flags(0, &xd.fs);
            }
            if (d.rip & XTD_RIP_TCG) {
                /* For TCG to run (a DIV), or a guest's non-canonical RIP. */
                if (leaves_at(u, d.rip & ~XTD_RIP_TCG)) {
                    d.rip &= ~XTD_RIP_TCG;
                }
            }
            {
                uint64_t *e = lut + 2 * (d.rip & ((1u << XTD_LUT_BITS) - 1));

                e[0] = d.rip;
                e[1] = landing_for(d.rip);
            }
            if (mode == 3 && find_insn(u, d.rip) >= 0 &&
                u->insn[find_insn(u, d.rip)].op == XTD_CVTPS2PH) {
                /*
                 * Its store faulted after its conversion, which TCG's code
                 * runs first too: the flags it raised, a run of it again
                 * raises again.
                 */
                if (!(fx_mxcsr(fx_t) & ~fx_mxcsr(fx_d))) {
                    fx_d = fx_t;
                }
            }
            if (mode == 3) {
                /* As linked: XTCG_DT_MUTATE's change kept. */
                for (int k = 0; k < u->records; k++) {
                    int ak = u->rec_at[k];

                    if (k != rk &&
                        (alone || u->rec_elem[k] >= 0 || u->rec_elem[rk] >= 0 ||
                         xtd_stub[u->rec_stub[k]].rip != stop_pc)) {
                        continue;
                    }
                    code[ak] = rec_was[k];
                    __builtin___clear_cache((char *)(code + ak),
                                            (char *)(code + ak + 1));
                }
            }
            XtdOp lop = last >= 0 ? u->insn[last].op : XTD_NONE;

            if (mode == 0 && xtd_hit && (lop == XTD_JMPM ||
                                         lop == XTD_CALLM || lop == XTD_RET) &&
                rs.bad++ < 8) {
                /* With the poll pending a lookup must leave by its poll. */
                fprintf(stderr, "MISMATCH %s poll state %" PRIu64 ": a lookup"
                        " hit with a poll pending\n", name, s);
            }
            if (resumed) {
                owed = false;
                last = -1;
            }
            if (owed && !xtd_hit && t.rip == d.rip && rs.bad++ < 8) {
                fprintf(stderr, "MISMATCH %s %s state %" PRIu64 ": the run"
                        " left by a miss where a hit was owed (to %" PRIx64
                        ")\n", name, mode == 1 ? "count" : "join", s, t.rip);
            }
            rs.hits_owed += owed;
            rs.hits_seen += owed && xtd_hit;
            /*
             * A call's ring push: {its return RIP, its landing} on top (the
             * ring isn't guest state: checked here, not by compare).
             */
            if (mode != 3 && last >= 0 && (u->insn[last].op == XTD_CALL ||
                                            u->insn[last].op == XTD_CALLM) &&
                u->insn[last].ft >= 0) {
                const XtdInsn *c = &u->insn[last];
                uint64_t *top = (uint64_t *)(uintptr_t)d.ring;
                uint64_t land = (uintptr_t)(code +
                                            u->insn[c->ft].code_start);

                if (d.ring != ring0 - 16 ||
                    top[0] != c->pc + c->len || top[1] != land) {
                    if (rs.bad++ < 8) {
                        fprintf(stderr, "MISMATCH %s ring push after the call"
                                " at %" VADDR_PRIx ": top %" PRIx64 " {%"
                                PRIx64 ", %" PRIx64 "}\n", name, c->pc,
                                d.ring, top[0], top[1]);
                    }
                }
            }
            if (getenv("XTCG_DT_VERBOSE")) {
                fprintf(stderr, "xtd: state %" PRIu64 " mode %d start %"
                        VADDR_PRIx " landing %d last %d (entered at word"
                        " %d; ended at %" PRIx64 ")\n", s, mode,
                        u->insn[start].pc, u->insn[start].landing, last,
                        enter_word(u, start, mode), d.rip);
            }
            if (fx_mxcsr(fx_t) != fx_mxcsr(fx_d) && rs.bad < 8) {
                fprintf(stderr, "   MXCSR %04x: FP flags tcg %02x direct %02x"
                        "\n", mx, fx_t, fx_d);
            }
            /* env->mxcsr, softfloat's mode, FPCR and env's modes for it. */
            if ((mx_t != mx_d || fm_t != fm_d ||
                 memcmp(&fh_t, &fh_d, sizeof(fh_t))) && rs.bad < 8) {
                fprintf(stderr, "   MXCSR %04x: env->mxcsr tcg %04x direct"
                        " %04x, softfloat mode %02x %02x, FPCR and the"
                        " modes %x %x %x %x, %x %x %x %x\n", mx, mx_t, mx_d,
                        fm_t, fm_d, fh_t.fpcr, fh_t.guest, fh_t.native,
                        fh_t.held, fh_d.fpcr, fh_d.guest, fh_d.native,
                        fh_d.held);
            }
            x_ok = x87_same(&xt, &xd, mode == 3 && stopped);
            if (!x_ok && rs.bad < 8) {
                x87_print("tcg", &xt);
                x87_print("direct", &xd);
            }
            if (compare(name, mode == 0 ? "poll" : mode == 1 ? "count"
                        : mode == 2 ? "join" : "record",
                        s, nback, &in, ef,
                        &t, ef_t, undef, &d, post, dscr, &rs,
                        x_ok && xpages_are(xpost) &&
                        fx_mxcsr(fx_t) == fx_mxcsr(fx_d) && mx_t == mx_d &&
                        fm_t == fm_d && !memcmp(&fh_t, &fh_d, sizeof(fh_t)))) {
                rs.rec_compared += stopped;
            }
            for (int e = 0;; e++) {
                if (e == rs.nexit && e < 16) {
                    rs.exit_rip[rs.nexit++] = t.rip;
                }
                if (e == rs.nexit || rs.exit_rip[e] == t.rip) {
                    rs.exit_n[mode][e] += e < rs.nexit;
                    break;
                }
            }
        }
    }
    fprintf(stderr, "== %s: %d insns, %d lowered; %" PRIu64 " states; runs"
            " compared %" PRIu64 ", mismatches %" PRIu64 "; skipped: out of"
            " scratch %" PRIu64 ", 16-byte crossings %" PRIu64 ", faults %"
            PRIu64 ", too long %" PRIu64 " (states repaired %" PRIu64
            " times)\n   executed per insn:", name, u->n, nlow, rs.states,
            rs.compared, rs.bad, rs.oob, rs.cross, rs.fault, rs.longrun,
            rs.repairs);
    for (int i = 0; i < nlow; i++) {
        fprintf(stderr, " %" PRIu64, rs.hits[i]);
    }
    fprintf(stderr, "\n   lookup and ring hits owed %" PRIu64 ", taken %"
            PRIu64, rs.hits_owed, rs.hits_seen);
    if (rs.x87d) {
        fprintf(stderr, "\n   doubles: runs %" PRIu64 ", ended by TCG %"
                PRIu64 ", compared where they left %" PRIu64 " (not found %"
                PRIu64 ")", rs.x87d, rs.resumed, rs.slow_compared,
                rs.slow_unseen);
        for (int i = 0; i < u->n; i++) {
            if (rs.resumed_at[i]) {
                fprintf(stderr, " %" VADDR_PRIx ":%" PRIu64, u->insn[i].pc,
                        rs.resumed_at[i]);
            }
        }
    }
    fprintf(stderr, "\n   records %d: faults at them reached %" PRIu64
            ", agreeing %" PRIu64 "; never reached:", u->records,
            rs.rec_reached, rs.rec_compared);
    for (int k = 0; k < u->records; k++) {
        if (!rs.rec_hit[k]) {
            fprintf(stderr, " %d (%" VADDR_PRIx ")", k,
                    xtd_stub[u->rec_stub[k]].rip);
        }
    }
    fprintf(stderr, "\n   skipped at:");
    for (int i = 0; i < nlow; i++) {
        if (rs.fail_at[i]) {
            fprintf(stderr, " %" VADDR_PRIx " %" PRIu64, u->insn[i].pc,
                    rs.fail_at[i]);
        }
    }
    fprintf(stderr, "\n   never executed: ");
    for (int i = 0, run = -1; i <= nlow; i++) {
        bool z = i < nlow && !rs.hits[i];

        if (z && run < 0) {
            run = i;
        } else if (!z && run >= 0) {
            fprintf(stderr, " %" VADDR_PRIx "-%" VADDR_PRIx, u->insn[run].pc,
                    u->insn[i - 1].pc);
            run = -1;
        }
    }
    fprintf(stderr, "\n   stopped at (poll, count, join, record):");
    for (int e = 0; e < rs.nexit; e++) {
        fprintf(stderr, " %" PRIx64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                " %" PRIu64, rs.exit_rip[e], rs.exit_n[0][e],
                rs.exit_n[1][e], rs.exit_n[2][e], rs.exit_n[3][e]);
    }
    fprintf(stderr, "\n");
}

/*
 * XTCG_DT_JOINS=SEED: other units' joins, for discovery to end at or keep
 * past: the region's joins and Jcc fall-throughs, each chosen by a hash
 * of its RIP and SEED (all when SEED is 0), their units not holding the
 * entry.
 */
static vaddr dt_joins[XTD_MAX_INSNS * 2];
static int dt_njoins;

static bool dt_is_join(vaddr pc, vaddr entry, bool *holds)
{
    *holds = false;
    for (int i = 0; i < dt_njoins; i++) {
        if (dt_joins[i] == pc) {
            return true;
        }
    }
    return false;
}

static void dt_pick_joins(XtdUnit *u, uint64_t seed)
{
    dt_njoins = 0;
    for (int i = 0; i < u->n; i++) {
        XtdInsn *in = &u->insn[i];
        vaddr c[2] = { in->join && i != u->entry_idx ? in->pc : 0,
                       in->op == XTD_JCC && in->ft >= 0
                       ? u->insn[in->ft].pc : 0 };

        for (int k = 0; k < 2; k++) {
            if (c[k] && dt_njoins < ARRAY_SIZE(dt_joins) &&
                (!seed || ((c[k] ^ seed) * 0x9e3779b97f4a7c15ull) >> 63)) {
                dt_joins[dt_njoins++] = c[k];
            }
        }
    }
}

#ifdef XTD_X87_FAST
/*
 * XTCG_DT_FAST87=N: each routine of x87-fast.S against its helper, on N
 * random states: the x87 state, the result, and what the routine keeps
 * must be the same.
 */
uint64_t xtd_fast87_shim(const void *entry, const void *fn, CPUX86State *env,
                         uint64_t a, uint64_t b, uint64_t *io);
asm(
    "   .p2align 4\n"
    "   .type xtd_fast87_shim, %function\n"
    "xtd_fast87_shim:\n"
    "   hint #34\n"
    "   stp x29, x30, [sp, #-48]!\n"
    "   stp x28, x5, [sp, #16]\n"
    "   ldr x6, [x5]\n"
    "   mov x11, x0\n"
    "   mov x10, x1\n"
    "   mov x28, x2\n"
    "   mov x12, x3\n"
    "   mov x13, x4\n"
    "   mov x0, #1\n"
    "   mov x1, #2\n"
    "   mov x2, #3\n"
    "   mov x3, #4\n"
    "   mov x4, #5\n"
    "   mov x8, #6\n"
    "   mov x9, #7\n"
    "   mov x17, #8\n"
    "   mov x14, #0\n"
    "   msr nzcv, x6\n"
    "   blr x11\n"
    "   mrs x6, nzcv\n"
    "   ldr x5, [sp, #24]\n"
    "   stp x6, x12, [x5]\n"
    "   stp x13, x14, [x5, #16]\n"
    "   str x11, [x5, #32]\n"
    "   lsl x1, x1, #4\n"
    "   add x0, x0, x1\n"
    "   add x0, x0, x2, lsl #8\n"
    "   add x0, x0, x3, lsl #12\n"
    "   add x0, x0, x4, lsl #16\n"
    "   add x0, x0, x8, lsl #20\n"
    "   add x0, x0, x9, lsl #24\n"
    "   add x0, x0, x17, lsl #28\n"
    "   ldp x28, x1, [sp, #16]\n"
    "   ldp x29, x30, [sp], #48\n"
    "   ret\n"
    "   .size xtd_fast87_shim, . - xtd_fast87_shim\n"
);

/* A significand: random, or with long runs of ones or zeros. */
static uint64_t rnd_sig(void)
{
    uint64_t v = rnd();

    switch (rnd() % 8) {
    case 0:
        v = -1ull << (rnd() % 64);
        break;
    case 1:
        v = -1ull << (rnd() % 64) | 1ull << (rnd() % 64);
        break;
    case 2:
        v = -1ull >> (rnd() % 64);
        break;
    case 3:
        v &= -1ull << (rnd() % 64);
        break;
    case 4:
        v = 1ull << (rnd() % 64) | (rnd() % 4 - 1);
        break;
    default:
        break;
    }
    return v | 1ull << 63;
}

static floatx80 rnd_near(int exp)
{
    int e = exp + (rnd() % 4 ? (int)(rnd() % 7) - 3 : (int)(rnd() % 141) - 70);

    if (rnd() % 32 == 0) {
        return rnd_x80();
    }
    if (rnd() % 32 == 0) {
        return make_floatx80(rnd() & 0x8000, 0);
    }
    return make_floatx80((rnd() & 0x8000) | (e & 0x7fff), rnd_sig());
}

/* V's low N bits half a unit above them, or next to that, or to 0 or 1. */
static uint64_t rnd_half(uint64_t v, int n)
{
    uint64_t half = n ? 1ull << (n - 1) : 0;
    uint64_t low[] = { half, half + 1, half - 1, 0, 1, -1ull };
    uint64_t mask = n >= 64 ? -1ull : (1ull << n) - 1;

    v = (v & ~mask) | (low[rnd() % ARRAY_SIZE(low)] & mask);
    return v | 1ull << 63;
}

/*
 * A and B made such that a product has about one bit more than fits, or
 * that the part of the smaller below a sum's last place is about a half;
 * and A such that it's about halfway between two of a narrower format.
 */
static void rnd_ties(floatx80 *a, floatx80 *b, bool mul, bool conv)
{
    if (conv) {
        int e = 0x403e - (a->high & 0x7fff);

        a->low = rnd_half(a->low, rnd() % 4 && e >= 0 && e <= 64 ? e
                                  : rnd() % 2 ? 11 : 40);
    } else if (mul) {
        int i = 2 + rnd() % 61, j = 65 + rnd() % 2 - i;

        a->low = (rnd() | 1) << (64 - i) | 1ull << 63;
        b->low = (rnd() | 1) << (64 - j) | 1ull << 63;
        if (rnd() % 8 == 0) {
            b->low |= 1;
        }
    } else {
        int d = rnd() % 67, cut = d + (int)(rnd() % 3) - 1;

        b->high = (b->high & 0x8000) | (((a->high & 0x7fff) - d) & 0x7fff);
        b->low = rnd_half(b->low, MAX(0, MIN(64, cut)));
        if (rnd() % 2) {
            floatx80 t = *a;

            *a = *b;
            *b = t;
        }
    }
}

static int fast87_bits(const char *name)
{
    if (strncmp(name, "fst", 3) && strncmp(name, "fis", 3)) {
        return 0;
    }
    return strstr(name, "ll_") || !strncmp(name, "fstl", 4) ? 64 : 32;
}

static void fast87_tool(CPUX86State *env, uint64_t n)
{
    static const struct {
        const char *name;
        const void *fn, *fast;
    } tab[] = {
#define X(f) { #f, XH(HELPER(f)), XH(xtd_x87_##f) },
        XF_ALL(X)
#undef X
    };
    static uint64_t runs[ARRAY_SIZE(tab)], hits[ARRAY_SIZE(tab)];
    unsigned bad = 0;

    for (uint64_t k = 0; k < n; k++) {
        static const int at[] = { 0x3fff, 0x3fff, 0x401e, 0x403e, 0x3c01,
                                  0x43fe, 0x3f81, 0x407e, 0x7ffe, 1, 0x400e };
        int i = rnd() % ARRAY_SIZE(tab), bits = fast87_bits(tab[i].name);
        int exp = at[rnd() % ARRAY_SIZE(at)];
        uint64_t a = 0, b = 0, flags = (rnd() & 15) << 28, kept[2];
        uint64_t io[2][5] = { { flags }, { flags } };
        uint64_t src = env->cc_src = rnd();
        XtdX87 in, r[2];
        uint64_t cc[2];
        uint16_t fpuc = 0x37f | (rnd() % 4) << 10;

        rnd_x87(env, &in);
        for (int j = 0; j < 8; j++) {
            env->fpregs[j].d = rnd_near(exp);
        }
        env->ft0 = rnd_near(exp);
        if (rnd() % 16 == 0) {
            env->ft0 = env->fpregs[env->fpstt].d;
        }
        if (rnd() % 16) {
            cpu_set_fpuc(env, fpuc);
        }
        if (strstr(tab[i].name, "STN")) {
            a = rnd() % 8;
        }
        if (rnd() % 2) {
            floatx80 *st = &env->fpregs[env->fpstt].d;
            floatx80 *other = strstr(tab[i].name, "STN")
                              ? &env->fpregs[(env->fpstt + a) & 7].d
                              : &env->ft0;

            rnd_ties(st, other, strstr(tab[i].name, "mul"), bits);
            if (strstr(tab[i].name, "div") && rnd() % 2) {
                /* The one nearly a multiple of the other, or the same */
                float_status fs = env->fp_status;

                *st = floatx80_mul(*other, rnd_near(0x3fff), &fs);
                st->low += (int64_t)(rnd() % 5) - 2;
            }
        }
        if (strstr(tab[i].name, "STN")) {
            /* the register's number alone */
        } else if (!strcmp(tab[i].name, "fldcw")) {
            a = rnd() & 0xffff;
        } else if (!strncmp(tab[i].name, "fild", 4)) {
            a = rnd() % 2 ? rnd_val(0, false) : (int64_t)rnd() >> (rnd() % 64);
            if (strncmp(tab[i].name, "fildll", 6)) {
                a = (uint32_t)a;
            }
        } else if (strstr(tab[i].name, "FT0")) {
            a = env->ft0.low;
            b = env->ft0.high;
        }
        x87_save(env, &in);
        for (int m = 0; m < 2; m++) {
            x87_load(env, &in);
            env->cc_src = src;
            env->cc_op = CC_OP_DYNAMIC;
            kept[m] = xtd_fast87_shim(m ? tab[i].fast : xtd_call_stub,
                                      tab[i].fn, env, a, b, io[m]);
            x87_save(env, &r[m]);
            cc[m] = env->cc_src ^ (uint64_t)env->cc_op << 40;
        }
        runs[i]++;
        hits[i] += io[1][3] != 0xdead000000005a5aull;
        if (memcmp(&r[0], &r[1], sizeof(r[0])) || kept[0] != kept[1] ||
            io[1][0] != flags || cc[0] != cc[1] ||
            !(uint32_t)io[0][4] ||
            (!(uint32_t)io[1][4] && in.fpus & ~in.fpuc & 0x3f &&
             strcmp(tab[i].name, "fldcw")) ||
            (bits && (io[0][1] ^ io[1][1]) << (64 - bits)) ||
            (!strcmp(tab[i].name, "fildl_FT0") &&
             (io[1][1] != r[0].ft0.low ||
              (uint16_t)io[1][2] != r[0].ft0.high))) {
            if (bad++ < 20) {
                fprintf(stderr, "== %s: arg %" PRIx64 " fpuc %04x result %"
                        PRIx64 ", not %" PRIx64 "\n", tab[i].name, a, in.fpuc,
                        io[1][1], io[0][1]);
                x87_print("in    ", &in);
                x87_print("helper", &r[0]);
                x87_print("fast  ", &r[1]);
            }
        }
    }
    for (int i = 0; i < ARRAY_SIZE(tab); i++) {
        fprintf(stderr, "%-14s %12" PRIu64 " runs, %5.1f%% fast\n",
                tab[i].name, runs[i],
                100.0 * hits[i] / MAX(runs[i], 1));
    }
    fprintf(stderr, "fast87: %u mismatches of %" PRIu64 "\n", bad, n);
    exit(bad != 0);
}

#ifdef XTD_X87_EXT
/* Zero or normal: what units give the routines. */
static bool ext87_class(floatx80 a)
{
    int e = a.high & 0x7fff;

    return a.low >> 63 ? e && e != 0x7fff : !a.low && !e;
}

/*
 * XTCG_DT_EXT87=N: the same for the register forms (ext_*) against
 * softfloat, half of each kind's operands made for ties.
 */
static void ext87_tool(CPUX86State *env, uint64_t n)
{
    static const struct {
        const char *name;
        const void *fn;
        int kind, rz;
    } tab[] = {
#define X(f, k, z) { #f, XH(xtd_x87_ext_##f), k, z },
        XE_ALL(X)
#undef X
    };
    static uint64_t runs[ARRAY_SIZE(tab)], hits[ARRAY_SIZE(tab)];
    unsigned bad = 0;

    for (uint64_t k = 0; k < n; k++) {
        static const int at[] = { 0x3fff, 0x3fff, 0x401e, 0x403e, 0x3c01,
                                  0x43fe, 0x3f81, 0x407e, 0x7ffe, 1, 0x400e };
        int i = rnd() % ARRAY_SIZE(tab), kind = tab[i].kind;
        int exp = at[rnd() % ARRAY_SIZE(at)], flags;
        floatx80 a = rnd_near(exp), b = rnd_near(exp), w = { 0 };
        uint16_t was = rnd() % 2 ? 0 : 0x20, fpus;
        uint64_t want = 0, got, nzcv;
        uint32_t high, slow, wnz = 0, rz;
        float_status st = env->fp_status;
        bool ok = true;

        if (rnd() % 2) {
            rnd_ties(&a, &b, kind == XT_MUL, kind >= XT_F64 ||
                                             kind == XT_RNDINT);
            if (kind == XT_DIV && rnd() % 2) {
                float_status s = st;

                a = floatx80_mul(b, rnd_near(0x3fff), &s);
                a.low += (int64_t)(rnd() % 5) - 2;
            } else if (kind == XT_SQRT) {
                /* A square, or next to one */
                uint64_t r = rnd_sig() >> (rnd() % 2 ? 32 : 0);
                __uint128_t q = (__uint128_t)r * r;
                int z = q >> 64 ? clz64(q >> 64) : 64 + clz64(q);

                a.low = (uint64_t)(q << z >> 64) + rnd() % 3 - 1;
                a.high = (a.high & 0x7ffe) | (z & 1);
            } else if (kind == XT_CMP && rnd() % 2) {
                b = a;
                b.low += (int64_t)(rnd() % 3) - 1;
            }
        }
        if (kind == XT_SQRT && rnd() % 8) {
            a.high &= 0x7fff;
        }
        if (rnd() % 64 == 0) {
            b.high = a.high;
            b.low = a.low;
        }
        set_floatx80_rounding_precision(floatx80_precision_x, &st);
        if (!ext87_class(a) || !ext87_class(b)) {
            continue;
        }
        env->fpuc = 0x37f | (rnd() % 4) << 10;
        rz = tab[i].rz == 2 ? env->fpuc >> 10 & 3 : tab[i].rz ? 3 : 0;
        set_float_rounding_mode(rz ? float_round_to_zero
                                   : float_round_nearest_even, &st);
        set_float_exception_flags(0, &st);
        env->fpus = was;
        {
            register uint64_t x12 asm("x12") = kind < XT_SQRT ||
                                               kind == XT_CMP ? b.low : a.low;
            register uint32_t x13 asm("x13") = kind < XT_SQRT ||
                                               kind == XT_CMP ? b.high : a.high;
            register uint64_t x14 asm("x14") = a.low;
            register uint32_t x15 asm("x15") = a.high;
            register uint64_t x11 asm("x11");
            register void *x28 asm("x28") = env;
            register const void *x10 asm("x10") = tab[i].fn;

            asm volatile("blr x10\n"
                         "mrs %[f], nzcv"
                         : "+r"(x10), "=r"(x11), "+r"(x12), "+r"(x13),
                           "+r"(x14), "+r"(x15), [f] "=&r"(nzcv)
                         : "r"(x28)
                         : "x6", "x7", "x30", "v16", "v17", "cc", "memory");
            got = x12;
            high = (uint16_t)x13;
            slow = !(uint32_t)x11;
        }
        fpus = env->fpus;
        runs[i]++;
        if (!slow && a.low && rz % 3 && bad++ < 20) {
            fprintf(stderr, "== %s: rounding %u done\n", tab[i].name, rz);
        }
        if (slow) {
            if (fpus != was && bad++ < 20) {
                fprintf(stderr, "== %s: slow, but fpus changed\n",
                        tab[i].name);
            }
            continue;
        }
        hits[i]++;
        switch (kind) {
        case XT_ADD:
            w = floatx80_add(a, b, &st);
            break;
        case XT_MUL:
            w = floatx80_mul(a, b, &st);
            break;
        case XT_DIV:
            w = floatx80_div(a, b, &st);
            break;
        case XT_SQRT:
            w = floatx80_sqrt(a, &st);
            break;
        case XT_RNDINT:
            w = floatx80_round_to_int(a, &st);
            break;
        case XT_CMP:
            switch (floatx80_compare(a, b, &st)) {
            case float_relation_less:
                wnz = 8;
                break;
            case float_relation_equal:
                wnz = 6;
                break;
            case float_relation_greater:
                wnz = 2;
                break;
            default:
                wnz = 3;
            }
            ok = nzcv >> 28 == wnz;
            break;
        case XT_F64:
            want = float64_val(floatx80_to_float64(a, &st));
            break;
        case XT_F32:
            want = float32_val(floatx80_to_float32(a, &st));
            got = (uint32_t)got;
            break;
        case XT_I16:
            want = floatx80_to_int32(a, &st);
            ok = (int32_t)want == (int16_t)want && (uint16_t)got ==
                                                   (uint16_t)want;
            break;
        case XT_I32:
            want = (uint32_t)floatx80_to_int32(a, &st);
            got = (uint32_t)got;
            break;
        default:
            want = floatx80_to_int64(a, &st);
            break;
        }
        if (kind <= XT_RNDINT) {
            ok = w.low == got && w.high == high;
        } else if (kind >= XT_F64 && kind != XT_I16) {
            ok = got == want;
        }
        flags = get_float_exception_flags(&st);
        if (!ok || (flags & ~float_flag_inexact) ||
            fpus != (was | (flags ? 0x20 : 0))) {
            if (bad++ < 20) {
                fprintf(stderr, "== %s: %04x:%016" PRIx64 " %04x:%016" PRIx64
                        ": %04x:%016" PRIx64 " nzcv %x fpus %02x, not %04x:%016"
                        PRIx64 " %016" PRIx64 " nzcv %x flags %x\n",
                        tab[i].name, a.high, a.low, b.high, b.low, high, got,
                        (int)(nzcv >> 28), fpus, w.high, w.low, want, wnz,
                        flags);
            }
        }
    }
    for (int i = 0; i < ARRAY_SIZE(tab); i++) {
        fprintf(stderr, "%-14s %12" PRIu64 " runs, %5.1f%% fast\n",
                tab[i].name, runs[i], 100.0 * hits[i] / MAX(runs[i], 1));
    }
    fprintf(stderr, "ext87: %u mismatches of %" PRIu64 "\n", bad, n);
    exit(bad != 0);
}
#endif
#endif

/* XTCG_DT_WC=1: every MOV's store looks its address up. */
static int run_store_wc(vaddr pc)
{
    return pc & 1 ? XTD_WC_LOOKUP : XTD_WC_UNALIGNED;
}

void xtd_run_tool(CPUX86State *env, const char *file)
{
    CPUState *cs = env_cpu(env);
    FILE *f = fopen(file, "r");
    const char *ns = getenv("XTCG_DT_STATES");
    const char *seed = getenv("XTCG_DT_SEED");
    uint64_t nstates = 2000;
    const char *c32 = getenv("XTCG_DT_CODE32");
    const char *pc64 = getenv("XTCG_DT_PC64");   /* 1, z: toward zero */
    uint32_t hflags;
    static char line[40000];
    static XtdUnit u;
    static uint8_t bytes[16384];
    uint8_t *tscr, *dscr;

#ifdef TARGET_X86_64
    if (c32) {
        fprintf(stderr, "xtd: 32-bit code runs under qemu-i386\n");
        exit(1);
    }
#else
    {
        /*
         * The builder builds the regions as the WOW64 module's 32-bit
         * code.  The guard policy's band at 4 GiB is reserved as the
         * module reserves it, so that a wrapped sum faults.
         */
        xtd_rt32 = true;
        /* As the module's CPU: else no unit holds x87's values. */
        env->features[FEAT_7_0_EBX] |= CPUID_7_0_EBX_FDP_EXCPTN_ONLY |
                                       CPUID_7_0_EBX_ZERO_FCS_FDS;
        xtd_scr = 0x40000000ull;
        c32 = c32 ? c32 : "guard";
        xtd_build_policy = !strcmp(c32, "guard") ? XTD_POL_GUARD
                           : !strcmp(c32, "esp") ? XTD_POL_ESP : XTD_POL_W;
        if (xtd_build_policy == XTD_POL_GUARD &&
            mmap((void *)0x100000000ull, 0x10000, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) !=
            (void *)0x100000000ull) {
            fprintf(stderr, "xtd: can't reserve the band at 4 GiB\n");
            exit(1);
        }
    }
#endif
    xtd_call_stub = (void *)(uintptr_t)xtd_call_asm;
    if (getenv("XTCG_DT_WC")) {
        /* Every other page of the scratch is in the table. */
        for (uint64_t k = xtd_scr >> XTD_WC_SHIFT;
             k < (xtd_scr + XTD_SCR_SIZE) >> XTD_WC_SHIFT; k += 2) {
            xtd_wc_table[k % XTD_WC_SLOTS] = k;
        }
        xtd_store_wc = run_store_wc;
        fprintf(stderr, "xtd: MOVs' stores look their address up\n");
    }
    if (getenv("XTCG_DT_CROSS")) {
        cross_all = true;
        fprintf(stderr, "xtd: locked instructions check their operand\n");
    }
    xtd_build_fault_flags = getenv("XTCG_DT_FAULTFLAGS") != NULL;
    hflags = env->hflags |
        (env->eflags & (IOPL_MASK | TF_MASK | RF_MASK | VM_MASK | AC_MASK));

    xtd_rng = 0x9e3779b97f4a7c15ull;
    if ((ns && qemu_strtou64(ns, NULL, 0, &nstates)) ||
        (seed && qemu_strtou64(seed, NULL, 0, &xtd_rng))) {
        fprintf(stderr, "xtd: bad XTCG_DT_STATES or XTCG_DT_SEED\n");
        exit(1);
    }
#ifdef XTD_X87_FAST
    if (getenv("XTCG_DT_FAST87")) {
        uint64_t n;

        if (qemu_strtou64(getenv("XTCG_DT_FAST87"), NULL, 0, &n)) {
            fprintf(stderr, "xtd: bad XTCG_DT_FAST87\n");
            exit(1);
        }
        fast87_tool(env, n);
    }
#ifdef XTD_X87_EXT
    if (getenv("XTCG_DT_EXT87")) {
        uint64_t n;

        if (qemu_strtou64(getenv("XTCG_DT_EXT87"), NULL, 0, &n)) {
            fprintf(stderr, "xtd: bad XTCG_DT_EXT87\n");
            exit(1);
        }
        ext87_tool(env, n);
    }
#endif
#endif
    if (!f) {
        fprintf(stderr, "xtd: can't open %s\n", file);
        exit(1);
    }
    if (target_mmap(XTD_SCR, XTD_SCR_SIZE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == -1) {
        fprintf(stderr, "xtd: can't map the scratch\n");
        exit(1);
    }
    tscr = g2h_untagged(XTD_SCR);
    dscr = (uint8_t *)(uintptr_t)XTD_SCR;
    if (tscr != dscr &&
        mmap(dscr, XTD_SCR_SIZE, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) !=
        dscr) {
        fprintf(stderr, "xtd: can't map the direct side's scratch\n");
        exit(1);
    }
    /* The lookup table, aligned to its size, before any unit's lookup. */
    env->direct_lut = (uintptr_t)qemu_memalign(16u << XTD_LUT_BITS,
                                               16u << XTD_LUT_BITS);
    /* Static exits as the module builds them, left unlinked. */
    xtd_build_linkable = getenv("XTCG_DT_LINKABLE") != NULL;
    /* Every unit a checked one: its code is where its RIPs say. */
    xtd_build_check = getenv("XTCG_DT_CHECK") != NULL;
    xtd_check_reads = true;
    xtd_build_slow = getenv("XTCG_DT_SLOW") != NULL;
    /* Two runs never read the same time: regions end at RDTSC. */
    tcg_tsc_counter = false;
    /* The mode native code is given, as x-ncfpcr has it in the module. */
    if (getenv("XTCG_DT_NCFPCR")) {
        tcg_ncfpcr = atoi(getenv("XTCG_DT_NCFPCR"));
    }
    fprintf(stderr, "xtd run: seed %" PRIx64 ", %" PRIu64 " states per"
            " region, guest_base %" PRIxPTR "%s%s%s%s%s\n", xtd_rng, nstates,
            guest_base, c32 ? ", 32-bit code, policy " : "", c32 ? c32 : "",
            xtd_build_check ? ", checked" : "", xtd_build_slow ? ", slow" : "",
            pc64 ? (*pc64 == 'z' ? ", 64-bit x87 toward zero"
                                 : ", 64-bit x87")
            : getenv("XTCG_DT_PC24") ? ", 24-bit x87" : "");
    cpu_single_step(cs, SSTEP_ENABLE | SSTEP_NOIRQ | SSTEP_NOTIMER);
    while (fgets(line, sizeof(line), f)) {
        static char name[64], hex[36000];
        uint64_t base, entry;
        size_t n = 0;

        if (sscanf(line, "%63s %" SCNx64 " %" SCNx64 " %35999s", name, &base,
                   &entry, hex) != 4) {
            continue;
        }
        for (const char *p = hex; p[0] && p[1] && n < sizeof(bytes);
             p += 2) {
            unsigned v;

            sscanf(p, "%2x", &v);
            bytes[n++] = v;
        }
        memset(&u, 0, sizeof(u));
        u.env = env;
        u.hflags = hflags;
        u.bytes = bytes;
        u.base = base;
        u.size = n;
        u.c32 = xtd_rt32;
        /* What a 32-bit unit that holds x87's doubles is built for. */
        cpu_set_fpuc(env, pc64 ? (*pc64 == 'z' ? 0xf7f : 0x37f)
                          : getenv("XTCG_DT_PC24") ? 0x7f : 0x27f);
        cpu_set_mxcsr(env, 0x1f80);
        env->fpstt = rnd() % 8;
        for (int i = 0; i < 8; i++) {
            env->fptags[i] = rnd() % 2;
        }
        compile_unit(&u, entry);
        if (getenv("XTCG_DT_JOINS") && u.entry_idx >= 0) {
            uint64_t js = 0;

            qemu_strtou64(getenv("XTCG_DT_JOINS"), NULL, 0, &js);
            dt_pick_joins(&u, js);
            xtd_unit_join = dt_is_join;
            compile_unit(&u, entry);
            xtd_unit_join = NULL;
            fprintf(stderr, "-- %s: joins of other units %d, paths kept past"
                    " them %d (insns %d), ended at them %d\n", name,
                    dt_njoins, u.nkept, u.nkept_insns,
                    (int)count_stops(&u, XTD_STOP_UNIT));
        }
        if (u.entry_idx < 0 || u.overflow) {
            fprintf(stderr, "== %s: %s\n", name, u.overflow
                    ? "over a limit" : "its entry isn't lowered");
            continue;
        }
        if (getenv("XTCG_DT_CODEOUT")) {
            /* The region's code as built, for a disassembler. */
            FILE *o = fopen(getenv("XTCG_DT_CODEOUT"), "w");

            if (o) {
                fwrite(u.code, 4, u.pool_at, o);
                fclose(o);
            }
            for (int i = 0; i < u.n; i++) {
                fprintf(stderr, "-- %" VADDR_PRIx " at word %x\n",
                        u.insn[i].pc, u.insn[i].code_start * 4);
            }
        }
        run_region(cs, &u, name, nstates, tscr, dscr);
    }
    fclose(f);
    exit(0);
}
#endif
