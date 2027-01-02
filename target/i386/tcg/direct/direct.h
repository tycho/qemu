/*
 * x86 direct translator: the interface between QEMU's x86 decoder and the
 * direct translator's units
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef XTD_DIRECT_H
#define XTD_DIRECT_H

#define XTD_MAX_INSNS   512     /* the most guest instructions of a unit */

typedef struct X86DecodedInsn X86DecodedInsn;

/* The operations the direct translator lowers, as the decoder names them. */
typedef enum XtdOp {
    XTD_NONE,       /* not covered: the unit ends before it */
    XTD_MOV,        /* MOV, MOVZX, MOVSX, MOVSXD */
    XTD_LEA,
    XTD_ADD,
    XTD_SUB,
    XTD_AND,
    XTD_OR,
    XTD_XOR,
    XTD_CMP,
    XTD_TEST,
    XTD_INC,
    XTD_DEC,
    XTD_NEG,
    XTD_NOT,
    XTD_IMUL3,      /* IMUL r, r/m and IMUL r, r/m, imm */
    XTD_SHL,
    XTD_SHR,
    XTD_SAR,
    XTD_JCC,
    XTD_JMP,
    XTD_NOP,
    XTD_PUSH,
    XTD_POP,
    XTD_CALL,       /* CALL rel */
    XTD_CALLM,      /* CALL r/m */
    XTD_RET,
    XTD_JMPM,       /* JMP r/m */
    XTD_CMOV,
    XTD_SETCC,
    XTD_BT,         /* BT r/m, r and BT r/m, imm */
    XTD_CBW,        /* CBW, CWDE, CDQE */
    XTD_CWD,        /* CWD, CDQ, CQO */
    XTD_ADC,
    XTD_SBB,
    XTD_ROL,
    XTD_ROR,
    XTD_RCL,
    XTD_RCR,
    XTD_BSF,
    XTD_BSR,
    XTD_TZCNT,
    XTD_LZCNT,
    XTD_POPCNT,
    XTD_BSWAP,
    XTD_MUL,        /* MUL r/m: rDX:rAX = rAX * r/m */
    XTD_IMUL1,      /* IMUL r/m */
    XTD_DIV,
    XTD_IDIV,
    XTD_BTC,
    XTD_BTS,
    XTD_BTR,
    XTD_SHLD,       /* SHLD/SHRD r/m, r, imm */
    XTD_SHRD,
    XTD_BEXTR,      /* BEXTR r32/64, r/m, r */
    XTD_BZHI,       /* BZHI r32/64, r/m, r */
    XTD_RORX,       /* RORX r32/64, r/m, imm8 */
    XTD_ANDN,       /* ANDN r32/64, r, r/m */
    XTD_BLSR,       /* BLSR, BLSMSK, BLSI r32/64, r/m */
    XTD_BLSMSK,
    XTD_BLSI,
    XTD_SHLX,       /* SHLX, SHRX, SARX r32/64, r/m, r */
    XTD_SHRX,
    XTD_SARX,
    XTD_MULX,       /* MULX r32/64, r, r/m: no flags */
    XTD_ADCX,       /* ADCX, ADOX r32/64, r/m: CF or OF alone */
    XTD_ADOX,
    XTD_CRC32,      /* CRC32 r32/64, r/m8 to 64 */
    XTD_XADD,       /* XADD m, r */
    XTD_CMPXCHG,    /* LOCK CMPXCHG m, r */
    XTD_XCHG,       /* XCHG r/m, r (with memory, locked) */
    XTD_INT,        /* INT imm8: INT 0x81 with xtd_build_counter */
    XTD_LFENCE,
    XTD_SFENCE,
    XTD_MFENCE,
    XTD_PAUSE,
    XTD_RDTSC,
    XTD_STMXCSR,    /* STMXCSR, VSTMXCSR m32 */
    XTD_LDMXCSR,    /* LDMXCSR, VLDMXCSR m32 */
    XTD_STOS,       /* STOS and REP STOS */
    XTD_LEAVE,      /* LEAVE */
    XTD_X87,        /* x87 (D8-DF) */
    XTD_WAIT,       /* WAIT/FWAIT */
    XTD_LAHF,       /* LAHF */
    XTD_SAHF,       /* SAHF */
    XTD_MOVS,       /* MOVS and REP MOVS */
    XTD_XLAT,       /* XLAT */
    XTD_LODS,       /* LODS (not REP) */
    XTD_CLC,        /* CLC */
    XTD_STC,        /* STC */
    XTD_CMC,        /* CMC */
    XTD_CLD,        /* CLD */
    XTD_STD,        /* STD */
    XTD_PUSHF,      /* PUSHF (not 16 bits) */
    XTD_POPF,       /* POPF (not 16 bits) */
    XTD_CMPXCHG8B,  /* LOCK CMPXCHG8B m64, in 32-bit code */
    /*
     * SSE (XTD_VEC_FIRST on): the legacy encodings; the VEX encodings of
     * some, 128 or 256 bits (the YMM upper halves in env).
     */
    XTD_MOVDQ,      /* MOVDQA/MOVDQU/MOVAPS/MOVUPS: register or memory */
    XTD_PSHUFD,
    XTD_PSHUFB,
    XTD_PSLLDQ,
    XTD_MOVD_TO,    /* MOVD/MOVQ xmm, r/m */
    XTD_PADDD,
    XTD_PXOR,       /* PXOR, XORPS, XORPD */
    XTD_EXTRACTPS,
    XTD_SHA1RNDS4,
    XTD_SHA1NEXTE,
    XTD_SHA1MSG1,
    XTD_SHA1MSG2,
    XTD_SHA256RNDS2,
    XTD_SHA256MSG1,
    XTD_SHA256MSG2,
    XTD_MOVQ,       /* MOVQ xmm, xmm/m64 and MOVQ xmm/m64, xmm */
    XTD_MOVD_FROM,  /* MOVD/MOVQ r/m, xmm */
    XTD_PUNPCKLBW,  /* PUNPCKL* then PUNPCKH*, each BW, WD, DQ, QDQ */
    XTD_PUNPCKLWD,
    XTD_PUNPCKLDQ,
    XTD_PUNPCKLQDQ,
    XTD_PUNPCKHBW,
    XTD_PUNPCKHWD,
    XTD_PUNPCKHDQ,
    XTD_PUNPCKHQDQ,
    XTD_PCMPEQB,    /* PCMPEQB, W, D, Q */
    XTD_PCMPEQW,
    XTD_PCMPEQD,
    XTD_PCMPEQQ,
    XTD_PCMPGTB,    /* PCMPGTB, W, D, Q */
    XTD_PCMPGTW,
    XTD_PCMPGTD,
    XTD_PCMPGTQ,
    XTD_PACKSSWB,
    XTD_PACKSSDW,
    XTD_PACKUSWB,
    XTD_PACKUSDW,
    XTD_PADDQ,
    XTD_PADDB,
    XTD_PADDW,
    XTD_PSUBB,      /* PSUBB, W, D, Q */
    XTD_PSUBW,
    XTD_PSUBD,
    XTD_PSUBQ,
    XTD_PAND,       /* PAND, ANDPS, ANDPD */
    XTD_PANDN,      /* PANDN, ANDNPS, ANDNPD */
    XTD_POR,        /* POR, ORPS, ORPD */
    XTD_SHUF,       /* SHUFPD, SHUFPS */
    XTD_PMOVMSKB,
    XTD_MOVMSK,     /* MOVMSKPS, MOVMSKPD */
    XTD_PSHUFLW,
    XTD_PSHUFHW,
    XTD_PERMILPD,   /* VPERMILPD by an immediate */
    XTD_PEXTRW,     /* PEXTRW r32/m16, xmm, imm */
    XTD_PEXTR,      /* PEXTRB, PEXTRD, PEXTRQ */
    XTD_PSRLW_I,    /* shifts by an immediate: PSRL W, D, Q; PSRA W, D; */
    XTD_PSRLD_I,    /* PSLL W, D, Q */
    XTD_PSRLQ_I,
    XTD_PSRAW_I,
    XTD_PSRAD_I,
    XTD_PSLLW_I,
    XTD_PSLLD_I,
    XTD_PSLLQ_I,
    XTD_PSRLDQ,     /* PSRLDQ by an immediate */
    /* MMX only (the others above and below take MMX operands too) */
    XTD_PSHUFW,
    XTD_MOVQ_DQ,    /* MOVQ2DQ, MOVDQ2Q */
    XTD_EMMS,
    /* AVX and AVX2 only (VEX encodings) */
    XTD_VZEROUPPER,
    XTD_VBROADCAST128,  /* VBROADCASTI128, VBROADCASTF128 */
    XTD_VINSERT128,     /* VINSERTI128, VINSERTF128 */
    XTD_VEXTRACT128,    /* VEXTRACTI128, VEXTRACTF128 */
    XTD_VPERM2X128,     /* VPERM2I128, VPERM2F128 */
    XTD_VPERMQ,         /* VPERMQ, VPERMPD */
    XTD_VPERMD,         /* VPERMD, VPERMPS */
    XTD_VPBROADCASTB,   /* VPBROADCASTB, W, D, Q; VBROADCASTSS, SD */
    XTD_VPBROADCASTW,
    XTD_VPBROADCASTD,
    XTD_VPBROADCASTQ,
    /* d = a OP b, lane by lane, with a scratch register */
    XTD_PMULLW,
    XTD_PMULLD,
    XTD_PMULHW,
    XTD_PMULHUW,
    XTD_PMADDWD,
    XTD_PMULUDQ,
    XTD_PMULDQ,
    XTD_PCLMULQDQ,
    XTD_PABSB,          /* one source: PABSB, W, D; AESIMC */
    XTD_PABSW,
    XTD_PABSD,
    XTD_PHMINPOSUW,
    XTD_AESIMC,
    XTD_AESENC,         /* AESENC, AESENCLAST, AESDEC, AESDECLAST */
    XTD_AESENCLAST,
    XTD_AESDEC,
    XTD_AESDECLAST,
    XTD_PALIGNR,
    XTD_PMAXSB,         /* PMAXS B, W, D; PMAXU B, W, D; PMINS; PMINU */
    XTD_PMAXSW,
    XTD_PMAXSD,
    XTD_PMAXUB,
    XTD_PMAXUW,
    XTD_PMAXUD,
    XTD_PMINSB,
    XTD_PMINSW,
    XTD_PMINSD,
    XTD_PMINUB,
    XTD_PMINUW,
    XTD_PMINUD,
    XTD_PSIGNB,
    XTD_PSIGNW,
    XTD_PSIGND,
    XTD_PADDSB,         /* saturating: PADDS B, W; PADDUS; PSUBS; PSUBUS */
    XTD_PADDSW,
    XTD_PADDUSB,
    XTD_PADDUSW,
    XTD_PSUBSB,
    XTD_PSUBSW,
    XTD_PSUBUSB,
    XTD_PSUBUSW,
    XTD_PMADDUBSW,
    XTD_PAVGB,          /* PAVGB, PAVGW */
    XTD_PAVGW,
    XTD_PSLLW_R,        /* shifts by an XMM's or m128's low quadword */
    XTD_PSLLD_R,
    XTD_PSLLQ_R,
    XTD_PSRLW_R,
    XTD_PSRLD_R,
    XTD_PSRLQ_R,
    XTD_PSRAW_R,
    XTD_PSRAD_R,
    XTD_PMULHRSW,
    XTD_PSADBW,
    XTD_PHADDW,         /* PHADDW, PHADDD */
    XTD_PHADDD,
    XTD_PHSUBW,         /* PHSUBW, PHSUBD, PHADDSW, PHSUBSW */
    XTD_PHSUBD,
    XTD_PHADDSW,
    XTD_PHSUBSW,
    XTD_PSLLV,          /* VPSLLV, VPSRLV, VPSRAV: D, or Q by VEX.W */
    XTD_PSRLV,
    XTD_PSRAV,
    XTD_PBLENDW,        /* by the immediate's bits: PBLENDW; BLENDPS and */
    XTD_BLENDPS,        /* VPBLENDD; BLENDPD */
    XTD_BLENDPD,
    XTD_BLENDVPS,       /* by the mask's sign bits: XMM0, or VEX's fourth */
    XTD_BLENDVPD,
    XTD_PBLENDVB,
    XTD_MPSADBW,
    XTD_PMOVSXBW,       /* PMOVSX BW, BD, BQ, WD, WQ, DQ; then PMOVZX */
    XTD_PMOVSXBD,
    XTD_PMOVSXBQ,
    XTD_PMOVSXWD,
    XTD_PMOVSXWQ,
    XTD_PMOVSXDQ,
    XTD_PMOVZXBW,
    XTD_PMOVZXBD,
    XTD_PMOVZXBQ,
    XTD_PMOVZXWD,
    XTD_PMOVZXWQ,
    XTD_PMOVZXDQ,
    XTD_PINSRW,
    XTD_PINSRB,
    XTD_PINSR,          /* PINSRD, PINSRQ */
    XTD_PDPBUSD,        /* AVX-VNNI: VPDPBUSD, VPDPBUSDS */
    XTD_PDPBUSDS,
    XTD_PTEST,          /* PTEST, VPTEST */
    XTD_INSERTPS,       /* INSERTPS, VINSERTPS */
    XTD_PCMPESTRI,      /* PCMPESTRI, PCMPISTRI (VEX: the same) */
    XTD_PCMPISTRI,
    XTD_VTESTP,         /* VTESTPS, VTESTPD (an odd opcode) */
    XTD_PERMILPS,       /* VPERMILPS by a register's controls */
    XTD_VPGATHERD,      /* VPGATHERDD/DQ, VGATHERDPS/DPD: 32-bit indices */
    XTD_VPGATHERQ,      /* VPGATHERQD/QQ, VGATHERQPS/QPD: 64-bit indices */
    XTD_MASKMOV_LD,     /* VPMASKMOVD/Q, VMASKMOVPS/PD: load, store */
    XTD_MASKMOV_ST,
    /* SSE floating point moves (XTD_FPMOV_FIRST on) */
    XTD_MOVSS_LD,   /* MOVSS xmm, m32: the upper elements zeroed */
    XTD_MOVSD_LD,   /* MOVSD xmm, m64 */
    XTD_MOVSS_ST,   /* MOVSS m32, xmm */
    XTD_MOVLP_ST,   /* MOVSD m64, xmm; MOVLPS/MOVLPD m64, xmm */
    XTD_MOVHP_ST,   /* MOVHPS/MOVHPD m64, xmm */
    XTD_MOVSS_RR,   /* MOVSS xmm, xmm: element 0 replaced */
    XTD_MOVSD_RR,   /* MOVSD xmm, xmm */
    XTD_MOVLP_LD,   /* MOVLPS/MOVLPD xmm, m64: the low half replaced */
    XTD_MOVHP_LD,   /* MOVHPS/MOVHPD xmm, m64: the high half replaced */
    XTD_MOVLHPS,
    XTD_MOVHLPS,
    XTD_UNPCKLP,    /* UNPCKLPS, UNPCKLPD */
    XTD_UNPCKHP,    /* UNPCKHPS, UNPCKHPD */
    XTD_MOVSLDUP,   /* MOVSLDUP, MOVSHDUP: the even, odd elements twice */
    XTD_MOVSHDUP,
    XTD_MOVDDUP,    /* MOVDDUP: the low quadword twice (m64; VEX.256 m256) */
    /*
     * SSE floating point (XTD_FP_FIRST on): scalar by a REP prefix, else
     * packed; under the guest's FP mode (x-ssefp=native).
     */
    XTD_FADD,
    XTD_FSUB,
    XTD_FMUL,
    XTD_FDIV,
    XTD_FMIN,
    XTD_FMAX,
    XTD_FSQRT,
    XTD_CVTSI2SX,   /* CVTSI2SS/SD xmm, r/m32/64 */
    XTD_CVTTSX2SI,  /* CVTTSS2SI/CVTTSD2SI r32/64, xmm/m */
    XTD_CVTSS2SD,
    XTD_CVTSD2SS,
    XTD_CVTSX2SI,   /* CVTSS2SI/CVTSD2SI r32/64, xmm/m: MXCSR's rounding */
    XTD_CVTDQ2PS,
    XTD_CVTTPS2DQ,
    XTD_CVTPS2DQ,
    XTD_CVTDQ2PD,   /* CVTDQ2PD, CVTTPD2DQ, CVTPD2DQ */
    XTD_CVTTPD2DQ,
    XTD_CVTPD2DQ,
    XTD_CVTPS2PD,
    XTD_ROUND,      /* ROUNDPS/PD/SS/SD: PD, SD by an odd opcode, SS, SD by 2 */
    XTD_RSQRT,      /* RSQRTSS/PS, RCPSS/PS: the host's estimates */
    XTD_RCP,
    XTD_UCOMI,      /* UCOMISS/UCOMISD */
    XTD_COMI,       /* COMISS/COMISD */
    XTD_FCMP,       /* CMPPS/PD/SS/SD: SSE's 8 predicates, VEX's 32 */
    XTD_DPPS,       /* DPPS, VDPPS (128 bits) */
    XTD_CVTPD2PS,   /* CVTPD2PS, VCVTPD2PS */
    XTD_HADDP,      /* HADDPS, HADDPD */
    XTD_HSUBP,      /* HSUBPS, HSUBPD */
    XTD_ADDSUBP,    /* ADDSUBPS, ADDSUBPD */
    XTD_CVTPH2PS,
    XTD_CVTPS2PH,
    /*
     * The FMAs (VFMADD/VFNMADD/VFMSUB/VFNMSUB), by kind then form: 231,
     * 213, 132; scalar (SS/SD) by an odd opcode, else packed (PS/PD).
     * Then VFMADDSUB and VFMSUBADD, always packed.
     */
    XTD_FMADD231,
    XTD_FMADD213,
    XTD_FMADD132,
    XTD_FNMADD231,
    XTD_FNMADD213,
    XTD_FNMADD132,
    XTD_FMSUB231,
    XTD_FMSUB213,
    XTD_FMSUB132,
    XTD_FNMSUB231,
    XTD_FNMSUB213,
    XTD_FNMSUB132,
    XTD_FMADDSUB231,
    XTD_FMADDSUB213,
    XTD_FMADDSUB132,
    XTD_FMSUBADD231,
    XTD_FMSUBADD213,
    XTD_FMSUBADD132,
} XtdOp;

#define XTD_FMA_FIRST XTD_FMADD231
#define XTD_FMA_LAST XTD_FMSUBADD132

#define XTD_FPMOV_FIRST XTD_MOVSS_LD
#define XTD_FP_FIRST XTD_FADD

#define XTD_VEC_FIRST XTD_MOVDQ

/* How the decoder extends a narrower source (X86_SPECIAL_ZExtOp0 etc.). */
typedef enum XtdExt {
    XTD_EXT_NONE,
    XTD_EXT_ZERO,
    XTD_EXT_SIGN,
} XtdExt;

/* translate.c: which covered operation DECODE is, and how it extends. */
XtdOp x86_direct_op(const X86DecodedInsn *decode, XtdExt *ext);

/*
 * The compile tool (XTCG_DT_COMPILE=FILE, a development aid): compile each
 * region of FILE (lines "name base entry hexbytes") as a unit under HFLAGS,
 * print its code and instruction counts to stderr, and exit.
 */
G_NORETURN void xtd_compile_tool(CPUX86State *env, uint32_t hflags,
                                 const char *file);

/*
 * The run tool (XTCG_DT_RUN=FILE, qemu-x86_64 or qemu-i386 on aarch64
 * hosts): run each region's unit from random states against TCG, report,
 * and exit.
 */
G_NORETURN void xtd_run_tool(CPUX86State *env, const char *file);

/*
 * The run tool's trampolines, in unit.c's top-level assembly: enter a
 * unit's code from a saved state, and its exits back (a landing's hit
 * through xtd_exit_hit_asm); its call stub (xtd_call_stub's).
 */
struct XtdState;
void xtd_enter_asm(struct XtdState *s, const void *code, void *env);
void xtd_exit_asm(void);
void xtd_exit_hit_asm(void);
void xtd_call_asm(void);

/*
 * The corpus (development): a stream of these, each 'P' followed by the
 * page's 4096 bytes.  The module writes the code pages its builds read,
 * each entry it built or declined ('E', N the bytes the build was given
 * from the entry's page on) and at exit each unit's activations ('A');
 * the corpus tool (XTCG_DT_CORPUS=FILE) builds every entry again and
 * reports what the builder declines and where units stop.
 */
typedef struct XtdCorpusRec {
    uint32_t tag;           /* 'P', 'E' or 'A' */
    uint32_t hflags;        /* 'E': the build's */
    uint64_t addr;          /* the page, or the entry */
    uint64_t n;
} XtdCorpusRec;

G_NORETURN void xtd_corpus_tool(CPUX86State *env, const char *file);

/*
 * The lookup table units index (CH-105-design §7): 2^XTD_LUT_BITS entries
 * of {guest RIP, host entry}, at env's direct_lut, aligned to its size.
 */
#define XTD_LUT_BITS    18

/*
 * An exit's RIP with this bit set: TCG runs the instruction at the RIP
 * (with it clear) before a unit is entered again (DIV/IDIV off their fast
 * path).  No table entry matches it, so the dispatcher misses.
 */
#define XTD_RIP_TCG     (1ull << 63)

/*
 * An exit's RIP with this bit set, of a 32-bit unit that holds x87's
 * values as doubles: a value or a mode it can't hold them in.  The next
 * unit is the one for the RIP with the bit, which calls TCG's helpers for
 * x87 (xtd_build_slow) until it leaves.
 */
#define XTD_RIP_SLOW    (1ull << 62)
extern bool xtd_build_slow;

/*
 * env's x87 state as 32-bit units have it (fpkey): made so if its mode is
 * one that they hold doubles in, else false; and undone.  After units have
 * run, before anything else reads that state or FPSR, both are made what
 * all other code has them as (release).
 */
bool xtd_x87_pack(CPUX86State *env);
void xtd_x87_unpack(CPUX86State *env);
void xtd_x87_release(CPUX86State *env);
/*
 * What env's x87 state is to units that hold doubles, for XtdBuild.x87:
 * the mode, and in one of theirs TOP and the tags; never 0 but where no
 * unit holds any.
 */
uint32_t xtd_x87_key(CPUX86State *env);
/* Its bits that are the mode. */
#define XTD_X87_MODE    (X86_FPKEY_D | X86_FPKEY_S | \
                         X86_FPKEY_E | X86_FPKEY_Z)

/* A unit built for the module (xtd_build). */
typedef struct XtdBuild {
    const char *why;        /* not built: why */
    int words;              /* its code: entry at word 0 */
    int insns;              /* guest instructions in it */
    int nrec;               /* records (xtd_build_record) */
    int nland;              /* return landings (xtd_build_landing) */
    int njoin;              /* joins, entry and landings included */
    int nstop_unit;         /* paths ended at another unit's join */
    int nkept;              /* paths kept past one, leading back into it */
    int nlink;              /* exits that may link (xtd_build_link) */
    int nfield;             /* moving fields (xtd_build_fields) */
    int nhalf;              /* words that load one (xtd_build_half) */
    vaddr lo, hi;           /* the guest bytes its instructions span */
    uint32_t x87;           /* the xtd_x87_key it is for, 0: any */
} XtdBuild;

/*
 * Set for units of code that may change unseen (a writable page): the
 * unit is one straight run of instructions, at most XTD_CHECK_MAX bytes
 * but for the last's end, which ends with the first branch, call or
 * instruction that may store, and compares its guest bytes at its entry,
 * its only one.  If they changed, or can't be read, it leaves for TCG to
 * run the instruction there (XTD_RIP_TCG).
 */
#define XTD_CHECK_MAX   64
extern bool xtd_build_check;

/*
 * Build the unit at ENTRY from BYTES (guest BASE .. BASE + SIZE) under
 * HFLAGS, the NEXCL instructions at EXCL left out (exits), each path
 * ending (an exit) at a RIP other than ENTRY for which IS_JOIN, if
 * given, is true (another unit's join, *HOLDS whether that unit has an
 * instruction at ENTRY), except where what follows leads back into the
 * unit: true if built, *B describing it; one unit at a time.
 * Then
 * xtd_build_emit copies it to DST, its exits linked to the dispatcher at
 * DISP (target RIP in x10) and its records' recovery stubs to the fault
 * exit at FAULT (the instruction's RIP in x10), both within a branch's
 * reach: false if not.
 */
bool xtd_build(CPUX86State *env, uint32_t hflags, vaddr entry,
               const uint8_t *bytes, vaddr base, size_t size,
               const vaddr *excl, int nexcl,
               bool (*is_join)(vaddr pc, vaddr entry, bool *holds),
               XtdBuild *b);
/*
 * Stores to write-combining memory (x-tso-wc).  If xtd_store_wc is set and
 * not XTD_WC_NOT for the PC of a 64-bit MOV to memory, its unit looks the
 * address up in xtd_wc_table: the entry at (address >> XTD_WC_SHIFT) %
 * XTD_WC_SLOTS is address >> XTD_WC_SHIFT if that page is write-combining,
 * and the store is a plain one; anything else (0: none) and it keeps its
 * order, by a barrier for XTD_WC_UNALIGNED, as an STLR may fault.
 */
#define XTD_WC_SHIFT    12
#define XTD_WC_SLOTS    32768
extern uint64_t xtd_wc_table[XTD_WC_SLOTS];
enum { XTD_WC_NOT, XTD_WC_LOOKUP, XTD_WC_UNALIGNED };
extern int (*xtd_store_wc)(vaddr pc);

/*
 * An access at PC that did several turns' work faulted for the memory's type:
 * a byte copy loop (x-copyloop) with its head there is a plain loop in units
 * from now on.  False if that can't be noted or doesn't help.  mmap lock
 * held.
 */
bool xtd_copy_refuse(vaddr pc);

/* Whether there is such a head in [LO, HI). */
bool xtd_copy_refused(vaddr lo, vaddr hi);

/*
 * The access of the instruction at PC, its code the SIZE bytes at BYTES,
 * faulted for its alignment: if it is a locked one, units check from now on
 * whether its operand crosses 16 bytes, and leave for TCG to run it only
 * where it does.  False if that can't be noted or doesn't help.  mmap lock
 * held.
 */
bool xtd_cross_note(CPUX86State *env, uint32_t hflags, vaddr pc,
                    const uint8_t *bytes, size_t size);

/* Whether there is such an instruction in [LO, HI). */
bool xtd_cross_noted(vaddr lo, vaddr hi);

/*
 * The MOVs to memory of the unit that xtd_build would find at ENTRY, and
 * the address each goes to by env's registers, but for accesses by RSP
 * alone and by segments: their number.  Forgets the unit built last.
 */
#define XTD_STORES_MAX  64
typedef struct XtdStore {
    vaddr pc;
    uint64_t addr;
} XtdStore;
int xtd_build_stores(CPUX86State *env, uint32_t hflags, vaddr entry,
                     const uint8_t *bytes, vaddr base, size_t size,
                     XtdStore st[XTD_STORES_MAX]);

/*
 * Whether the instruction at PC, the first of the SIZE bytes at BYTES, is
 * one a unit may leave, with XTD_RIP_TCG, for TCG to run.  From any thread.
 */
bool xtd_may_leave_at(CPUX86State *env, uint32_t hflags, vaddr pc,
                      const uint8_t *bytes, size_t size);
bool xtd_build_emit(uint32_t *dst, uintptr_t disp, uintptr_t fault);
const uint32_t *xtd_build_code(const int **disp, int *ndisp,
                               const int **flt, int *nflt);

/*
 * Record K: the word of its access, the word of its recovery stub, which
 * ends at the fault exit (-1: none, the fault exit itself is entered, with
 * the instruction's RIP in x10 and all else as at the access), its
 * instruction (for xtd_build_insn) and the flags live into it (CC_* bits'
 * order: C, P, A, Z, S, O as bits 0-5), with XTD_REC_REPLAY where TCG is to
 * run the instruction again before a fault there is raised: an access
 * performing two instructions' (a pair of PUSHes or POPs: the fault may be
 * the second's), or a gather's element (x86 leaves the elements before the
 * faulting one loaded).
 */
#define XTD_REC_REPLAY 0x80
/*
 * In a record's flags, where its instruction reads and writes its memory
 * operand: x86 raises a fault there as a write's, its read's included.
 */
#define XTD_REC_RMW 0x40
void xtd_build_record(int k, int *at, int *stub, int *insn, uint8_t *live);
void xtd_build_landing(int k, vaddr *rip, int *word);
/*
 * With xtd_build_linkable, a static exit's stub (polling first if the
 * exit goes backward) has a branch of its own (xtd_build_link) to its next
 * word, which loads the RIP for the dispatcher; the module may point it at
 * the unit for the exit's RIP instead.
 */
extern bool xtd_build_linkable;
/*
 * With xtd_build_counter, INT 0x81 reads the host's virtual counter
 * (CNTVCT_EL0) into RAX and goes on, as Windows' x64 code on Arm hosts
 * reads it (QueryPerformanceCounter); without it, INT is TCG's.
 */
extern bool xtd_build_counter;
/*
 * 32-bit code's address policy (xtd_build_policy): how a displacement
 * joins an address, whose x86 sum wraps at 2^32.
 *   XTD_POL_W: every sum a W-form ADD into a temporary;
 *   XTD_POL_ESP: ESP's displacements in [0, 64 KiB - 64), with no index
 *     or segment, folded into the access;
 *   XTD_POL_GUARD: every such displacement folded, after a W-form sum of
 *     the base, the scaled index and the FS base.
 * Folding rests on [4 GiB, 4 GiB + 64 KiB) never being accessible (the
 * module reserves it): a zero-extended 32-bit value plus such a
 * displacement either is x86's address or lands there, as x86's wrapped
 * address lands in its first 64 KiB, which is never mapped either.
 */
enum { XTD_POL_W, XTD_POL_ESP, XTD_POL_GUARD };
extern int xtd_build_policy;
/*
 * With xtd_build_reloc, the unit's code depends on where it is only
 * through its moving literals, each a 64-bit word pair at a word of
 * xtd_build_moving's, in the literal pool that ends the code: a build of
 * the same bytes D bytes on, D a multiple of the page size, with the same
 * hflags, guest CPU (its features decide decoding), settings,
 * instructions left out (each D on) and answers from IS_JOIN (asked D
 * on), its entry's page and the next both from 4 GiB to 2^47, is the same
 * code with D added to each of them, and its RIPs D more.  Without the
 * flag, the code is as it always was (no moving literals).
 *
 * 32-bit code holds addresses, which the loader rewrites where it puts the
 * image elsewhere.  There the unit is one of the image at xtd_build_image
 * (xtd_build_image_size bytes, all in 64 KiB .. 4 GiB), and moves only by
 * multiples of 64 KiB.  Its moving fields are
 * the 4-byte displacements, and the immediates of some instructions, whose
 * value lies in the image: taken for addresses in it, whether they are or
 * not.  A build D bytes on of the same bytes but for D added to each of
 * those fields is then the same code, with D added to each moving literal
 * and D >> 16 to the immediate of each moving half, a MOVZ or MOVK of a
 * field's bits 16 to 31; unless another field's value lies in the image
 * there, or an address the unit names wraps in one place only.
 */
extern bool xtd_build_reloc;
extern vaddr xtd_build_image;
extern uint64_t xtd_build_image_size;
/*
 * The stub units call TCG's x87 helpers through (unit.c), set by the
 * platform; NULL: they call none, and decline x87.  It leaves a value in
 * w11 that is not 0 (x87-fast.S).
 */
extern void *xtd_call_stub;
const int *xtd_build_moving(int *n, int *pool);
/*
 * The unit's literals that are addresses of host code, xtd_call_stub's or
 * a helper's (x87's alone), each a 64-bit word pair at a word
 * of this, in order: *N of them.  All else in the code is the same in
 * every process running the same program image.
 */
const int *xtd_build_host(int *n);
/*
 * Where in the bytes of the unit's instruction INSN its moving fields are,
 * in order, at AT (two at most): their number.  Fields are numbered in this
 * order, over the instructions in theirs.
 */
int xtd_build_fields(int insn, int *at);
/* Moving half K, in order of its word: the word, and its field. */
void xtd_build_half(int k, int *word, int *field);
void xtd_build_link(int k, int *word, vaddr *rip);
void xtd_build_join(int k, vaddr *rip, int *word);
/* The RIP of the unit's instruction K, of B->insns, in address order. */
vaddr xtd_build_insn(int k);
/* Its length in bytes. */
int xtd_build_insn_len(int k);
/*
 * Development maps: instruction K's word; the stubs (xtd_build_nexits),
 * each an exit (true) with its word, its RIP and its instruction's.
 */
int xtd_build_insn_word(int k);
int xtd_build_nexits(void);
bool xtd_build_exit(int k, int *word, vaddr *rip, vaddr *src);
/* The main line's materializations of deferred flags: word, why (1-8). */
int xtd_build_nmats(void);
void xtd_build_mat(int k, int *word, int *why);
/* Its CFINVs: word, why (CF_* in unit.c). */
int xtd_build_ncfinv(void);
void xtd_build_cfinv(int k, int *word, int *why);

#endif
