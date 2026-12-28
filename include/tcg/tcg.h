/*
 * Tiny Code Generator for QEMU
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

#ifndef TCG_H
#define TCG_H

#include "exec/memop.h"
#include "exec/memopidx.h"
#include "qemu/bitops.h"
#include "qemu/plugin.h"
#include "qemu/queue.h"
#include "tcg/tcg-mo.h"
#include "tcg/target-reg-bits.h"
#include "tcg-target.h"
#include "tcg/tcg-cond.h"
#include "tcg/insn-start-words.h"
#include "tcg/debug-assert.h"

/* XXX: make safe guess about sizes */
#define MAX_OP_PER_INSTR 266

#define CPU_TEMP_BUF_NLONGS 128
#define TCG_STATIC_FRAME_SIZE  (CPU_TEMP_BUF_NLONGS * sizeof(long))

typedef int64_t tcg_target_long;
typedef uint64_t tcg_target_ulong;
#define TCG_PRIlx PRIx64
#define TCG_PRIld PRId64

#if TCG_TARGET_NB_REGS <= 32
typedef uint32_t TCGRegSet;
#elif TCG_TARGET_NB_REGS <= 64
typedef uint64_t TCGRegSet;
#else
#error unsupported
#endif

typedef enum TCGOpcode {
#define DEF(name, oargs, iargs, cargs, flags) INDEX_op_ ## name,
#include "tcg/tcg-opc.h"
#undef DEF
    NB_OPS,
} TCGOpcode;

#define tcg_regset_set_reg(d, r)   ((d) |= (TCGRegSet)1 << (r))
#define tcg_regset_reset_reg(d, r) ((d) &= ~((TCGRegSet)1 << (r)))
#define tcg_regset_test_reg(d, r)  (((d) >> (r)) & 1)

#ifndef TCG_TARGET_INSN_UNIT_SIZE
# error "Missing TCG_TARGET_INSN_UNIT_SIZE"
#elif TCG_TARGET_INSN_UNIT_SIZE == 1
typedef uint8_t tcg_insn_unit;
#elif TCG_TARGET_INSN_UNIT_SIZE == 2
typedef uint16_t tcg_insn_unit;
#elif TCG_TARGET_INSN_UNIT_SIZE == 4
typedef uint32_t tcg_insn_unit;
#elif TCG_TARGET_INSN_UNIT_SIZE == 8
typedef uint64_t tcg_insn_unit;
#else
/* The port better have done this.  */
#endif

typedef struct TCGRelocation TCGRelocation;
struct TCGRelocation {
    QSIMPLEQ_ENTRY(TCGRelocation) next;
    tcg_insn_unit *ptr;
    intptr_t addend;
    int type;
};

typedef struct TCGOp TCGOp;
typedef struct TCGLabelUse TCGLabelUse;
struct TCGLabelUse {
    QSIMPLEQ_ENTRY(TCGLabelUse) next;
    TCGOp *op;
};

typedef struct TCGLabel TCGLabel;
typedef struct TCGLabel *TCGLabelPtr;
struct TCGLabel {
    bool present;
    bool has_value;
    uint16_t id;
    union {
        uintptr_t value;
        const tcg_insn_unit *value_ptr;
    } u;
    QSIMPLEQ_HEAD(, TCGLabelUse) branches;
    QSIMPLEQ_HEAD(, TCGRelocation) relocs;
    QSIMPLEQ_ENTRY(TCGLabel) next;

    /* Cross-block register allocation (tcg_region; tcg.c, XLBL_*) */
    bool loop;                  /* a loop header, set by the translator */
    bool region;                /* a block of a multi-block region */
    bool xseen, xfwd, xfalls;   /* classification scratch */
    uint8_t xkind;
    struct TCGOp *xbranch;      /* the label's one branch */
    struct TCGOp *xset;         /* its set_label */
    uint8_t *live_in;           /* liveness state of each temp at the label */
    uint8_t *ft_state;          /* ...and after its branch's fall-through */
    void *snap;                 /* the allocator's state at the branch */
    void *loopregs;             /* XLBL_LOOP: the globals kept in registers */
    int nb_loopregs;
    /* 1 + the goto_tb_cold slot whose unlinked path starts here, or 0. */
    uint8_t cold_slot;
    /* Starts code that only a jump reaches, not run in the common case. */
    bool cold;
};

typedef struct TCGPool {
    struct TCGPool *next;
    int size;
    uint8_t data[] __attribute__ ((aligned));
} TCGPool;

#define TCG_POOL_CHUNK_SIZE 32768

#define TCG_MAX_TEMPS 512
#define TCG_MAX_INSNS 512
#define TCG_MAX_ALIAS 32

/* when the size of the arguments of a called function is smaller than
   this value, they are statically allocated in the TB stack frame */
#define TCG_STATIC_CALL_ARGS_SIZE 128

/*
 * The operation of a qemu_atomic op: it returns the old value of the
 * memory; CMPXCHG stores the value only if the old value equals the
 * compare operand (unused by the others).
 */
typedef enum TCGAtomicOp {
    TCG_ATOMIC_XCHG,
    TCG_ATOMIC_ADD,
    TCG_ATOMIC_AND,
    TCG_ATOMIC_OR,
    TCG_ATOMIC_XOR,
    TCG_ATOMIC_CMPXCHG,
    TCG_ATOMIC_NB_OPS,
} TCGAtomicOp;

typedef enum TCGType {
    TCG_TYPE_I32,
    TCG_TYPE_I64,
    TCG_TYPE_I128,

    TCG_TYPE_V64,
    TCG_TYPE_V128,
    TCG_TYPE_V256,

    /* Number of different types (integer not enum) */
#define TCG_TYPE_COUNT  (TCG_TYPE_V256 + 1)

    /* An alias for the size of the host register.  */
    TCG_TYPE_REG = TCG_TYPE_I64,

    /* An alias for the size of the native pointer.  */
#if UINTPTR_MAX == UINT32_MAX
    TCG_TYPE_PTR = TCG_TYPE_I32,
#else
    TCG_TYPE_PTR = TCG_TYPE_I64,
#endif
} TCGType;

/**
 * tcg_type_size
 * @t: type
 *
 * Return the size of the type in bytes.
 */
static inline int tcg_type_size(TCGType t)
{
    unsigned i = t;
    if (i >= TCG_TYPE_V64) {
        tcg_debug_assert(i < TCG_TYPE_COUNT);
        i -= TCG_TYPE_V64 - 1;
    }
    return 4 << i;
}

/**
 * tcg_type_bits
 * @t: type
 *
 * Return the size of the type in bits.
 */
static inline int tcg_type_bits(TCGType t)
{
    return 8 * tcg_type_size(t);
}

typedef tcg_target_ulong TCGArg;

/* Define type and accessor macros for TCG variables.

   TCG variables are the inputs and outputs of TCG ops, as described
   in tcg/README. Target CPU front-end code uses these types to deal
   with TCG variables as it emits TCG code via the tcg_gen_* functions.
   They come in several flavours:
    * TCGv_i32  : 32 bit integer type
    * TCGv_i64  : 64 bit integer type
    * TCGv_i128 : 128 bit integer type
    * TCGv_ptr  : a host pointer type
    * TCGv_vaddr: an integer type wide enough to hold a target pointer type
    * TCGv_vec  : a host vector type; the exact size is not exposed
                  to the CPU front-end code.
    * TCGv      : an integer type the same size as target_ulong
                  (an alias for either TCGv_i32 or TCGv_i64)
   The compiler's type checking will complain if you mix them
   up and pass the wrong sized TCGv to a function.

   Users of tcg_gen_* don't need to know about any of the internal
   details of these, and should treat them as opaque types.
   You won't be able to look inside them in a debugger either.

   Internal implementation details follow:

   Note that there is no definition of the structs TCGv_i32_d etc anywhere.
   This is deliberate, because the values we store in variables of type
   TCGv_i32 are not really pointers-to-structures. They're just small
   integers, but keeping them in pointer types like this means that the
   compiler will complain if you accidentally pass a TCGv_i32 to a
   function which takes a TCGv_i64, and so on. Only the internals of
   TCG need to care about the actual contents of the types.  */

typedef struct TCGv_i32_d *TCGv_i32;
typedef struct TCGv_i64_d *TCGv_i64;
typedef struct TCGv_i128_d *TCGv_i128;
typedef struct TCGv_ptr_d *TCGv_ptr;
typedef struct TCGv_vec_d *TCGv_vec;
typedef TCGv_ptr TCGv_env;

#if __SIZEOF_POINTER__ == 4
typedef TCGv_i32 TCGv_vaddr;
#elif __SIZEOF_POINTER__ == 8
typedef TCGv_i64 TCGv_vaddr;
#else
# error "sizeof pointer is different from {4,8}"
#endif /* __SIZEOF_POINTER__ */

/* call flags */
/* Helper does not read globals (either directly or through an exception). It
   implies TCG_CALL_NO_WRITE_GLOBALS. */
#define TCG_CALL_NO_READ_GLOBALS    0x0001
/* Helper does not write globals */
#define TCG_CALL_NO_WRITE_GLOBALS   0x0002
/* Helper can be safely suppressed if the return value is not used. */
#define TCG_CALL_NO_SIDE_EFFECTS    0x0004
/* Helper is G_NORETURN.  */
#define TCG_CALL_NO_RETURN          0x0008
/*
 * Helper uses no vector registers and doesn't access the memory of
 * vector globals: pinned vector globals stay in their registers across
 * the call.  The helper and everything it runs must be compiled between
 * QEMU_GENERAL_REGS_ONLY_BEGIN and QEMU_GENERAL_REGS_ONLY_END; where the
 * compiler can't, the flag is 0.
 */
#define TCG_CALL_NO_VREG (QEMU_HAVE_GENERAL_REGS_ONLY ? 0x0010 : 0)

/* convenience version of most used call flags */
#define TCG_CALL_NO_RWG         TCG_CALL_NO_READ_GLOBALS
#define TCG_CALL_NO_WG          TCG_CALL_NO_WRITE_GLOBALS
#define TCG_CALL_NO_SE          TCG_CALL_NO_SIDE_EFFECTS
#define TCG_CALL_NO_RWG_SE      (TCG_CALL_NO_RWG | TCG_CALL_NO_SE)
#define TCG_CALL_NO_WG_SE       (TCG_CALL_NO_WG | TCG_CALL_NO_SE)

/*
 * Flags for the bswap opcodes.
 * If IZ, the input is zero-extended, otherwise unknown.
 * If OZ or OS, the output is zero- or sign-extended respectively,
 * otherwise the high bits are undefined.
 */
enum {
    TCG_BSWAP_IZ = 1,
    TCG_BSWAP_OZ = 2,
    TCG_BSWAP_OS = 4,
};

typedef enum TCGTempVal {
    TEMP_VAL_DEAD,
    TEMP_VAL_REG,
    TEMP_VAL_MEM,
    TEMP_VAL_CONST,
} TCGTempVal;

typedef enum TCGTempKind {
    /*
     * Temp is dead at the end of the extended basic block (EBB),
     * the single-entry multiple-exit region that falls through
     * conditional branches.
     */
    TEMP_EBB,
    /* Temp is live across the entire translation block, but dead at end. */
    TEMP_TB,
    /* Temp is live across the entire translation block, and between them. */
    TEMP_GLOBAL,
    /* Temp is in a fixed register. */
    TEMP_FIXED,
    /* Temp is a fixed constant. */
    TEMP_CONST,
} TCGTempKind;

typedef struct TCGTemp {
    TCGReg reg:8;
    TCGTempVal val_type:8;
    TCGType base_type:8;
    TCGType type:8;
    TCGTempKind kind:3;
    unsigned int indirect_reg:1;
    unsigned int indirect_base:1;
    unsigned int mem_coherent:1;
    unsigned int mem_allocated:1;
    unsigned int temp_allocated:1;
    unsigned int temp_subindex:2;
    /*
     * A global that the code also reaches through its memory: by loads
     * and stores of env other than its own, and by helpers given
     * pointers into env (tcg_global_mem_new_vec).
     */
    unsigned int env_alias:1;
    /* A global held in a fixed host register across TBs (tcg_temp_pin). */
    unsigned int pinned:1;
    /* If pinned, its index in TCGContext.pinned. */
    unsigned int pinned_idx:6;
    /*
     * 1 + its index in TCGContext.boundary (tcg_boundary_global_add), or
     * 0: a global in a host register at every TB boundary.
     */
    unsigned int boundary:2;
    /* 1 + its index in TCGContext.chain_dead, or 0 (tcg_chain_dead_add). */
    unsigned int chain_dead:4;
    /*
     * tcg_flagdesc: the global's value is not in its location (its slot,
     * though TEMP_VAL_MEM, or a pinned global's register is stale) but is
     * pinned scalar @desc_src's value, or @val if @desc_src is NULL, until
     * the last guest access whose recovery needs it.  The writeback lists
     * record it; desc_materialize_from() emits it if @desc_src is about to
     * change.
     */
    unsigned int desc:1;
    /*
     * A global whose value a guest fault needn't show (tcg_faultflags):
     * liveness doesn't keep it for a guest access unless the access is
     * exact (TCGOP_LDST_EXACT).  tcg_global_fault_optional sets it.
     */
    unsigned int fault_optional:1;
    /* If fault_optional, its bit in flags_use's mask. */
    unsigned int fault_bit:8;

    int64_t val;
    struct TCGTemp *desc_src;
    struct TCGTemp *mem_base;
    intptr_t mem_offset;
    const char *name;

    /* Pass-specific information that can be stored for a temporary.
       One word worth of integer data, and one pointer to data
       allocated separately.  */
    uintptr_t state;
    void *state_ptr;
} TCGTemp;

typedef TCGTemp *TCGTempPtr;

typedef struct TCGContext TCGContext;

typedef struct TCGTempSet {
    unsigned long l[BITS_TO_LONGS(TCG_MAX_TEMPS)];
} TCGTempSet;

/*
 * With 1 128-bit output, a 32-bit host requires 4 output parameters,
 * which leaves a maximum of 28 other slots.  Which is enough for 7
 * 128-bit operands.
 */
#define DEAD_ARG  (1 << 4)
#define SYNC_ARG  (1 << 0)
/*
 * tcg_flagdesc: a mov whose output only guest accesses' recovery reads,
 * from a constant or a pinned global: its value is described in the
 * writeback lists instead of computed (desc_materialize_from() may still
 * emit it).  Above any mov's DEAD_ARG and SYNC_ARG bits.
 */
#define DESC_MOV  (1u << 31)
typedef uint32_t TCGLifeData;

struct TCGOp {
    TCGOpcode opc   : 8;
    unsigned nargs  : 8;

    /* Parameters for this opcode.  See below.  */
    unsigned param1 : 8;
    unsigned param2 : 8;

    /* Lifetime data of the operands.  */
    TCGLifeData life;

    /* Next and previous opcodes.  */
    QTAILQ_ENTRY(TCGOp) link;

    /* Register preferences for the output(s).  */
    TCGRegSet output_pref[2];

    /* Arguments for the opcode.  */
    TCGArg args[];
};

#define TCGOP_CALLI(X)    (X)->param1
#define TCGOP_CALLO(X)    (X)->param2

#define TCGOP_TYPE(X)     (X)->param1
#define TCGOP_FLAGS(X)    (X)->param2
#define TCGOP_VECE(X)     (X)->param2

/*
 * In TCGOP_FLAGS of a guest access, above its size: the fault-optional
 * globals are live at it (tcg_faultflags).  Not part of the constraint
 * lookup.
 */
#define TCGOP_LDST_EXACT  0x80

/* Make sure operands fit in the bitfields above.  */
QEMU_BUILD_BUG_ON(NB_OPS > (1 << 8));

static inline TCGRegSet output_pref(const TCGOp *op, unsigned i)
{
    return i < ARRAY_SIZE(op->output_pref) ? op->output_pref[i] : 0;
}

/* tcg_lazysync: a dirty global at a guest access, in a register or constant. */
typedef struct TCGLdstWriteback {
    TCGType type;
    TCGReg reg;             /* the register holding the global's value */
    TCGReg base;            /* its canonical location: base + offset */
    intptr_t offset;
    bool is_const;          /* the value is @val, in no register */
    int64_t val;
} TCGLdstWriteback;

/*
 * tcg_lazysync in user mode: a guest access's code, [start, end) from the
 * start of the TB, and the dirty globals a fault there must store.
 */
typedef struct TCGLazyMap {
    uint32_t start, end;
    const TCGLdstWriteback *wb;
    unsigned nb_wb;
} TCGLazyMap;

struct TCGContext {
    /*
     * System mode: the shared store of the pinned globals that this TB's
     * slow paths call (tcg_out_ldst_finalize), or NULL.
     */
    const tcg_insn_unit *pin_st_tail;
    /* The open run of grouped guest accesses (tcg_tso_vec_group). */
    bool tso_run_ld;            /* loads not yet ordered before later ops */
    bool tso_run_st;            /* the run's stores have had their barrier */
    bool tso_run_emit;          /* a grouped access is being emitted */
    TCGTemp *tso_dep;           /* the open chain's token (tcg_tso_chain) */
    uintptr_t pool_cur, pool_end;
    TCGPool *pool_first, *pool_current, *pool_first_large;
    int nb_labels;
    int nb_globals;
    int nb_temps;
    int nb_indirects;
    uint16_t *la_globals;       /* liveness: the globals the ops use */
    int nb_la_globals;
    const unsigned long *la_named;  /* the same, as a bitmap */
    /*
     * The temps that may not be at rest (xblk_at_rest): every named temp
     * that isn't is in the set; others may be too.  xblk_named: the named
     * temps, from allocation's start.
     */
    TCGTempSet xblk_active;
    TCGTempSet xblk_named;
    int nb_alias;                         /* env_alias globals */
    uint16_t alias_temp[TCG_MAX_ALIAS];   /* their temp indices */
    TCGTemp *alias_base;                  /* their base, and the span */
    intptr_t alias_lo, alias_hi;          /* of their memory */
    bool xblk;                  /* some label keeps registers */
    int xblk_pass;              /* liveness pass, 1 or 2 with a loop */
    int8_t *xblk_home;          /* each temp's loop register */
    bool xblk_region;           /* region labels: one shared entry state */
    bool xblk_ft;               /* the previous op falls through */
    int nb_region_homes;
    struct TCGTemp *region_home[64];
    int nb_ops;
    TCGType addr_type;            /* TCG_TYPE_I32 or TCG_TYPE_I64 */
    TCGBar guest_mo;

    TCGRegSet reserved_regs;
    /*
     * Pinned globals (tcg_temp_pin), in the order of their registers:
     * room for every general and vector register a backend can give.
     */
    int nb_pinned;
    int nb_pinned_vec;          /* of them, vector globals */
    /* The env bytes the pinned vector globals span, if nb_pinned_vec. */
    intptr_t pinned_vec_lo, pinned_vec_hi;
    /*
     * TCG_FACT_*: what the TB's ops hold, recorded by tcg_optimize
     * (tcg_note_op_facts) for the passes after it that act only on some
     * ops.  A bit may be set without such an op, never the reverse.
     */
    uint8_t op_facts;
    /* The fault_bit of every fault-optional global. */
    uint8_t fault_all;
    /* This TB's guest faults show every global (tcg_fault_loose). */
    bool fault_exact;
    /*
     * x-smc=track: this TB isn't split at its stores, on the ground that a
     * second page of its would be tracked; and, for the attempts after one
     * whose second page wasn't, that it must be split.
     */
    bool smc_unsplit, smc_split_next;
    TCGTemp *pinned[64];
    /*
     * Boundary globals (tcg_boundary_global_add): in their host registers
     * (tcg_target_boundary_regs), not in memory, wherever control passes
     * between TBs or into the epilogue, and at labels; ordinary globals
     * inside a TB.  boundary_in: this TB imports them (INDEX_op_boundary_in).
     * boundary_undef: those the front end discarded since they were last
     * written, which may hold anything.  boundary_check: the allocator is
     * checking a boundary, where they may be dirty in their registers.
     */
    TCGTemp *boundary[3];
    int nb_boundary;
    bool boundary_in;
    bool boundary_check;
    unsigned boundary_undef;
    TCGRegSet ldst_save_regs;   /* for the next guest access label */
    TCGLdstWriteback *ldst_wb;  /* likewise, tcg_lazysync */
    unsigned ldst_nb_wb;
    struct TCGLazyDead *lazy_dead;  /* tcg_lazysync, from liveness */
    /*
     * tcg_flagdesc, in liveness: per global, whether its value is live
     * only for guest accesses' recovery (a fault, or a slow path that
     * stores the writeback list), and the pinned globals that may change
     * between here and those accesses (bits index pinned[]).
     */
    uint8_t *la_rec;
    uint64_t *la_rec_clobbers;
    int nb_lazy_dead;
    TCGLazyMap *lazy_map;       /* tcg_lazysync, user mode: per access */
    int nb_lazy_map;
    intptr_t current_frame_offset;
    intptr_t frame_start;
    intptr_t frame_end;
    TCGTemp *frame_temp;

    TranslationBlock *gen_tb;     /* tb for which code is being generated */
    /*
     * tcg_ccentry: each goto_tb slot's entry key (TBJmpSlot.key), set by
     * the front end, 0 by default.  Indexed by slot (< 8).
     */
    uint8_t slot_key[8];
    tcg_insn_unit *code_buf;      /* pointer for start of tb */
    tcg_insn_unit *code_ptr;      /* pointer for running end of tb */

    /* The goto_tb slots the TB uses so far (tcg_tb_trim_slots). */
    unsigned goto_tb_slots;
#ifdef CONFIG_DEBUG_TCG
    int goto_tb_issue_mask;
    const TCGOpcode *vecop_list;
#endif

    /* Code generation.  Note that we specifically do not use tcg_insn_unit
       here, because there's too much arithmetic throughout that relies
       on addition and subtraction working on bytes.  Rely on the GCC
       extension that allows arithmetic on void*.  */
    void *code_gen_buffer;
    size_t code_gen_buffer_size;
    void *code_gen_ptr;
    void *data_gen_ptr;

    /* Threshold to flush the translated code buffer.  */
    void *code_gen_highwater;

    /* Track which vCPU triggers events */
    CPUState *cpu;                      /* *_trans */

    /* These structures are private to tcg-target.c.inc.  */
    QSIMPLEQ_HEAD(, TCGLabelQemuLdst) ldst_labels;
    struct TCGLabelPoolData *pool_labels;

    TCGLabel *exitreq_label;
    /* The reset label of each call_tb slot (tcg_gen_call_tb), or NULL. */
    TCGLabel *call_tb_reset[8];
    /*
     * tcg_tblayout: the region's current chunk (hot code from lay_chunk
     * to lay_hot_end, then TB structs and cold code from lay_cold up to
     * lay_cold_end); whether this TB uses it (lay_on), must be generated
     * again without cold code (lay_retry), and whether code is being
     * emitted in the cold part (lay_cold_now).
     */
    void *lay_chunk, *lay_hot_end, *lay_cold, *lay_cold_end;
    bool lay_on, lay_retry, lay_cold_now;
    /* The next chunk's hot part, in 64ths, or 0 for the initial share. */
    unsigned lay_hot64;
    /* tcg_slowthunk: the current chunk's thunk, or NULL. */
    const void *lay_thunk;
    /*
     * Translation artifacts (tcg-cache.h).  cap_on: this translation is
     * captured.  The back end's records (cap_rec), the provenance for
     * the next emission (cap_kind, cap_val), the ADRP form it declares
     * (cap_adrp), the first reason it can't be captured (cap_fail), and
     * where the cold code went (cap_cold, cap_cold_end).  The front
     * end's: the first exclusion (cap_excl), the guest bytes read from
     * the two pages at cap_page (cap_bytes, extents in cap_ext), the
     * acquire/release sites (cap_acq), and the guarded pointers
     * (cap_guard).
     */
    bool cap_on;
    uint8_t cap_kind;
    uint8_t cap_adrp;
    uint8_t cap_fail;
    uint8_t cap_excl;
    bool cap_checked;           /* the last capture was validated */
    uintptr_t cap_val;
    struct TCGCapRec *cap_rec;
    int cap_nrec, cap_maxrec;
    void *cap_cold, *cap_cold_end;
    uint64_t cap_page;
    uint32_t cap_span;
    uint8_t *cap_bytes;
    struct TCGCacheArtExt *cap_ext;
    /* The cache's counters for this context's translations, or NULL. */
    struct TCGCacheStats *cache_stats;
    /* The cache's lookups: where candidates are copied (tb_cache_lookup). */
    void *cache_buf[4], *cache_sbuf;
    size_t cache_buf_size[4];
    int cap_next;
    uint64_t *cap_acq;
    int cap_nacq, cap_maxacq;
    struct TCGCacheArtGuard *cap_guard;
    int cap_nguard, cap_maxguard;
    /*
     * tcg_goto_tb_cold: the last label emitted, and its offset in the
     * code, for a goto_tb slot right at it (TranslationBlock.jmp_cond).
     */
    TCGLabel *slot_label;
    size_t slot_label_off;
    /* tcg_gen_push_ret() for a call that leaves through goto_ptr. */
    TCGLabel *call_ret, *call_land;
    bool call_ret_set;
    /* The chain-dead globals (tcg_chain_dead_add); used by this TB. */
    TCGTemp *chain_dead[8];
    int nb_chain_dead;
    bool chain_dead_used;
    /* This TB's goto_tb slots are single branches (tcg_goto_tb_cold). */
    bool goto_tb_cold;

#ifdef CONFIG_PLUGIN
    /*
     * We keep one plugin_tb struct per TCGContext. Note that on every TB
     * translation we clear but do not free its contents; this way we
     * avoid a lot of malloc/free churn, since after a few TB's it's
     * unlikely that we'll need to allocate either more instructions or more
     * space for instructions (for variable-instruction-length ISAs).
     */
    struct qemu_plugin_tb *plugin_tb;
    const struct DisasContextBase *plugin_db;

    /* descriptor of the instruction being translated */
    struct qemu_plugin_insn *plugin_insn;
#endif

    /* For host-specific values. */
#ifdef __riscv
    MemOp riscv_cur_vsew;
    TCGType riscv_cur_type;
#endif
    /*
     * During the tcg_reg_alloc_op loop, we are within a sequence of
     * carry-using opcodes like addco+addci.
     */
    bool carry_live;
    /*
     * Liveness: a TCG_OPF_NZCV_IN op follows (nzcv_live).  Code generation:
     * the flags of the last kept TCG_OPF_NZCV_OUT op are still in NZCV
     * (nzcv_valid); a reader that finds them changed fails the TB, which is
     * translated again without them (nzcv_retry).
     */
    bool nzcv_live, nzcv_valid, nzcv_retry;
    /*
     * While nzcv_valid: each op's code since the last kept flag-setting
     * op, not yet decoded (tcg_nzcv_check).
     */
    int nb_nzcv_pend;
    const void *nzcv_pend[16][2];
    /* tcg_alignfold: a guest access of this TB checks its alignment. */
    bool align_access;

    /*
     * tcg_tlbpin: the offset from env of the pinned mmu index's
     * CPUTLBDescFast, or 0 (none) for this TB.
     */
    int tlb_pin_ofs;
    int tlb_pin_idx;

    GHashTable *const_table[TCG_TYPE_COUNT];
    TCGTempSet free_temps[TCG_TYPE_COUNT];
    TCGTemp temps[TCG_MAX_TEMPS]; /* globals first, temps after */

    QTAILQ_HEAD(, TCGOp) ops, free_ops;
    QSIMPLEQ_HEAD(, TCGLabel) labels;

    /*
     * When clear, new ops are added to the tail of @ops.
     * When set, new ops are added in front of @emit_before_op.
     */
    TCGOp *emit_before_op;

    /*
     * x-smc=check: the guest bytes the translator read, at their offsets
     * from the TB's start, up to smc_len, in a buffer of smc_buf_size
     * (smc_have: which were read); smc_torn_at, the first offset where a
     * byte read twice differed (UINT32_MAX: none).  In user mode one
     * context serves every thread, under the mmap lock.
     */
    uint32_t smc_torn_at;
    uint32_t smc_len;
    uint32_t smc_buf_size;
    uint8_t *smc_buf;
    uint8_t *smc_have;
    /*
     * x-smc=check emitted in the TB: the label of its path discarding the
     * TB, or NULL.  insn0_off: the size of the code before the first guest
     * insn's, set by tcg_gen_code.
     */
    TCGLabel *smc_stale;
    /*
     * x-smc=check emitted in the TB: the check's base address (a constant
     * temp; its first load is the first that may fault) and its stale
     * label.  A fault of the check's reads resumes at that label, skipping
     * what the check's code had left to do, so every global must be where
     * the label expects it from the first load on (tcg_smc_fault_*):
     * smc_fault_unsafe if not.
     */
    TCGTemp *smc_fault_base;
    TCGLabel *smc_fault_label;
    uint8_t *smc_fault_snap;
    int smc_fault_seen;
    bool smc_fault_unsafe;
    /*
     * x-smc-store=test done by the backend (TCG_TARGET_HAS_SMC_STORE_TEST):
     * a store of an insn before number smc_st_last to the smc_st_len bytes
     * from smc_st_start leaves the TB.  A length of 0: no tests.
     */
    uint64_t smc_st_start;
    /*
     * INDEX_op_smc_check: the host address and length of the TB's guest
     * code (its bytes are in smc_buf) and its tb_code_sum; and, set by the
     * backend, the check's way out, where a fault of its reads resumes.
     */
    uintptr_t smc_ck_base;
    uint32_t smc_ck_len;
    uint32_t smc_ck_crc;
    const void *smc_ck_stale;
    /* What its ways out share (tcg_out_smc_hit_path), or NULL. */
    const void *smc_hit_tail, *smc_hit_call, *smc_hit_pin;
    uint32_t smc_st_len;
    int smc_st_last;
    /* Set for a TB's retry with the check as a helper call. */
    bool smc_fault_retry;
    uint16_t insn0_off;

    /* Tells which temporary holds a given register.
       It does not take into account fixed registers */
    TCGTemp *reg_to_temp[TCG_TARGET_NB_REGS];
    /* The registers whose reg_to_temp[] entry is non-null. */
    TCGRegSet mapped_regs;

    uint16_t gen_insn_end_off[TCG_MAX_INSNS];
    uint64_t *gen_insn_data;

    /*
     * The guest pc of each insn, as the translator saw it (insn_pc is the
     * one being translated), and during code generation the index of the
     * insn being emitted: backends use gen_insn_pc[gen_cur_insn] to name
     * the guest insn of an op.
     */
    uint64_t insn_pc;
    uint64_t gen_insn_pc[TCG_MAX_INSNS];
    int gen_cur_insn;

    /*
     * The guest accesses being generated are to memory that only the
     * current guest thread uses (an x86 stack slot).  Set by the front
     * end, cleared at the start of each insn; with x-tso-stack, qemu-user
     * gives such accesses no memory-order constraint.
     */
    bool ldst_private;
    /*
     * The guest accesses being generated move data to or from the guest's
     * vector or floating-point registers.  Set by the front end, cleared at
     * the start of each insn; with x-tso-vec=none they get no memory-order
     * constraint unless atomic as a whole.
     */
    bool ldst_vector;
    /* The guest access being generated gets no memory-order constraint. */
    bool ldst_unordered;

    /* Exit to translator on overflow. */
    sigjmp_buf jmp_trans;
};

static inline bool temp_readonly(TCGTemp *ts)
{
    return ts->kind >= TEMP_FIXED;
}

/* Whether an op may write @ts: any temp but env and constants. */
static inline bool temp_writable(TCGTemp *ts)
{
    return !temp_readonly(ts) || ts->pinned;
}

/*
 * tcg_temp_pin: hold the global @ts in a host register of its own for as
 * long as generated code runs, across TBs, instead of in its env slot.
 * The slot is current outside generated code, around helpers that may
 * read globals, and after a host signal in generated code
 * (tcg_pinned_unwind).  User mode only, with tcg_pin_user; returns false
 * if the backend has no register left, and @ts stays an ordinary global.
 * A V128 global that aliases its env memory (tcg_global_mem_new_vec) takes
 * a register from the backend's vector bank; its memory is made current
 * before the ops that access it, and the register after those that write
 * it.
 */
bool tcg_temp_pin(TCGTemp *ts);
bool tcg_boundary_global_add(TCGTemp *ts);

/*
 * tcg_pinned_unwind: after a host signal in generated code, store the
 * pinned globals from @regs, the host's registers at the signal,
 * numbered as TCGReg.
 */
void tcg_pinned_unwind(const uint64_t (*regs)[2], int nregs);

extern __thread TCGContext *tcg_ctx;
extern const void *tcg_code_gen_epilogue;
extern ptrdiff_t tcg_splitwx_diff;
extern TCGv_env tcg_env;

bool in_code_gen_buffer(const void *p);

#ifdef CONFIG_DEBUG_TCG
const void *tcg_splitwx_to_rx(void *rw);
void *tcg_splitwx_to_rw(const void *rx);
#else
static inline const void *tcg_splitwx_to_rx(void *rw)
{
    return rw ? rw + tcg_splitwx_diff : NULL;
}

static inline void *tcg_splitwx_to_rw(const void *rx)
{
    return rx ? (void *)rx - tcg_splitwx_diff : NULL;
}
#endif

static inline TCGArg temp_arg(TCGTemp *ts)
{
    return (uintptr_t)ts;
}

static inline TCGTemp *arg_temp(TCGArg a)
{
    return (TCGTemp *)(uintptr_t)a;
}

#ifdef CONFIG_DEBUG_TCG
QEMU_ARG_NONNULL size_t temp_idx(TCGTemp *ts);
QEMU_RET_ARG_NONNULL TCGTemp *tcgv_i32_temp(TCGv_i32 v);
#else
QEMU_ARG_NONNULL
static inline size_t temp_idx(TCGTemp *ts)
{
    return ts - tcg_ctx->temps;
}

/*
 * Using the offset of a temporary, relative to TCGContext, rather than
 * its index means that we don't use 0.  That leaves offset 0 free for
 * a NULL representation without having to leave index 0 unused.
 */
QEMU_RET_ARG_NONNULL
static inline TCGTemp *tcgv_i32_temp(TCGv_i32 v)
{
    return (void *)tcg_ctx + (uintptr_t)v;
}
#endif

QEMU_RET_ARG_NONNULL
static inline TCGTemp *tcgv_i64_temp(TCGv_i64 v)
{
    return tcgv_i32_temp((TCGv_i32)v);
}

QEMU_RET_ARG_NONNULL
static inline TCGTemp *tcgv_i128_temp(TCGv_i128 v)
{
    return tcgv_i32_temp((TCGv_i32)v);
}

QEMU_RET_ARG_NONNULL
static inline TCGTemp *tcgv_ptr_temp(TCGv_ptr v)
{
    return tcgv_i32_temp((TCGv_i32)v);
}

QEMU_RET_ARG_NONNULL
static inline TCGTemp *tcgv_vec_temp(TCGv_vec v)
{
    return tcgv_i32_temp((TCGv_i32)v);
}

QEMU_ARG_NONNULL
static inline TCGArg tcgv_i32_arg(TCGv_i32 v)
{
    return temp_arg(tcgv_i32_temp(v));
}

QEMU_ARG_NONNULL
static inline TCGArg tcgv_i64_arg(TCGv_i64 v)
{
    return temp_arg(tcgv_i64_temp(v));
}

QEMU_ARG_NONNULL
static inline TCGArg tcgv_i128_arg(TCGv_i128 v)
{
    return temp_arg(tcgv_i128_temp(v));
}

QEMU_ARG_NONNULL
static inline TCGArg tcgv_ptr_arg(TCGv_ptr v)
{
    return temp_arg(tcgv_ptr_temp(v));
}

QEMU_ARG_NONNULL
static inline TCGArg tcgv_vec_arg(TCGv_vec v)
{
    return temp_arg(tcgv_vec_temp(v));
}

QEMU_RET_ARG_NONNULL
static inline TCGv_i32 temp_tcgv_i32(TCGTemp *t)
{
    (void)temp_idx(t); /* trigger embedded assert */
    return (TCGv_i32)((void *)t - (void *)tcg_ctx);
}

QEMU_RET_ARG_NONNULL
static inline TCGv_i64 temp_tcgv_i64(TCGTemp *t)
{
    return (TCGv_i64)temp_tcgv_i32(t);
}

QEMU_RET_ARG_NONNULL
static inline TCGv_i128 temp_tcgv_i128(TCGTemp *t)
{
    return (TCGv_i128)temp_tcgv_i32(t);
}

QEMU_RET_ARG_NONNULL
static inline TCGv_ptr temp_tcgv_ptr(TCGTemp *t)
{
    return (TCGv_ptr)temp_tcgv_i32(t);
}

QEMU_RET_ARG_NONNULL
static inline TCGv_vaddr temp_tcgv_vaddr(TCGTemp *t)
{
    return (TCGv_vaddr)temp_tcgv_i32(t);
}

QEMU_RET_ARG_NONNULL
static inline TCGv_vec temp_tcgv_vec(TCGTemp *t)
{
    return (TCGv_vec)temp_tcgv_i32(t);
}

QEMU_ARG_NONNULL
static inline TCGArg tcg_get_insn_param(TCGOp *op, unsigned arg)
{
    return op->args[arg];
}

QEMU_ARG_NONNULL
static inline void tcg_set_insn_param(TCGOp *op, unsigned arg, TCGArg v)
{
    op->args[arg] = v;
}

QEMU_ARG_NONNULL
static inline uint64_t tcg_get_insn_start_param(TCGOp *op, unsigned arg)
{
    tcg_debug_assert(arg < INSN_START_WORDS);
    return tcg_get_insn_param(op, arg);
}

QEMU_ARG_NONNULL
static inline void tcg_set_insn_start_param(TCGOp *op, unsigned arg, uint64_t v)
{
    tcg_debug_assert(arg < INSN_START_WORDS);
    tcg_set_insn_param(op, arg, v);
}

/* The last op that was emitted.  */
static inline TCGOp *tcg_last_op(void)
{
    return QTAILQ_LAST(&tcg_ctx->ops);
}

/*
 * Whether an op emitted after @mark is a sync point (a call, side effects,
 * a branch, label or exit), where the globals' values must be in memory.
 */
bool tcg_sync_point_since(TCGOp *mark);

/* Test for whether to terminate the TB for using too many opcodes.  */
static inline bool tcg_op_buf_full(void)
{
    /* This is not a hard limit, it merely stops translation when
     * we have produced "enough" opcodes.  We want to limit TB size
     * such that a RISC host can reasonably use a 16-bit signed
     * branch within the TB.  We also need to be mindful of the
     * 16-bit unsigned offsets, TranslationBlock.jmp[].reset_offset
     * and TCGContext.gen_insn_end_off[].
     */
    return tcg_ctx->nb_ops >= 4000;
}

/* pool based memory allocation */

/* user-mode: mmap_lock must be held for tcg_malloc_internal. */
QEMU_RET_ARG_NONNULL void *tcg_malloc_internal(TCGContext *s, int size);
QEMU_ARG_NONNULL void tcg_pool_reset(TCGContext *s);
QEMU_ARG_NONNULL TranslationBlock *tcg_tb_alloc(TCGContext *s);
void *tcg_tb_data_highwater(TCGContext *s);
void tcg_tb_trim_slots(TCGContext *s, TranslationBlock *tb);
void tcg_tb_reserve_slots(TCGContext *s, TranslationBlock *tb);

void tcg_region_reset_all(void);

size_t tcg_code_size(void);
size_t tcg_code_capacity(void);

/**
 * tcg_tb_insert:
 * @tb: translation block to insert
 *
 * Insert @tb into the region trees.
 */
QEMU_ARG_NONNULL void tcg_tb_insert(TranslationBlock *tb);

/**
 * tcg_tb_remove:
 * @tb: translation block to remove
 *
 * Remove @tb from the region trees.
 */
QEMU_ARG_NONNULL void tcg_tb_remove(TranslationBlock *tb);

/**
 * tcg_tb_lookup:
 * @tc_ptr: host PC to look up
 *
 * Look up a translation block inside the region trees by @tc_ptr. This is
 * useful for exception handling, but must not be used for the purposes of
 * executing the returned translation block. See struct tb_tc for more
 * information.
 *
 * Returns: a translation block previously inserted into the region trees,
 * such that @tc_ptr points anywhere inside the code generated for it, or
 * NULL.
 */
TranslationBlock *tcg_tb_lookup(uintptr_t tc_ptr);
/* Testing: tcg_tb_insert and tcg_tb_remove check lookups around them. */
extern bool tcg_tb_lookup_verify;

/**
 * tcg_tb_foreach:
 * @func: callback
 * @user_data: opaque value to pass to @callback
 *
 * Call @func for each translation block inserted into the region trees.
 */
void tcg_tb_foreach(GTraverseFunc func, gpointer user_data);

/**
 * tcg_nb_tbs:
 *
 * Returns: the number of translation blocks inserted into the region trees.
 */
size_t tcg_nb_tbs(void);

/* user-mode: Called with mmap_lock held.  */
QEMU_RET_NONNULL
static inline void *tcg_malloc(int size)
{
    TCGContext *s = tcg_ctx;
    uintptr_t ptr, ptr_end;

    /* ??? This is a weak placeholder for minimum malloc alignment.  */
    size = QEMU_ALIGN_UP(size, 8);

    ptr = s->pool_cur;
    ptr_end = ptr + size;
    if (unlikely(ptr_end > s->pool_end)) {
        return tcg_malloc_internal(tcg_ctx, size);
    } else {
        s->pool_cur = ptr_end;
        return (void *)ptr;
    }
}

QEMU_ARG_NONNULL
void tcg_func_start(TCGContext *s);

QEMU_ARG_NONNULL
int tcg_gen_code(TCGContext *s, TranslationBlock *tb, uint64_t pc_start);

void tb_target_set_jmp_target(const TranslationBlock *, int,
                              uintptr_t, uintptr_t);
/*
 * As tb_target_set_jmp_target, for a TB not yet published whose code has
 * been synchronized with the icache since it was emitted: a backend may
 * leave out the writes, and their synchronization, that change nothing.
 */
void tb_target_reset_new_jmp(const TranslationBlock *, int,
                             uintptr_t, uintptr_t);

void tcg_set_frame(TCGContext *s, TCGReg reg, intptr_t start, intptr_t size);

#define TCG_CT_CONST      1  /* any constant of register size */
#define TCG_CT_REG_ZERO   2  /* zero, in TCG_REG_ZERO */

typedef struct TCGArgConstraint {
    unsigned ct : 16;
    unsigned alias_index : 4;
    unsigned sort_index : 4;
    unsigned pair_index : 4;
    unsigned pair : 2;  /* 0: none, 1: first, 2: second, 3: second alias */
    bool oalias : 1;
    bool ialias : 1;
    bool newreg : 1;
    TCGRegSet regs;
} TCGArgConstraint;

#define TCG_MAX_OP_ARGS 16

/* Bits for TCGOpDef->flags, 8 bits available, all used.  */
enum {
    /* Instruction exits the translation block.  */
    TCG_OPF_BB_EXIT      = 0x01,
    /* Instruction defines the end of a basic block.  */
    TCG_OPF_BB_END       = 0x02,
    /* Instruction clobbers call registers and potentially update globals.  */
    TCG_OPF_CALL_CLOBBER = 0x04,
    /* Instruction has side effects: it cannot be removed if its outputs
       are not used, and might trigger exceptions.  */
    TCG_OPF_SIDE_EFFECTS = 0x08,
    /* Instruction operands may be I32 or I64 */
    TCG_OPF_INT          = 0x10,
    /* Instruction is optional and not implemented by the host, or insn
       is generic and should not be implemented by the host.  */
    TCG_OPF_NOT_PRESENT  = 0x20,
    /* Instruction operands are vectors.  */
    TCG_OPF_VECTOR       = 0x40,
    /* Instruction is a conditional branch. */
    TCG_OPF_COND_BRANCH  = 0x80,
    /* Instruction produces carry out. */
    TCG_OPF_CARRY_OUT    = 0x100,
    /* Instruction consumes carry in. */
    TCG_OPF_CARRY_IN     = 0x200,
    /*
     * Instruction may raise the host's floating-point exception flags,
     * which the guest can read back: it is not removed when its outputs
     * are dead.  Unlike TCG_OPF_SIDE_EFFECTS, globals need not be synced.
     */
    TCG_OPF_FP_STATUS    = 0x400,
    /*
     * Instruction sets the host's condition flags (NZCV), which a later
     * TCG_OPF_NZCV_IN op reads; nothing in between may change them.
     */
    TCG_OPF_NZCV_OUT     = 0x800,
    /* Instruction reads the flags of the last TCG_OPF_NZCV_OUT op. */
    TCG_OPF_NZCV_IN      = 0x1000,
};

typedef struct TCGOpDef {
    const char *name;
    uint8_t nb_oargs, nb_iargs, nb_cargs, nb_args;
    uint16_t flags;
} TCGOpDef;

extern const TCGOpDef tcg_op_defs[];
extern const size_t tcg_op_defs_max;

/*
 * tcg_op_supported:
 * Query if @op, for @type and @flags, is supported by the host
 * on which we are currently executing.
 */
bool tcg_op_supported(TCGOpcode op, TCGType type, unsigned flags);

/*
 * INDEX_op_nzcv_* (tcg_nzcv): the add, sub and and's constant.
 * tcg_op_may_set_nzcv: whether an op's code may change the host flags,
 * conservatively.
 */
#define TCG_NZCV_W32        1
#define TCG_NZCV_NOFLAGS    2
bool tcg_op_may_set_nzcv(const TCGOp *op);
/*
 * tcg_op_deposit_valid:
 * Query if a deposit into (ofs, len) is supported for @type by
 * the host on which we are currently executing.
 */
bool tcg_op_deposit_valid(TCGType type, unsigned ofs, unsigned len);

void tcg_gen_call0(void *func, TCGHelperInfo *, TCGTemp *ret);
void tcg_gen_call1(void *func, TCGHelperInfo *, TCGTemp *ret, TCGTemp *);
void tcg_gen_call2(void *func, TCGHelperInfo *, TCGTemp *ret,
                   TCGTemp *, TCGTemp *);
void tcg_gen_call3(void *func, TCGHelperInfo *, TCGTemp *ret,
                   TCGTemp *, TCGTemp *, TCGTemp *);
void tcg_gen_call4(void *func, TCGHelperInfo *, TCGTemp *ret,
                   TCGTemp *, TCGTemp *, TCGTemp *, TCGTemp *);
void tcg_gen_call5(void *func, TCGHelperInfo *, TCGTemp *ret,
                   TCGTemp *, TCGTemp *, TCGTemp *, TCGTemp *, TCGTemp *);
void tcg_gen_call6(void *func, TCGHelperInfo *, TCGTemp *ret,
                   TCGTemp *, TCGTemp *, TCGTemp *, TCGTemp *,
                   TCGTemp *, TCGTemp *);
void tcg_gen_call7(void *func, TCGHelperInfo *, TCGTemp *ret,
                   TCGTemp *, TCGTemp *, TCGTemp *, TCGTemp *,
                   TCGTemp *, TCGTemp *, TCGTemp *);

QEMU_RET_NONNULL
TCGOp *tcg_emit_op(TCGOpcode opc, unsigned nargs);

QEMU_ARG_NONNULL
void tcg_op_remove(TCGContext *s, TCGOp *op);

/**
 * tcg_remove_ops_after:
 * @op: target operation
 *
 * Discard any opcodes emitted since @op.  Expected usage is to save
 * a starting point with tcg_last_op(), speculatively emit opcodes,
 * then decide whether or not to keep those opcodes after the fact.
 */
QEMU_ARG_NONNULL
void tcg_remove_ops_after(TCGOp *op);

QEMU_ARG_NONNULL
void tcg_optimize(TCGContext *s);

QEMU_RET_NONNULL
TCGLabel *gen_new_label(void);

/**
 * label_arg
 * @l: label
 *
 * Encode a label for storage in the TCG opcode stream.
 */
QEMU_ARG_NONNULL
static inline TCGArg label_arg(TCGLabel *l)
{
    return (uintptr_t)l;
}

/**
 * arg_label
 * @i: value
 *
 * The opposite of label_arg.  Retrieve a label from the
 * encoding of the TCG opcode stream.
 */

static inline TCGLabel *arg_label(TCGArg i)
{
    return (TCGLabel *)(uintptr_t)i;
}

/**
 * tcg_ptr_byte_diff
 * @a, @b: addresses to be differenced
 *
 * There are many places within the TCG backends where we need a byte
 * difference between two pointers.  While this can be accomplished
 * with local casting, it's easy to get wrong -- especially if one is
 * concerned with the signedness of the result.
 *
 * This version relies on GCC's void pointer arithmetic to get the
 * correct result.
 */
static inline ptrdiff_t tcg_ptr_byte_diff(const void *a, const void *b)
{
    return a - b;
}

/**
 * tcg_pcrel_diff
 * @s: the tcg context
 * @target: address of the target
 *
 * Produce a pc-relative difference, from the current code_ptr
 * to the destination address.
 */
QEMU_ARG_LIST_NONNULL(1)
static inline ptrdiff_t tcg_pcrel_diff(TCGContext *s, const void *target)
{
    return tcg_ptr_byte_diff(target, tcg_splitwx_to_rx(s->code_ptr));
}

/**
 * tcg_tbrel_diff
 * @s: the tcg context
 * @target: address of the target
 *
 * Produce a difference, from the beginning of the current TB code
 * to the destination address.
 */
QEMU_ARG_LIST_NONNULL(1)
static inline ptrdiff_t tcg_tbrel_diff(TCGContext *s, const void *target)
{
    return tcg_ptr_byte_diff(target, tcg_splitwx_to_rx(s->code_buf));
}

/**
 * tcg_current_code_size
 * @s: the tcg context
 *
 * Compute the current code size within the translation block.
 * This is used to fill in qemu's data structures for goto_tb.
 */
QEMU_ARG_NONNULL
static inline size_t tcg_current_code_size(TCGContext *s)
{
    return tcg_ptr_byte_diff(s->code_ptr, s->code_buf);
}

/**
 * tcg_qemu_tb_exec:
 * @env: pointer to CPUArchState for the CPU
 * @tb_ptr: address of generated code for the TB to execute
 *
 * Start executing code from a given translation block.
 * Where translation blocks have been linked, execution
 * may proceed from the given TB into successive ones.
 * Control eventually returns only when some action is needed
 * from the top-level loop: either control must pass to a TB
 * which has not yet been directly linked, or an asynchronous
 * event such as an interrupt needs handling.
 *
 * Return: The return value is the value passed to the corresponding
 * tcg_gen_exit_tb() at translation time of the last TB attempted to execute.
 * The value is either zero or a 4-byte aligned pointer to that TB combined
 * with additional information in its two least significant bits. The
 * additional information is encoded as follows:
 *  0, 1: the link between this TB and the next is via the specified
 *        TB index (0 or 1). That is, we left the TB via (the equivalent
 *        of) "goto_tb <index>". The main loop uses this to determine
 *        how to link the TB just executed to the next.
 *  2:    we are using instruction counting code generation, and we
 *        did not start executing this TB because the instruction counter
 *        would hit zero midway through it. In this case the pointer
 *        returned is the TB we were about to execute, and the caller must
 *        arrange to execute the remaining count of instructions.
 *  3:    we stopped because the CPU's exit_request flag was set
 *        (usually meaning that there is an interrupt that needs to be
 *        handled). The pointer returned is the TB we were about to execute
 *        when we noticed the pending exit request.
 *
 * If the bottom two bits indicate an exit-via-index then the CPU
 * state is correctly synchronised and ready for execution of the next
 * TB (and in particular the guest PC is the address to execute next).
 * Otherwise, we gave up on execution of this TB before it started, and
 * the caller must fix up the CPU state by calling the CPU's
 * synchronize_from_tb() method with the TB pointer we return (falling
 * back to calling the CPU's set_pc method with tb->pb if no
 * synchronize_from_tb() method exists).
 *
 * Note that TCG targets may use a different definition of tcg_qemu_tb_exec
 * to this default (which just calls the prologue.code emitted by
 * tcg_target_qemu_prologue()).
 */
#define TB_EXIT_MASK      7
#define TB_EXIT_IDX0      0
#define TB_EXIT_IDX1      1
#define TB_EXIT_IDXMAX    7     /* but not TB_EXIT_REQUESTED */
#define TB_EXIT_REQUESTED 3

#ifdef CONFIG_TCG_INTERPRETER
QEMU_ARG_NONNULL
uintptr_t tcg_qemu_tb_exec(CPUArchState *env, const void *tb_ptr);
#else
typedef QEMU_ARG_NONNULL uintptr_t
    tcg_prologue_fn(CPUArchState *env, const void *tb_ptr);
extern tcg_prologue_fn *tcg_qemu_tb_exec;
#endif

QEMU_ARG_NONNULL
void tcg_register_jit(const void *buf, size_t buf_size);

/* Return zero if the tuple (opc, type, vece) is unsupportable;
   return > 0 if it is directly supportable;
   return < 0 if we must call tcg_expand_vec_op.  */
int tcg_can_emit_vec_op(TCGOpcode, TCGType, unsigned);

/* Expand the tuple (opc, type, vece) on the given arguments.  */
void tcg_expand_vec_op(TCGOpcode, TCGType, unsigned, TCGArg, ...);

/* Replicate a constant C according to the log2 of the element size.  */
uint64_t dup_const(unsigned vece, uint64_t c);

#define dup_const(VECE, C)                                         \
    (__builtin_constant_p(VECE)                                    \
     ? (  (VECE) == MO_8  ? 0x0101010101010101ull * (uint8_t)(C)   \
        : (VECE) == MO_16 ? 0x0001000100010001ull * (uint16_t)(C)  \
        : (VECE) == MO_32 ? 0x0000000100000001ull * (uint32_t)(C)  \
        : (VECE) == MO_64 ? (uint64_t)(C)                          \
        : (qemu_build_not_reached_always(), 0))                    \
     : dup_const(VECE, C))

static inline const TCGOpcode *tcg_swap_vecop_list(const TCGOpcode *n)
{
#ifdef CONFIG_DEBUG_TCG
    const TCGOpcode *o = tcg_ctx->vecop_list;
    tcg_ctx->vecop_list = n;
    return o;
#else
    return NULL;
#endif
}

bool tcg_can_emit_vecop_list(const TCGOpcode *, TCGType, unsigned);
void tcg_dump_ops(TCGContext *s, FILE *f, bool have_prefs);
/* tcg_dump_stats: Append TCG statistics to @buf */
void tcg_dump_stats(GString *buf);

/*
 * tcg_faultflags: @ts is a global whose value a guest fault needn't show
 * (an x86 lazy condition code's input).  A guest access keeps it only if
 * a later flags_use op naming it, or an op of the access's own insn,
 * reads it.  Make them fault-optional in creation order (the bits of
 * tcg_gen_flags_use's mask).
 */
void tcg_global_fault_optional(TCGTemp *ts);

#endif /* TCG_H */
