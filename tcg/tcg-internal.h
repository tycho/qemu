/*
 * Internal declarations for Tiny Code Generator for QEMU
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

#ifndef TCG_INTERNAL_H
#define TCG_INTERNAL_H

#include "tcg/startup.h"
#include "tcg/helper-info.h"

#define TCG_HIGHWATER 1024

/* TCGContext.op_facts */
#define TCG_FACT_STORE      1   /* a store (dead_env_store_pass) */
#define TCG_FACT_NARROW32   2   /* an I64 extract, sextract or brcond */
#define TCG_FACT_PINNED     4   /* what seeds pinned_alias_pass */
#define TCG_FACT_SHL        8   /* a shl by a constant */
#define TCG_FACT_ALL        15

/* tcg_op_class[]: each opcode's classes, for tcg_note_op_facts. */
#define TCG_OPC_STORE       TCG_FACT_STORE  /* stores to memory */
#define TCG_OPC_N32         2   /* extract, sextract, brcond */
#define TCG_OPC_SHL         4
#define TCG_OPC_ACCESS      8   /* loads and stores (dse_access_size) */
#define TCG_OPC_PURE        16  /* no call, access or side effects */
extern uint8_t tcg_op_class[];

bool tcg_op_pinned_access(TCGContext *s, const TCGOp *op, const TCGTemp *env);

/*
 * Record in s->op_facts what @op, an op as tcg_optimize leaves it, holds:
 * TCG_FACT_PINNED for an op without side effects that computes from
 * @env (env's temp) or an access through env that may touch a pinned
 * vector global's bytes, or store env itself.
 */
static inline void tcg_note_op_facts(TCGContext *s, const TCGOp *op,
                                     const TCGTemp *env)
{
    unsigned c = tcg_op_class[op->opc];

    if (!c) {
        return;
    }
    s->op_facts |= c & TCG_OPC_STORE;
    if ((c & TCG_OPC_N32) && TCGOP_TYPE(op) == TCG_TYPE_I64) {
        s->op_facts |= TCG_FACT_NARROW32;
    }
    if ((c & TCG_OPC_SHL) && arg_temp(op->args[2])->kind == TEMP_CONST) {
        s->op_facts |= TCG_FACT_SHL;
    }
    if (!s->nb_pinned_vec || (s->op_facts & TCG_FACT_PINNED)) {
        return;
    }
    if (c & TCG_OPC_PURE) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];

        for (int i = def->nb_oargs; i < def->nb_oargs + def->nb_iargs; i++) {
            if (op->args[i] == temp_arg((TCGTemp *)env)) {
                s->op_facts |= TCG_FACT_PINNED;
                return;
            }
        }
    } else if ((c & TCG_OPC_ACCESS) && op->args[1] == temp_arg((TCGTemp *)env)
               && tcg_op_pinned_access(s, op, env)) {
        s->op_facts |= TCG_FACT_PINNED;
    }
}

extern TCGContext tcg_init_ctx;
extern TCGContext **tcg_ctxs;
extern unsigned int tcg_cur_ctxs;
extern unsigned int tcg_max_ctxs;

#ifdef CONFIG_USER_ONLY
#define tcg_use_softmmu false
#else
#define tcg_use_softmmu true
#endif

void tcg_region_init(size_t tb_size, int splitwx, unsigned max_threads);
QEMU_ARG_NONNULL bool tcg_region_alloc(TCGContext *s);
QEMU_ARG_NONNULL void tcg_region_thread_initial_alloc(TCGContext *s);
QEMU_ARG_NONNULL void tcg_region_prologue_set(TCGContext *s);

QEMU_RET_ARG_NONNULL static inline void *tcg_call_func(TCGOp *op)
{
    return (void *)(uintptr_t)op->args[TCGOP_CALLO(op) + TCGOP_CALLI(op)];
}

QEMU_RET_ARG_NONNULL static inline const TCGHelperInfo *tcg_call_info(TCGOp *op)
{
    return (void *)(uintptr_t)op->args[TCGOP_CALLO(op) + TCGOP_CALLI(op) + 1];
}

QEMU_ARG_NONNULL static inline unsigned tcg_call_flags(TCGOp *op)
{
    return tcg_call_info(op)->flags;
}

QEMU_RET_ARG_NONNULL static inline TCGv_i64 TCGV128_LOW(TCGv_i128 t)
{
    return temp_tcgv_i64(tcgv_i128_temp(t) + HOST_BIG_ENDIAN);
}

QEMU_RET_ARG_NONNULL static inline TCGv_i64 TCGV128_HIGH(TCGv_i128 t)
{
    return temp_tcgv_i64(tcgv_i128_temp(t) + !HOST_BIG_ENDIAN);
}

bool tcg_target_has_memory_bswap(MemOp memop);

QEMU_RET_NONNULL TCGTemp *tcg_temp_new_internal(TCGType type, TCGTempKind kind);
TCGTemp *tcg_alias_global(TCGContext *s, TCGTemp *base, intptr_t off,
                          TCGType type);
/*
 * As tcg_gen_ld_vec, tcg_gen_st_vec and tcg_gen_stl_vec, which always
 * emit the access; return true if it was emitted as a move from or to an
 * alias global (tcg_alias_global) rather than as a memory access.
 */
bool tcg_gen_ld_vec_alias(TCGv_vec r, TCGv_ptr b, TCGArg o);
bool tcg_gen_st_vec_alias(TCGv_vec r, TCGv_ptr b, TCGArg o);
bool tcg_gen_stl_vec_alias(TCGv_vec r, TCGv_ptr b, TCGArg o,
                           TCGType low_type);
TCGTemp *tcg_alias_element(TCGContext *s, TCGTemp *base, intptr_t off,
                           MemOp size, unsigned *idx);

static inline TCGTemp *tcg_temp_new_ebb(TCGType type)
{
    return tcg_temp_new_internal(type, TEMP_EBB);
}

/*
 * Locate or create a read-only temporary that is a constant.
 * This kind of temporary need not be freed, but for convenience
 * will be silently ignored by tcg_temp_free_*.
 */
QEMU_RET_NONNULL TCGTemp *tcg_constant_internal(TCGType type, int64_t val);

/*
 * The constant argument of qemu_ld_x and qemu_st_x: the MemOpIdx (bits
 * 0-31), the shift of the index (bits 32-34) and an offset (bits 40-52).
 * Either the shift or the offset is used: with an offset the index is the
 * constant 0, and the offset is signed (9 bits), or unsigned (12 bits) in
 * units of the access size with the shift TCG_LDST_X_SCALED.
 */
#define TCG_LDST_X_SCALED 4

/* Whether the backend tests stores' addresses (TCGContext.smc_st_*). */
bool tcg_has_smc_store_test(void);
/* Whether it makes the check of a TB's code too (TCGContext.smc_ck_*). */
bool tcg_has_smc_check(void);
void tcg_gen_smc_check(void);

static inline TCGArg tcg_ldst_x_arg(MemOpIdx oi, unsigned shift, int ofs)
{
    return (TCGArg)oi | (TCGArg)shift << 32 | (TCGArg)(ofs & 0x1fff) << 40;
}

static inline MemOpIdx tcg_ldst_x_oi(TCGArg arg)
{
    return (MemOpIdx)arg;
}

static inline unsigned tcg_ldst_x_shift(TCGArg arg)
{
    return extract64(arg, 32, 3);
}

static inline int tcg_ldst_x_ofs(TCGArg arg)
{
    return tcg_ldst_x_shift(arg) == TCG_LDST_X_SCALED
           ? extract64(arg, 40, 12) : sextract64(arg, 40, 9);
}

QEMU_RET_NONNULL TCGOp *tcg_gen_op1(TCGOpcode, TCGType, TCGArg);
QEMU_RET_NONNULL TCGOp *tcg_gen_op2(TCGOpcode, TCGType, TCGArg, TCGArg);
QEMU_RET_NONNULL TCGOp *tcg_gen_op3(TCGOpcode, TCGType, TCGArg, TCGArg, TCGArg);
QEMU_RET_NONNULL TCGOp *tcg_gen_op4(TCGOpcode, TCGType, TCGArg, TCGArg,
                                    TCGArg, TCGArg);
QEMU_RET_NONNULL TCGOp *tcg_gen_op5(TCGOpcode, TCGType, TCGArg, TCGArg,
                                    TCGArg, TCGArg, TCGArg);
QEMU_RET_NONNULL TCGOp *tcg_gen_op6(TCGOpcode, TCGType, TCGArg, TCGArg,
                                    TCGArg, TCGArg, TCGArg, TCGArg);

void vec_gen_2(TCGOpcode, TCGType, unsigned, TCGArg, TCGArg);
void vec_gen_3(TCGOpcode, TCGType, unsigned, TCGArg, TCGArg, TCGArg);
void vec_gen_4(TCGOpcode, TCGType, unsigned, TCGArg, TCGArg, TCGArg, TCGArg);
void vec_gen_6(TCGOpcode opc, TCGType type, unsigned vece, TCGArg r,
               TCGArg a, TCGArg b, TCGArg c, TCGArg d, TCGArg e);

static inline void tcg_gen_op_tt(TCGOpcode opc, TCGType type,
                                 TCGTemp *t0, TCGTemp *t1)
{
    tcg_gen_op2(opc, type, temp_arg(t0), temp_arg(t1));
}

static inline void tcg_gen_op_tti(TCGOpcode opc, TCGType type,
                                  TCGTemp *t0, TCGTemp *t1, TCGArg a2)
{
    tcg_gen_op3(opc, type, temp_arg(t0), temp_arg(t1), a2);
}

static inline void tcg_gen_op_ttt(TCGOpcode opc, TCGType type,
                                  TCGTemp *t0, TCGTemp *t1, TCGTemp *t2)
{
    tcg_gen_op3(opc, type, temp_arg(t0), temp_arg(t1), temp_arg(t2));
}

static inline TCGOp *tcg_gen_op_ttii(TCGOpcode opc, TCGType type, TCGTemp *t0,
                                     TCGTemp *t1, TCGArg a2, TCGArg a3)
{
    return tcg_gen_op4(opc, type, temp_arg(t0), temp_arg(t1), a2, a3);
}

static inline void tcg_gen_op_ttti(TCGOpcode opc, TCGType type, TCGTemp *t0,
                                   TCGTemp *t1, TCGTemp *t2, TCGArg a3)
{
    tcg_gen_op4(opc, type, temp_arg(t0), temp_arg(t1), temp_arg(t2), a3);
}

static inline void tcg_gen_op_tttt(TCGOpcode opc, TCGType type, TCGTemp *t0,
                                   TCGTemp *t1, TCGTemp *t2, TCGTemp *t3)
{
    tcg_gen_op4(opc, type, temp_arg(t0), temp_arg(t1),
                temp_arg(t2), temp_arg(t3));
}

static inline void tcg_gen_op_tttii(TCGOpcode opc, TCGType type,
                                    TCGTemp *t0, TCGTemp *t1, TCGTemp *t2,
                                    TCGArg a3, TCGArg a4)
{
    tcg_gen_op5(opc, type, temp_arg(t0), temp_arg(t1), temp_arg(t2), a3, a4);
}

static inline void tcg_gen_op_ttttt(TCGOpcode opc, TCGType type,
                                    TCGTemp *t0, TCGTemp *t1, TCGTemp *t2,
                                    TCGTemp *t3, TCGTemp *t4)
{
    tcg_gen_op5(opc, type, temp_arg(t0), temp_arg(t1), temp_arg(t2),
                temp_arg(t3), temp_arg(t4));
}

static inline void tcg_gen_op_ttttti(TCGOpcode opc, TCGType type,
                                     TCGTemp *t0, TCGTemp *t1, TCGTemp *t2,
                                     TCGTemp *t3, TCGTemp *t4, TCGArg a5)
{
    tcg_gen_op6(opc, type, temp_arg(t0), temp_arg(t1), temp_arg(t2),
                temp_arg(t3), temp_arg(t4), a5);
}

QEMU_RET_ARG_NONNULL
TCGOp *tcg_op_insert_before(TCGContext *s, TCGOp *op,
                            TCGOpcode, TCGType, unsigned nargs);
QEMU_RET_ARG_NONNULL
TCGOp *tcg_op_insert_after(TCGContext *s, TCGOp *op,
                           TCGOpcode, TCGType, unsigned nargs);

/*
 * For a binary opcode OP, return true if the second input operand allows IMM.
 */
bool tcg_op_imm_match(TCGOpcode op, TCGType type, tcg_target_ulong imm);

/*
 * Declarations of templated TCGv_i32 and TCGv_i64 operations.
 */

#define DEF1(NAME, T1) \
    QEMU_ARG_NONNULL void glue(tcg_gen_,NAME)(TCGType, T1);
#define DEF2(NAME, T1, T2) \
    QEMU_ARG_NONNULL void glue(tcg_gen_,NAME)(TCGType, T1, T2);
#define DEF3(NAME, T1, T2, T3) \
    QEMU_ARG_NONNULL void glue(tcg_gen_,NAME)(TCGType, T1, T2, T3);
#define DEF4(NAME, T1, T2, T3, T4) \
    QEMU_ARG_NONNULL void glue(tcg_gen_,NAME)(TCGType, T1, T2, T3, T4);
#define DEF5(NAME, T1, T2, T3, T4, T5) \
    QEMU_ARG_NONNULL void glue(tcg_gen_,NAME)(TCGType, T1, T2, T3, T4, T5);
#define DEF6(NAME, T1, T2, T3, T4, T5, T6) \
    QEMU_ARG_NONNULL void glue(tcg_gen_,NAME)(TCGType, T1, T2, T3, T4, T5, T6);
#define DEF7(NAME, T1, T2, T3, T4, T5, T6, T7) \
    QEMU_ARG_NONNULL void glue(tcg_gen_,NAME)(TCGType, T1, T2, T3, T4, T5, T6, T7);

#define TCGV      TCGTemp *
#define TINT      int64_t
#define TCGv_ptr  TCGTemp *

#include "tcg/tcg-op-def.h.inc"

#undef TINT
#undef TCGV
#undef TCGv_ptr

#undef DEF1
#undef DEF2
#undef DEF3
#undef DEF4
#undef DEF5
#undef DEF6
#undef DEF7

static inline void tcg_gen_extrh(TCGTemp *dst, TCGTemp *src)
{
    tcg_gen_op_tt(INDEX_op_extrh_i64_i32, TCG_TYPE_I32, dst, src);
}

static inline void tcg_gen_extrl(TCGTemp *dst, TCGTemp *src)
{
    tcg_gen_op_tt(INDEX_op_extrl_i64_i32, TCG_TYPE_I32, dst, src);
}

static inline void tcg_gen_exts(TCGTemp *dst, TCGTemp *src)
{
    tcg_gen_op_tt(INDEX_op_ext_i32_i64, TCG_TYPE_I64, dst, src);
}

static inline void tcg_gen_extu(TCGTemp *dst, TCGTemp *src)
{
    tcg_gen_op_tt(INDEX_op_extu_i32_i64, TCG_TYPE_I64, dst, src);
}

/* End the open run of grouped guest accesses (tcg_tso_vec_group). */
void tcg_tso_run_end(void);

/* @ret = @addr, with an address dependency on @dep (INDEX_op_addr_dep). */
void tcg_gen_addr_dep(TCGType type, TCGTemp *ret, TCGTemp *addr,
                      TCGTemp *dep);

/* Whether the TB under way may drop fault-optional globals at an access. */
static inline bool tcg_fault_loose(void)
{
    return tcg_faultflags && !tcg_ctx->fault_exact;
}

#endif /* TCG_INTERNAL_H */
