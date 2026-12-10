/*
 * Tiny Code Generator for QEMU
 *
 * Copyright (c) 2018 Linaro, Inc.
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
#include "tcg/tcg.h"
#include "tcg/tcg-temp-internal.h"
#include "tcg/tcg-op-common.h"
#include "tcg/tcg-mo.h"
#include "tcg-internal.h"
#include "tcg-has.h"

/*
 * Vector optional opcode tracking.
 * Except for the basic logical operations (and, or, xor), and
 * data movement (mov, ld, st, dupi), many vector opcodes are
 * optional and may not be supported on the host.  Thank Intel
 * for the irregularity in their instruction set.
 *
 * The gvec expanders allow custom vector operations to be composed,
 * generally via the .fniv callback in the GVecGen* structures.  At
 * the same time, in deciding whether to use this hook we need to
 * know if the host supports the required operations.  This is
 * presented as an array of opcodes, terminated by 0.  Each opcode
 * is assumed to be expanded with the given VECE.
 *
 * For debugging, we want to validate this array.  Therefore, when
 * tcg_ctx->vec_opt_opc is non-NULL, the tcg_gen_*_vec expanders
 * will validate that their opcode is present in the list.
 */
static void tcg_assert_listed_vecop(TCGOpcode op)
{
#ifdef CONFIG_DEBUG_TCG
    const TCGOpcode *p = tcg_ctx->vecop_list;
    if (p) {
        for (; *p; ++p) {
            if (*p == op) {
                return;
            }
        }
        g_assert_not_reached();
    }
#endif
}

bool tcg_can_emit_vecop_list(const TCGOpcode *list,
                             TCGType type, unsigned vece)
{
    if (list == NULL) {
        return true;
    }

    for (; *list; ++list) {
        TCGOpcode opc = *list;

#ifdef CONFIG_DEBUG_TCG
        switch (opc) {
        case INDEX_op_and_vec:
        case INDEX_op_or_vec:
        case INDEX_op_xor_vec:
        case INDEX_op_mov_vec:
        case INDEX_op_dup_vec:
        case INDEX_op_ld_vec:
        case INDEX_op_st_vec:
        case INDEX_op_bitsel_vec:
            /* These opcodes are mandatory and should not be listed.  */
            g_assert_not_reached();
        case INDEX_op_not_vec:
            /* These opcodes have generic expansions using the above.  */
            g_assert_not_reached();
        default:
            break;
        }
#endif

        if (tcg_can_emit_vec_op(opc, type, vece)) {
            continue;
        }

        /*
         * The opcode list is created by front ends based on what they
         * actually invoke.  We must mirror the logic in the routines
         * below for generic expansions using other opcodes.
         */
        switch (opc) {
        case INDEX_op_neg_vec:
            if (tcg_can_emit_vec_op(INDEX_op_sub_vec, type, vece)) {
                continue;
            }
            break;
        case INDEX_op_abs_vec:
            if (tcg_can_emit_vec_op(INDEX_op_sub_vec, type, vece)
                && (tcg_can_emit_vec_op(INDEX_op_smax_vec, type, vece) > 0
                    || tcg_can_emit_vec_op(INDEX_op_sari_vec, type, vece) > 0
                    || tcg_can_emit_vec_op(INDEX_op_cmp_vec, type, vece))) {
                continue;
            }
            break;
        case INDEX_op_usadd_vec:
            if (tcg_can_emit_vec_op(INDEX_op_umin_vec, type, vece) ||
                tcg_can_emit_vec_op(INDEX_op_cmp_vec, type, vece)) {
                continue;
            }
            break;
        case INDEX_op_ussub_vec:
            if (tcg_can_emit_vec_op(INDEX_op_umax_vec, type, vece) ||
                tcg_can_emit_vec_op(INDEX_op_cmp_vec, type, vece)) {
                continue;
            }
            break;
        case INDEX_op_cmpsel_vec:
        case INDEX_op_smin_vec:
        case INDEX_op_smax_vec:
        case INDEX_op_umin_vec:
        case INDEX_op_umax_vec:
            if (tcg_can_emit_vec_op(INDEX_op_cmp_vec, type, vece)) {
                continue;
            }
            break;
        default:
            break;
        }
        return false;
    }
    return true;
}

void vec_gen_2(TCGOpcode opc, TCGType type, unsigned vece, TCGArg r, TCGArg a)
{
    TCGOp *op = tcg_emit_op(opc, 2);
    TCGOP_TYPE(op) = type;
    TCGOP_VECE(op) = vece;
    op->args[0] = r;
    op->args[1] = a;
}

void vec_gen_3(TCGOpcode opc, TCGType type, unsigned vece,
               TCGArg r, TCGArg a, TCGArg b)
{
    TCGOp *op = tcg_emit_op(opc, 3);
    TCGOP_TYPE(op) = type;
    TCGOP_VECE(op) = vece;
    op->args[0] = r;
    op->args[1] = a;
    op->args[2] = b;
}

void vec_gen_4(TCGOpcode opc, TCGType type, unsigned vece,
               TCGArg r, TCGArg a, TCGArg b, TCGArg c)
{
    TCGOp *op = tcg_emit_op(opc, 4);
    TCGOP_TYPE(op) = type;
    TCGOP_VECE(op) = vece;
    op->args[0] = r;
    op->args[1] = a;
    op->args[2] = b;
    op->args[3] = c;
}

void vec_gen_6(TCGOpcode opc, TCGType type, unsigned vece, TCGArg r,
               TCGArg a, TCGArg b, TCGArg c, TCGArg d, TCGArg e)
{
    TCGOp *op = tcg_emit_op(opc, 6);
    TCGOP_TYPE(op) = type;
    TCGOP_VECE(op) = vece;
    op->args[0] = r;
    op->args[1] = a;
    op->args[2] = b;
    op->args[3] = c;
    op->args[4] = d;
    op->args[5] = e;
}

static void vec_gen_op2(TCGOpcode opc, unsigned vece, TCGv_vec r, TCGv_vec a)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGType type = rt->base_type;

    /* Must enough inputs for the output.  */
    tcg_debug_assert(at->base_type >= type);
    vec_gen_2(opc, type, vece, temp_arg(rt), temp_arg(at));
}

static void vec_gen_op3(TCGOpcode opc, unsigned vece,
                        TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGTemp *bt = tcgv_vec_temp(b);
    TCGType type = rt->base_type;

    /* Must enough inputs for the output.  */
    tcg_debug_assert(at->base_type >= type);
    tcg_debug_assert(bt->base_type >= type);
    vec_gen_3(opc, type, vece, temp_arg(rt), temp_arg(at), temp_arg(bt));
}

void tcg_gen_mov_vec(TCGv_vec r, TCGv_vec a)
{
    if (r != a) {
        vec_gen_op2(INDEX_op_mov_vec, 0, r, a);
    }
}

void tcg_gen_dupi_vec(unsigned vece, TCGv_vec r, uint64_t a)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    tcg_gen_mov_vec(r, tcg_constant_vec(rt->base_type, vece, a));
}

void tcg_gen_dup_i64_vec(unsigned vece, TCGv_vec r, TCGv_i64 a)
{
    TCGArg ri = tcgv_vec_arg(r);
    TCGArg ai = tcgv_i64_arg(a);
    TCGTemp *rt = arg_temp(ri);
    TCGType type = rt->base_type;

    vec_gen_2(INDEX_op_dup_vec, type, vece, ri, ai);
}

void tcg_gen_concat_i64_vec(TCGv_vec r, TCGv_i64 lo, TCGv_i64 hi)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_assert_listed_vecop(INDEX_op_concat_i64_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_concat_i64_vec,
                                         TCG_TYPE_V128, MO_64) > 0);
    vec_gen_3(INDEX_op_concat_i64_vec, TCG_TYPE_V128, MO_64, temp_arg(rt),
              tcgv_i64_arg(lo), tcgv_i64_arg(hi));
}

void tcg_gen_perm_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b,
                      uint32_t pattern)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(vece >= MO_16 && vece <= MO_64);
    tcg_assert_listed_vecop(INDEX_op_perm_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_perm_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_4(INDEX_op_perm_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b), pattern);
}

/*
 * r = a table lookup in a by the bytes of b: byte i of r is byte b[i] of a,
 * or 0 if b[i] is 16 or more (AArch64 TBL).  V128 only.
 */
void tcg_gen_tbl_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_assert_listed_vecop(INDEX_op_tbl_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_tbl_vec,
                                         TCG_TYPE_V128, MO_8) > 0);
    vec_gen_3(INDEX_op_tbl_vec, TCG_TYPE_V128, MO_8, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b));
}

void tcg_gen_zip_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b,
                     bool high)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_assert_listed_vecop(INDEX_op_zip_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_zip_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_4(INDEX_op_zip_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b), high);
}

void tcg_gen_ext_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b, unsigned n)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(n <= 15);
    tcg_assert_listed_vecop(INDEX_op_ext_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_ext_vec,
                                         TCG_TYPE_V128, MO_8) > 0);
    vec_gen_4(INDEX_op_ext_vec, TCG_TYPE_V128, MO_8, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b), n);
}

void tcg_gen_widen_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                       bool is_signed, bool high)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(vece <= MO_32);
    tcg_assert_listed_vecop(INDEX_op_widen_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_widen_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_3(INDEX_op_widen_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), is_signed | high << 1);
}

void tcg_gen_mulw_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b,
                      bool is_signed, bool high)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(vece <= MO_32);
    tcg_assert_listed_vecop(INDEX_op_mulw_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_mulw_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_4(INDEX_op_mulw_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b), is_signed | high << 1);
}

void tcg_gen_addp_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_assert_listed_vecop(INDEX_op_addp_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_addp_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_3(INDEX_op_addp_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b));
}

static void do_dot4(TCGv_vec r, TCGv_vec a, TCGv_vec b, TCGv_vec c,
                    TCGOpcode opc)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(tcgv_vec_temp(a)->base_type == TCG_TYPE_V128);
    tcg_debug_assert(tcgv_vec_temp(b)->base_type == TCG_TYPE_V128);
    tcg_debug_assert(tcgv_vec_temp(c)->base_type == TCG_TYPE_V128);
    tcg_assert_listed_vecop(opc);
    tcg_debug_assert(tcg_can_emit_vec_op(opc, TCG_TYPE_V128, MO_32) > 0);
    vec_gen_4(opc, TCG_TYPE_V128, MO_32, temp_arg(rt), tcgv_vec_arg(a),
              tcgv_vec_arg(b), tcgv_vec_arg(c));
}

void tcg_gen_sdot4_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b, TCGv_vec c)
{
    do_dot4(r, a, b, c, INDEX_op_sdot4_vec);
}

void tcg_gen_udot4_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b, TCGv_vec c)
{
    do_dot4(r, a, b, c, INDEX_op_udot4_vec);
}

void tcg_gen_usdot4_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b, TCGv_vec c)
{
    do_dot4(r, a, b, c, INDEX_op_usdot4_vec);
}

static void do_crypto(TCGOpcode opc, unsigned vece, int nargs, TCGv_vec r,
                      TCGv_vec a, TCGv_vec b, TCGv_vec c)
{
    tcg_debug_assert(tcgv_vec_temp(r)->base_type == TCG_TYPE_V128);
    tcg_debug_assert(tcgv_vec_temp(a)->base_type == TCG_TYPE_V128);
    tcg_assert_listed_vecop(opc);
    tcg_debug_assert(tcg_can_emit_vec_op(opc, TCG_TYPE_V128, vece) > 0);
    switch (nargs) {
    case 1:
        vec_gen_2(opc, TCG_TYPE_V128, vece, tcgv_vec_arg(r), tcgv_vec_arg(a));
        break;
    case 2:
        vec_gen_3(opc, TCG_TYPE_V128, vece, tcgv_vec_arg(r), tcgv_vec_arg(a),
                  tcgv_vec_arg(b));
        break;
    default:
        vec_gen_4(opc, TCG_TYPE_V128, vece, tcgv_vec_arg(r), tcgv_vec_arg(a),
                  tcgv_vec_arg(b), tcgv_vec_arg(c));
        break;
    }
}

void tcg_gen_sha1c_vec(TCGv_vec r, TCGv_vec a, TCGv_vec e, TCGv_vec w)
{
    do_crypto(INDEX_op_sha1c_vec, MO_32, 3, r, a, e, w);
}

void tcg_gen_sha1p_vec(TCGv_vec r, TCGv_vec a, TCGv_vec e, TCGv_vec w)
{
    do_crypto(INDEX_op_sha1p_vec, MO_32, 3, r, a, e, w);
}

void tcg_gen_sha1m_vec(TCGv_vec r, TCGv_vec a, TCGv_vec e, TCGv_vec w)
{
    do_crypto(INDEX_op_sha1m_vec, MO_32, 3, r, a, e, w);
}

void tcg_gen_sha1h_vec(TCGv_vec r, TCGv_vec a)
{
    do_crypto(INDEX_op_sha1h_vec, MO_32, 1, r, a, NULL, NULL);
}

void tcg_gen_sha1su1_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_crypto(INDEX_op_sha1su1_vec, MO_32, 2, r, a, b, NULL);
}

void tcg_gen_aese_vec(TCGv_vec r, TCGv_vec a, TCGv_vec k)
{
    do_crypto(INDEX_op_aese_vec, MO_8, 2, r, a, k, NULL);
}

void tcg_gen_aesd_vec(TCGv_vec r, TCGv_vec a, TCGv_vec k)
{
    do_crypto(INDEX_op_aesd_vec, MO_8, 2, r, a, k, NULL);
}

void tcg_gen_aesmc_vec(TCGv_vec r, TCGv_vec a)
{
    do_crypto(INDEX_op_aesmc_vec, MO_8, 1, r, a, NULL, NULL);
}

void tcg_gen_aesimc_vec(TCGv_vec r, TCGv_vec a)
{
    do_crypto(INDEX_op_aesimc_vec, MO_8, 1, r, a, NULL, NULL);
}

void tcg_gen_sha256h_vec(TCGv_vec r, TCGv_vec abcd, TCGv_vec efgh,
                         TCGv_vec wk)
{
    do_crypto(INDEX_op_sha256h_vec, MO_32, 3, r, abcd, efgh, wk);
}

void tcg_gen_sha256h2_vec(TCGv_vec r, TCGv_vec efgh, TCGv_vec abcd,
                          TCGv_vec wk)
{
    do_crypto(INDEX_op_sha256h2_vec, MO_32, 3, r, efgh, abcd, wk);
}

void tcg_gen_sha256su0_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_crypto(INDEX_op_sha256su0_vec, MO_32, 2, r, a, b, NULL);
}

void tcg_gen_sha256su1_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b, TCGv_vec c)
{
    do_crypto(INDEX_op_sha256su1_vec, MO_32, 3, r, a, b, c);
}

void tcg_gen_clmul64_vec(TCGv_vec r, TCGv_vec a, TCGv_vec b, unsigned sel)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(tcgv_vec_temp(a)->base_type == TCG_TYPE_V128);
    tcg_debug_assert(tcgv_vec_temp(b)->base_type == TCG_TYPE_V128);
    tcg_debug_assert(sel <= 3);
    tcg_assert_listed_vecop(INDEX_op_clmul64_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_clmul64_vec,
                                         TCG_TYPE_V128, MO_64) > 0);
    vec_gen_4(INDEX_op_clmul64_vec, TCG_TYPE_V128, MO_64, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b), sel);
}

void tcg_gen_narrow_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b,
                        TCGNarrow kind, unsigned shift, bool round)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(vece <= MO_32);
    tcg_debug_assert(shift <= 8 << vece);
    tcg_debug_assert(!round || shift);
    tcg_assert_listed_vecop(INDEX_op_narrow_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_narrow_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_4(INDEX_op_narrow_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b),
              shift | kind << 8 | round << 12);
}

void tcg_gen_abd_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b,
                     bool is_signed)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(vece <= MO_32);
    tcg_assert_listed_vecop(INDEX_op_abd_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_abd_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_4(INDEX_op_abd_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b), is_signed);
}

void tcg_gen_addlp_vec(unsigned vece, TCGv_vec r, TCGv_vec a, bool is_signed)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(vece <= MO_32);
    tcg_assert_listed_vecop(INDEX_op_addlp_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_addlp_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_3(INDEX_op_addlp_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), is_signed);
}

void tcg_gen_avgr_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(rt->base_type == TCG_TYPE_V128);
    tcg_debug_assert(vece <= MO_32);
    tcg_assert_listed_vecop(INDEX_op_avgr_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_avgr_vec,
                                         TCG_TYPE_V128, vece) > 0);
    vec_gen_3(INDEX_op_avgr_vec, TCG_TYPE_V128, vece, temp_arg(rt),
              tcgv_vec_arg(a), tcgv_vec_arg(b));
}

void tcg_gen_extract_vec_i64(unsigned vece, TCGv_i64 r, TCGv_vec a,
                             unsigned idx)
{
    TCGTemp *at = tcgv_vec_temp(a);

    tcg_debug_assert(idx < tcg_type_size(at->base_type) >> vece);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_extract_vec,
                                         at->base_type, vece) > 0);
    vec_gen_3(INDEX_op_extract_vec, at->base_type, vece, tcgv_i64_arg(r),
              temp_arg(at), idx);
}

void tcg_gen_insert_vec_i64(unsigned vece, TCGv_vec r, TCGv_vec a,
                            TCGv_i64 b, unsigned idx)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);

    tcg_debug_assert(at->base_type == rt->base_type);
    tcg_debug_assert(idx < tcg_type_size(rt->base_type) >> vece);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_insert_vec,
                                         rt->base_type, vece) > 0);
    vec_gen_4(INDEX_op_insert_vec, rt->base_type, vece, temp_arg(rt),
              temp_arg(at), tcgv_i64_arg(b), idx);
}

void tcg_gen_movz_vec_i64(unsigned vece, TCGv_vec r, TCGv_i64 b)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_movz_vec,
                                         rt->base_type, vece) > 0);
    vec_gen_2(INDEX_op_movz_vec, rt->base_type, vece, temp_arg(rt),
              tcgv_i64_arg(b));
}

void tcg_gen_dup_i32_vec(unsigned vece, TCGv_vec r, TCGv_i32 a)
{
    TCGArg ri = tcgv_vec_arg(r);
    TCGArg ai = tcgv_i32_arg(a);
    TCGTemp *rt = arg_temp(ri);
    TCGType type = rt->base_type;

    vec_gen_2(INDEX_op_dup_vec, type, vece, ri, ai);
}

void tcg_gen_dup_mem_vec(unsigned vece, TCGv_vec r, TCGv_ptr b,
                         tcg_target_long ofs)
{
    TCGArg ri = tcgv_vec_arg(r);
    TCGArg bi = tcgv_ptr_arg(b);
    TCGTemp *rt = arg_temp(ri);
    TCGType type = rt->base_type;

    vec_gen_3(INDEX_op_dupm_vec, type, vece, ri, bi, ofs);
}

static void vec_gen_ldst(TCGOpcode opc, TCGv_vec r, TCGv_ptr b, TCGArg o)
{
    TCGArg ri = tcgv_vec_arg(r);
    TCGArg bi = tcgv_ptr_arg(b);
    TCGTemp *rt = arg_temp(ri);
    TCGType type = rt->base_type;

    vec_gen_3(opc, type, 0, ri, bi, o);
}

/* The env_alias global stored exactly at @b + @o, as a vector like @r. */
static TCGv_vec alias_global(TCGv_vec r, TCGv_ptr b, TCGArg o)
{
    TCGContext *s = tcg_ctx;
    TCGTemp *g;

    if (!s->nb_alias) {
        return NULL;
    }
    g = tcg_alias_global(s, tcgv_ptr_temp(b), o, tcgv_vec_temp(r)->base_type);
    return g ? temp_tcgv_vec(g) : NULL;
}

/*
 * tcg_gen_ld_vec and tcg_gen_st_vec, returning true if the access was
 * emitted as a move from or to an alias global, false if it was emitted
 * as a load from or store to memory.  The access is emitted either way.
 */
bool tcg_gen_ld_vec_alias(TCGv_vec r, TCGv_ptr b, TCGArg o)
{
    TCGv_vec g = alias_global(r, b, o);

    if (g) {
        tcg_gen_mov_vec(r, g);
        return true;
    }
    vec_gen_ldst(INDEX_op_ld_vec, r, b, o);
    return false;
}

bool tcg_gen_st_vec_alias(TCGv_vec r, TCGv_ptr b, TCGArg o)
{
    TCGv_vec g = alias_global(r, b, o);

    if (g) {
        tcg_gen_mov_vec(g, r);
        return true;
    }
    vec_gen_ldst(INDEX_op_st_vec, r, b, o);
    return false;
}

void tcg_gen_ld_vec(TCGv_vec r, TCGv_ptr b, TCGArg o)
{
    tcg_gen_ld_vec_alias(r, b, o);
}

void tcg_gen_st_vec(TCGv_vec r, TCGv_ptr b, TCGArg o)
{
    tcg_gen_st_vec_alias(r, b, o);
}

/* How far tcg_vec_global_is_copy looks, and how many copies it follows. */
#define VEC_COPY_OPS    256
#define VEC_COPY_TEMPS  8

/* Whether @ts lives in memory (a global, pinned or not), not a temp. */
static bool vec_copy_in_memory(TCGTemp *ts)
{
    return ts->kind != TEMP_EBB && ts->kind != TEMP_TB;
}

/* Whether @op may store to the memory of global @ts. */
static bool vec_copy_store_hits(TCGOp *op, TCGTemp *ts)
{
    intptr_t off, size, lo = ts->mem_offset;
    intptr_t hi = lo + tcg_type_size(ts->base_type);

    switch (op->opc) {
    case INDEX_op_st8:
        size = 1;
        break;
    case INDEX_op_st16:
        size = 2;
        break;
    case INDEX_op_st32:
        size = 4;
        break;
    case INDEX_op_st:
    case INDEX_op_st_vec:
        size = tcg_type_size(TCGOP_TYPE(op));
        break;
    default:
        return false;
    }
    if (arg_temp(op->args[1]) != ts->mem_base) {
        /* Based on another pointer, which may point anywhere. */
        return true;
    }
    off = op->args[2];
    return off < hi && lo < off + size;
}

/* Remove set[i]; return the new count. */
static unsigned vec_copy_drop(TCGTemp **set, unsigned n, unsigned i)
{
    set[i] = set[n - 1];
    return n - 1;
}

/*
 * Whether the global at @b + @o is, as far as the ops since @mark show, a
 * copy of @val as it was after @mark.  The ops after @mark are followed
 * with the set of temps known to hold that value: a move of the same type
 * from a member adds its destination, and any other write to a member
 * removes it; if @mark is a move to @val, its source starts in the set.
 * False means "not shown": at a label, branch or exit, an op with side
 * effects other than a guest memory access, @val written again, or past
 * VEC_COPY_OPS ops.  Any helper call removes every global (helpers write
 * guest registers through pointers whatever their flags say), and a store
 * that may reach a global's memory removes that global.
 *
 * @val is a temp, not a global (its value must not change behind the ops'
 * backs), and @mark an op still in the current op stream.
 */
bool tcg_vec_global_is_copy(TCGOp *mark, TCGv_vec val, TCGv_ptr b, TCGArg o)
{
    TCGContext *s = tcg_ctx;
    TCGTemp *vt = tcgv_vec_temp(val);
    TCGTemp *g = tcg_alias_global(s, tcgv_ptr_temp(b), o, vt->base_type);
    TCGTemp *set[VEC_COPY_TEMPS];
    unsigned n = 1, steps = 0;
    TCGOp *op = mark;

    tcg_debug_assert(vt->kind == TEMP_EBB || vt->kind == TEMP_TB);
    if (!g) {
        return false;
    }
    set[0] = vt;
    if ((mark->opc == INDEX_op_mov || mark->opc == INDEX_op_mov_vec) &&
        arg_temp(mark->args[0]) == vt) {
        set[n++] = arg_temp(mark->args[1]);
    }
    while ((op = QTAILQ_NEXT(op, link)) != NULL) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        unsigned nb_oargs = def->nb_oargs;
        bool copy = false;

        if (++steps > VEC_COPY_OPS) {
            return false;
        }
        switch (op->opc) {
        case INDEX_op_insn_start:
            continue;
        case INDEX_op_mov:
        case INDEX_op_mov_vec:
            for (unsigned i = 0; i < n; i++) {
                copy |= set[i] == arg_temp(op->args[1]);
            }
            copy &= TCGOP_TYPE(op) == vt->base_type;
            break;
        case INDEX_op_call:
            for (unsigned i = n; i-- > 1; ) {
                if (vec_copy_in_memory(set[i])) {
                    n = vec_copy_drop(set, n, i);
                }
            }
            nb_oargs = TCGOP_CALLO(op);
            break;
        case INDEX_op_qemu_ld:
        case INDEX_op_qemu_st:
        case INDEX_op_qemu_ld2:
        case INDEX_op_qemu_st2:
        case INDEX_op_qemu_ld_vec:
        case INDEX_op_qemu_st_vec:
        case INDEX_op_qemu_ld_x:
        case INDEX_op_qemu_st_x:
        case INDEX_op_qemu_ld_vec_x:
        case INDEX_op_qemu_st_vec_x:
            /* Guest memory: a fault leaves the TB, never to return here. */
            break;
        default:
            if (def->flags & (TCG_OPF_BB_END | TCG_OPF_SIDE_EFFECTS)) {
                return false;
            }
            for (unsigned i = n; i-- > 1; ) {
                if (vec_copy_in_memory(set[i]) &&
                    vec_copy_store_hits(op, set[i])) {
                    n = vec_copy_drop(set, n, i);
                }
            }
            break;
        }
        for (unsigned j = 0; j < nb_oargs; j++) {
            TCGTemp *out = arg_temp(op->args[j]);

            if (out == vt) {
                return false;
            }
            for (unsigned i = n; i-- > 1; ) {
                if (set[i] == out) {
                    n = vec_copy_drop(set, n, i);
                }
            }
        }
        if (copy && n < VEC_COPY_TEMPS) {
            set[n++] = arg_temp(op->args[0]);
        }
    }
    for (unsigned i = 0; i < n; i++) {
        if (set[i] == g) {
            return true;
        }
    }
    return false;
}

/* tcg_gen_stl_vec, returning true as tcg_gen_st_vec_alias does. */
bool tcg_gen_stl_vec_alias(TCGv_vec r, TCGv_ptr b, TCGArg o,
                           TCGType low_type)
{
    TCGArg ri = tcgv_vec_arg(r);
    TCGArg bi = tcgv_ptr_arg(b);
    TCGTemp *rt = arg_temp(ri);
    TCGType type = rt->base_type;

    tcg_debug_assert(low_type >= TCG_TYPE_V64);
    tcg_debug_assert(low_type <= type);
    /* A whole vector: as tcg_gen_st_vec, which may write an alias global. */
    if (low_type == type) {
        return tcg_gen_st_vec_alias(r, b, o);
    }
    vec_gen_3(INDEX_op_st_vec, low_type, 0, ri, bi, o);
    return false;
}

void tcg_gen_stl_vec(TCGv_vec r, TCGv_ptr b, TCGArg o, TCGType low_type)
{
    tcg_gen_stl_vec_alias(r, b, o, low_type);
}

void tcg_gen_and_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    vec_gen_op3(INDEX_op_and_vec, 0, r, a, b);
}

void tcg_gen_or_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    vec_gen_op3(INDEX_op_or_vec, 0, r, a, b);
}

void tcg_gen_xor_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    vec_gen_op3(INDEX_op_xor_vec, 0, r, a, b);
}

void tcg_gen_andc_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    if (TCG_TARGET_HAS_andc_vec) {
        vec_gen_op3(INDEX_op_andc_vec, 0, r, a, b);
    } else {
        TCGv_vec t = tcg_temp_new_vec_matching(r);
        tcg_gen_not_vec(0, t, b);
        tcg_gen_and_vec(0, r, a, t);
        tcg_temp_free_vec(t);
    }
}

void tcg_gen_orc_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    if (TCG_TARGET_HAS_orc_vec) {
        vec_gen_op3(INDEX_op_orc_vec, 0, r, a, b);
    } else {
        TCGv_vec t = tcg_temp_new_vec_matching(r);
        tcg_gen_not_vec(0, t, b);
        tcg_gen_or_vec(0, r, a, t);
        tcg_temp_free_vec(t);
    }
}

void tcg_gen_nand_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    if (TCG_TARGET_HAS_nand_vec) {
        vec_gen_op3(INDEX_op_nand_vec, 0, r, a, b);
    } else {
        tcg_gen_and_vec(0, r, a, b);
        tcg_gen_not_vec(0, r, r);
    }
}

void tcg_gen_nor_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    if (TCG_TARGET_HAS_nor_vec) {
        vec_gen_op3(INDEX_op_nor_vec, 0, r, a, b);
    } else {
        tcg_gen_or_vec(0, r, a, b);
        tcg_gen_not_vec(0, r, r);
    }
}

void tcg_gen_eqv_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    if (TCG_TARGET_HAS_eqv_vec) {
        vec_gen_op3(INDEX_op_eqv_vec, 0, r, a, b);
    } else {
        tcg_gen_xor_vec(0, r, a, b);
        tcg_gen_not_vec(0, r, r);
    }
}

static bool do_op2(unsigned vece, TCGv_vec r, TCGv_vec a, TCGOpcode opc)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGArg ri = temp_arg(rt);
    TCGArg ai = temp_arg(at);
    TCGType type = rt->base_type;
    int can;

    tcg_debug_assert(at->base_type >= type);
    tcg_assert_listed_vecop(opc);
    can = tcg_can_emit_vec_op(opc, type, vece);
    if (can > 0) {
        vec_gen_2(opc, type, vece, ri, ai);
    } else if (can < 0) {
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        tcg_expand_vec_op(opc, type, vece, ri, ai);
        tcg_swap_vecop_list(hold_list);
    } else {
        return false;
    }
    return true;
}

void tcg_gen_not_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    if (TCG_TARGET_HAS_not_vec) {
        vec_gen_op2(INDEX_op_not_vec, 0, r, a);
    } else {
        tcg_gen_xor_vec(0, r, a, tcg_constant_vec_matching(r, 0, -1));
    }
}

void tcg_gen_neg_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    const TCGOpcode *hold_list;

    tcg_assert_listed_vecop(INDEX_op_neg_vec);
    hold_list = tcg_swap_vecop_list(NULL);

    if (!TCG_TARGET_HAS_neg_vec || !do_op2(vece, r, a, INDEX_op_neg_vec)) {
        tcg_gen_sub_vec(vece, r, tcg_constant_vec_matching(r, vece, 0), a);
    }
    tcg_swap_vecop_list(hold_list);
}

void tcg_gen_abs_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    const TCGOpcode *hold_list;

    tcg_assert_listed_vecop(INDEX_op_abs_vec);
    hold_list = tcg_swap_vecop_list(NULL);

    if (!do_op2(vece, r, a, INDEX_op_abs_vec)) {
        TCGType type = tcgv_vec_temp(r)->base_type;
        TCGv_vec t = tcg_temp_new_vec(type);

        tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_sub_vec, type, vece));
        if (tcg_can_emit_vec_op(INDEX_op_smax_vec, type, vece) > 0) {
            tcg_gen_neg_vec(vece, t, a);
            tcg_gen_smax_vec(vece, r, a, t);
        } else {
            if (tcg_can_emit_vec_op(INDEX_op_sari_vec, type, vece) > 0) {
                tcg_gen_sari_vec(vece, t, a, (8 << vece) - 1);
            } else {
                tcg_gen_cmp_vec(TCG_COND_LT, vece, t, a,
                                tcg_constant_vec(type, vece, 0));
            }
            tcg_gen_xor_vec(vece, r, a, t);
            tcg_gen_sub_vec(vece, r, r, t);
        }

        tcg_temp_free_vec(t);
    }
    tcg_swap_vecop_list(hold_list);
}

static void do_shifti(TCGOpcode opc, unsigned vece,
                      TCGv_vec r, TCGv_vec a, int64_t i)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGArg ri = temp_arg(rt);
    TCGArg ai = temp_arg(at);
    TCGType type = rt->base_type;
    int can;

    tcg_debug_assert(at->base_type == type);
    tcg_debug_assert(i >= 0 && i < (8 << vece));
    tcg_assert_listed_vecop(opc);

    if (i == 0) {
        tcg_gen_mov_vec(r, a);
        return;
    }

    can = tcg_can_emit_vec_op(opc, type, vece);
    if (can > 0) {
        vec_gen_3(opc, type, vece, ri, ai, i);
    } else {
        /* We leave the choice of expansion via scalar or vector shift
           to the target.  Often, but not always, dupi can feed a vector
           shift easier than a scalar.  */
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        tcg_debug_assert(can < 0);
        tcg_expand_vec_op(opc, type, vece, ri, ai, i);
        tcg_swap_vecop_list(hold_list);
    }
}

void tcg_gen_shli_vec(unsigned vece, TCGv_vec r, TCGv_vec a, int64_t i)
{
    do_shifti(INDEX_op_shli_vec, vece, r, a, i);
}

void tcg_gen_shri_vec(unsigned vece, TCGv_vec r, TCGv_vec a, int64_t i)
{
    do_shifti(INDEX_op_shri_vec, vece, r, a, i);
}

void tcg_gen_sari_vec(unsigned vece, TCGv_vec r, TCGv_vec a, int64_t i)
{
    do_shifti(INDEX_op_sari_vec, vece, r, a, i);
}

void tcg_gen_rotli_vec(unsigned vece, TCGv_vec r, TCGv_vec a, int64_t i)
{
    do_shifti(INDEX_op_rotli_vec, vece, r, a, i);
}

void tcg_gen_rotri_vec(unsigned vece, TCGv_vec r, TCGv_vec a, int64_t i)
{
    int bits = 8 << vece;
    tcg_debug_assert(i >= 0 && i < bits);
    do_shifti(INDEX_op_rotli_vec, vece, r, a, -i & (bits - 1));
}

void tcg_gen_cmp_vec(TCGCond cond, unsigned vece,
                     TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGTemp *bt = tcgv_vec_temp(b);
    TCGTemp *tt = NULL;
    TCGArg ri = temp_arg(rt);
    TCGArg ai = temp_arg(at);
    TCGArg bi = temp_arg(bt);
    TCGArg ti;
    TCGType type = rt->base_type;
    int can;

    tcg_debug_assert(at->base_type >= type);
    tcg_debug_assert(bt->base_type >= type);
    tcg_assert_listed_vecop(INDEX_op_cmp_vec);
    can = tcg_can_emit_vec_op(INDEX_op_cmp_vec, type, vece);

    if (!TCG_TARGET_HAS_tst_vec && is_tst_cond(cond)) {
        tt = tcg_temp_new_internal(type, TEMP_EBB);
        ti = temp_arg(tt);
        vec_gen_3(INDEX_op_and_vec, type, 0, ti, ai, bi);
        at = tt;
        ai = ti;
        bt = tcg_constant_internal(type, 0);
        bi = temp_arg(bt);
        cond = tcg_tst_eqne_cond(cond);
    }

    if (can > 0) {
        vec_gen_4(INDEX_op_cmp_vec, type, vece, ri, ai, bi, cond);
    } else {
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        tcg_debug_assert(can < 0);
        tcg_expand_vec_op(INDEX_op_cmp_vec, type, vece, ri, ai, bi, cond);
        tcg_swap_vecop_list(hold_list);
    }

    if (tt) {
        tcg_temp_free_internal(tt);
    }
}

static bool do_op3(unsigned vece, TCGv_vec r, TCGv_vec a,
                   TCGv_vec b, TCGOpcode opc)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGTemp *bt = tcgv_vec_temp(b);
    TCGArg ri = temp_arg(rt);
    TCGArg ai = temp_arg(at);
    TCGArg bi = temp_arg(bt);
    TCGType type = rt->base_type;
    int can;

    tcg_debug_assert(at->base_type >= type);
    tcg_debug_assert(bt->base_type >= type);
    tcg_assert_listed_vecop(opc);
    can = tcg_can_emit_vec_op(opc, type, vece);
    if (can > 0) {
        vec_gen_3(opc, type, vece, ri, ai, bi);
    } else if (can < 0) {
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        tcg_expand_vec_op(opc, type, vece, ri, ai, bi);
        tcg_swap_vecop_list(hold_list);
    } else {
        return false;
    }
    return true;
}

static void do_op3_nofail(unsigned vece, TCGv_vec r, TCGv_vec a,
                          TCGv_vec b, TCGOpcode opc)
{
    bool ok = do_op3(vece, r, a, b, opc);
    tcg_debug_assert(ok);
}

void tcg_gen_add_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_add_vec);
}

void tcg_gen_sub_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_sub_vec);
}

void tcg_gen_mul_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_mul_vec);
}

void tcg_gen_ssadd_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_ssadd_vec);
}

void tcg_gen_usadd_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    if (!do_op3(vece, r, a, b, INDEX_op_usadd_vec)) {
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        TCGv_vec t = tcg_temp_new_vec_matching(r);

        /* usadd(a, b) = min(a, ~b) + b */
        tcg_gen_not_vec(vece, t, b);
        tcg_gen_umin_vec(vece, t, t, a);
        tcg_gen_add_vec(vece, r, t, b);

        tcg_temp_free_vec(t);
        tcg_swap_vecop_list(hold_list);
    }
}

void tcg_gen_sssub_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_sssub_vec);
}

void tcg_gen_ussub_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    if (!do_op3(vece, r, a, b, INDEX_op_ussub_vec)) {
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        TCGv_vec t = tcg_temp_new_vec_matching(r);

        /* ussub(a, b) = max(a, b) - b */
        tcg_gen_umax_vec(vece, t, a, b);
        tcg_gen_sub_vec(vece, r, t, b);

        tcg_temp_free_vec(t);
        tcg_swap_vecop_list(hold_list);
    }
}

static void do_minmax(unsigned vece, TCGv_vec r, TCGv_vec a,
                      TCGv_vec b, TCGOpcode opc, TCGCond cond)
{
    if (!do_op3(vece, r, a, b, opc)) {
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        tcg_gen_cmpsel_vec(cond, vece, r, a, b, a, b);
        tcg_swap_vecop_list(hold_list);
    }
}

void tcg_gen_smin_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_minmax(vece, r, a, b, INDEX_op_smin_vec, TCG_COND_LT);
}

void tcg_gen_umin_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_minmax(vece, r, a, b, INDEX_op_umin_vec, TCG_COND_LTU);
}

void tcg_gen_smax_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_minmax(vece, r, a, b, INDEX_op_smax_vec, TCG_COND_GT);
}

void tcg_gen_umax_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_minmax(vece, r, a, b, INDEX_op_umax_vec, TCG_COND_GTU);
}

void tcg_gen_shlv_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_shlv_vec);
}

void tcg_gen_shrv_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_shrv_vec);
}

void tcg_gen_sarv_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_sarv_vec);
}

void tcg_gen_rotlv_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_rotlv_vec);
}

void tcg_gen_rotrv_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_rotrv_vec);
}

static void do_shifts(unsigned vece, TCGv_vec r, TCGv_vec a,
                      TCGv_i32 s, TCGOpcode opc)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGTemp *st = tcgv_i32_temp(s);
    TCGArg ri = temp_arg(rt);
    TCGArg ai = temp_arg(at);
    TCGArg si = temp_arg(st);
    TCGType type = rt->base_type;
    int can;

    tcg_debug_assert(at->base_type >= type);
    tcg_assert_listed_vecop(opc);
    can = tcg_can_emit_vec_op(opc, type, vece);
    if (can > 0) {
        vec_gen_3(opc, type, vece, ri, ai, si);
    } else if (can < 0) {
        const TCGOpcode *hold_list = tcg_swap_vecop_list(NULL);
        tcg_expand_vec_op(opc, type, vece, ri, ai, si);
        tcg_swap_vecop_list(hold_list);
    } else {
        g_assert_not_reached();
    }
}

void tcg_gen_shls_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_i32 b)
{
    do_shifts(vece, r, a, b, INDEX_op_shls_vec);
}

void tcg_gen_shrs_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_i32 b)
{
    do_shifts(vece, r, a, b, INDEX_op_shrs_vec);
}

void tcg_gen_sars_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_i32 b)
{
    do_shifts(vece, r, a, b, INDEX_op_sars_vec);
}

void tcg_gen_rotls_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_i32 s)
{
    do_shifts(vece, r, a, s, INDEX_op_rotls_vec);
}

void tcg_gen_bitsel_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                        TCGv_vec b, TCGv_vec c)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGTemp *bt = tcgv_vec_temp(b);
    TCGTemp *ct = tcgv_vec_temp(c);
    TCGType type = rt->base_type;

    tcg_debug_assert(at->base_type >= type);
    tcg_debug_assert(bt->base_type >= type);
    tcg_debug_assert(ct->base_type >= type);

    if (TCG_TARGET_HAS_bitsel_vec) {
        vec_gen_4(INDEX_op_bitsel_vec, type, MO_8,
                  temp_arg(rt), temp_arg(at), temp_arg(bt), temp_arg(ct));
    } else {
        TCGv_vec t = tcg_temp_new_vec(type);
        tcg_gen_and_vec(MO_8, t, a, b);
        tcg_gen_andc_vec(MO_8, r, c, a);
        tcg_gen_or_vec(MO_8, r, r, t);
        tcg_temp_free_vec(t);
    }
}

void tcg_gen_cmpsel_vec(TCGCond cond, unsigned vece, TCGv_vec r,
                        TCGv_vec a, TCGv_vec b, TCGv_vec c, TCGv_vec d)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGTemp *bt = tcgv_vec_temp(b);
    TCGTemp *ct = tcgv_vec_temp(c);
    TCGTemp *dt = tcgv_vec_temp(d);
    TCGArg ri = temp_arg(rt);
    TCGArg ai = temp_arg(at);
    TCGArg bi = temp_arg(bt);
    TCGArg ci = temp_arg(ct);
    TCGArg di = temp_arg(dt);
    TCGType type = rt->base_type;
    const TCGOpcode *hold_list;
    int can;

    tcg_debug_assert(at->base_type >= type);
    tcg_debug_assert(bt->base_type >= type);
    tcg_debug_assert(ct->base_type >= type);
    tcg_debug_assert(dt->base_type >= type);

    tcg_assert_listed_vecop(INDEX_op_cmpsel_vec);
    hold_list = tcg_swap_vecop_list(NULL);
    can = tcg_can_emit_vec_op(INDEX_op_cmpsel_vec, type, vece);

    if (can > 0) {
        vec_gen_6(INDEX_op_cmpsel_vec, type, vece, ri, ai, bi, ci, di, cond);
    } else if (can < 0) {
        tcg_expand_vec_op(INDEX_op_cmpsel_vec, type, vece,
                          ri, ai, bi, ci, di, cond);
    } else {
        TCGv_vec t = tcg_temp_new_vec(type);
        tcg_gen_cmp_vec(cond, vece, t, a, b);
        tcg_gen_bitsel_vec(vece, r, t, c, d);
        tcg_temp_free_vec(t);
    }
    tcg_swap_vecop_list(hold_list);
}

static void do_op2_nofail(unsigned vece, TCGv_vec r, TCGv_vec a,
                          TCGOpcode opc)
{
    bool ok = do_op2(vece, r, a, opc);
    tcg_debug_assert(ok);
}

void tcg_gen_fadd_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fadd_vec);
}

void tcg_gen_fsub_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fsub_vec);
}

void tcg_gen_fmul_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fmul_vec);
}

void tcg_gen_fdiv_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fdiv_vec);
}

void tcg_gen_fmin_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fmin_vec);
}

void tcg_gen_fmax_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fmax_vec);
}

void tcg_gen_fsqrt_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_fsqrt_vec);
}

void tcg_gen_fneg_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_fneg_vec);
}

void tcg_gen_scvtf_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_scvtf_vec);
}

void tcg_gen_fcvtzs_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_fcvtzs_vec);
}

void tcg_gen_frintx_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_frintx_vec);
}

void tcg_gen_frint_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGFrint mode)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_assert_listed_vecop(INDEX_op_frint_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_frint_vec,
                                         rt->base_type, vece) > 0);
    vec_gen_3(INDEX_op_frint_vec, rt->base_type, vece, temp_arg(rt),
              tcgv_vec_arg(a), mode);
}

void tcg_gen_frint32_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGFrint mode)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_debug_assert(mode == TCG_FRINT_CURRENT || mode == TCG_FRINT_ZERO);
    tcg_assert_listed_vecop(INDEX_op_frint32_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_frint32_vec,
                                         rt->base_type, vece) > 0);
    vec_gen_3(INDEX_op_frint32_vec, rt->base_type, vece, temp_arg(rt),
              tcgv_vec_arg(a), mode);
}

void tcg_gen_fcvtl_vec(unsigned vece, TCGv_vec r, TCGv_vec a, bool high)
{
    TCGTemp *rt = tcgv_vec_temp(r);

    tcg_assert_listed_vecop(INDEX_op_fcvtl_vec);
    tcg_debug_assert(tcg_can_emit_vec_op(INDEX_op_fcvtl_vec,
                                         rt->base_type, vece) > 0);
    vec_gen_3(INDEX_op_fcvtl_vec, rt->base_type, vece, temp_arg(rt),
              tcgv_vec_arg(a), high);
}

void tcg_gen_fcvtn_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_fcvtn_vec);
}

void tcg_gen_fcvtn2_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fcvtn2_vec);
}

static void do_op4_nofail(unsigned vece, TCGv_vec r, TCGv_vec a,
                          TCGv_vec b, TCGArg c, TCGOpcode opc)
{
    TCGTemp *rt = tcgv_vec_temp(r);
    TCGTemp *at = tcgv_vec_temp(a);
    TCGTemp *bt = tcgv_vec_temp(b);
    TCGType type = rt->base_type;

    tcg_debug_assert(at->base_type >= type);
    tcg_debug_assert(bt->base_type >= type);
    tcg_assert_listed_vecop(opc);
    tcg_debug_assert(tcg_can_emit_vec_op(opc, type, vece) > 0);
    vec_gen_4(opc, type, vece, temp_arg(rt), temp_arg(at), temp_arg(bt), c);
}

void tcg_gen_fmla_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                      TCGv_vec b, TCGv_vec c)
{
    tcg_debug_assert(tcgv_vec_temp(c)->base_type >=
                     tcgv_vec_temp(r)->base_type);
    do_op4_nofail(vece, r, a, b, tcgv_vec_arg(c), INDEX_op_fmla_vec);
}

void tcg_gen_fmls_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                      TCGv_vec b, TCGv_vec c)
{
    tcg_debug_assert(tcgv_vec_temp(c)->base_type >=
                     tcgv_vec_temp(r)->base_type);
    do_op4_nofail(vece, r, a, b, tcgv_vec_arg(c), INDEX_op_fmls_vec);
}

void tcg_gen_fcmp_vec(TCGCond cond, unsigned vece, TCGv_vec r,
                      TCGv_vec a, TCGv_vec b)
{
    do_op4_nofail(vece, r, a, b, cond, INDEX_op_fcmp_vec);
}

void tcg_gen_fadds_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fadds_vec);
}

void tcg_gen_fsubs_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fsubs_vec);
}

void tcg_gen_fmuls_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fmuls_vec);
}

void tcg_gen_fdivs_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fdivs_vec);
}

void tcg_gen_fmins_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fmins_vec);
}

void tcg_gen_fmaxs_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fmaxs_vec);
}

void tcg_gen_fsqrts_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fsqrts_vec);
}

void tcg_gen_frintxs_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_frintxs_vec);
}

void tcg_gen_frints_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b,
                        TCGFrint mode)
{
    do_op4_nofail(vece, r, a, b, mode, INDEX_op_frints_vec);
}

void tcg_gen_fcvts_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_fcvts_vec);
}

void tcg_gen_movs_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_movs_vec);
}

void tcg_gen_fmadds_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                        TCGv_vec b, TCGv_vec c)
{
    tcg_debug_assert(tcgv_vec_temp(c)->base_type >=
                     tcgv_vec_temp(r)->base_type);
    do_op4_nofail(vece, r, a, b, tcgv_vec_arg(c), INDEX_op_fmadds_vec);
}

void tcg_gen_fmsubs_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                        TCGv_vec b, TCGv_vec c)
{
    tcg_debug_assert(tcgv_vec_temp(c)->base_type >=
                     tcgv_vec_temp(r)->base_type);
    do_op4_nofail(vece, r, a, b, tcgv_vec_arg(c), INDEX_op_fmsubs_vec);
}

void tcg_gen_fnmadds_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                         TCGv_vec b, TCGv_vec c)
{
    tcg_debug_assert(tcgv_vec_temp(c)->base_type >=
                     tcgv_vec_temp(r)->base_type);
    do_op4_nofail(vece, r, a, b, tcgv_vec_arg(c), INDEX_op_fnmadds_vec);
}

void tcg_gen_fnmsubs_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                         TCGv_vec b, TCGv_vec c)
{
    tcg_debug_assert(tcgv_vec_temp(c)->base_type >=
                     tcgv_vec_temp(r)->base_type);
    do_op4_nofail(vece, r, a, b, tcgv_vec_arg(c), INDEX_op_fnmsubs_vec);
}

void tcg_gen_fcmps_vec(TCGCond cond, unsigned vece, TCGv_vec r,
                       TCGv_vec a, TCGv_vec b)
{
    do_op4_nofail(vece, r, a, b, cond, INDEX_op_fcmps_vec);
}

static void check_fp_scalar_op(TCGOpcode opc, TCGTemp *vt, unsigned vece)
{
    tcg_debug_assert(vt->base_type >= TCG_TYPE_V128);
    tcg_assert_listed_vecop(opc);
    tcg_debug_assert(tcg_can_emit_vec_op(opc, TCG_TYPE_V128, vece) > 0);
}

void tcg_gen_fcmp3_vec(unsigned vece, TCGv_i32 r, TCGv_vec a, TCGv_vec b,
                       bool signaling)
{
    check_fp_scalar_op(INDEX_op_fcmp3_vec, tcgv_vec_temp(a), vece);
    vec_gen_4(INDEX_op_fcmp3_vec, TCG_TYPE_V128, vece, tcgv_i32_arg(r),
              tcgv_vec_arg(a), tcgv_vec_arg(b), signaling);
}

void tcg_gen_scvtfs_i32_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                            TCGv_i32 i)
{
    check_fp_scalar_op(INDEX_op_scvtfs_vec, tcgv_vec_temp(r), vece);
    vec_gen_4(INDEX_op_scvtfs_vec, TCG_TYPE_V128, vece, tcgv_vec_arg(r),
              tcgv_vec_arg(a), tcgv_i32_arg(i), 0);
}

void tcg_gen_scvtfs_i64_vec(unsigned vece, TCGv_vec r, TCGv_vec a,
                            TCGv_i64 i)
{
    check_fp_scalar_op(INDEX_op_scvtfs_vec, tcgv_vec_temp(r), vece);
    vec_gen_4(INDEX_op_scvtfs_vec, TCG_TYPE_V128, vece, tcgv_vec_arg(r),
              tcgv_vec_arg(a), tcgv_i64_arg(i), 1);
}

void tcg_gen_fcvtzsi_i32_vec(unsigned vece, TCGv_i32 r, TCGv_vec a)
{
    check_fp_scalar_op(INDEX_op_fcvtzsi_vec, tcgv_vec_temp(a), vece);
    vec_gen_3(INDEX_op_fcvtzsi_vec, TCG_TYPE_V128, vece, tcgv_i32_arg(r),
              tcgv_vec_arg(a), 0);
}

void tcg_gen_fcvtzsi_i64_vec(unsigned vece, TCGv_i64 r, TCGv_vec a)
{
    check_fp_scalar_op(INDEX_op_fcvtzsi_vec, tcgv_vec_temp(a), vece);
    vec_gen_3(INDEX_op_fcvtzsi_vec, TCG_TYPE_V128, vece, tcgv_i64_arg(r),
              tcgv_vec_arg(a), 1);
}

void tcg_gen_frecpe_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_frecpe_vec);
}

void tcg_gen_frsqrte_vec(unsigned vece, TCGv_vec r, TCGv_vec a)
{
    do_op2_nofail(vece, r, a, INDEX_op_frsqrte_vec);
}

void tcg_gen_frecpes_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_frecpes_vec);
}

void tcg_gen_frsqrtes_vec(unsigned vece, TCGv_vec r, TCGv_vec a, TCGv_vec b)
{
    do_op3_nofail(vece, r, a, b, INDEX_op_frsqrtes_vec);
}
