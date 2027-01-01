/*
 * New-style TCG opcode generator for i386 instructions
 *
 *  Copyright (c) 2022 Red Hat, Inc.
 *
 * Author: Paolo Bonzini <pbonzini@redhat.com>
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

#define MMX_OFFSET(reg)                        \
  ({ assert((reg) >= 0 && (reg) <= 7);         \
     offsetof(CPUX86State, fpregs[reg].mmx); })

#define ZMM_OFFSET(reg)                        \
  ({ assert((reg) >= 0 && (reg) <= 15);        \
     offsetof(CPUX86State, xmm_regs[reg]); })

typedef void (*SSEFunc_i_ep)(TCGv_i32 val, TCGv_ptr env, TCGv_ptr reg);
typedef void (*SSEFunc_l_ep)(TCGv_i64 val, TCGv_ptr env, TCGv_ptr reg);
typedef void (*SSEFunc_0_epp)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b);
typedef void (*SSEFunc_0_eppp)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                               TCGv_ptr reg_c);
typedef void (*SSEFunc_0_epppp)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                                TCGv_ptr reg_c, TCGv_ptr reg_d);
typedef void (*SSEFunc_0_eppi)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                               TCGv_i32 val);
typedef void (*SSEFunc_0_epppi)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                                TCGv_ptr reg_c, TCGv_i32 val);
typedef void (*SSEFunc_0_ppi)(TCGv_ptr reg_a, TCGv_ptr reg_b, TCGv_i32 val);
typedef void (*SSEFunc_0_pppi)(TCGv_ptr reg_a, TCGv_ptr reg_b, TCGv_ptr reg_c,
                               TCGv_i32 val);
typedef void (*SSEFunc_0_eppt)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                               TCGv val);
typedef void (*SSEFunc_0_eppptti)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                                 TCGv_ptr reg_c, TCGv a0, TCGv seg_base,
                                 TCGv_i32 desc);
typedef void (*SSEFunc_0_eppppi)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                                  TCGv_ptr reg_c, TCGv_ptr reg_d, TCGv_i32 flags);
typedef void (*SSEFunc_0_eppppii)(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b,
                                  TCGv_ptr reg_c, TCGv_ptr reg_d, TCGv_i32 even,
                                  TCGv_i32 odd);

static void gen_JMP_m(DisasContext *s, X86DecodedInsn *decode);
static void gen_JMP(DisasContext *s, X86DecodedInsn *decode);

static inline TCGv_i32 tcg_constant8u_i32(uint8_t val)
{
    return tcg_constant_i32(val);
}

static void gen_NM_exception(DisasContext *s)
{
    gen_exception(s, EXCP07_PREX);
}

/*
 * The CR0 checks of an MMX or 3DNow! instruction that validate_vex
 * doesn't see: #UD with EM, else #NM with TS.  Return false if the
 * instruction raises one.
 */
static bool gen_check_cr0_mmx(DisasContext *s)
{
    if (s->flags & HF_EM_MASK) {
        gen_illegal_opcode(s);
        return false;
    }
    if (s->flags & HF_TS_MASK) {
        gen_NM_exception(s);
        return false;
    }
    gen_check_cr0_fp(s, HF_EM_MASK, false, EXCP06_ILLOP);
    gen_check_cr0_fp(s, HF_TS_MASK, false, EXCP07_PREX);
    return true;
}

static void gen_lea_modrm(DisasContext *s, X86DecodedInsn *decode)
{
    AddressParts *mem = &decode->mem;
    TCGv ea;

    ea = gen_lea_modrm_1(s, *mem, decode->e.vex_class == 12);
    if (decode->e.vex_class == 12) {
        /*
         * VSIB: the index is added to the base before the sum is truncated
         * to the address size and the segment base added (gen_vsib_avx).
         */
        tcg_gen_mov_tl(s->A0, ea);
        return;
    }
    if (decode->e.special == X86_SPECIAL_BitTest) {
        MemOp ot = decode->op[1].ot;
        int poslen = 8 << ot;
        int opn = decode->op[2].n;
        TCGv ofs = tcg_temp_new();

        /* Extract memory displacement from the second operand.  */
        assert(decode->op[2].unit == X86_OP_INT && decode->op[2].ot != MO_8);
        tcg_gen_sextract_tl(ofs, cpu_regs[opn], 3, poslen - 3);
        tcg_gen_andi_tl(ofs, ofs, -1 << ot);
        tcg_gen_add_tl(s->A0, ea, ofs);
        ea = s->A0;
    }

    gen_lea_v_seg(s, ea, mem->def_seg, s->override);
}

static inline int mmx_offset(MemOp ot)
{
    switch (ot) {
    case MO_8:
        return offsetof(MMXReg, MMX_B(0));
    case MO_16:
        return offsetof(MMXReg, MMX_W(0));
    case MO_32:
        return offsetof(MMXReg, MMX_L(0));
    case MO_64:
        return offsetof(MMXReg, MMX_Q(0));
    default:
        g_assert_not_reached();
    }
}

static inline int xmm_offset(MemOp ot)
{
    switch (ot) {
    case MO_8:
        return offsetof(ZMMReg, ZMM_B(0));
    case MO_16:
        return offsetof(ZMMReg, ZMM_W(0));
    case MO_32:
        return offsetof(ZMMReg, ZMM_L(0));
    case MO_64:
        return offsetof(ZMMReg, ZMM_Q(0));
    case MO_128:
        return offsetof(ZMMReg, ZMM_X(0));
    case MO_256:
        return offsetof(ZMMReg, ZMM_Y(0));
    default:
        g_assert_not_reached();
    }
}

static int vector_reg_offset(X86DecodedOp *op)
{
    assert(op->unit == X86_OP_MMX || op->unit == X86_OP_SSE);

    if (op->unit == X86_OP_MMX) {
        return op->offset - mmx_offset(op->ot);
    } else {
        return op->offset - xmm_offset(op->ot);
    }
}

static int vector_elem_offset(X86DecodedOp *op, MemOp ot, int n)
{
    int base_ofs = vector_reg_offset(op);
    switch(ot) {
    case MO_8:
        if (op->unit == X86_OP_MMX) {
            return base_ofs + offsetof(MMXReg, MMX_B(n));
        } else {
            return base_ofs + offsetof(ZMMReg, ZMM_B(n));
        }
    case MO_16:
        if (op->unit == X86_OP_MMX) {
            return base_ofs + offsetof(MMXReg, MMX_W(n));
        } else {
            return base_ofs + offsetof(ZMMReg, ZMM_W(n));
        }
    case MO_32:
        if (op->unit == X86_OP_MMX) {
            return base_ofs + offsetof(MMXReg, MMX_L(n));
        } else {
            return base_ofs + offsetof(ZMMReg, ZMM_L(n));
        }
    case MO_64:
        if (op->unit == X86_OP_MMX) {
            return base_ofs;
        } else {
            return base_ofs + offsetof(ZMMReg, ZMM_Q(n));
        }
    case MO_128:
        assert(op->unit == X86_OP_SSE);
        return base_ofs + offsetof(ZMMReg, ZMM_X(n));
    case MO_256:
        assert(op->unit == X86_OP_SSE);
        return base_ofs + offsetof(ZMMReg, ZMM_Y(n));
    default:
        g_assert_not_reached();
    }
}

static void compute_mmx_offset(X86DecodedOp *op)
{
    if (!op->has_ea) {
        op->offset = MMX_OFFSET(op->n) + mmx_offset(op->ot);
    } else {
        op->offset = offsetof(CPUX86State, mmx_t0) + mmx_offset(op->ot);
    }
}

static void compute_xmm_offset(X86DecodedOp *op)
{
    if (!op->has_ea) {
        op->offset = ZMM_OFFSET(op->n) + xmm_offset(op->ot);
    } else {
        op->offset = offsetof(CPUX86State, xmm_t0) + xmm_offset(op->ot);
    }
}

static void gen_MOVDQ(DisasContext *s, X86DecodedInsn *decode);

/* MOVDQA or VMOVDQA, the moves of a 16-byte atomic load or store. */
static bool sse_atomic_move(DisasContext *s, X86DecodedInsn *decode)
{
    return decode->e.gen == gen_MOVDQ && (s->prefix & PREFIX_DATA) &&
           (decode->b == 0x6f || decode->b == 0x7f);
}

static void gen_load_sse(DisasContext *s, TCGv temp, MemOp ot, int dest_ofs,
                         bool aligned, bool atomic_move)
{
    switch(ot) {
    case MO_8:
        gen_op_ld_v(s, MO_8, temp, s->A0);
        tcg_gen_st8_tl(temp, tcg_env, dest_ofs);
        break;
    case MO_16:
        gen_op_ld_v(s, MO_16, temp, s->A0);
        tcg_gen_st16_tl(temp, tcg_env, dest_ofs);
        break;
    case MO_32:
        gen_op_ld_v(s, MO_32, temp, s->A0);
        tcg_gen_st32_tl(temp, tcg_env, dest_ofs);
        break;
    case MO_64:
        gen_ldq_env_A0(s, dest_ofs);
        break;
    case MO_128:
        gen_ldo_env_A0(s, dest_ofs, aligned, atomic_move);
        break;
    case MO_256:
        gen_ldy_env_A0(s, dest_ofs, aligned);
        break;
    default:
        g_assert_not_reached();
    }
}

static bool fp_native_s(TCGOpcode opc, unsigned vece);

/*
 * A 32- or 64-bit SSE memory operand with x-ssefp=native: besides the
 * copy in xmm_t0, keep the loaded value as a vector (op->scalar), so that
 * a scalar operation takes it from a register instead of from memory just
 * written.
 */
static bool gen_load_sse_scalar(DisasContext *s, X86DecodedOp *op, TCGv temp)
{
    TCGv_i64 t;

    if ((op->ot != MO_32 && op->ot != MO_64) ||
        !fp_native_s(INDEX_op_movs_vec, op->ot)) {
        return false;
    }
    op->scalar = tcg_temp_new_vec(TCG_TYPE_V128);
    if (op->ot == MO_32) {
        gen_op_ld_v(s, MO_32, temp, s->A0);
        tcg_gen_st32_tl(temp, tcg_env, op->offset);
        tcg_gen_dup_tl_vec(MO_32, op->scalar, temp);
    } else {
        t = tcg_temp_new_i64();
        tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index, MO_LEUQ);
        tcg_gen_st_i64(t, tcg_env, op->offset);
        tcg_gen_dup_i64_vec(MO_64, op->scalar, t);
    }
    return true;
}

static bool sse_needs_alignment(DisasContext *s, X86DecodedInsn *decode, MemOp ot)
{
    switch (decode->e.vex_class) {
    case 2:
    case 4:
        if ((s->prefix & PREFIX_VEX) ||
            decode->e.vex_special == X86_VEX_SSEUnaligned) {
            /* MOST legacy SSE instructions require aligned memory operands, but not all.  */
            return false;
        }
        /* fall through */
    case 1:
        return ot >= MO_128;

    default:
        return false;
    }
}

static void gen_load(DisasContext *s, X86DecodedInsn *decode, int opn, TCGv v)
{
    X86DecodedOp *op = &decode->op[opn];

    switch (op->unit) {
    case X86_OP_SKIP:
        return;
    case X86_OP_SEG:
        tcg_gen_ld32u_tl(v, tcg_env,
                         offsetof(CPUX86State,segs[op->n].selector));
        break;
#ifndef CONFIG_USER_ONLY
    case X86_OP_CR:
        if (op->n == 8) {
            translator_io_start(&s->base);
            gen_helper_read_cr8(v, tcg_env);
        } else {
            tcg_gen_ld_tl(v, tcg_env, offsetof(CPUX86State, cr[op->n]));
        }
        break;
    case X86_OP_DR:
        /* CR4.DE tested in the helper.  */
        gen_helper_get_dr(v, tcg_env, tcg_constant_i32(op->n));
        break;
#endif
    case X86_OP_INT:
        if (op->has_ea) {
            if (op->ext == X86_EXT_Signed) {
                gen_op_ld_v(s, op->ot | MO_SIGN, v, s->A0);
            } else {
                gen_op_ld_v(s, op->ot, v, s->A0);
            }

        } else if (op->ot < MO_TL && op->ext != X86_EXT_None) {
            if (op->ot == MO_8 && byte_reg_is_xH(s, op->n)) {
                if (op->ext == X86_EXT_Signed) {
                    tcg_gen_sextract_tl(v, cpu_regs[op->n - 4], 8, 8);
                } else {
                    tcg_gen_extract_tl(v, cpu_regs[op->n - 4], 8, 8);
                }
            } else {
                if (op->ext == X86_EXT_Signed) {
                    tcg_gen_ext_tl(v, cpu_regs[op->n], op->ot | MO_SIGN);
                } else {
                    tcg_gen_ext_tl(v, cpu_regs[op->n], op->ot);
                }
            }

        } else {
            gen_op_mov_v_reg(s, op->ot, v, op->n);
        }
        break;
    case X86_OP_IMM:
        tcg_gen_movi_tl(v, op->imm);
        break;

    case X86_OP_MMX:
        compute_mmx_offset(op);
        if (op->has_ea && decode->b >= 0x60 && decode->b <= 0x62) {
            /* PUNPCKLBW, PUNPCKLWD, PUNPCKLDQ: a 32-bit operand */
            TCGv_i64 t = tcg_temp_new_i64();

            tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index, MO_LEUL);
            tcg_gen_st_i64(t, tcg_env, op->offset);
            break;
        }
        goto load_vector;

    case X86_OP_SSE:
        compute_xmm_offset(op);
        if (op->has_ea && gen_load_sse_scalar(s, op, v)) {
            break;
        }
    load_vector:
        if (op->has_ea) {
            bool aligned = sse_needs_alignment(s, decode, op->ot);
            gen_load_sse(s, v, op->ot, op->offset, aligned,
                         sse_atomic_move(s, decode));
        }
        break;

    default:
        g_assert_not_reached();
    }
}

static TCGv_ptr op_ptr(X86DecodedInsn *decode, int opn)
{
    X86DecodedOp *op = &decode->op[opn];

    assert(op->unit == X86_OP_MMX || op->unit == X86_OP_SSE);
    if (op->v_ptr) {
        return op->v_ptr;
    }
    op->v_ptr = tcg_temp_new_ptr();

    /* The temporary points to the MMXReg or ZMMReg.  */
    tcg_gen_addi_ptr(op->v_ptr, tcg_env, vector_reg_offset(op));
    return op->v_ptr;
}

#define OP_PTR0 op_ptr(decode, 0)
#define OP_PTR1 op_ptr(decode, 1)
#define OP_PTR2 op_ptr(decode, 2)

static void gen_writeback(DisasContext *s, X86DecodedInsn *decode, int opn, TCGv v)
{
    X86DecodedOp *op = &decode->op[opn];
    switch (op->unit) {
    case X86_OP_SKIP:
        break;
    case X86_OP_SEG:
        /* Note that gen_movl_seg takes care of interrupt shadow and TF.  */
        gen_movl_seg(s, op->n, v, op->n == R_SS);
        break;
    case X86_OP_INT:
        if (op->has_ea) {
            gen_op_st_v(s, op->ot, v, s->A0);
        } else if (op->ot < MO_TL && op->ext != X86_EXT_None) {
            if (op->ext == X86_EXT_Signed) {
                tcg_gen_ext_tl(cpu_regs[op->n], v, op->ot | MO_SIGN);
            } else {
                tcg_gen_ext_tl(cpu_regs[op->n], v, op->ot);
            }
        } else {
            gen_op_mov_reg_v(s, op->ot, op->n, v);
        }
        break;
    case X86_OP_MMX:
        break;
    case X86_OP_SSE:
        if (!op->has_ea && (s->prefix & PREFIX_VEX) && op->ot <= MO_128) {
            if (tcg_vexzero) {
                s->ymmh_pending |= 1u << op->n;
            } else {
                tcg_gen_gvec_dup_imm(MO_64,
                                     offsetof(CPUX86State,
                                              xmm_regs[op->n].ZMM_X(1)),
                                     16, 16, 0);
            }
        }
        break;
#ifndef CONFIG_USER_ONLY
    case X86_OP_CR:
        if (op->n == 8) {
            translator_io_start(&s->base);
        }
        gen_helper_write_crN(tcg_env, tcg_constant_i32(op->n), v);
        if (op->n == 8 && exit_irq_only(s)) {
            /*
             * The TPR changes no TB flags, and an interrupt it unmasks is
             * a pending request, taken right after this instruction.
             */
            gen_exit_if_irq_pending(s, true);
        } else {
            s->base.is_jmp = DISAS_EOB_NEXT;
        }
        break;
    case X86_OP_DR:
        /* CR4.DE tested in the helper.  */
        gen_helper_set_dr(tcg_env, tcg_constant_i32(op->n), v);
        s->base.is_jmp = DISAS_EOB_NEXT;
        break;
#endif
    default:
        g_assert_not_reached();
    }
    op->unit = X86_OP_SKIP;
}

static inline int vector_len(DisasContext *s, X86DecodedInsn *decode)
{
    if (decode->e.special == X86_SPECIAL_MMX &&
        !(s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ))) {
        return 8;
    }
    return s->vex_l ? 32 : 16;
}

static void prepare_update1_cc(X86DecodedInsn *decode, DisasContext *s, CCOp op)
{
    decode->cc_dst = s->T0;
    decode->cc_op = op;
}

static void prepare_update2_cc(X86DecodedInsn *decode, DisasContext *s, CCOp op)
{
    decode->cc_src = s->T1;
    decode->cc_dst = s->T0;
    decode->cc_op = op;
}

/*
 * INC/DEC keep CF.  After an unknown flags state, with tcg_lazy_incdec,
 * don't compute it: leave CC_SRC and CC_SRC2 alone, copy CC_DST to CC_DST2
 * and keep the earlier operation in CC_OP's upper bits, so that CF can
 * still be computed if something reads it.  After another lazy INC/DEC,
 * that earlier state is already in place.  The new state is committed
 * with the other flags, after the instruction's memory accesses.
 */
static void prepare_update_cc_incdec_lazy(X86DecodedInsn *decode,
                                          DisasContext *s, CCOp op)
{
    CCOp lazy = op >= CC_OP_DECB ? CC_OP_DECLB + (op - CC_OP_DECB)
                                 : CC_OP_INCLB + (op - CC_OP_INCB);
    TCGv_i32 cc_op = tcg_temp_new_i32();

    gen_flags_use(s);
    if (s->cc_op == CC_OP_DYNAMIC) {
        TCGv_i32 low = tcg_temp_new_i32();
        TCGv_i32 shifted = tcg_temp_new_i32();
        TCGv low_tl = tcg_temp_new();

        /* Whether CC_OP is already a lazy INC/DEC: low byte in range. */
        tcg_gen_andi_i32(low, cpu_cc_op, 0xff);
        tcg_gen_subi_i32(low, low, CC_OP_INCLB);
        tcg_gen_shli_i32(shifted, cpu_cc_op, 8);
        tcg_gen_andi_i32(cc_op, cpu_cc_op, ~0xff);
        tcg_gen_movcond_i32(TCG_COND_LTU, cc_op, low,
                            tcg_constant_i32(CC_OP_DECLQ - CC_OP_INCLB + 1),
                            cc_op, shifted);
        tcg_gen_extu_i32_tl(low_tl, low);
        decode->cc_dst2 = tcg_temp_new();
        tcg_gen_movcond_tl(TCG_COND_LTU, decode->cc_dst2, low_tl,
                           tcg_constant_tl(CC_OP_DECLQ - CC_OP_INCLB + 1),
                           cpu_cc_dst2, cpu_cc_dst);
        tcg_gen_ori_i32(cc_op, cc_op, lazy);
    } else if (s->cc_op == lazy) {
        /* The state the last INC/DEC left: CC_OP stays as it is. */
        cc_op = cpu_cc_op;
    } else {
        tcg_gen_andi_i32(cc_op, cpu_cc_op, ~0xff);
        tcg_gen_ori_i32(cc_op, cc_op, lazy);
    }

    decode->cc_dst = s->T0;
    decode->cc_src = cpu_cc_src;
    decode->cc_src2 = cpu_cc_src2;
    decode->cc_op = lazy;
    decode->cc_op_dynamic = cc_op;
}

static void prepare_update_cc_incdec(X86DecodedInsn *decode, DisasContext *s, CCOp op)
{
    if (tcg_lazy_incdec &&
        (s->cc_op == CC_OP_DYNAMIC || cc_op_lazy(s->cc_op))) {
        prepare_update_cc_incdec_lazy(decode, s, op);
        return;
    }
    gen_compute_eflags_c(s, s->T1);
    prepare_update2_cc(decode, s, op);
}

static void prepare_update3_cc(X86DecodedInsn *decode, DisasContext *s, CCOp op, TCGv reg)
{
    decode->cc_src2 = reg;
    decode->cc_src = s->T1;
    decode->cc_dst = s->T0;
    decode->cc_op = op;
}

/* Set up decode->cc_* to modify CF while keeping other flags unchanged.  */
static void prepare_update_cf(X86DecodedInsn *decode, DisasContext *s, TCGv cf)
{
    switch (s->cc_op) {
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        decode->cc_src2 = cpu_cc_src2;
        decode->cc_src = cpu_cc_src;
        decode->cc_op = CC_OP_ADCOX;
        break;

    case CC_OP_EFLAGS:
    case CC_OP_ADCX:
        decode->cc_src = cpu_cc_src;
        decode->cc_op = CC_OP_ADCX;
        break;

    default:
        decode->cc_src = tcg_temp_new();
        gen_mov_eflags(s, decode->cc_src);
        decode->cc_op = CC_OP_ADCX;
        break;
    }
    decode->cc_dst = cf;
}

static void gen_store_sse(DisasContext *s, X86DecodedInsn *decode, int src_ofs)
{
    MemOp ot = decode->op[0].ot;
    int vec_len = vector_len(s, decode);
    bool aligned = sse_needs_alignment(s, decode, ot);

    if (!decode->op[0].has_ea) {
        tcg_gen_gvec_mov(MO_64, decode->op[0].offset, src_ofs, vec_len, vec_len);
        return;
    }

    switch (ot) {
    case MO_64:
        gen_stq_env_A0(s, src_ofs);
        break;
    case MO_128:
        gen_sto_env_A0(s, src_ofs, aligned, sse_atomic_move(s, decode));
        break;
    case MO_256:
        gen_sty_env_A0(s, src_ofs, aligned);
        break;
    default:
        g_assert_not_reached();
    }
}

static void gen_helper_pavgusb(TCGv_ptr env, TCGv_ptr reg_a, TCGv_ptr reg_b)
{
    gen_helper_pavgb_mmx(env, reg_a, reg_a, reg_b);
}

#define FN_3DNOW_MOVE ((SSEFunc_0_epp) (uintptr_t) 1)
static const SSEFunc_0_epp fns_3dnow[] = {
    [0x0c] = gen_helper_pi2fw,
    [0x0d] = gen_helper_pi2fd,
    [0x1c] = gen_helper_pf2iw,
    [0x1d] = gen_helper_pf2id,
    [0x8a] = gen_helper_pfnacc,
    [0x8e] = gen_helper_pfpnacc,
    [0x90] = gen_helper_pfcmpge,
    [0x94] = gen_helper_pfmin,
    [0x96] = gen_helper_pfrcp,
    [0x97] = gen_helper_pfrsqrt,
    [0x9a] = gen_helper_pfsub,
    [0x9e] = gen_helper_pfadd,
    [0xa0] = gen_helper_pfcmpgt,
    [0xa4] = gen_helper_pfmax,
    [0xa6] = FN_3DNOW_MOVE, /* PFRCPIT1; no need to actually increase precision */
    [0xa7] = FN_3DNOW_MOVE, /* PFRSQIT1 */
    [0xb6] = FN_3DNOW_MOVE, /* PFRCPIT2 */
    [0xaa] = gen_helper_pfsubr,
    [0xae] = gen_helper_pfacc,
    [0xb0] = gen_helper_pfcmpeq,
    [0xb4] = gen_helper_pfmul,
    [0xb7] = gen_helper_pmulhrw_mmx,
    [0xbb] = gen_helper_pswapd,
    [0xbf] = gen_helper_pavgusb,
};

static void gen_3dnow(DisasContext *s, X86DecodedInsn *decode)
{
    uint8_t b = decode->immediate;
    SSEFunc_0_epp fn = b < ARRAY_SIZE(fns_3dnow) ? fns_3dnow[b] : NULL;

    if (!fn) {
        gen_illegal_opcode(s);
        return;
    }
    if (!gen_check_cr0_mmx(s)) {
        return;
    }

    gen_helper_enter_mmx(tcg_env);
    if (fn == FN_3DNOW_MOVE) {
        TCGv_i64 t = tcg_temp_new_i64();

        tcg_gen_ld_i64(t, tcg_env, decode->op[1].offset);
        tcg_gen_st_i64(t, tcg_env, decode->op[0].offset);
    } else {
        fn(tcg_env, OP_PTR0, OP_PTR1);
    }
}

/*
 * x-ssefp=native: packed SSE/AVX floating point as host vector operations.
 * While generated code runs, the host FP registers hold MXCSR's mode and
 * exception flags (tcg/host-fpenv.h), so the host instruction computes
 * x86's result and raises x86's flags.  Each function returns false, with
 * nothing emitted, when the instruction has to go to its helper.
 */
static bool fp_native(const TCGOpcode *list, unsigned vece)
{
    return tcg_ssefp_native &&
           tcg_can_emit_vecop_list(list, TCG_TYPE_V128, vece);
}

static bool fp_scalar(DisasContext *s)
{
    return s->prefix & (PREFIX_REPZ | PREFIX_REPNZ);
}

static bool gen_fp_native_2(DisasContext *s, X86DecodedInsn *decode,
                            const GVecGen2 *g)
{
    int vec_len = vector_len(s, decode);

    if (!fp_native(g->opt_opc, g->vece)) {
        return false;
    }
    tcg_gen_gvec_2(decode->op[0].offset, decode->op[2].offset,
                   vec_len, vec_len, g);
    return true;
}

static bool gen_fp_native_3(DisasContext *s, X86DecodedInsn *decode,
                            const GVecGen3 *g)
{
    int vec_len = vector_len(s, decode);

    if (!fp_native(g->opt_opc, g->vece)) {
        return false;
    }
    tcg_gen_gvec_3(decode->op[0].offset, decode->op[1].offset,
                   decode->op[2].offset, vec_len, vec_len, g);
    return true;
}

/*
 * Whether one host operation can be emitted at 128 bits.  The scalar forms
 * work on element 0 of 128-bit vectors, and the host operation leaves the
 * other elements as x86 wants them (FPCR.NEP); the conversions between
 * doubles and int32s change the element size, so they check each step.
 */
static bool fp_native_s(TCGOpcode opc, unsigned vece)
{
    return tcg_ssefp_native &&
           tcg_can_emit_vec_op(opc, TCG_TYPE_V128, vece) != 0;
}

/*
 * Operand n of a scalar operation: all 128 bits of a register, or a scalar
 * that the decoder loaded from memory, duplicated: the value the decoder
 * kept, or else a load no wider than the store it follows.
 */
static TCGv_vec fp_scalar_operand(X86DecodedInsn *decode, int n,
                                  unsigned vece)
{
    X86DecodedOp *op = &decode->op[n];
    TCGv_vec v = tcg_temp_new_vec(TCG_TYPE_V128);

    if (op->has_ea && op->scalar && op->ot == vece) {
        tcg_gen_mov_vec(v, op->scalar);
    } else if (op->has_ea) {
        tcg_gen_dup_mem_vec(vece, v, tcg_env, op->offset);
    } else {
        tcg_gen_ld_vec(v, tcg_env, ZMM_OFFSET(op->n) + xmm_offset(MO_128));
    }
    return v;
}

static void fp_scalar_store(X86DecodedInsn *decode, TCGv_vec v)
{
    tcg_gen_st_vec(v, tcg_env,
                   ZMM_OFFSET(decode->op[0].n) + xmm_offset(MO_128));
}

typedef void FPScalarFn3(unsigned, TCGv_vec, TCGv_vec, TCGv_vec);

/* Operand 0 = operand 1 with element 0 = fn(operand 1, operand 2). */
static bool gen_fp_native_s3(DisasContext *s, X86DecodedInsn *decode,
                             FPScalarFn3 *fn, TCGOpcode opc)
{
    unsigned vece = s->prefix & PREFIX_REPZ ? MO_32 : MO_64;
    TCGv_vec a, b, d;

    if (!fp_native_s(opc, vece)) {
        return false;
    }
    a = fp_scalar_operand(decode, 1, vece);
    b = fp_scalar_operand(decode, 2, vece);
    d = tcg_temp_new_vec(TCG_TYPE_V128);
    fn(vece, d, a, b);
    fp_scalar_store(decode, d);
    return true;
}

/* A pair of expanders for the ps and pd forms of one instruction. */
#define FP_NATIVE_GVEC(T, name, fn, ...)                                      \
    static const TCGOpcode name##_list[] = { __VA_ARGS__, 0 };                \
    static const T name[2] = {                                                \
        { .fniv = fn, .opt_opc = name##_list, .vece = MO_32 },                \
        { .fniv = fn, .opt_opc = name##_list, .vece = MO_64 },                \
    }

/*
 * 00 = v*ps Vps, Hps, Wpd
 * 66 = v*pd Vpd, Hpd, Wps
 * f3 = v*ss Vss, Hss, Wps
 * f2 = v*sd Vsd, Hsd, Wps
 */
static inline void gen_unary_fp_sse(DisasContext *s, X86DecodedInsn *decode,
                              SSEFunc_0_epp pd_xmm, SSEFunc_0_epp ps_xmm,
                              SSEFunc_0_epp pd_ymm, SSEFunc_0_epp ps_ymm,
                              SSEFunc_0_eppp sd, SSEFunc_0_eppp ss)
{
    if ((s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) != 0) {
        SSEFunc_0_eppp fn = s->prefix & PREFIX_REPZ ? ss : sd;
        if (!fn) {
            gen_illegal_opcode(s);
            return;
        }
        fn(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
    } else {
        SSEFunc_0_epp ps, pd, fn;
        ps = s->vex_l ? ps_ymm : ps_xmm;
        pd = s->vex_l ? pd_ymm : pd_xmm;
        fn = s->prefix & PREFIX_DATA ? pd : ps;
        if (!fn) {
            gen_illegal_opcode(s);
            return;
        }
        fn(tcg_env, OP_PTR0, OP_PTR2);
    }
}
#define UNARY_FP_SSE(uname, lname, vecop)                                     \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    FP_NATIVE_GVEC(GVecGen2, g, tcg_gen_##vecop##_vec,                        \
                   INDEX_op_##vecop##_vec);                                   \
                                                                              \
    if (fp_scalar(s)                                                          \
        ? gen_fp_native_s3(s, decode, tcg_gen_##vecop##s_vec,                 \
                           INDEX_op_##vecop##s_vec)                           \
        : gen_fp_native_2(s, decode, &g[!!(s->prefix & PREFIX_DATA)])) {      \
        return;                                                               \
    }                                                                         \
    gen_unary_fp_sse(s, decode,                                               \
                     gen_helper_##lname##pd_xmm,                              \
                     gen_helper_##lname##ps_xmm,                              \
                     gen_helper_##lname##pd_ymm,                              \
                     gen_helper_##lname##ps_ymm,                              \
                     gen_helper_##lname##sd,                                  \
                     gen_helper_##lname##ss);                                 \
}
UNARY_FP_SSE(VSQRT, sqrt, fsqrt)

/*
 * 00 = v*ps Vps, Hps, Wpd
 * 66 = v*pd Vpd, Hpd, Wps
 * f3 = v*ss Vss, Hss, Wps
 * f2 = v*sd Vsd, Hsd, Wps
 */
static inline void gen_fp_sse(DisasContext *s, X86DecodedInsn *decode,
                              SSEFunc_0_eppp pd_xmm, SSEFunc_0_eppp ps_xmm,
                              SSEFunc_0_eppp pd_ymm, SSEFunc_0_eppp ps_ymm,
                              SSEFunc_0_eppp sd, SSEFunc_0_eppp ss)
{
    SSEFunc_0_eppp ps, pd, fn;
    if ((s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) != 0) {
        fn = s->prefix & PREFIX_REPZ ? ss : sd;
    } else {
        ps = s->vex_l ? ps_ymm : ps_xmm;
        pd = s->vex_l ? pd_ymm : pd_xmm;
        fn = s->prefix & PREFIX_DATA ? pd : ps;
    }
    if (fn) {
        fn(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
    } else {
        gen_illegal_opcode(s);
    }
}

#define FP_SSE(uname, lname, vecop)                                           \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    FP_NATIVE_GVEC(GVecGen3, g, tcg_gen_##vecop##_vec,                        \
                   INDEX_op_##vecop##_vec);                                   \
                                                                              \
    if (fp_scalar(s)                                                          \
        ? gen_fp_native_s3(s, decode, tcg_gen_##vecop##s_vec,                 \
                           INDEX_op_##vecop##s_vec)                           \
        : gen_fp_native_3(s, decode, &g[!!(s->prefix & PREFIX_DATA)])) {      \
        return;                                                               \
    }                                                                         \
    gen_fp_sse(s, decode,                                                     \
               gen_helper_##lname##pd_xmm,                                    \
               gen_helper_##lname##ps_xmm,                                    \
               gen_helper_##lname##pd_ymm,                                    \
               gen_helper_##lname##ps_ymm,                                    \
               gen_helper_##lname##sd,                                        \
               gen_helper_##lname##ss);                                       \
}
FP_SSE(VADD, add, fadd)
FP_SSE(VMUL, mul, fmul)
FP_SSE(VSUB, sub, fsub)
FP_SSE(VMIN, min, fmin)
FP_SSE(VDIV, div, fdiv)
FP_SSE(VMAX, max, fmax)

/*
 * x86's a * b + c as the host's accumulating forms.  The host's negation
 * leaves a NaN alone, as x86's negated forms do.
 */
static void gen_fmadd_vec(unsigned vece, TCGv_vec d, TCGv_vec a,
                          TCGv_vec b, TCGv_vec c)
{
    tcg_gen_fmla_vec(vece, d, c, a, b);
}

static void gen_fmsub_vec(unsigned vece, TCGv_vec d, TCGv_vec a,
                          TCGv_vec b, TCGv_vec c)
{
    TCGv_vec t = tcg_temp_new_vec_matching(d);

    tcg_gen_fneg_vec(vece, t, c);
    tcg_gen_fmla_vec(vece, d, t, a, b);
}

static void gen_fnmadd_vec(unsigned vece, TCGv_vec d, TCGv_vec a,
                           TCGv_vec b, TCGv_vec c)
{
    tcg_gen_fmls_vec(vece, d, c, a, b);
}

static void gen_fnmsub_vec(unsigned vece, TCGv_vec d, TCGv_vec a,
                           TCGv_vec b, TCGv_vec c)
{
    TCGv_vec t = tcg_temp_new_vec_matching(d);

    tcg_gen_fneg_vec(vece, t, c);
    tcg_gen_fmls_vec(vece, d, t, a, b);
}

/* a, b and c are the numbers of the operands of a * b + c. */
static bool gen_fma_native(DisasContext *s, X86DecodedInsn *decode,
                           int a, int b, int c, int flags)
{
    FP_NATIVE_GVEC(GVecGen4, madd, gen_fmadd_vec, INDEX_op_fmla_vec);
    FP_NATIVE_GVEC(GVecGen4, msub, gen_fmsub_vec,
                   INDEX_op_fmla_vec, INDEX_op_fneg_vec);
    FP_NATIVE_GVEC(GVecGen4, nmadd, gen_fnmadd_vec, INDEX_op_fmls_vec);
    FP_NATIVE_GVEC(GVecGen4, nmsub, gen_fnmsub_vec,
                   INDEX_op_fmls_vec, INDEX_op_fneg_vec);
    const GVecGen4 *g;
    int vec_len = vector_len(s, decode);

    switch (flags) {
    case 0:
        g = madd;
        break;
    case float_muladd_negate_c:
        g = msub;
        break;
    case float_muladd_negate_product:
        g = nmadd;
        break;
    case float_muladd_negate_c | float_muladd_negate_product:
        g = nmsub;
        break;
    default:
        g_assert_not_reached();
    }
    g += s->vex_w;
    if (!fp_native(g->opt_opc, g->vece)) {
        return false;
    }
    tcg_gen_gvec_4(decode->op[0].offset, decode->op[a].offset,
                   decode->op[b].offset, decode->op[c].offset,
                   vec_len, vec_len, g);
    return true;
}

/*
 * The scalar forms.  The host keeps the other elements of the addend, x86
 * those of the destination (operand 0).
 */
static bool gen_fma_native_s(DisasContext *s, X86DecodedInsn *decode,
                             int a, int b, int c, int flags)
{
    unsigned vece = s->vex_w ? MO_64 : MO_32;
    void (*fn)(unsigned, TCGv_vec, TCGv_vec, TCGv_vec, TCGv_vec);
    TCGOpcode opc;
    TCGv_vec v[3], d;

    switch (flags) {
    case 0:
        fn = tcg_gen_fmadds_vec;
        opc = INDEX_op_fmadds_vec;
        break;
    case float_muladd_negate_c:
        fn = tcg_gen_fnmsubs_vec;
        opc = INDEX_op_fnmsubs_vec;
        break;
    case float_muladd_negate_product:
        fn = tcg_gen_fmsubs_vec;
        opc = INDEX_op_fmsubs_vec;
        break;
    case float_muladd_negate_c | float_muladd_negate_product:
        fn = tcg_gen_fnmadds_vec;
        opc = INDEX_op_fnmadds_vec;
        break;
    default:
        g_assert_not_reached();
    }
    if (!fp_native_s(opc, vece) || !fp_native_s(INDEX_op_movs_vec, vece)) {
        return false;
    }
    for (int i = 0; i < 3; i++) {
        v[i] = fp_scalar_operand(decode, i, vece);
    }
    d = tcg_temp_new_vec(TCG_TYPE_V128);
    fn(vece, d, v[c], v[a], v[b]);
    if (c != 0) {
        TCGv_vec t = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_movs_vec(vece, t, v[0], d);
        d = t;
    }
    fp_scalar_store(decode, d);
    return true;
}

/* a, b and c are the numbers of the operands of a * b + c. */
#define FMA_SSE_PACKED(uname, a, b, c, even, odd)                             \
static void gen_##uname##Px(DisasContext *s, X86DecodedInsn *decode)          \
{                                                                             \
    SSEFunc_0_eppppii xmm = s->vex_w ? gen_helper_fma4pd_xmm                  \
                                     : gen_helper_fma4ps_xmm;                 \
    SSEFunc_0_eppppii ymm = s->vex_w ? gen_helper_fma4pd_ymm                  \
                                     : gen_helper_fma4ps_ymm;                 \
    SSEFunc_0_eppppii fn = s->vex_l ? ymm : xmm;                              \
                                                                              \
    if ((even) == (odd) && gen_fma_native(s, decode, a, b, c, even)) {        \
        return;                                                               \
    }                                                                         \
    fn(tcg_env, OP_PTR0, op_ptr(decode, a), op_ptr(decode, b),                \
       op_ptr(decode, c),                                                     \
       tcg_constant_i32(even),                                                \
       tcg_constant_i32((even) ^ (odd)));                                     \
}

#define FMA_SSE(uname, a, b, c, flags)                                        \
FMA_SSE_PACKED(uname, a, b, c, flags, flags)                                  \
static void gen_##uname##Sx(DisasContext *s, X86DecodedInsn *decode)          \
{                                                                             \
    SSEFunc_0_eppppi fn = s->vex_w ? gen_helper_fma4sd : gen_helper_fma4ss;   \
                                                                              \
    if (gen_fma_native_s(s, decode, a, b, c, flags)) {                        \
        return;                                                               \
    }                                                                         \
    fn(tcg_env, OP_PTR0, op_ptr(decode, a), op_ptr(decode, b),                \
       op_ptr(decode, c),                                                     \
       tcg_constant_i32(flags));                                              \
}

FMA_SSE(VFMADD231,  1, 2, 0, 0)
FMA_SSE(VFMADD213,  1, 0, 2, 0)
FMA_SSE(VFMADD132,  0, 2, 1, 0)

FMA_SSE(VFNMADD231, 1, 2, 0, float_muladd_negate_product)
FMA_SSE(VFNMADD213, 1, 0, 2, float_muladd_negate_product)
FMA_SSE(VFNMADD132, 0, 2, 1, float_muladd_negate_product)

FMA_SSE(VFMSUB231,  1, 2, 0, float_muladd_negate_c)
FMA_SSE(VFMSUB213,  1, 0, 2, float_muladd_negate_c)
FMA_SSE(VFMSUB132,  0, 2, 1, float_muladd_negate_c)

FMA_SSE(VFNMSUB231, 1, 2, 0,
        float_muladd_negate_c | float_muladd_negate_product)
FMA_SSE(VFNMSUB213, 1, 0, 2,
        float_muladd_negate_c | float_muladd_negate_product)
FMA_SSE(VFNMSUB132, 0, 2, 1,
        float_muladd_negate_c | float_muladd_negate_product)

FMA_SSE_PACKED(VFMADDSUB231, 1, 2, 0, float_muladd_negate_c, 0)
FMA_SSE_PACKED(VFMADDSUB213, 1, 0, 2, float_muladd_negate_c, 0)
FMA_SSE_PACKED(VFMADDSUB132, 0, 2, 1, float_muladd_negate_c, 0)

FMA_SSE_PACKED(VFMSUBADD231, 1, 2, 0, 0, float_muladd_negate_c)
FMA_SSE_PACKED(VFMSUBADD213, 1, 0, 2, 0, float_muladd_negate_c)
FMA_SSE_PACKED(VFMSUBADD132, 0, 2, 1, 0, float_muladd_negate_c)

/*
 * With tcg_vperm, permutes by constants of 128-bit lanes: lane l of operand
 * 0 is perm_vec (pattern pat[l]) of lane l of operands src1 and src2,
 * which are the same for the one-source forms.  All lanes are read before
 * any is written, so operand 0 may also be a source.
 */
static bool gen_vperm(DisasContext *s, X86DecodedInsn *decode, unsigned vece,
                      int src1, int src2, const uint32_t *pat)
{
    int lanes = vector_len(s, decode) / 16;
    TCGv_vec r[2];

    /* The same register as both sources: one input, as the backend sees. */
    if (decode->op[src1].offset == decode->op[src2].offset) {
        src2 = src1;
    }
    if (!tcg_vperm || decode->op[0].unit != X86_OP_SSE
        || tcg_can_emit_vec_op(INDEX_op_perm_vec, TCG_TYPE_V128, vece) <= 0) {
        return false;
    }
    for (int l = 0; l < lanes; l++) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = a;

        tcg_gen_ld_vec(a, tcg_env, decode->op[src1].offset + 16 * l);
        if (src2 != src1) {
            b = tcg_temp_new_vec(TCG_TYPE_V128);
            tcg_gen_ld_vec(b, tcg_env, decode->op[src2].offset + 16 * l);
        }
        r[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_perm_vec(vece, r[l], a, b, pat[l]);
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

/* perm_vec patterns: element i from element x_i of the two inputs. */
#define PERM2(a, b)         ((a) | (b) << 4)
#define PERM4(a, b, c, d)   ((a) | (b) << 4 | (c) << 8 | (d) << 12)

/* The UNPCKL and UNPCKH interleaves of elements of size vece. */
static uint32_t perm_unpck(unsigned vece, bool high)
{
    unsigned n = 16 >> vece;
    uint32_t pat = 0;

    for (unsigned k = 0; k < n / 2; k++) {
        unsigned x = k + (high ? n / 2 : 0);

        pat |= x << (8 * k) | (n + x) << (8 * k + 4);
    }
    return pat;
}

/* Blend: element i from the second input where bit i of imm is set. */
static uint32_t perm_blend(unsigned vece, unsigned imm)
{
    unsigned n = 16 >> vece;
    uint32_t pat = 0;

    for (unsigned i = 0; i < n; i++) {
        pat |= (i + ((imm >> i) & 1 ? n : 0)) << (4 * i);
    }
    return pat;
}

static bool vperm_insert_ok(X86DecodedInsn *decode, unsigned vece)
{
    return tcg_vperm && vece >= MO_16
        && decode->op[0].unit == X86_OP_SSE
        && tcg_can_emit_vec_op(INDEX_op_perm_vec, TCG_TYPE_V128, vece) > 0;
}

/*
 * With tcg_vperm, element inserts (insertps, pinsr*, the movhps loads):
 * operand 0 is operand 1 with element dst replaced by element src of b,
 * then the elements in zmask zeroed, as insertps does.  Elements of size
 * vece.  One permute (two when an insert also zeroes other elements) in
 * host vector registers, instead of element stores into CPU state, which
 * a following 128-bit load of the register can't forward from.
 */
static void gen_vperm_insert(DisasContext *s, X86DecodedInsn *decode,
                             unsigned vece, TCGv_vec b, unsigned src,
                             unsigned dst, unsigned zmask)
{
    unsigned n = 16 >> vece;
    TCGv_vec zero = tcg_constant_vec(TCG_TYPE_V128, MO_64, 0);
    TCGv_vec a = NULL, r = tcg_temp_new_vec(TCG_TYPE_V128);
    uint32_t ins = 0, zap = 0;

    for (unsigned i = 0; i < n; i++) {
        ins |= (i == dst ? n + src : i) << (4 * i);
        zap |= ((zmask >> i) & 1 ? n + i : i) << (4 * i);
    }
    if (zmask & (1u << dst)) {
        /* The inserted element is zeroed too: only the zeroing remains. */
        b = NULL;
    } else if ((zmask | 1u << dst) == (1u << n) - 1) {
        /* Every other element is zeroed: insert into a zero vector. */
        a = zero;
        zmask = 0;
    }
    if (!a) {
        a = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset);
    }
    if (b) {
        tcg_gen_perm_vec(vece, r, a, b, ins);
        a = r;
    }
    if (zmask) {
        tcg_gen_perm_vec(vece, r, a, zero, zap);
    } else if (!b) {
        tcg_gen_mov_vec(r, a);
    }
    tcg_gen_st_vec(r, tcg_env, decode->op[0].offset);
}

static bool gen_vperm_unpck(DisasContext *s, X86DecodedInsn *decode,
                            unsigned vece, bool high)
{
    uint32_t pat[2];

    pat[0] = pat[1] = perm_unpck(vece, high);
    return gen_vperm(s, decode, vece, 1, 2, pat);
}

/*
 * With tcg_vint, an integer vector operation on each 128-bit lane: lane l
 * of operand 0 is fn(lane l of operands src1 and src2).  src2 < 0 passes
 * a zero vector.  All lanes are read before any is written, so operand 0
 * may also be a source.  The caller checks that the backend has the ops
 * fn uses.
 */
typedef void VIntLaneFn(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c);

static bool gen_vint_lanes(DisasContext *s, X86DecodedInsn *decode,
                           int src1, int src2, VIntLaneFn *fn, int64_t c)
{
    int lanes = vector_len(s, decode) / 16;
    TCGv_vec r[2], zero = NULL;

    if (!tcg_vint || decode->op[0].unit != X86_OP_SSE) {
        return false;
    }
    if (src2 < 0) {
        zero = tcg_constant_vec(TCG_TYPE_V128, MO_64, 0);
    }
    for (int l = 0; l < lanes; l++) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = zero;

        tcg_gen_ld_vec(a, tcg_env, decode->op[src1].offset + 16 * l);
        if (src2 >= 0 && decode->op[src2].offset == decode->op[src1].offset) {
            b = a;
        } else if (src2 >= 0) {
            b = tcg_temp_new_vec(TCG_TYPE_V128);
            tcg_gen_ld_vec(b, tcg_env, decode->op[src2].offset + 16 * l);
        }
        r[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        fn(r[l], a, b, c);
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

/* The backend can emit opc, directly or by its own expansion. */
static bool vint_can(TCGOpcode opc, unsigned vece)
{
    return tcg_vint && tcg_can_emit_vec_op(opc, TCG_TYPE_V128, vece) != 0;
}

/*
 * The backend emits opc itself: for the ops TCG has no generic expansion
 * of (tcg_gen_zip_vec and the like emit the op as it is).
 */
static bool vint_can_direct(TCGOpcode opc, unsigned vece)
{
    return tcg_vint && tcg_can_emit_vec_op(opc, TCG_TYPE_V128, vece) > 0;
}

static void vint_zip_b(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t high)
{
    tcg_gen_zip_vec(MO_8, r, a, b, high);
}

/* Bytes n to n + 15 of b:a, for 0 <= n < 32 (b's bytes come first). */
static void vint_align(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t n)
{
    if (n == 0) {
        tcg_gen_mov_vec(r, b);
    } else if (n < 16) {
        tcg_gen_ext_vec(r, b, a, n);
    } else if (n == 16) {
        tcg_gen_mov_vec(r, a);
    } else {
        tcg_gen_ext_vec(r, a, tcg_constant_vec(TCG_TYPE_V128, MO_64, 0),
                        n - 16);
    }
}

/* Byte shifts of a by n: left for n < 0, right for n > 0. */
static void vint_byteshift(TCGv_vec r, TCGv_vec a, TCGv_vec zero, int64_t n)
{
    if (n == 0) {
        tcg_gen_mov_vec(r, a);
    } else if (n <= -16 || n >= 16) {
        tcg_gen_mov_vec(r, zero);
    } else if (n < 0) {
        tcg_gen_ext_vec(r, zero, a, 16 + n);
    } else {
        tcg_gen_ext_vec(r, a, zero, n);
    }
}

#define PUNPCK_BYTES(uname, lname, high)                                      \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if ((s->prefix & PREFIX_DATA) &&                                          \
        vint_can_direct(INDEX_op_zip_vec, MO_8) &&                            \
        gen_vint_lanes(s, decode, 1, 2, vint_zip_b, high)) {                  \
        return;                                                               \
    }                                                                         \
    gen_binary_int_sse(s, decode,                                             \
                          gen_helper_##lname##_mmx,                           \
                          gen_helper_##lname##_xmm,                           \
                          gen_helper_##lname##_ymm);                          \
}

/* perm_vec pattern of the even (or odd) elements of a:b, for n = 16 >> vece. */
static uint32_t vint_uzp_pat(unsigned vece, bool odd)
{
    uint32_t pat = 0;

    for (int i = 0; i < 16 >> vece; i++) {
        pat |= (2 * i + odd) << (4 * i);
    }
    return pat;
}

static void vint_pmaddwd(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c)
{
    TCGv_vec lo = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec hi = tcg_temp_new_vec(TCG_TYPE_V128);

    tcg_gen_mulw_vec(MO_16, lo, a, b, true, false);
    tcg_gen_mulw_vec(MO_16, hi, a, b, true, true);
    tcg_gen_addp_vec(MO_32, r, lo, hi);
}

/* PMULUDQ/PMULDQ: the even dwords of a and b into qword products. */
static void vint_pmul_even(TCGv_vec r, TCGv_vec a, TCGv_vec b,
                           int64_t is_signed)
{
    TCGv_vec ea = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec eb = tcg_temp_new_vec(TCG_TYPE_V128);
    uint32_t pat = vint_uzp_pat(MO_32, false);

    tcg_gen_perm_vec(MO_32, ea, a, a, pat);
    tcg_gen_perm_vec(MO_32, eb, b, b, pat);
    tcg_gen_mulw_vec(MO_32, r, ea, eb, is_signed, false);
}

static void vint_phadd(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t vece)
{
    tcg_gen_addp_vec(vece, r, a, b);
}

/* Horizontal ops on the even and odd elements of a:b: c = kind | vece << 8. */
enum { VINT_PHSUB, VINT_PHADDS, VINT_PHSUBS };

static void vint_phop(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c)
{
    unsigned vece = c >> 8;
    TCGv_vec ev = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec od = tcg_temp_new_vec(TCG_TYPE_V128);

    tcg_gen_perm_vec(vece, ev, a, b, vint_uzp_pat(vece, false));
    tcg_gen_perm_vec(vece, od, a, b, vint_uzp_pat(vece, true));
    switch (c & 0xff) {
    case VINT_PHSUB:
        tcg_gen_sub_vec(vece, r, ev, od);
        break;
    case VINT_PHADDS:
        tcg_gen_ssadd_vec(vece, r, ev, od);
        break;
    case VINT_PHSUBS:
        tcg_gen_sssub_vec(vece, r, ev, od);
        break;
    default:
        g_assert_not_reached();
    }
}

/* PACKSS/PACKUS: c = TCGNarrow kind | the narrow vece << 8. */
static void vint_pack(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c)
{
    tcg_gen_narrow_vec(c >> 8, r, a, b, c & 0xff, 0, false);
}

/*
 * PMULHW/PMULHUW/PMULHRSW: the word products at full precision, then the
 * high halves (shift 16, truncate) or, for PMULHRSW, (p + 2^14) >> 15
 * truncated: c = signedness | shift << 1 | rounding << 6.
 */
static void vint_pmulh(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c)
{
    TCGv_vec lo = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec hi = tcg_temp_new_vec(TCG_TYPE_V128);
    bool is_signed = c & 1;

    tcg_gen_mulw_vec(MO_16, lo, a, b, is_signed, false);
    tcg_gen_mulw_vec(MO_16, hi, a, b, is_signed, true);
    tcg_gen_narrow_vec(MO_16, r, lo, hi, TCG_NARROW_TRUNC, (c >> 1) & 31,
                       c >> 6);
}

/* PSIGN: a negated where b < 0, zeroed where b = 0, else a. */
static void vint_psign(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t vece)
{
    TCGv_vec zero = tcg_constant_vec(TCG_TYPE_V128, vece, 0);
    TCGv_vec neg = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec lt = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec eq = tcg_temp_new_vec(TCG_TYPE_V128);

    tcg_gen_neg_vec(vece, neg, a);
    tcg_gen_cmp_vec(TCG_COND_LT, vece, lt, b, zero);
    tcg_gen_cmp_vec(TCG_COND_EQ, vece, eq, b, zero);
    tcg_gen_bitsel_vec(vece, r, lt, neg, a);
    tcg_gen_andc_vec(vece, r, r, eq);
}

static bool vint_psign_ok(unsigned vece)
{
    return vint_can(INDEX_op_neg_vec, vece) && vint_can(INDEX_op_cmp_vec, vece)
           && vint_can(INDEX_op_bitsel_vec, vece)
           && vint_can(INDEX_op_andc_vec, vece);
}

/*
 * VPSLLV/VPSRLV/VPSRAV: each element of a shifted by the unsigned count in
 * the same element of b.  TCG leaves shifts by the element size or more
 * undefined, so: logical shifts by the count's low bits, zeroed where the
 * count is too large; arithmetic shifts by min(count, size - 1).
 * c = vece | opcode << 8.
 */
static void vint_shiftv(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c)
{
    unsigned vece = c & 0xff, width = 8 << vece;
    TCGOpcode opc = c >> 8;
    TCGv_vec in = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec cnt = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec max = tcg_constant_vec(TCG_TYPE_V128, vece, width - 1);

    tcg_gen_cmp_vec(TCG_COND_LTU, vece, in, b,
                    tcg_constant_vec(TCG_TYPE_V128, vece, width));
    if (opc == INDEX_op_sarv_vec) {
        tcg_gen_bitsel_vec(vece, cnt, in, b, max);
        tcg_gen_sarv_vec(vece, r, a, cnt);
        return;
    }
    tcg_gen_and_vec(vece, cnt, b, max);
    if (opc == INDEX_op_shlv_vec) {
        tcg_gen_shlv_vec(vece, r, a, cnt);
    } else {
        tcg_gen_shrv_vec(vece, r, a, cnt);
    }
    tcg_gen_and_vec(vece, r, r, in);
}

static bool vint_shiftv_ok(TCGOpcode opc, unsigned vece)
{
    return vint_can(opc, vece) && vint_can(INDEX_op_cmp_vec, vece)
           && vint_can(INDEX_op_bitsel_vec, vece);
}

/*
 * With tcg_vint, PSLL/PSRL/PSRA by a register or memory count: every
 * element of op1 shifted by the unsigned 64-bit count in op2's low qword.
 * Counts of the element size or more give zeros for the logical shifts
 * and the sign for PSRA.
 */
static bool gen_vint_shift_xmm(DisasContext *s, X86DecodedInsn *decode,
                               unsigned vece, TCGOpcode opc)
{
    int lanes = vector_len(s, decode) / 16;
    unsigned width = 8 << vece;
    TCGv_i64 cnt, in;
    TCGv_vec cv, mask = NULL, r[2];

    if (!vint_can(opc, vece) || decode->op[0].unit != X86_OP_SSE) {
        return false;
    }
    cnt = tcg_temp_new_i64();
    tcg_gen_ld_i64(cnt, tcg_env, decode->op[2].offset);
    if (opc == INDEX_op_sarv_vec) {
        tcg_gen_umin_i64(cnt, cnt, tcg_constant_i64(width - 1));
    } else {
        in = tcg_temp_new_i64();
        tcg_gen_negsetcond_i64(TCG_COND_LTU, in, cnt,
                               tcg_constant_i64(width));
        mask = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_dup_i64_vec(MO_64, mask, in);
        tcg_gen_andi_i64(cnt, cnt, width - 1);
    }
    cv = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_dup_i64_vec(vece, cv, cnt);
    for (int l = 0; l < lanes; l++) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset + 16 * l);
        r[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        if (opc == INDEX_op_shlv_vec) {
            tcg_gen_shlv_vec(vece, r[l], a, cv);
        } else if (opc == INDEX_op_shrv_vec) {
            tcg_gen_shrv_vec(vece, r[l], a, cv);
        } else {
            tcg_gen_sarv_vec(vece, r[l], a, cv);
        }
        if (mask) {
            tcg_gen_and_vec(vece, r[l], r[l], mask);
        }
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

#define SHIFT_XMM(uname, lname, vece, opc)                                    \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if (gen_vint_shift_xmm(s, decode, vece, opc)) {                           \
        return;                                                               \
    }                                                                         \
    gen_binary_int_sse(s, decode,                                             \
                          gen_helper_##lname##_mmx,                           \
                          gen_helper_##lname##_xmm,                           \
                          gen_helper_##lname##_ymm);                          \
}

/* PSADBW: per qword, the sum of the 8 absolute byte differences. */
static void vint_psadbw(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c)
{
    TCGv_vec t = tcg_temp_new_vec(TCG_TYPE_V128);

    tcg_gen_abd_vec(MO_8, t, a, b, false);
    tcg_gen_addlp_vec(MO_8, t, t, false);
    tcg_gen_addlp_vec(MO_16, t, t, false);
    tcg_gen_addlp_vec(MO_32, r, t, false);
}

static void vint_pavg(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t vece)
{
    tcg_gen_avgr_vec(vece, r, a, b);
}

/*
 * PMADDUBSW: unsigned bytes of a times signed bytes of b (each product
 * fits a word), then adjacent products added with signed saturation.
 */
static void vint_pmaddubsw(TCGv_vec r, TCGv_vec a, TCGv_vec b, int64_t c)
{
    TCGv_vec p[2], ev, od;

    for (int h = 0; h < 2; h++) {
        TCGv_vec wa = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec wb = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_widen_vec(MO_8, wa, a, false, h);
        tcg_gen_widen_vec(MO_8, wb, b, true, h);
        p[h] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_mul_vec(MO_16, p[h], wa, wb);
    }
    ev = tcg_temp_new_vec(TCG_TYPE_V128);
    od = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_perm_vec(MO_16, ev, p[0], p[1], vint_uzp_pat(MO_16, false));
    tcg_gen_perm_vec(MO_16, od, p[0], p[1], vint_uzp_pat(MO_16, true));
    tcg_gen_ssadd_vec(MO_16, r, ev, od);
}

/* An SSE/AVX integer op with a tcg_vint lowering, else its helpers. */
#define VINT_BINARY(uname, lname, mmx, cond, fn, c)                           \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if ((cond) && gen_vint_lanes(s, decode, 1, 2, fn, c)) {                   \
        return;                                                               \
    }                                                                         \
    gen_binary_int_sse(s, decode, mmx,                                        \
                          gen_helper_##lname##_xmm,                           \
                          gen_helper_##lname##_ymm);                          \
}

#define FP_UNPACK_SSE(uname, lname, high)                                     \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if (!(s->prefix & (PREFIX_REPZ | PREFIX_REPNZ))                           \
        && gen_vperm_unpck(s, decode,                                         \
                           s->prefix & PREFIX_DATA ? MO_64 : MO_32, high)) {  \
        return;                                                               \
    }                                                                         \
    /* PS maps to the DQ integer instruction, PD maps to QDQ.  */             \
    gen_fp_sse(s, decode,                                                     \
               gen_helper_##lname##qdq_xmm,                                   \
               gen_helper_##lname##dq_xmm,                                    \
               gen_helper_##lname##qdq_ymm,                                   \
               gen_helper_##lname##dq_ymm,                                    \
               NULL, NULL);                                                   \
}
FP_UNPACK_SSE(VUNPCKLPx, punpckl, false)
FP_UNPACK_SSE(VUNPCKHPx, punpckh, true)

/*
 * 00 = v*ps Vps, Wpd
 * f3 = v*ss Vss, Wps
 */
static inline void gen_unary_fp32_sse(DisasContext *s, X86DecodedInsn *decode,
                                      SSEFunc_0_epp ps_xmm,
                                      SSEFunc_0_epp ps_ymm,
                                      SSEFunc_0_eppp ss)
{
    if ((s->prefix & (PREFIX_DATA | PREFIX_REPNZ)) != 0) {
        goto illegal_op;
    } else if (s->prefix & PREFIX_REPZ) {
        if (!ss) {
            goto illegal_op;
        }
        ss(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
    } else {
        SSEFunc_0_epp fn = s->vex_l ? ps_ymm : ps_xmm;
        if (!fn) {
            goto illegal_op;
        }
        fn(tcg_env, OP_PTR0, OP_PTR2);
    }
    return;

illegal_op:
    gen_illegal_opcode(s);
}
/*
 * With x-ssefp=native, RCPPS/RSQRTPS and RCPSS/RSQRTSS are the host's
 * estimates, which the backend refines where they are less precise than
 * x86's.
 */
#define UNARY_FP32_SSE(uname, lname, vecop)                                   \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    static const TCGOpcode vecop##_list[] = { INDEX_op_##vecop##_vec, 0 };    \
    static const GVecGen2 g = {                                               \
        .fniv = tcg_gen_##vecop##_vec,                                        \
        .opt_opc = vecop##_list,                                              \
        .vece = MO_32,                                                        \
    };                                                                        \
                                                                              \
    if (!(s->prefix & (PREFIX_DATA | PREFIX_REPNZ))                           \
        && (s->prefix & PREFIX_REPZ                                           \
            ? gen_fp_native_s3(s, decode, tcg_gen_##vecop##s_vec,             \
                               INDEX_op_##vecop##s_vec)                       \
            : gen_fp_native_2(s, decode, &g))) {                              \
        return;                                                               \
    }                                                                         \
    gen_unary_fp32_sse(s, decode,                                             \
                       gen_helper_##lname##ps_xmm,                            \
                       gen_helper_##lname##ps_ymm,                            \
                       gen_helper_##lname##ss);                               \
}
UNARY_FP32_SSE(VRSQRT, rsqrt, frsqrte)
UNARY_FP32_SSE(VRCP, rcp, frecpe)

/*
 * 66 = v*pd Vpd, Hpd, Wpd
 * f2 = v*ps Vps, Hps, Wps
 */
static inline void gen_horizontal_fp_sse(DisasContext *s, X86DecodedInsn *decode,
                                         SSEFunc_0_eppp pd_xmm, SSEFunc_0_eppp ps_xmm,
                                         SSEFunc_0_eppp pd_ymm, SSEFunc_0_eppp ps_ymm)
{
    SSEFunc_0_eppp ps, pd, fn;
    ps = s->vex_l ? ps_ymm : ps_xmm;
    pd = s->vex_l ? pd_ymm : pd_xmm;
    fn = s->prefix & PREFIX_DATA ? pd : ps;
    fn(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
}
#define HORIZONTAL_FP_SSE(uname, lname)                                            \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_horizontal_fp_sse(s, decode,                                               \
                          gen_helper_##lname##pd_xmm, gen_helper_##lname##ps_xmm,  \
                          gen_helper_##lname##pd_ymm, gen_helper_##lname##ps_ymm); \
}
HORIZONTAL_FP_SSE(VHADD, hadd)
HORIZONTAL_FP_SSE(VHSUB, hsub)
HORIZONTAL_FP_SSE(VADDSUB, addsub)

static inline void gen_ternary_sse(DisasContext *s, X86DecodedInsn *decode,
                                   int op3, SSEFunc_0_epppp xmm, SSEFunc_0_epppp ymm)
{
    SSEFunc_0_epppp fn = s->vex_l ? ymm : xmm;
    TCGv_ptr ptr3 = tcg_temp_new_ptr();

    /* The format of the fourth input is Lx */
    tcg_gen_addi_ptr(ptr3, tcg_env, ZMM_OFFSET(op3));
    fn(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, ptr3);
}
/*
 * With tcg_vint, BLENDVPS/BLENDVPD/PBLENDVB: op2's element where the sign
 * bit of the mask's (register maskreg) is set, else op1's.
 */
static bool gen_vint_blendv(DisasContext *s, X86DecodedInsn *decode,
                            unsigned vece, int maskreg)
{
    int lanes = vector_len(s, decode) / 16;
    TCGv_vec r[2];

    if (!vint_can(INDEX_op_sari_vec, vece)
        || !vint_can(INDEX_op_bitsel_vec, vece)
        || decode->op[0].unit != X86_OP_SSE) {
        return false;
    }
    for (int l = 0; l < lanes; l++) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec m = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset + 16 * l);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset + 16 * l);
        tcg_gen_ld_vec(m, tcg_env, ZMM_OFFSET(maskreg) + 16 * l);
        tcg_gen_sari_vec(vece, m, m, (8 << vece) - 1);
        r[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_bitsel_vec(vece, r[l], m, b, a);
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

#define BLENDV_SSE(uname, uvname, lname, vece)                                \
static void gen_##uvname(DisasContext *s, X86DecodedInsn *decode)             \
{                                                                             \
    int maskreg = extract32(decode->immediate, 4, CODE64(s) ? 4 : 3);         \
                                                                              \
    if (!gen_vint_blendv(s, decode, vece, maskreg)) {                         \
        gen_ternary_sse(s, decode, maskreg,                                   \
                        gen_helper_##lname##_xmm, gen_helper_##lname##_ymm);  \
    }                                                                         \
}                                                                             \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if (!gen_vint_blendv(s, decode, vece, 0)) {                               \
        gen_ternary_sse(s, decode, 0,                                         \
                        gen_helper_##lname##_xmm, gen_helper_##lname##_ymm);  \
    }                                                                         \
}
BLENDV_SSE(BLENDVPS, VBLENDVPS, blendvps, MO_32)
BLENDV_SSE(BLENDVPD, VBLENDVPD, blendvpd, MO_64)
BLENDV_SSE(PBLENDVB, VPBLENDVB, pblendvb, MO_8)

static inline void gen_binary_imm_sse(DisasContext *s, X86DecodedInsn *decode,
                                      SSEFunc_0_epppi xmm, SSEFunc_0_epppi ymm)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    if (!s->vex_l) {
        xmm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, imm);
    } else {
        ymm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, imm);
    }
}

#define BINARY_IMM_SSE(uname, lname)                                               \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_binary_imm_sse(s, decode,                                                  \
                       gen_helper_##lname##_xmm,                                   \
                       gen_helper_##lname##_ymm);                                  \
}

/*
 * Blends: VBLENDPS (and VPBLENDD) and VBLENDPD take one immediate bit per
 * element across both lanes, VPBLENDW the same 8 bits in each lane.
 */
#define BLEND_SSE(uname, lname, vece, per_lane)                               \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    unsigned n = 16 >> (vece), imm = decode->immediate & 0xff;                \
    uint32_t pat[2] = {                                                       \
        perm_blend(vece, imm), perm_blend(vece, (per_lane) ? imm : imm >> n), \
    };                                                                        \
                                                                              \
    if (gen_vperm(s, decode, vece, 1, 2, pat)) {                              \
        return;                                                               \
    }                                                                         \
    gen_binary_imm_sse(s, decode,                                             \
                       gen_helper_##lname##_xmm,                              \
                       gen_helper_##lname##_ymm);                             \
}
BLEND_SSE(VBLENDPD,   blendpd, MO_64, false)
BLEND_SSE(VBLENDPS,   blendps, MO_32, false)
BLEND_SSE(VPBLENDW,   pblendw, MO_16, true)
/*
 * DPPS and DPPD with x-ssefp=native, per 128-bit lane: the lanes the high
 * immediate bits leave out become +0.0 (a permute with a zero vector, so
 * they raise nothing), the products, then x86's order of additions,
 * (p0 + p1) + (p2 + p3), each step an fadd with a permuted copy (the
 * other lanes compute the same sums, so the same flags), and the sum to
 * the lanes the low bits select, +0.0 elsewhere.
 */
static bool gen_dp_native(DisasContext *s, X86DecodedInsn *decode,
                          unsigned vece)
{
    static const TCGOpcode list[] = {
        INDEX_op_fmul_vec, INDEX_op_fadd_vec, INDEX_op_perm_vec, 0
    };
    unsigned imm = decode->immediate & 0xff, n = 16 >> vece;
    int lanes = vector_len(s, decode) / 16;
    uint32_t in = 0, out = 0;
    TCGv_vec zero, r[2];

    if (!fp_native(list, vece)) {
        return false;
    }
    for (unsigned i = 0; i < n; i++) {
        in |= ((imm >> (4 + i)) & 1 ? i : n) << (4 * i);
        out |= ((imm >> i) & 1 ? 0 : n) << (4 * i);
    }
    zero = tcg_constant_vec(TCG_TYPE_V128, vece, 0);
    for (int l = 0; l < lanes; l++) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec t = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset + 16 * l);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset + 16 * l);
        tcg_gen_perm_vec(vece, a, a, zero, in);
        tcg_gen_perm_vec(vece, b, b, zero, in);
        tcg_gen_fmul_vec(vece, a, a, b);
        if (vece == MO_32) {
            tcg_gen_perm_vec(vece, t, a, a, PERM4(1, 0, 3, 2));
            tcg_gen_fadd_vec(vece, a, a, t);
            tcg_gen_perm_vec(vece, t, a, a, PERM4(2, 3, 0, 1));
        } else {
            tcg_gen_perm_vec(vece, t, a, a, PERM2(1, 0));
        }
        tcg_gen_fadd_vec(vece, a, a, t);
        r[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_perm_vec(vece, r[l], a, zero, out);
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

static void gen_VDPPS(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_dp_native(s, decode, MO_32)) {
        return;
    }
    gen_binary_imm_sse(s, decode, gen_helper_dpps_xmm, gen_helper_dpps_ymm);
}
#define gen_helper_dppd_ymm NULL

static void gen_VDPPD(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_dp_native(s, decode, MO_64)) {
        return;
    }
    gen_binary_imm_sse(s, decode, gen_helper_dppd_xmm, gen_helper_dppd_ymm);
}
BINARY_IMM_SSE(VMPSADBW,   mpsadbw)
BINARY_IMM_SSE(PCLMULQDQ_helper, pclmulqdq)


#define UNARY_INT_GVEC(uname, func, ...)                                           \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    int vec_len = vector_len(s, decode);                                          \
                                                                                   \
    func(__VA_ARGS__, decode->op[0].offset,                                        \
         decode->op[2].offset, vec_len, vec_len);                                  \
}
UNARY_INT_GVEC(PABSB,          tcg_gen_gvec_abs, MO_8)
UNARY_INT_GVEC(PABSW,          tcg_gen_gvec_abs, MO_16)
UNARY_INT_GVEC(PABSD,          tcg_gen_gvec_abs, MO_32)
UNARY_INT_GVEC(VBROADCASTx128, tcg_gen_gvec_dup_mem, MO_128)
/*
 * With tcg_vint, VPBROADCAST (and VBROADCASTSS/SD): from memory, a dup of
 * the scalar the operand load left in T1 (bytes to dwords; a qword is read
 * back from the operand's scratch slot); from a register, element 0 by a
 * constant permute (bytes: a table lookup with zero indices).  Then the
 * normal stores of operand 0's lanes.
 */
static bool gen_vint_broadcast(DisasContext *s, X86DecodedInsn *decode,
                               unsigned vece)
{
    int lanes = vector_len(s, decode) / 16;
    TCGv_vec v;

    if (!tcg_vint || decode->op[0].unit != X86_OP_SSE) {
        return false;
    }
    if (decode->op[2].has_ea) {
        v = tcg_temp_new_vec(TCG_TYPE_V128);
        if (vece == MO_64) {
            TCGv_i64 t = tcg_temp_new_i64();

            tcg_gen_ld_i64(t, tcg_env, decode->op[2].offset);
            tcg_gen_dup_i64_vec(MO_64, v, t);
        } else {
#ifdef TARGET_X86_64
            tcg_gen_dup_i64_vec(vece, v, s->T1);
#else
            tcg_gen_dup_i32_vec(vece, v, s->T1);
#endif
        }
    } else {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);

        if (vece == MO_8 ? !vint_can_direct(INDEX_op_tbl_vec, MO_8)
                         : !vint_can_direct(INDEX_op_perm_vec, vece)) {
            return false;
        }
        tcg_gen_ld_vec(a, tcg_env, decode->op[2].offset);
        v = tcg_temp_new_vec(TCG_TYPE_V128);
        if (vece == MO_8) {
            tcg_gen_tbl_vec(v, a, tcg_constant_vec(TCG_TYPE_V128, MO_8, 0));
        } else {
            tcg_gen_perm_vec(vece, v, a, a, 0);
        }
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(v, tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

#define VPBROADCAST(uname, vece)                                              \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    int vec_len = vector_len(s, decode);                                      \
                                                                              \
    if (!gen_vint_broadcast(s, decode, vece)) {                               \
        tcg_gen_gvec_dup_mem(vece, decode->op[0].offset,                      \
                             decode->op[2].offset, vec_len, vec_len);         \
    }                                                                         \
}
VPBROADCAST(VPBROADCASTB, MO_8)
VPBROADCAST(VPBROADCASTW, MO_16)
VPBROADCAST(VPBROADCASTD, MO_32)
VPBROADCAST(VPBROADCASTQ, MO_64)


#define BINARY_INT_GVEC(uname, func, ...)                                          \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    int vec_len = vector_len(s, decode);                                          \
                                                                                   \
    func(__VA_ARGS__,                                                              \
         decode->op[0].offset, decode->op[1].offset,                               \
         decode->op[2].offset, vec_len, vec_len);                                  \
}

BINARY_INT_GVEC(PADDB,   tcg_gen_gvec_add, MO_8)
BINARY_INT_GVEC(PADDW,   tcg_gen_gvec_add, MO_16)
BINARY_INT_GVEC(PADDD,   tcg_gen_gvec_add, MO_32)
BINARY_INT_GVEC(PADDQ,   tcg_gen_gvec_add, MO_64)
BINARY_INT_GVEC(PADDSB,  tcg_gen_gvec_ssadd, MO_8)
BINARY_INT_GVEC(PADDSW,  tcg_gen_gvec_ssadd, MO_16)
BINARY_INT_GVEC(PADDUSB, tcg_gen_gvec_usadd, MO_8)
BINARY_INT_GVEC(PADDUSW, tcg_gen_gvec_usadd, MO_16)
BINARY_INT_GVEC(PAND,    tcg_gen_gvec_and, MO_64)
BINARY_INT_GVEC(PCMPEQB, tcg_gen_gvec_cmp, TCG_COND_EQ, MO_8)
BINARY_INT_GVEC(PCMPEQD, tcg_gen_gvec_cmp, TCG_COND_EQ, MO_32)
BINARY_INT_GVEC(PCMPEQW, tcg_gen_gvec_cmp, TCG_COND_EQ, MO_16)
BINARY_INT_GVEC(PCMPEQQ, tcg_gen_gvec_cmp, TCG_COND_EQ, MO_64)
BINARY_INT_GVEC(PCMPGTB, tcg_gen_gvec_cmp, TCG_COND_GT, MO_8)
BINARY_INT_GVEC(PCMPGTW, tcg_gen_gvec_cmp, TCG_COND_GT, MO_16)
BINARY_INT_GVEC(PCMPGTD, tcg_gen_gvec_cmp, TCG_COND_GT, MO_32)
BINARY_INT_GVEC(PCMPGTQ, tcg_gen_gvec_cmp, TCG_COND_GT, MO_64)
BINARY_INT_GVEC(PMAXSB,  tcg_gen_gvec_smax, MO_8)
BINARY_INT_GVEC(PMAXSW,  tcg_gen_gvec_smax, MO_16)
BINARY_INT_GVEC(PMAXSD,  tcg_gen_gvec_smax, MO_32)
BINARY_INT_GVEC(PMAXUB,  tcg_gen_gvec_umax, MO_8)
BINARY_INT_GVEC(PMAXUW,  tcg_gen_gvec_umax, MO_16)
BINARY_INT_GVEC(PMAXUD,  tcg_gen_gvec_umax, MO_32)
BINARY_INT_GVEC(PMINSB,  tcg_gen_gvec_smin, MO_8)
BINARY_INT_GVEC(PMINSW,  tcg_gen_gvec_smin, MO_16)
BINARY_INT_GVEC(PMINSD,  tcg_gen_gvec_smin, MO_32)
BINARY_INT_GVEC(PMINUB,  tcg_gen_gvec_umin, MO_8)
BINARY_INT_GVEC(PMINUW,  tcg_gen_gvec_umin, MO_16)
BINARY_INT_GVEC(PMINUD,  tcg_gen_gvec_umin, MO_32)
BINARY_INT_GVEC(PMULLW,  tcg_gen_gvec_mul, MO_16)
BINARY_INT_GVEC(PMULLD,  tcg_gen_gvec_mul, MO_32)
BINARY_INT_GVEC(POR,     tcg_gen_gvec_or, MO_64)
BINARY_INT_GVEC(PSUBB,   tcg_gen_gvec_sub, MO_8)
BINARY_INT_GVEC(PSUBW,   tcg_gen_gvec_sub, MO_16)
BINARY_INT_GVEC(PSUBD,   tcg_gen_gvec_sub, MO_32)
BINARY_INT_GVEC(PSUBQ,   tcg_gen_gvec_sub, MO_64)
BINARY_INT_GVEC(PSUBSB,  tcg_gen_gvec_sssub, MO_8)
BINARY_INT_GVEC(PSUBSW,  tcg_gen_gvec_sssub, MO_16)
BINARY_INT_GVEC(PSUBUSB, tcg_gen_gvec_ussub, MO_8)
BINARY_INT_GVEC(PSUBUSW, tcg_gen_gvec_ussub, MO_16)
BINARY_INT_GVEC(PXOR,    tcg_gen_gvec_xor, MO_64)


/*
 * 00 = p*  Pq, Qq (if mmx not NULL; no VEX)
 * 66 = vp* Vx, Hx, Wx
 *
 * These are really the same encoding, because 1) V is the same as P when VEX.V
 * is not present 2) P and Q are the same as H and W apart from MM/XMM
 */
static inline void gen_binary_int_sse(DisasContext *s, X86DecodedInsn *decode,
                                      SSEFunc_0_eppp mmx, SSEFunc_0_eppp xmm, SSEFunc_0_eppp ymm)
{
    assert(!!mmx == !!(decode->e.special == X86_SPECIAL_MMX));

    if (mmx && (s->prefix & PREFIX_VEX) && !(s->prefix & PREFIX_DATA)) {
        /* VEX encoding is not applicable to MMX instructions.  */
        gen_illegal_opcode(s);
        return;
    }
    if (!(s->prefix & PREFIX_DATA)) {
        mmx(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
    } else if (!s->vex_l) {
        xmm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
    } else {
        ymm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
    }
}


#define BINARY_INT_MMX(uname, lname)                                               \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_binary_int_sse(s, decode,                                                  \
                          gen_helper_##lname##_mmx,                                \
                          gen_helper_##lname##_xmm,                                \
                          gen_helper_##lname##_ymm);                               \
}
/*
 * Integer unpacks: with tcg_vperm, the SSE forms of 16-bit elements or
 * wider.
 */
#define PUNPCK_INT_MMX(uname, lname, vece, high)                              \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if ((s->prefix & PREFIX_DATA)                                             \
        && gen_vperm_unpck(s, decode, vece, high)) {                          \
        return;                                                               \
    }                                                                         \
    gen_binary_int_sse(s, decode,                                             \
                          gen_helper_##lname##_mmx,                           \
                          gen_helper_##lname##_xmm,                           \
                          gen_helper_##lname##_ymm);                          \
}
PUNPCK_BYTES(PUNPCKLBW,  punpcklbw, false)
PUNPCK_INT_MMX(PUNPCKLWD,  punpcklwd, MO_16, false)
PUNPCK_INT_MMX(PUNPCKLDQ,  punpckldq, MO_32, false)
VINT_BINARY(PACKSSWB, packsswb, gen_helper_packsswb_mmx,
            vint_can_direct(INDEX_op_narrow_vec, MO_8),
            vint_pack, TCG_NARROW_SAT_S | MO_8 << 8)
VINT_BINARY(PACKUSWB, packuswb, gen_helper_packuswb_mmx,
            vint_can_direct(INDEX_op_narrow_vec, MO_8),
            vint_pack, TCG_NARROW_SAT_SU | MO_8 << 8)
PUNPCK_BYTES(PUNPCKHBW,  punpckhbw, true)
PUNPCK_INT_MMX(PUNPCKHWD,  punpckhwd, MO_16, true)
PUNPCK_INT_MMX(PUNPCKHDQ,  punpckhdq, MO_32, true)
VINT_BINARY(PACKSSDW, packssdw, gen_helper_packssdw_mmx,
            vint_can_direct(INDEX_op_narrow_vec, MO_16),
            vint_pack, TCG_NARROW_SAT_S | MO_16 << 8)

VINT_BINARY(PAVGB, pavgb, gen_helper_pavgb_mmx,
            vint_can_direct(INDEX_op_avgr_vec, MO_8), vint_pavg, MO_8)
VINT_BINARY(PAVGW, pavgw, gen_helper_pavgw_mmx,
            vint_can_direct(INDEX_op_avgr_vec, MO_16), vint_pavg, MO_16)
VINT_BINARY(PMADDWD, pmaddwd, gen_helper_pmaddwd_mmx,
            vint_can_direct(INDEX_op_mulw_vec, MO_16)
            && vint_can_direct(INDEX_op_addp_vec, MO_32),
            vint_pmaddwd, 0)
/*
 * AVX-VNNI with tcg_vint: VPDPBUSD as a mixed-sign byte dot product into
 * the destination, VPDPBUSDS as one into zero added with saturation (four
 * byte products can't overflow), VPDPWSSD as PMADDWD added to it.
 * VPDPWSSDS keeps the helper: its two products may sum to 2^31.
 */
enum { VNNI_BUSD, VNNI_BUSDS, VNNI_WSSD };

static bool gen_vnni_host(DisasContext *s, X86DecodedInsn *decode, int kind)
{
    int lanes = vector_len(s, decode) / 16;
    TCGv_vec r[2];

    switch (kind) {
    case VNNI_BUSDS:
        if (!vint_can(INDEX_op_ssadd_vec, MO_32)) {
            return false;
        }
        /* fall through */
    case VNNI_BUSD:
        if (!vint_can_direct(INDEX_op_usdot4_vec, MO_32)) {
            return false;
        }
        break;
    case VNNI_WSSD:
        if (!vint_can_direct(INDEX_op_mulw_vec, MO_16) ||
            !vint_can_direct(INDEX_op_addp_vec, MO_32)) {
            return false;
        }
        break;
    }
    for (int l = 0; l < lanes; l++) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec t = tcg_temp_new_vec(TCG_TYPE_V128);

        r[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_ld_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset + 16 * l);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset + 16 * l);
        switch (kind) {
        case VNNI_BUSD:
            tcg_gen_usdot4_vec(r[l], r[l], a, b);
            break;
        case VNNI_BUSDS:
            tcg_gen_usdot4_vec(t, tcg_constant_vec(TCG_TYPE_V128, MO_32, 0),
                               a, b);
            tcg_gen_ssadd_vec(MO_32, r[l], r[l], t);
            break;
        case VNNI_WSSD:
            vint_pmaddwd(t, a, b, 0);
            tcg_gen_add_vec(MO_32, r[l], r[l], t);
            break;
        }
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

#define VNNI_SSE(uname, lname, kind)                                          \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if ((kind) >= 0 && gen_vnni_host(s, decode, kind)) {                      \
        return;                                                               \
    }                                                                         \
    if (!s->vex_l) {                                                          \
        gen_helper_##lname##_xmm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);         \
    } else {                                                                  \
        gen_helper_##lname##_ymm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);         \
    }                                                                         \
}
VNNI_SSE(VPDPBUSD, vpdpbusd, VNNI_BUSD)
VNNI_SSE(VPDPBUSDS, vpdpbusds, VNNI_BUSDS)
VNNI_SSE(VPDPWSSD, vpdpwssd, VNNI_WSSD)
VNNI_SSE(VPDPWSSDS, vpdpwssds, -1)

VINT_BINARY(PMULHUW, pmulhuw, gen_helper_pmulhuw_mmx,
            vint_can_direct(INDEX_op_mulw_vec, MO_16)
            && vint_can_direct(INDEX_op_narrow_vec, MO_16),
            vint_pmulh, false | 16 << 1)
VINT_BINARY(PMULHW, pmulhw, gen_helper_pmulhw_mmx,
            vint_can_direct(INDEX_op_mulw_vec, MO_16)
            && vint_can_direct(INDEX_op_narrow_vec, MO_16),
            vint_pmulh, true | 16 << 1)
VINT_BINARY(PMULUDQ, pmuludq, gen_helper_pmuludq_mmx,
            vint_can_direct(INDEX_op_mulw_vec, MO_32)
            && vint_can_direct(INDEX_op_perm_vec, MO_32),
            vint_pmul_even, false)
VINT_BINARY(PSADBW, psadbw, gen_helper_psadbw_mmx,
            vint_can_direct(INDEX_op_abd_vec, MO_8)
            && vint_can_direct(INDEX_op_addlp_vec, MO_8)
            && vint_can_direct(INDEX_op_addlp_vec, MO_16)
            && vint_can_direct(INDEX_op_addlp_vec, MO_32),
            vint_psadbw, 0)

SHIFT_XMM(PSLLW_r, psllw, MO_16, INDEX_op_shlv_vec)
SHIFT_XMM(PSLLD_r, pslld, MO_32, INDEX_op_shlv_vec)
SHIFT_XMM(PSLLQ_r, psllq, MO_64, INDEX_op_shlv_vec)
SHIFT_XMM(PSRLW_r, psrlw, MO_16, INDEX_op_shrv_vec)
SHIFT_XMM(PSRLD_r, psrld, MO_32, INDEX_op_shrv_vec)
SHIFT_XMM(PSRLQ_r, psrlq, MO_64, INDEX_op_shrv_vec)
SHIFT_XMM(PSRAW_r, psraw, MO_16, INDEX_op_sarv_vec)
SHIFT_XMM(PSRAD_r, psrad, MO_32, INDEX_op_sarv_vec)

VINT_BINARY(PHADDW, phaddw, gen_helper_phaddw_mmx,
            vint_can_direct(INDEX_op_addp_vec, MO_16), vint_phadd, MO_16)
VINT_BINARY(PHADDD, phaddd, gen_helper_phaddd_mmx,
            vint_can_direct(INDEX_op_addp_vec, MO_32), vint_phadd, MO_32)
VINT_BINARY(PHADDSW, phaddsw, gen_helper_phaddsw_mmx,
            vint_can_direct(INDEX_op_perm_vec, MO_16)
            && vint_can(INDEX_op_ssadd_vec, MO_16),
            vint_phop, VINT_PHADDS | MO_16 << 8)
VINT_BINARY(PHSUBW, phsubw, gen_helper_phsubw_mmx,
            vint_can_direct(INDEX_op_perm_vec, MO_16),
            vint_phop, VINT_PHSUB | MO_16 << 8)
VINT_BINARY(PHSUBD, phsubd, gen_helper_phsubd_mmx,
            vint_can_direct(INDEX_op_perm_vec, MO_32),
            vint_phop, VINT_PHSUB | MO_32 << 8)
VINT_BINARY(PHSUBSW, phsubsw, gen_helper_phsubsw_mmx,
            vint_can_direct(INDEX_op_perm_vec, MO_16)
            && vint_can(INDEX_op_sssub_vec, MO_16),
            vint_phop, VINT_PHSUBS | MO_16 << 8)
VINT_BINARY(PMADDUBSW, pmaddubsw, gen_helper_pmaddubsw_mmx,
            vint_can_direct(INDEX_op_widen_vec, MO_8)
            && vint_can_direct(INDEX_op_perm_vec, MO_16)
            && vint_can(INDEX_op_ssadd_vec, MO_16),
            vint_pmaddubsw, 0)
/*
 * tcg_vpermvar: pshufb as table lookups, one per 128-bit lane.  A byte
 * whose index has bit 7 set is zero; tbl_vec gives zero for any index of
 * 16 or more, so the index keeps only bits 7 and 3:0.  Both operands are
 * read before operand 0 is written.
 */
static bool gen_pshufb_tbl(DisasContext *s, X86DecodedInsn *decode)
{
    int lanes = s->vex_l ? 2 : 1;
    TCGv_vec tbl[2], idx[2], mask;

    if (!tcg_vpermvar || !(s->prefix & PREFIX_DATA)
        || decode->op[0].unit != X86_OP_SSE
        || tcg_can_emit_vec_op(INDEX_op_tbl_vec, TCG_TYPE_V128, MO_8) <= 0) {
        return false;
    }
    mask = tcg_constant_vec(TCG_TYPE_V128, MO_8, 0x8f);
    for (int l = 0; l < lanes; l++) {
        tbl[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        idx[l] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_ld_vec(tbl[l], tcg_env, decode->op[1].offset + 16 * l);
        tcg_gen_ld_vec(idx[l], tcg_env, decode->op[2].offset + 16 * l);
        tcg_gen_and_vec(MO_8, idx[l], idx[l], mask);
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_tbl_vec(tbl[l], tbl[l], idx[l]);
        tcg_gen_st_vec(tbl[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

static void gen_PSHUFB(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_pshufb_tbl(s, decode)) {
        return;
    }
    gen_binary_int_sse(s, decode,
                       gen_helper_pshufb_mmx,
                       gen_helper_pshufb_xmm,
                       gen_helper_pshufb_ymm);
}
VINT_BINARY(PSIGNB, psignb, gen_helper_psignb_mmx, vint_psign_ok(MO_8),
            vint_psign, MO_8)
VINT_BINARY(PSIGNW, psignw, gen_helper_psignw_mmx, vint_psign_ok(MO_16),
            vint_psign, MO_16)
VINT_BINARY(PSIGND, psignd, gen_helper_psignd_mmx, vint_psign_ok(MO_32),
            vint_psign, MO_32)
VINT_BINARY(PMULHRSW, pmulhrsw, gen_helper_pmulhrsw_mmx,
            vint_can_direct(INDEX_op_mulw_vec, MO_16)
            && vint_can_direct(INDEX_op_narrow_vec, MO_16),
            vint_pmulh, true | 15 << 1 | 1 << 6)

/* Instructions with no MMX equivalent.  */
#define BINARY_INT_SSE(uname, lname)                                               \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_binary_int_sse(s, decode,                                                  \
                          NULL,                                                    \
                          gen_helper_##lname##_xmm,                                \
                          gen_helper_##lname##_ymm);                               \
}

/* Instructions with no MMX equivalent.  */
#define PUNPCK_INT_SSE(uname, lname, vece, high)                              \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if (gen_vperm_unpck(s, decode, vece, high)) {                             \
        return;                                                               \
    }                                                                         \
    gen_binary_int_sse(s, decode,                                             \
                          NULL,                                               \
                          gen_helper_##lname##_xmm,                           \
                          gen_helper_##lname##_ymm);                          \
}
PUNPCK_INT_SSE(PUNPCKLQDQ, punpcklqdq, MO_64, false)
PUNPCK_INT_SSE(PUNPCKHQDQ, punpckhqdq, MO_64, true)
VINT_BINARY(VPACKUSDW, packusdw, NULL,
            vint_can_direct(INDEX_op_narrow_vec, MO_16),
            vint_pack, TCG_NARROW_SAT_SU | MO_16 << 8)
BINARY_INT_SSE(VPERMILPS,  vpermilps)
BINARY_INT_SSE(VPERMILPD,  vpermilpd)

VINT_BINARY(PMULDQ, pmuldq, NULL,
            vint_can_direct(INDEX_op_mulw_vec, MO_32)
            && vint_can_direct(INDEX_op_perm_vec, MO_32),
            vint_pmul_even, true)

BINARY_INT_SSE(VAESDEC_helper, aesdec)
BINARY_INT_SSE(VAESDECLAST_helper, aesdeclast)
BINARY_INT_SSE(VAESENC_helper, aesenc)
BINARY_INT_SSE(VAESENCLAST_helper, aesenclast)

static bool crypto_can(TCGOpcode opc, unsigned vece)
{
    return tcg_crypto && tcg_can_emit_vec_op(opc, TCG_TYPE_V128, vece) > 0;
}

/*
 * x-crypto: an AES round with TCG's AES ops, per 128-bit lane.  x86 keeps
 * the state in the AES standard's byte order, as they do: AESENC is
 * aesmc(aese(state, 0)) ^ key, AESDEC aesimc(aesd(state, 0)) ^ key, and
 * the last rounds leave out the (inverse) MixColumns.
 */
static bool gen_aes_round(DisasContext *s, X86DecodedInsn *decode,
                          bool dec, bool mix)
{
    TCGOpcode sb = dec ? INDEX_op_aesd_vec : INDEX_op_aese_vec;
    TCGOpcode mc = dec ? INDEX_op_aesimc_vec : INDEX_op_aesmc_vec;
    TCGv_vec zero;

    if (!crypto_can(sb, MO_8) || (mix && !crypto_can(mc, MO_8))) {
        return false;
    }
    zero = tcg_constant_vec(TCG_TYPE_V128, MO_8, 0);
    for (int lane = 0; lane <= s->vex_l; lane++) {
        TCGv_vec st = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec key = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(st, tcg_env, decode->op[1].offset + lane * 16);
        tcg_gen_ld_vec(key, tcg_env, decode->op[2].offset + lane * 16);
        if (dec) {
            tcg_gen_aesd_vec(st, st, zero);
            if (mix) {
                tcg_gen_aesimc_vec(st, st);
            }
        } else {
            tcg_gen_aese_vec(st, st, zero);
            if (mix) {
                tcg_gen_aesmc_vec(st, st);
            }
        }
        tcg_gen_xor_vec(MO_8, st, st, key);
        tcg_gen_st_vec(st, tcg_env, decode->op[0].offset + lane * 16);
    }
    return true;
}

static void gen_VAESDEC(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_aes_round(s, decode, true, true)) {
        gen_VAESDEC_helper(s, decode);
    }
}

static void gen_VAESDECLAST(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_aes_round(s, decode, true, false)) {
        gen_VAESDECLAST_helper(s, decode);
    }
}

static void gen_VAESENC(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_aes_round(s, decode, false, true)) {
        gen_VAESENC_helper(s, decode);
    }
}

static void gen_VAESENCLAST(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_aes_round(s, decode, false, false)) {
        gen_VAESENCLAST_helper(s, decode);
    }
}

/*
 * x-crypto: PCLMULQDQ per 128-bit lane with TCG's carry-less multiply,
 * imm[0] choosing the first source's quadword and imm[4] the second's.
 */
static void gen_PCLMULQDQ(DisasContext *s, X86DecodedInsn *decode)
{
    unsigned sel = (decode->immediate & 1) | ((decode->immediate >> 3) & 2);

    if (!crypto_can(INDEX_op_clmul64_vec, MO_64)) {
        gen_PCLMULQDQ_helper(s, decode);
        return;
    }
    for (int lane = 0; lane <= s->vex_l; lane++) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset + lane * 16);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset + lane * 16);
        tcg_gen_clmul64_vec(a, a, b, sel);
        tcg_gen_st_vec(a, tcg_env, decode->op[0].offset + lane * 16);
    }
}

/* The OR of the two 64-bit halves of @v, as an integer. */
static TCGv_i64 vint_or_halves(TCGv_vec v)
{
    TCGv_i64 lo = tcg_temp_new_i64(), hi = tcg_temp_new_i64();

    tcg_gen_extract_vec_i64(MO_64, lo, v, 0);
    tcg_gen_extract_vec_i64(MO_64, hi, v, 1);
    tcg_gen_or_i64(lo, lo, hi);
    return lo;
}

/*
 * With tcg_vint, PTEST/VPTEST and VTESTPS/VTESTPD: ZF if op2 & op1 is zero,
 * CF if op2 & ~op1 is zero (for VTESTP*, in the sign bits of elements of
 * sign_vece only; sign_vece < 0 for all bits); the other flags clear.
 */
static bool gen_vint_ptest(DisasContext *s, X86DecodedInsn *decode,
                           int sign_vece)
{
    int lanes = vector_len(s, decode) / 16;
    TCGv_vec z = NULL, c = NULL;
    TCGv_i64 zx, cx;
    TCGv t;

    if (!tcg_vint || !vint_can_direct(INDEX_op_extract_vec, MO_64)
        || !vint_can(INDEX_op_andc_vec, MO_64)) {
        return false;
    }
    for (int l = 0; l < lanes; l++) {
        TCGv_vec d = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec v = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec zl = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec cl = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(d, tcg_env, decode->op[1].offset + 16 * l);
        tcg_gen_ld_vec(v, tcg_env, decode->op[2].offset + 16 * l);
        tcg_gen_and_vec(MO_64, zl, v, d);
        tcg_gen_andc_vec(MO_64, cl, v, d);
        if (sign_vece >= 0) {
            TCGv_vec m = tcg_constant_vec(TCG_TYPE_V128, sign_vece,
                                          1ull << ((8 << sign_vece) - 1));

            tcg_gen_and_vec(MO_64, zl, zl, m);
            tcg_gen_and_vec(MO_64, cl, cl, m);
        }
        if (l) {
            tcg_gen_or_vec(MO_64, z, z, zl);
            tcg_gen_or_vec(MO_64, c, c, cl);
        } else {
            z = zl;
            c = cl;
        }
    }
    zx = vint_or_halves(z);
    cx = vint_or_halves(c);
    tcg_gen_setcondi_i64(TCG_COND_EQ, zx, zx, 0);
    tcg_gen_setcondi_i64(TCG_COND_EQ, cx, cx, 0);
    tcg_gen_shli_i64(zx, zx, ctz32(CC_Z));
    tcg_gen_or_i64(zx, zx, cx);
    t = tcg_temp_new();
#ifdef TARGET_X86_64
    tcg_gen_mov_i64(t, zx);
#else
    tcg_gen_extrl_i64_i32(t, zx);
#endif
    decode->cc_src = t;
    decode->cc_op = CC_OP_EFLAGS;
    return true;
}

#define UNARY_CMP_SSE(uname, lname, sign_vece)                                     \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    if (gen_vint_ptest(s, decode, sign_vece)) {                                    \
        return;                                                                    \
    }                                                                              \
    if (!s->vex_l) {                                                               \
        gen_helper_##lname##_xmm(tcg_env, OP_PTR1, OP_PTR2);                       \
    } else {                                                                       \
        gen_helper_##lname##_ymm(tcg_env, OP_PTR1, OP_PTR2);                       \
    }                                                                              \
    assume_cc_op(s, CC_OP_EFLAGS);                                                  \
}
UNARY_CMP_SSE(VPTEST,     ptest, -1)
UNARY_CMP_SSE(VTESTPS,    vtestps, MO_32)
UNARY_CMP_SSE(VTESTPD,    vtestpd, MO_64)

static inline void gen_unary_int_sse(DisasContext *s, X86DecodedInsn *decode,
                                     SSEFunc_0_epp xmm, SSEFunc_0_epp ymm)
{
    if (!s->vex_l) {
        xmm(tcg_env, OP_PTR0, OP_PTR2);
    } else {
        ymm(tcg_env, OP_PTR0, OP_PTR2);
    }
}

#define UNARY_INT_SSE(uname, lname)                                                \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_unary_int_sse(s, decode,                                                   \
                      gen_helper_##lname##_xmm,                                    \
                      gen_helper_##lname##_ymm);                                   \
}

/*
 * With tcg_vint, PMOVSX/PMOVZX: the elements of op2 (vece svece) extended
 * to dvece.  Lane l of operand 0 holds op2's elements l * m to l * m + m - 1
 * (m per lane); each widen_vec step takes the half of the vector that
 * holds them.
 */
static bool gen_vint_movx(DisasContext *s, X86DecodedInsn *decode,
                          unsigned svece, unsigned dvece, bool is_signed)
{
    int lanes = vector_len(s, decode) / 16;
    unsigned m = 16 >> dvece;
    TCGv_vec src, r[2];

    for (unsigned e = svece; e < dvece; e++) {
        if (!vint_can_direct(INDEX_op_widen_vec, e)) {
            return false;
        }
    }
    if (decode->op[0].unit != X86_OP_SSE) {
        return false;
    }
    src = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(src, tcg_env, decode->op[2].offset);
    /*
     * The high lane first: when operand 0 is the source register, the low
     * lane's result can then take the source's host register, where it
     * dies, instead of the one the high lane's result wants.
     */
    for (int l = lanes - 1; l >= 0; l--) {
        unsigned idx = l * m;
        TCGv_vec v = src;

        for (unsigned e = svece; e < dvece; e++) {
            unsigned half = (16 >> e) / 2;
            bool high = idx >= half;
            TCGv_vec w = tcg_temp_new_vec(TCG_TYPE_V128);

            if (high) {
                idx -= half;
            }
            tcg_gen_widen_vec(e, w, v, is_signed, high);
            v = w;
        }
        r[l] = v;
    }
    for (int l = 0; l < lanes; l++) {
        tcg_gen_st_vec(r[l], tcg_env, decode->op[0].offset + 16 * l);
    }
    return true;
}

#define PMOVX_SSE(uname, lname, svece, dvece, is_signed)                      \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if (gen_vint_movx(s, decode, svece, dvece, is_signed)) {                  \
        return;                                                               \
    }                                                                         \
    gen_unary_int_sse(s, decode,                                              \
                      gen_helper_##lname##_xmm,                               \
                      gen_helper_##lname##_ymm);                              \
}

PMOVX_SSE(VPMOVSXBW,    pmovsxbw, MO_8,  MO_16, true)
PMOVX_SSE(VPMOVSXBD,    pmovsxbd, MO_8,  MO_32, true)
PMOVX_SSE(VPMOVSXBQ,    pmovsxbq, MO_8,  MO_64, true)
PMOVX_SSE(VPMOVSXWD,    pmovsxwd, MO_16, MO_32, true)
PMOVX_SSE(VPMOVSXWQ,    pmovsxwq, MO_16, MO_64, true)
PMOVX_SSE(VPMOVSXDQ,    pmovsxdq, MO_32, MO_64, true)

PMOVX_SSE(VPMOVZXBW,    pmovzxbw, MO_8,  MO_16, false)
PMOVX_SSE(VPMOVZXBD,    pmovzxbd, MO_8,  MO_32, false)
PMOVX_SSE(VPMOVZXBQ,    pmovzxbq, MO_8,  MO_64, false)
PMOVX_SSE(VPMOVZXWD,    pmovzxwd, MO_16, MO_32, false)
PMOVX_SSE(VPMOVZXWQ,    pmovzxwq, MO_16, MO_64, false)
PMOVX_SSE(VPMOVZXDQ,    pmovzxdq, MO_32, MO_64, false)

#define DUP_SSE(uname, lname, vece, pattern)                                  \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    static const uint32_t pat[2] = { pattern, pattern };                      \
                                                                              \
    if (gen_vperm(s, decode, vece, 2, 2, pat)) {                              \
        return;                                                               \
    }                                                                         \
    gen_unary_int_sse(s, decode,                                              \
                      gen_helper_##lname##_xmm,                               \
                      gen_helper_##lname##_ymm);                              \
}
DUP_SSE(VMOVSLDUP, pmovsldup, MO_32, PERM4(0, 0, 2, 2))
DUP_SSE(VMOVSHDUP, pmovshdup, MO_32, PERM4(1, 1, 3, 3))
DUP_SSE(VMOVDDUP,  pmovdldup, MO_64, PERM2(0, 0))

/*
 * x-ssefp=native, 128-bit forms: the low two int32s of op2, widened, to
 * two doubles.  Every int32 is exactly a double: no rounding, no flags.
 * op2 is the register, or the decoder's 64-bit load of the memory operand.
 */
static bool gen_cvtdq2pd_native(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_vec t;

    if (s->vex_l || !fp_native_s(INDEX_op_widen_vec, MO_32) ||
        !fp_native_s(INDEX_op_scvtf_vec, MO_64)) {
        return false;
    }
    t = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(t, tcg_env, decode->op[2].offset);
    tcg_gen_widen_vec(MO_32, t, t, true, false);
    tcg_gen_scvtf_vec(MO_64, t, t);
    tcg_gen_st_vec(t, tcg_env, decode->op[0].offset);
    return true;
}

/*
 * x-ssefp=native, 128-bit forms: op2's two doubles to int32s in the low 64
 * bits, zeros above.  FRINT32 rounds each in MXCSR's mode (or toward zero)
 * to an integral double in int32's range, raising x86's masked flags (IE
 * for a NaN or an out-of-range value, where it gives -2^31; else PE when
 * inexact).  The conversion to int64 is then exact, and narrowing keeps
 * the low 32 bits: -2^31 becomes x86's integer indefinite 0x80000000.
 * As for the other native operations, an unmasked exception is not raised.
 */
static bool gen_cvtpd2dq_native(DisasContext *s, X86DecodedInsn *decode,
                                TCGFrint mode)
{
    TCGv_vec t;

    if (s->vex_l || !fp_native_s(INDEX_op_frint32_vec, MO_64) ||
        !fp_native_s(INDEX_op_fcvtzs_vec, MO_64) ||
        !fp_native_s(INDEX_op_narrow_vec, MO_32)) {
        return false;
    }
    t = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(t, tcg_env, decode->op[2].offset);
    tcg_gen_frint32_vec(MO_64, t, t, mode);
    tcg_gen_fcvtzs_vec(MO_64, t, t);
    tcg_gen_narrow_vec(MO_32, t, t, tcg_constant_vec(TCG_TYPE_V128, MO_64, 0),
                       TCG_NARROW_TRUNC, 0, false);
    tcg_gen_st_vec(t, tcg_env, decode->op[0].offset);
    return true;
}

static void gen_VCVTDQ2PD(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_cvtdq2pd_native(s, decode)) {
        gen_unary_int_sse(s, decode, gen_helper_cvtdq2pd_xmm,
                          gen_helper_cvtdq2pd_ymm);
    }
}

static void gen_VCVTPD2DQ(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_cvtpd2dq_native(s, decode, TCG_FRINT_CURRENT)) {
        gen_unary_int_sse(s, decode, gen_helper_cvtpd2dq_xmm,
                          gen_helper_cvtpd2dq_ymm);
    }
}

static void gen_VCVTTPD2DQ(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_cvtpd2dq_native(s, decode, TCG_FRINT_ZERO)) {
        gen_unary_int_sse(s, decode, gen_helper_cvttpd2dq_xmm,
                          gen_helper_cvttpd2dq_ymm);
    }
}

/*
 * r is the host's conversion of a to int32.  Where a is a NaN or too
 * large, x86 gives the "integer indefinite" 0x80000000; the host gives 0
 * for a NaN and saturates, which differs for a positive value.  No float
 * converts to INT32_MAX exactly.
 */
static void gen_fp_int32_indefinite_vec(TCGv_vec r, TCGv_vec a)
{
    TCGv_vec t = tcg_temp_new_vec_matching(r);

    tcg_gen_cmp_vec(TCG_COND_EQ, MO_32, t, r,
                    tcg_constant_vec_matching(r, MO_32, INT32_MAX));
    tcg_gen_xor_vec(MO_32, r, r, t);
    tcg_gen_shli_vec(MO_32, t, a, 1);
    tcg_gen_cmp_vec(TCG_COND_GTU, MO_32, t, t,
                    tcg_constant_vec_matching(r, MO_32, 0xff000000u));
    tcg_gen_shli_vec(MO_32, t, t, 31);
    tcg_gen_or_vec(MO_32, r, r, t);
}

static void gen_cvttps2dq_vec(unsigned vece, TCGv_vec d, TCGv_vec a)
{
    tcg_gen_fcvtzs_vec(vece, d, a);
    gen_fp_int32_indefinite_vec(d, a);
}

static void gen_cvtps2dq_vec(unsigned vece, TCGv_vec d, TCGv_vec a)
{
    tcg_gen_frintx_vec(vece, d, a);
    tcg_gen_fcvtzs_vec(vece, d, d);
    gen_fp_int32_indefinite_vec(d, a);
}

#define UNARY_FP_INT_SSE(uname, lname, fn, ...)                               \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    static const TCGOpcode list[] = { __VA_ARGS__, 0 };                       \
    static const GVecGen2 g = {                                               \
        .fniv = fn, .opt_opc = list, .vece = MO_32                            \
    };                                                                        \
                                                                              \
    if (gen_fp_native_2(s, decode, &g)) {                                     \
        return;                                                               \
    }                                                                         \
    gen_unary_int_sse(s, decode,                                              \
                      gen_helper_##lname##_xmm,                               \
                      gen_helper_##lname##_ymm);                              \
}

UNARY_FP_INT_SSE(VCVTDQ2PS, cvtdq2ps, tcg_gen_scvtf_vec, INDEX_op_scvtf_vec)
/*
 * With frint32_vec, the rounding gives x86's 0x80000000 for a NaN or an
 * out-of-range value itself, which then converts exactly.
 */
static void gen_cvtps2dq_frint32(unsigned vece, TCGv_vec d, TCGv_vec a)
{
    tcg_gen_frint32_vec(vece, d, a, TCG_FRINT_CURRENT);
    tcg_gen_fcvtzs_vec(vece, d, d);
}

static void gen_cvttps2dq_frint32(unsigned vece, TCGv_vec d, TCGv_vec a)
{
    tcg_gen_frint32_vec(vece, d, a, TCG_FRINT_ZERO);
    tcg_gen_fcvtzs_vec(vece, d, d);
}

UNARY_FP_INT_SSE(VCVTPS2DQ_vec, cvtps2dq, gen_cvtps2dq_vec,
                 INDEX_op_frintx_vec, INDEX_op_fcvtzs_vec, INDEX_op_cmp_vec,
                 INDEX_op_shli_vec)
UNARY_FP_INT_SSE(VCVTTPS2DQ_vec, cvttps2dq, gen_cvttps2dq_vec,
                 INDEX_op_fcvtzs_vec, INDEX_op_cmp_vec, INDEX_op_shli_vec)

#define FRINT32_SSE(uname, fn)                                                \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    static const TCGOpcode list[] = {                                         \
        INDEX_op_frint32_vec, INDEX_op_fcvtzs_vec, 0                          \
    };                                                                        \
    static const GVecGen2 g = { .fniv = fn, .opt_opc = list, .vece = MO_32 }; \
                                                                              \
    if (!gen_fp_native_2(s, decode, &g)) {                                    \
        gen_##uname##_vec(s, decode);                                         \
    }                                                                         \
}
FRINT32_SSE(VCVTPS2DQ, gen_cvtps2dq_frint32)
FRINT32_SSE(VCVTTPS2DQ, gen_cvttps2dq_frint32)


static inline void gen_unary_imm_sse(DisasContext *s, X86DecodedInsn *decode,
                                     SSEFunc_0_ppi xmm, SSEFunc_0_ppi ymm)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    if (!s->vex_l) {
        xmm(OP_PTR0, OP_PTR1, imm);
    } else {
        ymm(OP_PTR0, OP_PTR1, imm);
    }
}

#define UNARY_IMM_SSE(uname, lname)                                                \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_unary_imm_sse(s, decode,                                                   \
                      gen_helper_##lname##_xmm,                                    \
                      gen_helper_##lname##_ymm);                                   \
}

/* PSHUFD, PSHUFHW, PSHUFLW and VPERMILPS (immediate): the same in each lane. */
#define PSHUF_SSE(uname, lname, vece, lo, hi)                                 \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    unsigned imm = decode->immediate & 0xff;                                  \
    uint32_t f = PERM4(imm & 3, (imm >> 2) & 3, (imm >> 4) & 3, imm >> 6);    \
    uint32_t pat[2];                                                          \
                                                                              \
    pat[0] = pat[1] = (lo) ? f | PERM4(4, 5, 6, 7) << 16                      \
                    : (hi) ? PERM4(0, 1, 2, 3) | (f + 0x4444) << 16 : f;      \
    if (gen_vperm(s, decode, vece, 1, 1, pat)) {                              \
        return;                                                               \
    }                                                                         \
    gen_unary_imm_sse(s, decode,                                              \
                      gen_helper_##lname##_xmm,                               \
                      gen_helper_##lname##_ymm);                              \
}
PSHUF_SSE(PSHUFD,      pshufd,        MO_32, false, false)
PSHUF_SSE(PSHUFHW,     pshufhw,       MO_16, false, true)
PSHUF_SSE(PSHUFLW,     pshuflw,       MO_16, true,  false)
#define gen_helper_vpermq_xmm NULL
PSHUF_SSE(VPERMILPS_i, vpermilps_imm, MO_32, false, false)

/* VPERMILPD (immediate): element i of lane l from bit 2l + i. */
static void gen_VPERMILPD_i(DisasContext *s, X86DecodedInsn *decode)
{
    unsigned imm = decode->immediate & 0xff;
    uint32_t pat[2] = {
        PERM2(imm & 1, (imm >> 1) & 1), PERM2((imm >> 2) & 1, (imm >> 3) & 1),
    };

    if (gen_vperm(s, decode, MO_64, 1, 1, pat)) {
        return;
    }
    gen_unary_imm_sse(s, decode,
                      gen_helper_vpermilpd_imm_xmm,
                      gen_helper_vpermilpd_imm_ymm);
}

/*
 * VPERMQ/VPERMPD: across the whole 256 bits, so each lane of the result
 * is a permute of both lanes of the source.
 */
static void gen_VPERMQ(DisasContext *s, X86DecodedInsn *decode)
{
    unsigned imm = decode->immediate & 0xff;

    if (tcg_vperm && decode->op[0].unit == X86_OP_SSE
        && tcg_can_emit_vec_op(INDEX_op_perm_vec, TCG_TYPE_V128, MO_64) > 0) {
        TCGv_vec lo = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec hi = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec r0 = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec r1 = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(lo, tcg_env, decode->op[1].offset);
        tcg_gen_ld_vec(hi, tcg_env, decode->op[1].offset + 16);
        tcg_gen_perm_vec(MO_64, r0, lo, hi, PERM2(imm & 3, (imm >> 2) & 3));
        tcg_gen_perm_vec(MO_64, r1, lo, hi,
                         PERM2((imm >> 4) & 3, (imm >> 6) & 3));
        tcg_gen_st_vec(r0, tcg_env, decode->op[0].offset);
        tcg_gen_st_vec(r1, tcg_env, decode->op[0].offset + 16);
        return;
    }
    gen_unary_imm_sse(s, decode, gen_helper_vpermq_xmm, gen_helper_vpermq_ymm);
}

static inline void gen_unary_imm_fp_sse(DisasContext *s, X86DecodedInsn *decode,
                                        SSEFunc_0_eppi xmm, SSEFunc_0_eppi ymm)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    if (!s->vex_l) {
        xmm(tcg_env, OP_PTR0, OP_PTR1, imm);
    } else {
        ymm(tcg_env, OP_PTR0, OP_PTR1, imm);
    }
}

static void gen_frint_vec(unsigned vece, TCGv_vec d, TCGv_vec a,
                          int64_t mode)
{
    if (mode < 0) {
        tcg_gen_frintx_vec(vece, d, a);
    } else {
        tcg_gen_frint_vec(vece, d, a, mode);
    }
}

/*
 * With x-ssefp=native, ROUND* on the host FPU, which runs in the guest's
 * MXCSR mode: imm8 bit 2 rounds in that mode (signaling inexact unless
 * bit 3 is set), else bits 1:0 give the mode (signaling inexact unless bit
 * 3 is set: TCG_FRINT_EXACT).  *mode is the frint_vec mode, or -1 for
 * frintx_vec.
 */
static bool fp_native_round_mode(X86DecodedInsn *decode, int64_t *mode)
{
    uint8_t imm = decode->immediate;

    if (imm & 4) {
        *mode = imm & 8 ? TCG_FRINT_CURRENT : -1;
    } else {
        *mode = (imm & 3) | (imm & 8 ? 0 : TCG_FRINT_EXACT);
    }
    return true;
}

static bool gen_fp_native_round(DisasContext *s, X86DecodedInsn *decode,
                                unsigned vece)
{
    static const TCGOpcode frint[] = { INDEX_op_frint_vec, 0 };
    static const TCGOpcode frintx[] = { INDEX_op_frintx_vec, 0 };
    int vec_len = vector_len(s, decode);
    int64_t mode;
    GVecGen2i g = { .fniv = gen_frint_vec, .vece = vece };

    if (!fp_native_round_mode(decode, &mode)) {
        return false;
    }
    g.opt_opc = mode < 0 ? frintx : frint;
    if (!fp_native(g.opt_opc, vece)) {
        return false;
    }
    tcg_gen_gvec_2i(decode->op[0].offset, decode->op[1].offset,
                    vec_len, vec_len, mode, &g);
    return true;
}

/* ROUNDSS/ROUNDSD: operand 0 = operand 1 with element 0 rounded. */
static bool gen_fp_native_round_s(DisasContext *s, X86DecodedInsn *decode,
                                  unsigned vece)
{
    int64_t mode;
    TCGv_vec a, b, d;

    if (!fp_native_round_mode(decode, &mode) ||
        !fp_native_s(mode < 0 ? INDEX_op_frintxs_vec : INDEX_op_frints_vec,
                     vece)) {
        return false;
    }
    a = fp_scalar_operand(decode, 1, vece);
    b = fp_scalar_operand(decode, 2, vece);
    d = tcg_temp_new_vec(TCG_TYPE_V128);
    if (mode < 0) {
        tcg_gen_frintxs_vec(vece, d, a, b);
    } else {
        tcg_gen_frints_vec(vece, d, a, b, mode);
    }
    fp_scalar_store(decode, d);
    return true;
}

#define ROUND_FP_SSE(uname, lname, vece)                                      \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    if (gen_fp_native_round(s, decode, vece)) {                               \
        return;                                                               \
    }                                                                         \
    gen_unary_imm_fp_sse(s, decode,                                           \
                         gen_helper_##lname##_xmm,                            \
                         gen_helper_##lname##_ymm);                           \
}
ROUND_FP_SSE(VROUNDPS, roundps, MO_32)
ROUND_FP_SSE(VROUNDPD, roundpd, MO_64)

static inline void gen_vexw_avx(DisasContext *s, X86DecodedInsn *decode,
                                SSEFunc_0_eppp d_xmm, SSEFunc_0_eppp q_xmm,
                                SSEFunc_0_eppp d_ymm, SSEFunc_0_eppp q_ymm)
{
    SSEFunc_0_eppp d = s->vex_l ? d_ymm : d_xmm;
    SSEFunc_0_eppp q = s->vex_l ? q_ymm : q_xmm;
    SSEFunc_0_eppp fn = s->vex_w ? q : d;
    fn(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
}

/* VEX.W affects whether to operate on 32- or 64-bit elements.  */
#define VEXW_AVX(uname, lname)                                                     \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_vexw_avx(s, decode,                                                        \
                 gen_helper_##lname##d_xmm, gen_helper_##lname##q_xmm,             \
                 gen_helper_##lname##d_ymm, gen_helper_##lname##q_ymm);            \
}
#define VINT_SHIFTV(uname, lname, opc)                                        \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)              \
{                                                                             \
    unsigned vece = s->vex_w ? MO_64 : MO_32;                                 \
                                                                              \
    if (vint_shiftv_ok(opc, vece)                                             \
        && gen_vint_lanes(s, decode, 1, 2, vint_shiftv, vece | opc << 8)) {   \
        return;                                                               \
    }                                                                         \
    gen_vexw_avx(s, decode,                                                   \
                 gen_helper_##lname##d_xmm, gen_helper_##lname##q_xmm,        \
                 gen_helper_##lname##d_ymm, gen_helper_##lname##q_ymm);       \
}
VINT_SHIFTV(VPSLLV, vpsllv, INDEX_op_shlv_vec)
VINT_SHIFTV(VPSRLV, vpsrlv, INDEX_op_shrv_vec)
VINT_SHIFTV(VPSRAV, vpsrav, INDEX_op_sarv_vec)

/*
 * With tcg_vint, the gathers' elements as guest loads in order, when every
 * mask element's sign bit is set (as after PCMPEQ of the mask register with
 * itself, which the optimizer folds, removing the test).  Operand 0 gets
 * each element, and the element of the mask (operand 1) is cleared, before
 * the next load, so a fault leaves the elements before it loaded and
 * their mask cleared, as on x86.  Any other mask falls through to the
 * code that follows (the helper), and the returned label is to be set
 * after it; NULL, with nothing emitted, when the host can't insert
 * elements.  qidx: 64-bit indices.
 */
/*
 * A gather's mask half after its element j of n (n: the half's
 * participating elements, all ones before): elements up to j zero, those
 * above all ones, the rest of the half zero.
 */
static void gen_vint_gather_mask(TCGv_vec m, MemOp esz, int j, int n)
{
    uint64_t q[2] = { 0, 0 };
    int w = 8 << esz;

    if (j == n - 1) {
        tcg_gen_dupi_vec(MO_64, m, 0);
        return;
    }
    for (int e = j + 1; e < n; e++) {
        q[e * w / 64] |= MAKE_64BIT_MASK(e * w % 64, w);
    }
    tcg_gen_concat_i64_vec(m, tcg_constant_i64(q[0]), tcg_constant_i64(q[1]));
}

static TCGLabel *gen_vint_gather(DisasContext *s, X86DecodedInsn *decode,
                                 bool qidx)
{
    MemOp esz = s->vex_w ? MO_64 : MO_32;
    MemOp isz = qidx ? MO_64 : MO_32;
    int vec_len = vector_len(s, decode);
    int n = vec_len >> MAX(esz, isz);
    int per_half = 16 >> esz;
    int halves = DIV_ROUND_UP(n, per_half);
    int index_ofs = ZMM_OFFSET(decode->mem.index);
    uint64_t signs = esz == MO_32 ? 0x8000000080000000ull : INT64_MIN;
    TCGv_vec d[2], m[2];
    int d_ofs[2], m_ofs[2];
    TCGv_i64 t, all;
    TCGv addr, base, a0, idx;
    TCGLabel *slow, *done;
    bool mconst;

    if (!vint_can_direct(INDEX_op_insert_vec, esz)) {
        return NULL;
    }
    /*
     * With tcg_gather, the mask must be all ones in every participating
     * element: then its state after each element is a constant.  A mask
     * with other bits set goes to the helper, which keeps them at a fault.
     */
    mconst = tcg_gather && vint_can_direct(INDEX_op_concat_i64_vec, MO_64);
    if (mconst) {
        signs = -1;
    }
    t = tcg_temp_new_i64();
    all = tcg_temp_new_i64();
    addr = tcg_temp_new();
    idx = tcg_gather ? tcg_temp_new() : NULL;
    slow = gen_new_label();
    done = gen_new_label();

    /* The sign bits of the n mask elements, 8 bytes at a time. */
    tcg_gen_movi_i64(all, -1);
    for (int k = 0; k < MAX(1, (n << esz) / 8); k++) {
        tcg_gen_ld_i64(t, tcg_env,
                       vector_elem_offset(&decode->op[1], MO_64, k));
        tcg_gen_and_i64(all, all, t);
    }
    if (!mconst) {
        tcg_gen_andi_i64(all, all, signs);
    }
    tcg_gen_brcondi_i64(TCG_COND_NE, all, signs, slow);

    for (int h = 0; h < halves; h++) {
        d[h] = tcg_temp_new_vec(TCG_TYPE_V128);
        m[h] = tcg_temp_new_vec(TCG_TYPE_V128);
        d_ofs[h] = vector_elem_offset(&decode->op[0], MO_128, h);
        m_ofs[h] = vector_elem_offset(&decode->op[1], MO_128, h);
        tcg_gen_ld_vec(d[h], tcg_env, d_ofs[h]);
        if (!mconst) {
            tcg_gen_ld_vec(m[h], tcg_env, m_ofs[h]);
        }
    }
    /*
     * The base register plus displacement, without the segment: each
     * element's sum with its scaled index is truncated to the address size
     * before the segment base is added.  s->A0 is left as the helper below
     * expects it.
     */
    a0 = s->A0;
    s->A0 = tcg_temp_new();
    base = gen_lea_modrm_1(s, decode->mem, true);
    s->A0 = a0;

    for (int i = 0; i < n; i++) {
        int h = i / per_half, j = i % per_half;

        if (isz == MO_32) {
            tcg_gen_ld32s_i64(t, tcg_env,
                              index_ofs + offsetof(ZMMReg, ZMM_L(i)));
        } else {
            tcg_gen_ld_i64(t, tcg_env, index_ofs + offsetof(ZMMReg, ZMM_Q(i)));
        }
        if (tcg_gather) {
            /*
             * The index in a temp of its own, and base plus scaled index
             * in one operation: a backend can fold that into the load.
             */
            tcg_gen_trunc_i64_tl(idx, t);
            tcg_gen_lea_tl(addr, base, idx, decode->mem.scale, 0);
        } else {
            tcg_gen_trunc_i64_tl(addr, t);
            tcg_gen_shli_tl(addr, addr, decode->mem.scale);
            tcg_gen_add_tl(addr, addr, base);
        }
        gen_lea_v_seg_dest(s, s->aflag, addr, addr, decode->mem.def_seg,
                           s->override);
        tcg_gen_qemu_ld_i64(t, addr, s->mem_index, esz | MO_LE);
        tcg_gen_insert_vec_i64(esz, d[h], d[h], t, j);
        tcg_gen_st_vec(d[h], tcg_env, d_ofs[h]);
        if (mconst) {
            gen_vint_gather_mask(m[h], esz, j, MIN(n - h * per_half, per_half));
        } else {
            tcg_gen_insert_vec_i64(esz, m[h], m[h], tcg_constant_i64(0), j);
        }
        tcg_gen_st_vec(m[h], tcg_env, m_ofs[h]);
    }

    /* 64-bit indices, 32-bit elements: the rest of both registers is zero. */
    if (qidx && esz == MO_32) {
        if (s->vex_l) {
            tcg_gen_gvec_dup_imm(MO_64, vector_elem_offset(&decode->op[0],
                                                           MO_128, 1),
                                 16, 16, 0);
            tcg_gen_gvec_dup_imm(MO_64, vector_elem_offset(&decode->op[1],
                                                           MO_128, 1),
                                 16, 16, 0);
        } else {
            tcg_gen_insert_vec_i64(MO_64, d[0], d[0], tcg_constant_i64(0), 1);
            tcg_gen_st_vec(d[0], tcg_env, d_ofs[0]);
            if (!mconst) {
                /* (Else the last element's constant is zero.) */
                tcg_gen_insert_vec_i64(MO_64, m[0], m[0],
                                       tcg_constant_i64(0), 1);
                tcg_gen_st_vec(m[0], tcg_env, m_ofs[0]);
            }
        }
    }
    tcg_gen_br(done);
    gen_set_label(slow);
    return done;
}

/*
 * There are two output operands, so zero OP1's high 128 bits in the
 * VEX.128 case.
 */
static void gen_vsib_avx_zero_high(DisasContext *s, X86DecodedInsn *decode)
{
    if (!s->vex_l) {
        int ymmh_ofs = vector_elem_offset(&decode->op[1], MO_128, 1);

        tcg_gen_gvec_dup_imm(MO_64, ymmh_ofs, 16, 16, 0);
    }
}

/*
 * tcg_gather: after the helper, a gather's slow path leaves for the next
 * insn instead of joining the inline path.  The join would be a label
 * reached by two paths, where the register allocator keeps no global in a
 * register: every global the inline path left in one (a destination's
 * upper half, an accumulator) would go to env before it and come back
 * after it.  With the slow path gone, the inline path reaches the code
 * after the insn alone, and in a loop keeps its registers across.
 *
 * Not where the end of the block has work to do after the insn (a single
 * step, clearing RF, the interrupt shadow), nor with icount or plugins,
 * which count the block's insns as run.
 */
static bool gen_vint_gather_can_exit(DisasContext *s)
{
    return tcg_gather &&
           !(s->flags & (HF_TF_MASK | HF_RF_MASK | HF_INHIBIT_IRQ_MASK)) &&
           !(tb_cflags(s->base.tb) & (CF_USE_ICOUNT | CF_SINGLE_STEP)) &&
           !s->base.plugin_enabled && s->cc_op != CC_OP_COX;
}

/*
 * The slow path's exit to the next insn: the rest of the insn (the
 * zeroing of both outputs' upper halves for VEX.128, as the writeback
 * does), then the state an exit stores (cc_op, pending upper-half
 * zeroing), on this path alone: the inline path still owes it all.
 */
static void gen_vint_gather_exit(DisasContext *s, X86DecodedInsn *decode)
{
    bool dirty = s->cc_op_dirty;
    uint16_t pending = s->ymmh_pending;
    target_ulong pc_save = s->pc_save;
    X86OpUnit unit = decode->op[0].unit;

    gen_vsib_avx_zero_high(s, decode);
    gen_writeback(s, decode, 0, s->T0);
    gen_update_cc_op(s);
    gen_update_eip_next(s);
    gen_lookup_and_goto_ptr(s, DISAS_JUMP);
    s->cc_op_dirty = dirty;
    s->ymmh_pending = pending;
    s->pc_save = pc_save;
    decode->op[0].unit = unit;
}

/* Same as above, but with extra arguments to the helper.  */
static inline void gen_vsib_avx(DisasContext *s, X86DecodedInsn *decode,
                                bool qidx,
                                SSEFunc_0_eppptti d_xmm,
                                SSEFunc_0_eppptti q_xmm,
                                SSEFunc_0_eppptti d_ymm,
                                SSEFunc_0_eppptti q_ymm)
{
    SSEFunc_0_eppptti d = s->vex_l ? d_ymm : d_xmm;
    SSEFunc_0_eppptti q = s->vex_l ? q_ymm : q_xmm;
    SSEFunc_0_eppptti fn = s->vex_w ? q : d;
    TCGv_ptr index = tcg_temp_new_ptr();
    TCGv seg_base = lea_seg_base(s, decode->mem.def_seg, s->override);
    uint32_t desc = decode->mem.scale;
    TCGLabel *done = gen_vint_gather(s, decode, qidx);

    if (s->aflag == MO_32) {
        desc |= VSIB_ADDR32;
    }
    if (!CODE64(s)) {
        desc |= VSIB_LINEAR32;
    }
    if (!seg_base) {
        seg_base = tcg_constant_tl(0);
    }

    /* Pass third input as (index, base, segment base, scale) */
    tcg_gen_addi_ptr(index, tcg_env, ZMM_OFFSET(decode->mem.index));
    fn(tcg_env, OP_PTR0, OP_PTR1, index, s->A0, seg_base,
       tcg_constant_i32(desc));
    if (done && gen_vint_gather_can_exit(s)) {
        gen_vint_gather_exit(s, decode);
    }
    if (done) {
        gen_set_label(done);
    }
    gen_vsib_avx_zero_high(s, decode);
}
#define VSIB_AVX(uname, lname, qidx)                                               \
static void gen_##uname(DisasContext *s, X86DecodedInsn *decode)                   \
{                                                                                  \
    gen_vsib_avx(s, decode, qidx,                                                  \
                 gen_helper_##lname##d_xmm, gen_helper_##lname##q_xmm,             \
                 gen_helper_##lname##d_ymm, gen_helper_##lname##q_ymm);            \
}
VSIB_AVX(VPGATHERD, vpgatherd, false)
VSIB_AVX(VPGATHERQ, vpgatherq, true)

static void gen_AAA(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_helper_aaa(tcg_env);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static void gen_AAD(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_aad(s->T0, s->T0, s->T1);
    prepare_update1_cc(decode, s, CC_OP_LOGICB);
}

static void gen_AAM(DisasContext *s, X86DecodedInsn *decode)
{
    if (decode->immediate == 0) {
        gen_exception(s, EXCP00_DIVZ);
    } else {
        gen_helper_aam(s->T0, s->T0, s->T1);
        prepare_update1_cc(decode, s, CC_OP_LOGICB);
    }
}

static void gen_AAS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_helper_aas(tcg_env);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static void gen_ADD(DisasContext *s, X86DecodedInsn *decode);
static void gen_ADC(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;
    TCGv c_in;

    /*
     * Try to avoid CC_OP_ADC by transforming as follows:
     * CC_ADC: src1 = dst + c_in, src2 = 0, src3 = c_in
     * CC_ADD: src1 = dst + c_in, src2 = c_in (no src3)
     *
     * In general src2 vs. src3 matters when computing AF and OF, but not here:
     * - AF is bit 4 of dst^src1^src2, which is bit 4 of dst^src1 in both cases
     * - OF is a function of the two MSBs, and in both cases they are zero for src2
     */
    if (decode->e.op2 == X86_TYPE_I && decode->immediate == 0) {
        gen_compute_eflags_c(s, s->T1);
        gen_ADD(s, decode);
        return;
    }

    c_in = tcg_temp_new();
    gen_compute_eflags_c(s, c_in);
    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_add_tl(s->T0, c_in, s->T1);
        tcg_gen_atomic_add_fetch_tl(s->T0, s->A0, s->T0,
                                    s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_add_tl(s->T0, s->T0, s->T1);
        tcg_gen_add_tl(s->T0, s->T0, c_in);
    }
    prepare_update3_cc(decode, s, CC_OP_ADCB + ot, c_in);
}

static void gen_ADCOX(DisasContext *s, X86DecodedInsn *decode, int cc_op)
{
    MemOp ot = decode->op[0].ot;
    TCGv carry_in = NULL;
    TCGv *carry_out = (cc_op == CC_OP_ADCX ? &decode->cc_dst : &decode->cc_src2);
    TCGv zero;

    gen_flags_use(s);
    decode->cc_op = cc_op;
    *carry_out = tcg_temp_new();
    if (CC_OP_HAS_EFLAGS(s->cc_op)) {
        decode->cc_src = cpu_cc_src;

        /* Re-use the carry-out from a previous round?  */
        if (s->cc_op == cc_op || s->cc_op == CC_OP_ADCOX) {
            carry_in = (cc_op == CC_OP_ADCX ? cpu_cc_dst : cpu_cc_src2);
        }

        /* Preserve the opposite carry from previous rounds?  */
        if (s->cc_op != cc_op && s->cc_op != CC_OP_EFLAGS) {
            decode->cc_op = CC_OP_ADCOX;
            if (carry_out == &decode->cc_dst) {
                decode->cc_src2 = cpu_cc_src2;
            } else {
                decode->cc_dst = cpu_cc_dst;
            }
        }
    } else {
        decode->cc_src = tcg_temp_new();
        gen_mov_eflags(s, decode->cc_src);
    }

    if (!carry_in) {
        /* Get carry_in out of EFLAGS.  */
        carry_in = tcg_temp_new();
        tcg_gen_extract_tl(carry_in, decode->cc_src,
            ctz32(cc_op == CC_OP_ADCX ? CC_C : CC_O), 1);
    }

    switch (ot) {
    case MO_32:
#ifdef TARGET_X86_64
        /* If TL is 64-bit just do everything in 64-bit arithmetic.  */
        tcg_gen_ext32u_tl(s->T0, s->T0);
        tcg_gen_ext32u_tl(s->T1, s->T1);
        tcg_gen_add_i64(s->T0, s->T0, s->T1);
        tcg_gen_add_i64(s->T0, s->T0, carry_in);
        tcg_gen_shri_i64(*carry_out, s->T0, 32);
        break;

    case MO_64:
#endif
        zero = tcg_constant_tl(0);
        tcg_gen_add2_tl(s->T0, *carry_out, s->T0, zero, carry_in, zero);
        tcg_gen_add2_tl(s->T0, *carry_out, s->T0, *carry_out, s->T1, zero);
        break;

    default:
        g_assert_not_reached();
    }
}

static void gen_ADCX(DisasContext *s, X86DecodedInsn *decode)
{
    gen_ADCOX(s, decode, CC_OP_ADCX);
}

/*
 * tcg_nzcv: the op of a 32- or 64-bit ADD, SUB or AND that sets the flags,
 * T0 = T0 op T1, which a reader may turn into its flag-setting form
 * (gen_nzcv_cond).  An APX NF form sets none: the op is left alone, and
 * the flags of an earlier one stay usable across it.  A compare with zero
 * (SUB of an immediate 0, AND of a register with itself) isn't recorded:
 * its lazy evaluation is a CBZ or TBZ.
 */
static void gen_nzcv_alu(DisasContext *s, X86DecodedInsn *decode,
                         TCGOpcode opc, MemOp ot)
{
    TCGOp *op = tcg_last_op();
    X86DecodedOp *a = &decode->op[1], *b = &decode->op[2];

    if ((s->prefix & PREFIX_EVEX) && EVEX_APX_NF(s)) {
        return;
    }
    s->nzcv_valid = false;
    if ((opc == INDEX_op_sub && b->unit == X86_OP_IMM &&
         decode->immediate == 0) ||
        (opc == INDEX_op_and && a->unit == X86_OP_INT &&
         b->unit == X86_OP_INT && !a->has_ea && !b->has_ea && a->n == b->n)) {
        return;
    }
    if (!s->nzcv_on || (ot != MO_32 && ot != MO_64) ||
        tcg_ctx->emit_before_op || !op || op->opc != opc ||
        arg_temp(op->args[0]) != tcgv_tl_temp(s->T0) ||
        arg_temp(op->args[1]) != tcgv_tl_temp(s->T0) ||
        arg_temp(op->args[2]) != tcgv_tl_temp(s->T1)) {
        return;
    }
    s->nzcv_prod = op;
    s->nzcv_w32 = ot == MO_32;
    s->nzcv_pending = true;
}

static void gen_ADD(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_add_fetch_tl(s->T0, s->A0, s->T1,
                                    s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_add_tl(s->T0, s->T0, s->T1);
        gen_nzcv_alu(s, decode, INDEX_op_add, ot);
    }
    prepare_update2_cc(decode, s, CC_OP_ADDB + ot);
}

static void gen_ADOX(DisasContext *s, X86DecodedInsn *decode)
{
    gen_ADCOX(s, decode, CC_OP_ADOX);
}

static void gen_AND(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_and_fetch_tl(s->T0, s->A0, s->T1,
                                    s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_and_tl(s->T0, s->T0, s->T1);
        gen_nzcv_alu(s, decode, INDEX_op_and, ot);
    }
    prepare_update1_cc(decode, s, CC_OP_LOGICB + ot);
}

static void gen_ANDN(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    tcg_gen_andc_tl(s->T0, s->T1, s->T0);
    prepare_update1_cc(decode, s, CC_OP_LOGICB + ot);
}

static void gen_ARPL(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv zf = tcg_temp_new();
    TCGv flags = tcg_temp_new();

    gen_mov_eflags(s, flags);

    /* Compute adjusted DST in T1, merging in SRC[RPL].  */
    tcg_gen_deposit_tl(s->T1, s->T0, s->T1, 0, 2);

    /* Z flag set if DST[RPL] < SRC[RPL] */
    tcg_gen_setcond_tl(TCG_COND_LTU, zf, s->T0, s->T1);
    tcg_gen_deposit_tl(flags, flags, zf, ctz32(CC_Z), 1);

    /* Place maximum RPL in DST */
    tcg_gen_umax_tl(s->T0, s->T0, s->T1);

    decode->cc_src = flags;
    decode->cc_op = CC_OP_EFLAGS;
}

static void gen_BEXTR(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv bound = tcg_constant_tl(ot == MO_64 ? 63 : 31);
    TCGv zero = tcg_constant_tl(0);
    TCGv mone = tcg_constant_tl(-1);

    /*
     * Extract START, and shift the operand.
     * Shifts larger than operand size get zeros.
     */
    tcg_gen_ext8u_tl(s->A0, s->T1);
    tcg_gen_shr_tl(s->T0, s->T0, s->A0);

    tcg_gen_movcond_tl(TCG_COND_LEU, s->T0, s->A0, bound, s->T0, zero);

    /*
     * Extract the LEN into an inverse mask.  Lengths larger than
     * operand size get all zeros, length 0 gets all ones.
     */
    tcg_gen_extract_tl(s->A0, s->T1, 8, 8);
    tcg_gen_shl_tl(s->T1, mone, s->A0);
    tcg_gen_movcond_tl(TCG_COND_LEU, s->T1, s->A0, bound, s->T1, zero);
    tcg_gen_andc_tl(s->T0, s->T0, s->T1);

    prepare_update1_cc(decode, s, CC_OP_LOGICB + ot);
}

static void gen_BLSI(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* input in T1, which is ready for prepare_update2_cc  */
    tcg_gen_neg_tl(s->T0, s->T1);
    tcg_gen_and_tl(s->T0, s->T0, s->T1);
    prepare_update2_cc(decode, s, CC_OP_BLSIB + ot);
}

static void gen_BLSMSK(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* input in T1, which is ready for prepare_update2_cc  */
    tcg_gen_subi_tl(s->T0, s->T1, 1);
    tcg_gen_xor_tl(s->T0, s->T0, s->T1);
    prepare_update2_cc(decode, s, CC_OP_BMILGB + ot);
}

static void gen_BLSR(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* input in T1, which is ready for prepare_update2_cc  */
    tcg_gen_subi_tl(s->T0, s->T1, 1);
    tcg_gen_and_tl(s->T0, s->T0, s->T1);
    prepare_update2_cc(decode, s, CC_OP_BMILGB + ot);
}

static void gen_BOUND(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 op = tcg_temp_new_i32();
    tcg_gen_trunc_tl_i32(op, s->T0);
    if (decode->op[1].ot == MO_16) {
        gen_helper_boundw(tcg_env, s->A0, op);
    } else {
        gen_helper_boundl(tcg_env, s->A0, op);
    }
}

static void gen_BSF(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* Only the Z bit is defined and it is related to the input.  */
    decode->cc_dst = tcg_temp_new();
    decode->cc_op = CC_OP_LOGICB + ot;
    tcg_gen_mov_tl(decode->cc_dst, s->T1);

    /*
     * The manual says that the output is undefined when the
     * input is zero, but real hardware leaves it unchanged, and
     * real programs appear to depend on that.  Accomplish this
     * by passing the output as the value to return upon zero.
     */
    tcg_gen_ctz_tl(s->T0, s->T1, s->T0);
}

static void gen_BSR(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* Only the Z bit is defined and it is related to the input.  */
    decode->cc_dst = tcg_temp_new();
    decode->cc_op = CC_OP_LOGICB + ot;
    tcg_gen_mov_tl(decode->cc_dst, s->T1);

    /*
     * The manual says that the output is undefined when the
     * input is zero, but real hardware leaves it unchanged, and
     * real programs appear to depend on that.  Accomplish this
     * by passing the output as the value to return upon zero.
     * Plus, return the bit index of the first 1 bit.
     */
    tcg_gen_xori_tl(s->T0, s->T0, TARGET_LONG_BITS - 1);
    tcg_gen_clz_tl(s->T0, s->T1, s->T0);
    tcg_gen_xori_tl(s->T0, s->T0, TARGET_LONG_BITS - 1);
}

static TCGv gen_bt_mask(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;
    TCGv mask = tcg_temp_new();

    tcg_gen_andi_tl(s->T1, s->T1, (8 << ot) - 1);
    tcg_gen_shl_tl(mask, tcg_constant_tl(1), s->T1);
    return mask;
}

/* Expects truncated bit index in COUNT, 1 << COUNT in MASK.  */
static void gen_bt_flags(DisasContext *s, X86DecodedInsn *decode, TCGv src,
                         TCGv count, TCGv mask)
{
    TCGv cf;

    /*
     * C is the result of the test, Z is unchanged, and the others
     * are all undefined.
     */
    if (s->cc_op == CC_OP_DYNAMIC || CC_OP_HAS_EFLAGS(s->cc_op) ||
        s->cc_op == CC_OP_COX) {
        /* Generate EFLAGS and replace the C bit.  */
        cf = tcg_temp_new();
        tcg_gen_setcond_tl(TCG_COND_TSTNE, cf, src, mask);
        prepare_update_cf(decode, s, cf);
    } else {
        /*
         * Z was going to be computed from the non-zero status of CC_DST.
         * We can get that same Z value (and the new C value) by leaving
         * CC_DST alone, setting CC_SRC, and using a CC_OP_SAR of the
         * same width.
         */
        decode->cc_src = tcg_temp_new();
        decode->cc_dst = cpu_cc_dst;
        decode->cc_op = CC_OP_SARB + cc_op_size(s->cc_op);
        tcg_gen_shr_tl(decode->cc_src, src, count);
    }
}

static void gen_BT(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv count = s->T1;
    TCGv mask;

    /*
     * Try to ensure that the rhs of the TSTNE condition is a constant (and a
     * power of two), as that is more readily available on most TCG backends.
     *
     * For immediate bit number gen_bt_mask()'s output is already a constant;
     * for register bit number, shift the source right and check bit 0.
     */
    if (decode->e.op2 == X86_TYPE_I) {
        mask = gen_bt_mask(s, decode);
    } else {
        MemOp ot = decode->op[1].ot;

        tcg_gen_andi_tl(s->T1, s->T1, (8 << ot) - 1);
        tcg_gen_shr_tl(s->T0, s->T0, s->T1);

        count = tcg_constant_tl(0);
        mask = tcg_constant_tl(1);
    }
    gen_bt_flags(s, decode, s->T0, count, mask);
}

static void gen_BTC(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv old = tcg_temp_new();
    TCGv mask = gen_bt_mask(s, decode);

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_fetch_xor_tl(old, s->A0, mask, s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_mov_tl(old, s->T0);
        tcg_gen_xor_tl(s->T0, s->T0, mask);
    }

    gen_bt_flags(s, decode, old, s->T1, mask);
}

static void gen_BTR(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv old = tcg_temp_new();
    TCGv mask = gen_bt_mask(s, decode);

    if (s->prefix & PREFIX_LOCK) {
        TCGv maskc = tcg_temp_new();
        tcg_gen_not_tl(maskc, mask);
        tcg_gen_atomic_fetch_and_tl(old, s->A0, maskc, s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_mov_tl(old, s->T0);
        tcg_gen_andc_tl(s->T0, s->T0, mask);
    }

    gen_bt_flags(s, decode, old, s->T1, mask);
}

static void gen_BTS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv old = tcg_temp_new();
    TCGv mask = gen_bt_mask(s, decode);

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_fetch_or_tl(old, s->A0, mask, s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_mov_tl(old, s->T0);
        tcg_gen_or_tl(s->T0, s->T0, mask);
    }

    gen_bt_flags(s, decode, old, s->T1, mask);
}

static void gen_BZHI(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv bound = tcg_constant_tl(ot == MO_64 ? 63 : 31);
    TCGv zero = tcg_constant_tl(0);
    TCGv mone = tcg_constant_tl(-1);

    tcg_gen_ext8u_tl(s->T1, s->T1);

    tcg_gen_shl_tl(s->A0, mone, s->T1);
    tcg_gen_movcond_tl(TCG_COND_LEU, s->A0, s->T1, bound, s->A0, zero);
    tcg_gen_andc_tl(s->T0, s->T0, s->A0);
    /*
     * Note that since we're using BMILG (in order to get O
     * cleared) we need to store the inverse into C.
     */
    tcg_gen_setcond_tl(TCG_COND_LEU, s->T1, s->T1, bound);
    prepare_update2_cc(decode, s, CC_OP_BMILGB + ot);
}

static void gen_CALL(DisasContext *s, X86DecodedInsn *decode)
{
    rs_call_key(s);
    gen_push_v(s, eip_next_tl(s));
    s->rs_call = true;
    s->rs_next = CODE64(s) ? s->pc : (uint32_t)(s->pc - s->cs_base);
    gen_JMP(s, decode);
}

static void gen_CALL_m(DisasContext *s, X86DecodedInsn *decode)
{
    rs_call_key(s);
    gen_push_v(s, eip_next_tl(s));
    s->rs_call = true;
    s->rs_next = CODE64(s) ? s->pc : (uint32_t)(s->pc - s->cs_base);
    gen_JMP_m(s, decode);
}

static void gen_CALLF(DisasContext *s, X86DecodedInsn *decode)
{
    gen_far_call(s);
}

static void gen_CALLF_m(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    gen_op_ld_v(s, ot, s->T0, s->A0);
    gen_add_A0_im(s, 1 << ot);
    gen_op_ld_v(s, MO_16, s->T1, s->A0);
    gen_far_call(s);
}

static void gen_CBW(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp src_ot = decode->op[0].ot - 1;

    tcg_gen_ext_tl(s->T0, s->T0, src_ot | MO_SIGN);
}

static void gen_CLC(DisasContext *s, X86DecodedInsn *decode)
{
    gen_compute_eflags(s);
    tcg_gen_andi_tl(cpu_cc_src, cpu_cc_src, ~CC_C);
}

static void gen_CLD(DisasContext *s, X86DecodedInsn *decode)
{
    tcg_gen_st_i32(tcg_constant_i32(1), tcg_env, offsetof(CPUX86State, df));
}

static void gen_CLI(DisasContext *s, X86DecodedInsn *decode)
{
    gen_reset_eflags(s, IF_MASK);
}

static void gen_CLTS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_clts(tcg_env);
    /* abort block because static cpu state changed */
    s->base.is_jmp = DISAS_EOB_NEXT;
}

static void gen_CMC(DisasContext *s, X86DecodedInsn *decode)
{
    gen_compute_eflags(s);
    tcg_gen_xori_tl(cpu_cc_src, cpu_cc_src, CC_C);
}

#ifdef TARGET_X86_64
static void gen_CFCMOVcc_ld(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *label_false = gen_new_label();
    int cond = decode->b & 0xf;
    MemOp ot = decode->op[2].ot;

    gen_jcc_noeob(s, cond ^ 1, label_false);
    gen_op_ld_v(s, ot, s->T0, s->A0);
    gen_set_label(label_false);
}

static void gen_CFCMOVcc_st(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *label_false = gen_new_label();
    int cond = decode->b & 0xf;
    MemOp ot = decode->op[0].ot;

    gen_jcc_noeob(s, cond ^ 1, label_false);
    gen_op_st_v(s, ot, s->T0, s->A0);
    gen_set_label(label_false);
}
#endif

static void gen_CMOVcc(DisasContext *s, X86DecodedInsn *decode)
{
    gen_cmovcc(s, decode->b & 0xf, s->T0, s->T1);
}

/* Convert the repurposed V bits of CCMP or CTEST instructions to
 * an EFLAGS value.
 */
static inline uint32_t evex_to_eflags(DisasContext *s)
{
    uint16_t eflags = 0;
    eflags |= (s->evex3 & 0x08 ? CC_C | CC_P : 0);
    eflags |= (s->evex3 & 0x10 ? CC_Z : 0);
    eflags |= (s->evex3 & 0x20 ? CC_S : 0);
    eflags |= (s->evex3 & 0x40 ? CC_O : 0);
    return eflags;
}

/* If the condition COND is false, fill CC_DST/SRC/SRC2 with values that
 * produce the flag values in DFV for CC_OP_CCMP*.  If instead COND is true,
 * set up the flag values from CC_DST and COUT.
 *
 * On input, CC_DST contains the result of the subtraction or AND, which
 * ends up in CC_DST and CC_SRC2 as well.  COUT is non-NULL for CCMP, and will
 * be used for the output CC_SRC if COND is true; it is NULL for CTEST and
 * will result in CC_SRC==0 (resulting in CF=AF=OF=0) is COND is true.
 */
static void gen_dfv_movcond(DisasContext *s, X86DecodedInsn *decode, int cond, uint32_t dfv,
                            MemOp ot, TCGv cout)
{
    target_ulong dst, src, src2;
    CCPrepare cc = gen_prepare_cc(s, cond, NULL);

    /* ZF from dst */
    dst = (dfv & CC_Z) ? 0 : -1;

    /* CF is the high bit of SRC, OF the XOR of the high two bits */
    src = deposit64(0, (8 << ot) - 2, 1, !!(dfv & CC_O));
    src ^= (dfv & CC_C) ? -1 : 0;

    /*
     * SF is the high bit of SRC2, PF the parity of the low byte.  But also
     * ensure the value is nonzero if dfv requests zf=0.  This triggers the
     * optimization below in some extra cases (e.g. dfv == CC_P | CC_C).
     *
     * Note dst is either 0 or -1 so it has even parity.
     */
    src2 = dst & 3;
    src2 ^= (dfv & CC_P) ? 0 : 1;
    src2 ^= (dfv & CC_S) ? -1 : 0;

    if (cout) {
        decode->cc_src = cout;
        tcg_gen_movcond_tl(cc.cond, decode->cc_src, cc.reg, cc.reg2,
                           decode->cc_src, tcg_constant_tl(src));
    } else if (src) {
        decode->cc_src = tcg_temp_new();
        tcg_gen_movcond_tl(cc.cond, decode->cc_src, cc.reg, cc.reg2,
                           tcg_constant_tl(0), tcg_constant_tl(src));
    } else {
        decode->cc_src = tcg_constant_tl(0);
    }

    if (!!dst == !!src2) {
        /*
         * When an actual CMP or TEST result is stored, DST will be
         * equal to SRC2, and when the default flag value is stored,
         * only zero/nonzero matters for DST.  If DST and SRC2
         * are equally zero/non-zero, use the same value for both.
         */
        decode->cc_src2 = decode->cc_dst;
        dst = src2;
    } else {
        decode->cc_src2 = tcg_temp_new();
        tcg_gen_movcond_tl(cc.cond, decode->cc_src2, cc.reg, cc.reg2,
                           decode->cc_dst, tcg_constant_tl(src2));
    }
    tcg_gen_movcond_tl(cc.cond, decode->cc_dst, cc.reg, cc.reg2,
                       decode->cc_dst, tcg_constant_tl(dst));
}

static bool gen_ccmp_movcond(DisasContext *s, int cond, uint32_t dfv, MemOp ot)
{
    target_ulong op0, op1, max_int;

    assert(cond != CCMP_F);
    if (cond == CCMP_T) {
        return true;
    }

    /*
     * For some values of dfv, it's possible to overwrite operands
     * instead of using CC_OP_CCMP.  The weird "16"s are to set AF==0.
     */
    max_int = MAKE_64BIT_MASK(0, (8 << ot) - 1);
    switch(dfv) {
    case 0:
        op0 = 1, op1 = 0;
        break;
    case CC_P|CC_C:
        op0 = 1, op1 = -16;
        break;
    case CC_S:
        op0 = -3, op1 = 0;
        break;
    case CC_S|CC_P|CC_C:
        op0 = 0, op1 = 16;
        break;
    case CC_O:
        /*
         * While for >8-bit results -max_int has 1 in the lower byte, for 8-bit
         * results -max_int is 0x81, so it flips the parity flag.  Compensate
         * in op1.
         */
        op0 = -max_int, op1 = 16 + (ot == MO_8);
        break;
    case CC_O|CC_S|CC_P|CC_C:
        /* Same here. */
        op0 = max_int, op1 = -1 - (ot == MO_8);
        break;
    default:
        return false;
    }

    CCPrepare cc = gen_prepare_cc(s, cond, NULL);
    tcg_gen_movcond_tl(cc.cond, s->T0, cc.reg, cc.reg2, s->T0, tcg_constant_tl(op0));
    tcg_gen_movcond_tl(cc.cond, s->T1, cc.reg, cc.reg2, s->T1, tcg_constant_tl(op1));
    return true;
}

static void gen_SUB(DisasContext *s, X86DecodedInsn *decode);
static void gen_CMP(DisasContext *s, X86DecodedInsn *decode)
{
    int cond = (s->prefix & PREFIX_EVEX) ? s->evex4 & 0x0f : CCMP_T;
    uint32_t dfv = evex_to_eflags(s);
    MemOp ot = decode->op[1].ot;
    TCGv cout;

    if (cond == CCMP_F) {
        decode->cc_op = CC_OP_EFLAGS;
        decode->cc_src = tcg_constant_tl(dfv);
        return;
    }
    if (gen_ccmp_movcond(s, cond, dfv, ot)) {
        /* Including CCMP_T, aka "normal" CMP.  */
        gen_SUB(s, decode);
        return;
    }

    decode->cc_op = CC_OP_CCMPB + ot;
    decode->cc_dst = tcg_temp_new();
    cout = tcg_temp_new();
    tcg_gen_sub_tl(decode->cc_dst, s->T0, s->T1);

    /* Compute carry-out vector of subtraction.  */
    tcg_gen_xor_tl(cout, s->T1, decode->cc_dst);
    tcg_gen_xor_tl(s->T0, s->T0, s->T1);
    tcg_gen_and_tl(cout, cout, s->T0);
    tcg_gen_xor_tl(cout, cout, decode->cc_dst);

    /* src2 == dst if cond is true.  */
    gen_dfv_movcond(s, decode, cond, dfv, ot, cout);
}

/*
 * x86 makes a locked CMPXCHG a full barrier: it always writes the
 * destination, writing back the old value when the compare fails.  The
 * host's cmpxchg may make no write when the compare fails, and is then
 * no more than an acquire load on some hosts (Arm's CASAL), which
 * doesn't order earlier guest accesses before it.  So after a failed compare,
 * issue a full barrier and try again: the first attempt wrote nothing
 * and its result is dropped; the second, ordered after every earlier
 * access, is the one that counts.
 *
 * Not needed without CF_PARALLEL, where the cmpxchg is a load and a store
 * that always writes, nor on hosts whose ordinary accesses already have
 * x86's order (tcg_mo_needed): x86 and s390x, whose compare-and-swap is a
 * full barrier whether or not the compare succeeds.
 */
static bool gen_cmpxchg_retry(DisasContext *s)
{
    /*
     * Also with x-tso=acqrel.  There the failed compare's acquire load is
     * ordered after an earlier store-release, but not after a plain store:
     * a store promoted for a 16-byte crossing is a barrier and a plain
     * store, which the failed compare's load may pass.  No barrier after
     * the cmpxchg can order that load; the retry's barrier before the
     * second attempt does.  Not with x-tso=none, which orders nothing.
     */
    if (tcg_tso_mode == TCG_TSO_NONE) {
        return false;
    }
    return (tb_cflags(s->base.tb) & CF_PARALLEL) && tcg_mo_needed(TCG_MO_ALL);
}

/*
 * A locked CMPXCHG writes its destination even when the compare fails.
 * User mode's parallel compare-and-swap is the host's own, which may not
 * (a load- and store-exclusive loop stores nothing), and then doesn't
 * fault on a page that isn't writable: after a failed compare, probe for
 * the write.  The serial one stores unconditionally, and system mode's
 * probes for a write first.  A misaligned operand leaves for the serial
 * step before this.
 */
static bool cmpxchg_needs_probe(DisasContext *s)
{
#ifdef CONFIG_USER_ONLY
    return tb_cflags(s->base.tb) & CF_PARALLEL;
#else
    return false;
#endif
}

static void gen_cmpxchg_probe(DisasContext *s, MemOp mop)
{
    gen_helper_cmpxchg_probe(tcg_env, s->A0,
                             tcg_constant_i32(memop_size(mop)),
                             tcg_constant_i32(s->mem_index));
}

static void gen_cmpxchg_locked_tl(DisasContext *s, TCGv oldv, TCGv cmpv,
                                  TCGv newv, MemOp mop)
{
    tcg_gen_atomic_cmpxchg_tl(oldv, s->A0, cmpv, newv, s->mem_index, mop);
    if (gen_cmpxchg_retry(s)) {
        TCGLabel *done = gen_new_label();

        tcg_gen_brcond_tl(TCG_COND_EQ, oldv, cmpv, done);
        tcg_gen_mb(TCG_MO_ALL | TCG_BAR_SC);
        tcg_gen_atomic_cmpxchg_tl(oldv, s->A0, cmpv, newv, s->mem_index, mop);
        gen_set_label(done);
    }
    if (cmpxchg_needs_probe(s)) {
        TCGLabel *ok = gen_new_label();

        tcg_gen_brcond_tl(TCG_COND_EQ, oldv, cmpv, ok);
        gen_cmpxchg_probe(s, mop);
        gen_set_label(ok);
    }
}

static void gen_cmpxchg_locked_i64(DisasContext *s, TCGv_i64 oldv,
                                   TCGv_i64 cmpv, TCGv_i64 newv, MemOp mop)
{
    tcg_gen_atomic_cmpxchg_i64(oldv, s->A0, cmpv, newv, s->mem_index, mop);
    if (gen_cmpxchg_retry(s)) {
        TCGLabel *done = gen_new_label();

        tcg_gen_brcond_i64(TCG_COND_EQ, oldv, cmpv, done);
        tcg_gen_mb(TCG_MO_ALL | TCG_BAR_SC);
        tcg_gen_atomic_cmpxchg_i64(oldv, s->A0, cmpv, newv, s->mem_index, mop);
        gen_set_label(done);
    }
    if (cmpxchg_needs_probe(s)) {
        TCGLabel *ok = gen_new_label();

        tcg_gen_brcond_i64(TCG_COND_EQ, oldv, cmpv, ok);
        gen_cmpxchg_probe(s, mop);
        gen_set_label(ok);
    }
}

#ifdef TARGET_X86_64
static void gen_cmpxchg_locked_i128(DisasContext *s, TCGv_i128 oldv,
                                    TCGv_i128 cmpv, TCGv_i128 newv, MemOp mop)
{
    tcg_gen_atomic_cmpxchg_i128(oldv, s->A0, cmpv, newv, s->mem_index, mop);
    if (gen_cmpxchg_retry(s)) {
        TCGLabel *done = gen_new_label();
        TCGv_i64 lo = tcg_temp_new_i64();
        TCGv_i64 hi = tcg_temp_new_i64();
        TCGv_i64 cmp_lo = tcg_temp_new_i64();
        TCGv_i64 cmp_hi = tcg_temp_new_i64();

        tcg_gen_extr_i128_i64(lo, hi, oldv);
        tcg_gen_extr_i128_i64(cmp_lo, cmp_hi, cmpv);
        tcg_gen_xor_i64(lo, lo, cmp_lo);
        tcg_gen_xor_i64(hi, hi, cmp_hi);
        tcg_gen_or_i64(lo, lo, hi);
        tcg_gen_brcondi_i64(TCG_COND_EQ, lo, 0, done);
        tcg_gen_mb(TCG_MO_ALL | TCG_BAR_SC);
        tcg_gen_atomic_cmpxchg_i128(oldv, s->A0, cmpv, newv,
                                    s->mem_index, mop);
        gen_set_label(done);
    }
    if (cmpxchg_needs_probe(s)) {
        TCGLabel *ok = gen_new_label();
        TCGv_i64 lo = tcg_temp_new_i64();
        TCGv_i64 hi = tcg_temp_new_i64();
        TCGv_i64 cmp_lo = tcg_temp_new_i64();
        TCGv_i64 cmp_hi = tcg_temp_new_i64();

        tcg_gen_extr_i128_i64(lo, hi, oldv);
        tcg_gen_extr_i128_i64(cmp_lo, cmp_hi, cmpv);
        tcg_gen_xor_i64(lo, lo, cmp_lo);
        tcg_gen_xor_i64(hi, hi, cmp_hi);
        tcg_gen_or_i64(lo, lo, hi);
        tcg_gen_brcondi_i64(TCG_COND_EQ, lo, 0, ok);
        gen_cmpxchg_probe(s, mop);
        gen_set_label(ok);
    }
}
#endif

static void gen_CMPccXADD(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *label_top = gen_new_label();
    TCGv oldv = tcg_temp_new();
    TCGv newv = tcg_temp_new();
    TCGv cmpv = tcg_temp_new();
    TCGCond cond;

    TCGv cmp_lhs, cmp_rhs;
    MemOp ot, ot_full;

    int jcc_op = (decode->b >> 1) & 7;
    static const TCGCond cond_table[8] = {
        [JCC_O] = TCG_COND_LT,  /* test sign bit by comparing against 0 */
        [JCC_B] = TCG_COND_LTU,
        [JCC_Z] = TCG_COND_EQ,
        [JCC_BE] = TCG_COND_LEU,
        [JCC_S] = TCG_COND_LT,  /* test sign bit by comparing against 0 */
        [JCC_P] = TCG_COND_TSTEQ,  /* even parity - tests low bit of popcount */
        [JCC_L] = TCG_COND_LT,
        [JCC_LE] = TCG_COND_LE,
    };

    cond = cond_table[jcc_op];
    if (decode->b & 1) {
        cond = tcg_invert_cond(cond);
    }

    ot = decode->op[0].ot;
    ot_full = ot | MO_LE;
    if (jcc_op >= JCC_S) {
        /*
         * Sign-extend values before subtracting for S, P (zero/sign extension
         * does not matter there) L, LE and their inverses.
         */
        ot_full |= MO_SIGN;
    }

    tcg_gen_ext_tl(cmpv, cpu_regs[decode->op[1].n], ot_full);

    /*
     * Cmpxchg loop starts here.
     * - s->T1: addition operand (from decoder)
     * - s->A0: dest address (from decoder)
     * - s->cc_srcT: memory operand (lhs for comparison)
     * - cmpv: rhs for comparison
     */
    s->cc_srcT = tcg_temp_new();
    gen_set_label(label_top);
    gen_op_ld_v(s, ot_full, s->cc_srcT, s->A0);
    tcg_gen_sub_tl(s->T0, s->cc_srcT, cmpv);

    /* Compute the comparison result by hand, to avoid clobbering cc_*.  */
    switch (jcc_op) {
    case JCC_O:
        /* (src1 ^ src2) & (src1 ^ dst). newv is only used here for a moment */
        cmp_lhs = tcg_temp_new(), cmp_rhs = tcg_constant_tl(0);
        tcg_gen_xor_tl(newv, s->cc_srcT, s->T0);
        tcg_gen_xor_tl(cmp_lhs, s->cc_srcT, cmpv);
        tcg_gen_and_tl(cmp_lhs, cmp_lhs, newv);
        tcg_gen_sextract_tl(cmp_lhs, cmp_lhs, 0, 8 << ot);
        break;

    case JCC_P:
        cmp_lhs = tcg_temp_new(), cmp_rhs = tcg_constant_tl(1);
        tcg_gen_ext8u_tl(cmp_lhs, s->T0);
        tcg_gen_ctpop_tl(cmp_lhs, cmp_lhs);
        break;

    case JCC_S:
        cmp_lhs = tcg_temp_new(), cmp_rhs = tcg_constant_tl(0);
        tcg_gen_sextract_tl(cmp_lhs, s->T0, 0, 8 << ot);
        break;

    default:
        cmp_lhs = s->cc_srcT, cmp_rhs = cmpv;
        break;
    }

    /* Compute new value: if condition does not hold, just store back s->cc_srcT */
    tcg_gen_add_tl(newv, s->cc_srcT, s->T1);
    tcg_gen_movcond_tl(cond, newv, cmp_lhs, cmp_rhs, newv, s->cc_srcT);
    tcg_gen_atomic_cmpxchg_tl(oldv, s->A0, s->cc_srcT, newv, s->mem_index, ot_full);

    /*
     * Try again until the cmpxchg succeeds, also when the condition is
     * false and the store writes back the value loaded: x86 always writes
     * the destination, and that locked write orders the insn as a full
     * barrier.  The load at label_top is not ordered after earlier
     * stores, and a failed cmpxchg makes no write (gen_cmpxchg_retry).
     */
    tcg_gen_brcond_tl(TCG_COND_NE, oldv, s->cc_srcT, label_top);

    /* Store old value to registers only after a successful store.  */
    gen_writeback(s, decode, 1, s->cc_srcT);

    decode->cc_dst = s->T0;
    decode->cc_src = cmpv;
    decode->cc_op = CC_OP_SUBB + ot;
}

static void gen_CMPS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->b & 1 ? s->dflag : MO_8;
    gen_repz_nz(s, ot, gen_cmps);
}

static void gen_CMPXCHG(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[2].ot;
    TCGv cmpv = tcg_temp_new();
    TCGv oldv = tcg_temp_new();
    TCGv newv = s->T1;
    TCGv dest;

    tcg_gen_ext_tl(cmpv, cpu_regs[R_EAX], ot);
    if (s->prefix & PREFIX_LOCK) {
        gen_cmpxchg_locked_tl(s, oldv, cmpv, newv, ot | MO_LE);
    } else {
        tcg_gen_ext_tl(oldv, s->T0, ot);
        if (decode->op[0].has_ea) {
            /*
             * Perform an unconditional store cycle like physical cpu;
             * must be before changing accumulator to ensure
             * idempotency if the store faults and the instruction
             * is restarted
             */
            tcg_gen_movcond_tl(TCG_COND_EQ, newv, oldv, cmpv, newv, oldv);
            gen_op_st_v(s, ot, newv, s->A0);
        } else {
            /*
             * Unlike the memory case, where "the destination operand receives
             * a write cycle without regard to the result of the comparison",
             * rm must not be touched altogether if the write fails, including
             * not zero-extending it on 64-bit processors.  So, precompute
             * the result of a successful writeback and perform the movcond
             * directly on cpu_regs.  In case rm is part of RAX, note that this
             * movcond and the one below are mutually exclusive.
             */
            dest = gen_op_deposit_reg_v(s, ot, decode->op[0].n, newv, newv);
            tcg_gen_movcond_tl(TCG_COND_EQ, dest, oldv, cmpv, newv, dest);
        }
        decode->op[0].unit = X86_OP_SKIP;
    }

    /* Write RAX only if the cmpxchg fails.  */
    dest = gen_op_deposit_reg_v(s, ot, R_EAX, s->T0, oldv);
    tcg_gen_movcond_tl(TCG_COND_NE, dest, oldv, cmpv, s->T0, dest);

    s->cc_srcT = cmpv;
    decode->cc_dst = tcg_temp_new();
    decode->cc_src = oldv;
    decode->cc_op = CC_OP_SUBB + ot;

    tcg_gen_sub_tl(decode->cc_dst, cmpv, oldv);
}

static void gen_CMPXCHG16B(DisasContext *s, X86DecodedInsn *decode)
{
#ifdef TARGET_X86_64
    MemOp mop = MO_LE | MO_128 | MO_ALIGN;
    TCGv_i64 t0, t1;
    TCGv_i128 cmp, val, old;

    cmp = tcg_temp_new_i128();
    val = tcg_temp_new_i128();
    /* A retry after a failed compare needs the new value again. */
    if ((s->prefix & PREFIX_LOCK) && gen_cmpxchg_retry(s)) {
        old = tcg_temp_new_i128();
    } else {
        old = val;
    }
    tcg_gen_concat_i64_i128(cmp, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    tcg_gen_concat_i64_i128(val, cpu_regs[R_EBX], cpu_regs[R_ECX]);

    /* Only require atomic with LOCK; non-parallel handled in generator. */
    if (s->prefix & PREFIX_LOCK) {
        gen_cmpxchg_locked_i128(s, old, cmp, val, mop);
    } else {
        tcg_gen_nonatomic_cmpxchg_i128(old, s->A0, cmp, val, s->mem_index, mop);
    }

    tcg_gen_extr_i128_i64(s->T0, s->T1, old);

    /* Determine success after the fact. */
    t0 = tcg_temp_new_i64();
    t1 = tcg_temp_new_i64();
    tcg_gen_xor_i64(t0, s->T0, cpu_regs[R_EAX]);
    tcg_gen_xor_i64(t1, s->T1, cpu_regs[R_EDX]);
    tcg_gen_or_i64(t0, t0, t1);

    /* Update Z. */
    gen_compute_eflags(s);
    tcg_gen_setcondi_i64(TCG_COND_EQ, t0, t0, 0);
    tcg_gen_deposit_tl(cpu_cc_src, cpu_cc_src, t0, ctz32(CC_Z), 1);

    /*
     * Extract the result values for the register pair.  We may do this
     * unconditionally, because on success (Z=1), the old value matches
     * the previous value in RDX:RAX.
     */
    tcg_gen_mov_i64(cpu_regs[R_EAX], s->T0);
    tcg_gen_mov_i64(cpu_regs[R_EDX], s->T1);
#else
    abort();
#endif
}

static void gen_CMPXCHG8B(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 cmp, val, old;
    TCGv Z;

    cmp = tcg_temp_new_i64();
    val = tcg_temp_new_i64();
    old = tcg_temp_new_i64();

    /* Construct the comparison values from the register pair. */
    tcg_gen_concat_tl_i64(cmp, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    tcg_gen_concat_tl_i64(val, cpu_regs[R_EBX], cpu_regs[R_ECX]);

    /* Only require atomic with LOCK; non-parallel handled in generator. */
    if (s->prefix & PREFIX_LOCK) {
        gen_cmpxchg_locked_i64(s, old, cmp, val, MO_LEUQ);
    } else {
        tcg_gen_nonatomic_cmpxchg_i64(old, s->A0, cmp, val,
                                      s->mem_index, MO_LEUQ);
    }

    /* Compute the required value of Z. */
    tcg_gen_setcond_i64(TCG_COND_EQ, cmp, old, cmp);
    Z = tcg_temp_new();
    tcg_gen_trunc_i64_tl(Z, cmp);

    /*
     * Extract the result values for the register pair.
     * For 32-bit, we may do this unconditionally, because on success (Z=1),
     * the old value matches the previous value in EDX:EAX.  For x86_64,
     * the store must be conditional, because we must leave the source
     * registers unchanged on success, and zero-extend the writeback
     * on failure (Z=0).
     */
    if (TARGET_LONG_BITS == 32) {
        tcg_gen_extr_i64_tl(cpu_regs[R_EAX], cpu_regs[R_EDX], old);
    } else {
        TCGv zero = tcg_constant_tl(0);

        tcg_gen_extr_i64_tl(s->T0, s->T1, old);
        tcg_gen_movcond_tl(TCG_COND_EQ, cpu_regs[R_EAX], Z, zero,
                           s->T0, cpu_regs[R_EAX]);
        tcg_gen_movcond_tl(TCG_COND_EQ, cpu_regs[R_EDX], Z, zero,
                           s->T1, cpu_regs[R_EDX]);
    }

    /* Update Z. */
    gen_compute_eflags(s);
    tcg_gen_deposit_tl(cpu_cc_src, cpu_cc_src, Z, ctz32(CC_Z), 1);
}

static void gen_CPUID(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_cpuid(tcg_env);
    /*
     * CPUID serializes instruction fetch: code stored before it, by this
     * thread or another, runs after it.  When TBs check their code at
     * entry, the next instruction starts a TB, which checks it, and the
     * barrier orders that check after the guest's earlier loads.
     */
    if (translator_smc_check()) {
        tcg_gen_mb(TCG_MO_ALL | TCG_BAR_SC);
        s->base.is_jmp = DISAS_EOB_NEXT;
    }
}

static void gen_CRC32(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[2].ot;
    TCGv_i32 tmp;

    /*
     * x-crypto: CRC32 is the CRC-32C of the source's size, the operand
     * already loaded (and a high-byte register extracted) into T1.
     */
    if (tcg_crypto && tcg_op_supported(INDEX_op_crc32c, TCG_TYPE_TL, 0)) {
        tcg_gen_crc32c_tl(s->T0, s->T0, s->T1, ot);
        return;
    }
    tmp = tcg_temp_new_i32();
    tcg_gen_trunc_tl_i32(tmp, s->T0);
    gen_helper_crc32(s->T0, tmp, s->T1, tcg_constant_i32(8 << ot));
}

static void gen_CVTPI2Px(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_enter_mmx(tcg_env);
    if (s->prefix & PREFIX_DATA) {
        gen_helper_cvtpi2pd(tcg_env, OP_PTR0, OP_PTR2);
    } else {
        gen_helper_cvtpi2ps(tcg_env, OP_PTR0, OP_PTR2);
    }
}

static void gen_CVTPx2PI(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_enter_mmx(tcg_env);
    if (s->prefix & PREFIX_DATA) {
        gen_helper_cvtpd2pi(tcg_env, OP_PTR0, OP_PTR2);
    } else {
        gen_helper_cvtps2pi(tcg_env, OP_PTR0, OP_PTR2);
    }
}

static void gen_CVTTPx2PI(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_enter_mmx(tcg_env);
    if (s->prefix & PREFIX_DATA) {
        gen_helper_cvttpd2pi(tcg_env, OP_PTR0, OP_PTR2);
    } else {
        gen_helper_cvttps2pi(tcg_env, OP_PTR0, OP_PTR2);
    }
}

static void gen_CWD(DisasContext *s, X86DecodedInsn *decode)
{
    int shift = 8 << decode->op[0].ot;

    tcg_gen_sextract_tl(s->T0, s->T0, shift - 1, 1);
}

static void gen_DAA(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_helper_daa(tcg_env);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static void gen_DAS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_helper_das(tcg_env);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static void gen_DEC(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    tcg_gen_movi_tl(s->T1, -1);
    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_add_fetch_tl(s->T0, s->A0, s->T1,
                                    s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_add_tl(s->T0, s->T0, s->T1);
    }
    prepare_update_cc_incdec(decode, s, CC_OP_DECB + ot);
}

static void gen_DIV(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    switch(ot) {
    case MO_8:
        gen_helper_divb_AL(tcg_env, s->T0);
        break;
    case MO_16:
        gen_helper_divw_AX(tcg_env, s->T0);
        break;
    case MO_32:
        gen_helper_divl_EAX(tcg_env, s->T0);
        break;
#ifdef TARGET_X86_64
    case MO_64:
        gen_helper_divq_EAX(tcg_env, s->T0);
        break;
#endif
    default:
        g_assert_not_reached();
    }
}

static void gen_EMMS(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_check_cr0_mmx(s)) {
        return;
    }
    gen_helper_emms(tcg_env);
}

static void gen_ENTER(DisasContext *s, X86DecodedInsn *decode)
{
   gen_enter(s, decode->op[1].imm, decode->op[2].imm);
}

static void gen_EXTRQ_i(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 length = tcg_constant_i32(decode->immediate & 63);
    TCGv_i32 index = tcg_constant_i32((decode->immediate >> 8) & 63);

    gen_helper_extrq_i(tcg_env, OP_PTR0, index, length);
}

static void gen_EXTRQ_r(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_extrq_r(tcg_env, OP_PTR0, OP_PTR2);
}

static void gen_FXRSTOR(DisasContext *s, X86DecodedInsn *decode)
{
    if ((s->flags & HF_EM_MASK) || (s->flags & HF_TS_MASK)) {
        gen_NM_exception(s);
    } else {
        gen_check_cr0_fp(s, HF_EM_MASK | HF_TS_MASK, false, EXCP07_PREX);
        gen_helper_fxrstor(tcg_env, s->A0);
    }
}

static void gen_FXSAVE(DisasContext *s, X86DecodedInsn *decode)
{
    if ((s->flags & HF_EM_MASK) || (s->flags & HF_TS_MASK)) {
        gen_NM_exception(s);
    } else {
        gen_check_cr0_fp(s, HF_EM_MASK | HF_TS_MASK, false, EXCP07_PREX);
        gen_helper_fxsave(tcg_env, s->A0);
    }
}

static void gen_HLT(DisasContext *s, X86DecodedInsn *decode)
{
#ifdef CONFIG_SYSTEM_ONLY
    gen_update_cc_op(s);
    gen_update_eip_next(s);
    gen_helper_hlt(tcg_env);
    s->base.is_jmp = DISAS_NORETURN;
#endif
}

static void gen_IDIV(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    switch(ot) {
    case MO_8:
        gen_helper_idivb_AL(tcg_env, s->T0);
        break;
    case MO_16:
        gen_helper_idivw_AX(tcg_env, s->T0);
        break;
    case MO_32:
        gen_helper_idivl_EAX(tcg_env, s->T0);
        break;
#ifdef TARGET_X86_64
    case MO_64:
        gen_helper_idivq_EAX(tcg_env, s->T0);
        break;
#endif
    default:
        g_assert_not_reached();
    }
}

static void gen_IMUL3(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv cc_src_rhs;

    switch (ot) {
    case MO_16:
        /* s->T0 already sign-extended */
        tcg_gen_ext16s_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        /* Compare the full result to the extension of the truncated result.  */
        tcg_gen_ext16s_tl(s->T1, s->T0);
        cc_src_rhs = s->T0;
        break;

    case MO_32:
#ifdef TARGET_X86_64
        /*
         * This produces fewer TCG ops, and better code if flags are needed.
         * s->T0 is already sign-extended.
         */
        tcg_gen_ext32s_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        /* Compare the full result to the extension of the truncated result.  */
        tcg_gen_ext32s_tl(s->T1, s->T0);
        cc_src_rhs = s->T0;
        break;

    case MO_64:
#endif
        cc_src_rhs = tcg_temp_new();
        tcg_gen_muls2_tl(s->T0, cc_src_rhs, s->T0, s->T1);
        /* Compare the high part to the sign bit of the truncated result */
        tcg_gen_sari_tl(s->T1, s->T0, TARGET_LONG_BITS - 1);
        break;

    default:
        g_assert_not_reached();
    }

    tcg_gen_sub_tl(s->T1, s->T1, cc_src_rhs);
    prepare_update2_cc(decode, s, CC_OP_MULB + ot);
}

static void gen_IMUL(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;
    TCGv cc_src_rhs;

    switch (ot) {
    case MO_8:
        /* s->T0 already sign-extended */
        tcg_gen_ext8s_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        gen_op_mov_reg_v(s, MO_16, R_EAX, s->T0);
        /* Compare the full result to the extension of the truncated result.  */
        tcg_gen_ext8s_tl(s->T1, s->T0);
        cc_src_rhs = s->T0;
        break;

    case MO_16:
        /* s->T0 already sign-extended */
        tcg_gen_ext16s_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        gen_op_mov_reg_v(s, MO_16, R_EAX, s->T0);
        tcg_gen_shri_tl(s->T1, s->T0, 16);
        gen_op_mov_reg_v(s, MO_16, R_EDX, s->T1);
        /* Compare the full result to the extension of the truncated result.  */
        tcg_gen_ext16s_tl(s->T1, s->T0);
        cc_src_rhs = s->T0;
        break;

    case MO_32:
#ifdef TARGET_X86_64
        /* s->T0 already sign-extended */
        tcg_gen_ext32s_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        tcg_gen_ext32u_tl(cpu_regs[R_EAX], s->T0);
        tcg_gen_shri_tl(cpu_regs[R_EDX], s->T0, 32);
        /* Compare the full result to the extension of the truncated result.  */
        tcg_gen_ext32s_tl(s->T1, s->T0);
        cc_src_rhs = s->T0;
        break;

    case MO_64:
#endif
        tcg_gen_muls2_tl(s->T0, cpu_regs[R_EDX], s->T0, s->T1);
        tcg_gen_mov_tl(cpu_regs[R_EAX], s->T0);

        /* Compare the high part to the sign bit of the truncated result */
        tcg_gen_negsetcondi_tl(TCG_COND_LT, s->T1, s->T0, 0);
        cc_src_rhs = cpu_regs[R_EDX];
        break;

    default:
        g_assert_not_reached();
    }

    tcg_gen_sub_tl(s->T1, s->T1, cc_src_rhs);
    prepare_update2_cc(decode, s, CC_OP_MULB + ot);
}

static void gen_IN(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv_i32 port = tcg_temp_new_i32();

    tcg_gen_trunc_tl_i32(port, s->T0);
    tcg_gen_ext16u_i32(port, port);
    if (!gen_check_io(s, ot, port, SVM_IOIO_TYPE_MASK)) {
        return;
    }
    translator_io_start(&s->base);
    gen_helper_in_func(ot, s->T0, port);
    gen_writeback(s, decode, 0, s->T0);
    gen_bpt_io(s, port, ot);
}

static void gen_INC(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    tcg_gen_movi_tl(s->T1, 1);
    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_add_fetch_tl(s->T0, s->A0, s->T1,
                                    s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_add_tl(s->T0, s->T0, s->T1);
    }
    prepare_update_cc_incdec(decode, s, CC_OP_INCB + ot);
}

static void gen_INS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->b & 1 ? mo_ins_outs(s) : MO_8;
    TCGv_i32 port = tcg_temp_new_i32();

    tcg_gen_trunc_tl_i32(port, s->T0);
    tcg_gen_ext16u_i32(port, port);
    if (!gen_check_io(s, ot, port,
                      SVM_IOIO_TYPE_MASK | SVM_IOIO_STR_MASK)) {
        return;
    }

    translator_io_start(&s->base);
    gen_repz(s, ot, gen_ins);
}

static void gen_INSERTQ_i(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 length = tcg_constant_i32(decode->immediate & 63);
    TCGv_i32 index = tcg_constant_i32((decode->immediate >> 8) & 63);

    gen_helper_insertq_i(tcg_env, OP_PTR0, OP_PTR1, index, length);
}

static void gen_INSERTQ_r(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_insertq_r(tcg_env, OP_PTR0, OP_PTR2);
}

static void gen_INT(DisasContext *s, X86DecodedInsn *decode)
{
    gen_interrupt(s, decode->immediate);
}

static void gen_INT1(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_next(s);
    gen_helper_icebp(tcg_env);
    s->base.is_jmp = DISAS_NORETURN;
}

static void gen_INT3(DisasContext *s, X86DecodedInsn *decode)
{
    gen_interrupt(s, EXCP03_INT3);
}

static void gen_INTO(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_into(tcg_env, cur_insn_len_i32(s));
}

static void gen_INVPCID(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 desc, addr;

    if (!check_cpl0(s)) {
        return;
    }
    desc = tcg_temp_new_i64();
    addr = tcg_temp_new_i64();
    tcg_gen_qemu_ld_i64(desc, s->A0, s->mem_index, MO_LEUQ);
    gen_add_A0_im(s, 8);
    tcg_gen_qemu_ld_i64(addr, s->A0, s->mem_index, MO_LEUQ);
    gen_helper_invpcid(tcg_env, s->T0, desc, addr);
    s->base.is_jmp = DISAS_EOB_NEXT;
}

static void gen_IRET(DisasContext *s, X86DecodedInsn *decode)
{
    if (!PE(s) || VM86(s)) {
        gen_helper_iret_real(tcg_env, tcg_constant_i32(s->dflag - 1));
    } else {
        gen_helper_iret_protected(tcg_env, tcg_constant_i32(s->dflag - 1),
                                  eip_next_i32(s));
    }
    assume_cc_op(s, CC_OP_EFLAGS);
    s->base.is_jmp = DISAS_EOB_ONLY;
}

static void gen_Jcc(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *taken = gen_new_label();

    if (gen_jcc_checked_backedge(s, decode->b & 0xf, decode->immediate)) {
        return;
    }
    gen_bnd_jmp(s);
    if (gen_jmp_rel_loops(s, s->dflag, decode->immediate)) {
        /*
         * The jump closes a loop within the TB: leave on the inverse
         * condition, so that going round again falls through to the
         * back edge (one taken branch per iteration instead of two).
         */
        gen_jcc(s, (decode->b & 0xf) ^ 1, taken);
        gen_jmp_rel(s, s->dflag, decode->immediate, 0);
        gen_set_label(taken);
        gen_jmp_rel_csize(s, 0, 1);
        return;
    }
    gen_jcc(s, decode->b & 0xf, taken);
    gen_conditional_jump_labels(s, decode->immediate, NULL, taken);
}

static void gen_JCXZ(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *taken = gen_new_label();

    gen_update_cc_op(s);
    gen_op_jz_ecx(s, taken);
    gen_conditional_jump_labels(s, decode->immediate, NULL, taken);
}

static void gen_JMP(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op_exit(s);
    gen_jmp_rel(s, s->dflag, decode->immediate, 0);
}

/*
 * A jump or call through a pointer at a constant address (a PLT stub's
 * jmp *slot(%rip), call *slot(%rip), i386's jmp *slot): if the pointer
 * still holds its value at translation time, leave directly to it
 * (translator_ptr_guard).  s->T0 holds the loaded pointer.  Returns false
 * where that doesn't apply.
 */
static bool gen_JMP_m_guarded(DisasContext *s, X86DecodedInsn *decode)
{
    /* JMP_m and CALL_m read their operand as op[1]. */
    X86DecodedOp *op = &decode->op[1];
    MemOp ot = CODE64(s) ? MO_64 : MO_32;
    int seg = s->override >= 0 ? s->override : decode->mem.def_seg;
    target_ulong addr;
    uint64_t val;
    bool rs_call, rs_ret, jmp_direct;
    TCGLabel *miss;

    /* The direct exit goes to the value as a linear address: flat code. */
    if (!op->has_ea || op->ot != ot || s->aflag != ot || !s->jmp_opt ||
        (!CODE64(s) && !CODE32(s)) || s->cs_base ||
        decode->mem.index >= 0 ||
        decode->mem.base != (CODE64(s) ? -2 : -1) ||
        seg >= R_FS || (seg >= 0 && ADDSEG(s))) {
        return false;
    }
    addr = CODE64(s) ? decode->mem.disp : (uint32_t)decode->mem.disp;
    if (!translator_ptr_guard(&s->base, s->base.pc_next, addr, ot | MO_LE,
                              &val)) {
        return false;
    }

    miss = gen_new_label();
    gen_bnd_jmp(s);
    gen_update_cc_op(s);
    tcg_gen_brcondi_tl(TCG_COND_NE, s->T0, val, miss);

    /* What the direct exit consumes, the miss path needs again. */
    rs_call = s->rs_call;
    rs_ret = s->rs_ret;
    jmp_direct = s->jmp_direct;
    gen_jmp_rel(s, ot, val - s->pc, 0);
    s->rs_call = rs_call;
    s->rs_ret = rs_ret;
    s->jmp_direct = jmp_direct;
    /* The direct exit's goto_tb slots are taken: land through the lookup. */
    s->rs_land_unlinked = true;

    /*
     * The pointer as loaded, not read again: a CALL's push may have
     * overwritten it since.
     */
    gen_set_label(miss);
    translator_gen_ptr_respec(&s->base, s->base.pc_next);
    gen_op_jmp_v(s, s->T0);
    s->base.is_jmp = DISAS_JUMP;
    return true;
}

static void gen_JMP_m(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_JMP_m_guarded(s, decode)) {
        return;
    }
    gen_op_jmp_v(s, s->T0);
    gen_bnd_jmp(s);
    s->base.is_jmp = DISAS_JUMP;
}

static void gen_JMPF(DisasContext *s, X86DecodedInsn *decode)
{
    gen_far_jmp(s);
}

static void gen_JMPF_m(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    gen_op_ld_v(s, ot, s->T0, s->A0);
    gen_add_A0_im(s, 1 << ot);
    gen_op_ld_v(s, MO_16, s->T1, s->A0);
    gen_far_jmp(s);
}

static void gen_LAHF(DisasContext *s, X86DecodedInsn *decode)
{
    if (CODE64(s) && !(s->cpuid_ext3_features & CPUID_EXT3_LAHF_LM)) {
        return gen_illegal_opcode(s);
    }
    gen_compute_eflags(s);
    /* Note: gen_compute_eflags() only gives the condition codes */
    tcg_gen_ori_tl(s->T0, cpu_cc_src, 0x02);
    tcg_gen_deposit_tl(cpu_regs[R_EAX], cpu_regs[R_EAX], s->T0, 8, 8);
}

static void gen_LAR(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv result = tcg_temp_new();
    TCGv dest;

    gen_compute_eflags(s);
    gen_update_cc_op(s);
    gen_helper_lar(result, tcg_env, s->T0);

    /* Perform writeback here to skip it if ZF=0.  */
    decode->op[0].unit = X86_OP_SKIP;
    dest = gen_op_deposit_reg_v(s, ot, decode->op[0].n, result, result);
    tcg_gen_movcond_tl(TCG_COND_TSTNE, dest, cpu_cc_src, tcg_constant_tl(CC_Z),
                       result, dest);
}

static void gen_LDMXCSR(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 tmp = tcg_temp_new_i32();

    tcg_gen_trunc_tl_i32(tmp, s->T0);
    gen_helper_ldmxcsr(tcg_env, tmp);
}

static void gen_lxx_seg(DisasContext *s, X86DecodedInsn *decode, int seg)
{
    MemOp ot = decode->op[0].ot;

    /* Offset already in s->T0.  */
    gen_add_A0_im(s, 1 << ot);
    gen_op_ld_v(s, MO_16, s->T1, s->A0);

    /* load the segment here to handle exceptions properly */
    gen_movl_seg(s, seg, s->T1, false);
}

static void gen_LDS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_lxx_seg(s, decode, R_DS);
}

static void gen_LEA(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv ea = gen_lea_modrm_1(s, decode->mem, false);
    gen_lea_v_seg_dest(s, s->aflag, s->T0, ea, -1, -1);
}

static void gen_LEAVE(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);
    MemOp a_ot = mo_stacksize(s);
    bool old;

    gen_lea_ss_ofs(s, s->A0, cpu_regs[R_EBP], 0);
    old = gen_stack_private(true);
    gen_op_ld_v(s, d_ot, s->T0, s->A0);
    gen_stack_private(old);

    if (tcg_lean && a_ot == MO_64 && d_ot == MO_64) {
        /* The new stack pointer straight from the old frame pointer. */
        tcg_gen_addi_tl(cpu_regs[R_ESP], cpu_regs[R_EBP], 1 << d_ot);
        tcg_gen_mov_tl(cpu_regs[R_EBP], s->T0);
        return;
    }

    tcg_gen_addi_tl(s->T1, cpu_regs[R_EBP], 1 << d_ot);

    gen_op_mov_reg_v(s, d_ot, R_EBP, s->T0);
    gen_op_mov_reg_v(s, a_ot, R_ESP, s->T1);
}

static void gen_LES(DisasContext *s, X86DecodedInsn *decode)
{
    gen_lxx_seg(s, decode, R_ES);
}

static void gen_LFENCE(DisasContext *s, X86DecodedInsn *decode)
{
    s->fence_insn = true;
    tcg_gen_mb(TCG_MO_LD_LD | TCG_BAR_SC);
}

static void gen_LFS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_lxx_seg(s, decode, R_FS);
}

static void gen_LGS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_lxx_seg(s, decode, R_GS);
}

static void gen_LODS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->b & 1 ? s->dflag : MO_8;
    gen_repz(s, ot, gen_lods);
}

static void gen_LOOP(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *taken = gen_new_label();

    gen_update_cc_op(s);
    gen_op_add_reg_im(s, s->aflag, R_ECX, -1);
    gen_op_jnz_ecx(s, taken);
    gen_conditional_jump_labels(s, decode->immediate, NULL, taken);
}

static void gen_LOOPE(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *taken = gen_new_label();
    TCGLabel *not_taken = gen_new_label();

    gen_update_cc_op(s);
    gen_op_add_reg_im(s, s->aflag, R_ECX, -1);
    gen_op_jz_ecx(s, not_taken);
    gen_jcc(s, (JCC_Z << 1), taken); /* jz taken */
    gen_conditional_jump_labels(s, decode->immediate, not_taken, taken);
}

static void gen_LOOPNE(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *taken = gen_new_label();
    TCGLabel *not_taken = gen_new_label();

    gen_update_cc_op(s);
    gen_op_add_reg_im(s, s->aflag, R_ECX, -1);
    gen_op_jz_ecx(s, not_taken);
    gen_jcc(s, (JCC_Z << 1) | 1, taken); /* jnz taken */
    gen_conditional_jump_labels(s, decode->immediate, not_taken, taken);
}

static void gen_LSL(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv result = tcg_temp_new();
    TCGv dest;

    gen_compute_eflags(s);
    gen_update_cc_op(s);
    gen_helper_lsl(result, tcg_env, s->T0);

    /* Perform writeback here to skip it if ZF=0.  */
    decode->op[0].unit = X86_OP_SKIP;
    dest = gen_op_deposit_reg_v(s, ot, decode->op[0].n, result, result);
    tcg_gen_movcond_tl(TCG_COND_TSTNE, dest, cpu_cc_src, tcg_constant_tl(CC_Z),
                       result, dest);
}

static void gen_LSS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_lxx_seg(s, decode, R_SS);
}

static void gen_LZCNT(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* C bit (cc_src) is defined related to the input.  */
    decode->cc_src = tcg_temp_new();
    decode->cc_dst = s->T0;
    decode->cc_op = CC_OP_BMILGB + ot;
    tcg_gen_mov_tl(decode->cc_src, s->T0);

    /*
     * Reduce the target_ulong result by the number of zeros that
     * we expect to find at the top.
     */
    tcg_gen_clzi_tl(s->T0, s->T0, TARGET_LONG_BITS);
    tcg_gen_subi_tl(s->T0, s->T0, TARGET_LONG_BITS - (8 << ot));
}

static void gen_MFENCE(DisasContext *s, X86DecodedInsn *decode)
{
    s->fence_insn = true;
    tcg_gen_mb(TCG_MO_ALL | TCG_BAR_SC);
}

static void gen_MOV(DisasContext *s, X86DecodedInsn *decode)
{
    /* nothing to do! */
}
#define gen_NOP gen_MOV

/* What a compiler barrier leaves: with x-tso-volmeta, stores may need it. */
static void gen_NOP90(DisasContext *s, X86DecodedInsn *decode)
{
#ifdef CONFIG_USER_ONLY
    if (tcg_nop_barrier && tcg_tso_mode == TCG_TSO_ACQREL &&
        s->pc == s->base.pc_next + 1 &&
        tcg_nop_barrier(tcg_ctx->insn_pc)) {
        tcg_gen_mb(TCG_MO_ST_ST | TCG_BAR_SC);
    }
#endif
}

static void gen_MASKMOV(DisasContext *s, X86DecodedInsn *decode)
{
    gen_lea_v_seg(s, cpu_regs[R_EDI], R_DS, s->override);

    if (s->prefix & PREFIX_DATA) {
        gen_helper_maskmov_xmm(tcg_env, OP_PTR1, OP_PTR2, s->A0);
    } else {
        gen_helper_maskmov_mmx(tcg_env, OP_PTR1, OP_PTR2, s->A0);
    }
}

static void gen_MOVBE(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* M operand type does not load/store */
    if (decode->e.op0 == X86_TYPE_M) {
        tcg_gen_qemu_st_tl(s->T0, s->A0, s->mem_index, ot | MO_BE);
    } else if (decode->e.op1 == X86_TYPE_M) {
        tcg_gen_qemu_ld_tl(s->T0, s->A0, s->mem_index, ot | MO_BE);
#ifdef TARGET_X86_64
    } else if (ot == MO_64) {
        tcg_gen_bswap64_tl(s->T0, s->T0);
#endif
    } else if (ot == MO_32) {
        tcg_gen_bswap32_tl(s->T0, s->T0, TCG_BSWAP_OZ);
    } else {
        tcg_gen_bswap16_tl(s->T0, s->T0, TCG_BSWAP_OZ);
    }
}
#define gen_BSWAP gen_MOVBE

static void gen_MOVD_from(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[2].ot;

    switch (ot) {
    case MO_32:
#ifdef TARGET_X86_64
        tcg_gen_ld32u_tl(s->T0, tcg_env, decode->op[2].offset);
        break;
    case MO_64:
#endif
        tcg_gen_ld_tl(s->T0, tcg_env, decode->op[2].offset);
        break;
    default:
        abort();
    }
}

/*
 * Operand 0, an xmm register, = @t zero-extended from element size @ot.
 * With x-simd, built in a host vector register and stored in one piece:
 * clearing the register and then storing the element over it makes a
 * following 128-bit load of the register wait for two overlapping stores
 * of different sizes, which hosts don't forward from.
 */
static bool zext_to_xmm_vec(X86DecodedInsn *decode, MemOp ot)
{
    return decode->op[0].unit == X86_OP_SSE &&
           vint_can_direct(INDEX_op_insert_vec, ot);
}

static void gen_zext_to_xmm(DisasContext *s, X86DecodedInsn *decode,
                            MemOp ot, TCGv_i64 t)
{
    int vec_len = vector_len(s, decode);
    TCGv_vec v = tcg_temp_new_vec(TCG_TYPE_V128);

    if (tcg_can_emit_vec_op(INDEX_op_movz_vec, TCG_TYPE_V128, ot) > 0) {
        tcg_gen_movz_vec_i64(ot, v, t);
    } else {
        tcg_gen_insert_vec_i64(ot, v,
                               tcg_constant_vec(TCG_TYPE_V128, MO_64, 0),
                               t, 0);
    }
    tcg_gen_st_vec(v, tcg_env, decode->op[0].offset);
    if (vec_len > 16) {
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset + 16,
                             vec_len - 16, vec_len - 16, 0);
    }
}

static void gen_MOVD_to(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[2].ot;
    int vec_len = vector_len(s, decode);
    int lo_ofs = vector_elem_offset(&decode->op[0], ot, 0);

    if (zext_to_xmm_vec(decode, ot)) {
        TCGv_i64 t = tcg_temp_new_i64();

        tcg_gen_extu_tl_i64(t, s->T1);
        gen_zext_to_xmm(s, decode, ot, t);
        return;
    }
    tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);

    switch (ot) {
    case MO_32:
#ifdef TARGET_X86_64
        tcg_gen_st32_tl(s->T1, tcg_env, lo_ofs);
        break;
    case MO_64:
#endif
        tcg_gen_st_tl(s->T1, tcg_env, lo_ofs);
        break;
    default:
        g_assert_not_reached();
    }
}

static void gen_MOVDQ(DisasContext *s, X86DecodedInsn *decode)
{
    gen_store_sse(s, decode, decode->op[2].offset);
}

/*
 * With tcg_vint, PMOVMSKB/MOVMSKPS/MOVMSKPD: the sign bits of op2's elements
 * of size vece into T0.  Per 128-bit lane: bytes or dwords become 0/-1
 * masks, take a weight bit each from a 64-bit pattern repeated across the
 * vector, and pairwise adds gather them; qwords are extracted.
 */
static bool gen_vint_movmsk(DisasContext *s, X86DecodedInsn *decode,
                            unsigned vece)
{
    int lanes = vector_len(s, decode) / 16;
    TCGv_i64 acc, x;

    if (!tcg_vint || decode->op[2].unit != X86_OP_SSE
        || !vint_can_direct(INDEX_op_extract_vec, MO_64)
        || (vece == MO_8 && !(vint_can_direct(INDEX_op_addp_vec, MO_8)
                              && vint_can(INDEX_op_cmp_vec, MO_8)))
        || (vece == MO_32 && !(vint_can_direct(INDEX_op_addp_vec, MO_32)
                               && vint_can(INDEX_op_sari_vec, MO_32)))
        || (vece == MO_64 && !vint_can(INDEX_op_shri_vec, MO_64))) {
        return false;
    }
    acc = tcg_temp_new_i64();
    x = tcg_temp_new_i64();
    tcg_gen_movi_i64(acc, 0);
    for (int l = 0; l < lanes; l++) {
        TCGv_vec v = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec m = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(v, tcg_env, decode->op[2].offset + 16 * l);
        switch (vece) {
        case MO_8:
            tcg_gen_cmp_vec(TCG_COND_LT, MO_8, m, v,
                            tcg_constant_vec(TCG_TYPE_V128, MO_8, 0));
            tcg_gen_and_vec(MO_64, m, m,
                            tcg_constant_vec(TCG_TYPE_V128, MO_64,
                                             0x8040201008040201ull));
            for (int k = 0; k < 3; k++) {
                tcg_gen_addp_vec(MO_8, m, m, m);
            }
            /* bytes 0 and 1: the masks of bytes 0-7 and 8-15 */
            tcg_gen_extract_vec_i64(MO_16, x, m, 0);
            tcg_gen_shli_i64(x, x, 16 * l);
            break;
        case MO_32:
            tcg_gen_sari_vec(MO_32, m, v, 31);
            tcg_gen_and_vec(MO_64, m, m,
                            tcg_constant_vec(TCG_TYPE_V128, MO_64,
                                             0x0000000200000001ull));
            tcg_gen_addp_vec(MO_32, m, m, m);
            /* dwords 0 and 1: the masks of elements 0-1 and 2-3 */
            tcg_gen_extract_vec_i64(MO_64, x, m, 0);
            {
                TCGv_i64 hi = tcg_temp_new_i64();

                tcg_gen_shri_i64(hi, x, 30);
                tcg_gen_or_i64(x, x, hi);
            }
            tcg_gen_andi_i64(x, x, 0xf);
            tcg_gen_shli_i64(x, x, 4 * l);
            break;
        default:
            tcg_gen_shri_vec(MO_64, m, v, 63);
            {
                TCGv_i64 hi = tcg_temp_new_i64();

                tcg_gen_extract_vec_i64(MO_64, x, m, 0);
                tcg_gen_extract_vec_i64(MO_64, hi, m, 1);
                tcg_gen_shli_i64(hi, hi, 1);
                tcg_gen_or_i64(x, x, hi);
            }
            tcg_gen_shli_i64(x, x, 2 * l);
            break;
        }
        tcg_gen_or_i64(acc, acc, x);
    }
#ifdef TARGET_X86_64
    tcg_gen_mov_i64(s->T0, acc);
#else
    tcg_gen_extrl_i64_i32(s->T0, acc);
#endif
    return true;
}

static void gen_MOVMSK(DisasContext *s, X86DecodedInsn *decode)
{
    typeof(gen_helper_movmskps_ymm) *ps, *pd, *fn;
    TCGv_i32 tmp;

    if (gen_vint_movmsk(s, decode, s->prefix & PREFIX_DATA ? MO_64 : MO_32)) {
        return;
    }
    tmp = tcg_temp_new_i32();

    ps = s->vex_l ? gen_helper_movmskps_ymm : gen_helper_movmskps_xmm;
    pd = s->vex_l ? gen_helper_movmskpd_ymm : gen_helper_movmskpd_xmm;
    fn = s->prefix & PREFIX_DATA ? pd : ps;
    fn(tmp, tcg_env, OP_PTR2);
    tcg_gen_extu_i32_tl(s->T0, tmp);
}

static void gen_MOVQ(DisasContext *s, X86DecodedInsn *decode)
{
    /* MOVDQ2Q's destination is 64 bits, though it has a prefix. */
    int vec_len = decode->op[0].unit == X86_OP_MMX ? 8
                  : vector_len(s, decode);
    int lo_ofs = vector_elem_offset(&decode->op[0], MO_64, 0);
    TCGv_i64 t = tcg_temp_new_i64();

    tcg_gen_ld_i64(t, tcg_env, decode->op[2].offset);
    if (decode->op[0].has_ea) {
        tcg_gen_qemu_st_i64(t, s->A0, s->mem_index, MO_LEUQ);
    } else {
        /*
         * tcg_gen_gvec_dup_i64(MO_64, op0.offset, 8, vec_len, s->tmp1_64) would
         * seem to work, but it does not on big-endian platforms; the cleared parts
         * are always at higher addresses, but cross-endian emulation inverts the
         * byte order so that the cleared parts need to be at *lower* addresses.
         * Because oprsz is 8, we see this here even for SSE; but more in general,
         * it disqualifies using oprsz < maxsz to emulate VEX128.
         */
        if (zext_to_xmm_vec(decode, MO_64)) {
            gen_zext_to_xmm(s, decode, MO_64, t);
            return;
        }
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
        tcg_gen_st_i64(t, tcg_env, lo_ofs);
    }
}

static void gen_MOVq_dq(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_enter_mmx(tcg_env);
    /* Otherwise the same as any other movq.  */
    return gen_MOVQ(s, decode);
}

static void gen_MOVS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->b & 1 ? s->dflag : MO_8;
    gen_repz(s, ot, gen_movs);
}

static void gen_MUL(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    switch (ot) {
    case MO_8:
        /* s->T0 already zero-extended */
        tcg_gen_ext8u_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        gen_op_mov_reg_v(s, MO_16, R_EAX, s->T0);
        tcg_gen_andi_tl(s->T1, s->T0, 0xff00);
        decode->cc_dst = s->T0;
        decode->cc_src = s->T1;
        break;

    case MO_16:
        /* s->T0 already zero-extended */
        tcg_gen_ext16u_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        gen_op_mov_reg_v(s, MO_16, R_EAX, s->T0);
        tcg_gen_shri_tl(s->T1, s->T0, 16);
        gen_op_mov_reg_v(s, MO_16, R_EDX, s->T1);
        decode->cc_dst = s->T0;
        decode->cc_src = s->T1;
        break;

    case MO_32:
#ifdef TARGET_X86_64
        /* s->T0 already zero-extended */
        tcg_gen_ext32u_tl(s->T1, s->T1);
        tcg_gen_mul_tl(s->T0, s->T0, s->T1);
        tcg_gen_ext32u_tl(cpu_regs[R_EAX], s->T0);
        tcg_gen_shri_tl(cpu_regs[R_EDX], s->T0, 32);
        decode->cc_dst = cpu_regs[R_EAX];
        decode->cc_src = cpu_regs[R_EDX];
        break;

    case MO_64:
#endif
        tcg_gen_mulu2_tl(cpu_regs[R_EAX], cpu_regs[R_EDX], s->T0, s->T1);
        decode->cc_dst = cpu_regs[R_EAX];
        decode->cc_src = cpu_regs[R_EDX];
        break;

    default:
        g_assert_not_reached();
    }

    decode->cc_op = CC_OP_MULB + ot;
}

static void gen_MULX(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* low part of result in VEX.vvvv, high in MODRM */
    switch (ot) {
    case MO_32:
#ifdef TARGET_X86_64
        {
            TCGv_i32 t0 = tcg_temp_new_i32();
            TCGv_i32 t1 = tcg_temp_new_i32();

            tcg_gen_trunc_tl_i32(t0, s->T0);
            tcg_gen_trunc_tl_i32(t1, s->T1);
            tcg_gen_mulu2_i32(t0, t1, t0, t1);
            tcg_gen_extu_i32_tl(cpu_regs[s->vex_v], t0);
            tcg_gen_extu_i32_tl(s->T0, t1);
            break;
        }

    case MO_64:
#endif
        tcg_gen_mulu2_tl(cpu_regs[s->vex_v], s->T0, s->T0, s->T1);
        break;

    default:
        g_assert_not_reached();
    }
}

static void gen_NEG(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv oldv = tcg_temp_new();

    if (s->prefix & PREFIX_LOCK) {
        TCGv newv = tcg_temp_new();
        TCGv cmpv = tcg_temp_new();
        TCGLabel *label1 = gen_new_label();

        gen_set_label(label1);
        gen_op_ld_v(s, ot, oldv, s->A0);
        tcg_gen_neg_tl(newv, oldv);
        tcg_gen_atomic_cmpxchg_tl(cmpv, s->A0, oldv, newv,
                                  s->mem_index, ot | MO_LE);
        tcg_gen_brcond_tl(TCG_COND_NE, oldv, cmpv, label1);
    } else {
        tcg_gen_mov_tl(oldv, s->T0);
    }
    tcg_gen_neg_tl(s->T0, oldv);

    decode->cc_dst = s->T0;
    decode->cc_src = oldv;
    s->cc_srcT = tcg_constant_tl(0);
    decode->cc_op = CC_OP_SUBB + ot;
}

static void gen_NOT(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_movi_tl(s->T0, ~0);
        tcg_gen_atomic_xor_fetch_tl(s->T0, s->A0, s->T0,
                                    s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_not_tl(s->T0, s->T0);
    }
}

static void gen_OR(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_or_fetch_tl(s->T0, s->A0, s->T1,
                                   s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_or_tl(s->T0, s->T0, s->T1);
    }
    prepare_update1_cc(decode, s, CC_OP_LOGICB + ot);
}

static void gen_OUT(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;
    TCGv_i32 port = tcg_temp_new_i32();
    TCGv_i32 value = tcg_temp_new_i32();

    tcg_gen_trunc_tl_i32(port, s->T1);
    tcg_gen_ext16u_i32(port, port);
    if (!gen_check_io(s, ot, port, 0)) {
        return;
    }
    tcg_gen_trunc_tl_i32(value, s->T0);
    translator_io_start(&s->base);
    gen_helper_out_func(ot, port, value);
    gen_bpt_io(s, port, ot);
}

static void gen_OUTS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->b & 1 ? mo_ins_outs(s) : MO_8;
    TCGv_i32 port = tcg_temp_new_i32();

    tcg_gen_trunc_tl_i32(port, s->T0);
    tcg_gen_ext16u_i32(port, port);
    if (!gen_check_io(s, ot, port, SVM_IOIO_STR_MASK)) {
        return;
    }

    translator_io_start(&s->base);
    gen_repz(s, ot, gen_outs);
}

static void gen_PALIGNR(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm;

    /* Bytes imm to imm + 15 of op2:op1 (op2's bytes come first). */
    if ((s->prefix & PREFIX_DATA) && vint_can_direct(INDEX_op_ext_vec, MO_8)) {
        if ((uint8_t)decode->immediate >= 32) {
            int vec_len = vector_len(s, decode);

            tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset,
                                 vec_len, vec_len, 0);
            return;
        }
        if (gen_vint_lanes(s, decode, 1, 2, vint_align,
                           (uint8_t)decode->immediate)) {
            return;
        }
    }
    imm = tcg_constant8u_i32(decode->immediate);
    if (!(s->prefix & PREFIX_DATA)) {
        gen_helper_palignr_mmx(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, imm);
    } else if (!s->vex_l) {
        gen_helper_palignr_xmm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, imm);
    } else {
        gen_helper_palignr_ymm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, imm);
    }
}

static void gen_PANDN(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    /* Careful, operand order is reversed!  */
    tcg_gen_gvec_andc(MO_64,
                      decode->op[0].offset, decode->op[2].offset,
                      decode->op[1].offset, vec_len, vec_len);
}

static void gen_PAUSE(DisasContext *s, X86DecodedInsn *decode)
{
    /*
     * The helper leaves the execution loop so that round-robin TCG can
     * run another vCPU; with a thread per vCPU there is no one to yield
     * to, and the host's own hint is the closer match.
     */
    if (tcg_pause_hint) {
        tcg_gen_spin_hint();
        return;
    }
    gen_update_cc_op(s);
    gen_update_eip_next(s);
    gen_helper_pause(tcg_env);
    s->base.is_jmp = DISAS_NORETURN;
}

/*
 * The immediate for PCMPESTRI's and PCMPESTRM's helpers: bit 8 set if the
 * lengths are in RAX and RDX instead of EAX and EDX, as REX.W and VEX.W
 * have it in 64-bit code only.
 */
static TCGv_i32 pcmpestr_imm(DisasContext *s, X86DecodedInsn *decode)
{
    return tcg_constant_i32((uint8_t)decode->immediate |
                            (CODE64(s) && REX_W(s) ? 0x100 : 0));
}

static void gen_PCMPESTRI(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = pcmpestr_imm(s, decode);
    gen_helper_pcmpestri_xmm(tcg_env, OP_PTR1, OP_PTR2, imm);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static void gen_PCMPESTRM(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = pcmpestr_imm(s, decode);
    gen_helper_pcmpestrm_xmm(tcg_env, OP_PTR1, OP_PTR2, imm);
    assume_cc_op(s, CC_OP_EFLAGS);
    if ((s->prefix & PREFIX_VEX) && !s->vex_l) {
        tcg_gen_gvec_dup_imm(MO_64, offsetof(CPUX86State, xmm_regs[0].ZMM_X(1)),
                             16, 16, 0);
    }
}

static void gen_PCMPISTRI(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    gen_helper_pcmpistri_xmm(tcg_env, OP_PTR1, OP_PTR2, imm);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static void gen_PCMPISTRM(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    gen_helper_pcmpistrm_xmm(tcg_env, OP_PTR1, OP_PTR2, imm);
    assume_cc_op(s, CC_OP_EFLAGS);
    if ((s->prefix & PREFIX_VEX) && !s->vex_l) {
        tcg_gen_gvec_dup_imm(MO_64, offsetof(CPUX86State, xmm_regs[0].ZMM_X(1)),
                             16, 16, 0);
    }
}

static void gen_PDEP(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_pdep(s->T0, s->T0, s->T1);
}

static void gen_PEXT(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_pext(s->T0, s->T0, s->T1);
}

static inline void gen_pextr(DisasContext *s, X86DecodedInsn *decode, MemOp ot)
{
    int vec_len = vector_len(s, decode);
    int mask = (vec_len >> ot) - 1;
    int val = decode->immediate & mask;

    switch (ot) {
    case MO_8:
        tcg_gen_ld8u_tl(s->T0, tcg_env, vector_elem_offset(&decode->op[1], ot, val));
        break;
    case MO_16:
        tcg_gen_ld16u_tl(s->T0, tcg_env, vector_elem_offset(&decode->op[1], ot, val));
        break;
    case MO_32:
#ifdef TARGET_X86_64
        tcg_gen_ld32u_tl(s->T0, tcg_env, vector_elem_offset(&decode->op[1], ot, val));
        break;
    case MO_64:
#endif
        tcg_gen_ld_tl(s->T0, tcg_env, vector_elem_offset(&decode->op[1], ot, val));
        break;
    default:
        g_assert_not_reached();
    }
}

static void gen_PEXTRB(DisasContext *s, X86DecodedInsn *decode)
{
    gen_pextr(s, decode, MO_8);
}

static void gen_PEXTRW(DisasContext *s, X86DecodedInsn *decode)
{
    gen_pextr(s, decode, MO_16);
}

static void gen_PEXTR(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    gen_pextr(s, decode, ot);
}

static inline void gen_pinsr(DisasContext *s, X86DecodedInsn *decode, MemOp ot)
{
    int vec_len = vector_len(s, decode);
    int mask = (vec_len >> ot) - 1;
    int val = decode->immediate & mask;

    /*
     * With tcg_vint, the element goes into the vector in a host register,
     * not through a store into CPU state, which a following 128-bit load
     * of the register can't forward from.
     */
    if (decode->op[0].unit == X86_OP_SSE &&
        vint_can_direct(INDEX_op_insert_vec, ot)) {
        TCGv_vec v = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_i64 e = tcg_temp_new_i64();

        tcg_gen_extu_tl_i64(e, s->T1);
        tcg_gen_ld_vec(v, tcg_env, decode->op[1].offset);
        tcg_gen_insert_vec_i64(ot, v, v, e, val);
        tcg_gen_st_vec(v, tcg_env, decode->op[0].offset);
        return;
    }
    if (vperm_insert_ok(decode, ot)) {
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_dup_tl_vec(ot, b, s->T1);
        gen_vperm_insert(s, decode, ot, b, 0, val, 0);
        return;
    }
    if (decode->op[1].offset != decode->op[0].offset) {
        assert(vec_len == 16);
        gen_store_sse(s, decode, decode->op[1].offset);
    }

    switch (ot) {
    case MO_8:
        tcg_gen_st8_tl(s->T1, tcg_env, vector_elem_offset(&decode->op[0], ot, val));
        break;
    case MO_16:
        tcg_gen_st16_tl(s->T1, tcg_env, vector_elem_offset(&decode->op[0], ot, val));
        break;
    case MO_32:
#ifdef TARGET_X86_64
        tcg_gen_st32_tl(s->T1, tcg_env, vector_elem_offset(&decode->op[0], ot, val));
        break;
    case MO_64:
#endif
        tcg_gen_st_tl(s->T1, tcg_env, vector_elem_offset(&decode->op[0], ot, val));
        break;
    default:
        g_assert_not_reached();
    }
}

static void gen_PINSRB(DisasContext *s, X86DecodedInsn *decode)
{
    gen_pinsr(s, decode, MO_8);
}

static void gen_PINSRW(DisasContext *s, X86DecodedInsn *decode)
{
    gen_pinsr(s, decode, MO_16);
}

static void gen_PINSR(DisasContext *s, X86DecodedInsn *decode)
{
    gen_pinsr(s, decode, decode->op[2].ot);
}

static void gen_pmovmskb_i64(TCGv_i64 d, TCGv_i64 s)
{
    TCGv_i64 t = tcg_temp_new_i64();

    tcg_gen_andi_i64(d, s, 0x8080808080808080ull);

    /*
     * After each shift+or pair:
     * 0:  a.......b.......c.......d.......e.......f.......g.......h.......
     * 7:  ab......bc......cd......de......ef......fg......gh......h.......
     * 14: abcd....bcde....cdef....defg....efgh....fgh.....gh......h.......
     * 28: abcdefghbcdefgh.cdefgh..defgh...efgh....fgh.....gh......h.......
     * The result is left in the high bits of the word.
     */
    tcg_gen_shli_i64(t, d, 7);
    tcg_gen_or_i64(d, d, t);
    tcg_gen_shli_i64(t, d, 14);
    tcg_gen_or_i64(d, d, t);
    tcg_gen_shli_i64(t, d, 28);
    tcg_gen_or_i64(d, d, t);
}

static void gen_pmovmskb_vec(unsigned vece, TCGv_vec d, TCGv_vec s)
{
    TCGv_vec t = tcg_temp_new_vec_matching(d);
    TCGv_vec m = tcg_constant_vec_matching(d, MO_8, 0x80);

    /* See above */
    tcg_gen_and_vec(vece, d, s, m);
    tcg_gen_shli_vec(vece, t, d, 7);
    tcg_gen_or_vec(vece, d, d, t);
    tcg_gen_shli_vec(vece, t, d, 14);
    tcg_gen_or_vec(vece, d, d, t);
    tcg_gen_shli_vec(vece, t, d, 28);
    tcg_gen_or_vec(vece, d, d, t);
}

static void gen_PMOVMSKB(DisasContext *s, X86DecodedInsn *decode)
{
    static const TCGOpcode vecop_list[] = { INDEX_op_shli_vec, 0 };
    static const GVecGen2 g = {
        .fni8 = gen_pmovmskb_i64,
        .fniv = gen_pmovmskb_vec,
        .opt_opc = vecop_list,
        .vece = MO_64,
        .prefer_i64 = true
    };
    MemOp ot = decode->op[2].ot;
    int vec_len = vector_len(s, decode);
    TCGv t;

    if (gen_vint_movmsk(s, decode, MO_8)) {
        return;
    }
    t = tcg_temp_new();
    tcg_gen_gvec_2(offsetof(CPUX86State, xmm_t0) + xmm_offset(ot), decode->op[2].offset,
                   vec_len, vec_len, &g);
    tcg_gen_ld8u_tl(s->T0, tcg_env, offsetof(CPUX86State, xmm_t0.ZMM_B(vec_len - 1)));
    while (vec_len > 8) {
        vec_len -= 8;
        if (tcg_op_supported(INDEX_op_extract2, TCG_TYPE_TL, 0)) {
            /*
             * Load the next byte of the result into the high byte of T.
             * TCG does a similar expansion of deposit to shl+extract2; by
             * loading the whole word, the shift left is avoided.
             */
#ifdef TARGET_X86_64
            tcg_gen_ld_tl(t, tcg_env, offsetof(CPUX86State, xmm_t0.ZMM_Q((vec_len - 1) / 8)));
#else
            tcg_gen_ld_tl(t, tcg_env, offsetof(CPUX86State, xmm_t0.ZMM_L((vec_len - 1) / 4)));
#endif

            tcg_gen_extract2_tl(s->T0, t, s->T0, TARGET_LONG_BITS - 8);
        } else {
            /*
             * The _previous_ value is deposited into bits 8 and higher of t.  Because
             * those bits are known to be zero after ld8u, this becomes a shift+or
             * if deposit is not available.
             */
            tcg_gen_ld8u_tl(t, tcg_env, offsetof(CPUX86State, xmm_t0.ZMM_B(vec_len - 1)));
            tcg_gen_deposit_tl(s->T0, t, s->T0, 8, TARGET_LONG_BITS - 8);
        }
    }
}

#ifdef TARGET_X86_64
static void gen_POP2(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *aligned = gen_new_label();
    TCGv_i128 t = tcg_temp_new_i128();

    tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cpu_regs[R_ESP], 15, aligned);
    gen_helper_raise_gpf(tcg_env);
    gen_set_label(aligned);

    gen_lea_ss_ofs(s, s->A0, cpu_regs[R_ESP], 0);
    tcg_gen_qemu_ld_i128(t, s->A0, s->mem_index,
                         MO_LE | MO_128 | MO_ALIGN | MO_ATOM_IFALIGN_PAIR);
    tcg_gen_extr_i128_i64(cpu_regs[s->vex_v], s->T0, t);
    gen_pop_update(s, MO_128);
}
#endif

static void gen_POP(DisasContext *s, X86DecodedInsn *decode)
{
    X86DecodedOp *op = &decode->op[0];
    MemOp ot;

    if (tcg_lean && op->unit == X86_OP_INT && !op->has_ea &&
        op->n != R_ESP && op->ot == MO_TL &&
        mo_pushpop(s, s->dflag) == MO_TL) {
        /*
         * Load straight into the destination register: a load that
         * faults doesn't write it, and the stack pointer update after it
         * doesn't read it.  T0 is a copy for the writeback.
         */
        bool old;

        gen_lea_ss_ofs(s, s->A0, cpu_regs[R_ESP], 0);
        old = gen_stack_private(true);
        gen_op_ld_v(s, MO_TL, cpu_regs[op->n], s->A0);
        gen_stack_private(old);
        tcg_gen_mov_tl(s->T0, cpu_regs[op->n]);
        gen_pop_update(s, MO_TL);
        return;
    }

    ot = gen_pop_T0(s);

    assert(ot >= op->ot);
    if (op->has_ea || op->unit == X86_OP_SEG) {
        /* NOTE: order is important for MMU exceptions */
        gen_writeback(s, decode, 0, s->T0);
    }

    /* NOTE: writing back registers after update is important for pop %sp */
    gen_pop_update(s, ot);
}

static void gen_POPA(DisasContext *s, X86DecodedInsn *decode)
{
    gen_popa(s);
}

static void gen_POPCNT(DisasContext *s, X86DecodedInsn *decode)
{
    decode->cc_dst = tcg_temp_new();
    decode->cc_op = CC_OP_POPCNT;

    tcg_gen_mov_tl(decode->cc_dst, s->T0);
    tcg_gen_ctpop_tl(s->T0, s->T0);
}

static void gen_POPF(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot;
    int mask = TF_MASK | AC_MASK | ID_MASK | NT_MASK;
    TCGv_i32 m;

    if (CPL(s) == 0) {
        mask |= IF_MASK | IOPL_MASK;
    } else if (!s->iopl_runtime && CPL(s) <= IOPL(s)) {
        mask |= IF_MASK;
    }
    if (s->dflag == MO_16) {
        mask &= 0xffff;
    }

    ot = gen_pop_T0(s);
    if (CPL(s) != 0 && s->iopl_runtime) {
        /* IF if CPL <= IOPL, tested at run time. */
        m = tcg_temp_new_i32();
        tcg_gen_ld_i32(m, tcg_env, offsetof(CPUX86State, eflags));
        tcg_gen_extract_i32(m, m, IOPL_SHIFT, 2);
        tcg_gen_setcondi_i32(TCG_COND_GEU, m, m, CPL(s));
        tcg_gen_shli_i32(m, m, ctz32(IF_MASK));
        tcg_gen_ori_i32(m, m, mask);
    } else {
        m = tcg_constant_i32(mask);
    }
    gen_helper_write_eflags(tcg_env, s->T0, m);
    gen_pop_update(s, ot);
    set_cc_op(s, CC_OP_EFLAGS);
    /* abort translation because TF/AC flag may change */
    s->base.is_jmp = DISAS_EOB_NEXT;
}

static void gen_PSHUFW(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    gen_helper_pshufw_mmx(OP_PTR0, OP_PTR1, imm);
}

static void gen_PSRLW_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 16) {
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    } else {
        tcg_gen_gvec_shri(MO_16,
                          decode->op[0].offset, decode->op[1].offset,
                          decode->immediate, vec_len, vec_len);
    }
}

static void gen_PSLLW_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 16) {
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    } else {
        tcg_gen_gvec_shli(MO_16,
                          decode->op[0].offset, decode->op[1].offset,
                          decode->immediate, vec_len, vec_len);
    }
}

static void gen_PSRAW_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 16) {
        decode->immediate = 15;
    }
    tcg_gen_gvec_sari(MO_16,
                      decode->op[0].offset, decode->op[1].offset,
                      decode->immediate, vec_len, vec_len);
}

static void gen_PSRLD_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 32) {
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    } else {
        tcg_gen_gvec_shri(MO_32,
                          decode->op[0].offset, decode->op[1].offset,
                          decode->immediate, vec_len, vec_len);
    }
}

static void gen_PSLLD_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 32) {
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    } else {
        tcg_gen_gvec_shli(MO_32,
                          decode->op[0].offset, decode->op[1].offset,
                          decode->immediate, vec_len, vec_len);
    }
}

static void gen_PSRAD_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 32) {
        decode->immediate = 31;
    }
    tcg_gen_gvec_sari(MO_32,
                      decode->op[0].offset, decode->op[1].offset,
                      decode->immediate, vec_len, vec_len);
}

static void gen_PSRLQ_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 64) {
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    } else {
        tcg_gen_gvec_shri(MO_64,
                          decode->op[0].offset, decode->op[1].offset,
                          decode->immediate, vec_len, vec_len);
    }
}

static void gen_PSLLQ_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);

    if (decode->immediate >= 64) {
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    } else {
        tcg_gen_gvec_shli(MO_64,
                          decode->op[0].offset, decode->op[1].offset,
                          decode->immediate, vec_len, vec_len);
    }
}

static TCGv_ptr make_imm8u_xmm_vec(uint8_t imm, int vec_len)
{
    MemOp ot = vec_len == 16 ? MO_128 : MO_256;
    TCGv_i32 imm_v = tcg_constant8u_i32(imm);
    TCGv_ptr ptr = tcg_temp_new_ptr();

    tcg_gen_gvec_dup_imm(MO_64, offsetof(CPUX86State, xmm_t0) + xmm_offset(ot),
                         vec_len, vec_len, 0);

    tcg_gen_addi_ptr(ptr, tcg_env, offsetof(CPUX86State, xmm_t0));
    tcg_gen_st_i32(imm_v, tcg_env, offsetof(CPUX86State, xmm_t0.ZMM_L(0)));
    return ptr;
}

static void gen_PSRLDQ_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);
    TCGv_ptr imm_vec;

    if (vint_can_direct(INDEX_op_ext_vec, MO_8)
        && gen_vint_lanes(s, decode, 1, -1, vint_byteshift,
                          (int64_t)MIN((uint8_t)decode->immediate, 16))) {
        return;
    }
    imm_vec = make_imm8u_xmm_vec(decode->immediate, vec_len);

    if (s->vex_l) {
        gen_helper_psrldq_ymm(tcg_env, OP_PTR0, OP_PTR1, imm_vec);
    } else {
        gen_helper_psrldq_xmm(tcg_env, OP_PTR0, OP_PTR1, imm_vec);
    }
}

static void gen_PSLLDQ_i(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);
    TCGv_ptr imm_vec;

    if (vint_can_direct(INDEX_op_ext_vec, MO_8)
        && gen_vint_lanes(s, decode, 1, -1, vint_byteshift,
                          -(int64_t)MIN((uint8_t)decode->immediate, 16))) {
        return;
    }
    imm_vec = make_imm8u_xmm_vec(decode->immediate, vec_len);

    if (s->vex_l) {
        gen_helper_pslldq_ymm(tcg_env, OP_PTR0, OP_PTR1, imm_vec);
    } else {
        gen_helper_pslldq_xmm(tcg_env, OP_PTR0, OP_PTR1, imm_vec);
    }
}

#ifdef TARGET_X86_64
static void gen_PUSH2(DisasContext *s, X86DecodedInsn *decode)
{
    TCGLabel *aligned = gen_new_label();
    TCGv_i128 t = tcg_temp_new_i128();
    TCGv new_esp = tcg_temp_new();

    tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cpu_regs[R_ESP], 15, aligned);
    gen_helper_raise_gpf(tcg_env);
    gen_set_label(aligned);

    tcg_gen_subi_tl(new_esp, cpu_regs[R_ESP], 16);
    gen_lea_ss_ofs(s, s->A0, new_esp, 0);
    tcg_gen_concat_i64_i128(t, s->T1, s->T0);
    tcg_gen_qemu_st_i128(t, s->A0, s->mem_index,
                         MO_LE | MO_128 | MO_ALIGN | MO_ATOM_IFALIGN_PAIR);
    gen_op_mov_reg_v(s, mo_stacksize(s), R_ESP, new_esp);
}
#endif

static void gen_PUSH(DisasContext *s, X86DecodedInsn *decode)
{
    gen_push_v(s, s->T0);
}

static void gen_PUSHA(DisasContext *s, X86DecodedInsn *decode)
{
    gen_pusha(s);
}

static void gen_PUSHF(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_helper_read_eflags(s->T0, tcg_env);
    /*
     * The helper left env's flags state as the full flags, consistent: a
     * fault in the push keeps it rather than restore the CC_OP the insn
     * started with.
     */
    tcg_set_insn_start_param(s->base.insn_start, 1, CC_OP_DYNAMIC);
    gen_push_v(s, s->T0);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static MemOp gen_shift_count_1(DisasContext *s, X86DecodedInsn *decode,
                               bool *can_be_zero, TCGv *count, int unit,
                               int mod)
{
    MemOp ot = decode->op[0].ot;
    int mask = (ot <= MO_32 ? 0x1f : 0x3f);

    *can_be_zero = false;
    switch (unit) {
    case X86_OP_INT:
        /* A zero count keeps the flags: gen_shift_dynamic_flags reads them. */
        gen_flags_use(s);
        *count = tcg_temp_new();
        tcg_gen_andi_tl(*count, cpu_regs[R_ECX], mask);

        if (mod < mask) {
            TCGv temp = tcg_temp_new();
            assert(mod * 4 >= mask);
            if (mod * 2 < mask) {
                tcg_gen_subi_tl(temp, *count, mod * 2);
                tcg_gen_movcond_tl(TCG_COND_GE, *count, temp, tcg_constant_tl(0), temp, *count);
            }
            tcg_gen_subi_tl(temp, *count, mod);
            tcg_gen_movcond_tl(TCG_COND_GE, *count, temp, tcg_constant_tl(0), temp, *count);
        }
        *can_be_zero = true;
        break;

    case X86_OP_IMM:
        decode->immediate &= mask;
        if (mod < mask) {
            decode->immediate %= mod;
        }
        if (decode->immediate == 0) {
            *count = NULL;
            break;
        }
        *count = tcg_temp_new();
        tcg_gen_movi_tl(*count, decode->immediate);
        break;

    case X86_OP_SKIP:
        *count = tcg_temp_new();
        tcg_gen_movi_tl(*count, 1);
        break;

    default:
        g_assert_not_reached();
    }

    return ot;
}

static MemOp gen_shift_count(DisasContext *s, X86DecodedInsn *decode,
                             bool *can_be_zero, TCGv *count, int unit)
{
    return gen_shift_count_1(s, decode, can_be_zero, count, unit,
                             INT_MAX);
}

/*
 * Compute existing flags in decode->cc_src, for gen_* functions that wants
 * to set the cc_op set to CC_OP_ADCOX.  In particular, this allows rotate
 * operations to compute the carry in decode->cc_dst and the overflow in
 * decode->cc_src2.
 *
 * If need_flags is true, decode->cc_dst and decode->cc_src2 are preloaded
 * with the value of CF and OF before the instruction, so that it is possible
 * to keep the flags unmodified.
 *
 * Return true if carry could be made available cheaply as a 1-bit value in
 * decode->cc_dst (trying a bit harder if want_carry is true).  If false is
 * returned, decode->cc_dst is uninitialized and the carry is only available
 * as bit 0 of decode->cc_src.
 */
static bool gen_eflags_adcox(DisasContext *s, X86DecodedInsn *decode, bool want_carry, bool need_flags)
{
    bool got_cf = false;
    bool got_of = false;

    decode->cc_dst = tcg_temp_new();
    decode->cc_src = tcg_temp_new();
    decode->cc_src2 = tcg_temp_new();
    decode->cc_op = CC_OP_ADCOX;

    gen_flags_use(s);

    /* A lot more cc_ops could be "optimized" to avoid the extracts at
     * the end (INC/DEC, BMILG, MUL), but they are all really unlikely
     * to be followed by rotations within the same basic block.
     */
    switch (s->cc_op) {
    case CC_OP_ADCX:
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        /* No need to compute the full EFLAGS, CF/OF are already isolated.  */
        if (s->cc_op != CC_OP_ADCX && need_flags) {
            tcg_gen_mov_tl(decode->cc_src2, cpu_cc_src2);
            got_of = true;
        }
        if (s->cc_op != CC_OP_ADOX && (want_carry || need_flags)) {
            tcg_gen_mov_tl(decode->cc_dst, cpu_cc_dst);
            got_cf = true;
        }
        /* fallthrough */
    case CC_OP_EFLAGS:
        tcg_gen_mov_tl(decode->cc_src, cpu_cc_src);
        break;

    case CC_OP_LOGICB ... CC_OP_LOGICQ:
        /* CF and OF are zero, do it just because it's easy.  */
        gen_mov_eflags(s, decode->cc_src);
        if (need_flags) {
            tcg_gen_movi_tl(decode->cc_src2, 0);
            got_of = true;
        }
        if (want_carry || need_flags) {
            tcg_gen_movi_tl(decode->cc_dst, 0);
            got_cf = true;
        }
        break;

    case CC_OP_SARB ... CC_OP_SARQ:
        /*
         * SHR/RCR/SHR/RCR/... is a relatively common occurrence of RCR.
         * By computing CF without using eflags, the calls to cc_compute_all
         * can be eliminated as dead code (except for the last RCR).
         */
        if (want_carry || need_flags) {
            tcg_gen_andi_tl(decode->cc_dst, cpu_cc_src, 1);
            got_cf = true;
        }
        gen_mov_eflags(s, decode->cc_src);
        break;

    case CC_OP_SHLB ... CC_OP_SHLQ:
        /*
         * Likewise for SHL/RCL/SHL/RCL/... but, if CF is not in the sign
         * bit, we might as well fish CF out of EFLAGS and save a shift.
         */
        if (want_carry && (!need_flags || s->cc_op == CC_OP_SHLB + MO_TL)) {
            MemOp size = cc_op_size(s->cc_op);
            tcg_gen_shri_tl(decode->cc_dst, cpu_cc_src, (8 << size) - 1);
            got_cf = true;
        }
        gen_mov_eflags(s, decode->cc_src);
        break;

    default:
        gen_mov_eflags(s, decode->cc_src);
        break;
    }

    if (need_flags) {
        /* If the flags could be left unmodified, always load them.  */
        if (!got_of) {
            tcg_gen_extract_tl(decode->cc_src2, decode->cc_src, ctz32(CC_O), 1);
            got_of = true;
        }
        if (!got_cf) {
            tcg_gen_extract_tl(decode->cc_dst, decode->cc_src, ctz32(CC_C), 1);
            got_cf = true;
        }
    }
    return got_cf;
}

static void gen_rot_overflow(X86DecodedInsn *decode, TCGv result, TCGv old,
                             bool can_be_zero, TCGv count)
{
    MemOp ot = decode->op[0].ot;
    TCGv temp = can_be_zero ? tcg_temp_new() : decode->cc_src2;

    tcg_gen_xor_tl(temp, old, result);
    tcg_gen_extract_tl(temp, temp, (8 << ot) - 1, 1);
    if (can_be_zero) {
        tcg_gen_movcond_tl(TCG_COND_EQ, decode->cc_src2, count, tcg_constant_tl(0),
                           decode->cc_src2, temp);
    }
}

/*
 * RCx operations are invariant modulo 8*operand_size+1.  For 8 and 16-bit operands,
 * this is less than 0x1f (the mask applied by gen_shift_count) so reduce further.
 * A count that is a nonzero multiple of (8 << op) + 1 reduces to 0 and leaves
 * CF and OF unmodified (confirmed against hardware that rcl $9,%al behaves
 * exactly like rcl $0,%al).
 */
static MemOp gen_rotc_count(DisasContext *s, X86DecodedInsn *decode,
                            bool *can_be_zero, TCGv *count, int unit)
{
    MemOp ot = decode->op[0].ot;
    return gen_shift_count_1(s, decode, can_be_zero, count, unit,
                             (8 << ot) + 1);
}

/*
 * The idea here is that the bit to the right of the new bit 0 is the
 * new carry, and the bit to the right of the old bit 0 is the old carry.
 * Just like a regular rotation, the result of the rotation is composed
 * from a right shifted part and a left shifted part of s->T0.  The new carry
 * is extracted from the right-shifted portion, and the old carry is
 * inserted at the end of the left-shifted portion.
 *
 * Because of the separate shifts involving the carry, gen_RCL and gen_RCR
 * mostly operate on count-1.  This also comes in handy when computing
 * length - count, because (length-1) - (count-1) can be computed with
 * a XOR, and that is commutative unlike subtraction.
 */
static void gen_RCL(DisasContext *s, X86DecodedInsn *decode)
{
    bool have_1bit_cin, can_be_zero;
    TCGv count;
    TCGLabel *zero_label = NULL;
    MemOp ot = gen_rotc_count(s, decode, &can_be_zero, &count, decode->op[2].unit);
    TCGv low, high, low_count;

    if (!count) {
        return;
    }

    low = tcg_temp_new();
    high = tcg_temp_new();
    low_count = tcg_temp_new();

    have_1bit_cin = gen_eflags_adcox(s, decode, true, can_be_zero);
    if (can_be_zero) {
        zero_label = gen_new_label();
        tcg_gen_brcondi_tl(TCG_COND_EQ, count, 0, zero_label);
    }

    /* Compute high part, including incoming carry.  */
    if (!have_1bit_cin || tcg_op_deposit_valid(TCG_TYPE_TL, 1, TARGET_LONG_BITS - 1)) {
        /* high = (T0 << 1) | cin */
        TCGv cin = have_1bit_cin ? decode->cc_dst : decode->cc_src;
        tcg_gen_deposit_tl(high, cin, s->T0, 1, TARGET_LONG_BITS - 1);
    } else {
        /* Same as above but without deposit; cin in cc_dst.  */
        tcg_gen_add_tl(high, s->T0, decode->cc_dst);
        tcg_gen_add_tl(high, high, s->T0);
    }
    tcg_gen_subi_tl(count, count, 1);
    tcg_gen_shl_tl(high, high, count);

    /* Compute low part and outgoing carry, incoming s->T0 is zero extended */
    tcg_gen_xori_tl(low_count, count, (8 << ot) - 1); /* LENGTH - 1 - (count - 1) */
    tcg_gen_shr_tl(low, s->T0, low_count);
    tcg_gen_andi_tl(decode->cc_dst, low, 1);
    tcg_gen_shri_tl(low, low, 1);

    /* Compute result and outgoing overflow */
    tcg_gen_mov_tl(decode->cc_src2, s->T0);
    tcg_gen_or_tl(s->T0, low, high);
    gen_rot_overflow(decode, s->T0, decode->cc_src2, false, NULL);

    if (zero_label) {
        gen_set_label(zero_label);
    }
}

static void gen_RCR(DisasContext *s, X86DecodedInsn *decode)
{
    bool have_1bit_cin, can_be_zero;
    TCGv count;
    TCGLabel *zero_label = NULL;
    MemOp ot = gen_rotc_count(s, decode, &can_be_zero, &count, decode->op[2].unit);
    TCGv low, high, high_count;

    if (!count) {
        return;
    }

    low = tcg_temp_new();
    high = tcg_temp_new();
    high_count = tcg_temp_new();

    have_1bit_cin = gen_eflags_adcox(s, decode, true, can_be_zero);
    if (can_be_zero) {
        zero_label = gen_new_label();
        tcg_gen_brcondi_tl(TCG_COND_EQ, count, 0, zero_label);
    }

    /* Save incoming carry into high, it will be shifted later.  */
    if (!have_1bit_cin || tcg_op_deposit_valid(TCG_TYPE_TL, 1, TARGET_LONG_BITS - 1)) {
        TCGv cin = have_1bit_cin ? decode->cc_dst : decode->cc_src;
        tcg_gen_deposit_tl(high, cin, s->T0, 1, TARGET_LONG_BITS - 1);
    } else {
        /* Same as above but without deposit; cin in cc_dst.  */
        tcg_gen_add_tl(high, s->T0, decode->cc_dst);
        tcg_gen_add_tl(high, high, s->T0);
    }

    /* Compute low part and outgoing carry, incoming s->T0 is zero extended */
    tcg_gen_subi_tl(count, count, 1);
    tcg_gen_shr_tl(low, s->T0, count);
    tcg_gen_andi_tl(decode->cc_dst, low, 1);
    tcg_gen_shri_tl(low, low, 1);

    /* Move high part to the right position */
    tcg_gen_xori_tl(high_count, count, (8 << ot) - 1); /* LENGTH - 1 - (count - 1) */
    tcg_gen_shl_tl(high, high, high_count);

    /* Compute result and outgoing overflow */
    tcg_gen_mov_tl(decode->cc_src2, s->T0);
    tcg_gen_or_tl(s->T0, low, high);
    gen_rot_overflow(decode, s->T0, decode->cc_src2, false, NULL);

    if (zero_label) {
        gen_set_label(zero_label);
    }
}

#ifdef CONFIG_USER_ONLY
static void gen_unreachable(DisasContext *s, X86DecodedInsn *decode)
{
    g_assert_not_reached();
}

static void gen_exception_gpf_insn(DisasContext *s, X86DecodedInsn *decode)
{
    gen_exception_gpf(s);
}
#endif

#ifndef CONFIG_USER_ONLY
static void gen_RDMSR(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_rdmsr(tcg_env);
    s->base.is_jmp = DISAS_EOB_NEXT;
}
#else
#define gen_RDMSR gen_unreachable
#endif

static void gen_RDPMC(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    translator_io_start(&s->base);
    gen_helper_rdpmc(tcg_env);
    s->base.is_jmp = DISAS_NORETURN;
}

static void gen_RDTSC(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    /* LFENCE; RDTSC (or MFENCE) reads after earlier instructions complete. */
    if (gen_tsc_counter(s, s->after_fence)) {
        return;
    }
    translator_io_start(&s->base);
    gen_helper_rdtsc(tcg_env);
}

static void gen_RDxxBASE(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv base = cpu_seg_base[s->modrm & 8 ? R_GS : R_FS];

    /* Preserve hflags bits by testing CR4 at runtime.  */
    gen_helper_cr4_testbit(tcg_env, tcg_constant_i32(CR4_FSGSBASE_MASK));
    tcg_gen_mov_tl(s->T0, base);
}

static void gen_RET(DisasContext *s, X86DecodedInsn *decode)
{
    uint16_t adjust = decode->e.op1 == X86_TYPE_I ? decode->immediate : 0;

    MemOp ot = gen_pop_T0(s);
    gen_stack_update(s, adjust + (1 << ot));
    gen_op_jmp_v(s, s->T0);
    gen_bnd_jmp(s);
    s->rs_ret = true;
    s->base.is_jmp = DISAS_JUMP;
}

static void gen_RETF(DisasContext *s, X86DecodedInsn *decode)
{
    uint16_t adjust = decode->e.op1 == X86_TYPE_I ? decode->immediate : 0;

    if (!PE(s) || VM86(s)) {
        gen_lea_ss_ofs(s, s->A0, cpu_regs[R_ESP], 0);
        /* pop offset */
        gen_op_ld_v(s, s->dflag, s->T0, s->A0);
        /* NOTE: keeping EIP updated is not a problem in case of
           exception */
        gen_op_jmp_v(s, s->T0);
        /* pop selector */
        gen_add_A0_im(s, 1 << s->dflag);
        gen_op_ld_v(s, s->dflag, s->T0, s->A0);
        gen_op_movl_seg_real(s, R_CS, s->T0);
        /* add stack offset */
        gen_stack_update(s, adjust + (2 << s->dflag));
    } else {
        gen_update_cc_op(s);
        gen_update_eip_cur(s);
        gen_helper_lret_protected(tcg_env, tcg_constant_i32(s->dflag - 1),
                                  tcg_constant_i32(adjust));
    }
    s->base.is_jmp = DISAS_EOB_ONLY;
}

/*
 * Return non-NULL if a 32-bit rotate works, after possibly replicating the input.
 * The input has already been zero-extended upon operand decode.
 */
static TCGv_i32 gen_rot_replicate(MemOp ot, TCGv in)
{
    TCGv_i32 temp;
    switch (ot) {
    case MO_8:
        temp = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(temp, in);
        tcg_gen_muli_i32(temp, temp, 0x01010101);
        return temp;

    case MO_16:
        temp = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(temp, in);
        tcg_gen_deposit_i32(temp, temp, temp, 16, 16);
        return temp;

#ifdef TARGET_X86_64
    case MO_32:
        temp = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(temp, in);
        return temp;
#endif

    default:
        return NULL;
    }
}

static void gen_rot_carry(X86DecodedInsn *decode, TCGv result,
                          bool can_be_zero, TCGv count, int bit)
{
    if (!can_be_zero) {
        tcg_gen_extract_tl(decode->cc_dst, result, bit, 1);
    } else {
        TCGv temp = tcg_temp_new();
        tcg_gen_extract_tl(temp, result, bit, 1);
        tcg_gen_movcond_tl(TCG_COND_EQ, decode->cc_dst, count, tcg_constant_tl(0),
                           decode->cc_dst, temp);
    }
}

/*
 * tcg_lazy_rot: a rotate by a nonzero count after a known state for the
 * other flags leaves that state (CC_OP_COX) instead of computing EFLAGS.
 * Its CF and OF go to decode->cc_dst and decode->cc_src2, as with
 * gen_eflags_adcox, and gen_rot_lazy_end packs them into CC_DST2.
 */
static bool gen_rot_lazy_begin(DisasContext *s, X86DecodedInsn *decode,
                               bool can_be_zero)
{
    if (!tcg_lazy_rot || can_be_zero ||
        !(s->cc_op == CC_OP_COX || cc_op_cox_base(s->cc_op))) {
        gen_eflags_adcox(s, decode, false, can_be_zero);
        return false;
    }
    decode->cc_dst = tcg_temp_new();
    decode->cc_src2 = tcg_temp_new();
    return true;
}

static void gen_rot_lazy_end(X86DecodedInsn *decode)
{
    decode->cc_dst2 = tcg_temp_new();
    tcg_gen_deposit_tl(decode->cc_dst2, decode->cc_dst, decode->cc_src2, 1, 1);
    decode->cc_dst = NULL;
    decode->cc_src2 = NULL;
    decode->cc_op = CC_OP_COX;
}

static void gen_ROL(DisasContext *s, X86DecodedInsn *decode)
{
    bool can_be_zero;
    TCGv count;
    MemOp ot = gen_shift_count(s, decode, &can_be_zero, &count, decode->op[2].unit);
    TCGv_i32 temp32, count32;
    TCGv old = tcg_temp_new();
    bool lazy;

    if (!count) {
        return;
    }

    lazy = gen_rot_lazy_begin(s, decode, can_be_zero);
    tcg_gen_mov_tl(old, s->T0);
    temp32 = gen_rot_replicate(ot, s->T0);
    if (temp32) {
        count32 = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(count32, count);
        tcg_gen_rotl_i32(temp32, temp32, count32);
        /* Zero extend to facilitate later optimization.  */
        tcg_gen_extu_i32_tl(s->T0, temp32);
    } else {
        tcg_gen_rotl_tl(s->T0, s->T0, count);
    }
    gen_rot_carry(decode, s->T0, can_be_zero, count, 0);
    gen_rot_overflow(decode, s->T0, old, can_be_zero, count);
    if (lazy) {
        gen_rot_lazy_end(decode);
    }
}

static void gen_ROR(DisasContext *s, X86DecodedInsn *decode)
{
    bool can_be_zero;
    TCGv count;
    MemOp ot = gen_shift_count(s, decode, &can_be_zero, &count, decode->op[2].unit);
    TCGv_i32 temp32, count32;
    TCGv old = tcg_temp_new();
    bool lazy;

    if (!count) {
        return;
    }

    lazy = gen_rot_lazy_begin(s, decode, can_be_zero);
    tcg_gen_mov_tl(old, s->T0);
    temp32 = gen_rot_replicate(ot, s->T0);
    if (temp32) {
        count32 = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(count32, count);
        tcg_gen_rotr_i32(temp32, temp32, count32);
        /* Zero extend to facilitate later optimization.  */
        tcg_gen_extu_i32_tl(s->T0, temp32);
        gen_rot_carry(decode, s->T0, can_be_zero, count, 31);
    } else {
        tcg_gen_rotr_tl(s->T0, s->T0, count);
        gen_rot_carry(decode, s->T0, can_be_zero, count, TARGET_LONG_BITS - 1);
    }
    gen_rot_overflow(decode, s->T0, old, can_be_zero, count);
    if (lazy) {
        gen_rot_lazy_end(decode);
    }
}

static void gen_RORX(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    int mask = ot == MO_64 ? 63 : 31;
    int b = decode->immediate & mask;

    switch (ot) {
    case MO_32:
#ifdef TARGET_X86_64
        {
            TCGv_i32 tmp = tcg_temp_new_i32();

            tcg_gen_trunc_tl_i32(tmp, s->T0);
            tcg_gen_rotri_i32(tmp, tmp, b);
            tcg_gen_extu_i32_tl(s->T0, tmp);
            break;
        }

    case MO_64:
#endif
        tcg_gen_rotri_tl(s->T0, s->T0, b);
        break;

    default:
        g_assert_not_reached();
    }
}

#ifndef CONFIG_USER_ONLY
static void gen_RSM(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_rsm(tcg_env);
    assume_cc_op(s, CC_OP_EFLAGS);
    s->base.is_jmp = DISAS_EOB_ONLY;
}
#else
#define gen_RSM gen_UD
#endif

static void gen_SAHF(DisasContext *s, X86DecodedInsn *decode)
{
    if (CODE64(s) && !(s->cpuid_ext3_features & CPUID_EXT3_LAHF_LM)) {
        return gen_illegal_opcode(s);
    }
    tcg_gen_shri_tl(s->T0, cpu_regs[R_EAX], 8);
    gen_neg_setcc(s, JCC_O << 1, s->T1);
    tcg_gen_andi_tl(s->T1, s->T1, CC_O);
    tcg_gen_andi_tl(s->T0, s->T0, CC_S | CC_Z | CC_A | CC_P | CC_C);
    tcg_gen_or_tl(s->T0, s->T0, s->T1);

    decode->cc_src = s->T0;
    decode->cc_op = CC_OP_EFLAGS;
}

static void gen_SALC(DisasContext *s, X86DecodedInsn *decode)
{
    gen_compute_eflags_c(s, s->T0);
    tcg_gen_neg_tl(s->T0, s->T0);
}

static void gen_shift_dynamic_flags(DisasContext *s, X86DecodedInsn *decode, TCGv count, CCOp cc_op)
{
    TCGv_i32 count32 = tcg_temp_new_i32();
    TCGv_i32 old_cc_op;

    decode->cc_op = CC_OP_DYNAMIC;
    decode->cc_op_dynamic = tcg_temp_new_i32();

    CCOp old = s->cc_op;
    TCGv old_src = cpu_cc_src;

    /* A lazy rotate's state can't be kept at run time: its EFLAGS. */
    if (old == CC_OP_COX) {
        old = CC_OP_EFLAGS;
        old_src = tcg_temp_new();
        gen_mov_eflags(s, old_src);
    }

    assert(decode->cc_dst == s->T0);
    if (cc_op_live(old) & USES_CC_DST) {
        decode->cc_dst = tcg_temp_new();
        tcg_gen_movcond_tl(TCG_COND_EQ, decode->cc_dst, count, tcg_constant_tl(0),
                           cpu_cc_dst, s->T0);
    }

    if (cc_op_live(old) & USES_CC_SRC) {
        tcg_gen_movcond_tl(TCG_COND_EQ, decode->cc_src, count, tcg_constant_tl(0),
                           old_src, decode->cc_src);
    }

    tcg_gen_trunc_tl_i32(count32, count);
    if (old == CC_OP_DYNAMIC || cc_op_lazy(old)) {
        old_cc_op = cpu_cc_op;
    } else {
        old_cc_op = tcg_constant_i32(old);
    }
    tcg_gen_movcond_i32(TCG_COND_EQ, decode->cc_op_dynamic, count32, tcg_constant_i32(0),
                        old_cc_op, tcg_constant_i32(cc_op));
}

static void gen_SAR(DisasContext *s, X86DecodedInsn *decode)
{
    bool can_be_zero;
    TCGv count;
    MemOp ot = gen_shift_count(s, decode, &can_be_zero, &count, decode->op[2].unit);

    if (!count) {
        return;
    }

    decode->cc_dst = s->T0;
    decode->cc_src = tcg_temp_new();
    tcg_gen_subi_tl(decode->cc_src, count, 1);
    tcg_gen_sar_tl(decode->cc_src, s->T0, decode->cc_src);
    tcg_gen_sar_tl(s->T0, s->T0, count);
    if (can_be_zero) {
        gen_shift_dynamic_flags(s, decode, count, CC_OP_SARB + ot);
    } else {
        decode->cc_op = CC_OP_SARB + ot;
    }
}

static void gen_SARX(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    int mask;

    mask = ot == MO_64 ? 63 : 31;
    tcg_gen_andi_tl(s->T1, s->T1, mask);
    tcg_gen_sar_tl(s->T0, s->T0, s->T1);
}

static void gen_SBB(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    TCGv c_in;

    /*
     * Try to avoid CC_OP_SBB by transforming as follows:
     * CC_SBB: src1 = dst + c_in, src2 = 0, src3 = c_in
     * CC_SUB: src1 = dst + c_in, src2 = c_in (no src3)
     *
     * In general src2 vs. src3 matters when computing AF and OF, but not here:
     * - AF is bit 4 of dst^src1^src2, which is bit 4 of dst^src1 in both cases
     * - OF is a function of the two MSBs, and in both cases they are zero for src2
     */
    if (decode->e.op2 == X86_TYPE_I && decode->immediate == 0) {
        gen_compute_eflags_c(s, s->T1);
        gen_SUB(s, decode);
        return;
    }

    /* SBB x,x has its own CCOp so that's even easier.  */
    if (decode->e.op2 != X86_TYPE_I && !decode->op[0].has_ea && decode->op[0].n == decode->op[2].n) {
        gen_neg_setcc(s, JCC_B << 1, s->T0);
        prepare_update1_cc(decode, s, CC_OP_SBB_SELF);
        return;
    }

    c_in = tcg_temp_new();
    gen_compute_eflags_c(s, c_in);

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_add_tl(s->T0, s->T1, c_in);
        tcg_gen_neg_tl(s->T0, s->T0);
        tcg_gen_atomic_add_fetch_tl(s->T0, s->A0, s->T0,
                                    s->mem_index, ot | MO_LE);
    } else {
        tcg_gen_sub_tl(s->T0, s->T0, s->T1);
        tcg_gen_sub_tl(s->T0, s->T0, c_in);
    }
    prepare_update3_cc(decode, s, CC_OP_SBBB + ot, c_in);
}

static void gen_SCAS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->b & 1 ? s->dflag : MO_8;
    gen_repz_nz(s, ot, gen_scas);
}

static void gen_SETcc(DisasContext *s, X86DecodedInsn *decode)
{
    gen_setcc(s, decode->b & 0xf, s->T0);

    /*
     * With APX ZU, the written value requests zero extension.  Since T0 is
     * 0 or 1, writing the whole register is the same and saves the extension.
     */
    if (decode->op[0].ext == X86_EXT_Unsigned && !decode->op[0].has_ea) {
        decode->op[0].ot = MO_TL;
    }
}

static void gen_SFENCE(DisasContext *s, X86DecodedInsn *decode)
{
    tcg_gen_mb(TCG_MO_ST_ST | TCG_BAR_SC);
}

/*
 * tcg_sha_chain.  x86 keeps the SHA state in a different element order from
 * Arm's insns (SHA-1's state and message words reversed, SHA-256's state
 * split differently between two registers); converting each insn's
 * inputs and result puts permutes on the rounds' dependency chain.
 * Instead each lowering records the result's forms in Arm's order
 * (ShaForm), and the next lowering that reads the register, while it
 * still holds that result, takes them as they are.  The result itself is
 * still computed and stored: where nothing reads it, liveness removes it.
 * Forms are only found where the guest registers are globals (x-regcache);
 * elsewhere the lowerings still run, converting every input.
 */
static bool sha_chain_can(DisasContext *s)
{
    return tcg_sha_chain && tcg_crypto && !s->base.plugin_enabled &&
           tcg_can_emit_vec_op(INDEX_op_perm_vec, TCG_TYPE_V128, MO_32) > 0;
}

static bool sha1_chain_can(DisasContext *s)
{
    return sha_chain_can(s) && crypto_can(INDEX_op_sha1h_vec, MO_32) &&
           crypto_can(INDEX_op_sha1su1_vec, MO_32);
}

/* perm_vec's pattern for the four 32-bit elements reversed. */
#define SHA_REV32X4 0x0123

/* The most recent form of @kind whose result the register at @ofs holds. */
static ShaForm *sha_form_find(DisasContext *s, int ofs, int kind)
{
    for (unsigned i = 1; i <= SHA_FORMS && i <= s->sha_forms_made; i++) {
        ShaForm *f = &s->sha_forms[(s->sha_forms_made - i) % SHA_FORMS];

        if (f->kind == kind &&
            tcg_vec_global_is_copy(f->mark, f->x, tcg_env, ofs)) {
            return f;
        }
    }
    return NULL;
}

/* A form for @x, which the last op emitted computed. */
static ShaForm *sha_form_new(DisasContext *s, int kind, TCGv_vec x)
{
    ShaForm *f = &s->sha_forms[s->sha_forms_made++ % SHA_FORMS];

    *f = (ShaForm){ .kind = kind, .mark = tcg_last_op(), .x = x };
    return f;
}

/* The register at @ofs, elements reversed: a form's, or permuted. */
static TCGv_vec sha_arm_operand(DisasContext *s, int ofs)
{
    ShaForm *f = sha_form_find(s, ofs, SHA_FORM_REV);
    TCGv_vec v;

    if (f) {
        return f->rev;
    }
    v = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(v, tcg_env, ofs);
    tcg_gen_perm_vec(MO_32, v, v, v, SHA_REV32X4);
    return v;
}

/* Reverse @arm into a new temp, record its forms, store it at @ofs. */
static ShaForm *sha_store(DisasContext *s, int ofs, int kind, TCGv_vec arm)
{
    TCGv_vec x = tcg_temp_new_vec(TCG_TYPE_V128);
    ShaForm *f;

    tcg_gen_perm_vec(MO_32, x, arm, arm, SHA_REV32X4);
    f = sha_form_new(s, kind, x);
    f->rev = arm;
    tcg_gen_st_vec(x, tcg_env, ofs);
    return f;
}

/*
 * SHA1NEXTE: the message words plus, in the first word, the state's A
 * rotated by 30: in Arm's order, sha1h of the state (whose element 0 is A)
 * added to the words.  Its form keeps both operands apart for SHA1RNDS4,
 * which passes the rotated A as Arm's e.
 */
static void gen_sha1nexte_chain(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_vec msg = sha_arm_operand(s, decode->op[2].offset);
    TCGv_vec abcd = sha_arm_operand(s, decode->op[1].offset);
    TCGv_vec t = tcg_temp_new_vec(TCG_TYPE_V128);
    ShaForm *f;

    tcg_gen_sha1h_vec(t, abcd);
    tcg_gen_add_vec(MO_32, t, t, msg);
    f = sha_store(s, decode->op[0].offset, SHA_FORM_SHA1NEXTE, t);
    f->rev = msg;
    f->abcd = abcd;
}

static void gen_SHA1NEXTE(DisasContext *s, X86DecodedInsn *decode)
{
    if (sha1_chain_can(s)) {
        gen_sha1nexte_chain(s, decode);
        return;
    }
    if (vint_can_direct(INDEX_op_ext_vec, MO_8) &&
        vint_can(INDEX_op_rotli_vec, MO_32)) {
        /* b + { 0, 0, 0, rol(a[3], 30) } */
        TCGv_vec zero = tcg_constant_vec(TCG_TYPE_V128, MO_64, 0);
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset);
        tcg_gen_rotli_vec(MO_32, a, a, 30);
        tcg_gen_ext_vec(a, a, zero, 12);
        tcg_gen_ext_vec(a, zero, a, 4);
        tcg_gen_add_vec(MO_32, a, a, b);
        tcg_gen_st_vec(a, tcg_env, decode->op[0].offset);
        return;
    }
    gen_helper_sha1nexte(OP_PTR0, OP_PTR1, OP_PTR2);
}

static void gen_SHA1MSG1(DisasContext *s, X86DecodedInsn *decode)
{
    if (vint_can_direct(INDEX_op_ext_vec, MO_8)) {
        /* a ^ { b[2], b[3], a[0], a[1] } */
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset);
        tcg_gen_ext_vec(b, b, a, 8);
        tcg_gen_xor_vec(MO_64, a, a, b);
        tcg_gen_st_vec(a, tcg_env, decode->op[0].offset);
        return;
    }
    gen_helper_sha1msg1(OP_PTR0, OP_PTR1, OP_PTR2);
}

static void gen_SHA1MSG2(DisasContext *s, X86DecodedInsn *decode)
{
    /*
     * tcg_sha_chain: Arm's sha1su1 is SHA1MSG2 with the elements reversed.
     * SHA1MSG2 gives W16-W19 in elements 3 to 0 from a = W12-W15 (less
     * their W[t-3] terms) and W13-W15 in elements 2 to 0 of b: W16 =
     * rol(a[3] ^ b[2]), W17 = rol(a[2] ^ b[1]), W18 = rol(a[1] ^ b[0]),
     * W19 = rol(a[0] ^ W16).  With A, B the reversed a, b, sha1su1 gives
     * rol(A[0] ^ B[1]), rol(A[1] ^ B[2]), rol(A[2] ^ B[3]) and
     * rol(A[3], 1) ^ rol(A[0] ^ B[1], 2) = rol(A[3] ^ rol(A[0] ^ B[1])):
     * W16 to W19 in elements 0 to 3.
     */
    if (sha1_chain_can(s)) {
        TCGv_vec a = sha_arm_operand(s, decode->op[1].offset);
        TCGv_vec b = sha_arm_operand(s, decode->op[2].offset);
        TCGv_vec r = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_sha1su1_vec(r, a, b);
        sha_store(s, decode->op[0].offset, SHA_FORM_REV, r);
        return;
    }
    if (vint_can_direct(INDEX_op_ext_vec, MO_8) &&
        vint_can(INDEX_op_rotli_vec, MO_32)) {
        /*
         * r = rol(a ^ { 0, b[0], b[1], b[2] }, 1) gives elements 1-3;
         * element 0 is rol(a[0] ^ r[3], 1) = r[0] ^ rol(r[3], 1).
         */
        TCGv_vec zero = tcg_constant_vec(TCG_TYPE_V128, MO_64, 0);
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset);
        tcg_gen_ext_vec(b, zero, b, 12);
        tcg_gen_xor_vec(MO_64, a, a, b);
        tcg_gen_rotli_vec(MO_32, a, a, 1);
        tcg_gen_ext_vec(b, a, zero, 12);
        tcg_gen_rotli_vec(MO_32, b, b, 1);
        tcg_gen_xor_vec(MO_64, a, a, b);
        tcg_gen_st_vec(a, tcg_env, decode->op[0].offset);
        return;
    }
    gen_helper_sha1msg2(OP_PTR0, OP_PTR1, OP_PTR2);
}

/* The four 32-bit elements of @v in the reverse order. */
static void gen_rev32x4(TCGv_vec v)
{
    tcg_gen_rotli_vec(MO_64, v, v, 32);
    tcg_gen_ext_vec(v, v, v, 8);
}

static void gen_SHA1RNDS4(DisasContext *s, X86DecodedInsn *decode)
{
    static const uint32_t k[4] = {
        0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6
    };
    static const TCGOpcode f[4] = {
        INDEX_op_sha1c_vec, INDEX_op_sha1p_vec,
        INDEX_op_sha1m_vec, INDEX_op_sha1p_vec
    };
    unsigned i = decode->immediate & 3;

    /*
     * tcg_sha_chain: the state from its form where the register holds one;
     * after SHA1NEXTE, its message words and its state's sha1h as Arm's e,
     * which the first round adds as x86 adds the first word's E.
     */
    if (crypto_can(f[i], MO_32) && sha1_chain_can(s)) {
        TCGv_vec abcd = sha_arm_operand(s, decode->op[0].offset);
        ShaForm *nx = sha_form_find(s, decode->op[1].offset,
                                    SHA_FORM_SHA1NEXTE);
        TCGv_vec w, e;
        TCGv_vec wk = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec r = tcg_temp_new_vec(TCG_TYPE_V128);

        if (nx) {
            w = nx->rev;
            e = tcg_temp_new_vec(TCG_TYPE_V128);
            tcg_gen_sha1h_vec(e, nx->abcd);
        } else {
            w = sha_arm_operand(s, decode->op[1].offset);
            e = tcg_constant_vec(TCG_TYPE_V128, MO_32, 0);
        }
        tcg_gen_add_vec(MO_32, wk, w,
                        tcg_constant_vec(TCG_TYPE_V128, MO_32, k[i]));
        switch (i) {
        case 0:
            tcg_gen_sha1c_vec(r, abcd, e, wk);
            break;
        case 2:
            tcg_gen_sha1m_vec(r, abcd, e, wk);
            break;
        default:
            tcg_gen_sha1p_vec(r, abcd, e, wk);
            break;
        }
        sha_store(s, decode->op[0].offset, SHA_FORM_REV, r);
        return;
    }

    /*
     * x-crypto: four rounds with TCG's SHA-1 ops, which keep a, b, c, d in
     * elements 0 to 3 (x86: 3 to 0) and take the round constant added to
     * the message words; e is 0.
     */
    if (crypto_can(f[i], MO_32) && vint_can_direct(INDEX_op_ext_vec, MO_8) &&
        tcg_can_emit_vec_op(INDEX_op_rotli_vec, TCG_TYPE_V128, MO_64)) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec w = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec zero = tcg_constant_vec(TCG_TYPE_V128, MO_32, 0);

        tcg_gen_ld_vec(a, tcg_env, decode->op[0].offset);
        tcg_gen_ld_vec(w, tcg_env, decode->op[1].offset);
        gen_rev32x4(a);
        gen_rev32x4(w);
        tcg_gen_add_vec(MO_32, w, w,
                        tcg_constant_vec(TCG_TYPE_V128, MO_32, k[i]));
        switch (i) {
        case 0:
            tcg_gen_sha1c_vec(a, a, zero, w);
            break;
        case 2:
            tcg_gen_sha1m_vec(a, a, zero, w);
            break;
        default:
            tcg_gen_sha1p_vec(a, a, zero, w);
            break;
        }
        gen_rev32x4(a);
        tcg_gen_st_vec(a, tcg_env, decode->op[0].offset);
        return;
    }

    switch(decode->immediate & 3) {
    case 0:
        gen_helper_sha1rnds4_f0(OP_PTR0, OP_PTR0, OP_PTR1);
        break;
    case 1:
        gen_helper_sha1rnds4_f1(OP_PTR0, OP_PTR0, OP_PTR1);
        break;
    case 2:
        gen_helper_sha1rnds4_f2(OP_PTR0, OP_PTR0, OP_PTR1);
        break;
    case 3:
        gen_helper_sha1rnds4_f3(OP_PTR0, OP_PTR0, OP_PTR1);
        break;
    }
}

/*
 * x-crypto: SHA256MSG1 is TCG's sha256su0 as it is: both keep W0 to W3 in
 * elements 0 to 3 and take W4 from element 0 of the second source.
 */
static void gen_SHA256MSG1(DisasContext *s, X86DecodedInsn *decode)
{
    if (crypto_can(INDEX_op_sha256su0_vec, MO_32)) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset);
        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset);
        tcg_gen_sha256su0_vec(a, a, b);
        tcg_gen_st_vec(a, tcg_env, decode->op[0].offset);
        return;
    }
    gen_helper_sha256msg1(OP_PTR0, OP_PTR1, OP_PTR2);
}

/*
 * x-crypto: SHA256MSG2 gives W16 to W19 as the first source plus sigma1 of
 * W14, W15, W16, W17, with W14 and W15 in elements 2 and 3 of the second
 * source.  TCG's sha256su1 adds to its first input b[1], b[2], b[3], c[0]
 * and sigma1 of c[2], c[3] and its own first two results: with b zero and
 * c = 0, 0, W14, W15 it is the same.
 */
static void gen_SHA256MSG2(DisasContext *s, X86DecodedInsn *decode)
{
    if (crypto_can(INDEX_op_sha256su1_vec, MO_32) &&
        tcg_can_emit_vec_op(INDEX_op_zip_vec, TCG_TYPE_V128, MO_64) > 0) {
        TCGv_vec a = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec c = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec zero = tcg_constant_vec(TCG_TYPE_V128, MO_32, 0);

        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset);
        tcg_gen_ld_vec(c, tcg_env, decode->op[2].offset);
        tcg_gen_zip_vec(MO_64, c, zero, c, true);
        tcg_gen_sha256su1_vec(a, a, zero, c);
        tcg_gen_st_vec(a, tcg_env, decode->op[0].offset);
        return;
    }
    gen_helper_sha256msg2(OP_PTR0, OP_PTR1, OP_PTR2);
}

/*
 * x-crypto: SHA256RNDS2 with TCG's four-round sha256h and sha256h2.  x86
 * keeps A, B, E, F in elements 3 to 0 of the second source and C, D, G, H
 * in those of the first; the ops take a, b, c, d and e, f, g, h in elements
 * 0 to 3, and four message words from XMM0, whose first two are WK0 and
 * WK1.  Each round makes a new a and e and shifts the others down, so after
 * four rounds the ops hold a4, a3, a2, a1 and e4, e3, e2, e1; rounds 3 and
 * 4, whatever their message words, can't have changed a2, a1, e2 or e1.
 * x86's result after two rounds, A, B, E, F, is a2, a1, e2, e1.
 */
/* perm_vec's pattern for elements 1, 0, 3, 2: each 64-bit half reversed. */
#define SHA256_REV64 0x2301

/*
 * The most recent SHA256RNDS2 form of @kind whose @x the register at @xofs
 * holds and whose @y the register at @yofs holds.
 */
static ShaForm *sha_form_find2(DisasContext *s, int kind, int xofs, int yofs)
{
    for (unsigned i = 1; i <= SHA_FORMS && i <= s->sha_forms_made; i++) {
        ShaForm *f = &s->sha_forms[(s->sha_forms_made - i) % SHA_FORMS];

        if (f->kind == kind &&
            tcg_vec_global_is_copy(f->mark, f->x, tcg_env, xofs) &&
            tcg_vec_global_is_copy(f->ymark, f->y, tcg_env, yofs)) {
            return f;
        }
    }
    return NULL;
}

/*
 * The x86 result of two of the four rounds whose state is @h (a4, a3, a2,
 * a1) and @h2 (e4, e3, e2, e1): F, E, B, A in elements 0 to 3, each 64-bit
 * half reversed.  After rounds 1 and 2 that is e1, e2, a1, a2, the upper
 * halves; after rounds 3 and 4, e3, e4, a3, a4, the lower halves.
 */
static TCGv_vec sha256_result(TCGv_vec h, TCGv_vec h2, bool rounds12)
{
    TCGv_vec x = tcg_temp_new_vec(TCG_TYPE_V128);

    tcg_gen_zip_vec(MO_64, x, h2, h, rounds12);
    tcg_gen_perm_vec(MO_32, x, x, x, SHA256_REV64);
    return x;
}

/*
 * tcg_sha_chain: OpenSSL's pair, SHA256RNDS2 b, a; PSHUFD $0x0e, xmm0, xmm0;
 * SHA256RNDS2 a, b, is four rounds.  The second's operands are the first's
 * result and the first's source, so its state is the first's after two
 * rounds, and its two rounds are rounds 3 and 4 from the first's start,
 * with the low words of XMM0 as it now is: four rounds from that start
 * with WK0 and WK1 of the first's XMM0 and two words of this one, whatever
 * was done to XMM0 in between.  Their state is the next pair's start, in
 * Arm's order.  Rounds 1 and 2 of those four are the first's: the second
 * stores their result over the first's (the same value), so that the
 * first's rounds are dead code, unless something reads the first's result
 * in between.  A sync point in between (a guest load, say) keeps it live
 * for sure: then this insn starts a pair instead.  That keeps the pairing
 * OpenSSL's, which has its loads between pairs, where a TB starts in the
 * middle of a pair; whichever insns are paired, the result is the same.
 */
static bool gen_sha256rnds2_chain(DisasContext *s, X86DecodedInsn *decode)
{
    int dofs = decode->op[1].offset, sofs = decode->op[2].offset;
    TCGv_vec wk = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec h = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec h2 = tcg_temp_new_vec(TCG_TYPE_V128);
    TCGv_vec abcd, efgh, y, x;
    TCGOp *ymark;
    ShaForm *f;

    f = sha_form_find2(s, SHA_FORM_SHA256_PENDING, sofs, dofs);
    if (f && !tcg_sync_point_since(f->mark)) {
        tcg_gen_ld_vec(wk, tcg_env, ZMM_OFFSET(0));
        tcg_gen_zip_vec(MO_64, wk, f->wk, wk, false);
        tcg_gen_sha256h_vec(h, f->abcd, f->efgh, wk);
        tcg_gen_sha256h2_vec(h2, f->efgh, f->abcd, wk);
        y = sha256_result(h, h2, true);
        ymark = tcg_last_op();
        tcg_gen_st_vec(y, tcg_env, sofs);
        x = sha256_result(h, h2, false);
        f = sha_form_new(s, SHA_FORM_SHA256_STATE, x);
        f->abcd = h;
        f->efgh = h2;
        f->y = y;
        f->ymark = ymark;
        tcg_gen_st_vec(x, tcg_env, decode->op[0].offset);
        return true;
    }

    f = sha_form_find2(s, SHA_FORM_SHA256_STATE, sofs, dofs);
    if (f) {
        abcd = f->abcd;
        efgh = f->efgh;
        y = f->x;
        ymark = f->mark;
    } else {
        TCGv_vec s1 = tcg_temp_new_vec(TCG_TYPE_V128);

        y = tcg_temp_new_vec(TCG_TYPE_V128);
        abcd = tcg_temp_new_vec(TCG_TYPE_V128);
        efgh = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_ld_vec(s1, tcg_env, dofs);
        tcg_gen_ld_vec(y, tcg_env, sofs);
        ymark = tcg_last_op();
        tcg_gen_zip_vec(MO_64, abcd, y, s1, true);
        tcg_gen_perm_vec(MO_32, abcd, abcd, abcd, SHA256_REV64);
        tcg_gen_zip_vec(MO_64, efgh, y, s1, false);
        tcg_gen_perm_vec(MO_32, efgh, efgh, efgh, SHA256_REV64);
    }
    tcg_gen_ld_vec(wk, tcg_env, ZMM_OFFSET(0));
    tcg_gen_sha256h_vec(h, abcd, efgh, wk);
    tcg_gen_sha256h2_vec(h2, efgh, abcd, wk);
    x = sha256_result(h, h2, true);
    f = sha_form_new(s, SHA_FORM_SHA256_PENDING, x);
    f->abcd = abcd;
    f->efgh = efgh;
    f->wk = wk;
    f->y = y;
    f->ymark = ymark;
    tcg_gen_st_vec(x, tcg_env, decode->op[0].offset);
    return true;
}

static bool gen_sha256rnds2_inline(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_vec s1, s2, wk, abcd, efgh, h;

    if (!crypto_can(INDEX_op_sha256h_vec, MO_32) ||
        !crypto_can(INDEX_op_sha256h2_vec, MO_32) ||
        tcg_can_emit_vec_op(INDEX_op_zip_vec, TCG_TYPE_V128, MO_64) <= 0 ||
        tcg_can_emit_vec_op(INDEX_op_perm_vec, TCG_TYPE_V128, MO_32) <= 0) {
        return false;
    }
    if (sha_chain_can(s)) {
        return gen_sha256rnds2_chain(s, decode);
    }
    s1 = tcg_temp_new_vec(TCG_TYPE_V128);
    s2 = tcg_temp_new_vec(TCG_TYPE_V128);
    wk = tcg_temp_new_vec(TCG_TYPE_V128);
    abcd = tcg_temp_new_vec(TCG_TYPE_V128);
    efgh = tcg_temp_new_vec(TCG_TYPE_V128);
    h = tcg_temp_new_vec(TCG_TYPE_V128);

    tcg_gen_ld_vec(s1, tcg_env, decode->op[1].offset);
    tcg_gen_ld_vec(s2, tcg_env, decode->op[2].offset);
    tcg_gen_ld_vec(wk, tcg_env, ZMM_OFFSET(0));
    /* A, B, C, D and E, F, G, H: the halves paired, each half reversed. */
    tcg_gen_zip_vec(MO_64, abcd, s2, s1, true);
    tcg_gen_perm_vec(MO_32, abcd, abcd, abcd, SHA256_REV64);
    tcg_gen_zip_vec(MO_64, efgh, s2, s1, false);
    tcg_gen_perm_vec(MO_32, efgh, efgh, efgh, SHA256_REV64);
    tcg_gen_sha256h_vec(h, abcd, efgh, wk);
    tcg_gen_sha256h2_vec(efgh, efgh, abcd, wk);
    /* e1, e2, a1, a2 in elements 0 to 3: the upper halves, reversed. */
    tcg_gen_zip_vec(MO_64, h, efgh, h, true);
    tcg_gen_perm_vec(MO_32, h, h, h, SHA256_REV64);
    tcg_gen_st_vec(h, tcg_env, decode->op[0].offset);
    return true;
}

static void gen_SHA256RNDS2(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 wk0;
    TCGv_i32 wk1;

    if (gen_sha256rnds2_inline(s, decode)) {
        return;
    }
    wk0 = tcg_temp_new_i32();
    wk1 = tcg_temp_new_i32();

    tcg_gen_ld_i32(wk0, tcg_env, ZMM_OFFSET(0) + offsetof(ZMMReg, ZMM_L(0)));
    tcg_gen_ld_i32(wk1, tcg_env, ZMM_OFFSET(0) + offsetof(ZMMReg, ZMM_L(1)));

    gen_helper_sha256rnds2(OP_PTR0, OP_PTR1, OP_PTR2, wk0, wk1);
}

static void gen_SHL(DisasContext *s, X86DecodedInsn *decode)
{
    bool can_be_zero;
    TCGv count;
    MemOp ot = gen_shift_count(s, decode, &can_be_zero, &count, decode->op[2].unit);

    if (!count) {
        return;
    }

    decode->cc_dst = s->T0;
    decode->cc_src = tcg_temp_new();
    tcg_gen_subi_tl(decode->cc_src, count, 1);
    tcg_gen_shl_tl(decode->cc_src, s->T0, decode->cc_src);
    tcg_gen_shl_tl(s->T0, s->T0, count);
    if (can_be_zero) {
        gen_shift_dynamic_flags(s, decode, count, CC_OP_SHLB + ot);
    } else {
        decode->cc_op = CC_OP_SHLB + ot;
    }
}

static void gen_SHLD(DisasContext *s, X86DecodedInsn *decode)
{
    bool can_be_zero;
    TCGv count;
    int unit = decode->e.op3 == X86_TYPE_I ? X86_OP_IMM : X86_OP_INT;
    MemOp ot = gen_shift_count(s, decode, &can_be_zero, &count, unit);

    if (!count) {
        return;
    }

    decode->cc_dst = s->T0;
    decode->cc_src = gen_shiftd_rm_T1(s, ot, false, count);
    if (can_be_zero) {
        gen_shift_dynamic_flags(s, decode, count, CC_OP_SHLB + ot);
    } else {
        decode->cc_op = CC_OP_SHLB + ot;
    }
}

static void gen_SHLX(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    int mask;

    mask = ot == MO_64 ? 63 : 31;
    tcg_gen_andi_tl(s->T1, s->T1, mask);
    tcg_gen_shl_tl(s->T0, s->T0, s->T1);
}

static void gen_SHR(DisasContext *s, X86DecodedInsn *decode)
{
    bool can_be_zero;
    TCGv count;
    MemOp ot = gen_shift_count(s, decode, &can_be_zero, &count, decode->op[2].unit);

    if (!count) {
        return;
    }

    decode->cc_dst = s->T0;
    decode->cc_src = tcg_temp_new();
    tcg_gen_subi_tl(decode->cc_src, count, 1);
    tcg_gen_shr_tl(decode->cc_src, s->T0, decode->cc_src);
    tcg_gen_shr_tl(s->T0, s->T0, count);
    if (can_be_zero) {
        gen_shift_dynamic_flags(s, decode, count, CC_OP_SARB + ot);
    } else {
        decode->cc_op = CC_OP_SARB + ot;
    }
}

static void gen_SHRD(DisasContext *s, X86DecodedInsn *decode)
{
    bool can_be_zero;
    TCGv count;
    int unit = decode->e.op3 == X86_TYPE_I ? X86_OP_IMM : X86_OP_INT;
    MemOp ot = gen_shift_count(s, decode, &can_be_zero, &count, unit);

    if (!count) {
        return;
    }

    decode->cc_dst = s->T0;
    decode->cc_src = gen_shiftd_rm_T1(s, ot, true, count);
    if (can_be_zero) {
        gen_shift_dynamic_flags(s, decode, count, CC_OP_SARB + ot);
    } else {
        decode->cc_op = CC_OP_SARB + ot;
    }
}

static void gen_SHRX(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;
    int mask;

    mask = ot == MO_64 ? 63 : 31;
    tcg_gen_andi_tl(s->T1, s->T1, mask);
    tcg_gen_shr_tl(s->T0, s->T0, s->T1);
}

static void gen_STC(DisasContext *s, X86DecodedInsn *decode)
{
    gen_compute_eflags(s);
    tcg_gen_ori_tl(cpu_cc_src, cpu_cc_src, CC_C);
}

static void gen_STD(DisasContext *s, X86DecodedInsn *decode)
{
    tcg_gen_st_i32(tcg_constant_i32(-1), tcg_env, offsetof(CPUX86State, df));
}

static void gen_STI(DisasContext *s, X86DecodedInsn *decode)
{
    gen_set_eflags(s, IF_MASK);
    s->base.is_jmp = DISAS_EOB_INHIBIT_IRQ;
}

static void gen_VAESKEYGEN(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    assert(!s->vex_l);
    gen_helper_aeskeygenassist_xmm(tcg_env, OP_PTR0, OP_PTR1, imm);
}

static void gen_STMXCSR(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_update_mxcsr(tcg_env);
    tcg_gen_ld32u_tl(s->T0, tcg_env, offsetof(CPUX86State, mxcsr));
}

static void gen_STOS(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->b & 1 ? s->dflag : MO_8;
    gen_repz(s, ot, gen_stos);
}

static void gen_SUB(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    s->cc_srcT = tcg_temp_new();
    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_neg_tl(s->T0, s->T1);
        tcg_gen_atomic_fetch_add_tl(s->cc_srcT, s->A0, s->T0,
                                    s->mem_index, ot | MO_LE);
        tcg_gen_sub_tl(s->T0, s->cc_srcT, s->T1);
    } else {
        tcg_gen_mov_tl(s->cc_srcT, s->T0);
        tcg_gen_sub_tl(s->T0, s->T0, s->T1);
        gen_nzcv_alu(s, decode, INDEX_op_sub, ot);
    }
    prepare_update2_cc(decode, s, CC_OP_SUBB + ot);
}

static void gen_SYSCALL(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_syscall(tcg_env, cur_insn_len_i32(s));
    if (LMA(s)) {
        assume_cc_op(s, CC_OP_EFLAGS);
    }

    /*
     * TF handling for the syscall insn is different. The TF bit is checked
     * after the syscall insn completes. This allows #DB to not be
     * generated after one has entered CPL0 if TF is set in FMASK.
     */
    s->base.is_jmp = DISAS_EOB_RECHECK_TF;
}

static void gen_SYSENTER(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_sysenter(tcg_env);
    s->base.is_jmp = DISAS_EOB_ONLY;
}

static void gen_SYSEXIT(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_sysexit(tcg_env, tcg_constant_i32(s->dflag - 1));
    s->base.is_jmp = DISAS_EOB_ONLY;
}

static void gen_SYSRET(DisasContext *s, X86DecodedInsn *decode)
{
    gen_helper_sysret(tcg_env, tcg_constant_i32(s->dflag - 1));
    if (LMA(s)) {
        assume_cc_op(s, CC_OP_EFLAGS);
    }

    /*
     * TF handling for the sysret insn is different. The TF bit is checked
     * after the sysret insn completes. This allows #DB to be
     * generated "as if" the syscall insn in userspace has just
     * completed.
     */
    s->base.is_jmp = DISAS_EOB_RECHECK_TF;
}

static void gen_TEST(DisasContext *s, X86DecodedInsn *decode)
{
    int cond = (s->prefix & PREFIX_EVEX) ? s->evex4 & 0x0f : CCMP_T;
    uint32_t dfv = evex_to_eflags(s);
    MemOp ot = decode->op[1].ot;

    switch (cond) {
    case CCMP_T:
        gen_AND(s, decode);
        return;
    case CCMP_F:
        decode->cc_op = CC_OP_EFLAGS;
        decode->cc_src = tcg_constant_tl(dfv);
        return;
    default:
        break;
    }

    decode->cc_op = CC_OP_CCMPB + ot;
    decode->cc_dst = tcg_temp_new();
    tcg_gen_and_tl(decode->cc_dst, s->T0, s->T1);

    /* src=0, src2 == dst if cond is true.  */
    gen_dfv_movcond(s, decode, cond, dfv, ot, NULL);
}

static void gen_TZCNT(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[0].ot;

    /* C bit (cc_src) is defined related to the input.  */
    decode->cc_src = tcg_temp_new();
    decode->cc_dst = s->T0;
    decode->cc_op = CC_OP_BMILGB + ot;
    tcg_gen_mov_tl(decode->cc_src, s->T0);

    /* A zero input returns the operand size.  */
    tcg_gen_ctzi_tl(s->T0, s->T0, 8 << ot);
}

static void gen_UD(DisasContext *s, X86DecodedInsn *decode)
{
    gen_illegal_opcode(s);
}

static void gen_VAESIMC(DisasContext *s, X86DecodedInsn *decode)
{
    assert(!s->vex_l);
    if (crypto_can(INDEX_op_aesimc_vec, MO_8)) {
        TCGv_vec t = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(t, tcg_env, decode->op[2].offset);
        tcg_gen_aesimc_vec(t, t);
        tcg_gen_st_vec(t, tcg_env, decode->op[0].offset);
        return;
    }
    gen_helper_aesimc_xmm(tcg_env, OP_PTR0, OP_PTR2);
}

/*
 * 00 = v*ps Vps, Hps, Wpd
 * 66 = v*pd Vpd, Hpd, Wps
 * f3 = v*ss Vss, Hss, Wps
 * f2 = v*sd Vsd, Hsd, Wps
 */
#define SSE_CMP(x) { \
    gen_helper_ ## x ## ps ## _xmm, gen_helper_ ## x ## pd ## _xmm, \
    gen_helper_ ## x ## ss, gen_helper_ ## x ## sd, \
    gen_helper_ ## x ## ps ## _ymm, gen_helper_ ## x ## pd ## _ymm}
static const SSEFunc_0_eppp gen_helper_cmp_funcs[32][6] = {
    SSE_CMP(cmpeq),
    SSE_CMP(cmplt),
    SSE_CMP(cmple),
    SSE_CMP(cmpunord),
    SSE_CMP(cmpneq),
    SSE_CMP(cmpnlt),
    SSE_CMP(cmpnle),
    SSE_CMP(cmpord),

    SSE_CMP(cmpequ),
    SSE_CMP(cmpnge),
    SSE_CMP(cmpngt),
    SSE_CMP(cmpfalse),
    SSE_CMP(cmpnequ),
    SSE_CMP(cmpge),
    SSE_CMP(cmpgt),
    SSE_CMP(cmptrue),

    SSE_CMP(cmpeqs),
    SSE_CMP(cmpltq),
    SSE_CMP(cmpleq),
    SSE_CMP(cmpunords),
    SSE_CMP(cmpneqq),
    SSE_CMP(cmpnltq),
    SSE_CMP(cmpnleq),
    SSE_CMP(cmpords),

    SSE_CMP(cmpequs),
    SSE_CMP(cmpngeq),
    SSE_CMP(cmpngtq),
    SSE_CMP(cmpfalses),
    SSE_CMP(cmpnequs),
    SSE_CMP(cmpgeq),
    SSE_CMP(cmpgtq),
    SSE_CMP(cmptrues),
};
#undef SSE_CMP

/* d = a or b is a NaN, by integer tests, which raise no exception. */
static void gen_fp_isnan2_vec(unsigned vece, TCGv_vec d,
                              TCGv_vec a, TCGv_vec b)
{
    TCGv_vec t = tcg_temp_new_vec_matching(d);
    TCGv_vec inf2 = tcg_constant_vec_matching(d, vece,
                                              vece == MO_32 ? 0xff000000u
                                              : 0xffe0000000000000ull);

    tcg_gen_shli_vec(vece, t, a, 1);
    tcg_gen_cmp_vec(TCG_COND_GTU, vece, t, t, inf2);
    tcg_gen_shli_vec(vece, d, b, 1);
    tcg_gen_cmp_vec(TCG_COND_GTU, vece, d, d, inf2);
    tcg_gen_or_vec(vece, d, d, t);
}

static void gen_fcmpeq_vec(unsigned vece, TCGv_vec d, TCGv_vec a, TCGv_vec b)
{
    tcg_gen_fcmp_vec(TCG_COND_EQ, vece, d, a, b);
}

static void gen_fcmplt_vec(unsigned vece, TCGv_vec d, TCGv_vec a, TCGv_vec b)
{
    tcg_gen_fcmp_vec(TCG_COND_LT, vece, d, a, b);
}

static void gen_fcmple_vec(unsigned vece, TCGv_vec d, TCGv_vec a, TCGv_vec b)
{
    tcg_gen_fcmp_vec(TCG_COND_LE, vece, d, a, b);
}

static void gen_fcmpneq_vec(unsigned vece, TCGv_vec d, TCGv_vec a, TCGv_vec b)
{
    tcg_gen_fcmp_vec(TCG_COND_EQ, vece, d, a, b);
    tcg_gen_not_vec(vece, d, d);
}

static void gen_fcmpnlt_vec(unsigned vece, TCGv_vec d, TCGv_vec a, TCGv_vec b)
{
    tcg_gen_fcmp_vec(TCG_COND_LT, vece, d, a, b);
    tcg_gen_not_vec(vece, d, d);
}

static void gen_fcmpnle_vec(unsigned vece, TCGv_vec d, TCGv_vec a, TCGv_vec b)
{
    tcg_gen_fcmp_vec(TCG_COND_LE, vece, d, a, b);
    tcg_gen_not_vec(vece, d, d);
}

/*
 * Unordered and ordered: the quiet compare raises the exceptions, and is
 * false when the operands are unordered, so folding its result in doesn't
 * change the answer of the integer test but keeps the compare alive.
 */
static void gen_fcmpunord_vec(unsigned vece, TCGv_vec d,
                              TCGv_vec a, TCGv_vec b)
{
    TCGv_vec eq = tcg_temp_new_vec_matching(d);

    tcg_gen_fcmp_vec(TCG_COND_EQ, vece, eq, a, b);
    gen_fp_isnan2_vec(vece, d, a, b);
    tcg_gen_andc_vec(vece, d, d, eq);
}

static void gen_fcmpord_vec(unsigned vece, TCGv_vec d, TCGv_vec a, TCGv_vec b)
{
    TCGv_vec eq = tcg_temp_new_vec_matching(d);

    tcg_gen_fcmp_vec(TCG_COND_EQ, vece, eq, a, b);
    gen_fp_isnan2_vec(vece, d, a, b);
    tcg_gen_orc_vec(vece, d, eq, d);
}

/* What gen_fp_isnan2_vec uses. */
static const TCGOpcode fcmp_int_list[] = {
    INDEX_op_cmp_vec, INDEX_op_shli_vec, 0
};

/*
 * The scalar forms.  The negated and the unordered predicates compute
 * whole vectors (the integer operations raise nothing) and move element 0
 * into the first operand.
 */
static bool gen_fcmp_native_s(DisasContext *s, X86DecodedInsn *decode,
                              int index)
{
    static const TCGCond cond[8] = {
        TCG_COND_EQ, TCG_COND_LT, TCG_COND_LE, TCG_COND_EQ,
        TCG_COND_EQ, TCG_COND_LT, TCG_COND_LE, TCG_COND_EQ,
    };
    unsigned vece = s->prefix & PREFIX_REPZ ? MO_32 : MO_64;
    TCGv_vec a, b, d, t;

    if (index >= ARRAY_SIZE(cond) ||
        !fp_native_s(INDEX_op_fcmps_vec, vece) ||
        !fp_native_s(INDEX_op_movs_vec, vece) ||
        !fp_native(fcmp_int_list, vece)) {
        return false;
    }
    a = fp_scalar_operand(decode, 1, vece);
    b = fp_scalar_operand(decode, 2, vece);
    d = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_fcmps_vec(cond[index], vece, d, a, b);
    if (index >= 3) {
        t = tcg_temp_new_vec(TCG_TYPE_V128);
        switch (index) {
        case 3: /* unord */
            gen_fp_isnan2_vec(vece, t, a, b);
            tcg_gen_andc_vec(vece, t, t, d);
            break;
        case 7: /* ord */
            gen_fp_isnan2_vec(vece, t, a, b);
            tcg_gen_orc_vec(vece, t, d, t);
            break;
        default:
            tcg_gen_not_vec(vece, t, d);
            break;
        }
        tcg_gen_movs_vec(vece, d, a, t);
    }
    fp_scalar_store(decode, d);
    return true;
}

/* The SSE predicates; AVX's other 24 go to the helpers. */
static bool gen_fcmp_native(DisasContext *s, X86DecodedInsn *decode, int index)
{
    FP_NATIVE_GVEC(GVecGen3, eq, gen_fcmpeq_vec, INDEX_op_fcmp_vec);
    FP_NATIVE_GVEC(GVecGen3, lt, gen_fcmplt_vec, INDEX_op_fcmp_vec);
    FP_NATIVE_GVEC(GVecGen3, le, gen_fcmple_vec, INDEX_op_fcmp_vec);
    FP_NATIVE_GVEC(GVecGen3, unord, gen_fcmpunord_vec, INDEX_op_fcmp_vec,
                   INDEX_op_cmp_vec, INDEX_op_shli_vec);
    FP_NATIVE_GVEC(GVecGen3, neq, gen_fcmpneq_vec, INDEX_op_fcmp_vec);
    FP_NATIVE_GVEC(GVecGen3, nlt, gen_fcmpnlt_vec, INDEX_op_fcmp_vec);
    FP_NATIVE_GVEC(GVecGen3, nle, gen_fcmpnle_vec, INDEX_op_fcmp_vec);
    FP_NATIVE_GVEC(GVecGen3, ord, gen_fcmpord_vec, INDEX_op_fcmp_vec,
                   INDEX_op_cmp_vec, INDEX_op_shli_vec);
    static const GVecGen3 * const g[8] = {
        eq, lt, le, unord, neq, nlt, nle, ord
    };

    if (index >= ARRAY_SIZE(g) || fp_scalar(s)) {
        return false;
    }
    return gen_fp_native_3(s, decode, &g[index][!!(s->prefix & PREFIX_DATA)]);
}

static void gen_VCMP(DisasContext *s, X86DecodedInsn *decode)
{
    int index = decode->immediate & (s->prefix & PREFIX_VEX ? 31 : 7);
    int b =
        s->prefix & PREFIX_REPZ  ? 2 /* ss */ :
        s->prefix & PREFIX_REPNZ ? 3 /* sd */ :
        !!(s->prefix & PREFIX_DATA) /* pd */ + (s->vex_l << 2);

    if (fp_scalar(s) ? gen_fcmp_native_s(s, decode, index)
                     : gen_fcmp_native(s, decode, index)) {
        return;
    }
    gen_helper_cmp_funcs[index][b](tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
}

/*
 * COMISS/SD (signaling) and UCOMISS/SD (quiet) with x-ssefp=native: the
 * host compare gives less, equal, greater or unordered, and a table packed
 * in a constant gives ZF, PF and CF (0x01, 0x40, 0, 0x45).
 */
static bool gen_fcomi_native(DisasContext *s, X86DecodedInsn *decode,
                             bool signaling)
{
    unsigned vece = s->prefix & PREFIX_DATA ? MO_64 : MO_32;
    TCGv_vec a, b;
    TCGv_i32 t;

    if (!fp_native_s(INDEX_op_fcmp3_vec, vece)) {
        return false;
    }
    a = fp_scalar_operand(decode, 1, vece);
    b = fp_scalar_operand(decode, 2, vece);
    t = tcg_temp_new_i32();
    tcg_gen_fcmp3_vec(vece, t, a, b, signaling);
    tcg_gen_shli_i32(t, t, 3);
    tcg_gen_shr_i32(t, tcg_constant_i32(0x45004001), t);
    tcg_gen_ext8u_i32(t, t);
    tcg_gen_extu_i32_tl(cpu_cc_src, t);
    set_cc_op(s, CC_OP_EFLAGS);
    return true;
}

static void gen_VCOMI(DisasContext *s, X86DecodedInsn *decode)
{
    SSEFunc_0_epp fn;

    if (gen_fcomi_native(s, decode, true)) {
        return;
    }
    fn = s->prefix & PREFIX_DATA ? gen_helper_comisd : gen_helper_comiss;
    fn(tcg_env, OP_PTR1, OP_PTR2);
    assume_cc_op(s, CC_OP_EFLAGS);
}

/*
 * x-ssefp=native: CVTPD2PS narrows op2's two doubles (VEX.256: four) in
 * MXCSR's mode into the low 64 (128) bits, zeros above (up to the
 * 256 bits of op0 for VEX.256, which is decoded as a ymm); CVTPS2PD widens
 * the low two singles (VEX.256: four) of op2, exactly.  The host
 * conversions round, detect tininess and handle NaNs as the scalar ones
 * do.  The whole source is read before the destination is written, so
 * op0 may be op2.
 */
static bool gen_cvtpd2ps_native(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_vec r, a;

    if (!fp_native_s(INDEX_op_fcvtn_vec, MO_32) ||
        !fp_native_s(INDEX_op_fcvtn2_vec, MO_32)) {
        return false;
    }
    r = tcg_temp_new_vec(TCG_TYPE_V128);
    a = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(a, tcg_env, decode->op[2].offset);
    tcg_gen_fcvtn_vec(MO_32, r, a);
    if (s->vex_l) {
        tcg_gen_ld_vec(a, tcg_env, decode->op[2].offset + 16);
        tcg_gen_fcvtn2_vec(MO_32, r, r, a);
        tcg_gen_st_vec(tcg_constant_vec(TCG_TYPE_V128, MO_64, 0), tcg_env,
                       decode->op[0].offset + 16);
    }
    tcg_gen_st_vec(r, tcg_env, decode->op[0].offset);
    return true;
}

static bool gen_cvtps2pd_native(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_vec a, lo, hi;

    if (!fp_native_s(INDEX_op_fcvtl_vec, MO_32)) {
        return false;
    }
    a = tcg_temp_new_vec(TCG_TYPE_V128);
    lo = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(a, tcg_env, decode->op[2].offset);
    tcg_gen_fcvtl_vec(MO_32, lo, a, false);
    if (s->vex_l) {
        hi = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_fcvtl_vec(MO_32, hi, a, true);
        tcg_gen_st_vec(hi, tcg_env, decode->op[0].offset + 16);
    }
    tcg_gen_st_vec(lo, tcg_env, decode->op[0].offset);
    return true;
}

static void gen_VCVTPD2PS(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_cvtpd2ps_native(s, decode)) {
        return;
    }
    if (s->vex_l) {
        gen_helper_cvtpd2ps_ymm(tcg_env, OP_PTR0, OP_PTR2);
    } else {
        gen_helper_cvtpd2ps_xmm(tcg_env, OP_PTR0, OP_PTR2);
    }
}

static void gen_VCVTPS2PD(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_cvtps2pd_native(s, decode)) {
        return;
    }
    if (s->vex_l) {
        gen_helper_cvtps2pd_ymm(tcg_env, OP_PTR0, OP_PTR2);
    } else {
        gen_helper_cvtps2pd_xmm(tcg_env, OP_PTR0, OP_PTR2);
    }
}

/*
 * x-ssefp=native: VCVTPH2PS widens op2's four halves (VEX.256: eight) to
 * singles, exactly.  The host doesn't flush a half denormal input, nor
 * report it as a denormal operand: x86 ignores DAZ here and raises no DE.
 */
static bool gen_cvtph2ps_native(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_vec a, lo, hi;

    if (!fp_native_s(INDEX_op_fcvtl_vec, MO_16)) {
        return false;
    }
    a = tcg_temp_new_vec(TCG_TYPE_V128);
    lo = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(a, tcg_env, decode->op[2].offset);
    tcg_gen_fcvtl_vec(MO_16, lo, a, false);
    if (s->vex_l) {
        hi = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_fcvtl_vec(MO_16, hi, a, true);
        tcg_gen_st_vec(hi, tcg_env, decode->op[0].offset + 16);
    }
    tcg_gen_st_vec(lo, tcg_env, decode->op[0].offset);
    return true;
}

static void gen_VCVTPH2PS(DisasContext *s, X86DecodedInsn *decode)
{
    if (!gen_cvtph2ps_native(s, decode)) {
        gen_unary_int_sse(s, decode, gen_helper_cvtph2ps_xmm,
                          gen_helper_cvtph2ps_ymm);
    }
}

/*
 * x-ssefp=native: VCVTPS2PH narrows op1's four singles (VEX.256: eight) to
 * halves in the low 64 (128) bits of op0, zeros above; the host doesn't
 * flush a half denormal result, as x86 ignores FTZ here.  With bit 2 of
 * the immediate set, MXCSR's rounding mode applies, which the host FP
 * environment holds.  Otherwise bits 1:0 give the mode: the host converts
 * when MXCSR's mode is that one, tested at run time, and the helper when
 * it isn't.
 */
static void gen_cvtps2ph_native(DisasContext *s, X86DecodedInsn *decode)
{
    int imm = decode->immediate;
    TCGLabel *other = NULL, *done = NULL;
    TCGv_vec r, a;

    if (!(imm & 4)) {
        TCGv_i32 rc = tcg_temp_new_i32();

        other = gen_new_label();
        done = gen_new_label();
        tcg_gen_ld_i32(rc, tcg_env, offsetof(CPUX86State, mxcsr));
        tcg_gen_extract_i32(rc, rc, 13, 2);     /* MXCSR.RC */
        tcg_gen_brcondi_i32(TCG_COND_NE, rc, imm & 3, other);
    }
    r = tcg_temp_new_vec(TCG_TYPE_V128);
    a = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset);
    tcg_gen_fcvtn_vec(MO_16, r, a);
    if (s->vex_l) {
        tcg_gen_ld_vec(a, tcg_env, decode->op[1].offset + 16);
        tcg_gen_fcvtn2_vec(MO_16, r, r, a);
        tcg_gen_st_vec(tcg_constant_vec(TCG_TYPE_V128, MO_64, 0), tcg_env,
                       decode->op[0].offset + 16);
    }
    tcg_gen_st_vec(r, tcg_env, decode->op[0].offset);
    if (other) {
        tcg_gen_br(done);
        gen_set_label(other);
        gen_unary_imm_fp_sse(s, decode, gen_helper_cvtps2ph_xmm,
                             gen_helper_cvtps2ph_ymm);
        gen_set_label(done);
    }
}

static void gen_VCVTPS2PH(DisasContext *s, X86DecodedInsn *decode)
{
    if (fp_native_s(INDEX_op_fcvtn_vec, MO_16) &&
        fp_native_s(INDEX_op_fcvtn2_vec, MO_16)) {
        gen_cvtps2ph_native(s, decode);
    } else {
        gen_unary_imm_fp_sse(s, decode,
                             gen_helper_cvtps2ph_xmm,
                             gen_helper_cvtps2ph_ymm);
    }
    /*
     * VCVTPS2PH is the only instruction that performs an operation on a
     * register source and then *stores* into memory.
     */
    if (decode->op[0].has_ea) {
        gen_store_sse(s, decode, decode->op[0].offset);
    }
}

/*
 * Operand 0 = operand 1 with element 0, of size vece, = operand 2's
 * element 0 converted from the other precision.
 */
static bool gen_fcvt_native_s(DisasContext *s, X86DecodedInsn *decode,
                              unsigned vece)
{
    TCGv_vec a, b, d;

    if (!fp_native_s(INDEX_op_fcvts_vec, vece)) {
        return false;
    }
    a = fp_scalar_operand(decode, 1, vece);
    b = fp_scalar_operand(decode, 2, vece ^ MO_32 ^ MO_64);
    d = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_fcvts_vec(vece, d, a, b);
    fp_scalar_store(decode, d);
    return true;
}

static void gen_VCVTSD2SS(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_fcvt_native_s(s, decode, MO_32)) {
        return;
    }
    gen_helper_cvtsd2ss(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
}

static void gen_VCVTSS2SD(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_fcvt_native_s(s, decode, MO_64)) {
        return;
    }
    gen_helper_cvtss2sd(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2);
}

/*
 * CVTSI2SS/SD with x-ssefp=native: one host conversion from the general
 * register, which leaves the other elements of the first operand in place,
 * and a store of the whole register.
 */
static bool gen_cvtsi2sx_native(DisasContext *s, X86DecodedInsn *decode)
{
    unsigned vece = s->prefix & PREFIX_REPNZ ? MO_64 : MO_32;
    TCGv_vec a, d;

    if (!fp_native_s(INDEX_op_scvtfs_vec, vece)) {
        return false;
    }
    a = fp_scalar_operand(decode, 1, vece);
    d = tcg_temp_new_vec(TCG_TYPE_V128);
#ifdef TARGET_X86_64
    if (decode->op[2].ot == MO_64) {
        tcg_gen_scvtfs_i64_vec(vece, d, a, s->T1);
    } else {
        TCGv_i32 in = tcg_temp_new_i32();

        tcg_gen_extrl_i64_i32(in, s->T1);
        tcg_gen_scvtfs_i32_vec(vece, d, a, in);
    }
#else
    tcg_gen_scvtfs_i32_vec(vece, d, a, s->T1);
#endif
    fp_scalar_store(decode, d);
    return true;
}

static void gen_VCVTSI2Sx(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);
    TCGv_i32 in;

    if (gen_cvtsi2sx_native(s, decode)) {
        return;
    }
    tcg_gen_gvec_mov(MO_64, decode->op[0].offset, decode->op[1].offset, vec_len, vec_len);

#ifdef TARGET_X86_64
    MemOp ot = decode->op[2].ot;
    if (ot == MO_64) {
        if (s->prefix & PREFIX_REPNZ) {
            gen_helper_cvtsq2sd(tcg_env, OP_PTR0, s->T1);
        } else {
            gen_helper_cvtsq2ss(tcg_env, OP_PTR0, s->T1);
        }
        return;
    }
    in = tcg_temp_new_i32();
    tcg_gen_trunc_tl_i32(in, s->T1);
#else
    in = s->T1;
#endif

    if (s->prefix & PREFIX_REPNZ) {
        gen_helper_cvtsi2sd(tcg_env, OP_PTR0, in);
    } else {
        gen_helper_cvtsi2ss(tcg_env, OP_PTR0, in);
    }
}

static inline void gen_VCVTtSx2SI(DisasContext *s, X86DecodedInsn *decode,
                                  SSEFunc_i_ep ss2si, SSEFunc_l_ep ss2sq,
                                  SSEFunc_i_ep sd2si, SSEFunc_l_ep sd2sq)
{
    TCGv_i32 out;

#ifdef TARGET_X86_64
    MemOp ot = decode->op[0].ot;
    if (ot == MO_64) {
        if (s->prefix & PREFIX_REPNZ) {
            sd2sq(s->T0, tcg_env, OP_PTR2);
        } else {
            ss2sq(s->T0, tcg_env, OP_PTR2);
        }
        return;
    }

    out = tcg_temp_new_i32();
#else
    out = s->T0;
#endif
    if (s->prefix & PREFIX_REPNZ) {
        sd2si(out, tcg_env, OP_PTR2);
    } else {
        ss2si(out, tcg_env, OP_PTR2);
    }
#ifdef TARGET_X86_64
    tcg_gen_extu_i32_tl(s->T0, out);
#endif
}

#ifndef TARGET_X86_64
#define gen_helper_cvtss2sq NULL
#define gen_helper_cvtsd2sq NULL
#define gen_helper_cvttss2sq NULL
#define gen_helper_cvttsd2sq NULL
#endif

static bool gen_cvtsx2si_native(DisasContext *s, X86DecodedInsn *decode,
                                bool round);

static void gen_VCVTSx2SI(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_cvtsx2si_native(s, decode, true)) {
        return;
    }
    gen_VCVTtSx2SI(s, decode,
                   gen_helper_cvtss2si, gen_helper_cvtss2sq,
                   gen_helper_cvtsd2si, gen_helper_cvtsd2sq);
}

/*
 * CVTSD2SI to 32 bits with x-ssefp=native: FRINT32 rounds in MXCSR's mode
 * to an integral double in int32's range, or gives -2^31, whose conversion
 * is x86's integer indefinite, for a NaN or a value that rounds out of
 * range.  It raises invalid alone for those and inexact for a fraction in
 * range, as x86 does.  The source is in both elements, so that the second
 * raises nothing else.
 */
static bool gen_cvtsd2si_frint32(DisasContext *s, X86DecodedInsn *decode)
{
    X86DecodedOp *op = &decode->op[2];
    TCGv_vec a;
    TCGv_i32 r;

    if (!fp_native_s(INDEX_op_frint32_vec, MO_64) ||
        !fp_native_s(INDEX_op_fcvtzsi_vec, MO_64)) {
        return false;
    }
    if (op->has_ea) {
        a = fp_scalar_operand(decode, 2, MO_64);
    } else {
        a = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_dup_mem_vec(MO_64, a, tcg_env,
                            ZMM_OFFSET(op->n) + xmm_offset(MO_64));
    }
    tcg_gen_frint32_vec(MO_64, a, a, TCG_FRINT_CURRENT);
    r = tcg_temp_new_i32();
    tcg_gen_fcvtzsi_i32_vec(MO_64, r, a);
    tcg_gen_extu_i32_tl(s->T0, r);
    return true;
}

/*
 * CVTSS2SI/CVTSD2SI and the truncating CVTTSS2SI/CVTTSD2SI with
 * x-ssefp=native.  The rounding forms first round element 0 to an integer
 * in the current rounding mode (the host's follows MXCSR), which raises
 * inexact as x86 does: a scalar rounding, so that the other elements of a
 * register source raise nothing.  Then both convert with the host's
 * conversion, which rounds toward zero.
 * x86 returns the "integer indefinite" (the most negative
 * value) where the input is a NaN or out of range; the host gives 0 or
 * saturates.  So take the indefinite value wherever the input's
 * magnitude, tested as an integer, is at least 2^31 (2^63): that is every
 * NaN, infinity and overflow, and -2^31 (-2^63), whose result is the same
 * value anyway.  Rounding can carry a double just below 2^31 in magnitude
 * to 2^31, where x86 raises only invalid but the host's rounding has
 * raised inexact: that conversion, CVTSD2SI to 32 bits, takes
 * gen_cvtsd2si_frint32, or the helper.
 * Every float beyond the 32-bit range, and every double beyond the 64-bit
 * range, is already an integer, so rounding raises nothing there.
 */
static bool gen_cvtsx2si_native(DisasContext *s, X86DecodedInsn *decode,
                                bool round)
{
    unsigned vece = s->prefix & PREFIX_REPNZ ? MO_64 : MO_32;
    X86DecodedOp *op = &decode->op[2];
    bool is64 = false;
    TCGv_vec a;
    TCGv_i64 bits, r;
    uint64_t limit;
    int ofs;

#ifdef TARGET_X86_64
    is64 = decode->op[0].ot == MO_64;
#endif
    if (round && vece == MO_64 && !is64) {
        return gen_cvtsd2si_frint32(s, decode);
    }
    if (!fp_native_s(INDEX_op_fcvtzsi_vec, vece) ||
        (round && !fp_native_s(INDEX_op_frintxs_vec, vece))) {
        return false;
    }
    a = fp_scalar_operand(decode, 2, vece);
    if (round) {
        TCGv_vec t = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_frintxs_vec(vece, t, a, a);
        a = t;
    }
    bits = tcg_temp_new_i64();
    r = tcg_temp_new_i64();
    if (is64) {
        tcg_gen_fcvtzsi_i64_vec(vece, r, a);
    } else {
        TCGv_i32 t = tcg_temp_new_i32();

        tcg_gen_fcvtzsi_i32_vec(vece, t, a);
        tcg_gen_extu_i32_i64(r, t);
    }

    ofs = op->has_ea ? op->offset : ZMM_OFFSET(op->n) + xmm_offset(vece);
    if (vece == MO_64) {
        tcg_gen_ld_i64(bits, tcg_env, ofs);
        tcg_gen_andi_i64(bits, bits, INT64_MAX);
        limit = is64 ? 0x43e0000000000000ull : 0x41e0000000000000ull;
    } else {
        tcg_gen_ld32u_i64(bits, tcg_env, ofs);
        tcg_gen_andi_i64(bits, bits, INT32_MAX);
        limit = is64 ? 0x5f000000 : 0x4f000000;
    }
    tcg_gen_movcond_i64(TCG_COND_GEU, r, bits, tcg_constant_i64(limit),
                        tcg_constant_i64(is64 ? INT64_MIN : 0x80000000u), r);
    tcg_gen_trunc_i64_tl(s->T0, r);
    return true;
}

static void gen_VCVTTSx2SI(DisasContext *s, X86DecodedInsn *decode)
{
    if (gen_cvtsx2si_native(s, decode, false)) {
        return;
    }
    gen_VCVTtSx2SI(s, decode,
                   gen_helper_cvttss2si, gen_helper_cvttss2sq,
                   gen_helper_cvttsd2si, gen_helper_cvttsd2sq);
}

static void gen_VEXTRACTx128(DisasContext *s, X86DecodedInsn *decode)
{
    int mask = decode->immediate & 1;
    int src_ofs = vector_elem_offset(&decode->op[1], MO_128, mask);
    if (decode->op[0].has_ea) {
        /* VEX-only instruction, no alignment requirements.  */
        gen_sto_env_A0(s, src_ofs, false, false);
    } else {
        tcg_gen_gvec_mov(MO_64, decode->op[0].offset, src_ofs, 16, 16);
    }
}

static void gen_VEXTRACTPS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_pextr(s, decode, MO_32);
}

static void gen_vinsertps(DisasContext *s, X86DecodedInsn *decode, TCGv_i32 tmp)
{
    int val = decode->immediate;
    int dest_word = (val >> 4) & 3;
    int new_mask = (val & 15) | (1 << dest_word);
    int vec_len = 16;

    assert(!s->vex_l);

    if (new_mask == 15) {
        /* All zeroes except possibly for the inserted element */
        tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    } else if (decode->op[1].offset != decode->op[0].offset) {
        gen_store_sse(s, decode, decode->op[1].offset);
    }

    if (new_mask != (val & 15)) {
        tcg_gen_st_i32(tmp, tcg_env,
                       vector_elem_offset(&decode->op[0], MO_32, dest_word));
    }

    if (new_mask != 15) {
        TCGv_i32 zero = tcg_constant_i32(0); /* float32_zero */
        int i;
        for (i = 0; i < 4; i++) {
            if ((val >> i) & 1) {
                tcg_gen_st_i32(zero, tcg_env,
                               vector_elem_offset(&decode->op[0], MO_32, i));
            }
        }
    }
}

static void gen_VINSERTPS_r(DisasContext *s, X86DecodedInsn *decode)
{
    int val = decode->immediate;
    TCGv_i32 tmp;

    if (vperm_insert_ok(decode, MO_32)) {
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(b, tcg_env, decode->op[2].offset);
        gen_vperm_insert(s, decode, MO_32, b, (val >> 6) & 3,
                         (val >> 4) & 3, val & 15);
        return;
    }
    tmp = tcg_temp_new_i32();
    tcg_gen_ld_i32(tmp, tcg_env,
                   vector_elem_offset(&decode->op[2], MO_32, (val >> 6) & 3));
    gen_vinsertps(s, decode, tmp);
}

static void gen_VINSERTPS_m(DisasContext *s, X86DecodedInsn *decode)
{
    int val = decode->immediate;
    TCGv_i32 tmp = tcg_temp_new_i32();

    tcg_gen_qemu_ld_i32(tmp, s->A0, s->mem_index, MO_LEUL);
    if (vperm_insert_ok(decode, MO_32)) {
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_dup_i32_vec(MO_32, b, tmp);
        gen_vperm_insert(s, decode, MO_32, b, 0, (val >> 4) & 3, val & 15);
        return;
    }
    gen_vinsertps(s, decode, tmp);
}

static void gen_VINSERTx128(DisasContext *s, X86DecodedInsn *decode)
{
    int mask = decode->immediate & 1;
    tcg_gen_gvec_mov(MO_64,
                     decode->op[0].offset + offsetof(YMMReg, YMM_X(mask)),
                     decode->op[2].offset + offsetof(YMMReg, YMM_X(0)), 16, 16);
    tcg_gen_gvec_mov(MO_64,
                     decode->op[0].offset + offsetof(YMMReg, YMM_X(!mask)),
                     decode->op[1].offset + offsetof(YMMReg, YMM_X(!mask)), 16, 16);
}

static inline void gen_maskmov(DisasContext *s, X86DecodedInsn *decode,
                               SSEFunc_0_eppt xmm, SSEFunc_0_eppt ymm)
{
    if (!s->vex_l) {
        xmm(tcg_env, OP_PTR2, OP_PTR1, s->A0);
    } else {
        ymm(tcg_env, OP_PTR2, OP_PTR1, s->A0);
    }
}

/* The loads take the address only: masked-off elements must not fault. */
static inline void gen_maskmov_ld(DisasContext *s, X86DecodedInsn *decode,
                                  SSEFunc_0_eppt xmm, SSEFunc_0_eppt ymm)
{
    if (!s->vex_l) {
        xmm(tcg_env, OP_PTR0, OP_PTR1, s->A0);
    } else {
        ymm(tcg_env, OP_PTR0, OP_PTR1, s->A0);
    }
}

static void gen_VMASKMOVPD(DisasContext *s, X86DecodedInsn *decode)
{
    gen_maskmov_ld(s, decode, gen_helper_vpmaskmovq_ld_xmm,
                   gen_helper_vpmaskmovq_ld_ymm);
}

static void gen_VMASKMOVPS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_maskmov_ld(s, decode, gen_helper_vpmaskmovd_ld_xmm,
                   gen_helper_vpmaskmovd_ld_ymm);
}

static void gen_VMASKMOVPD_st(DisasContext *s, X86DecodedInsn *decode)
{
    gen_maskmov(s, decode, gen_helper_vpmaskmovq_st_xmm, gen_helper_vpmaskmovq_st_ymm);
}

static void gen_VMASKMOVPS_st(DisasContext *s, X86DecodedInsn *decode)
{
    gen_maskmov(s, decode, gen_helper_vpmaskmovd_st_xmm, gen_helper_vpmaskmovd_st_ymm);
}

static void gen_VMOVHPx_ld(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 t = tcg_temp_new_i64();

    if (vperm_insert_ok(decode, MO_64)) {
        TCGv_vec b = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index, MO_LEUQ);
        tcg_gen_dup_i64_vec(MO_64, b, t);
        gen_vperm_insert(s, decode, MO_64, b, 0, 1, 0);
        return;
    }
    gen_ldq_env_A0(s, decode->op[0].offset + offsetof(XMMReg, XMM_Q(1)));
    if (decode->op[0].offset != decode->op[1].offset) {
        tcg_gen_ld_i64(t, tcg_env, decode->op[1].offset + offsetof(XMMReg, XMM_Q(0)));
        tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(0)));
    }
}

static void gen_VMOVHPx_st(DisasContext *s, X86DecodedInsn *decode)
{
    gen_stq_env_A0(s, decode->op[2].offset + offsetof(XMMReg, XMM_Q(1)));
}

static void gen_VMOVHPx(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 t = tcg_temp_new_i64();

    if (decode->op[0].offset != decode->op[2].offset) {
        tcg_gen_ld_i64(t, tcg_env, decode->op[2].offset + offsetof(XMMReg, XMM_Q(1)));
        tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(1)));
    }
    if (decode->op[0].offset != decode->op[1].offset) {
        tcg_gen_ld_i64(t, tcg_env, decode->op[1].offset + offsetof(XMMReg, XMM_Q(0)));
        tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(0)));
    }
}

static void gen_VMOVHLPS(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 t = tcg_temp_new_i64();

    tcg_gen_ld_i64(t, tcg_env, decode->op[2].offset + offsetof(XMMReg, XMM_Q(1)));
    tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(0)));
    if (decode->op[0].offset != decode->op[1].offset) {
        tcg_gen_ld_i64(t, tcg_env, decode->op[1].offset + offsetof(XMMReg, XMM_Q(1)));
        tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(1)));
    }
}

static void gen_VMOVLHPS(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 t = tcg_temp_new_i64();

    tcg_gen_ld_i64(t, tcg_env, decode->op[2].offset);
    tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(1)));
    if (decode->op[0].offset != decode->op[1].offset) {
        tcg_gen_ld_i64(t, tcg_env, decode->op[1].offset + offsetof(XMMReg, XMM_Q(0)));
        tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(0)));
    }
}

/*
 * Note that MOVLPx supports 256-bit operation unlike MOVHLPx, MOVLHPx, MOXHPx.
 * Use a gvec move to move everything above the bottom 64 bits.
 */

/*
 * Scalar moves with x-ssefp=native: write the whole register, as the
 * scalar operations do.  A later vector load of the register then reads
 * what one store wrote, or within a TB the host register.
 * Operand 0 = operand 1 with element 0 replaced by operand 2's.
 */
static bool gen_movs_native(DisasContext *s, X86DecodedInsn *decode,
                            unsigned vece)
{
    TCGv_vec a, b, d;

    if (!fp_native_s(INDEX_op_movs_vec, vece)) {
        return false;
    }
    a = fp_scalar_operand(decode, 1, vece);
    b = fp_scalar_operand(decode, 2, vece);
    d = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_movs_vec(vece, d, a, b);
    fp_scalar_store(decode, d);
    return true;
}

/* The same from memory; without merge, the other elements are zero. */
static bool gen_movs_native_ld(DisasContext *s, X86DecodedInsn *decode,
                               unsigned vece, bool merge)
{
    TCGv_vec a, b, d;

    if (!fp_native_s(INDEX_op_movs_vec, vece)) {
        return false;
    }
    b = tcg_temp_new_vec(TCG_TYPE_V128);
    if (!merge &&
        tcg_can_emit_vec_op(INDEX_op_movz_vec, TCG_TYPE_V128, vece) > 0) {
        /* The other elements zero: one host move from the loaded value. */
        TCGv_i64 t = tcg_temp_new_i64();

        tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index,
                            vece == MO_32 ? MO_LEUL : MO_LEUQ);
        tcg_gen_movz_vec_i64(vece, b, t);
        fp_scalar_store(decode, b);
        return true;
    }
    if (vece == MO_32) {
        TCGv_i32 t = tcg_temp_new_i32();

        tcg_gen_qemu_ld_i32(t, s->A0, s->mem_index, MO_LEUL);
        tcg_gen_dup_i32_vec(MO_32, b, t);
    } else {
        TCGv_i64 t = tcg_temp_new_i64();

        tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index, MO_LEUQ);
        tcg_gen_dup_i64_vec(MO_64, b, t);
    }
    a = merge ? fp_scalar_operand(decode, 1, vece)
              : tcg_constant_vec(TCG_TYPE_V128, MO_64, 0);
    d = tcg_temp_new_vec(TCG_TYPE_V128);
    tcg_gen_movs_vec(vece, d, a, b);
    fp_scalar_store(decode, d);
    return true;
}

static void gen_VMOVLPx(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);
    TCGv_i64 t = tcg_temp_new_i64();

    if (gen_movs_native(s, decode, MO_64)) {
        return;
    }
    tcg_gen_ld_i64(t, tcg_env, decode->op[2].offset + offsetof(XMMReg, XMM_Q(0)));
    tcg_gen_gvec_mov(MO_64, decode->op[0].offset, decode->op[1].offset, vec_len, vec_len);
    tcg_gen_st_i64(t, tcg_env, decode->op[0].offset + offsetof(XMMReg, XMM_Q(0)));
}

static void gen_VMOVLPx_ld(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);
    TCGv_i64 t = tcg_temp_new_i64();

    if (gen_movs_native_ld(s, decode, MO_64, true)) {
        return;
    }
    tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index, MO_LEUQ);
    tcg_gen_gvec_mov(MO_64, decode->op[0].offset, decode->op[1].offset, vec_len, vec_len);
    tcg_gen_st_i64(t, OP_PTR0, offsetof(ZMMReg, ZMM_Q(0)));
}

static void gen_VMOVLPx_st(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 t = tcg_temp_new_i64();

    if (tcg_ssefp_native) {
        tcg_gen_ld_i64(t, tcg_env, ZMM_OFFSET(decode->op[2].n) +
                       offsetof(ZMMReg, ZMM_Q(0)));
    } else {
        tcg_gen_ld_i64(t, OP_PTR2, offsetof(ZMMReg, ZMM_Q(0)));
    }
    tcg_gen_qemu_st_i64(t, s->A0, s->mem_index, MO_LEUQ);
}

static void gen_VMOVSD_ld(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i64 zero = tcg_constant_i64(0);
    TCGv_i64 t = tcg_temp_new_i64();

    if (gen_movs_native_ld(s, decode, MO_64, false)) {
        return;
    }
    tcg_gen_qemu_ld_i64(t, s->A0, s->mem_index, MO_LEUQ);
    tcg_gen_st_i64(zero, OP_PTR0, offsetof(ZMMReg, ZMM_Q(1)));
    tcg_gen_st_i64(t, OP_PTR0, offsetof(ZMMReg, ZMM_Q(0)));
}

static void gen_VMOVSS(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);
    TCGv_i32 tmp = tcg_temp_new_i32();

    if (gen_movs_native(s, decode, MO_32)) {
        return;
    }
    tcg_gen_ld_i32(tmp, OP_PTR2, offsetof(ZMMReg, ZMM_L(0)));
    tcg_gen_gvec_mov(MO_64, decode->op[0].offset, decode->op[1].offset, vec_len, vec_len);
    tcg_gen_st_i32(tmp, OP_PTR0, offsetof(ZMMReg, ZMM_L(0)));
}

static void gen_VMOVSS_ld(DisasContext *s, X86DecodedInsn *decode)
{
    int vec_len = vector_len(s, decode);
    TCGv_i32 tmp = tcg_temp_new_i32();

    if (gen_movs_native_ld(s, decode, MO_32, false)) {
        return;
    }
    tcg_gen_qemu_ld_i32(tmp, s->A0, s->mem_index, MO_LEUL);
    tcg_gen_gvec_dup_imm(MO_64, decode->op[0].offset, vec_len, vec_len, 0);
    tcg_gen_st_i32(tmp, OP_PTR0, offsetof(ZMMReg, ZMM_L(0)));
}

static void gen_VMOVSS_st(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 tmp = tcg_temp_new_i32();

    if (tcg_ssefp_native) {
        /* Element 0 of the register itself, rather than through a pointer. */
        tcg_gen_ld_i32(tmp, tcg_env, ZMM_OFFSET(decode->op[2].n) +
                       offsetof(ZMMReg, ZMM_L(0)));
    } else {
        tcg_gen_ld_i32(tmp, OP_PTR2, offsetof(ZMMReg, ZMM_L(0)));
    }
    tcg_gen_qemu_st_i32(tmp, s->A0, s->mem_index, MO_LEUL);
}

static void gen_VPMASKMOV(DisasContext *s, X86DecodedInsn *decode)
{
    if (s->vex_w) {
        gen_VMASKMOVPD(s, decode);
    } else {
        gen_VMASKMOVPS(s, decode);
    }
}

static void gen_VPMASKMOV_st(DisasContext *s, X86DecodedInsn *decode)
{
    if (s->vex_w) {
        gen_VMASKMOVPD_st(s, decode);
    } else {
        gen_VMASKMOVPS_st(s, decode);
    }
}

/*
 * With tcg_vpermvar, vpermd/vpermps as table lookups: each dword index i
 * (low 3 bits) becomes the bytes 4i..4i+3, looked up in the source's low
 * 128 bits (bytes 0-15) and, 16 less, in its high 128 bits; a lookup out
 * of range gives 0, so OR-ing the two gives the result.  Every operand is
 * read before operand 0 is written.
 */
static bool gen_vpermd_tbl(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_vec src[2], r[2];
    TCGv_vec seven, scale, bytes, sixteen;

    if (!tcg_vpermvar || decode->op[0].unit != X86_OP_SSE
        || tcg_can_emit_vec_op(INDEX_op_tbl_vec, TCG_TYPE_V128, MO_8) <= 0
        || tcg_can_emit_vec_op(INDEX_op_mul_vec, TCG_TYPE_V128, MO_32) <= 0) {
        return false;
    }
    seven = tcg_constant_vec(TCG_TYPE_V128, MO_32, 7);
    scale = tcg_constant_vec(TCG_TYPE_V128, MO_32, 0x04040404);
    bytes = tcg_constant_vec(TCG_TYPE_V128, MO_32, 0x03020100);
    sixteen = tcg_constant_vec(TCG_TYPE_V128, MO_8, 16);
    for (int h = 0; h < 2; h++) {
        src[h] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_ld_vec(src[h], tcg_env, decode->op[2].offset + 16 * h);
    }
    for (int h = 0; h < 2; h++) {
        TCGv_vec idx = tcg_temp_new_vec(TCG_TYPE_V128);
        TCGv_vec hi = tcg_temp_new_vec(TCG_TYPE_V128);

        tcg_gen_ld_vec(idx, tcg_env, decode->op[1].offset + 16 * h);
        tcg_gen_and_vec(MO_32, idx, idx, seven);
        tcg_gen_mul_vec(MO_32, idx, idx, scale);
        tcg_gen_add_vec(MO_32, idx, idx, bytes);
        r[h] = tcg_temp_new_vec(TCG_TYPE_V128);
        tcg_gen_tbl_vec(r[h], src[0], idx);
        tcg_gen_sub_vec(MO_8, idx, idx, sixteen);
        tcg_gen_tbl_vec(hi, src[1], idx);
        tcg_gen_or_vec(MO_8, r[h], r[h], hi);
    }
    for (int h = 0; h < 2; h++) {
        tcg_gen_st_vec(r[h], tcg_env, decode->op[0].offset + 16 * h);
    }
    return true;
}

static void gen_VPERMD(DisasContext *s, X86DecodedInsn *decode)
{
    assert(s->vex_l);
    if (!gen_vpermd_tbl(s, decode)) {
        gen_helper_vpermd_ymm(OP_PTR0, OP_PTR1, OP_PTR2);
    }
}

static void gen_VPERM2x128(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = tcg_constant8u_i32(decode->immediate);
    assert(s->vex_l);

    /* With tcg_vperm, 128-bit moves: each lane from one of four, or zero. */
    if (tcg_vperm) {
        TCGv_vec src[4], r[2];

        for (int i = 0; i < 4; i++) {
            src[i] = tcg_temp_new_vec(TCG_TYPE_V128);
            tcg_gen_ld_vec(src[i], tcg_env,
                           decode->op[1 + i / 2].offset + 16 * (i & 1));
        }
        for (int l = 0; l < 2; l++) {
            unsigned sel = (decode->immediate & 0xff) >> (4 * l);

            r[l] = tcg_temp_new_vec(TCG_TYPE_V128);
            if (sel & 8) {
                tcg_gen_dupi_vec(MO_64, r[l], 0);
            } else {
                tcg_gen_mov_vec(r[l], src[sel & 3]);
            }
        }
        tcg_gen_st_vec(r[0], tcg_env, decode->op[0].offset);
        tcg_gen_st_vec(r[1], tcg_env, decode->op[0].offset + 16);
        return;
    }
    gen_helper_vpermdq_ymm(OP_PTR0, OP_PTR1, OP_PTR2, imm);
}

static void gen_VPHMINPOSUW(DisasContext *s, X86DecodedInsn *decode)
{
    assert(!s->vex_l);
    gen_helper_phminposuw_xmm(tcg_env, OP_PTR0, OP_PTR2);
}

static void gen_VROUNDSD(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm;

    assert(!s->vex_l);
    if (gen_fp_native_round_s(s, decode, MO_64)) {
        return;
    }
    imm = tcg_constant8u_i32(decode->immediate);
    gen_helper_roundsd_xmm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, imm);
}

static void gen_VROUNDSS(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm;

    assert(!s->vex_l);
    if (gen_fp_native_round_s(s, decode, MO_32)) {
        return;
    }
    imm = tcg_constant8u_i32(decode->immediate);
    gen_helper_roundss_xmm(tcg_env, OP_PTR0, OP_PTR1, OP_PTR2, imm);
}

static void gen_VSHUF(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_i32 imm = tcg_constant_i32(decode->immediate);
    unsigned i = decode->immediate & 0xff;
    SSEFunc_0_pppi ps, pd, fn;
    uint32_t pat[2];

    /* SHUFPS: two elements of each input; SHUFPD: one bit per element. */
    if (s->prefix & PREFIX_DATA) {
        for (int l = 0; l < 2; l++) {
            pat[l] = PERM2((i >> (2 * l)) & 1, 2 + ((i >> (2 * l + 1)) & 1));
        }
        if (gen_vperm(s, decode, MO_64, 1, 2, pat)) {
            return;
        }
    } else {
        pat[0] = pat[1] = PERM4(i & 3, (i >> 2) & 3,
                                4 + ((i >> 4) & 3), 4 + (i >> 6));
        if (gen_vperm(s, decode, MO_32, 1, 2, pat)) {
            return;
        }
    }
    ps = s->vex_l ? gen_helper_shufps_ymm : gen_helper_shufps_xmm;
    pd = s->vex_l ? gen_helper_shufpd_ymm : gen_helper_shufpd_xmm;
    fn = s->prefix & PREFIX_DATA ? pd : ps;
    fn(OP_PTR0, OP_PTR1, OP_PTR2, imm);
}

static void gen_VUCOMI(DisasContext *s, X86DecodedInsn *decode)
{
    SSEFunc_0_epp fn;

    if (gen_fcomi_native(s, decode, false)) {
        return;
    }
    fn = s->prefix & PREFIX_DATA ? gen_helper_ucomisd : gen_helper_ucomiss;
    fn(tcg_env, OP_PTR1, OP_PTR2);
    assume_cc_op(s, CC_OP_EFLAGS);
}

static void gen_VZEROALL(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv_ptr ptr = tcg_temp_new_ptr();

    tcg_gen_addi_ptr(ptr, tcg_env, offsetof(CPUX86State, xmm_regs));
    gen_helper_memset(ptr, ptr, tcg_constant_i32(0),
                      tcg_constant_ptr(CPU_NB_REGS * sizeof(ZMMReg)));
}

static void gen_VZEROUPPER(DisasContext *s, X86DecodedInsn *decode)
{
    int i;

    if (tcg_vexzero) {
        s->ymmh_pending = MAKE_64BIT_MASK(0, CPU_NB_REGS);
        return;
    }

    for (i = 0; i < CPU_NB_REGS; i++) {
        int offset = offsetof(CPUX86State, xmm_regs[i].ZMM_X(1));
        tcg_gen_gvec_dup_imm(MO_64, offset, 16, 16, 0);
    }
}

static void gen_WAIT(DisasContext *s, X86DecodedInsn *decode)
{
    if ((s->flags & (HF_MP_MASK | HF_TS_MASK)) == (HF_MP_MASK | HF_TS_MASK)) {
        gen_NM_exception(s);
    } else {
        gen_check_cr0_fp(s, HF_MP_MASK | HF_TS_MASK, true, EXCP07_PREX);
        /* needs to be treated as I/O because of ferr_irq */
        translator_io_start(&s->base);
        gen_helper_fwait(tcg_env);
    }
}

#ifndef CONFIG_USER_ONLY
static void gen_WRMSR(DisasContext *s, X86DecodedInsn *decode)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_wrmsr(tcg_env);
    s->base.is_jmp = DISAS_EOB_NEXT;
}
#else
#define gen_WRMSR gen_unreachable
#endif

static void gen_WRxxBASE(DisasContext *s, X86DecodedInsn *decode)
{
    TCGv base = cpu_seg_base[s->modrm & 8 ? R_GS : R_FS];

    /* Preserve hflags bits by testing CR4 at runtime.  */
    gen_helper_cr4_testbit(tcg_env, tcg_constant_i32(CR4_FSGSBASE_MASK));
#ifdef CONFIG_WINDOWS_USER
    /* GS stays the TEB, as under Windows' own emulator. */
    if (s->modrm & 8) {
        return;
    }
#endif
    tcg_gen_mov_tl(base, s->T0);
}

static void gen_XADD(DisasContext *s, X86DecodedInsn *decode)
{
    MemOp ot = decode->op[1].ot;

    decode->cc_dst = tcg_temp_new();
    decode->cc_src = s->T1;
    decode->cc_op = CC_OP_ADDB + ot;

    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_fetch_add_tl(s->T0, s->A0, s->T1, s->mem_index, ot | MO_LE);
        tcg_gen_add_tl(decode->cc_dst, s->T0, s->T1);
    } else {
        tcg_gen_add_tl(decode->cc_dst, s->T0, s->T1);
        /*
         * NOTE: writing memory first is important for MMU exceptions,
         * but "new result" wins for XADD AX, AX.
         */
        gen_writeback(s, decode, 0, decode->cc_dst);
    }
    if (decode->op[0].has_ea || decode->op[2].n != decode->op[0].n) {
        gen_writeback(s, decode, 2, s->T0);
    }
}

static void gen_XCHG(DisasContext *s, X86DecodedInsn *decode)
{
    if (s->prefix & PREFIX_LOCK) {
        tcg_gen_atomic_xchg_tl(s->T0, s->A0, s->T1,
                               s->mem_index, decode->op[0].ot | MO_LE);
        /* now store old value into register operand */
        gen_op_mov_reg_v(s, decode->op[2].ot, decode->op[2].n, s->T0);
    } else {
        /* move destination value into source operand, source preserved in T1 */
        gen_op_mov_reg_v(s, decode->op[2].ot, decode->op[2].n, s->T0);
        tcg_gen_mov_tl(s->T0, s->T1);
    }
}

static void gen_XLAT(DisasContext *s, X86DecodedInsn *decode)
{
    /* AL is already zero-extended into s->T0.  */
    tcg_gen_add_tl(s->A0, cpu_regs[R_EBX], s->T0);
    gen_lea_v_seg(s, s->A0, R_DS, s->override);
    gen_op_ld_v(s, MO_8, s->T0, s->A0);
}

static void gen_XOR(DisasContext *s, X86DecodedInsn *decode)
{
    /* special case XOR reg, reg */
    if (decode->op[1].unit == X86_OP_INT &&
        decode->op[2].unit == X86_OP_INT &&
        decode->op[1].n == decode->op[2].n) {
        tcg_gen_movi_tl(s->T0, 0);
        decode->cc_op = CC_OP_EFLAGS;
        decode->cc_src = tcg_constant_tl(CC_Z | CC_P);
    } else {
        MemOp ot = decode->op[1].ot;

        if (s->prefix & PREFIX_LOCK) {
            tcg_gen_atomic_xor_fetch_tl(s->T0, s->A0, s->T1,
                                        s->mem_index, ot | MO_LE);
        } else {
            tcg_gen_xor_tl(s->T0, s->T0, s->T1);
        }
        prepare_update1_cc(decode, s, CC_OP_LOGICB + ot);
    }
}

static void gen_XRSTOR(DisasContext *s, X86DecodedInsn *decode)
{
    gen_vexzero_flush(s);
    TCGv_i64 features = tcg_temp_new_i64();

    tcg_gen_concat_tl_i64(features, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    gen_helper_xrstor(tcg_env, s->A0, features);
    if (s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_MPX) {
        /*
         * XRSTOR is how MPX is enabled, which changes how
         * we translate.  Thus we need to end the TB.
         */
        s->base.is_jmp = DISAS_EOB_NEXT;
    }
}

#ifndef CONFIG_USER_ONLY
static void gen_XRSTORS(DisasContext *s, X86DecodedInsn *decode)
{
    gen_vexzero_flush(s);
    TCGv_i64 features = tcg_temp_new_i64();

    tcg_gen_concat_tl_i64(features, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    gen_helper_xrstors(tcg_env, s->A0, features);
    if (s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_MPX) {
        s->base.is_jmp = DISAS_EOB_NEXT;
    }
}
#else
/* XRSTORS and XSAVES need CPL 0.  */
#define gen_XRSTORS gen_exception_gpf_insn
#endif

static void gen_XSAVE(DisasContext *s, X86DecodedInsn *decode)
{
    gen_vexzero_flush(s);
    TCGv_i64 features = tcg_temp_new_i64();

    tcg_gen_concat_tl_i64(features, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    gen_helper_xsave(tcg_env, s->A0, features);
}

static void gen_XSAVEOPT(DisasContext *s, X86DecodedInsn *decode)
{
    gen_vexzero_flush(s);
    TCGv_i64 features = tcg_temp_new_i64();

    tcg_gen_concat_tl_i64(features, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    gen_helper_xsave(tcg_env, s->A0, features);
}

static void gen_XSAVEC(DisasContext *s, X86DecodedInsn *decode)
{
    gen_vexzero_flush(s);
    TCGv_i64 features = tcg_temp_new_i64();

    tcg_gen_concat_tl_i64(features, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    gen_helper_xsavec(tcg_env, s->A0, features);
}

#ifndef CONFIG_USER_ONLY
static void gen_XSAVES(DisasContext *s, X86DecodedInsn *decode)
{
    gen_vexzero_flush(s);
    TCGv_i64 features = tcg_temp_new_i64();

    tcg_gen_concat_tl_i64(features, cpu_regs[R_EAX], cpu_regs[R_EDX]);
    gen_helper_xsaves(tcg_env, s->A0, features);
}
#else
#define gen_XSAVES gen_exception_gpf_insn
#endif

/*
 * The insns that may keep a lazy rotate's state (CC_OP_COX) or read it:
 * none of them converts it to EFLAGS (gen_flush_cox) with an op that may
 * fault both before and after the conversion.  Readers convert only for
 * PF, BE, L or LE, and after their own loads (CMOVcc) or with no access
 * at all (Jcc, SETcc to a register; SETcc to memory reads into a temp).
 */
static bool cox_keeps(X86GenFunc gen)
{
    return gen == gen_MOV || gen == gen_NOP90 ||
           gen == gen_LEA || gen == gen_PUSH ||
           gen == gen_POP || gen == gen_XCHG || gen == gen_CBW ||
           gen == gen_CWD || gen == gen_NOT || gen == gen_NEG ||
           gen == gen_ADD || gen == gen_ADC || gen == gen_SUB ||
           gen == gen_SBB || gen == gen_AND || gen == gen_OR ||
           gen == gen_XOR || gen == gen_CMP || gen == gen_TEST ||
           gen == gen_INC || gen == gen_DEC || gen == gen_ROL ||
           gen == gen_ROR || gen == gen_SHL || gen == gen_SHR ||
           gen == gen_SAR || gen == gen_IMUL || gen == gen_IMUL3 ||
           gen == gen_MUL || gen == gen_Jcc || gen == gen_SETcc ||
           gen == gen_CMOVcc;
}
