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

/*
 * DEF(name, oargs, iargs, cargs, flags)
 */

/* predefined ops */
DEF(discard, 1, 0, 0, TCG_OPF_NOT_PRESENT)
/* Fault-optional globals are read here (tcg_faultflags); no code. */
DEF(flags_use, 0, 0, 1, TCG_OPF_NOT_PRESENT)
DEF(set_label, 0, 0, 1, TCG_OPF_BB_END | TCG_OPF_NOT_PRESENT)

/* variable number of parameters */
DEF(call, 0, 0, 3, TCG_OPF_CALL_CLOBBER | TCG_OPF_NOT_PRESENT)

DEF(br, 0, 0, 1, TCG_OPF_BB_END | TCG_OPF_NOT_PRESENT)
DEF(brcond, 0, 2, 2, TCG_OPF_BB_END | TCG_OPF_COND_BRANCH | TCG_OPF_INT)

DEF(mb, 0, 0, 1, TCG_OPF_NOT_PRESENT)
/* x-smc=check: leave unless the TB's guest code is unchanged (smc_ck_*). */
DEF(smc_check, 0, 0, 0, TCG_OPF_SIDE_EFFECTS | TCG_OPF_NOT_PRESENT)
DEF(host_counter, 1, 0, 1, TCG_OPF_INT)
DEF(spin_hint, 0, 0, 0, TCG_OPF_NOT_PRESENT)

DEF(mov, 1, 1, 0, TCG_OPF_INT | TCG_OPF_NOT_PRESENT)

DEF(add, 1, 2, 0, TCG_OPF_INT)
DEF(addr_dep, 1, 2, 0, TCG_OPF_INT)
DEF(and, 1, 2, 0, TCG_OPF_INT)
DEF(andc, 1, 2, 0, TCG_OPF_INT)
DEF(bswap16, 1, 1, 1, TCG_OPF_INT)
DEF(bswap32, 1, 1, 1, TCG_OPF_INT)
DEF(bswap64, 1, 1, 1, TCG_OPF_INT)
DEF(clz, 1, 2, 0, TCG_OPF_INT)
DEF(crc32c, 1, 2, 1, TCG_OPF_INT)
DEF(ctpop, 1, 1, 0, TCG_OPF_INT)
DEF(ctz, 1, 2, 0, TCG_OPF_INT)
DEF(deposit, 1, 2, 2, TCG_OPF_INT)
DEF(divs, 1, 2, 0, TCG_OPF_INT)
DEF(divs2, 2, 3, 0, TCG_OPF_INT)
DEF(divu, 1, 2, 0, TCG_OPF_INT)
DEF(divu2, 2, 3, 0, TCG_OPF_INT)
DEF(eqv, 1, 2, 0, TCG_OPF_INT)
DEF(extract, 1, 1, 2, TCG_OPF_INT)
DEF(extract2, 1, 2, 1, TCG_OPF_INT)
DEF(ld8u, 1, 1, 1, TCG_OPF_INT)
DEF(ld8s, 1, 1, 1, TCG_OPF_INT)
DEF(ld16u, 1, 1, 1, TCG_OPF_INT)
DEF(ld16s, 1, 1, 1, TCG_OPF_INT)
DEF(ld32u, 1, 1, 1, TCG_OPF_INT)
DEF(ld32s, 1, 1, 1, TCG_OPF_INT)
DEF(ld, 1, 1, 1, TCG_OPF_INT)
DEF(lea, 1, 2, 2, TCG_OPF_INT)
DEF(movcond, 1, 4, 1, TCG_OPF_INT)
DEF(mul, 1, 2, 0, TCG_OPF_INT)
DEF(muls2, 2, 2, 0, TCG_OPF_INT)
DEF(mulsh, 1, 2, 0, TCG_OPF_INT)
DEF(mulu2, 2, 2, 0, TCG_OPF_INT)
DEF(muluh, 1, 2, 0, TCG_OPF_INT)
DEF(nand, 1, 2, 0, TCG_OPF_INT)
DEF(neg, 1, 1, 0, TCG_OPF_INT)
DEF(negsetcond, 1, 2, 1, TCG_OPF_INT)
DEF(nor, 1, 2, 0, TCG_OPF_INT)
DEF(not, 1, 1, 0, TCG_OPF_INT)
DEF(or, 1, 2, 0, TCG_OPF_INT)
DEF(orc, 1, 2, 0, TCG_OPF_INT)
DEF(rems, 1, 2, 0, TCG_OPF_INT)
DEF(remu, 1, 2, 0, TCG_OPF_INT)
DEF(revbit8, 1, 1, 0, TCG_OPF_INT)
DEF(revbit32, 1, 1, 1, TCG_OPF_INT)
DEF(revbit64, 1, 1, 0, TCG_OPF_INT)
DEF(rotl, 1, 2, 0, TCG_OPF_INT)
DEF(rotr, 1, 2, 0, TCG_OPF_INT)
DEF(sar, 1, 2, 0, TCG_OPF_INT)
DEF(setcond, 1, 2, 1, TCG_OPF_INT)
DEF(sextract, 1, 1, 2, TCG_OPF_INT)
DEF(shl, 1, 2, 0, TCG_OPF_INT)
DEF(shr, 1, 2, 0, TCG_OPF_INT)
DEF(smax, 1, 2, 0, TCG_OPF_INT)
DEF(smin, 1, 2, 0, TCG_OPF_INT)
DEF(st8, 0, 2, 1, TCG_OPF_INT)
DEF(st16, 0, 2, 1, TCG_OPF_INT)
DEF(st32, 0, 2, 1, TCG_OPF_INT)
DEF(st, 0, 2, 1, TCG_OPF_INT)
DEF(sub, 1, 2, 0, TCG_OPF_INT)
DEF(umax, 1, 2, 0, TCG_OPF_INT)
DEF(umin, 1, 2, 0, TCG_OPF_INT)
DEF(xor, 1, 2, 0, TCG_OPF_INT)

DEF(addco, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_OUT)
DEF(addc1o, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_OUT)
DEF(addci, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_IN)
DEF(addcio, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_IN | TCG_OPF_CARRY_OUT)

DEF(subbo, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_OUT)
DEF(subb1o, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_OUT)
DEF(subbi, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_IN)
DEF(subbio, 1, 2, 0, TCG_OPF_INT | TCG_OPF_CARRY_IN | TCG_OPF_CARRY_OUT)

/*
 * Host condition flags (tcg_nzcv): add, sub and and that also set NZCV
 * from the low 32 bits (constant TCG_NZCV_W32) or all of them, the 32-bit
 * result zero-extended, or don't set them (TCG_NZCV_NOFLAGS: liveness
 * found no reader); readers of an aarch64 condition code (constant).
 */
DEF(nzcv_add, 1, 2, 1, TCG_OPF_INT | TCG_OPF_NZCV_OUT)
DEF(nzcv_sub, 1, 2, 1, TCG_OPF_INT | TCG_OPF_NZCV_OUT)
DEF(nzcv_and, 1, 2, 1, TCG_OPF_INT | TCG_OPF_NZCV_OUT)
DEF(nzcv_brcond, 0, 0, 2, TCG_OPF_BB_END | TCG_OPF_COND_BRANCH |
                          TCG_OPF_NZCV_IN | TCG_OPF_NOT_PRESENT)
DEF(nzcv_setcond, 1, 0, 2, TCG_OPF_INT | TCG_OPF_NZCV_IN)
DEF(nzcv_movcond, 1, 2, 1, TCG_OPF_INT | TCG_OPF_NZCV_IN)

/* size changing ops */
DEF(ext_i32_i64, 1, 1, 0, 0)
DEF(extu_i32_i64, 1, 1, 0, 0)
DEF(extrl_i64_i32, 1, 1, 0, 0)
DEF(extrh_i64_i32, 1, 1, 0, 0)

DEF(insn_start, 0, 0, INSN_START_WORDS, TCG_OPF_NOT_PRESENT)

DEF(exit_tb, 0, 0, 1, TCG_OPF_BB_EXIT | TCG_OPF_BB_END | TCG_OPF_NOT_PRESENT)
DEF(goto_tb, 0, 0, 1, TCG_OPF_BB_EXIT | TCG_OPF_BB_END | TCG_OPF_NOT_PRESENT)
DEF(goto_tb_dead, 0, 0, 2, TCG_OPF_BB_END | TCG_OPF_NOT_PRESENT)
DEF(goto_ptr, 0, 1, 0, TCG_OPF_BB_EXIT | TCG_OPF_BB_END)
DEF(push_ret, 0, 1, 2, TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
DEF(call_ptr, 0, 1, 0, TCG_OPF_BB_EXIT | TCG_OPF_BB_END)
DEF(call_tb, 0, 0, 2, TCG_OPF_BB_EXIT | TCG_OPF_BB_END | TCG_OPF_NOT_PRESENT)
DEF(goto_tb_cold, 0, 0, 2,
    TCG_OPF_BB_EXIT | TCG_OPF_BB_END | TCG_OPF_NOT_PRESENT)
DEF(ret_tb, 0, 1, 1, TCG_OPF_BB_END | TCG_OPF_COND_BRANCH | TCG_OPF_INT)
/* tcg_retalign: the push on top leaves without its host call. */
DEF(ret_cancel, 0, 0, 0, TCG_OPF_NOT_PRESENT)
/*
 * A TB's start, or a return into it: a boundary global arrives.  One per
 * global, in TCGContext.boundary's order, back to back (tcg_gen_boundary_in).
 */
DEF(boundary_in, 1, 0, 0, TCG_OPF_NOT_PRESENT)

DEF(plugin_cb, 0, 0, 1, TCG_OPF_NOT_PRESENT)
DEF(plugin_mem_cb, 0, 1, 1, TCG_OPF_NOT_PRESENT)

DEF(qemu_ld, 1, 1, 1, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
DEF(qemu_st, 0, 2, 1, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
DEF(qemu_ld2, 2, 1, 1, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
DEF(qemu_st2, 0, 3, 1, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
DEF(qemu_ld_vec, 1, 1, 1,
    TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_VECTOR)
DEF(qemu_st_vec, 0, 2, 1,
    TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_VECTOR)
/* Atomic read-modify-write: old value; value, compare, addr; oi, TCGAtomicOp */
DEF(qemu_atomic, 1, 3, 2,
    TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
/* Guest access at base + (index << shift) or base + offset: tcg_ldst_x_arg. */
DEF(qemu_ld_x, 1, 2, 1, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
DEF(qemu_st_x, 0, 3, 1, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_INT)
/* As qemu_ld_vec, qemu_st_vec at base + index or base + offset. */
DEF(qemu_ld_vec_x, 1, 2, 1,
    TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_VECTOR)
DEF(qemu_st_vec_x, 0, 3, 1,
    TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_VECTOR)

/* Host vector support.  */

DEF(mov_vec, 1, 1, 0, TCG_OPF_VECTOR | TCG_OPF_NOT_PRESENT)

DEF(dup_vec, 1, 1, 0, TCG_OPF_VECTOR)

DEF(ld_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(st_vec, 0, 2, 1, TCG_OPF_VECTOR)
DEF(dupm_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(concat_i64_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(perm_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(tbl_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(zip_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(ext_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(widen_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(mulw_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(addp_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(sdot4_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(udot4_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(usdot4_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(sha1c_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(sha1p_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(sha1m_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(sha1h_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(sha1su1_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(aese_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(aesd_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(aesmc_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(aesimc_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(sha256h_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(sha256h2_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(sha256su0_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(sha256su1_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(clmul64_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(narrow_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(abd_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(addlp_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(avgr_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(extract_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(insert_vec, 1, 2, 1, TCG_OPF_VECTOR)
DEF(movz_vec, 1, 1, 0, TCG_OPF_VECTOR)

DEF(add_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(sub_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(mul_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(neg_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(abs_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(ssadd_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(usadd_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(sssub_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(ussub_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(smin_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(umin_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(smax_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(umax_vec, 1, 2, 0, TCG_OPF_VECTOR)

DEF(and_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(or_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(xor_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(andc_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(orc_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(nand_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(nor_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(eqv_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(not_vec, 1, 1, 0, TCG_OPF_VECTOR)

DEF(shli_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(shri_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(sari_vec, 1, 1, 1, TCG_OPF_VECTOR)
DEF(rotli_vec, 1, 1, 1, TCG_OPF_VECTOR)

DEF(shls_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(shrs_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(sars_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(rotls_vec, 1, 2, 0, TCG_OPF_VECTOR)

DEF(shlv_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(shrv_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(sarv_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(rotlv_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(rotrv_vec, 1, 2, 0, TCG_OPF_VECTOR)

DEF(cmp_vec, 1, 2, 1, TCG_OPF_VECTOR)

DEF(bitsel_vec, 1, 3, 0, TCG_OPF_VECTOR)
DEF(cmpsel_vec, 1, 4, 1, TCG_OPF_VECTOR)

/* Host floating point, in the host's FP environment. */
DEF(fadd_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fsub_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmul_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fdiv_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmin_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmax_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fsqrt_vec, 1, 1, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fneg_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(fmla_vec, 1, 3, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmls_vec, 1, 3, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcmp_vec, 1, 2, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(scvtf_vec, 1, 1, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcvtzs_vec, 1, 1, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(frintx_vec, 1, 1, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(frint32_vec, 1, 1, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcvtl_vec, 1, 1, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcvtn_vec, 1, 1, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcvtn2_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(frint_vec, 1, 1, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)

/* The same on element 0; the other elements come from the first input. */
DEF(fadds_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fsubs_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmuls_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fdivs_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmins_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmaxs_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fsqrts_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(frintxs_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(frints_vec, 1, 2, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmadds_vec, 1, 3, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fmsubs_vec, 1, 3, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fnmadds_vec, 1, 3, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fnmsubs_vec, 1, 3, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcmps_vec, 1, 2, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcvts_vec, 1, 2, 0, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(movs_vec, 1, 2, 0, TCG_OPF_VECTOR)

/* Scalar FP to and from general registers. */
DEF(fcmp3_vec, 1, 2, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(scvtfs_vec, 1, 2, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)
DEF(fcvtzsi_vec, 1, 1, 1, TCG_OPF_VECTOR | TCG_OPF_FP_STATUS)

/* Reciprocal and reciprocal square root estimates. */
DEF(frecpe_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(frsqrte_vec, 1, 1, 0, TCG_OPF_VECTOR)
DEF(frecpes_vec, 1, 2, 0, TCG_OPF_VECTOR)
DEF(frsqrtes_vec, 1, 2, 0, TCG_OPF_VECTOR)

DEF(last_generic, 0, 0, 0, TCG_OPF_NOT_PRESENT)

#include "tcg-target-opc.h.inc"

#undef DEF
