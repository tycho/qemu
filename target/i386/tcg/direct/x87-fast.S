/*
 * x87 instructions on 80-bit values for units: the common cases of the
 * helpers units call (emit_call), without a C call around them.
 *
 * Each stands in for one helper and has its result, state and flags, for
 * operands that are zero or normal, a result that is, 64 bits of
 * precision, every exception masked, and rounding to nearest or toward
 * zero.  Anything else goes to the call stub with the guest's state, x10
 * and the helper's arguments unchanged, and so to the helper.
 *
 * After a fast arithmetic operation, comparison or conversion from ST0 W11
 * is 0, and no exception is pending that isn't masked; after the stub W11
 * isn't 0.  After the other fast forms it is undefined.
 *
 * In: x28 env; x10 the helper; x12 and x13 its arguments, but for the
 * forms with FT0, which have FT0's value there (significand; sign and
 * exponent), as well as in env.  Out: x12 the result, for FILD's into FT0
 * x13 too.  Changed: x6, x7, x10 to x16, v17 and v18, as the stub may.
 * NZCV is the guest's and is kept.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "x87-fast.h"

#ifdef XTD_X87_FAST

#ifdef CONFIG_LINUX_USER
#define XF_STUB     xtd_call_asm
#elif defined(TARGET_X86_64)
#define XF_STUB     xtd_call64
#else
#define XF_STUB     xtd_call32
#endif

    .text

    .macro routine name
    .p2align 5
    .globl xtd_x87_\name
#ifdef CONFIG_LINUX_USER
    .hidden xtd_x87_\name
    .type xtd_x87_\name, %function
#endif
xtd_x87_\name:
    hint #34
    mrs x16, nzcv
    .endm

    .macro slow
    msr nzcv, x16
    b XF_STUB
    .endm

    .macro done
    msr nzcv, x16
    mov w11, #0
    ret
    .endm

    /* To SLOW unless all is masked, precision 64 bits, RC 0 or 3. */
    .macro mode slow
    ldrh w6, [x28, #XF_FPUC]
    mov w11, #0x33f
    bics wzr, w11, w6
    eor w6, w6, w6, lsr #1
    b.ne \slow
    tbnz w6, #10, \slow
    .endm

    /* The same at any precision. */
    .macro mode_any slow
    ldrh w6, [x28, #XF_FPUC]
    mvn w11, w6
    tst w11, #0x3f
    eor w6, w6, w6, lsr #1
    b.ne \slow
    tbnz w6, #10, \slow
    .endm

    /* To SLOW unless x14, w15 and x12, w13 are both normal. */
    .macro normal2 slow
    add w6, w15, #1
    add w11, w13, #1
    tst w6, #0x7ffe
    and w11, w11, #0x7ffe
    ccmp w11, #0, #4, ne
    and x6, x14, x12
    ccmp x6, #0, #0, ne
    b.pl \slow
    .endm

    /*
     * Of normal2's operands one isn't normal: Z for zeros and normal
     * numbers, with x6 0 if x14, w15 is zero, else x12, w13 is; or SLOW.
     */
    .macro zeros z, slow
    and w11, w13, #0x7fff
    and w6, w15, #0x7fff
    orr x11, x11, x12
    orr x6, x6, x14
    cbz x6, 91f
    cbnz x11, \slow
    add w11, w15, #1
    tst w11, #0x7ffe
    ccmp x14, #0, #0, ne
    b.mi \z
    b \slow
91: cbz x11, \z
    add w11, w13, #1
    tst w11, #0x7ffe
    ccmp x12, #0, #0, ne
    b.mi \z
    b \slow
    .endm

    /* x7: ST0's entry; x14, w15: its value */
    .macro st0
    ldr w6, [x28, #XF_FPSTT]
    add x7, x28, x6, lsl #4
    ldr x14, [x7, #XF_FPREGS]
    ldrh w15, [x7, #XF_FPREGS + 8]
    .endm

    /* x7: ST(w12)'s entry; x14, w15: its value; x12, w13: ST0's */
    .macro stn
    ldr w6, [x28, #XF_FPSTT]
    add w7, w6, w12
    add x13, x28, x6, lsl #4
    and w7, w7, #7
    add x7, x28, x7, lsl #4
    ldr x12, [x13, #XF_FPREGS]
    ldrh w13, [x13, #XF_FPREGS + 8]
    ldr x14, [x7, #XF_FPREGS]
    ldrh w15, [x7, #XF_FPREGS + 8]
    .endm

    /* The register number stn had, from x7, for the helper. */
    .macro stn_back
    ldr w6, [x28, #XF_FPSTT]
    sub x7, x7, x28
    lsr x7, x7, #4
    sub w12, w7, w6
    and w12, w12, #7
    .endm

    /* Inexact, where softfloat and FPUS keep it; w6, w11 scratch */
    .macro sticky
    ldrh w11, [x28, #XF_FP_STATUS]
    ldrh w6, [x28, #XF_FPUS]
    orr w11, w11, #0x10
    orr w6, w6, #0x20
    strh w11, [x28, #XF_FP_STATUS]
    strh w6, [x28, #XF_FPUS]
    .endm

    /* Whether it's there already: w6's bit 4; w11 scratch */
    .macro sticky_test
    ldrh w11, [x28, #XF_FP_STATUS]
    ldrh w6, [x28, #XF_FPUS]
    and w6, w11, w6, lsr #1
    .endm

    /*
     * HI:LO (HI's top bit set; exponent w\E, sign w\S in bit 15) rounded
     * into the entry x7; to SLOW near the exponent's ends.  End of the
     * routine.  w6 and x11 scratch (S may be w6).
     */
    .macro finish hi, lo, e, s, slow
    sub w11, w\e, #1, lsl #12
    cmp w11, #6, lsl #12
    b.hs \slow
    ldrh w11, [x28, #XF_FPUC]
    tbnz w11, #11, 81f
    /* A carry out of LO + 2^63 - 1 + HI's low bit */
    and x11, x\hi, #1
    cmp x11, #1
    mov x11, #0x7fffffffffffffff
    adcs xzr, x\lo, x11
    adcs x\hi, x\hi, xzr
    b.cs 85f
81: orr w\e, w\e, w\s
    str x\hi, [x7, #XF_FPREGS]
    strh w\e, [x7, #XF_FPREGS + 8]
    cbz x\lo, 83f
    sticky_test
    tbz w6, #4, 84f
83: done
84: sticky
    b 83b
85: mov x\hi, #0x8000000000000000
    add w\e, w\e, #1
    b 81b
    .endm

    /* x14, w15 times x12, w13 */
    .macro mulcore slow
    mode \slow
    normal2 7f
    eor w6, w15, w13
    and w15, w15, #0x7fff
    and w13, w13, #0x7fff
    and w6, w6, #0x8000
    add w15, w15, w13
    umulh x13, x14, x12
    mul x12, x14, x12
    mov w11, #0x3fff
    sub w15, w15, w11
    extr x14, x13, x12, #63
    lsl x11, x12, #1
    cmp x13, #0
    cinc w15, w15, mi
    csel x13, x13, x14, mi
    csel x12, x12, x11, mi
    finish 13, 12, 15, 6, \slow
7:  zeros 6f, \slow
6:  eor w15, w15, w13
    and w15, w15, #0x8000
    str xzr, [x7, #XF_FPREGS]
    strh w15, [x7, #XF_FPREGS + 8]
    done
    .endm

    /* x14, w15 over x12, w13 */
    .macro divcore slow
    fmov d17, x10
    mode \slow
    normal2 7f
    eor w6, w15, w13
    and w15, w15, #0x7fff
    and w13, w13, #0x7fff
    and w6, w6, #0x8000
    sub w15, w15, w13
    add w15, w15, #3, lsl #12
    add w15, w15, #0xffe
    fmov s18, w6
    /* x14:x10 over x12, x14 less than it, the quotient's top bit set */
    cmp x14, x12
    lsl x10, x14, #63
    lsr x11, x14, #1
    csel x10, x10, xzr, hs
    csel x14, x11, x14, hs
    cinc w15, w15, hs
    /* Its high half in w13, the remainder in x14, by the divisor's halves */
    lsr x6, x12, #32
    udiv x13, x14, x6
    msub x14, x13, x6, x14
    lsr x6, x10, #32
    orr x14, x6, x14, lsl #32
    mov w6, w12
    mul x11, x13, x6
    cmp x14, x11
    b.hs 1f
    sub x13, x13, #1
    adds x14, x14, x12
    ccmp x14, x11, #2, lo
    b.hs 1f
    sub x13, x13, #1
    add x14, x14, x12
1:  sub x14, x14, x11
    /* The low half */
    lsr x6, x12, #32
    udiv x11, x14, x6
    msub x14, x11, x6, x14
    lsl x14, x14, #32
    mov w6, w12
    mov w10, w10
    orr x14, x14, x10
    mul x10, x11, x6
    cmp x14, x10
    b.hs 2f
    sub x11, x11, #1
    adds x14, x14, x12
    ccmp x14, x10, #2, lo
    b.hs 2f
    sub x11, x11, #1
    add x14, x14, x12
2:  sub x14, x14, x10
    add x13, x11, x13, lsl #32
    /* The rest against half the divisor, which it never is */
    sub x10, x12, x14
    cmp x14, x10
    cset x10, hi
    cmp x14, #0
    lsl x10, x10, #63
    cinc x10, x10, ne
    fmov w14, s18
    finish 13, 10, 15, 14, \slow
7:  zeros 6f, \slow
    /* 0 over a normal number alone */
6:  cbz x12, \slow
    eor w15, w15, w13
    and w15, w15, #0x8000
    str xzr, [x7, #XF_FPREGS]
    strh w15, [x7, #XF_FPREGS + 8]
    done
    .endm

    .macro swap
    mov x6, x14
    mov w11, w15
    mov x14, x12
    mov w15, w13
    mov x12, x6
    mov w13, w11
    .endm

    /* x14, w15 plus x12, w13; x10 in v17, whence SLOW takes it */
    .macro addcore slow
    fmov d17, x10
    mode \slow
    normal2 7f
    and w6, w15, #0x7fff
    and w10, w13, #0x7fff
    /* x11, w14 the larger in magnitude, x12 the smaller, w6 their distance */
    cmp x14, x12
    sbcs wzr, w6, w10
    csel x11, x14, x12, hs
    csel x12, x12, x14, hs
    csel w14, w15, w13, hs
    sub w6, w6, w10
    cneg w6, w6, lo
    eor w13, w13, w15
    cmp w6, #63
    b.hi 5f
    mvn w15, w6
    lsl x10, x12, #1
    lsl x10, x10, x15
    lsr x12, x12, x6
1:  tbnz w13, #15, 3f
    /* The sum x11:x10, a carry out shifted back in */
    adds x11, x11, x12
    mov w15, #1
    and x13, x10, #1
    extr x12, x11, x10, #1
    orr x12, x12, x13
    csel x10, x12, x10, cs
    extr x12, x15, x11, #1
    csel x11, x12, x11, cs
    cinc w14, w14, cs
2:  and w12, w14, #0x8000
    and w14, w14, #0x7fff
    mov x13, x11
    finish 13, 10, 14, 12, \slow
    /* The difference, normalized */
3:  negs x10, x10
    sbcs x11, x11, x12
    cbz x11, 4f
    clz x12, x11
    mvn w15, w12
    lsl x11, x11, x12
    lsr x13, x10, #1
    lsr x13, x13, x15
    orr x11, x11, x13
    lsl x10, x10, x12
    and w13, w14, #0x7fff
    cmp w13, w12
    b.ls \slow
    sub w14, w14, w12
    b 2b
4:  cbnz x10, \slow
    str xzr, [x7, #XF_FPREGS]
    strh wzr, [x7, #XF_FPREGS + 8]
    done
    /*
     * All of the smaller below the larger's last place: at 65 places its
     * top bit still counts, where the difference is normalized by one
     */
5:  and x10, x12, #1
    cmp w6, #65
    orr x10, x10, x12, lsr #1
    csel x10, x12, x10, lo
    csinc x10, x10, xzr, ls
    mov x12, #0
    b 1b
    /* The other operand; of zeros with different signs, the positive */
7:  zeros 6f, \slow
6:  cbnz x6, 8f
    and w15, w15, w13
    cmp x12, #0
    csel w15, w13, w15, ne
    mov x14, x12
8:  str x14, [x7, #XF_FPREGS]
    strh w15, [x7, #XF_FPREGS + 8]
    done
    .endm

    routine fmul_ST0_FT0
    st0
    mulcore 9f
9:  slow

    routine fmul_STN_ST0
    stn
    mulcore 9f
9:  stn_back
    slow

    routine fadd_ST0_FT0
    st0
    addcore 9f
9:  fmov x10, d17
    slow

    routine fsub_ST0_FT0
    st0
    eor w13, w13, #0x8000
    addcore 9f
9:  fmov x10, d17
    slow

    routine fsubr_ST0_FT0
    st0
    eor w15, w15, #0x8000
    addcore 9f
9:  fmov x10, d17
    slow

    routine fadd_STN_ST0
    stn
    addcore 9f
9:  fmov x10, d17
    stn_back
    slow

    routine fsub_STN_ST0
    stn
    eor w13, w13, #0x8000
    addcore 9f
9:  fmov x10, d17
    stn_back
    slow

    routine fsubr_STN_ST0
    stn
    eor w15, w15, #0x8000
    addcore 9f
9:  fmov x10, d17
    stn_back
    slow

    routine fdiv_ST0_FT0
    st0
    divcore 9f
9:  fmov x10, d17
    slow

    routine fdivr_ST0_FT0
    st0
    swap
    divcore 9f
9:  fmov x10, d17
    slow

    routine fdiv_STN_ST0
    stn
    divcore 9f
9:  fmov x10, d17
    stn_back
    slow

    routine fdivr_STN_ST0
    stn
    swap
    divcore 9f
9:  fmov x10, d17
    stn_back
    slow

    /* The integer x12 as x14, w13 */
    .macro fromint
    cmp x12, #0
    cneg x14, x12, mi
    cset w13, mi
    clz x15, x14
    lsl x14, x14, x15
    mov w11, #0x403e
    sub w11, w11, w15
    orr w13, w11, w13, lsl #15
    cmp x14, #0
    csel w13, w13, wzr, ne
    .endm

    .macro push
    ldr w6, [x28, #XF_FPSTT]
    sub w6, w6, #1
    and w6, w6, #7
    add x7, x28, x6, lsl #4
    add x11, x28, x6
    str w6, [x28, #XF_FPSTT]
    strb wzr, [x11, #XF_FPTAGS]
    .endm

    routine fildl_ST0
    sxtw x12, w12
6:  push
    fromint
    str x14, [x7, #XF_FPREGS]
    strh w13, [x7, #XF_FPREGS + 8]
    msr nzcv, x16
    ret

    routine fildll_ST0
    b 6b

    routine fildl_FT0
    sxtw x12, w12
    fromint
    str x14, [x28, #XF_FT0]
    strh w13, [x28, #XF_FT0 + 8]
    mov x12, x14
    msr nzcv, x16
    ret

    /* Whether x14 (what was cut off) makes the result inexact; the end */
    .macro result
    cbz x14, 73f
    sticky_test
    tbz w6, #4, 74f
73: done
74: sticky
    b 73b
    .endm

    /* x12 rounded by x14, below it, to nearest unless RC is 3 */
    .macro round
    ldrh w11, [x28, #XF_FPUC]
    tbnz w11, #11, 71f
    and x11, x12, #1
    cmp x11, #1
    mov x11, #0x7fffffffffffffff
    adcs xzr, x14, x11
    adc x12, x12, xzr
71:
    .endm

    /* ST0 as a double or a float: FRAC fraction bits, exponents below MAXE */
    .macro tofloat frac, bias, maxe, sign
    st0
    mode_any 9f
    and w13, w15, #0x7fff
    tbz x14, #63, 8f
    mov w11, #0x3fff - \bias + 1
    sub w13, w13, w11
    cmp w13, #\maxe
    b.hs 9f
    lsr x12, x14, #63 - \frac
    lsl x14, x14, #\frac + 1
    add x12, x12, x13, lsl #\frac
    round
    lsr w15, w15, #15
    orr x12, x12, x15, lsl #\sign
    result
8:  orr x13, x13, x14
    cbnz x13, 9f
    lsr w15, w15, #15
    lsl x12, x15, #\sign
    done
9:  slow
    .endm

    routine fstl_ST0
    tofloat 52, 0x3ff, 0x7fd, 63

    routine fsts_ST0
    tofloat 23, 0x7f, 0xfd, 31

    /* ST0 as an integer below 2^(MAXE + 1), BITS wide; CHOP: toward zero */
    .macro toint maxe, bits, chop
    st0
    mode_any 9f
    and w13, w15, #0x7fff
    tbz x14, #63, 8f
    mov w11, #0x3fff
    sub w13, w13, w11
    cmp w13, #\maxe
    b.hi 9f
    mvn w11, w13
    lsr x12, x14, x11
    lsl x14, x14, #1
    lsl x14, x14, x13
    .if \chop == 0
    round
    .endif
    tst w15, #0x8000
    cneg x12, x12, ne
    .if \bits == 32
    cmp x12, w12, sxtw
    b.ne 9f
    .elseif \bits == 16
    cmp x12, w12, sxth
    b.ne 9f
    .endif
    result
8:  orr x13, x13, x14
    cbnz x13, 9f
    mov x12, #0
    done
9:  slow
    .endm

    routine fist_ST0
    toint 15, 16, 0

    routine fistl_ST0
    toint 31, 32, 0

    routine fistll_ST0
    toint 61, 64, 0

    routine fistt_ST0
    toint 15, 16, 1

    routine fisttl_ST0
    toint 31, 32, 1

    routine fisttll_ST0
    toint 61, 64, 1

    /*
     * The control word, and float_status's rounding mode and precision (the
     * enumerations' values) as update_fp_status sets them.
     */
    routine fldcw
    strh w12, [x28, #XF_FPUC]
    ubfx w6, w12, #8, #2
    ubfx w11, w12, #10, #2
    lsl w6, w6, #1
    mov w13, #0x12
    lsr w13, w13, w6
    ldrb w6, [x28, #XF_FP_STATUS + 2]
    bfi w11, w13, #3, #2
    bfi w6, w11, #0, #5
    strb w6, [x28, #XF_FP_STATUS + 2]
    ret

    routine fxchg_ST0_STN
    ldr w6, [x28, #XF_FPSTT]
    add w12, w6, w12
    and w12, w12, #7
    add x7, x28, x6, lsl #4
    add x11, x28, x12, lsl #4
    ldr x14, [x7, #XF_FPREGS]
    ldrh w15, [x7, #XF_FPREGS + 8]
    ldr x10, [x11, #XF_FPREGS]
    ldrh w13, [x11, #XF_FPREGS + 8]
    str x14, [x11, #XF_FPREGS]
    strh w15, [x11, #XF_FPREGS + 8]
    str x10, [x7, #XF_FPREGS]
    strh w13, [x7, #XF_FPREGS + 8]
    add x6, x28, x6
    add x12, x28, x12
    ldrh w11, [x28, #XF_FPUS]
    strb wzr, [x6, #XF_FPTAGS]
    strb wzr, [x12, #XF_FPTAGS]
    and w11, w11, #0xfffffdff
    strh w11, [x28, #XF_FPUS]
    ret

    /*
     * ST0 with FT0, normal or zero: EQ equal, else w6 1 if less and 0 if
     * greater.
     */
    .macro compare slow
    ldrh w6, [x28, #XF_FPUC]
    mvn w11, w6
    tst w11, #0x3f
    b.ne \slow
    st0
    add w6, w15, #1
    tst w6, #0x7ffe
    ccmp x14, #0, #0, ne
    b.pl 61f
62: add w6, w13, #1
    tst w6, #0x7ffe
    ccmp x12, #0, #0, ne
    b.pl 63f
64: eor w6, w15, w13
    lsr w11, w15, #15
    tbnz w6, #15, 65f
    cmp x14, x12
    sbcs wzr, w15, w13
    cset w6, lo
    eor w6, w6, w11
    cmp x14, x12
    ccmp w15, w13, #0, eq
    b 66f
61: and w6, w15, #0x7fff
    orr x6, x6, x14
    cbnz x6, \slow
    b 62b
63: and w6, w13, #0x7fff
    orr x6, x6, x12
    cbnz x6, \slow
    b 64b
    /* Of different signs: equal if both are zero */
65: orr x6, x14, x12
    cmp x6, #0
    mov w6, w11
66:
    .endm

    .macro fcom name
    routine \name
    compare 9f
    lsl w6, w6, #8
    mov w11, #0x4000
    csel w6, w11, w6, eq
    ldrh w12, [x28, #XF_FPUS]
    mov w11, #0x4700
    bic w12, w12, w11
    orr w12, w12, w6
    strh w12, [x28, #XF_FPUS]
    done
9:  slow
    .endm

    fcom fcom_ST0_FT0
    fcom fucom_ST0_FT0

    .macro fcomi name
    routine \name
    compare 9f
    mov w11, #0x40
    csel w6, w11, w6, eq
#ifdef TARGET_X86_64
    str x6, [x28, #XF_CC_SRC]
#else
    str w6, [x28, #XF_CC_SRC]
#endif
    str wzr, [x28, #XF_CC_OP]
    done
9:  slow
    .endm

    fcomi fcomi_ST0_FT0
    fcomi fucomi_ST0_FT0

#ifdef XTD_X87_EXT
/*
 * For 32-bit units that hold the stack's values and know its state and the
 * mode (x87-ext.c.inc), one form for each rounding, _n to nearest and _z
 * toward zero (_r either, as FPUC says): operands and results in registers
 * alone, the inexact flag to FPUS.
 *
 * In: x28 env; x14, w15 the first operand, x12, w13 the second or the only
 * one, each zero or normal; of the sign and exponent the low 16 bits count.
 * Out: w11 not 0, and the result, zero or normal, in x12, w13 or, an
 * integer, a double or a float, in x12; or w11 0, for the slow unit to do
 * it, nothing in env changed.  Changed: x6, x7, x10 to x15, v16, v17 and
 * NZCV.
 */
    .macro ext name
    .p2align 5
    .globl xtd_x87_\name
#ifdef CONFIG_LINUX_USER
    .hidden xtd_x87_\name
    .type xtd_x87_\name, %function
#endif
xtd_x87_\name:
    .endm

    .macro ext_done
    mov w11, #1
    ret
    .endm

    .macro ext_slow
    mov w11, #0
    ret
    .endm

    /* The end, w11 not 0 already; inexact if x\lo isn't 0 */
    .macro ext_end lo
    cbz x\lo, 83f
    ldrh w11, [x28, #XF_FPUS]
    tbz w11, #5, 84f
83: ret
84: orr w11, w11, #0x20
    strh w11, [x28, #XF_FPUS]
    ret
    .endm

    /*
     * To SLOW unless w\T, a sum or difference of two signs and exponents
     * (and of constants), has an exponent from 0x2000 to 0x5fff: its sign is
     * right, that of w\S, the operands' exclusive or, if no carry from the
     * exponent reached it.  S and w11 are lost.
     */
    .macro ext_range t, s, slow
    eor w11, w\t, w\t, lsl #1
    eor w\s, w\t, w\s
    bic w11, w11, w\s, lsr #1
    tbz w11, #14, \slow
    .endm

    /*
     * The end of the routine: HI:LO (HI's top bit set), not in x11 to x13,
     * rounded, with the sign and exponent w\SE.
     */
    .macro ext_finish hi, lo, se, rz
    .if \rz == 0
    /* A carry out of LO + 2^63 - 1 + HI's low bit */
    and x13, x\hi, #1
    mov x11, #0x7fffffffffffffff
    cmp x13, #1
    adcs xzr, x\lo, x11
    adcs x12, x\hi, xzr
    mov w13, w\se
    b.cs 85f
86: ext_end \lo
85: mov x12, #0x8000000000000000
    add w13, w13, #1
    b 86b
    .else
    mov w11, #1
    mov x12, x\hi
    mov w13, w\se
    ext_end \lo
    .endif
    .endm

    .macro ext_mul name, rz
    ext \name
    and x6, x14, x12
    tbz x6, #63, 7f
    umulh x10, x14, x12
    mul x14, x14, x12
    add w7, w15, w13
    eor w6, w15, w13
    sub w7, w7, #4, lsl #12
    extr x12, x10, x14, #63
    lsl x13, x14, #1
    add w7, w7, #2
    cmp x10, #0
    csel x10, x10, x12, mi
    csel x14, x14, x13, mi
    csetm w15, pl
    add w7, w7, w15
    ext_range 7, 6, 9f
    ext_finish 10, 14, 7, \rz
    /* A zero */
7:  eor w13, w15, w13
    mov x12, #0
    and w13, w13, #0x8000
    ext_done
9:  ext_slow
    .endm

    ext_mul ext_mul_n, 0
    ext_mul ext_mul_z, 1

    /*
     * The first plus the second, as 128 bits with one to spare above: the
     * one with the larger exponent, x14, and the other, x7:x10, moved down by
     * their distance, or its complement if the signs differ.
     */
    .macro ext_add name, rz
    ext \name
    and x6, x14, x12
    lsl w10, w15, #17
    tbz x6, #63, 7f
    subs w6, w10, w13, lsl #17
    csel x7, x12, x14, hs
    csel x14, x14, x12, hs
    csel w12, w15, w13, hs
    cneg w6, w6, lo
    eor w13, w13, w15
    lsr w6, w6, #17
    sbfx x13, x13, #15, #1
    cmp w6, #63
    b.hi 5f
    mvn w10, w6
    lsl x10, x7, x10
    lsr x7, x7, #1
    lsr x7, x7, x6
1:  eor x10, x10, x13
    eor x7, x7, x13
    lsl x11, x14, #63
    lsr x14, x14, #1
    adds xzr, x13, x13
    adcs x10, x10, x11
    adcs x7, x7, x14
    ccmp x13, #0, #4, cc
    b.ne 3f
2:  clz x6, x7
    cbz x7, 4f
    /* Normalized */
    mvn w13, w6
    lsr x14, x10, #1
    lsl x7, x7, x6
    lsr x14, x14, x13
    lsl x10, x10, x6
    orr x7, x7, x14
    sub w6, w12, w6
    add w6, w6, #1
    eor w11, w6, w6, lsl #1
    tbz w11, #14, 9f
    ext_finish 7, 10, 6, \rz
    /* Equal exponents, and the second the larger */
3:  negs x10, x10
    ngc x7, x7
    eor w12, w12, #0x8000
    b 2b
4:  cbnz x10, 9f
    mov w13, #0
    mov x12, #0
    ext_done
    /*
     * All of the smaller below the larger's last place: at 64 and 65 places
     * its top bits still count, as the difference may be normalized by one
     */
5:  and x10, x7, #1
    orr x10, x10, x7, lsr #1
    and x11, x10, #1
    cmp w6, #65
    orr x11, x11, x10, lsr #1
    csel x10, x11, x10, eq
    csinc x10, x10, xzr, ls
    mov x7, #0
    b 1b
    /* The other operand; of zeros with different signs, the positive */
7:  and w13, w13, #0xffff
    and w15, w15, #0xffff
    and w6, w15, w13
    orr x11, x12, x14
    cmp x12, #0
    csel x12, x12, x14, ne
    csel w13, w13, w15, ne
    cmp x11, #0
    csel w13, w13, w6, ne
    ext_done
9:  ext_slow
    .endm

    ext_add ext_add_n, 0
    ext_add ext_add_z, 1

    /* The first over the second (as divcore) */
    .macro ext_div name, rz
    ext \name
    and x6, x14, x12
    tbz x6, #63, 7f
    eor w7, w15, w13
    sub w15, w15, w13
    add w15, w15, #4, lsl #12
    sub w15, w15, #2
    cmp x14, x12
    lsl x10, x14, #63
    lsr x11, x14, #1
    csel x10, x10, xzr, hs
    csel x14, x11, x14, hs
    cinc w15, w15, hs
    ext_range 15, 7, 9f
    lsr x7, x12, #32
    mov w6, w12
    udiv x13, x14, x7
    msub x14, x13, x7, x14
    lsr x11, x10, #32
    orr x14, x11, x14, lsl #32
    mul x11, x13, x6
    cmp x14, x11
    b.hs 1f
    sub x13, x13, #1
    adds x14, x14, x12
    ccmp x14, x11, #2, lo
    b.hs 1f
    sub x13, x13, #1
    add x14, x14, x12
1:  sub x14, x14, x11
    udiv x11, x14, x7
    msub x14, x11, x7, x14
    mov w10, w10
    orr x14, x10, x14, lsl #32
    mul x10, x11, x6
    cmp x14, x10
    b.hs 2f
    sub x11, x11, #1
    adds x14, x14, x12
    ccmp x14, x10, #2, lo
    b.hs 2f
    sub x11, x11, #1
    add x14, x14, x12
2:  sub x14, x14, x10
    add x6, x11, x13, lsl #32
    /* The rest against half the divisor, which it never is */
    sub x10, x12, x14
    cmp x14, x10
    cset x10, hi
    cmp x14, #0
    lsl x10, x10, #63
    cinc x10, x10, ne
    ext_finish 6, 10, 15, \rz
    /* 0 over a normal number alone */
7:  cbz x12, 9f
    eor w13, w15, w13
    mov x12, #0
    and w13, w13, #0x8000
    ext_done
9:  ext_slow
    .endm

    ext_div ext_div_n, 0
    ext_div ext_div_z, 1

    /*
     * The square root.  N, the significand moved up by 63 or 64 bits, is
     * x14:x10 with its top bit or the next set; the root's upper half is
     * that of x14, w6, by an estimate of the reciprocal, a step of Newton's
     * and one of Heron's, at most one too large; the lower half is the rest
     * over twice the upper, at most one too large as well.
     */
    .macro ext_sqrt name, rz
    ext \name
    tbnz w13, #15, 9f       /* FPUS's codes change, for -0 too */
    tbz x12, #63, 7f
    and w13, w13, #0x7fff
    mov w15, #0x3fff
    tst w13, #1
    add w15, w15, w13
    lsl x10, x12, #63
    lsr x14, x12, #1
    lsr w15, w15, #1
    csel x10, x10, xzr, ne
    csel x14, x14, x12, ne
    /* 1 / sqrt(x11) in w12, 1.31, and the step */
    lsr x11, x14, #32
    fmov s16, w11
    ursqrte v16.2s, v16.2s
    fmov w12, s16
    umull x13, w12, w12
    lsr x13, x13, #32
    mov x6, #0x4000000000000000
    msub x13, x13, x11, x6
    asr x13, x13, #32
    mul x13, x13, x12
    add x12, x12, x13, asr #31
    add x12, x12, x12, lsr #16
    /* The root by it, and the mean of that and what it divides x14 to */
    mul x6, x12, x11
    lsr x6, x6, #31
    udiv x13, x14, x6
    add x6, x6, x13
    lsr x6, x6, #1
    msub x13, x6, x6, x14
    add x6, x6, x13, asr #63
    msub x14, x6, x6, x14
    /* The rest, x14, and the next 31 bits, over the root */
    lsr x11, x10, #33
    orr x11, x11, x14, lsl #31
    udiv x12, x11, x6
    msub x14, x12, x6, x11
    ubfx x13, x10, #32, #1
    orr x14, x13, x14, lsl #1
    /* The root x7; what is left over x13:x14 */
    add x7, x12, x6, lsl #32
    lsr x13, x14, #32
    bfi x10, x14, #32, #32
    mul x6, x12, x12
    umulh x11, x12, x12
    subs x14, x10, x6
    sbcs x13, x13, x11
    b.pl 1f
    sub x7, x7, #1
    lsl x11, x7, #1
    lsr x6, x7, #63
    orr x11, x11, #1
    adds x14, x14, x11
    adc x13, x13, x6
    /* Above half if more than the root is left */
1:  cmp x7, x14
    sbcs xzr, xzr, x13
    cset x10, lo
    orr x14, x14, x13
    cmp x14, #0
    lsl x10, x10, #63
    cinc x10, x10, ne
    ext_finish 7, 10, 15, \rz
7:  ext_done
9:  ext_slow
    .endm

    /*
     * x12 rounded by x14, below it; RZ 2: by FPUC's rounding, or to SLOW if
     * it is another
     */
    .macro ext_round rz, slow
    .if \rz == 2
    ldrh w11, [x28, #XF_FPUC]
    eor w6, w11, w11, lsr #1
    tbnz w6, #10, \slow
    tbnz w11, #11, 82f
    .endif
    .if \rz != 1
    and x11, x12, #1
    mov x6, #0x7fffffffffffffff
    cmp x11, #1
    adcs xzr, x14, x6
    adc x12, x12, xzr
    .endif
82:
    .endm

    /* As a double or a float (as tofloat), FRNDINT and to an integer */
    .macro ext_tofloat name, frac, bias, maxe, sign, rz
    ext \name
    and w15, w13, #0x7fff
    tbz x12, #63, 8f
    mov w11, #0x3fff - \bias + 1
    sub w15, w15, w11
    cmp w15, #\maxe
    b.hs 9f
    lsl x14, x12, #\frac + 1
    lsr x12, x12, #63 - \frac
    add x12, x12, x15, lsl #\frac
    ext_round \rz
    ubfx w13, w13, #15, #1
    mov w11, #1
    orr x12, x12, x13, lsl #\sign
    ext_end 14
8:  ubfx w13, w13, #15, #1
    lsl x12, x13, #\sign
    ext_done
9:  ext_slow
    .endm

    ext_tofloat ext_f64_n, 52, 0x3ff, 0x7fd, 63, 0
    ext_tofloat ext_f64_z, 52, 0x3ff, 0x7fd, 63, 1
    ext_tofloat ext_f32_n, 23, 0x7f, 0xfd, 31, 0
    ext_tofloat ext_f32_z, 23, 0x7f, 0xfd, 31, 1

    .macro ext_toint name, maxe, bits, rz
    ext \name
    and w15, w13, #0x7fff
    tbz x12, #63, 8f
    mov w11, #0x3fff
    subs w15, w15, w11
    b.lo 7f
    cmp w15, #\maxe
    b.hi 9f
    mvn w11, w15
    lsl x14, x12, #1
    lsl x14, x14, x15
    lsr x12, x12, x11
1:  ext_round \rz, 9f
    tst w13, #0x8000
    cneg x12, x12, ne
    .if \bits == 32
    cmp x12, w12, sxtw
    b.ne 9f
    .elseif \bits == 16
    cmp x12, w12, sxth
    b.ne 9f
    .endif
    mov w11, #1
    ext_end 14
    /* Below 1: from 1/2 the significand is the part below, else sticky */
7:  cmn w15, #1
    csinc x14, x12, xzr, eq
    mov x12, #0
    b 1b
8:  ext_done
9:  ext_slow
    .endm

    ext_toint ext_i16_n, 15, 16, 0
    ext_toint ext_i32_n, 31, 32, 0
    ext_toint ext_i64_n, 61, 64, 0
    ext_toint ext_i16_z, 15, 16, 1
    ext_toint ext_i32_z, 31, 32, 1
    ext_toint ext_i64_z, 61, 64, 1
    ext_toint ext_i16_r, 15, 16, 2
    ext_toint ext_i32_r, 31, 32, 2
    ext_toint ext_i64_r, 61, 64, 2

    .macro ext_rndint name, rz
    ext \name
    and w15, w13, #0x7fff
    tbz x12, #63, 8f
    mov w11, #0x3fff
    sub w15, w15, w11
    cmp w15, #63
    b.ge 7f
    tbnz w15, #31, 6f
    mvn w7, w15
    lsl x14, x12, #1
    lsl x14, x14, x15
    lsr x12, x12, x7
    ext_round \rz
    lsl x12, x12, x7
    cbz x12, 5f
    mov w11, #1
    ext_end 14
    /* Up to a power of two */
5:  mov x12, #0x8000000000000000
    add w13, w13, #1
    mov w11, #1
    ext_end 14
    /* Below 1: 0, or 1 from more than a half */
6:  mov x14, x12
    .if \rz == 0
    cmn w15, #1
    mov x11, #0x8000000000000000
    ccmp x12, x11, #0, eq
    csel x12, x11, xzr, hi
    and w13, w13, #0x8000
    mov w15, #0x3fff
    csel w15, w15, wzr, hi
    orr w13, w13, w15
    .else
    mov x12, #0
    and w13, w13, #0x8000
    .endif
    mov w11, #1
    ext_end 14
7:
8:  ext_done
    .endm

    ext_rndint ext_rndint_n, 0
    ext_rndint ext_rndint_z, 1

    ext_sqrt ext_sqrt_n, 0
    ext_sqrt ext_sqrt_z, 1

    /* The first with the second: NZCV as FCMP has it */
    ext ext_cmp
    and w15, w15, #0xffff
    and w13, w13, #0xffff
    eor w6, w15, w13
    lsr w7, w15, #15
    tbnz w6, #15, 2f
    cmp w15, w13
    csel x6, x14, x15, eq
    csel x11, x12, x13, eq
    cmp x6, x11
    cset w6, hi
    cset w11, lo
    eor w6, w6, w7
    eor w11, w11, w7
    cmp w6, w11
    ext_done
    /* Of different signs: equal if both are zero */
2:  orr x6, x14, x12
    eor w11, w7, #1
    cmp x6, #0
    csel w7, w7, wzr, ne
    csel w11, w11, wzr, ne
    cmp w11, w7
    ext_done
#endif

#endif

#ifdef CONFIG_LINUX_USER
    .section .note.GNU-stack, "", %progbits
#endif
