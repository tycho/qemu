/*
 * xtajit: the direct engine's entry into a unit and its exit (x-direct,
 * direct.c), ARM64EC.
 *
 * xtd_mod_enter(state, code, env): x0 the state (XtDirectState), x1 the
 * code, x2 env (x28).  Units leave through xtd_mod_exit with the next RIP
 * in x10; sp is untouched between.  The frame keeps what an ARM64EC
 * caller expects kept: x19-x30 and the whole of v6-v15 (x64's XMM6-15),
 * with the state's address at [sp, #96].
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

    .text
    .p2align 4
    .globl "#xtd_mod_enter"
    .def "#xtd_mod_enter"; .scl 2; .type 32; .endef
"#xtd_mod_enter":
    stp x29, x30, [sp, #-272]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    str x0, [sp, #96]
    stp q6, q7, [sp, #112]
    stp q8, q9, [sp, #144]
    stp q10, q11, [sp, #176]
    stp q12, q13, [sp, #208]
    stp q14, q15, [sp, #240]
    ldp q0, q1, [x0, #176]
    ldp q2, q3, [x0, #208]
    ldp q4, q5, [x0, #240]
    ldp q6, q7, [x0, #272]
    ldp q8, q9, [x0, #304]
    ldp q10, q11, [x0, #336]
    ldp q12, q13, [x0, #368]
    ldp q14, q15, [x0, #400]
    mov x28, x2
    mov x16, x1
    ldr x10, [x0, #136]
    msr nzcv, x10
    ldr x9, [x0, #144]
    ldr x24, [x0, #152]
    ldr x17, [x0, #160]
    ldr x8, [x0, #0]
    ldr x1, [x0, #16]
    ldr x27, [x0, #24]
    ldr x23, [x0, #32]
    ldr x29, [x0, #40]
    ldr x25, [x0, #48]
    ldr x26, [x0, #56]
    ldp x2, x3, [x0, #64]
    ldp x4, x5, [x0, #80]
    ldp x19, x20, [x0, #96]
    ldp x21, x22, [x0, #112]
    ldr x0, [x0, #8]
    br x16
    .p2align 4
    .globl xtd_mod_exit
xtd_mod_exit:
    ldr x11, [sp, #96]
    str x8, [x11, #0]
    str x0, [x11, #8]
    str x1, [x11, #16]
    str x27, [x11, #24]
    str x23, [x11, #32]
    str x29, [x11, #40]
    str x25, [x11, #48]
    str x26, [x11, #56]
    stp x2, x3, [x11, #64]
    stp x4, x5, [x11, #80]
    stp x19, x20, [x11, #96]
    stp x21, x22, [x11, #112]
    str x10, [x11, #128]
    mrs x12, nzcv
    str x12, [x11, #136]
    str x9, [x11, #144]
    str x24, [x11, #152]
    str x17, [x11, #160]
    stp q0, q1, [x11, #176]
    stp q2, q3, [x11, #208]
    stp q4, q5, [x11, #240]
    stp q6, q7, [x11, #272]
    stp q8, q9, [x11, #304]
    stp q10, q11, [x11, #336]
    stp q12, q13, [x11, #368]
    stp q14, q15, [x11, #400]
    ldp q6, q7, [sp, #112]
    ldp q8, q9, [sp, #144]
    ldp q10, q11, [sp, #176]
    ldp q12, q13, [sp, #208]
    ldp q14, q15, [sp, #240]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp], #272
    ret
