/*
 * xtajit: the direct engine's entry into a unit and its exit (x-direct,
 * direct.c), ARM64EC.
 *
 * xtd_mod_enter(state, code, env): x0 the state (XtDirectState: the
 * flags and the ring's top), x1 the code, x2 env (x28), from which the
 * GPRs and XMM registers are loaded.  Units leave through xtd_mod_exit
 * with the next RIP in x10, which stores the GPRs, XMM registers and RIP
 * into env and the rest into the state; sp is untouched between.  The
 * frame keeps what an ARM64EC caller expects kept: x19-x30 and the whole
 * of v6-v15 (x64's XMM6-15), with the state's address at [sp, #96] and
 * env's at [sp, #104].
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* CPUX86State's layout, as arm64ec.c checks it (arm64ec.S's E_*). */
#define E_EIP       0x100
#define E_XMM       0x3d0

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
    stp x0, x2, [sp, #96]
    stp q6, q7, [sp, #112]
    stp q8, q9, [sp, #144]
    stp q10, q11, [sp, #176]
    stp q12, q13, [sp, #208]
    stp q14, q15, [sp, #240]
    mov x28, x2
    mov x16, x1
    .irp r, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    ldr q\r, [x28, #(E_XMM + \r * 64)]
    .endr
    ldp x10, x9, [x0, #0]
    msr nzcv, x10
    ldp x24, x17, [x0, #16]
    ldr x8, [x28, #0]
    ldp x0, x1, [x28, #8]
    ldr x27, [x28, #24]
    ldp x23, x29, [x28, #32]
    ldp x25, x26, [x28, #48]
    ldp x2, x3, [x28, #64]
    ldp x4, x5, [x28, #80]
    ldp x19, x20, [x28, #96]
    ldp x21, x22, [x28, #112]
    br x16
    .p2align 4
    .globl xtd_mod_exit
xtd_mod_exit:
    ldp x11, x13, [sp, #96]
    str x8, [x13, #0]
    stp x0, x1, [x13, #8]
    str x27, [x13, #24]
    stp x23, x29, [x13, #32]
    stp x25, x26, [x13, #48]
    stp x2, x3, [x13, #64]
    stp x4, x5, [x13, #80]
    stp x19, x20, [x13, #96]
    stp x21, x22, [x13, #112]
    str x10, [x13, #E_EIP]
    mrs x12, nzcv
    stp x12, x9, [x11, #0]
    stp x24, x17, [x11, #16]
    .irp r, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    str q\r, [x13, #(E_XMM + \r * 64)]
    .endr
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

/*
 * xtd_call64: units' calls of TCG's x87 helpers (xtd_call_stub), the
 * helper in x10 called with env (x28), x12 and x13, its result into x12.
 * It keeps what an ARM64EC callee may change and units hold: RAX, RCX,
 * RDX and R8-R11 (x8, x0-x5), PF's source (x9), the ring's top (x17),
 * NZCV and the whole of XMM0-15; x18, the TEB, is never touched.  A plain
 * label, as xtd_mod_exit: only units branch here.
 */
    .p2align 4
    .globl xtd_call64
xtd_call64:
    stp x29, x30, [sp, #-352]!
    stp x0, x1, [sp, #16]
    stp x8, x9, [sp, #32]
    mrs x8, nzcv
    stp x17, x8, [sp, #48]
    stp x2, x3, [sp, #64]
    stp x4, x5, [sp, #80]
    stp q0, q1, [sp, #96]
    stp q2, q3, [sp, #128]
    stp q4, q5, [sp, #160]
    stp q6, q7, [sp, #192]
    stp q8, q9, [sp, #224]
    stp q10, q11, [sp, #256]
    stp q12, q13, [sp, #288]
    stp q14, q15, [sp, #320]
    mov x0, x28
    mov x1, x12
    mov x2, x13
    blr x10
    mov x12, x0
    mov w11, #1
    ldp q0, q1, [sp, #96]
    ldp q2, q3, [sp, #128]
    ldp q4, q5, [sp, #160]
    ldp q6, q7, [sp, #192]
    ldp q8, q9, [sp, #224]
    ldp q10, q11, [sp, #256]
    ldp q12, q13, [sp, #288]
    ldp q14, q15, [sp, #320]
    ldp x4, x5, [sp, #80]
    ldp x2, x3, [sp, #64]
    ldp x17, x8, [sp, #48]
    msr nzcv, x8
    ldp x8, x9, [sp, #32]
    ldp x0, x1, [sp, #16]
    ldp x29, x30, [sp], #352
    ret
