/*
 * xtajit: the direct engine's entry into a unit and its exit (x-direct,
 * direct.c), for the WOW64 module's 32-bit units.
 *
 * xtd_mod_enter(state, code, env): x0 the state (XtDirectState: the
 * flags and the ring's top), x1 the code, x2 env (x28), from which the
 * eight GPRs (zero-extended), XMM0-7 and the FS base (x19) are loaded.
 * Units leave through xtd_mod_exit with the next EIP in x10, which stores
 * the GPRs, XMM registers and EIP into env, and the rest into the state:
 * x10 whole as well, whose bit 63 (XTD_RIP_TCG) EIP has no room for.  sp
 * is untouched between.  The frame keeps what an AAPCS64 caller expects
 * kept: x19-x30 and d8-d15, with the state's address at [sp, #96] and
 * env's at [sp, #104].
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* CPUX86State's layout (i386) and XtDirectState's, as direct.c checks them. */
#define E_EIP       0x20
#define E_FS_BASE   0x88
#define E_XMM       0x280
#define S_RIP       32

    .text
    .p2align 4
    .globl xtd_mod_enter
    .def xtd_mod_enter; .scl 2; .type 32; .endef
xtd_mod_enter:
    stp x29, x30, [sp, #-176]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp x0, x2, [sp, #96]
    stp d8, d9, [sp, #112]
    stp d10, d11, [sp, #128]
    stp d12, d13, [sp, #144]
    stp d14, d15, [sp, #160]
    mov x28, x2
    mov x16, x1
    .irp r, 0, 1, 2, 3, 4, 5, 6, 7
    ldr q\r, [x28, #(E_XMM + \r * 64)]
    .endr
    ldp x10, x9, [x0, #0]
    msr nzcv, x10
    ldp x24, x17, [x0, #16]
    ldp w8, w0, [x28, #0]
    ldp w1, w27, [x28, #8]
    ldp w23, w29, [x28, #16]
    ldp w25, w26, [x28, #24]
    ldr w19, [x28, #E_FS_BASE]
    br x16
    .p2align 4
    .globl xtd_mod_exit
xtd_mod_exit:
    ldp x11, x13, [sp, #96]
    stp w8, w0, [x13, #0]
    stp w1, w27, [x13, #8]
    stp w23, w29, [x13, #16]
    stp w25, w26, [x13, #24]
    str w10, [x13, #E_EIP]
    mrs x12, nzcv
    stp x12, x9, [x11, #0]
    stp x24, x17, [x11, #16]
    str x10, [x11, #S_RIP]
    .irp r, 0, 1, 2, 3, 4, 5, 6, 7
    str q\r, [x13, #(E_XMM + \r * 64)]
    .endr
    ldp d8, d9, [sp, #112]
    ldp d10, d11, [sp, #128]
    ldp d12, d13, [sp, #144]
    ldp d14, d15, [sp, #160]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp], #176
    ret
