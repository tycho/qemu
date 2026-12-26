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

/*
 * xtd_call32: 32-bit units' calls of TCG's x87 helpers (xtd_call_stub),
 * the helper in x10 called with env (x28), x12 and x13, its result into
 * x12.  x11 is not 0 after it (x87-fast.S).  It keeps what the AAPCS64
 * lets the helper change and units hold: ECX, EDX and EAX (x0, x1, x8),
 * PF's source (x9), the ring's top (x17), NZCV and XMM0-7; x18, the TEB,
 * is never touched.  SP stays 16-aligned, with unwind codes for the frame.
 */
    .p2align 4
    .globl xtd_call32
    .def xtd_call32; .scl 2; .type 32; .endef
    .seh_proc xtd_call32
xtd_call32:
    stp x29, x30, [sp, #-192]!
    .seh_save_fplr_x 192
    .seh_endprologue
    stp x0, x1, [sp, #16]
    stp x8, x9, [sp, #32]
    mrs x8, nzcv
    stp x17, x8, [sp, #48]
    stp q0, q1, [sp, #64]
    stp q2, q3, [sp, #96]
    stp q4, q5, [sp, #128]
    stp q6, q7, [sp, #160]
    mov x0, x28
    mov x1, x12
    mov x2, x13
    blr x10
    mov x12, x0
    mov w11, #1
    ldp q0, q1, [sp, #64]
    ldp q2, q3, [sp, #96]
    ldp q4, q5, [sp, #128]
    ldp q6, q7, [sp, #160]
    ldp x17, x8, [sp, #48]
    msr nzcv, x8
    ldp x8, x9, [sp, #32]
    ldp x0, x1, [sp, #16]
    .seh_startepilogue
    ldp x29, x30, [sp], #192
    .seh_save_fplr_x 192
    .seh_endepilogue
    ret
    .seh_endproc
