/*
 * The x87 state's places in CPUX86State, for x87-fast.S; unit.c checks them.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef I386_TCG_DIRECT_X87_FAST_H
#define I386_TCG_DIRECT_X87_FAST_H

#include CONFIG_TARGET

/* The routines exist where units call helpers: in user mode's programs. */
#if defined(__aarch64__) || defined(__arm64ec__)
#if defined(CONFIG_LINUX_USER) || defined(CONFIG_WINDOWS_USER)
#define XTD_X87_FAST 1
#endif
#endif

/* The forms on registers, which 32-bit units alone use. */
#if defined(XTD_X87_FAST) && !defined(TARGET_X86_64)
#define XTD_X87_EXT 1
#endif

/*
 * float_status, larger with Windows' layout of bit-fields: its first 16 bits
 * are float_exception_flags, the next 3 float_rounding_mode, the next 2
 * floatx80_rounding_precision.
 */
#ifdef CONFIG_WINDOWS_USER
#define XF_FS_MORE      8
#else
#define XF_FS_MORE      0
#endif

#ifdef TARGET_X86_64
#define XF_CC_SRC       280
#define XF_CC_OP        296
#define XF_FPSTT        736
#define XF_FPUS         740
#define XF_FPUC         742
#define XF_FPTAGS       744
#define XF_FPREGS       752
#define XF_FP_STATUS    904
#define XF_FT0          (912 + XF_FS_MORE)
#else
#define XF_CC_SRC       44
#define XF_CC_OP        52
#define XF_FPSTT        392
#define XF_FPUS         396
#define XF_FPUC         398
#define XF_FPTAGS       400
#define XF_FPREGS       416
#define XF_FP_STATUS    568
#define XF_FT0          (576 + XF_FS_MORE)
#endif

#endif
