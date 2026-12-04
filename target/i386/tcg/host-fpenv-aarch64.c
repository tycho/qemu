/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * x86 MXCSR on an AArch64 host FPU with FEAT_AFP.  See host-fpenv.h.
 *
 * With FPCR.AH set, AArch64 floating point behaves as x86's: which NaN an
 * operation returns, the default NaN, the denormal-operand flag, tininess
 * detected after rounding, and FMIN/FMAX on NaNs and zeros.  FPCR.FIZ is
 * MXCSR.DAZ, FPCR.FZ is MXCSR.FTZ, and FPCR.NEP makes scalar operations
 * keep the upper lanes of the destination.
 *
 * AH and NEP are part of QEMU's own FP mode on a vCPU thread
 * (HOST_FP_CONTROL_QEMU), so a guest with the default MXCSR needs no FPCR
 * write on entry to cpu_exec.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "fpu/softfloat.h"
#include "tcg/startup.h"
#include "accel/tcg/host-fp.h"
#include "host/cpuinfo.h"
#include "host/fpenv.h"
#include "host-fpenv.h"

/* FPCR bit 19 (FZ16), where Windows shows MXCSR.DAZ to native code. */
#define NATIVE_FPCR_DAZ     (1u << 19)

/*
 * The guest's mode.  With x-ncfpcr=guest, DAZ is FPCR bit 19 as well, as
 * Windows shows it, since native code gets this mode: FZ16 governs
 * half-precision arithmetic only, which guest code doesn't get
 * (conversions to and from half precision ignore it).
 */
static uint64_t guest_fpcr(uint32_t mxcsr)
{
    /* x86 RC: nearest, down, up, zero; FPCR.RMode: nearest, up, down, zero. */
    static const uint8_t rmode[4] = { 0, 2, 1, 3 };
    uint64_t fpcr = HOST_FP_CONTROL_QEMU;

    fpcr |= (uint64_t)rmode[(mxcsr >> 13) & 3] << HOST_FPCR_RMODE_SHIFT;
    if (mxcsr & 0x8000) {
        fpcr |= HOST_FPCR_FZ;
    }
    if (mxcsr & 0x0040) {
        fpcr |= HOST_FPCR_FIZ;
        if (tcg_ncfpcr == TCG_NCFPCR_GUEST) {
            fpcr |= NATIVE_FPCR_DAZ;
        }
    }
    return fpcr;
}

/*
 * The mode native code is given for MXCSR, as Windows gives it to native
 * code an x64 caller reaches: RMode from RC, FZ from FTZ, and FPCR bit 19
 * (FZ16) from DAZ; AH and NEP clear.  Where the host keeps FPCR's trap
 * enables (CPUINFO_FPTRAP), an unmasked exception's is set: DE's IDE, and
 * ZE's, OE's, UE's and PE's DZE, OFE, UFE and IXE, which sit at their
 * masks' bits; IE's IOE never.  The mode bits it maps are those of
 * native_fpcr_mode().
 */
#define NATIVE_FPCR_IOE     (1u << 8)
#define NATIVE_FPCR_IDE     (1u << 15)
#define NATIVE_FPCR_TRAPS   (0x1e00u | NATIVE_FPCR_IDE)
#define NATIVE_FPCR_MODE    ((3u << HOST_FPCR_RMODE_SHIFT) | HOST_FPCR_FZ | \
                             NATIVE_FPCR_DAZ)

static bool native_traps(void)
{
    return cpuinfo & CPUINFO_FPTRAP;
}

static uint64_t native_fpcr_mode(void)
{
    return NATIVE_FPCR_MODE |
           (native_traps() ? NATIVE_FPCR_TRAPS | NATIVE_FPCR_IOE : 0);
}

static uint64_t native_fpcr(uint32_t mxcsr)
{
    uint64_t fpcr = guest_fpcr(mxcsr) & ~(uint64_t)HOST_FP_CONTROL_QEMU;

    if (fpcr & HOST_FPCR_FIZ) {
        fpcr = (fpcr & ~(uint64_t)HOST_FPCR_FIZ) | NATIVE_FPCR_DAZ;
    }
    if (native_traps()) {
        fpcr |= (~mxcsr & 0x1e00) | (~mxcsr & 0x0100 ? NATIVE_FPCR_IDE : 0);
    }
    return fpcr;
}

uint64_t x86_native_fpcr(uint32_t mxcsr)
{
    return native_fpcr(mxcsr);
}

/* The mode native code is given for MXCSR (x-ncfpcr). */
static uint64_t given_fpcr(uint32_t mxcsr)
{
    switch (tcg_ncfpcr) {
    case TCG_NCFPCR_NATIVE:
        return native_fpcr(mxcsr);
    case TCG_NCFPCR_GUEST:
        return guest_fpcr(mxcsr);
    default:
        return HOST_FP_CONTROL_QEMU;
    }
}

/*
 * MXCSR as native code's mode FPCR leaves it: RC, FTZ and DAZ (bit 19,
 * where Windows shows it, in either mode given), and where the host keeps
 * the trap enables, the masks.  With x-ncfpcr=native, native_fpcr's
 * inverse: the masks but IE's from the enables; IE's is cleared where IOE
 * is set, and kept otherwise.  With x-ncfpcr=guest the mode given has no
 * enables, so the enables native code sets unmask, IOE IE's, and nothing
 * masks.
 */
static uint32_t mxcsr_from_native(uint32_t mxcsr, uint64_t fpcr)
{
    /* FPCR.RMode: nearest, up, down, zero; x86 RC: nearest, down, up, zero. */
    static const uint8_t rc[4] = { 0, 2, 1, 3 };

    mxcsr = (mxcsr & ~0xe040) |
            (rc[(fpcr >> HOST_FPCR_RMODE_SHIFT) & 3] << 13) |
            (fpcr & HOST_FPCR_FZ ? 0x8000 : 0) |
            (fpcr & NATIVE_FPCR_DAZ ? 0x0040 : 0);
    if (native_traps() && tcg_ncfpcr == TCG_NCFPCR_GUEST) {
        mxcsr &= ~((fpcr & 0x1e00) | (fpcr & NATIVE_FPCR_IDE ? 0x0100 : 0) |
                   (fpcr & NATIVE_FPCR_IOE ? 0x0080 : 0));
    } else if (native_traps()) {
        mxcsr = (mxcsr & ~0x1f00) | (~fpcr & 0x1e00) |
                (fpcr & NATIVE_FPCR_IDE ? 0 : 0x0100);
        if (fpcr & NATIVE_FPCR_IOE) {
            mxcsr &= ~0x0080;
        }
    }
    return mxcsr;
}

/* As MXCSR shows them: an output flushed to zero is UE and PE. */
static uint64_t fpsr_from_flags(int flags)
{
    return (flags & float_flag_invalid ? HOST_FPSR_IOC : 0) |
           (flags & float_flag_divbyzero ? HOST_FPSR_DZC : 0) |
           (flags & float_flag_overflow ? HOST_FPSR_OFC : 0) |
           (flags & float_flag_underflow ? HOST_FPSR_UFC : 0) |
           (flags & float_flag_inexact ? HOST_FPSR_IXC : 0) |
           (flags & float_flag_output_denormal_flushed ?
            HOST_FPSR_UFC | HOST_FPSR_IXC : 0) |
           (flags & float_flag_input_denormal_used ? HOST_FPSR_IDC : 0);
}

/*
 * The guest's flags, all of them: softfloat's and those env->mxcsr holds
 * (update_mxcsr_from_sse_status leaves the union there).
 */
static uint64_t guest_fpsr(CPUX86State *env)
{
    /* MXCSR's IE, DE, ZE, OE, UE and PE: bits 0 to 5. */
    uint32_t mx = env->mxcsr;

    return fpsr_from_flags(get_float_exception_flags(&env->sse_status)) |
           (mx & 0x01 ? HOST_FPSR_IOC : 0) |
           (mx & 0x02 ? HOST_FPSR_IDC : 0) |
           (mx & 0x04 ? HOST_FPSR_DZC : 0) |
           (mx & 0x08 ? HOST_FPSR_OFC : 0) |
           (mx & 0x10 ? HOST_FPSR_UFC : 0) |
           (mx & 0x20 ? HOST_FPSR_IXC : 0);
}

static int flags_from_fpsr(uint64_t fpsr)
{
    return (fpsr & HOST_FPSR_IOC ? float_flag_invalid : 0) |
           (fpsr & HOST_FPSR_DZC ? float_flag_divbyzero : 0) |
           (fpsr & HOST_FPSR_OFC ? float_flag_overflow : 0) |
           (fpsr & HOST_FPSR_UFC ? float_flag_underflow : 0) |
           (fpsr & HOST_FPSR_IXC ? float_flag_inexact : 0) |
           (fpsr & HOST_FPSR_IDC ? float_flag_input_denormal_used : 0);
}

/*
 * The modes FPCR switches between while the state is held, the guest's
 * loaded: env->host_fpcr_*.
 */
static uint64_t guest_modes(CPUX86State *env)
{
    uint64_t fpcr = guest_fpcr(env->mxcsr);

    env->host_fpcr_guest = fpcr;
    env->host_fpcr_native = given_fpcr(env->mxcsr);
    env->host_fpcr_held = fpcr == env->host_fpcr_native ? X86_HOST_FPCR_SAME
                                                        : X86_HOST_FPCR_GUEST;
    return fpcr;
}

void x86_host_fp_enter(CPUX86State *env)
{
    if (tcg_ssefp_native) {
        tcg_host_fp_acquire(env_cpu(env), guest_modes(env), guest_fpsr(env));
    } else {
        env->host_fpcr_held = X86_HOST_FPCR_SAME;
    }
}

void x86_host_fp_fold(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    if (cs->host_fp_guest) {
        int flags = flags_from_fpsr(tcg_host_fp_status(cs));

        if (flags & ~get_float_exception_flags(&env->sse_status)) {
            float_raise(flags, &env->sse_status);
        }
    }
}

void x86_host_fp_exit(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    if (cs->host_fp_guest) {
        x86_host_fp_fold(env);
        tcg_host_fp_release(cs);
        env->host_fpcr_held = X86_HOST_FPCR_GUEST;
    }
}

void x86_host_fp_exit_fpsr(CPUX86State *env, uint64_t fpsr)
{
    CPUState *cs = env_cpu(env);

    if (cs->host_fp_guest) {
        int flags = flags_from_fpsr(fpsr);

        if (flags & ~get_float_exception_flags(&env->sse_status)) {
            float_raise(flags, &env->sse_status);
        }
        tcg_host_fp_release(cs);
        env->host_fpcr_held = X86_HOST_FPCR_GUEST;
    }
}

/*
 * x-ncfpcr=native or guest.  A departure to native code with the state
 * released: native code's mode for MXCSR, and the guest's flags, all of
 * them, as a departure from the units leaves them (env->host_fpcr_held
 * NATIVE).
 */
void x86_host_fp_depart(CPUX86State *env)
{
    if (tcg_ncfpcr != TCG_NCFPCR_QEMU && tcg_ssefp_native) {
        uint64_t fpcr = given_fpcr(env->mxcsr);

        env->host_fpcr_native = fpcr;
        env->host_fpcr_held = X86_HOST_FPCR_NATIVE;
        host_fp_status_write(guest_fpsr(env));
        host_fp_control_write(fpcr);
    }
}

/*
 * x-ncfpcr=native or guest.  A departure to native code that keeps the
 * state held (tcg_ecfast's, under guest, where native code's mode is the
 * guest's): FPSR holds every guest flag, and becomes their only copy, as
 * the units' departure in assembly leaves it.
 */
void x86_host_fp_depart_held(CPUX86State *env)
{
    if (tcg_ncfpcr != TCG_NCFPCR_QEMU) {
        set_float_exception_flags(0, &env->sse_status);
        env->mxcsr &= ~0x3f;
    }
}

/*
 * x-ncfpcr=native or guest.  An entry from native code, before anything
 * else loads FPCR or FPSR: where native code was given its mode (by
 * either departure; under guest a departure from the units keeps the
 * state held in the one mode, X86_HOST_FPCR_SAME), the flags it leaves
 * and the mode it set go into MXCSR.  FPSR held every guest flag at the
 * departure, so its flags now are the guest's, those native code cleared
 * (_clearfp) included.  With the state still held, a mode change loads
 * the guest's new mode as LDMXCSR would, and any other change to FPCR is
 * undone.  Where native code's mode has trap enables, FPCR gets the
 * guest's mode (held) or QEMU's (released) here.
 */
void x86_host_fp_return(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    uint64_t fpcr;
    int flags;

    if (tcg_ncfpcr == TCG_NCFPCR_QEMU ||
        (env->host_fpcr_held != X86_HOST_FPCR_NATIVE &&
         (tcg_ncfpcr != TCG_NCFPCR_GUEST || !cs->host_fp_guest ||
          env->host_fpcr_held != X86_HOST_FPCR_SAME))) {
        return;
    }
    flags = flags_from_fpsr(host_fp_status_read());
    set_float_exception_flags(flags, &env->sse_status);
    env->mxcsr &= ~0x3f;
    fpcr = host_fp_control_read();
    if ((fpcr ^ env->host_fpcr_native) & native_fpcr_mode()) {
        update_mxcsr_from_sse_status(env);
        cpu_set_mxcsr(env, mxcsr_from_native(env->mxcsr, fpcr));
    } else if (env->host_fpcr_held == X86_HOST_FPCR_SAME &&
               fpcr != env->host_fpcr_guest) {
        host_fp_control_write(env->host_fpcr_guest);
    }
    /* The engine's code doesn't run with native code's trap enables. */
    if (!cs->host_fp_guest) {
        env->host_fpcr_held = X86_HOST_FPCR_GUEST;
        if (fpcr & (NATIVE_FPCR_TRAPS | NATIVE_FPCR_IOE)) {
            host_fp_control_write(HOST_FP_CONTROL_QEMU);
        }
    } else if (env->host_fpcr_held == X86_HOST_FPCR_NATIVE &&
               (fpcr & (NATIVE_FPCR_TRAPS | NATIVE_FPCR_IOE))) {
        host_fp_control_write(env->host_fpcr_guest);
        env->host_fpcr_held = X86_HOST_FPCR_GUEST;
    }
}

void x86_host_fp_sync(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    if (cs->host_fp_guest) {
        tcg_host_fp_load(cs, guest_modes(env), guest_fpsr(env));
    }
}
