/*
 * xtajit: running guest code until an exit Windows has to see, as one
 * core that each module's loop builds on.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef WINDOWS_USER_RUN_H
#define WINDOWS_USER_RUN_H

#include "qemu/atomic.h"
#include "hw/core/cpu.h"
#include "accel/tcg/cpu-loop.h"
#include "tcg/startup.h"
#include "xtajit.h"

/* exec.c: the core's slow paths */
bool xt_run_handled(XtThread *t, int trapnr);
void xt_run_exit(XtThread *t, int trapnr, XtExit *x);

/*
 * xt_run_core's three parts, which a dispatch of the module's own enters
 * where it left the path.  The preamble, before a run: true for a pending
 * suspension request (XT_EXCP_SUSPEND), else false, with *@stepping set
 * when the run steps one instruction past a breakpoint (xt_import).  A
 * suspension request is checked here, between runs, as well as ending the
 * run (cpu_exit): qemu_process_cpu_events clears an exit request that
 * arrives after cpu_exec has returned.
 */
static inline QEMU_ALWAYS_INLINE bool xt_run_preamble(XtThread *t,
                                                      CPUState *cs,
                                                      bool *stepping)
{
    if (unlikely(qatomic_read(&t->suspend_req))) {
        return true;
    }
    t->after_suspend = false;
    t->gfault.code = 0;
    *stepping = t->bp_skip;
    if (unlikely(*stepping)) {
        t->bp_skip = false;
        t->bp_hit = 0;
        cpu_single_step(cs, SSTEP_ENABLE | SSTEP_NOIRQ | SSTEP_NOTIMER);
    }
    return false;
}

/* cpu_exec inside the exclusive protocol; its trap number. */
static inline QEMU_ALWAYS_INLINE int xt_run_tcg(XtThread *t, CPUState *cs)
{
    int trapnr;

    if (unlikely(xt_module_trap == XT_TRAP_ENGINE)) {
        xt_module_trap_now();
    }
    t->active = XT_ACT_EXEC;
    cpu_exec_start(cs);
    trapnr = cpu_exec(cs);
    cpu_exec_end(cs);
    t->active = XT_ACT_NONE;
    return trapnr;
}

/*
 * x-direct: after cpu_exec's XT_EXCP_DIRECT, the direct engine from
 * env->eip, then cpu_exec again when TCG has to run, until a trap number
 * other than XT_EXCP_DIRECT: a guest fault's from the engine, or
 * cpu_exec's.
 */
static inline QEMU_ALWAYS_INLINE int xt_run_direct(XtThread *t, CPUState *cs,
                                                   int trapnr)
{
    while (unlikely(trapnr == XT_EXCP_DIRECT)) {
        trapnr = xt_direct_run(t, false);
        if (trapnr < 0) {
            trapnr = xt_run_tcg(t, cs);
        }
    }
    return trapnr;
}

/*
 * The run: cpu_exec, and the direct engine where it routes; a trap number.
 * With x-direct, the engine first, where cpu_exec would only have found
 * a unit at env->eip and left for it.
 */
static inline QEMU_ALWAYS_INLINE int xt_run_exec(XtThread *t, CPUState *cs)
{
    int trapnr = -1;

    if (tcg_direct) {
        trapnr = xt_direct_run(t, true);
    }
    if (trapnr < 0) {
        trapnr = xt_run_tcg(t, cs);
    }
    return xt_run_direct(t, cs, trapnr);
}

/*
 * The completion, after a run that returned TRAPNR: the single step's end
 * (its EXCP_DEBUG runs again), the exit request's queued work, and the
 * exits handled here.  True if TRAPNR is the exit to return, false to run
 * again from the preamble.
 */
static inline QEMU_ALWAYS_INLINE bool xt_run_complete(XtThread *t,
                                                      CPUState *cs, int trapnr,
                                                      bool stepping)
{
    if (unlikely(stepping)) {
        cpu_single_step(cs, 0);
        if (trapnr == EXCP_DEBUG) {
            return false;
        }
        /*
         * Ended before the instruction: still to be stepped past, by the
         * next run or, after a suspension, the next import.
         */
        if (trapnr == EXCP_INTERRUPT) {
            t->bp_skip = true;
            t->bp_hit = t->env->eip;
        }
    }
    /*
     * Clears exit_request and runs queued work, as linux-user's loop.
     * Work is listed before its kick sets the request
     * (queue_work_on_cpu, cpu_exit's release): with no request seen
     * there is no work to run yet, and a later kick's request stays
     * set for the next cpu_exec.
     */
    if (qatomic_load_acquire(&cs->exit_request)) {
        qemu_process_cpu_events(cs);
    }
    if (unlikely(xt_diag)) {
        xt_event(t, XT_EV_EXIT, trapnr, t->env->eip);
        xt_check(t, XT_ENGINE, 10);
    }
#ifdef TARGET_X86_64
    if (likely(trapnr == XT_EXCP_NATIVE)) {
        return true;
    }
#endif
    return !xt_run_handled(t, trapnr);
}

/*
 * Run guest code until an exit Windows has to see; the engine owns the
 * thread throughout.  Handled here, without leaving ownership: kicks
 * (exit requests, queued work such as flushes), the timer (int 0x81) and
 * the serial step of an atomic operation (EXCP_ATOMIC).  The system-call
 * stub's exit captures the number and argument pointer and completes the
 * stub's return (EIP from the stack, ESP + 4) before it is published.
 *
 * XT_EXCP_NATIVE for a transfer to native code (at t->native_target);
 * any other exit's trap number, or XT_EXCP_SUSPEND for a suspension
 * request, is xt_run_exit's to describe.  No XtExit on the way: the
 * build zero-fills automatic variables, which a transfer to native code
 * would pay for at every call.
 */
static inline QEMU_ALWAYS_INLINE int xt_run_core(XtThread *t)
{
    CPUState *cs = t->cpu;

    for (;;) {
        bool stepping;
        int trapnr;

        if (xt_run_preamble(t, cs, &stepping)) {
            return XT_EXCP_SUSPEND;
        }
        trapnr = xt_run_exec(t, cs);
        if (xt_run_complete(t, cs, trapnr, stepping)) {
            return trapnr;
        }
    }
}

#endif
