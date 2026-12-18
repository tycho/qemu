/*
 * QEMU System Emulator, accelerator interfaces
 *
 * Copyright (c) 2003-2008 Fabrice Bellard
 * Copyright (c) 2014 Red Hat Inc.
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

#include "qemu/osdep.h"
#include "qemu/cacheflush.h"
#include "qemu/cutils.h"
#include "qemu/timer.h"
#include "host/counter.h"
#include "system/tcg.h"
#include "exec/replay-core.h"
#include "exec/icount.h"
#include "tcg/startup.h"
#include "tcg/tcg-cache.h"
#include "host/fpenv.h"
#include "qapi/error.h"
#include "qapi/qapi-builtin-type-infos.h"
#include "qapi/qapi-type-infos-common.h"
#include "qemu/error-report.h"
#include "qemu/accel.h"
#include "qemu/atomic.h"
#include "qapi/qapi-types-common.h"
#include "qapi/qapi-builtin-visit.h"
#include "qapi/qapi-visit-common.h"
#include "qemu/units.h"
#include "qemu/host-utils.h"
#include "exec/translator.h"
#include "qemu/target-info.h"
#ifndef CONFIG_USER_ONLY
#include "hw/core/boards.h"
#include "exec/tb-flush.h"
#include "system/runstate.h"
#endif
#include "accel/accel-ops.h"
#include "accel/accel-cpu-ops.h"
#include "accel/tcg/cpu-ops.h"
#include "internal-common.h"
#include "tb-jmp-cache.h"
#include "qapi/visitor.h"
#include "tcg-accel-ops-mttcg.h"
#include "qemu/xtcg-stats.h"


struct TCGState {
    AccelState parent_obj;

    OnOffAuto mttcg_enabled;
    bool one_insn_per_tb;
    bool i386_runtime;
    int splitwx_enabled;
    unsigned long tb_size;
    bool iofast;
    bool hosttime;
    bool pause_hint;
    int hostpoll;
    uint32_t haltpoll_us;
    OnOffAuto apictimer;
    OnOffAuto apicpost;
    bool hyperv;
    bool hvtimers;
};
typedef struct TCGState TCGState;

#define TYPE_TCG_ACCEL ACCEL_CLASS_NAME("tcg")

DECLARE_INSTANCE_CHECKER(TCGState, TCG_STATE,
                         TYPE_TCG_ACCEL)

#ifndef CONFIG_USER_ONLY
bool qemu_tcg_mttcg_enabled(void)
{
    TCGState *s = TCG_STATE(current_accel());
    return s->mttcg_enabled == ON_OFF_AUTO_ON;
}
#endif /* !CONFIG_USER_ONLY */

/*
 * [DEV] The fork's defaults: on aarch64 hosts, every adopted setting is
 * on, host-aware ("auto" where a setting has it).  Applied through the
 * properties, so a default behaves exactly as the same setting given on
 * the command line or in QEMU_XTCG, which can still override it.
 * An ARM64EC build runs on an aarch64 host too, but its compiler defines
 * __arm64ec__ and __x86_64__, not __aarch64__.
 */
static void xtcg_fork_defaults(Object *obj)
{
#if defined(__aarch64__) || defined(__arm64ec__)
    static const char *const defaults[][2] = {
        { "x-tso", "auto" },
        { "x-tso-vec", "none" },
        { "x-tso-stack", "on" },
        { "x-tso-chain", "auto" },
        { "x-lean", "on" },
        { "x-ssefp", "auto" },
        { "x-simd", "on" },
        { "x-regcache", "on" },
        { "x-pin", "on" },
        { "x-pinvec", "on" },
        { "x-pincc", "on" },
        { "x-pinpc", "on" },
        { "x-ccregs", "on" },
        { "x-lazyinc", "on" },
        /* Rotates keep a known flags state for the flags they keep. */
        { "x-lazyrot", "on" },
        { "x-flags", "dead" },
        { "x-repstr", "on" },
        { "x-vexzero", "on" },
        { "x-crypto", "on" },
        { "x-sha-chain", "on" },
        { "x-gather", "on" },
        { "x-alignfold", "on" },
        { "x-region", "on" },
        { "x-nzcv", "on" },
#ifdef CONFIG_USER_ONLY
        /* Sampled loops cost more than they give next to units (user only). */
        { "x-superblock", "units-only" },
#else
        { "x-superblock", "units" },
#endif
        { "x-regionflags", "on" },
        { "x-tblookup", "on" },
#ifdef CONFIG_USER_ONLY
        { "x-ijguard", "on" },
        /* Recovery-only copies described in the writeback lists. */
        { "x-flagdesc", "on" },
        /* Jump-cache entries that hold their TB's host code. */
        { "x-ijlean", "on" },
        /* A conditional jump back checks first, then takes its condition. */
        { "x-backedge", "on" },
        /* Boundary globals placed before a branch to a goto_tb slot. */
        { "x-slotplace", "on" },
        /* Inactive but for i386 guests with no guest base. */
        { "x-zext32", "on" },
        /* A store-free loop checks its code every 64th iteration. */
        { "x-smc-loop", "64" },
        /* A failing check leaves through the TB-start exit. */
        { "x-smc-entry", "lean" },
#ifndef _WIN32
        /*
         * Self-modifying code found by checksums, and EFLAGS at a guest
         * fault left stale where no later insn reads them.
         */
        { "x-smc", "check" },
        { "x-faultflags", "auto" },
#endif
#ifndef _WIN32
        /*
         * Keyed TBs hold one block each: more installs for the Windows
         * modules' cache than the keys save there.
         */
        { "x-ccentry", "on" },
#endif
#ifdef _WIN32
        /* Code patches synchronized in batches: each is a system call. */
        { "x-icache", "batch" },
#endif
#endif
        { "x-sysret", "on" },
        { "x-xpage", "stub" },
        { "x-tblayout", "split" },
        { "x-i386-runtime", "on" },
        { "x-addr32", "on" },
        { "x-iofast", "on" },
        { "x-hosttime", "on" },
        { "x-tlb-grow", "1" },
        { "x-pause", "hint" },
        { "x-cr3-flush", "nonglobal" },
        { "x-haltpoll", "50" },
        { "x-apictimer", "auto" },
        { "x-apicpost", "auto" },
        { "x-tlbpin", "on" },
#ifdef CONFIG_DARWIN
        { "x-jitwx", "lazy" },
        { "x-hostpoll", "kqueue" },
#endif
    };

    for (int i = 0; i < ARRAY_SIZE(defaults); i++) {
        object_property_parse(obj, defaults[i][0], defaults[i][1],
                              &error_abort);
    }
    /* Inline atomics need FEAT_LSE: on where the backend has them. */
    if (tcg_atomic_supported()) {
        object_property_parse(obj, "x-atomic", "on", &error_abort);
    }
    /* Ordered accesses' slow paths through a thunk per layout chunk. */
    object_property_parse(obj, "x-slowthunk", "on", &error_abort);
    /* Exit-request checks on cycle edges (needs x-region). */
    object_property_parse(obj, "x-edgesys", "on", &error_abort);
    /* Crossings found by fault: on where the host raises the fault. */
    if (tcg_tso_fault_supported()) {
        object_property_parse(obj, "x-tso-fault", "on", &error_abort);
    }
#endif
}

static void tcg_accel_instance_init(Object *obj)
{
    TCGState *s = TCG_STATE(obj);

    /* If debugging enabled, default "auto on", otherwise off. */
#if defined(CONFIG_DEBUG_TCG) && !defined(CONFIG_USER_ONLY)
    s->splitwx_enabled = -1;
#else
    s->splitwx_enabled = 0;
#endif
    s->apictimer = ON_OFF_AUTO_OFF;
    s->apicpost = ON_OFF_AUTO_OFF;
    xtcg_fork_defaults(obj);
}

bool one_insn_per_tb;
bool tcg_smc_check;
uint32_t tcg_smc_loop;
/* x-faultflags=auto: loose where x-smc=check makes it safe. */
static bool tcg_faultflags_auto;
bool tcg_smc_call;
bool tcg_smc_lean;

#ifndef CONFIG_USER_ONLY
static void tcg_vm_change_state(void *opaque, bool running, RunState state)
{
    if (state == RUN_STATE_RESTORE_VM) {
        /*
         * loadvm will update the content of RAM, bypassing the usual
         * mechanisms that ensure we flush TBs for writes to memory
         * we've translated code from, so we must flush all TBs.
         *
         * vm_stop() has just stopped all cpus, so we are exclusive.
         */
        assert(!running);
        tb_flush__exclusive_or_serial();
    }
}
#endif

/* Settings that translated code depends on are fixed from here on. */
static bool tcg_machine_inited;

static int tcg_init_machine(AccelState *as, MachineState *ms)
{
    TCGState *s = TCG_STATE(as);
    CPUClass *cc = CPU_CLASS(object_class_by_name(target_cpu_type()));
    unsigned max_threads = 1;

    tcg_machine_inited = true;

#ifndef CONFIG_USER_ONLY
    bool mttcg_supported = cc->tcg_ops->mttcg_supported;

    switch (s->mttcg_enabled) {
    case ON_OFF_AUTO_AUTO:
        /*
         * We default to false if we know other options have been enabled
         * which are currently incompatible with MTTCG. Otherwise when each
         * guest (target) has been updated to support:
         *   - atomic instructions
         *   - memory ordering primitives (barriers)
         * they can set the appropriate CONFIG flags in ${target}-softmmu.mak
         *
         * Once a guest architecture has been converted to the new primitives
         * there is one remaining limitation to check:
         *   - The guest can't be oversized (e.g. 64 bit guest on 32 bit host)
         */
        if (mttcg_supported && !icount_enabled()) {
            s->mttcg_enabled = ON_OFF_AUTO_ON;
            max_threads = ms->smp.max_cpus;
        } else {
            s->mttcg_enabled = ON_OFF_AUTO_OFF;
        }
        break;
    case ON_OFF_AUTO_ON:
        if (!mttcg_supported) {
            warn_report("Guest not yet converted to MTTCG - "
                        "you may get unexpected results");
        }
        max_threads = ms->smp.max_cpus;
        break;
    case ON_OFF_AUTO_OFF:
        break;
    default:
        g_assert_not_reached();
    }

    qemu_add_vm_change_state_handler(tcg_vm_change_state, NULL);

    /*
     * x-iofast: TBs end after instructions known to do I/O; a TB ends to
     * let an interrupt be taken only when one is pending; MMIO from
     * generated code to lockless_io regions skips the BQL; the x86 local
     * APIC serves a vCPU's own TPR accesses and the MC146818 RTC its
     * index writes and update-in-progress polls without the BQL; and the
     * local APIC has no kvmvapic option ROM, which patches a guest's TPR
     * accesses into port I/O so that KVM avoids an exit per access, but
     * under TCG makes each one an I/O exit and invalidates code on its
     * ROM page.  Without icount, TBs don't store can_do_io: an I/O access
     * finds from the TB's unwind data whether its insn is the TB's last.
     * The device settings are accelerator compat properties, so an
     * explicit -global still wins.
     */
    if (s->iofast) {
        static GlobalProperty iofast_props[] = {
            { "apic", "x-lockless-tpr", "on" },
            { "apic", "vapic", "off" },
            { "mc146818rtc", "x-lockless-uip", "on" },
        };
        AccelClass *ac = ACCEL_GET_CLASS(as);

        tcg_iolast = true;
        tcg_iolazy = true;
        tcg_mmio_lockless = true;
        tcg_exit_irq_only = true;
        if (!ac->compat_props) {
            ac->compat_props = g_ptr_array_new();
        }
        compat_props_add(ac->compat_props, iofast_props,
                         G_N_ELEMENTS(iofast_props));
    }
#endif

    /*
     * x-hosttime: QEMU's clock from CLOCK_MONOTONIC_RAW, and the x86 TSC
     * from the host's constant-rate counter.  Not the TSC with icount,
     * where it must follow the instruction count so that record and
     * replay see the same values.
     */
    if (s->hosttime) {
#if QEMU_CLOCK_RAW_SUPPORTED
        qemu_clock_use_raw();
#endif
        tcg_tsc_counter = HOST_COUNTER_SUPPORTED && !icount_enabled();
    }

#ifndef CONFIG_USER_ONLY
    /*
     * x-hyperv: the reference TSC page and reference time are the TSC
     * scaled to 100 ns, which needs the TSC at a fixed 1 GHz.
     */
    if (s->hyperv) {
        if (!tcg_tsc_counter) {
            error_report("x-hyperv needs x-hosttime (and no icount)");
            return -EINVAL;
        }
        tcg_hyperv = true;
    }
    /* x-hvtimers: the SynIC and synthetic timers, with x-hyperv */
    if (s->hvtimers) {
        if (!s->hyperv) {
            error_report("x-hvtimers needs x-hyperv");
            return -EINVAL;
        }
        tcg_hvtimers = true;
    }
#endif

#ifdef CONFIG_USER_ONLY
    /*
     * x-faultflags=loose: a TB of code that may change ends after each
     * store that may change it (x-smc=check), so no restart retranslates
     * changed code at an access that dropped a flag value.
     */
    if (tcg_faultflags_auto) {
        tcg_faultflags = tcg_smc_check;
    }
    if (tcg_faultflags && !tcg_smc_check) {
        error_report("x-faultflags=loose needs x-smc=check");
        return -EINVAL;
    }
#endif

    /*
     * x-pause=hint: only where no other vCPU shares the thread (with
     * round-robin TCG the exit is how the others get to run).
     */
#ifdef CONFIG_USER_ONLY
    tcg_pause_hint = s->pause_hint;
#else
    tcg_pause_hint = s->pause_hint &&
                     (s->mttcg_enabled == ON_OFF_AUTO_ON ||
                      ms->smp.max_cpus == 1);

    /*
     * x-apictimer: the x86 local APIC timer fires on its vCPU (from a
     * deadline thread), not on the main loop.  x-apicpost: fixed edge
     * IPIs are posted to their targets without the BQL.  Both need
     * multi-threaded TCG without icount or record/replay; auto means on
     * where they can be.  Compat properties, so an explicit -global
     * still wins.
     */
    {
        static GlobalProperty apictimer_props[] = {
            { "apic", "x-vcpu-timer", "on" },
        };
        static GlobalProperty apicpost_props[] = {
            { "apic", "x-posted", "on" },
        };
        AccelClass *ac = ACCEL_GET_CLASS(as);
        bool can = s->mttcg_enabled == ON_OFF_AUTO_ON && !icount_enabled() &&
                   replay_mode == REPLAY_MODE_NONE;

        if (!can && (s->apictimer == ON_OFF_AUTO_ON ||
                     s->apicpost == ON_OFF_AUTO_ON)) {
            error_report("x-apictimer and x-apicpost need multi-threaded TCG "
                         "without icount or record/replay");
            return -EINVAL;
        }
        if (can && !ac->compat_props) {
            ac->compat_props = g_ptr_array_new();
        }
        if (can && s->apictimer != ON_OFF_AUTO_OFF) {
            compat_props_add(ac->compat_props, apictimer_props,
                             G_N_ELEMENTS(apictimer_props));
        }
        if (can && s->apicpost != ON_OFF_AUTO_OFF) {
            compat_props_add(ac->compat_props, apicpost_props,
                             G_N_ELEMENTS(apicpost_props));
        }
    }

    /* x-haltpoll: how long a halted vCPU spins before it sleeps */
    mttcg_haltpoll_ns = (int64_t)s->haltpoll_us * 1000;

    /* x-hostpoll: how the main loop waits for a timeout (no ppoll) */
    qemu_host_poll = s->hostpoll;

    /*
     * With x-cr3-flush=nonglobal, each tlb also lists the slots it fills
     * with non-global entries, and keeps a bitmap of the host pages it
     * maps writable.  Both start empty: they are kept from the start or
     * not at all, whatever the setting later.
     */
    tcg_tlb_nglist = tcg_cr3_flush == TCG_CR3_FLUSH_NONGLOBAL;
    tcg_tlb_dirtyfilter = tcg_tlb_nglist;
#endif

    tcg_allowed = true;

    as->gdbstub.sstep_flags = SSTEP_ENABLE;
    if (replay_mode == REPLAY_MODE_NONE) {
        /*
         * In replay mode all events will come from the log and can't be
         * suppressed otherwise we would break determinism. However as those
         * events are tied to the number of executed instructions we won't see
         * them occurring every time we single step.
         */
        as->gdbstub.sstep_flags |= SSTEP_NOIRQ | SSTEP_NOTIMER;
    }
    if (replay_mode == REPLAY_MODE_PLAY) {
        as->gdbstub.can_reverse = true;
    }

    tcg_fpcheck_runtime = s->i386_runtime;
    tcg_iopl_runtime = s->i386_runtime;

    tcg_jcgen = cc->tcg_ops->jmp_cache_salt_shift != NULL;
#ifndef CONFIG_USER_ONLY
    tcg_jc_global = tcg_jcgen && tcg_ijmp_inline &&
                    tcg_cr3_flush == TCG_CR3_FLUSH_NONGLOBAL;
#else
    tcg_jc_ctx = tcg_jcgen && tcg_ijmp_inline;
    tcg_jc_code = tcg_ijlean && tcg_jc_ctx;
#endif
#ifdef CONFIG_USER_ONLY
    if (tcg_partrans) {
        max_threads = tcg_partrans;
    }
#endif
    page_init();
    tb_htable_init();
    tcg_init(s->tb_size * MiB, s->splitwx_enabled, max_threads);
#ifdef CONFIG_USER_ONLY
    if (tcg_smc_loop) {
        translator_smc_loop_init();
    }
#endif

#if defined(CONFIG_SOFTMMU)
    /*
     * There's no guest base to take into account, so go ahead and
     * initialize the prologue now; or, where guest registers may be
     * pinned, once the front end has pinned them (tcg_exec_realizefn).
     */
    tcg_jc_layout_init();
    if (tcg_pin && tcg_pin_system_ok()) {
        tcg_prologue_deferred = true;
    } else {
        tcg_prologue_init();
    }
#endif

#ifdef CONFIG_USER_ONLY
    qdev_create_fake_machine();
#endif

    return 0;
}

static const char * const tcg_hostpoll_names[] = {
    [QEMU_HOST_POLL_POLL] = "poll",
    [QEMU_HOST_POLL_KQUEUE] = "kqueue",
    [QEMU_HOST_POLL_SPIN] = "spin",
};

static char *tcg_get_hostpoll(Object *obj, Error **errp)
{
    return g_strdup(tcg_hostpoll_names[TCG_STATE(obj)->hostpoll]);
}

static void tcg_set_hostpoll(Object *obj, const char *value, Error **errp)
{
    for (int i = 0; i < ARRAY_SIZE(tcg_hostpoll_names); i++) {
        if (!strcmp(value, tcg_hostpoll_names[i])) {
            if (i != QEMU_HOST_POLL_POLL && !QEMU_HOST_POLL_KQUEUE_SUPPORTED) {
                error_setg(errp, "x-hostpoll: '%s' needs kqueue timers in "
                           "nanoseconds, which this host lacks", value);
                return;
            }
            TCG_STATE(obj)->hostpoll = i;
            return;
        }
    }
    error_setg(errp, "Invalid 'x-hostpoll' value: %s (poll, kqueue, spin)",
               value);
}

static void tcg_get_haltpoll(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    uint32_t value = TCG_STATE(obj)->haltpoll_us;

    visit_type_uint32(v, name, &value, errp);
}

static void tcg_set_haltpoll(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    uint32_t value;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    if (value > 10000) {
        error_setg(errp, "x-haltpoll: at most 10000 microseconds");
        return;
    }
    TCG_STATE(obj)->haltpoll_us = value;
}

static void tcg_get_apicpost(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    OnOffAuto value = TCG_STATE(obj)->apicpost;

    visit_type_OnOffAuto(v, name, &value, errp);
}

static void tcg_set_apicpost(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    visit_type_OnOffAuto(v, name, &TCG_STATE(obj)->apicpost, errp);
}

static void tcg_get_apictimer(Object *obj, Visitor *v, const char *name,
                              void *opaque, Error **errp)
{
    OnOffAuto value = TCG_STATE(obj)->apictimer;

    visit_type_OnOffAuto(v, name, &value, errp);
}

static void tcg_set_apictimer(Object *obj, Visitor *v, const char *name,
                              void *opaque, Error **errp)
{
    visit_type_OnOffAuto(v, name, &TCG_STATE(obj)->apictimer, errp);
}

bool tcg_prologue_deferred;

static char *tcg_get_thread(Object *obj, Error **errp)
{
    TCGState *s = TCG_STATE(obj);

    return g_strdup(s->mttcg_enabled == ON_OFF_AUTO_ON ? "multi" : "single");
}

static void tcg_set_thread(Object *obj, const char *value, Error **errp)
{
    TCGState *s = TCG_STATE(obj);

    if (strcmp(value, "multi") == 0) {
        if (icount_enabled()) {
            error_setg(errp, "No MTTCG when icount is enabled");
        } else {
            s->mttcg_enabled = ON_OFF_AUTO_ON;
        }
    } else if (strcmp(value, "single") == 0) {
        s->mttcg_enabled = ON_OFF_AUTO_OFF;
    } else {
        error_setg(errp, "Invalid 'thread' setting %s", value);
    }
}

static void tcg_get_tb_size(Object *obj, Visitor *v,
                            const char *name, void *opaque,
                            Error **errp)
{
    TCGState *s = TCG_STATE(obj);
    uint32_t value = s->tb_size;

    visit_type_uint32(v, name, &value, errp);
}

static void tcg_set_tb_size(Object *obj, Visitor *v,
                            const char *name, void *opaque,
                            Error **errp)
{
    TCGState *s = TCG_STATE(obj);
    uint32_t value;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }

    s->tb_size = value;
}

bool tcg_ijmp_inline;
bool tcg_ijguard;
TCGXPage tcg_xpage;
bool tcg_jcgen;
bool tcg_jc_ctx;
bool tcg_jc_global;
bool tcg_ijlean;
bool tcg_jc_code;

bool tcg_iolast;
bool tcg_iolazy;
bool tcg_mmio_lockless;
bool tcg_exit_irq_only;

unsigned tcg_tlb_grow;

static void tcg_get_tlb_grow(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    uint32_t value = tcg_tlb_grow;

    visit_type_uint32(v, name, &value, errp);
}

static void tcg_set_tlb_grow(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    uint32_t value;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    tcg_tlb_grow = value;
}

static char *tcg_get_jitwx(Object *obj, Error **errp)
{
#ifdef CONFIG_DARWIN
    return g_strdup(qemu_thread_jit_lazy ? "lazy" : "always");
#else
    return g_strdup("always");
#endif
}

static void tcg_set_jitwx(Object *obj, const char *value, Error **errp)
{
    bool lazy = !strcmp(value, "lazy");

    if (!lazy && strcmp(value, "always")) {
        error_setg(errp, "Invalid 'x-jitwx' value: %s", value);
        return;
    }
#ifdef CONFIG_DARWIN
    qemu_thread_jit_lazy = lazy;
#endif
}

static bool tcg_get_splitwx(Object *obj, Error **errp)
{
    TCGState *s = TCG_STATE(obj);
    return s->splitwx_enabled;
}

static void tcg_set_splitwx(Object *obj, bool value, Error **errp)
{
    TCGState *s = TCG_STATE(obj);
    s->splitwx_enabled = value;
}

static bool tcg_get_one_insn_per_tb(Object *obj, Error **errp)
{
    TCGState *s = TCG_STATE(obj);
    return s->one_insn_per_tb;
}

static void tcg_set_one_insn_per_tb(Object *obj, bool value, Error **errp)
{
    TCGState *s = TCG_STATE(obj);
    s->one_insn_per_tb = value;
    /* Set the global also: this changes the behaviour */
    qatomic_set(&one_insn_per_tb, value);
}

static bool tcg_get_i386_runtime(Object *obj, Error **errp)
{
    return TCG_STATE(obj)->i386_runtime;
}

static void tcg_set_i386_runtime(Object *obj, bool value, Error **errp)
{
    TCG_STATE(obj)->i386_runtime = value;
}

static const char * const tcg_tso_names[] = {
    [TCG_TSO_BARRIER] = "barrier",
    [TCG_TSO_ACQREL] = "acqrel",
    [TCG_TSO_NONE] = "none",
};

static char *tcg_get_tso(Object *obj, Error **errp)
{
    return g_strdup(tcg_tso_names[tcg_tso_mode]);
}

static void tcg_set_tso(Object *obj, const char *value, Error **errp)
{
    tcg_reserial = false;
    if (!strcmp(value, "auto")) {
        tcg_tso_mode = tcg_can_ldst_acqrel() ? TCG_TSO_ACQREL
                                             : TCG_TSO_BARRIER;
        tcg_reserial = true;
        return;
    }
    for (int i = 0; i < ARRAY_SIZE(tcg_tso_names); i++) {
        if (tcg_tso_names[i] && !strcmp(value, tcg_tso_names[i])) {
            if (i == TCG_TSO_ACQREL && !tcg_can_ldst_acqrel()) {
                error_setg(errp, "x-tso=acqrel is not supported on this host");
                return;
            }
            tcg_tso_mode = i;
            return;
        }
    }
    error_setg(errp, "Invalid 'x-tso' value: %s", value);
}

static bool tcg_get_tso_stack(Object *obj, Error **errp)
{
    return tcg_tso_stack;
}

static void tcg_set_tso_stack(Object *obj, bool value, Error **errp)
{
    tcg_tso_stack = value;
}

static char *tcg_get_tso_chain(Object *obj, Error **errp)
{
    return g_strdup(tcg_tso_chain ? "on" : "off");
}

static void tcg_set_tso_chain(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "auto")) {
        tcg_tso_chain = tcg_tso_chain_auto();
    } else if (!strcmp(value, "on")) {
        if (!tcg_can_tso_chain()) {
            error_setg(errp, "x-tso-chain=on is not supported on this host");
            return;
        }
        tcg_tso_chain = true;
    } else if (!strcmp(value, "off")) {
        tcg_tso_chain = false;
    } else {
        error_setg(errp, "Invalid 'x-tso-chain' value: %s", value);
    }
}

static char *tcg_get_tso_vec(Object *obj, Error **errp)
{
    return g_strdup(tcg_tso_vec_atomic ? "atomic" :
                    tcg_tso_vec_none ? "none" :
                    tcg_tso_vec_group ? "group" : "strict");
}

static void tcg_set_tso_vec(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "strict")) {
        tcg_tso_vec_group = false;
        tcg_tso_vec_none = false;
    } else if (!strcmp(value, "group")) {
        tcg_tso_vec_group = true;
        tcg_tso_vec_none = false;
    } else if (!strcmp(value, "none") || !strcmp(value, "atomic")) {
        tcg_tso_vec_group = true;
        tcg_tso_vec_none = true;
    } else {
        error_setg(errp, "Invalid 'x-tso-vec' value: %s", value);
        return;
    }
    tcg_tso_vec_atomic = !strcmp(value, "atomic");
}

static bool tcg_get_atomic(Object *obj, Error **errp)
{
    return tcg_atomic;
}

static void tcg_set_atomic(Object *obj, bool value, Error **errp)
{
    if (value && !tcg_atomic_supported()) {
        error_setg(errp, "x-atomic: not supported by this TCG backend "
                   "or host");
        return;
    }
    tcg_atomic = value;
}

static bool tcg_get_tso_fault(Object *obj, Error **errp)
{
    return tcg_tso_fault;
}

static void tcg_set_tso_fault(Object *obj, bool value, Error **errp)
{
    if (value && !tcg_tso_fault_supported()) {
        error_setg(errp, "x-tso-fault: not supported by this TCG backend "
                   "or host");
        return;
    }
    tcg_tso_fault = value;
}

static bool tcg_get_simd(Object *obj, Error **errp)
{
    return tcg_vecld && tcg_vecmem && tcg_vperm && tcg_vpermvar && tcg_vint;
}

static void tcg_set_simd(Object *obj, bool value, Error **errp)
{
    tcg_vecld = value;
    tcg_vecmem = value;
    tcg_vperm = value;
    tcg_vpermvar = value;
    tcg_vint = value;
}

static bool tcg_get_gather(Object *obj, Error **errp)
{
    return tcg_gather;
}

static void tcg_set_gather(Object *obj, bool value, Error **errp)
{
    tcg_gather = value;
}

static bool tcg_get_crypto(Object *obj, Error **errp)
{
    return tcg_crypto;
}

static void tcg_set_crypto(Object *obj, bool value, Error **errp)
{
    tcg_crypto = value;
}

static bool tcg_get_sha_chain(Object *obj, Error **errp)
{
    return tcg_sha_chain;
}

static void tcg_set_sha_chain(Object *obj, bool value, Error **errp)
{
    tcg_sha_chain = value;
}

static bool tcg_get_vexzero(Object *obj, Error **errp)
{
    return tcg_vexzero;
}

static void tcg_set_vexzero(Object *obj, bool value, Error **errp)
{
    tcg_vexzero = value;
}

static char *tcg_get_ssefp(Object *obj, Error **errp)
{
    return g_strdup(tcg_ssefp_native ? "native" :
                    tcg_ssefp_vec ? "vec" : "soft");
}

/*
 * Whether "auto" picks the softfloat vector fast paths where the host
 * can't run guest floating point natively: they are tuned for AArch64
 * hosts, and elsewhere "auto" keeps the lane-by-lane helpers.
 */
static bool tcg_ssefp_auto_vec(void)
{
#ifdef HOST_AARCH64
    return true;
#else
    return false;
#endif
}

static void tcg_set_ssefp(Object *obj, const char *value, Error **errp)
{
    bool native, vec;

    if (!strcmp(value, "native")) {
        if (!host_fpenv_native()) {
            error_setg(errp, "x-ssefp=native is not supported on this host");
            return;
        }
        native = true;
        vec = false;
    } else if (!strcmp(value, "auto")) {
        native = host_fpenv_native();
        vec = !native && tcg_ssefp_auto_vec();
    } else if (!strcmp(value, "vec")) {
        native = false;
        vec = true;
    } else if (!strcmp(value, "soft")) {
        native = false;
        vec = false;
    } else {
        error_setg(errp, "Invalid 'x-ssefp' value: %s", value);
        return;
    }
    tcg_ssefp_native = native;
    tcg_ssefp_vec = vec;
}

static bool tcg_get_regcache(Object *obj, Error **errp)
{
    return tcg_dse && tcg_ldstkeep && tcg_lazysync
           && tcg_vecglobal && tcg_ymmglobal && tcg_vregs_all;
}

static void tcg_set_regcache(Object *obj, bool value, Error **errp)
{
    tcg_dse = value;
    tcg_ldstkeep = value;
    tcg_lazysync = value;
    tcg_vecglobal = value;
    tcg_ymmglobal = value;
    tcg_vregs_all = value;
}

static bool tcg_get_flagdesc(Object *obj, Error **errp)
{
    return tcg_flagdesc;
}

static void tcg_set_flagdesc(Object *obj, bool value, Error **errp)
{
    tcg_flagdesc = value;
}

static bool tcg_get_ijlean(Object *obj, Error **errp)
{
    return tcg_ijlean;
}

static void tcg_set_ijlean(Object *obj, bool value, Error **errp)
{
    tcg_ijlean = value;
}

static bool tcg_get_pin(Object *obj, Error **errp)
{
    return tcg_pin;
}

static void tcg_set_pin(Object *obj, bool value, Error **errp)
{
    tcg_pin = value;
}

static bool tcg_get_pincc(Object *obj, Error **errp)
{
    return tcg_pin_cc;
}

static void tcg_set_pincc(Object *obj, bool value, Error **errp)
{
    tcg_pin_cc = value;
}

static bool tcg_get_pinpc(Object *obj, Error **errp)
{
    return tcg_pin_pc;
}

static void tcg_set_pinpc(Object *obj, bool value, Error **errp)
{
    tcg_pin_pc = value;
}

static bool tcg_get_backedge(Object *obj, Error **errp)
{
    return tcg_backedge;
}

static void tcg_set_backedge(Object *obj, bool value, Error **errp)
{
    tcg_backedge = value;
}

static bool tcg_get_slotplace(Object *obj, Error **errp)
{
    return tcg_slotplace;
}

static void tcg_set_slotplace(Object *obj, bool value, Error **errp)
{
    tcg_slotplace = value;
}

static bool tcg_get_edgesys(Object *obj, Error **errp)
{
    return tcg_edge_sys;
}

static void tcg_set_edgesys(Object *obj, bool value, Error **errp)
{
    /* TBs record whether their I/O may skip recompiling (edge_end). */
    if (tcg_machine_inited && value != tcg_edge_sys) {
        error_setg(errp, "x-edgesys: cannot be changed at run time");
        return;
    }
    tcg_edge_sys = value;
}

static bool tcg_get_nzcv(Object *obj, Error **errp)
{
    return tcg_nzcv;
}

static void tcg_set_nzcv(Object *obj, bool value, Error **errp)
{
    if (value && !tcg_nzcv_host()) {
        error_setg(errp, "x-nzcv: the host's flags aren't supported here");
        return;
    }
    tcg_nzcv = value;
}

static bool tcg_get_ccregs(Object *obj, Error **errp)
{
    return tcg_cc_regs;
}

static void tcg_set_ccregs(Object *obj, bool value, Error **errp)
{
    tcg_cc_regs = value;
}

static bool tcg_get_ccopreg(Object *obj, Error **errp)
{
    return tcg_cc_op_reg;
}

static void tcg_set_ccopreg(Object *obj, bool value, Error **errp)
{
    tcg_cc_op_reg = value;
}

static bool tcg_get_pinvec(Object *obj, Error **errp)
{
    return tcg_pin_vec;
}

static void tcg_set_pinvec(Object *obj, bool value, Error **errp)
{
    tcg_pin_vec = value;
}

static bool tcg_get_region(Object *obj, Error **errp)
{
    return tcg_region;
}

static void tcg_set_region(Object *obj, bool value, Error **errp)
{
    tcg_region = value;
}

static const char *const tcg_xpage_names[] = {
    [TCG_XPAGE_CALL] = "call",
    [TCG_XPAGE_STUB] = "stub",
};

static char *tcg_get_xpage(Object *obj, Error **errp)
{
    return g_strdup(tcg_xpage_names[tcg_xpage]);
}

static void tcg_set_xpage(Object *obj, const char *value, Error **errp)
{
    for (int i = 0; i < ARRAY_SIZE(tcg_xpage_names); i++) {
        if (!strcmp(value, tcg_xpage_names[i])) {
            tcg_xpage = i;
            return;
        }
    }
    error_setg(errp, "x-xpage: 'call' or 'stub'");
}

static bool tcg_get_tblookup(Object *obj, Error **errp)
{
    return tcg_ijmp_inline;
}

static void tcg_set_tblookup(Object *obj, bool value, Error **errp)
{
    tcg_ijmp_inline = value;
    tcg_tbpack = value;
    tcg_tb_flags_canon = value;
    tcg_retstack = value;
    tcg_goto_tb_cold = value;
}

static bool tcg_get_ijguard(Object *obj, Error **errp)
{
    return tcg_ijguard;
}

static void tcg_set_ijguard(Object *obj, bool value, Error **errp)
{
#ifndef CONFIG_USER_ONLY
    if (value) {
        error_setg(errp, "x-ijguard: user mode only");
        return;
    }
#endif
    tcg_ijguard = value;
}

static bool tcg_get_retalign(Object *obj, Error **errp)
{
    return tcg_retalign;
}

static void tcg_set_retalign(Object *obj, bool value, Error **errp)
{
#ifndef CONFIG_USER_ONLY
    if (value) {
        error_setg(errp, "x-retalign: user mode only");
        return;
    }
#endif
    tcg_retalign = value;
}

static bool tcg_get_direct(Object *obj, Error **errp)
{
    return tcg_direct;
}

static void tcg_set_direct(Object *obj, bool value, Error **errp)
{
    if (value && !(tcg_direct_ok && tcg_direct_ok())) {
        error_setg(errp, "x-direct: the x64 Windows module only, on a host "
                   "with FlagM2, LRCPC2 and LSE2");
        return;
    }
    tcg_direct = value;
}

static char *tcg_get_direct_exec(Object *obj, Error **errp)
{
    return g_strdup(tcg_direct_stay ? "stay" : "leave");
}

static void tcg_set_direct_exec(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "leave")) {
        tcg_direct_stay = false;
    } else if (!strcmp(value, "stay")) {
        tcg_direct_stay = true;
    } else {
        error_setg(errp, "x-direct-exec must be leave or stay");
    }
}

static bool tcg_get_direct_prefault(Object *obj, Error **errp)
{
    return tcg_direct_prefault;
}

static void tcg_set_direct_prefault(Object *obj, bool value, Error **errp)
{
    tcg_direct_prefault = value;
}

static char *tcg_get_direct_resident(Object *obj, Error **errp)
{
    return g_strdup(tcg_direct_resident_entry ? "entry" : "all");
}

static void tcg_set_direct_resident(Object *obj, const char *value,
                                    Error **errp)
{
    if (!strcmp(value, "all")) {
        tcg_direct_resident_entry = false;
    } else if (!strcmp(value, "entry")) {
        tcg_direct_resident_entry = true;
    } else {
        error_setg(errp, "x-direct-resident must be all or entry");
    }
}

static const char *const tcg_direct_cache_names[] = {
    [TCG_DIRECT_CACHE_OFF] = "off",
    [TCG_DIRECT_CACHE_ON] = "on",
    [TCG_DIRECT_CACHE_COPIES] = "copies",
};

static char *tcg_get_direct_cache(Object *obj, Error **errp)
{
    return g_strdup(tcg_direct_cache_names[tcg_direct_cache]);
}

static void tcg_set_direct_cache(Object *obj, const char *value,
                                 Error **errp)
{
    for (int i = 0; i < ARRAY_SIZE(tcg_direct_cache_names); i++) {
        if (!strcmp(value, tcg_direct_cache_names[i])) {
            tcg_direct_cache = i;
            return;
        }
    }
    error_setg(errp, "x-direct-cache must be off, on or copies");
}

static bool tcg_get_ecinline(Object *obj, Error **errp)
{
    return tcg_ecinline;
}

static void tcg_set_ecinline(Object *obj, bool value, Error **errp)
{
    if (value && !tcg_ec_callout_fn) {
        error_setg(errp, "x-ecinline: the x64 Windows module only");
        return;
    }
    tcg_ecinline = value;
}

#if defined(CONFIG_USER_ONLY) && defined(_WIN32)
static unsigned partrans_host_cpus(void)
{
    SYSTEM_INFO si;

    GetSystemInfo(&si);
    return si.dwNumberOfProcessors;
}
#endif

static char *tcg_get_partrans(Object *obj, Error **errp)
{
#ifdef CONFIG_USER_ONLY
    if (tcg_partrans) {
        return g_strdup_printf("%u", tcg_partrans);
    }
#endif
    return g_strdup("off");
}

/*
 * x-partrans: "off", "on" (a translation context per host CPU, up to 8),
 * or a number of contexts, 2 to 64.
 */
static void tcg_set_partrans(Object *obj, const char *value, Error **errp)
{
#if defined(CONFIG_USER_ONLY) && defined(_WIN32)
    unsigned n;

    if (!strcmp(value, "off")) {
        n = 0;
    } else if (!strcmp(value, "on")) {
        n = MIN(partrans_host_cpus(), 8);
        n = n < 2 ? 0 : n;
    } else if (qemu_strtoui(value, NULL, 10, &n) || n < 2 || n > 64) {
        error_setg(errp, "x-partrans: off, on, or 2 to 64 contexts");
        return;
    }
    if (tcg_machine_inited && n != tcg_partrans) {
        error_setg(errp, "x-partrans: cannot be changed at run time");
        return;
    }
    tcg_partrans = n;
#else
    if (strcmp(value, "off")) {
        error_setg(errp, "x-partrans: the Windows modules only");
    }
#endif
}

static bool tcg_get_ecfast(Object *obj, Error **errp)
{
    return tcg_ecfast;
}

static void tcg_set_ecfast(Object *obj, bool value, Error **errp)
{
    if (value && !tcg_ec_callout_fn) {
        error_setg(errp, "x-ecfast: the x64 Windows module only");
        return;
    }
    tcg_ecfast = value;
}

static const char *const ncfpcr_names[] = {
    [TCG_NCFPCR_QEMU] = "qemu",
    [TCG_NCFPCR_NATIVE] = "native",
    [TCG_NCFPCR_GUEST] = "guest",
};

static char *tcg_get_ncfpcr(Object *obj, Error **errp)
{
    return g_strdup(ncfpcr_names[tcg_ncfpcr]);
}

static void tcg_set_ncfpcr(Object *obj, const char *value, Error **errp)
{
    for (int i = 0; i < ARRAY_SIZE(ncfpcr_names); i++) {
        if (!strcmp(value, ncfpcr_names[i])) {
            if (i != TCG_NCFPCR_QEMU && !tcg_ec_callout_fn) {
                error_setg(errp, "x-ncfpcr=%s: the x64 Windows module only",
                           value);
                return;
            }
            tcg_ncfpcr = i;
            return;
        }
    }
    error_setg(errp, "Invalid 'x-ncfpcr' value: %s", value);
}

static bool tcg_get_sysret(Object *obj, Error **errp)
{
    return tcg_sysret;
}

static void tcg_set_sysret(Object *obj, bool value, Error **errp)
{
    if (value && !tcg_sysret_supported()) {
        error_setg(errp, "x-sysret: not supported by this TCG backend");
        return;
    }
    /* The vCPUs decide where the return stack's top lives at realize. */
    if (tcg_machine_inited && value != tcg_sysret) {
        error_setg(errp, "x-sysret: cannot be changed at run time");
        return;
    }
    tcg_sysret = value;
}

static char *tcg_get_tblayout(Object *obj, Error **errp)
{
    return g_strdup(tcg_tblayout ? "split" : "packed");
}

static void tcg_set_tblayout(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "packed")) {
        tcg_tblayout = false;
    } else if (!strcmp(value, "split")) {
        if (!tcg_can_tblayout()) {
            error_setg(errp, "x-tblayout=split: not on this host");
            return;
        }
        tcg_tblayout = true;
    } else {
        error_setg(errp, "Invalid 'x-tblayout' setting %s (packed, split)",
                   value);
    }
}

static bool tcg_get_slowthunk(Object *obj, Error **errp)
{
    return tcg_slowthunk;
}

static void tcg_set_slowthunk(Object *obj, bool value, Error **errp)
{
    tcg_slowthunk = value;
}

static bool tcg_get_bti(Object *obj, Error **errp)
{
    return tcg_bti;
}

static void tcg_set_bti(Object *obj, bool value, Error **errp)
{
    tcg_bti = value;
}

static bool tcg_get_addr32(Object *obj, Error **errp)
{
    return tcg_addr32;
}

static void tcg_set_addr32(Object *obj, bool value, Error **errp)
{
    tcg_addr32 = value;
}

static bool tcg_get_iofast(Object *obj, Error **errp)
{
    return TCG_STATE(obj)->iofast;
}

static void tcg_set_iofast(Object *obj, bool value, Error **errp)
{
    TCG_STATE(obj)->iofast = value;
}

static bool tcg_get_hosttime(Object *obj, Error **errp)
{
    return TCG_STATE(obj)->hosttime;
}

static void tcg_set_hosttime(Object *obj, bool value, Error **errp)
{
    if (value && !QEMU_CLOCK_RAW_SUPPORTED && !HOST_COUNTER_SUPPORTED) {
        error_setg(errp, "x-hosttime: not supported on this host");
        return;
    }
    TCG_STATE(obj)->hosttime = value;
}

static char *tcg_get_pause(Object *obj, Error **errp)
{
    return g_strdup(TCG_STATE(obj)->pause_hint ? "hint" : "exit");
}

static void tcg_set_pause(Object *obj, const char *value, Error **errp)
{
    TCGState *s = TCG_STATE(obj);

    if (strcmp(value, "hint") == 0) {
        s->pause_hint = true;
    } else if (strcmp(value, "exit") == 0) {
        s->pause_hint = false;
    } else {
        error_setg(errp, "Invalid 'x-pause' value: %s (exit, hint)", value);
    }
}

static char *tcg_get_flags(Object *obj, Error **errp)
{
    return g_strdup(tcg_flags_guess ? "guess" :
                    tcg_flags_dead ? "dead" : "off");
}

static void tcg_set_flags(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "guess")) {
        tcg_flags_guess = true;
        tcg_flags_dead = false;
    } else if (!strcmp(value, "dead")) {
        tcg_flags_guess = false;
        tcg_flags_dead = true;
    } else if (!strcmp(value, "off")) {
        tcg_flags_guess = false;
        tcg_flags_dead = false;
    } else {
        error_setg(errp, "Invalid 'x-flags' value: %s", value);
    }
}

static bool tcg_get_lazy_incdec(Object *obj, Error **errp)
{
    return tcg_lazy_incdec;
}

static void tcg_set_lazy_incdec(Object *obj, bool value, Error **errp)
{
    tcg_lazy_incdec = value;
}

static bool tcg_get_ccentry(Object *obj, Error **errp)
{
    return tcg_ccentry;
}

static void tcg_set_ccentry(Object *obj, bool value, Error **errp)
{
    tcg_ccentry = value;
}

static bool tcg_get_lazy_rot(Object *obj, Error **errp)
{
    return tcg_lazy_rot;
}

static void tcg_set_lazy_rot(Object *obj, bool value, Error **errp)
{
    tcg_lazy_rot = value;
}

static char *tcg_get_faultflags(Object *obj, Error **errp)
{
    bool loose = tcg_faultflags_auto ? tcg_smc_check : tcg_faultflags;

    return g_strdup(loose ? "loose" : "exact");
}

static void tcg_set_faultflags(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "exact")) {
        tcg_faultflags = false;
        tcg_faultflags_auto = false;
    } else if (!strcmp(value, "loose")) {
#ifdef CONFIG_USER_ONLY
        tcg_faultflags = true;
        tcg_faultflags_auto = false;
#else
        error_setg(errp, "x-faultflags=loose is only available in user mode");
#endif
    } else if (!strcmp(value, "auto")) {
        tcg_faultflags = false;
        tcg_faultflags_auto = true;
    } else {
        error_setg(errp, "x-faultflags must be exact, loose or auto");
    }
}

static bool tcg_get_region_entry(Object *obj, Error **errp)
{
    return tcg_region_entry;
}

static void tcg_set_region_entry(Object *obj, bool value, Error **errp)
{
    tcg_region_entry = value;
}

/* Units of up to this many blocks with x-superblock=units. */
#define TCG_UNIT_BLOCKS 3

/* Profile samples a loop needs with x-superblock=units. */
#define TCG_UNIT_SAMPLES 4

static char *tcg_get_superblock(Object *obj, Error **errp)
{
    if (tcg_units) {
        return g_strdup(tcg_superblock ? "units" : "units-only");
    }
    return g_strdup_printf("%u", tcg_superblock);
}

static void tcg_set_superblock(Object *obj, const char *value, Error **errp)
{
    uint64_t n;

    if (!strcmp(value, "units")) {
        tcg_superblock = TCG_UNIT_SAMPLES;
        tcg_units = TCG_UNIT_BLOCKS;
        return;
    }
    if (!strcmp(value, "units-only")) {
        tcg_superblock = 0;
        tcg_units = TCG_UNIT_BLOCKS;
        return;
    }
    if (qemu_strtou64(value, NULL, 0, &n) < 0 || n > UINT32_MAX) {
        error_setg(errp, "x-superblock: a number of samples, 'units' or "
                   "'units-only'");
        return;
    }
    tcg_superblock = n;
    tcg_units = 0;
}

static const char * const tcg_cr3_flush_names[] = {
    [TCG_CR3_FLUSH_ALL] = "all",
    [TCG_CR3_FLUSH_PAGING] = "paging",
    [TCG_CR3_FLUSH_NONGLOBAL] = "nonglobal",
};

static char *tcg_get_cr3_flush(Object *obj, Error **errp)
{
    return g_strdup(tcg_cr3_flush_names[tcg_cr3_flush]);
}

static void tcg_set_cr3_flush(Object *obj, const char *value, Error **errp)
{
    for (int i = 0; i < ARRAY_SIZE(tcg_cr3_flush_names); i++) {
        if (!strcmp(value, tcg_cr3_flush_names[i])) {
            tcg_cr3_flush = i;
            return;
        }
    }
    error_setg(errp, "Invalid 'x-cr3-flush' value: %s "
               "(all, paging, nonglobal)", value);
}

static bool tcg_get_pcid(Object *obj, Error **errp)
{
    return tcg_pcid;
}

static void tcg_set_pcid(Object *obj, bool value, Error **errp)
{
    tcg_pcid = value;
}

static bool tcg_get_lean(Object *obj, Error **errp)
{
    return tcg_lean;
}

static void tcg_set_lean(Object *obj, bool value, Error **errp)
{
    tcg_lean = value;
}

static bool tcg_get_alignfold(Object *obj, Error **errp)
{
    return tcg_alignfold;
}

static void tcg_set_alignfold(Object *obj, bool value, Error **errp)
{
    tcg_alignfold = value;
}

static bool tcg_get_repstr(Object *obj, Error **errp)
{
    return tcg_repstr;
}

static void tcg_set_repstr(Object *obj, bool value, Error **errp)
{
    tcg_repstr = value;
}

static bool tcg_get_hyperv(Object *obj, Error **errp)
{
    return TCG_STATE(obj)->hyperv;
}

static void tcg_set_hyperv(Object *obj, bool value, Error **errp)
{
    TCG_STATE(obj)->hyperv = value;
}

static bool tcg_get_hvtimers(Object *obj, Error **errp)
{
    return TCG_STATE(obj)->hvtimers;
}

static void tcg_set_hvtimers(Object *obj, bool value, Error **errp)
{
    TCG_STATE(obj)->hvtimers = value;
}

static bool tcg_get_tlbpin(Object *obj, Error **errp)
{
    return tcg_tlbpin;
}

static void tcg_set_tlbpin(Object *obj, bool value, Error **errp)
{
    if (value && !tcg_tlbpin_supported()) {
        error_setg(errp, "x-tlbpin: not supported by this TCG backend");
        return;
    }
    tcg_tlbpin = value;
}

static bool tcg_get_xtcg_stats(Object *obj, Error **errp)
{
    return xtcg_stats;
}

static void tcg_set_xtcg_stats(Object *obj, bool value, Error **errp)
{
    xtcg_stats_enable(value);
}

static char *tcg_get_smc(Object *obj, Error **errp)
{
    return g_strdup(!tcg_smc_check ? "protect" :
                    tcg_smc_call ? "check-call" : "check");
}

static void tcg_set_smc(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "protect")) {
        tcg_smc_check = false;
        tcg_smc_call = false;
    } else if (!strcmp(value, "check") || !strcmp(value, "check-call")) {
#ifdef CONFIG_USER_ONLY
        tcg_smc_check = true;
        tcg_smc_call = !strcmp(value, "check-call");
#else
        error_setg(errp, "x-smc=check is only available in user mode");
#endif
    } else {
        error_setg(errp, "x-smc must be protect, check or check-call");
    }
}

static bool tcg_icache_batch;

static char *tcg_get_icache(Object *obj, Error **errp)
{
    return g_strdup(tcg_icache_batch ? "batch" : "each");
}

static void tcg_set_icache(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "each")) {
        tcg_icache_batch = false;
    } else if (!strcmp(value, "batch")) {
        tcg_icache_batch = true;
    } else {
        error_setg(errp, "x-icache must be each or batch");
        return;
    }
#if defined(HOST_AARCH64) && defined(CONFIG_WIN32)
    qemu_icache_batch = tcg_icache_batch;
#endif
}

static char *tcg_get_smc_entry(Object *obj, Error **errp)
{
    return g_strdup(tcg_smc_lean ? "lean" : "call");
}

static void tcg_set_smc_entry(Object *obj, const char *value, Error **errp)
{
    if (!strcmp(value, "call")) {
        tcg_smc_lean = false;
    } else if (!strcmp(value, "lean")) {
#ifdef CONFIG_USER_ONLY
        tcg_smc_lean = true;
#else
        error_setg(errp, "x-smc-entry=lean is only available in user mode");
#endif
    } else {
        error_setg(errp, "x-smc-entry must be call or lean");
    }
}

static void tcg_get_smc_loop(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    uint32_t value = tcg_smc_loop;

    visit_type_uint32(v, name, &value, errp);
}

static void tcg_set_smc_loop(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    uint32_t value;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    if (value && (value < 2 || value > 65536 || !is_power_of_2(value))) {
        error_setg(errp, "x-smc-loop must be 0 or a power of two "
                   "from 2 to 65536");
        return;
    }
#ifndef CONFIG_USER_ONLY
    if (value) {
        error_setg(errp, "x-smc-loop is only available in user mode");
        return;
    }
#endif
    tcg_smc_loop = value;
}

static char *tcg_get_cache(Object *obj, Error **errp)
{
    switch (tcg_cache_mode) {
    case TCG_CACHE_ON:
        return g_strdup(tcg_cache_files ? "files" : "on");
    case TCG_CACHE_CAPTURE:
        return g_strdup("capture");
    case TCG_CACHE_STRESS:
        return g_strdup("stress");
    default:
        return g_strdup("off");
    }
}

static void tcg_set_cache(Object *obj, const char *value, Error **errp)
{
    bool files = !strcmp(value, "files");

    if (!strcmp(value, "off")) {
        tcg_cache_mode = TCG_CACHE_OFF;
        tcg_cache_files = false;
    } else if (files || !strcmp(value, "on")) {
        if (!tcg_can_cache()) {
            error_setg(errp, "x-cache=%s: only in user mode on an aarch64 "
                       "host", value);
            return;
        }
        tcg_cache_mode = TCG_CACHE_ON;
        tcg_cache_files = files;
    } else {
        error_setg(errp, "x-cache must be off, on or files");
    }
}

static char *tcg_get_zext32(Object *obj, Error **errp)
{
    switch (tcg_zext32) {
    case TCG_ZEXT32_ON:
        return g_strdup("on");
    case TCG_ZEXT32_CHECK:
        /*
         * The development switches change the code: say so (a
         * description, not a value the setter takes).
         */
        return g_strdup_printf("check%s%s", tcg_zext32_poison ? ",poison" : "",
                               tcg_zext32_nofix ? ",nofix" : "");
    default:
        return g_strdup("off");
    }
}

static void tcg_set_zext32(Object *obj, const char *value, Error **errp)
{
    TCGZext32Mode mode;

    if (!strcmp(value, "off")) {
        tcg_zext32 = TCG_ZEXT32_OFF;
        return;
    } else if (!strcmp(value, "on")) {
        mode = TCG_ZEXT32_ON;
    } else if (!strcmp(value, "check")) {
        mode = TCG_ZEXT32_CHECK;
    } else {
        error_setg(errp, "x-zext32 must be off, on or check");
        return;
    }
    if (!tcg_can_zext32()) {
        error_setg(errp, "x-zext32=%s: only in user mode on an aarch64 host",
                   value);
        return;
    }
    tcg_zext32 = mode;
#ifndef _WIN32
    if (mode == TCG_ZEXT32_CHECK) {
        /* XTCG_ZEXT32=poison, nofix, report: check's own tests. */
        const char *dev = getenv("XTCG_ZEXT32");
        g_auto(GStrv) words = g_strsplit(dev ? dev : "", ",", 0);

        tcg_zext32_poison = g_strv_contains((const char *const *)words,
                                            "poison");
        tcg_zext32_nofix = g_strv_contains((const char *const *)words,
                                           "nofix");
        tcg_zext32_report = g_strv_contains((const char *const *)words,
                                            "report");
    }
#endif
}

static void tcg_accel_class_init(ObjectClass *oc, const void *data)
{
    AccelClass *ac = ACCEL_CLASS(oc);
    ac->name = "tcg";
    ac->init_machine = tcg_init_machine;
    ac->cpu_common_realize = tcg_exec_realizefn;
    ac->cpu_common_unrealize = tcg_exec_unrealizefn;
    ac->get_stats = tcg_get_stats;
    ac->allowed = &tcg_allowed;

    object_class_property_add_str(oc, "thread",
                                  tcg_get_thread,
                                  tcg_set_thread);

    object_class_property_add(oc, "tb-size", "uint32", &uint32_type_info,
                              tcg_get_tb_size, tcg_set_tb_size,
                              NULL, NULL);
    object_class_property_set_description(oc, "tb-size",
        "TCG translation block cache size");

    object_class_property_add_bool(oc, "split-wx",
        tcg_get_splitwx, tcg_set_splitwx);
    object_class_property_set_description(oc, "split-wx",
        "Map jit pages into separate RW and RX regions");

    object_class_property_add_bool(oc, "one-insn-per-tb",
                                   tcg_get_one_insn_per_tb,
                                   tcg_set_one_insn_per_tb);
    object_class_property_set_description(oc, "one-insn-per-tb",
        "Only put one guest insn in each translation block");

    object_class_property_add_bool(oc, "x-i386-runtime",
                                   tcg_get_i386_runtime,
                                   tcg_set_i386_runtime);
    object_class_property_set_description(oc, "x-i386-runtime",
        "x86 system mode: leave CR0.MP/EM/TS and EFLAGS.IOPL out of the "
        "TB flags and check them at run time, so one translation serves "
        "every FPU and IOPL state");

    object_class_property_add_str(oc, "x-tso", tcg_get_tso, tcg_set_tso);
    object_class_property_set_description(oc, "x-tso",
        "Guest memory ordering: barrier (default), "
        "acqrel (load-acquire/store-release accesses), "
        "auto (acqrel where the host supports it, else barrier, and in "
        "user mode serial code again once a single thread is left), "
        "none (no barriers: unsafe, for measurement)");

    object_class_property_add_bool(oc, "x-atomic", tcg_get_atomic,
                                   tcg_set_atomic);
    object_class_property_set_description(oc, "x-atomic",
        "Guest atomic read-modify-write accesses as host atomic insns "
        "inline, with the helper only as the slow path");

    object_class_property_add_bool(oc, "x-tso-fault", tcg_get_tso_fault,
                                   tcg_set_tso_fault);
    object_class_property_set_description(oc, "x-tso-fault",
        "System mode, with x-tso=acqrel: an ordered access that crosses "
        "16 bytes is found by the host's alignment fault, not tested "
        "in line");

    object_class_property_add_str(oc, "x-tso-vec", tcg_get_tso_vec,
                                  tcg_set_tso_vec);
    object_class_property_set_description(oc, "x-tso-vec",
        "Guest accesses wider than 8 bytes the guest doesn't make atomic: "
        "strict (each ordered, default), group (with x-tso=acqrel, "
        "barriers only where a run of them begins and ends: not exact), "
        "none (as group, and accesses to and from vector and "
        "floating-point registers unordered and atomic only in parts: "
        "not exact), atomic (as none, except the vector moves of 16-byte "
        "atomic loads and stores)");

    object_class_property_add_bool(oc, "x-tso-stack",
                                   tcg_get_tso_stack, tcg_set_tso_stack);
    object_class_property_set_description(oc, "x-tso-stack",
        "qemu-user: guest accesses to the thread's own stack (x86: RSP-based, "
        "push/pop/call/ret) get no memory-order constraint");

    object_class_property_add_str(oc, "x-tso-chain",
                                  tcg_get_tso_chain, tcg_set_tso_chain);
    object_class_property_set_description(oc, "x-tso-chain",
        "with x-tso=acqrel, loads promoted for crossing 16 bytes are ordered "
        "by address dependencies, with one barrier per chain of them "
        "(off, on, auto: on where it pays, Apple's cores)");

    object_class_property_add_bool(oc, "x-simd", tcg_get_simd, tcg_set_simd);
    object_class_property_set_description(oc, "x-simd",
        "Keep guest vector code in host vector registers where the host "
        "backend can: vector loads and stores as host vector accesses, "
        "permutes and element inserts as host permutes and table lookups, "
        "integer vector operations as host vector operations");

    object_class_property_add_bool(oc, "x-gather", tcg_get_gather,
                                   tcg_set_gather);
    object_class_property_set_description(oc, "x-gather",
        "With x-simd, AVX2 gathers whose mask is all ones in a shorter "
        "form: each element's address in one operation the backend can "
        "fold into the load, the mask's state after each element as a "
        "constant");

    object_class_property_add_bool(oc, "x-crypto", tcg_get_crypto,
                                   tcg_set_crypto);
    object_class_property_set_description(oc, "x-crypto",
        "SHA-1, SHA-256, AES round, carry-less multiply and CRC-32C "
        "insns as host insns inline, where the host has them, instead "
        "of helper calls");

    object_class_property_add_bool(oc, "x-sha-chain", tcg_get_sha_chain,
                                   tcg_set_sha_chain);
    object_class_property_set_description(oc, "x-sha-chain",
        "with x-crypto, SHA-1 and SHA-256 insns pass their results to each "
        "other in the host's element order, off the rounds' dependency "
        "chain");

    object_class_property_add_bool(oc, "x-vexzero", tcg_get_vexzero,
                                   tcg_set_vexzero);
    object_class_property_set_description(oc, "x-vexzero",
        "Zero the upper halves of ymm registers written by VEX.128 insns "
        "once per block, instead of at each write");

    object_class_property_add_str(oc, "x-ssefp", tcg_get_ssefp, tcg_set_ssefp);
    object_class_property_set_description(oc, "x-ssefp",
        "SIMD floating point: soft (default, lane by lane), vec (compute "
        "whole vectors on the host FPU when that gives the same results "
        "and flags), native (run with the guest's FP mode in the host "
        "FPU; needs a host that can express it) or auto (native where "
        "possible, else vec on AArch64 hosts and soft elsewhere)");

    object_class_property_add_bool(oc, "x-regcache",
                                   tcg_get_regcache, tcg_set_regcache);
    object_class_property_set_description(oc, "x-regcache",
        "Keep guest registers in host registers: remove dead stores to CPU "
        "state, keep dirty and vector values in registers across guest "
        "memory accesses, and the x86 vector registers as TCG globals");

    object_class_property_add_bool(oc, "x-flagdesc",
                                   tcg_get_flagdesc, tcg_set_flagdesc);
    object_class_property_set_description(oc, "x-flagdesc",
        "In user mode, with x-regcache and x-pin: defer a scalar copy "
        "from a constant or a pinned register whose value only guest "
        "accesses' recovery reads before it is written again (mostly the "
        "flags' operands); the accesses' writeback records name the "
        "constant or register instead");

    object_class_property_add_bool(oc, "x-ijlean",
                                   tcg_get_ijlean, tcg_set_ijlean);
    object_class_property_set_description(oc, "x-ijlean",
        "In user mode, with the inline jump-cache probe and its TB state per "
        "salt: each entry holds its TB's host code, so an indirect jump's "
        "probe compares the key and branches without reading the TB");

    object_class_property_add_bool(oc, "x-pin", tcg_get_pin, tcg_set_pin);
    object_class_property_set_description(oc, "x-pin",
        "Keep the guest's most used registers in host registers across "
        "TBs (user mode where the host signal handler can store them; system "
        "mode where the backend has callee-saved registers for them)");

    object_class_property_add_bool(oc, "x-pinvec", tcg_get_pinvec,
                                   tcg_set_pinvec);
    object_class_property_set_description(oc, "x-pinvec",
        "With x-pin and x-regcache, keep the guest's vector registers in "
        "host registers across TBs too");

    object_class_property_add_bool(oc, "x-pincc", tcg_get_pincc,
                                   tcg_set_pincc);
    object_class_property_set_description(oc, "x-pincc",
        "With x-pin, keep the guest's condition-code operation in a host "
        "register across TBs too, where the host has one to spare");

    object_class_property_add_bool(oc, "x-pinpc", tcg_get_pinpc,
                                   tcg_set_pinpc);
    object_class_property_set_description(oc, "x-pinpc",
        "With x-pin, in system mode, keep the guest PC in a host register "
        "across TBs, ahead of the guest's general registers");
    object_class_property_add_bool(oc, "x-backedge", tcg_get_backedge,
                                   tcg_set_backedge);
    object_class_property_set_description(oc, "x-backedge",
        "With x-region's exit checks: a conditional jump back checks the "
        "exit request before it branches, and then branches back on its "
        "own condition rather than its inverse followed by a jump");
    object_class_property_add_bool(oc, "x-slotplace", tcg_get_slotplace,
                                   tcg_set_slotplace);
    object_class_property_set_description(oc, "x-slotplace",
        "With boundary globals: put them in their registers before a "
        "conditional branch whose label opens with a goto_tb slot, rather "
        "than at the label, so the branch can be linked straight to the "
        "slot's TB");
    object_class_property_add_bool(oc, "x-edgesys", tcg_get_edgesys,
                                   tcg_set_edgesys);
    object_class_property_set_description(oc, "x-edgesys",
        "With x-region, in system mode: check the exit request on the exits "
        "that may close a cycle instead of at every TB entry");

    object_class_property_add_bool(oc, "x-nzcv", tcg_get_nzcv,
                                   tcg_set_nzcv);
    object_class_property_set_description(oc, "x-nzcv",
        "Keep a flag result in the host's condition flags for the "
        "instructions in its block that read it (aarch64)");

    object_class_property_add_bool(oc, "x-ccregs", tcg_get_ccregs,
                                   tcg_set_ccregs);
    object_class_property_set_description(oc, "x-ccregs",
        "With x-pin and x-regcache, keep the guest's condition-code "
        "operands in host registers between TBs, where the host has "
        "registers for them");

    object_class_property_add_bool(oc, "x-ccopreg", tcg_get_ccopreg,
                                   tcg_set_ccopreg);
    object_class_property_set_description(oc, "x-ccopreg",
        "With x-ccregs, keep the guest's condition-code operation in a "
        "host register between TBs too, where x-pincc doesn't pin it and "
        "the host has a register for it");

    object_class_property_add_bool(oc, "x-region",
                                   tcg_get_region, tcg_set_region);
    object_class_property_set_description(oc, "x-region",
        "Let a translation block loop back to its own start instead of "
        "chaining to itself, keeping the loop's guest registers in host "
        "registers (not with plugins or icount)");

    object_class_property_add_bool(oc, "x-tblookup",
                                   tcg_get_tblookup, tcg_set_tblookup);
    object_class_property_set_description(oc, "x-tblookup",
        "Find the next TB from generated code: probe the jump cache at "
        "indirect jumps (in a short helper call at direct jumps to "
        "another page), and pack TB structs next to their code (x86 "
        "guests)");

    object_class_property_add_bool(oc, "x-ijguard", tcg_get_ijguard,
                                   tcg_set_ijguard);
    object_class_property_set_description(oc, "x-ijguard",
        "In user mode, leave a jump or call through a pointer at a "
        "constant address directly to the pointer's value at translation "
        "time when it still holds it, else through the usual lookup and "
        "translate the site again");

    object_class_property_add_bool(oc, "x-retalign", tcg_get_retalign,
                                   tcg_set_retalign);
    object_class_property_set_description(oc, "x-retalign",
        "With x-tblookup, in user mode: keep the return stack in step with "
        "the host's calls where guest code is entered from outside it");

    object_class_property_add_bool(oc, "x-ecinline", tcg_get_ecinline,
                                   tcg_set_ecinline);
    object_class_property_set_description(oc, "x-ecinline",
        "In the x64 Windows module: leave for native code from generated "
        "code with its frame kept, and resume that frame when the call "
        "returns before anything else enters the engine");

    object_class_property_add_bool(oc, "x-direct", tcg_get_direct,
                                   tcg_set_direct);
    object_class_property_set_description(oc, "x-direct",
        "In the x64 Windows module: run guest code with the direct "
        "translator where it can, TCG the rest");

    object_class_property_add_str(oc, "x-direct-exec", tcg_get_direct_exec,
                                  tcg_set_direct_exec);
    object_class_property_set_description(oc, "x-direct-exec",
        "With x-direct: where TCG's code reaches code the direct translator "
        "runs, run it from TCG's main loop (stay) or leave the loop for it "
        "(leave)");

    object_class_property_add_str(oc, "x-direct-cache",
                                  tcg_get_direct_cache,
                                  tcg_set_direct_cache);
    object_class_property_set_description(oc, "x-direct-cache",
        "With x-direct and x-cache=files: keep the direct translator's "
        "units in the translation cache's files, and install them from "
        "there: units of image code (on), or also of code outside any "
        "image, at the same address (copies)");

    object_class_property_add_bool(oc, "x-direct-prefault",
                                   tcg_get_direct_prefault,
                                   tcg_set_direct_prefault);
    object_class_property_set_description(oc, "x-direct-prefault",
        "With x-direct: a helper thread touches, ahead of use, the cached "
        "records of the images units are looked up in, the code buffer "
        "past what is used, and the hash tables of programs with many "
        "cached units");

    object_class_property_add_str(oc, "x-direct-resident",
                                  tcg_get_direct_resident,
                                  tcg_set_direct_resident);
    object_class_property_set_description(oc, "x-direct-resident",
        "With x-direct: a unit made TCG-resident is retired, every entry "
        "into it going to TCG (all), or keeps running for the units that "
        "call it, only TCG's entries going to TCG (entry)");

    object_class_property_add_bool(oc, "x-ecfast", tcg_get_ecfast,
                                   tcg_set_ecfast);
    object_class_property_set_description(oc, "x-ecfast",
        "In the x64 Windows module, with x-ecinline: a native call made "
        "with the default FP control keeps the flags lazy and the host FP "
        "state across the call, and its return takes the flags from the "
        "native code's");

    object_class_property_add_str(oc, "x-ncfpcr", tcg_get_ncfpcr,
                                  tcg_set_ncfpcr);
    object_class_property_set_description(oc, "x-ncfpcr",
        "In the x64 Windows module, with x-ssefp=native: the FP mode "
        "native code called from guest code runs in: qemu (QEMU's own), "
        "native (MXCSR's, as Windows maps it) or guest (the guest's own, "
        "with no switch at a call); under native and guest the mode and "
        "flags native code leaves come back into MXCSR");

    object_class_property_add_str(oc, "x-partrans", tcg_get_partrans,
                                  tcg_set_partrans);
    object_class_property_set_description(oc, "x-partrans",
        "In the Windows modules: translate in parallel, with off, on (a "
        "context per host CPU, up to 8) or 2 to 64 translation contexts");

    object_class_property_add_bool(oc, "x-sysret", tcg_get_sysret,
                                   tcg_set_sysret);
    object_class_property_set_description(oc, "x-sysret",
        "With x-tblookup, in system mode: near calls and returns through a "
        "return stack in host code, as in user mode");

    object_class_property_add_str(oc, "x-xpage", tcg_get_xpage,
                                  tcg_set_xpage);
    object_class_property_set_description(oc, "x-xpage",
        "With x-tblookup, probe the jump cache at direct jumps to another "
        "page in a short helper call ('call') or in a shared generated "
        "probe, the full lookup following on a miss ('stub')");

    object_class_property_add_str(oc, "x-tblayout",
                                  tcg_get_tblayout, tcg_set_tblayout);
    object_class_property_set_description(oc, "x-tblayout",
        "Where TB structs and the code of unlinked exits go: packed, with "
        "the code (default); split, out of the code stream, which leaves "
        "the code of TBs translated together side by side");

    object_class_property_add_bool(oc, "x-slowthunk", tcg_get_slowthunk,
                                   tcg_set_slowthunk);
    object_class_property_set_description(oc, "x-slowthunk",
        "x-tblayout=split: ordered accesses' slow paths call a shared thunk "
        "with a descriptor");

    object_class_property_add_bool(oc, "x-bti", tcg_get_bti, tcg_set_bti);
    object_class_property_set_description(oc, "x-bti",
        "Where the host has BTI, guard generated code with it (default); "
        "off: no landing pads and no guarded pages");

    object_class_property_add_bool(oc, "x-addr32",
                                   tcg_get_addr32, tcg_set_addr32);
    object_class_property_set_description(oc, "x-addr32",
        "Translate with 32-bit guest addresses where the target allows "
        "(x86 outside long mode): no zero-extension per access");

    object_class_property_add_bool(oc, "x-iofast",
                                   tcg_get_iofast, tcg_set_iofast);
    object_class_property_set_description(oc, "x-iofast",
        "System mode: end TBs after instructions known to do I/O and no "
        "can_do_io stores in TBs (not with icount), MMIO to lockless_io "
        "regions without the BQL, the x86 APIC's TPR and the RTC's update "
        "polls without the BQL, and no kvmvapic option ROM");

    object_class_property_add_bool(oc, "x-hosttime",
                                   tcg_get_hosttime, tcg_set_hosttime);
    object_class_property_set_description(oc, "x-hosttime",
        "QEMU's clock from CLOCK_MONOTONIC_RAW (unadjusted, and on macOS "
        "finer than 1 us), and the x86 TSC from the host's constant-rate "
        "counter, read inline, invariant, with IA32_TSC_ADJUST (not with "
        "icount)");

    object_class_property_add(oc, "x-tlb-grow", "uint32", &uint32_type_info,
                              tcg_get_tlb_grow, tcg_set_tlb_grow,
                              NULL, NULL);
    object_class_property_set_description(oc, "x-tlb-grow",
        "Grow a softmmu TLB between flushes once it has had this many "
        "times its size in fills within 100 ms while over 35% used, and "
        "size it for 15-35% use instead of 30-70% (0: QEMU's sizing, "
        "only at flushes, the default)");

    object_class_property_add_str(oc, "x-jitwx", tcg_get_jitwx, tcg_set_jitwx);
    object_class_property_set_description(oc, "x-jitwx",
        "macOS MAP_JIT write/execute toggles: always (default) or lazy "
        "(skip the calls that wouldn't change the thread's mode); "
        "no effect on other hosts");

    object_class_property_add_str(oc, "x-pause", tcg_get_pause, tcg_set_pause);
    object_class_property_set_description(oc, "x-pause",
        "x86 PAUSE: leave the execution loop (exit, QEMU's) or a host "
        "spin hint inline (hint; with a thread per vCPU)");

    object_class_property_add_str(oc, "x-flags", tcg_get_flags,
                                  tcg_set_flags);
    object_class_property_set_description(oc, "x-flags",
        "Guest condition codes at block entry: off (compute them with the "
        "front end's helper), guess (inline code for the state the "
        "block was translated in, tested at run time) or dead (user "
        "mode: not stored on jumps to blocks that write them first)");

    object_class_property_add_bool(oc, "x-lazyinc",
                                   tcg_get_lazy_incdec,
                                   tcg_set_lazy_incdec);
    object_class_property_set_description(oc, "x-lazyinc",
        "x86: INC and DEC after an unknown flags state keep that state "
        "for CF rather than computing it");

    object_class_property_add_bool(oc, "x-ccentry",
                                   tcg_get_ccentry, tcg_set_ccentry);
    object_class_property_set_description(oc, "x-ccentry",
        "x86 user mode: a direct jump with its flags state known at "
        "translation links to a TB translated for that state, and stores "
        "the state only when unlinked");

    object_class_property_add_bool(oc, "x-lazyrot",
                                   tcg_get_lazy_rot, tcg_set_lazy_rot);
    object_class_property_set_description(oc, "x-lazyrot",
        "x86: ROL and ROR by a nonzero count after a known flags state keep "
        "that state for SF, ZF, AF and PF rather than computing them");

    object_class_property_add_str(oc, "x-faultflags",
                                  tcg_get_faultflags, tcg_set_faultflags);
    object_class_property_set_description(oc, "x-faultflags",
        "User mode: exact (EFLAGS at a guest fault are exact), loose (a "
        "guest access doesn't keep the inputs of x86 flags that no later "
        "instruction reads: a fault may show them stale; needs "
        "x-smc=check) or auto (loose with x-smc=check, else exact)");

    object_class_property_add_str(oc, "x-superblock",
                                  tcg_get_superblock, tcg_set_superblock);
    object_class_property_set_description(oc, "x-superblock",
        "With x-region: after this many profile samples (one per ms) in a "
        "loop, translate the loop's blocks that have run as one translation "
        "block (0: never, the default); 'units': 4 samples, and in user "
        "mode every other translation block holds the blocks it reaches by "
        "direct jumps, up to 3; 'units-only': those units, and no sampled "
        "loops");

    object_class_property_add_bool(oc, "x-regionflags",
                                   tcg_get_region_entry,
                                   tcg_set_region_entry);
    object_class_property_set_description(oc, "x-regionflags",
        "In a multi-block region (x-superblock), translate a block that "
        "every jump in enters with the same guest condition-code state "
        "for that state");

    object_class_property_add_str(oc, "x-cr3-flush",
                                  tcg_get_cr3_flush, tcg_set_cr3_flush);
    object_class_property_set_description(oc, "x-cr3-flush",
        "x86: what a CR3 write flushes from the TLB: all (every mmu index), "
        "paging (not the physical-address ones, which don't depend on "
        "CR3), or nonglobal (as paging, but keep global pages, as a MOV "
        "to CR3 without PCIDs does)");

    object_class_property_add_bool(oc, "x-pcid", tcg_get_pcid, tcg_set_pcid);
    object_class_property_set_description(oc, "x-pcid",
        "x86: offer process-context identifiers (CPUID PCID and INVPCID)");

    object_class_property_add_bool(oc, "x-lean", tcg_get_lean, tcg_set_lean);
    object_class_property_set_description(oc, "x-lean",
        "Leaner code for common guest patterns where the host allows: "
        "guest accesses use the host's addressing modes (qemu-user), "
        "32-bit operations and shifted-operand adds");

    object_class_property_add_bool(oc, "x-alignfold", tcg_get_alignfold,
                                   tcg_set_alignfold);
    object_class_property_set_description(oc, "x-alignfold",
        "Drop guest alignment checks implied by an earlier check on the "
        "same address registers");

    object_class_property_add_bool(oc, "x-repstr", tcg_get_repstr,
                                   tcg_set_repstr);
    object_class_property_set_description(oc, "x-repstr",
        "x86 REP STOS and REP MOVS a page at a time with the host's widest "
        "stores, as with fast string operations (default off)");

    object_class_property_add_str(oc, "x-hostpoll",
                                  tcg_get_hostpoll, tcg_set_hostpoll);
    object_class_property_set_description(oc, "x-hostpoll",
        "how the main loop waits for its next timer on hosts without "
        "ppoll: poll (milliseconds, rounded up), kqueue (a nanosecond "
        "kqueue timer), spin (kqueue, waking early and polling until the "
        "deadline)");

    object_class_property_add(oc, "x-haltpoll", "uint32", &uint32_type_info,
                              tcg_get_haltpoll, tcg_set_haltpoll, NULL, NULL);
    object_class_property_set_description(oc, "x-haltpoll",
        "multi-threaded TCG: the longest a halted vCPU spins, watching for "
        "an interrupt, before it sleeps (microseconds; 0, the default, "
        "never spins); the spin adapts below it");

    object_class_property_add(oc, "x-apicpost", "OnOffAuto",
                              &OnOffAuto_type_info,
                              tcg_get_apicpost, tcg_set_apicpost, NULL, NULL);
    object_class_property_set_description(oc, "x-apicpost",
        "x86: fixed edge IPIs written to the ICR are posted to their "
        "targets without the BQL (off, on, auto: on with multi-threaded "
        "TCG, without icount or record/replay)");

    object_class_property_add(oc, "x-apictimer", "OnOffAuto",
                              &OnOffAuto_type_info,
                              tcg_get_apictimer, tcg_set_apictimer, NULL, NULL);
    object_class_property_set_description(oc, "x-apictimer",
        "x86: the local APIC timer fires on its vCPU, woken by a deadline "
        "thread, instead of on the main loop (off, on, auto: as x-apicpost)");

    object_class_property_add_bool(oc, "x-hyperv",
                                   tcg_get_hyperv, tcg_set_hyperv);
    object_class_property_set_description(oc, "x-hyperv",
        "x86 system mode: implement the Hyper-V interface for hv-relaxed, "
        "hv-vpindex, hv-time and hv-frequencies (otherwise ignored under "
        "TCG), and turn them on by default; needs x-hosttime");

    object_class_property_add_bool(oc, "x-hvtimers",
                                   tcg_get_hvtimers, tcg_set_hvtimers);
    object_class_property_set_description(oc, "x-hvtimers",
        "x86 system mode, with x-hyperv: also implement hv-synic, hv-stimer "
        "and hv-stimer-direct (the SynIC's message page and Hyper-V's "
        "synthetic timers), and turn them on by default");

    object_class_property_add_bool(oc, "x-tlbpin", tcg_get_tlbpin,
                                   tcg_set_tlbpin);
    object_class_property_set_description(oc, "x-tlbpin",
        "Keep the TLB mask and table of a block's main mmu index in host "
        "registers (system mode)");

    object_class_property_add_bool(oc, "x-stats",
                                   tcg_get_xtcg_stats,
                                   tcg_set_xtcg_stats);
    object_class_property_set_description(oc, "x-stats",
        "xtcg: count TCG events and print them to stderr at exit");

    object_class_property_add_str(oc, "x-smc", tcg_get_smc, tcg_set_smc);
    object_class_property_set_description(oc, "x-smc",
        "How self-modifying code is detected: protect (write-protect "
        "translated pages), check (a CRC of each TB's code at its entry, "
        "and TBs of code that may change end after each insn that may "
        "store; user mode only) or check-call (the same, the CRC always "
        "by a helper call)");

    object_class_property_add_str(oc, "x-icache", tcg_get_icache,
                                  tcg_set_icache);
    object_class_property_set_description(oc, "x-icache",
        "Where synchronizing the icache with new code takes a system call "
        "(Windows on aarch64 without CTR_EL0.IDC and DIC): each (a call "
        "for each range and each patched branch) or batch (a call for each "
        "translation, links synchronized with the next call); elsewhere "
        "no effect");

    object_class_property_add_str(oc, "x-smc-entry", tcg_get_smc_entry,
                                  tcg_set_smc_entry);
    object_class_property_set_description(oc, "x-smc-entry",
        "With x-smc=check, how a TB's emitted check is built: call (a "
        "mismatch calls a helper) or lean (a mismatch leaves through the "
        "TB-start exit; user mode only)");

    object_class_property_add(oc, "x-smc-loop", "uint32", &uint32_type_info,
                              tcg_get_smc_loop, tcg_set_smc_loop, NULL, NULL);
    object_class_property_set_description(oc, "x-smc-loop",
        "With x-smc=check, a TB that loops back to its start without "
        "storing checks its code at entry and on every Nth back edge "
        "(N a power of two up to 65536; user mode only); 0, on every "
        "iteration");

    object_class_property_add_str(oc, "x-cache", tcg_get_cache,
                                  tcg_set_cache);
    object_class_property_set_description(oc, "x-cache",
        "The translation cache (user mode, aarch64 hosts): off, on (each "
        "translation of image code kept in the process and installed again "
        "before translating the same code) or files (kept in and read from "
        "files too, which other processes share)");

    object_class_property_add_str(oc, "x-zext32", tcg_get_zext32,
                                  tcg_set_zext32);
    object_class_property_set_description(oc, "x-zext32",
        "User mode, aarch64 hosts, no guest base: a 32-bit guest address "
        "register is the host address, since 32-bit values are kept "
        "zero-extended: off, on or check (on, and trap before an access "
        "whose register isn't zero-extended)");
}

static const TypeInfo tcg_accel_type = {
    .name = TYPE_TCG_ACCEL,
    .parent = TYPE_ACCEL,
    .instance_init = tcg_accel_instance_init,
    .class_init = tcg_accel_class_init,
    .instance_size = sizeof(TCGState),
};
module_obj(TYPE_TCG_ACCEL);

static void register_accel_types(void)
{
    type_register_static(&tcg_accel_type);
}

type_init(register_accel_types);
