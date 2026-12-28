/*
 * xtajit: engine bring-up and what linux-user provides elsewhere.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/cutils.h"
#include "tcg/tcg-cache.h"
#include "qemu/module.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/accel.h"
#include "qapi/error.h"
#include "qom/object.h"
#include "hw/core/cpu.h"
#include "cpu.h"
#include "exec/page-vary.h"
#include "exec/cpu-common.h"
#include "user/guest-base.h"
#include "user/page-protection.h"
#include "accel/tcg/internal-common.h"
#include "tcg/startup.h"
#include "tcg/tcg.h"
#include "accel/accel-ops.h"
#include "accel/tcg/cpu-loop.h"
#include "exec/mmap-lock.h"
#include "exec/page-protection.h"
#include "exec/tb-flush.h"
#include "exec/translation-block.h"
#include "tcg/helper-tcg.h"
#include "qemu/thread.h"
#include "qemu/timer.h"
#include "user/cpu_loop.h"
#include "gdbstub/user.h"
#include "exec/gdbstub.h"
#include "disas/disas.h"
#include "host/cpuinfo.h"
#include "host/counter.h"
#include "xtajit.h"
#ifdef TARGET_X86_64
#include "arm64ec.h"
#endif

extern IMAGE_DOS_HEADER __ImageBase;

uintptr_t guest_base;
bool have_guest_base;
uintptr_t reserved_va;
uintptr_t guest_addr_max;

NTSTATUS NTAPI NtAllocateVirtualMemory(HANDLE, PVOID *, ULONG_PTR, PSIZE_T,
                                       ULONG, ULONG);
NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);
NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
NTSTATUS NTAPI NtPowerInformation(int, PVOID, ULONG, PVOID, ULONG);

/* PROCESSOR_POWER_INFORMATION, one for each CPU of the caller's group */
#define XT_PROCESSOR_INFORMATION 11
typedef struct {
    ULONG number, max_mhz, current_mhz, mhz_limit, max_idle, current_idle;
} XtProcessorPower;

/*
 * The mmap lock: recursive per thread, as in linux-user/mmap.c.  It
 * serializes translation and page flag changes.
 *
 * x-partrans: translations run in parallel.  Each holds the translation
 * lock shared (mmap_lock_translation), and every other mmap_lock holder
 * takes it exclusively first, so nothing that invalidates code or changes
 * page state runs while a translation is in flight.  A translation's own
 * mmap_lock calls take the mutex alone: that still serializes every write
 * to what the lock protects, and translations' writes only add (a page's
 * write protection, a TB's link).  Without x-partrans, a translation
 * holds the mmap lock itself.
 */
static QemuMutex mmap_mutex;
static __thread int mmap_lock_count;
static __thread bool mmap_outer_excl;   /* the outermost took trans_lock */

enum { TRANS_NONE, TRANS_MMAP, TRANS_SHARED };
static __thread uint8_t trans_hold;     /* mmap_lock_translation's */

/*
 * The translation lock, favouring writers: once one waits, new readers
 * wait for it.  trans_state counts readers in its low half, with a bit
 * for the writer holding it and a count of those waiting; the writer bits
 * change only under trans_mutex, which the slow paths wait under.  When a
 * writer leaves, the readers already waiting go before the next writer
 * (trans_admit, their tickets), so a stream of writers can't hold a
 * translation back for ever.
 */
#define TRANS_READERS   0xffffffffull
#define TRANS_WRITER    (1ull << 32)
#define TRANS_WAITER    (1ull << 33)

static uint64_t trans_state;
static QemuMutex trans_mutex;
static QemuCond trans_readers_cv, trans_writers_cv;
static unsigned trans_readers_waiting, trans_admit;  /* under trans_mutex */

static void trans_lock_shared(void)
{
    uint64_t s = qatomic_read(&trans_state);

    while (!(s & ~TRANS_READERS)) {
        uint64_t old = qatomic_cmpxchg(&trans_state, s, s + 1);

        if (old == s) {
            return;
        }
        s = old;
    }
    qemu_mutex_lock(&trans_mutex);
    trans_readers_waiting++;
    while ((qatomic_read(&trans_state) & TRANS_WRITER) ||
           ((qatomic_read(&trans_state) & ~TRANS_READERS) && !trans_admit)) {
        qemu_cond_wait(&trans_readers_cv, &trans_mutex);
    }
    trans_readers_waiting--;
    if (trans_admit) {
        trans_admit--;
    }
    qatomic_inc(&trans_state);
    qemu_mutex_unlock(&trans_mutex);
}

static void trans_unlock_shared(void)
{
    uint64_t s = qatomic_fetch_dec(&trans_state);

    if ((s & TRANS_READERS) == 1 && (s & ~TRANS_READERS)) {
        /* The last reader out, with a writer waiting. */
        qemu_mutex_lock(&trans_mutex);
        qemu_cond_broadcast(&trans_writers_cv);
        qemu_mutex_unlock(&trans_mutex);
    }
}

static void trans_lock_excl(void)
{
    qemu_mutex_lock(&trans_mutex);
    qatomic_add(&trans_state, TRANS_WAITER);
    while ((qatomic_read(&trans_state) & (TRANS_WRITER | TRANS_READERS)) ||
           trans_admit) {
        qemu_cond_wait(&trans_writers_cv, &trans_mutex);
    }
    qatomic_add(&trans_state, TRANS_WRITER - TRANS_WAITER);
    qemu_mutex_unlock(&trans_mutex);
}

static void trans_unlock_excl(void)
{
    qemu_mutex_lock(&trans_mutex);
    qatomic_sub(&trans_state, TRANS_WRITER);
    trans_admit = trans_readers_waiting;
    if (trans_admit) {
        qemu_cond_broadcast(&trans_readers_cv);
    }
    qemu_cond_broadcast(&trans_writers_cv);
    qemu_mutex_unlock(&trans_mutex);
}

void mmap_lock(void)
{
    if (mmap_lock_count++ == 0) {
        if (unlikely(xt_lock_check)) {
            xt_lock_checked(__builtin_return_address(0));
        }
        mmap_outer_excl = tcg_partrans && trans_hold != TRANS_SHARED;
        if (mmap_outer_excl) {
            trans_lock_excl();
        }
        qemu_mutex_lock(&mmap_mutex);
    }
}

void mmap_unlock(void)
{
    assert(mmap_lock_count > 0);
    if (--mmap_lock_count == 0) {
        qemu_mutex_unlock(&mmap_mutex);
        if (mmap_outer_excl) {
            mmap_outer_excl = false;
            trans_unlock_excl();
        }
    }
}

bool have_mmap_lock(void)
{
    return mmap_lock_count > 0;
}

void mmap_lock_translation(void)
{
    if (!tcg_partrans || mmap_lock_count) {
        mmap_lock();
        trans_hold = TRANS_MMAP;
        return;
    }
    assert(trans_hold == TRANS_NONE);
    trans_lock_shared();
    trans_hold = TRANS_SHARED;
}

void mmap_unlock_translation(void)
{
    if (trans_hold == TRANS_MMAP) {
        trans_hold = TRANS_NONE;
        mmap_unlock();
        return;
    }
    assert(trans_hold == TRANS_SHARED && !mmap_lock_count);
    trans_hold = TRANS_NONE;
    trans_unlock_shared();
}

bool have_mmap_lock_translation(void)
{
    return trans_hold != TRANS_NONE || mmap_lock_count;
}

/* After a longjmp: everything this thread held (cpu_exec_longjmp_cleanup). */
void mmap_lock_reset(void)
{
    while (mmap_lock_count) {
        mmap_unlock();
    }
    if (trans_hold == TRANS_SHARED) {
        trans_unlock_shared();
    }
    trans_hold = TRANS_NONE;
}

/* Zeroed memory below 4 GiB (guest-visible to the i386 engine). */
void *xt_alloc_low(size_t len)
{
    PVOID base = NULL;
    SIZE_T size = len;

    if (NtAllocateVirtualMemory(GetCurrentProcess(), &base, 0x7fffffff, &size,
                                MEM_RESERVE | MEM_COMMIT,
                                PAGE_READWRITE) < 0) {
        return NULL;
    }
    return base;
}

/* QEMU page flags for a Windows protection. */
static int prot_flags(ULONG prot)
{
    switch (prot & 0xff) {
    case PAGE_READONLY:
        return PAGE_READ;
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
        return PAGE_READ | PAGE_WRITE;
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:
        return PAGE_READ | PAGE_EXEC;
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return PAGE_READ | PAGE_WRITE | PAGE_EXEC;
    default:
        return 0;
    }
}

/*
 * In an x64 process, native (ARM64EC) code shares executable regions with
 * x64 code, page by page (the PEB's bitmap): its pages are not executable
 * to QEMU, so that a transfer to one leaves the engine
 * (cpu_loop_exit_sigsegv).
 */
static void set_region_flags(vaddr start, vaddr last, int flags)
{
#ifdef TARGET_X86_64
    if (flags & PAGE_EXEC) {
        vaddr p = start, run = start, wbase = start >> 18;
        uint64_t w = xt_ec_bitmap_word(start);
        bool ec = (w >> ((start >> 12) & 63)) & 1;

        for (;;) {
            bool end = p + TARGET_PAGE_SIZE - 1 >= last;
            vaddr q = p + TARGET_PAGE_SIZE;
            bool next_ec = false;

            if (!end) {
                if (q >> 18 != wbase) {
                    wbase = q >> 18;
                    w = xt_ec_bitmap_word(q);
                }
                next_ec = (w >> ((q >> 12) & 63)) & 1;
            }

            if (end || next_ec != ec) {
                page_set_flags(run, end ? last : p + TARGET_PAGE_SIZE - 1,
                               ec ? flags & ~PAGE_EXEC : flags,
                               PAGE_RWX | PAGE_WRITE_ORG | PAGE_FIXED_CODE);
                if (end) {
                    return;
                }
                run = p + TARGET_PAGE_SIZE;
                ec = next_ec;
            }
            p += TARGET_PAGE_SIZE;
        }
    }
#endif
    page_set_flags(start, last, flags,
                   PAGE_RWX | PAGE_WRITE_ORG | PAGE_FIXED_CODE);
}

/*
 * Whether the page whose flags are OLD is one QEMU write-protected for its
 * translations, or tracks (x-smc=track), and Windows, which shows it as
 * NOW, agrees: a protected page without write permission, a tracked one
 * with.
 */
static bool kept_by_qemu(int old, int now)
{
    const int prot = PAGE_VALID | PAGE_READ | PAGE_EXEC;

    if (!(old & PAGE_WRITE_ORG) || (old & PAGE_WRITE)) {
        return false;
    }
    if (tcg_smc_check) {
        return (now & PAGE_WRITE) && (now & prot) == (old & prot);
    }
    return (now & (prot | PAGE_WRITE | PAGE_WRITE_ORG)) == (old & prot);
}

/*
 * A refreshed region's flags, except on the pages QEMU write-protected for
 * its translations where Windows still shows the protection QEMU left
 * (their flags without write): those keep their flags, PAGE_WRITE_ORG
 * included, as the refreshed page itself does.  One allocation can hold
 * such pages next to pages the guest made read-only or executable, and
 * Windows reports them all as one region.
 */
static void refresh_region_flags(vaddr start, vaddr last, int flags)
{
    int now = flags & (PAGE_VALID | PAGE_RWX | PAGE_WRITE_ORG);
    vaddr from = start;

    while (from <= last) {
        XtUnprotect u = { from, last };
        vaddr p;
        int keep = now;

        if (!walk_memory_regions(&u, xt_find_protected)) {
            break;
        }
        p = u.found & TARGET_PAGE_MASK;
#ifdef TARGET_X86_64
        if (xt_is_ec_code(p)) {
            keep &= ~PAGE_EXEC;
        }
#endif
        if (kept_by_qemu(page_get_flags(p), keep)) {
            if (p > from) {
                set_region_flags(from, p - 1, flags);
            }
        } else {
            set_region_flags(from, p | ~TARGET_PAGE_MASK, flags);
        }
        from = p + TARGET_PAGE_SIZE;
    }
    if (from <= last) {
        set_region_flags(from, last, flags);
    }
}

bool xt_is_own_image(const void *alloc_base)
{
    return alloc_base == (const void *)&__ImageBase;
}

/*
 * Bring QEMU's page flags for ADDR's page up to date with Windows; true if
 * the access is allowed now, by the flags as they stand under the mmap
 * lock, and *CHANGED if this refresh changed them.  QEMU's flags are
 * filled lazily: a page gets them when a probe first misses
 * (cpu_loop_exit_sigsegv below), and a refused access refreshes them
 * before it faults, so mappings and protections made without a
 * notification (the loader's, natively; another thread's) are seen.  A
 * page QEMU write-protects for its translations keeps PAGE_WRITE_ORG.
 */
bool xt_mem_refresh(vaddr addr, MMUAccessType access, bool *changed_out)
{
    MEMORY_BASIC_INFORMATION mbi;
    vaddr start, last;
    int flags, old, want, page, fixed = 0;
    bool changed = false, allowed;

    want = access == MMU_INST_FETCH ? PAGE_EXEC
         : access == MMU_DATA_STORE ? PAGE_WRITE_ORG : PAGE_READ;
    *changed_out = false;
    if (addr > guest_addr_max) {
        return false;
    }
    /*
     * Query under the lock that QEMU's own protection changes hold, so
     * that a protection QEMU makes between the query and the flags'
     * update can't be overwritten by what Windows showed before it.
     */
    mmap_lock();
    if (NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)addr,
                             0, &mbi, sizeof(mbi), NULL) < 0) {
        mmap_unlock();
        return false;
    }
    start = (uintptr_t)mbi.BaseAddress;
    last = MIN(start + mbi.RegionSize - 1, (vaddr)guest_addr_max);
    flags = 0;
    /*
     * In a WOW64 process Windows maps this module below 4 GiB, whatever
     * its preferred base: its pages are not the guest's.
     */
    if (mbi.AllocationBase == (void *)&__ImageBase) {
        mbi.State = MEM_RESERVE;
    }
    if (mbi.State == MEM_COMMIT) {
        flags = PAGE_VALID | prot_flags(mbi.Protect);
        if (flags & PAGE_WRITE) {
            flags |= PAGE_WRITE_ORG;
        } else if (mbi.Type == MEM_IMAGE) {
            /* An image's code changes only through a protection change. */
            fixed = PAGE_FIXED_CODE;
        }
    }

    old = page_get_flags(addr) &
          (PAGE_VALID | PAGE_RWX | PAGE_WRITE_ORG | PAGE_FIXED_CODE);
    page = flags;
#ifdef TARGET_X86_64
    if (xt_is_ec_code(addr)) {
        page &= ~PAGE_EXEC;
    }
#endif
    if (kept_by_qemu(old, page)) {
        /* Write-protected by tb_lock_page0, not by the guest; or tracked. */
        flags = old;
    } else if ((page | fixed) != old) {
        changed = true;
        if (xt_self) {
            xt_event(xt_self, XT_EV_REFRESH, old << 16 | page | fixed, addr);
        }
        if (flags) {
            refresh_region_flags(start, last, flags | fixed);
        } else {
            page_set_flags(start, last, 0, PAGE_VALID);
        }
    }
    allowed = page_get_flags(addr) & want;
    mmap_unlock();

    *changed_out = changed;
    return allowed;
}

/* The flags are filled lazily (xt_mem_refresh). */
bool page_refresh_flags(vaddr address, MMUAccessType access)
{
    bool changed;

    return xt_mem_refresh(address, access, &changed);
}

/*
 * A write Windows refused, on a page QEMU's flags show writable: true if
 * Windows refuses it still, so the flags are stale (a change made without
 * a notification, such as another process's), and refreshes them.  False
 * if Windows allows the write now (another thread lifted QEMU's write
 * protection in between), or if the flags don't show the page writable
 * (QEMU's write protection, page_unprotect's to lift).  QEMU clears
 * PAGE_WRITE under the mmap lock before it write-protects a page, so the
 * flags and Windows' protection are compared under it.
 */
bool xt_mem_stale_write(vaddr addr)
{
    MEMORY_BASIC_INFORMATION mbi;
    bool stale = false, changed;

    mmap_lock();
    if (page_get_flags(addr) & PAGE_WRITE) {
        stale = NtQueryVirtualMemory(GetCurrentProcess(),
                                     (void *)(uintptr_t)addr, 0, &mbi,
                                     sizeof(mbi), NULL) < 0 ||
                mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) ||
                !(prot_flags(mbi.Protect) & PAGE_WRITE);
        if (stale) {
            xt_mem_refresh(addr, MMU_DATA_STORE, &changed);
        }
    }
    mmap_unlock();
    return stale;
}

/*
 * A guest fault: #PF (x86_cpu_record_sigsegv), the access refused by
 * QEMU's page flags or faulting natively.  Before it is raised the page's
 * flags are refreshed from Windows (xt_mem_refresh), and it is retried if
 * they allow it:
 * - refused by the flags: whenever they allow it now.  They may never
 *   have been filled, or another thread may have been changing them as
 *   this one looked (a lookup can miss a node being updated);
 * - native: only if the refresh changed them, so a fault Windows keeps
 *   raising isn't retried for ever.  Windows removes a guard page's
 *   protection as it raises the fault, and an in-page error isn't a
 *   protection: those always reach the guest.
 */
void cpu_loop_exit_sigsegv(CPUState *cs, vaddr addr,
                           MMUAccessType access_type, bool maperr,
                           uintptr_t ra)
{
    XtThread *t = xt_self;
    bool native = t && t->gfault.code;
    bool changed;

    /*
     * A fault while translating abandons the translation, first: what
     * follows may take the mmap lock to change page state, which no
     * translation may be holding up.
     */
    tb_gen_abort();
#ifdef TARGET_X86_64
    /* A transfer to native code: fetching the first byte of a native page. */
    if (access_type == MMU_INST_FETCH && t && addr == t->env->eip &&
        xt_is_ec_code(addr)) {
        t->native_target = addr;
        cs->exception_index = XT_EXCP_NATIVE;
        cpu_loop_exit(cs);
    }
#endif
    if (xt_mem_refresh(addr, access_type, &changed) &&
        (changed || !native) &&
        !(t && (t->gfault.code == STATUS_GUARD_PAGE_VIOLATION ||
                t->gfault.code == STATUS_IN_PAGE_ERROR))) {
        if (t) {
            xt_event(t, XT_EV_RETRY, addr, access_type);
            t->gfault.code = 0;
        }
        cpu_loop_exit_restore(cs, ra);
    }
    if (t && !t->gfault.code) {
        t->gfault.code = STATUS_ACCESS_VIOLATION;
    }
    cs->cc->tcg_ops->record_sigsegv(cs, addr, access_type, maperr, ra);
    g_assert_not_reached();
}

void cpu_loop_exit_sigbus(CPUState *cs, vaddr addr,
                          MMUAccessType access_type, uintptr_t ra)
{
    cs->cc->tcg_ops->record_sigbus(cs, addr, access_type, ra);
    g_assert_not_reached();
}

uint64_t cpu_get_tsc(CPUX86State *env)
{
    return cpu_get_host_ticks();
}

bool qemu_cpu_is_self(CPUState *cs)
{
    return current_cpu == cs;
}

/* The user-mode gdbstub needs POSIX sockets and signals: none. */
void gdb_init_cpu(CPUState *cs)
{
}

bool gdb_may_set_breakpoints(void)
{
    return false;
}

#ifdef TARGET_X86_64
/* x86_cpu_gdb_init's APX registers: nothing to register them with. */
void gdb_register_coprocessor(CPUState *cpu, gdb_get_reg_cb get_reg,
                              gdb_set_reg_cb set_reg,
                              const GDBFeature *feature)
{
}

const GDBFeature *gdb_find_static_feature(const char *xmlname)
{
    return NULL;
}
#endif

/*
 * The descriptor tables, below 4 GiB, shared by every CPU.  The GDT has
 * the selectors 32-bit code sees on Windows on Arm, x86 Windows' own: flat
 * 32-bit code (0x1b) and data (0x23), and the TEB segment (0x3b, based per
 * thread when loaded); and, for contexts made on x64 hosts, data 0x2b and
 * the TEB at 0x53.  The IDT is read by
 * do_interrupt_user for a gate's DPL: exceptions at DPL 0, and at DPL 3
 * the vectors 32-bit Windows code may raise with int: 3, 4, 0x29 (fast
 * fail), 0x2c (assertion), 0x2d (debug service), 0x2e (the system-call
 * stub) and 0x81 (the host counter).
 */
#define GDT_ENTRIES 16
/* x64 Windows' task register, which STR gives any program */
#define KERNEL_TR 0x40
static uint64_t *gdt;
static uint32_t *idt;

static uint64_t make_desc(uint32_t base, uint32_t limit, uint32_t flags)
{
    uint32_t e1 = (limit & 0xffff) | ((base & 0xffff) << 16);
    uint32_t e2 = ((base >> 16) & 0xff) | (base & 0xff000000) |
                  (limit & 0xf0000) | flags;

    return e1 | ((uint64_t)e2 << 32);
}

#ifndef TARGET_X86_64
static const uint32_t code32_flags =
    DESC_G_MASK | DESC_B_MASK | DESC_P_MASK | DESC_S_MASK |
    (3 << DESC_DPL_SHIFT) | (0xb << DESC_TYPE_SHIFT);
#endif
static const uint32_t data32_flags =
    DESC_G_MASK | DESC_B_MASK | DESC_P_MASK | DESC_S_MASK |
    (3 << DESC_DPL_SHIFT) | (0x3 << DESC_TYPE_SHIFT);

#ifdef TARGET_X86_64
/*
 * x64 Windows' selectors: 64-bit code 0x33, data 0x2b (GS based at the
 * TEB per thread), FS 0x53.  In long mode the IDT's gates are 16 bytes,
 * and the vectors x64 code may raise with int are 3, 0x29, 0x2c, 0x2d,
 * 0x2e and 0x81 (the host counter, which kernel32's x64 code reads).
 */
static const uint32_t code64_flags =
    DESC_G_MASK | DESC_L_MASK | DESC_P_MASK | DESC_S_MASK |
    (3 << DESC_DPL_SHIFT) | (0xb << DESC_TYPE_SHIFT);

static void setup_tables(void)
{
    gdt = xt_alloc_low(4096);
    gdt[0x2b >> 3] = make_desc(0, 0xfffff, data32_flags);
    gdt[0x33 >> 3] = make_desc(0, 0xfffff, code64_flags);
    gdt[0x53 >> 3] = make_desc(0, 0xfff, data32_flags & ~DESC_G_MASK);

    idt = xt_alloc_low(256 * 16);
    for (int n = 0; n < 256; n++) {
        int dpl = n == 3 || n == 0x29 || n == 0x2c || n == 0x2d ||
                  n == 0x2e || n == 0x81 ? 3 : 0;

        if (n >= 20 && !dpl) {
            continue;
        }
        idt[n * 4] = 0;
        idt[n * 4 + 1] = 0x8e00 | (dpl << 13);
    }
}

/* Long mode at CPL 3, as linux-user's target_cpu_copy_regs sets it up. */
static void setup_mode(CPUX86State *env)
{
    env->cr[0] = CR0_PG_MASK | CR0_WP_MASK | CR0_PE_MASK | CR0_ET_MASK |
                 CR0_NE_MASK;
    env->hflags |= HF_PE_MASK | HF_CPL_MASK;
    cpu_x86_update_cr4(env, env->cr[4] | CR4_OSFXSR_MASK |
                       CR4_OSXMMEXCPT_MASK | CR4_PAE_MASK);
    env->efer |= MSR_EFER_LMA | MSR_EFER_LME | MSR_EFER_NXE;
    env->hflags |= HF_LMA_MASK;
    env->eflags |= IF_MASK;
    env->gdt.base = (uintptr_t)gdt;
    env->gdt.limit = GDT_ENTRIES * 8 - 1;
    env->idt.base = (uintptr_t)idt;
    env->idt.limit = 256 * 16 - 1;
    env->tr.selector = KERNEL_TR;
}
#else
static void setup_tables(void)
{
    gdt = xt_alloc_low(4096);
    gdt[0x1b >> 3] = make_desc(0, 0xfffff, code32_flags);
    gdt[0x23 >> 3] = make_desc(0, 0xfffff, data32_flags);
    gdt[0x2b >> 3] = make_desc(0, 0xfffff, data32_flags);
    gdt[0x3b >> 3] = make_desc(0, 0xfff, data32_flags & ~DESC_G_MASK);
    gdt[0x53 >> 3] = make_desc(0, 0xfff, data32_flags & ~DESC_G_MASK);

    idt = xt_alloc_low(256 * 8);
    for (int n = 0; n < 256; n++) {
        int dpl = n == 3 || n == 4 || n == 0x29 || n == 0x2c || n == 0x2d ||
                  n == 0x2e || n == 0x81 ? 3 : 0;

        if (n >= 20 && !dpl) {
            continue;
        }
        idt[n * 2] = 0;
        idt[n * 2 + 1] = 0x8000 | (dpl << 13);
    }
}

/*
 * Protected mode at CPL 3 with WOW64's segments, as linux-user's
 * init_main_thread sets up the mode; the selectors are loaded from the
 * contexts (xt_import).
 */
static void setup_mode(CPUX86State *env)
{
    env->cr[0] = CR0_PG_MASK | CR0_WP_MASK | CR0_PE_MASK | CR0_ET_MASK |
                 CR0_NE_MASK;
    env->hflags |= HF_PE_MASK | HF_CPL_MASK;
    cpu_x86_update_cr4(env, env->cr[4] | CR4_OSFXSR_MASK |
                       CR4_OSXMMEXCPT_MASK);
    env->eflags |= IF_MASK;
    env->gdt.base = (uintptr_t)gdt;
    env->gdt.limit = GDT_ENTRIES * 8 - 1;
    env->idt.base = (uintptr_t)idt;
    /* SIDT gives the 64-bit kernel's; the entries past ours aren't read. */
    env->idt.limit = 256 * 16 - 1;
    env->tr.selector = KERNEL_TR;
}
#endif

static QemuMutex cpu_create_mutex;
/* The bring-up's CPU, for the first thread. */
static CPUState *xt_spare_cpu;

/*
 * The guest's CPU: QEMU's qemu32 or qemu64 with the features Windows on
 * Arm's own x86 emulator offers, all of which TCG implements.  WOW64's
 * has no XSAVE or AVX: its context has no place for the YMM state.  The
 * x64 module's AVX2 model adds what Windows' emulator offers x64 code.
 * With FSGSBASE the FS base is the program's own and GS stays the TEB.
 * RDRAND and RDSEED are in every model, in software (runtime/random.c).
 *
 * Its max model is QEMU's, without what Windows' x64 contexts can't
 * carry or the module can't give:
 *   - APX, MPX and PKU: their XSAVE state would be live and lost at every
 *     context Windows saves, edits or restores (without APX alone, max
 *     picks MPX);
 *   - MONITOR and MWAIT: kernel instructions in practice;
 *   - ERMS and the fast short string features (FSRM, FZRM, FSRS, FSRC):
 *     REP MOVS and STOS take a helper call and more per instruction, so
 *     code these lead to string instructions is slower than the vector
 *     loops it would otherwise use;
 *   - LA57 and what only AMD's CPUs have, 3DNow! and SSE4a among it.
 *
 * What programs are told of the CPU beside its features is an Intel CPU's,
 * with the max model and in WOW64.  Programs choose code by the vendor,
 * family and model as well as by the features, and take a vendor's CPU
 * without what its family has for a broken or a virtual one.  The vendor:
 * compilers and JITs use narrower vectors or older code for some of AMD's
 * families.  The model, Haswell's: the first Intel one with AVX2, FMA and
 * BMI2, and so in every table that names models, where a later one may
 * lead to the oldest code there is (GMP's) or to workarounds for its
 * E-cores (Java's).  Newer models' routines also use ADCX and ADOX, two
 * carry chains at once, which cost more than ADC's one here: the host has
 * a single carry flag.  The caches in leaf 4, Alder Lake's P-cores', are
 * nearer to the hosts' than Haswell's.  The speed is ours, and so is the
 * name.
 */
#define XT_CPU_IDENTITY                                                 \
    "vendor=GenuineIntel,family=6,model=60,stepping=3,"                 \
    "level=0x20,xlevel=0x80000008,x-force-cpuid-0x1f=on"
#ifdef TARGET_X86_64
#define XT_CPU_X64                                                      \
    "qemu64,ssse3=on,sse4.1=on,sse4.2=on,popcnt=on,aes=on,pclmulqdq=on," \
    "cx16=on,rdtscp=on,lahf-lm=on,3dnowprefetch=on,nx=on,rdrand=on," \
    "rdseed=on,fsgsbase=on"
const char *xt_cpu_model = XT_CPU_X64;
static const char xt_cpu_model_avx2[] =
    XT_CPU_X64 ",xsave=on,avx=on,avx2=on,fma=on,f16c=on,bmi1=on,bmi2=on,"
    "movbe=on,abm=on";
static const char xt_cpu_model_max[] =
    "max," XT_CPU_IDENTITY ",adx=off,apxf=off,mpx=off,pku=off,"
    "monitor=off,erms=off,fsrm=off,fzrm=off,fsrs=off,fsrc=off,la57=off,"
    "mmxext=off,3dnow=off,3dnowext=off,fxsr-opt=off,svm=off,cr8legacy=off,"
    "sse4a=off,osvw=off,cmp-legacy=off,xsaveerptr=off,wbnoinvd=off,"
    "ibpb=off,ibrs=off,amd-stibp=off,stibp-always-on=off,amd-ssbd=off,"
    "amd-psfd=off";
#else
const char *xt_cpu_model =
    "qemu32," XT_CPU_IDENTITY ",clflush=on,mtrr=on,mca=on,pse36=on,"
    "ssse3=on,sse4.1=on,sse4.2=on,popcnt=on,aes=on,pclmulqdq=on,"
    "cx16=on,rdtscp=on,lahf-lm=on,3dnowprefetch=on,nx=on,rdrand=on,"
    "rdseed=on,fdp-excptn-only=on,zero-fcs-fds=on";
#endif
static const char *cpu_type;

/*
 * One package of as many single-threaded cores as Windows has CPUs, which
 * CPUID.1:EDX.HTT and the topology leaves then tell of.
 */
static unsigned host_cpus(void)
{
    static unsigned n;
    XtBasicInfo sbi;

    if (!n) {
        n = NtQuerySystemInformation(SystemBasicInformation, &sbi,
                                     sizeof(sbi), NULL) < 0 ||
            sbi.NumberOfProcessors < 1 ? 1 : sbi.NumberOfProcessors;
    }
    return n;
}

static uint64_t counter_freq(void)
{
    uint64_t freq;

    asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    return freq;
}

/*
 * The TSC at the speed Windows gives for the CPU, as on an x86 CPU and
 * under Windows' own emulator: programs take one for the other when they
 * turn ticks into time.  The host's counter times the largest whole number
 * that stays within the fastest CPU's speed; at 1 GHz, as elsewhere in
 * QEMU, where Windows doesn't say or the counter is as fast.  Before
 * anything is translated.
 */
static void tsc_rate_init(void)
{
    unsigned n = host_cpus();
    g_autofree XtProcessorPower *p = g_new0(XtProcessorPower, n);
    uint64_t mhz = 0, mult;

    if (NtPowerInformation(XT_PROCESSOR_INFORMATION, NULL, 0, p,
                           n * sizeof(*p)) < 0) {
        return;
    }
    for (unsigned i = 0; i < n; i++) {
        mhz = MAX(mhz, p[i].max_mhz);
    }
    mult = mhz * 1000000 / counter_freq();
    if (mult > 1 && mult <= UINT32_MAX) {
        host_counter_mult = mult;
        host_counter_shift = 0;
    }
}

uint32_t cpu_tsc_ratio(uint32_t *crystal)
{
    if (host_counter_shift) {
        *crystal = NANOSECONDS_PER_SECOND;
        return 1;
    }
    *crystal = counter_freq();
    return host_counter_mult;
}

uint32_t cpu_get_processor_number(void)
{
    PROCESSOR_NUMBER n;

    RtlGetCurrentProcessorNumberEx(&n);
    return n.Group * 64 + n.Number;
}

/* The caches of XT_CPU_IDENTITY's CPU. */
static const CPUCaches identity_caches = {
    .l1d_cache = &(CPUCacheInfo) {
        .type = DATA_CACHE,
        .level = 1,
        .size = 48 * KiB,
        .line_size = 64,
        .associativity = 12,
        .partitions = 1,
        .sets = 64,
        .self_init = true,
        .share_level = CPU_TOPOLOGY_LEVEL_CORE,
    },
    .l1i_cache = &(CPUCacheInfo) {
        .type = INSTRUCTION_CACHE,
        .level = 1,
        .size = 32 * KiB,
        .line_size = 64,
        .associativity = 8,
        .partitions = 1,
        .sets = 64,
        .self_init = true,
        .share_level = CPU_TOPOLOGY_LEVEL_CORE,
    },
    .l2_cache = &(CPUCacheInfo) {
        .type = UNIFIED_CACHE,
        .level = 2,
        .size = 1280 * KiB,
        .line_size = 64,
        .associativity = 10,
        .partitions = 1,
        .sets = 2048,
        .self_init = true,
        .share_level = CPU_TOPOLOGY_LEVEL_CORE,
    },
    .l3_cache = &(CPUCacheInfo) {
        .type = UNIFIED_CACHE,
        .level = 3,
        .size = 18 * MiB,
        .line_size = 64,
        .associativity = 9,
        .partitions = 1,
        .sets = 32768,
        .self_init = true,
        .complex_indexing = true,
        .share_level = CPU_TOPOLOGY_LEVEL_SOCKET,
    },
};

/* XT_CPU_IDENTITY's caches, and a name with the speed, as Intel's have. */
static void set_identity(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);
    uint32_t crystal, ratio = cpu_tsc_ratio(&crystal);
    unsigned ghz100 = ((uint64_t)crystal * ratio + 5000000) / 10000000;
    char name[49];

    env->cache_info = identity_caches;
    env->enable_legacy_cpuid2_cache = false;
    env->enable_legacy_vendor_cache = false;
    snprintf(name, sizeof(name), "XTCG Virtual CPU @ %u.%02uGHz",
             ghz100 / 100, ghz100 % 100);
    object_property_set_str(OBJECT(cs), "model-id", name, &error_abort);
}

/* A CPU for the calling thread, in parallel mode from the start. */
CPUState *xt_cpu_new(void)
{
    CPUState *cs;

    qemu_mutex_lock(&cpu_create_mutex);
    cs = CPU(object_new(cpu_type));
    cpu_env(cs)->topo_info.cores_per_module = host_cpus();
    qdev_realize(DEVICE(cs), NULL, &error_fatal);
    if (IS_INTEL_CPU(cpu_env(cs))) {
        set_identity(cs);
    }
    /* Resettable keeps the phase of a reset in progress in a global. */
    cpu_reset(cs);
    qemu_mutex_unlock(&cpu_create_mutex);
    setup_mode(cpu_env(cs));
    /*
     * Windows starts threads with the x87 rounding to 53 bits, where reset
     * and FNINIT leave 64.  An ARM64EC thread begins in native code, so no
     * context brings the guest's control word.
     */
    cpu_set_fpuc(cpu_env(cs), 0x27f);
    cs->tcg_cflags |= CF_PARALLEL;
    return cs;
}

/*
 * A CPU leaves the CPU list and is freed.  QOM isn't thread-safe: this and
 * creation both change the CPUs' container, so they're serialized, as
 * linux-user's clone_lock does.  The caller has an RCU reader.
 *
 * The CPU is freed at once, by the thread freeing it, into the heap it
 * came from, rather than after an RCU grace period as linux-user's exit
 * does: freed later from another thread, its memory would wait in a heap
 * that thread no longer owns.  So no walk of the list may hold only the
 * RCU read lock.  Those that can run here hold qemu_cpu_list_lock (the
 * removal's own lock) or the mmap lock: the kicks of an invalidated
 * looping TB and of retired units, and the jump-cache walk, all made
 * under the mmap lock, which the removal takes as well.
 */
static void xt_cpu_free(CPUState *cs)
{
    qemu_mutex_lock(&cpu_create_mutex);
    mmap_lock();
    object_unparent(OBJECT(cs));
    mmap_unlock();
    object_unref(OBJECT(cs));
    qemu_mutex_unlock(&cpu_create_mutex);
}

/*
 * CPUs of ended threads, for the next threads: building a CPU object and
 * freeing it takes several times as long as Windows takes for all the rest
 * of a thread, and both are serialized.  Each thread's CPU has an image of
 * itself, taken before the thread runs anything: all of it after the QOM
 * header, so that whatever a CPU holds is as it was, but for what its
 * pointers lead to.  Of that only the jump cache changes, and lists that
 * must be empty for a CPU to be kept (cpu_keepable).
 *
 * A kept CPU isn't in the CPU list, so nothing kicks it or clears its jump
 * cache, which the next thread does before it joins the list.
 */
#define KEPT_CPUS_MAX 64
#define CPU_IMAGE_OFF sizeof(DeviceState)
#define CPU_IMAGE_LEN (sizeof(X86CPU) - CPU_IMAGE_OFF)

static struct {
    CPUState *cs;
    void *image;
} kept_cpus[KEPT_CPUS_MAX];
static int nkept_cpus;

static bool cpu_keepable(CPUState *cs)
{
    return !cs->running && !cs->exclusive_context_count &&
           QSIMPLEQ_EMPTY(&cs->work_list) && QTAILQ_EMPTY(&cs->breakpoints) &&
           QTAILQ_EMPTY(&cs->watchpoints);
}

/* A CPU for the calling thread: a kept one, the bring-up's, or a new one. */
CPUState *xt_cpu_get(void **image)
{
    CPUState *cs = NULL;

    qemu_mutex_lock(&cpu_create_mutex);
    if (nkept_cpus) {
        nkept_cpus--;
        cs = kept_cpus[nkept_cpus].cs;
        *image = kept_cpus[nkept_cpus].image;
    }
    qemu_mutex_unlock(&cpu_create_mutex);
    if (cs) {
        memcpy((char *)cs + CPU_IMAGE_OFF, *image, CPU_IMAGE_LEN);
        /* The image was in the list, under an index since given back. */
        memset(&cs->node, 0, sizeof(cs->node));
        cs->cpu_index = UNASSIGNED_CPU_INDEX;
        tcg_clear_jmp_cache(cs);
        cpu_list_add(cs);
        return cs;
    }
    if (xt_spare_cpu) {
        cs = qatomic_xchg(&xt_spare_cpu, NULL);
    }
    if (!cs) {
        cs = xt_cpu_new();
    }
    *image = g_memdup2((char *)cs + CPU_IMAGE_OFF, CPU_IMAGE_LEN);
    return cs;
}

/*
 * The CPU's thread is done with it.  @keep: it ended by itself, so the CPU
 * may serve another; else (terminated anywhere) it is freed.  The caller
 * has an RCU reader (xt_cpu_free).
 */
void xt_cpu_put(CPUState *cs, void *image, bool keep)
{
    if (keep && cpu_keepable(cs)) {
        /* As in xt_cpu_free: no walk of the list is under way. */
        mmap_lock();
        cpu_list_remove(cs);
        mmap_unlock();
        qemu_mutex_lock(&cpu_create_mutex);
        if (nkept_cpus < KEPT_CPUS_MAX) {
            kept_cpus[nkept_cpus].cs = cs;
            kept_cpus[nkept_cpus].image = image;
            nkept_cpus++;
            cs = NULL;
        }
        qemu_mutex_unlock(&cpu_create_mutex);
        if (!cs) {
            return;
        }
    }
    xt_cpu_free(cs);
    g_free(image);
}

/* Drop translations of [start, start + len), as for a host write. */
void xt_invalidate(vaddr start, vaddr len)
{
    vaddr last;

    if (!len || start > guest_addr_max) {
        return;
    }
    last = MIN(start + len - 1, (vaddr)guest_addr_max);
    mmap_lock();
    if (unlikely(xt_module_trap == XT_TRAP_LOCKED)) {
        xt_module_trap_now();
    }
    tb_invalidate_phys_range(NULL, start, last);
    mmap_unlock();
}

static int applied, rejected;
/* The first setting refused, and why. */
static char *first_rejected;
/* The translation cache (testing): cachedump, cacheselftest. */
bool cache_dump, cache_selftest;
/*
 * crossinline: keep ordered accesses' inline crossing test (measuring);
 * crossprobefault: the probe meets a fault (testing xt_cross_probe).
 */
static bool cross_inline, cross_probe_fault;
static char cross_desc[160];

static void reject(const char *setting, Error *err)
{
    rejected++;
    if (!first_rejected) {
        first_rejected = err ? g_strdup_printf("%s: %s", setting,
                                               error_get_pretty(err))
                             : g_strdup(setting);
    }
    error_free(err);
}

/*
 * Apply SETTINGS (comma-separated).  With DEFAULTS they are the module's
 * own: one the property refuses, such as a feature this CPU lacks, stays
 * at QEMU's value, with a line in the log.  One asked for is refused.
 */
static void set_settings(Object *accel, const char *settings, bool defaults)
{
    char **kv = g_strsplit(settings, ",", 0);

    for (int i = 0; kv[i]; i++) {
        char *eq = strchr(kv[i], '=');
        g_autofree char *name = NULL;

        if (!eq) {
            /* nochain: no direct jumps between TBs, as -d nochain. */
            if (!strcmp(kv[i], "nochain")) {
                qemu_loglevel |= CPU_LOG_TB_NOCHAIN;
                applied++;
            } else if (!strcmp(kv[i], "crossinline")) {
                cross_inline = true;
                applied++;
            } else if (!strcmp(kv[i], "crossprobefault")) {
                cross_probe_fault = true;
                applied++;
            } else if (!strcmp(kv[i], "traplocked") ||
                       !strcmp(kv[i], "trapengine")) {
                /* Testing a fault of the module's own (xt_fault_fatal). */
                xt_module_trap = kv[i][4] == 'l' ? XT_TRAP_LOCKED
                                                 : XT_TRAP_ENGINE;
                applied++;
            } else if (!strcmp(kv[i], "crossinject")) {
                /* Testing the crossing fault's path (xt_cross_inject). */
                xt_cross_inject = true;
                applied++;
            } else if (!strcmp(kv[i], "cachecapture")) {
                /* Translation artifacts (tcg-cache.h), development. */
                tcg_cache_mode = TCG_CACHE_CAPTURE;
                applied++;
            } else if (!strcmp(kv[i], "cachestress")) {
                tcg_cache_mode = TCG_CACHE_STRESS;
                applied++;
            } else if (!strcmp(kv[i], "cacheskew")) {
                tcg_cache_skew = 37;
                applied++;
            } else if (!strcmp(kv[i], "cachedebug")) {
                tcg_cache_debug = true;
                applied++;
            } else if (!strcmp(kv[i], "cachestats")) {
                tcg_cache_stats_at_exit = true;
                tcg_cache_timing = true;
                applied++;
            } else if (!strcmp(kv[i], "cachesmc")) {
                /* TBs that check their own code are kept too. */
                tcg_cache_smc = true;
                applied++;
            } else if (!strcmp(kv[i], "cachenowrite")) {
                /* Files read, never written (development). */
                tcg_cache_no_write = true;
                applied++;
            } else if (!strcmp(kv[i], "cachefresh")) {
                /* A new directory for each process (development). */
                xt_cache_fresh = true;
                applied++;
            } else if (!strcmp(kv[i], "cache") ||
                       !strcmp(kv[i], "cachefiles")) {
                /* x-cache=on and x-cache=files. */
                Error *err = NULL;

                if (object_property_parse(accel, "x-cache",
                                          kv[i][5] ? "files" : "on", &err)) {
                    applied++;
                } else {
                    reject(kv[i], err);
                }
            } else if (!strcmp(kv[i], "cachetrace")) {
                tcg_cache_trace = true;
                applied++;
            } else if (!strcmp(kv[i], "cachedump")) {
                cache_dump = true;
                applied++;
            } else if (!strcmp(kv[i], "cacheinjpromote")) {
                tcg_cache_inj_promote = true;
                applied++;
            } else if (!strcmp(kv[i], "cacheselftest")) {
                cache_selftest = true;
                applied++;
#ifdef TARGET_X86_64
            } else if (!strcmp(kv[i], "rcustress")) {
                /* Testing: grace periods back to back (arm64ec.c). */
                xt_rcu_stress = true;
                applied++;
            } else if (!strcmp(kv[i], "exitstrict")) {
                /* A failure of the process's end is fatal (arm64ec.c). */
                xt_exit_strict = true;
                applied++;
            } else if (!strcmp(kv[i], "termnoanswer")) {
                /* Testing: ec_term_answer skipped (arm64ec.c). */
                xt_term_noanswer = true;
                applied++;
            } else if (!strcmp(kv[i], "lockcheck")) {
                /* Where the mmap lock is taken (xt_lock_checked). */
                xt_lock_check = true;
                applied++;
            } else if (!strcmp(kv[i], "gatecheck")) {
                /* Testing: the gates' counts (arm64ec-gate.c). */
                xt_gate_check = true;
                applied++;
            } else if (!strcmp(kv[i], "suspnative")) {
                /* Testing: stops asked for at native code (xtajit.h). */
                xt_susp_native = true;
                applied++;
            } else if (!strcmp(kv[i], "exitreport")) {
                /* The process's end's outcome, at the last call. */
                xt_exit_report = true;
                applied++;
#endif
            } else if (!strcmp(kv[i], "diag")) {
                /* Transition diagnostics (xt_diag). */
                xt_diag = true;
                applied++;
            } else if (!strcmp(kv[i], "zext32poison")) {
                /* x-zext32=check's tests (tcg_zext32_poison). */
                tcg_zext32_poison = true;
                applied++;
            } else if (!strcmp(kv[i], "zext32nofix")) {
                tcg_zext32_nofix = true;
                applied++;
            } else if (!strcmp(kv[i], "zext32report")) {
                tcg_zext32_report = true;
                applied++;
            } else {
                reject(kv[i], NULL);
            }
            continue;
        }
        /* The translation cache's settings with a value (testing). */
#ifdef TARGET_X86_64
        if (!strncmp(kv[i], "termhold=", 9)) {
            /* Testing: a thread's own end held (arm64ec.c). */
            xt_term_hold_us = atoi(eq + 1);
            applied++;
            continue;
        }
        if (!strncmp(kv[i], "rcuinj=", 7)) {
            /* Testing: registration interrupted (arm64ec.c). */
            xt_rcu_inj_step = atoi(eq + 1);
            applied++;
            continue;
        }
        if (!strncmp(kv[i], "heapcycle=", 10)) {
            /* Testing: a lock held across heap allocations (arm64ec.c). */
            if (!strcmp(eq + 1, "env")) {
                xt_heap_cycle = XT_HEAP_CYCLE_ENV;
                applied++;
            } else if (!strcmp(eq + 1, "lock")) {
                xt_heap_cycle = XT_HEAP_CYCLE_LOCK;
                applied++;
            } else {
                reject(kv[i], NULL);
            }
            continue;
        }
#endif
        if (!strncmp(kv[i], "cacheflush=", 11)) {
            tcg_cache_flush_every = atoi(eq + 1);
            applied++;
            continue;
        }
        if (!strncmp(kv[i], "cachemax=", 9)) {
            tcg_cache_max = (size_t)atoi(eq + 1) << 20;
            applied++;
            continue;
        }
        if (!strncmp(kv[i], "cacheinj=", 9)) {
            xt_cache_inj = !strcmp(eq + 1, "noaccess") ? XT_CACHE_INJ_NOACCESS
                         : !strcmp(eq + 1, "guard") ? XT_CACHE_INJ_GUARD
                         : !strcmp(eq + 1, "byte") ? XT_CACHE_INJ_BYTE
                         : XT_CACHE_INJ_NONE;
            if (xt_cache_inj) {
                applied++;
            } else {
                reject(kv[i], NULL);
            }
            continue;
        }
        /* QEMU's own accelerator properties go as they are, the rest as x-. */
        name = g_strndup(kv[i], eq - kv[i]);
        if (strcmp(name, "one-insn-per-tb") && strcmp(name, "tb-size") &&
            strcmp(name, "split-wx")) {
            g_free(name);
            name = g_strdup_printf("x-%.*s", (int)(eq - kv[i]), kv[i]);
        }
        if (!object_property_find(accel, name)) {
            reject(kv[i], NULL);
        } else {
            Error *err = NULL;

            if (object_property_parse(accel, name, eq + 1, &err)) {
                applied++;
            } else if (defaults) {
                g_autofree char *line =
                    g_strdup_printf("default left out: %s: %s\n", kv[i],
                                    error_get_pretty(err));

                xt_log_text(line);
                error_free(err);
            } else {
                reject(kv[i], err);
            }
        }
    }
    g_strfreev(kv);
}

/* With XTAJIT_LOG, the host's features and every setting as resolved. */
static void log_settings(Object *accel)
{
    g_autofree char *head = g_strdup_printf("cpuinfo 0x%x\n", cpuinfo);
    ObjectPropertyIterator iter;
    ObjectProperty *prop;

    if (!xt_log_handle()) {
        return;
    }
    xt_log_text(head);
    object_property_iter_init(&iter, accel);
    while ((prop = object_property_iter_next(&iter))) {
        if (prop->get) {
            g_autofree char *v = object_property_print(accel, prop->name,
                                                       true, NULL);
            g_autofree char *line = g_strdup_printf("setting %s=%s\n",
                                                    prop->name, v ? v : "?");

            xt_log_text(line);
        }
    }
    /* What the settings give here (xt_fault_context_partial). */
    g_free(head);
    head = g_strdup_printf("effective pin-user=%d lazysync-user=%d "
                           "fault-context-partial=%d\n", tcg_pin_user,
                           tcg_lazysync_user, xt_fault_context_partial);
    xt_log_text(head);
    g_free(head);
    head = g_strdup_printf("tso-cross probe: %s; inline test %s%s\n",
                           cross_desc, tcg_tso_cross_faults ? "off" : "on",
                           cross_inline ? " (crossinline)" : "");
    xt_log_text(head);
}

/*
 * The translation cache's immediate end (tcg_cache_terminate), from the
 * fault handler too: no logging, no exit handlers.
 */
#ifndef STATUS_DATA_ERROR
#define STATUS_DATA_ERROR ((NTSTATUS)0xC000003EL)
#endif

static void G_NORETURN cache_terminate(void)
{
    NtTerminateProcess(GetCurrentProcess(), STATUS_DATA_ERROR);
    for (;;) {
        __builtin_trap();
    }
}

bool xt_fault_context_partial;
bool xt_native_harness;
bool xt_diag;
bool xt_rcu_stress;
bool xt_exit_strict, xt_exit_report, xt_lock_check, xt_gate_check;
bool xt_susp_native;
int xt_rcu_inj_step;
int xt_heap_cycle;
int xt_term_hold_us;
bool xt_term_noanswer;

/*
 * A setting asked for that the module doesn't know or can't do: the
 * process doesn't start, rather than run with other settings than were
 * asked for.
 */
static void G_NORETURN refuse_settings(const char *why)
{
    g_autofree char *line = g_strdup_printf("settings refused: %s\n", why);

    xt_log_text(line);
    fputs(line, stderr);
    NtTerminateProcess(GetCurrentProcess(), STATUS_INVALID_PARAMETER);
    for (;;) {
        __builtin_trap();
    }
}

/*
 * The process-wide bring-up, as linux-user's main() without a loader:
 * QOM, the TCG accelerator with DEFAULTS, the module's own, and then
 * SETTINGS, which override them (both comma-separated accelerator
 * properties, x- ones without the prefix), page size, the descriptor
 * tables, a first CPU and the prologue.
 */
int xt_engine_init(const char *defaults, const char *settings,
                   int *n_applied, int *n_rejected)
{
    const char *hide = getenv("XTAJIT_HIDE_CPUINFO");
    unsigned hidden;
    AccelState *accel;
    AccelClass *ac;
    CPUState *first;
    char reason[96];

    qemu_mutex_init(&mmap_mutex);
    qemu_mutex_init(&trans_mutex);
    qemu_cond_init(&trans_readers_cv);
    qemu_cond_init(&trans_writers_cv);
    qemu_mutex_init(&cpu_create_mutex);
#ifdef TARGET_X86_64
    /* x64 user mode: the lower half of a 48-bit address space. */
    guest_addr_max = (1ull << 47) - 1;
#else
    guest_addr_max = UINT32_MAX;
#endif

    /* Testing: host features (CPUINFO_*, a mask) taken for missing. */
    if (hide && !qemu_strtoui(hide, NULL, 0, &hidden)) {
        cpuinfo &= ~hidden;
    }
    module_call_init(MODULE_INIT_TRACE);
    qemu_init_cpu_list();
    /* A thread's record binds current_cpu (xt_thread_new). */
    tcg_cpu_bound = true;
    module_call_init(MODULE_INIT_QOM);

    accel = current_accel();
    ac = ACCEL_GET_CLASS(accel);
    accel_init_interfaces(ac);
    set_settings(OBJECT(accel), defaults, true);
    set_settings(OBJECT(accel), settings, false);
    if (rejected) {
        refuse_settings(first_rejected);
    }
    /*
     * Guest registers in host registers across TBs, and globals synced
     * lazily: the engine's fault path stores them from the fault's native
     * context (fault.c), as linux-user's signal handler does from its
     * frame.  Not where those contexts lack registers
     * (xt_fault_context_partial).  The modules load no plugins.
     */
    if (!xt_fault_context_partial) {
        tcg_lazysync_user = tcg_lazysync;
    }
    /*
     * The x64 module's native harness resumes generated code and helpers
     * through the x64 view of their context (xt_ec_veh), which has no
     * register for the return stack's top, and its faults don't reach
     * ResetToConsistentState: no return stack, whatever the settings say.
     * Before the first CPU, whose prologue would take the register.
     */
    if (xt_native_harness) {
        tcg_retstack = false;
    }
    /*
     * Ordered accesses (x-tso=acqrel) that cross 16 bytes: where this host
     * performs them, generated code doesn't test for a crossing, and the
     * fault path still promotes one that faults (xt_fault_redirect), as
     * linux-user's SIGBUS handler does.  Where the probe saw a fault, or
     * couldn't run, the inline test stays.
     */
    tcg_tso_cross_faults = xt_cross_probe(cross_probe_fault, cross_desc,
                                          sizeof(cross_desc)) == 0 &&
                           !cross_inline;
    if (ac->init_machine(accel, NULL) < 0) {
        refuse_settings("the accelerator's initialization failed");
    }
    /* x-regcache's pinning is fixed by the accelerator's initialization. */
    if (!xt_fault_context_partial) {
        tcg_pin_user = tcg_pin;
    }
    /* Their changes to guest pages and their counts assume one translator. */
    if (tcg_partrans && (xt_cache_inj || tcg_cache_test_dup)) {
        refuse_settings("partrans: not with cacheinj or the duplicate test");
    }
    log_settings(OBJECT(accel));
    if (tcg_cache_mode) {
        xt_cache_init();
    }
    if (n_applied) {
        *n_applied = applied;
        *n_rejected = rejected;
    }

#ifdef TARGET_X86_64
    switch (xt_cpu_x64_model()) {
    case XT_CPU_SSE:
        xt_log_text("cpu-model sse\n");
        break;
    case XT_CPU_AVX2:
        xt_cpu_model = xt_cpu_model_avx2;
        xt_log_text("cpu-model avx2\n");
        break;
    case XT_CPU_MAX:
        xt_cpu_model = xt_cpu_model_max;
        xt_log_text("cpu-model max\n");
        break;
    }
#endif
    tsc_rate_init();
    if (!xt_random_init()) {
        xt_log_text("random: no key from Windows, RDRAND will fail\n");
    }
    cpu_type = parse_cpu_option(xt_cpu_model);

    set_preferred_target_page_bits(ctz32(qemu_real_host_page_size()));
    finalize_target_page_bits();
    setup_tables();

    /* The prologue needs a CPU; it becomes the first thread's. */
    first = xt_cpu_new();
    if (!xt_cpu_check(first, reason, sizeof(reason))) {
        g_autofree char *line = g_strdup_printf("cpu-model refused: %s\n",
                                                reason);

        xt_log_text(line);
        NtTerminateProcess(GetCurrentProcess(), STATUS_NOT_SUPPORTED);
    }
    tcg_prologue_init();
    /* Before anything is translated or validated, in every cache mode. */
    tcg_cache_wb_init();
    tcg_cache_terminate = cache_terminate;
    xt_spare_cpu = first;
    xt_cache_files_init(first);
    return 0;
}
