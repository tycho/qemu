/*
 * xtajit: per-thread state, the ownership transitions, the event ring and
 * the context conversion.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/rcu.h"
#include "qom/object.h"
#include "qemu/atomic.h"
#include "hw/core/cpu.h"
#include "cpu.h"
#include "tcg/tcg.h"
#include "tcg/startup.h"
#include "tcg/helper-tcg.h"
#include "exec/mmap-lock.h"
#include "accel/tcg/cpu-loop.h"
#include "accel/tcg/helper-retaddr.h"
#include "xtajit.h"

NTSTATUS NTAPI NtSetInformationObject(HANDLE, int, PVOID, ULONG);
NTSTATUS NTAPI NtCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                            PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG,
                            ULONG, ULONG, PVOID, ULONG);
NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                           PVOID, ULONG, PLARGE_INTEGER, PULONG);
NTSTATUS NTAPI RtlQueryEnvironmentVariable(PVOID, PCWSTR, SIZE_T, PWSTR,
                                           SIZE_T, PSIZE_T);
NTSTATUS NTAPI NtDelayExecution(BOOLEAN, PLARGE_INTEGER);
NTSTATUS NTAPI NtYieldExecution(void);
ULONG NTAPI NtGetTickCount(void);
NTSTATUS NTAPI NtOpenThread(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                            PCLIENT_ID);
NTSTATUS NTAPI NtCompareObjects(HANDLE, HANDLE);
NTSTATUS NTAPI NtFreeVirtualMemory(HANDLE, PVOID *, PSIZE_T, ULONG);
NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);

__thread XtThread *xt_self;
uint32_t xt_inject_point;

/* A handle's attribute, and the class to change it with. */
#ifndef OBJ_PROTECT_CLOSE
#define OBJ_PROTECT_CLOSE 1
#endif
#define OBJECT_HANDLE_FLAGS 4     /* ObjectHandleFlagInformation */

/* The TEB's ThreadLocalStoragePointer. */
#define TEB_TLS_POINTER 0x58

#ifndef TARGET_X86_64
extern char _tls_start, _tls_end;
extern uint64_t _tls_index;
#endif

/*
 * Memory above 4 GiB, outside the guest's address space, whatever the
 * process: Windows takes a missing upper bound in a WOW64 process to be
 * the 32-bit space's, so both bounds are given.
 */
void *xt_alloc_high(size_t len)
{
    XtBasicInfo sbi;
    MEM_ADDRESS_REQUIREMENTS req = { 0 };
    MEM_EXTENDED_PARAMETER ext = { 0 };
    PVOID base = NULL;
    SIZE_T size = len;

    if (NtQuerySystemInformation(SystemBasicInformation, &sbi, sizeof(sbi),
                                 NULL) < 0) {
        return NULL;
    }
    req.LowestStartingAddress = (void *)0x100000000ull;
    req.HighestEndingAddress = (void *)sbi.MaximumUserModeAddress;
    ext.Type = MemExtendedParameterAddressRequirements;
    ext.Pointer = &req;
    if (NtAllocateVirtualMemoryEx(GetCurrentProcess(), &base, &size,
                                  MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE,
                                  &ext, 1) < 0) {
        return NULL;
    }
    return base;
}

#ifdef TARGET_X86_64
/*
 * The x64 module's thread-local variables are emulated, in storage of its
 * own (runtime/emutls.c): usable on any thread, at any time.
 */
bool xt_tls_ready(void)
{
    return true;
}

void xt_tls_attach(void)
{
    xt_emutls_init();
}

/* A thread's storage goes with xt_emutls_reap, record or not. */
static void *tls_alloc_of(void *teb)
{
    return NULL;
}
#else
/*
 * Whether this thread can use the module's thread-local variables: in a
 * WOW64 process the native loader sets up no PE TLS for the CPU module, so
 * xt_tls_attach does, on every thread that enters the engine.
 */
bool xt_tls_ready(void)
{
    void **tlsp = *(void ***)((char *)NtCurrentTeb() + TEB_TLS_POINTER);

    return tlsp && tlsp[_tls_index];
}

/*
 * The thread's TLS block, from the module's template, in a
 * ThreadLocalStoragePointer array of its own if the thread has none (a
 * WOW64 thread's native TEB, a thread started without loader
 * initialization).  Where the loader did it (a native process), nothing.
 */
/* This thread's TLS allocation, where xt_tls_attach made it. */
static __thread void *tls_mine;

void xt_tls_attach(void)
{
    void ***slot = (void ***)((char *)NtCurrentTeb() + TEB_TLS_POINTER);
    size_t len = &_tls_end - &_tls_start;
    size_t arr = (_tls_index + 1) * sizeof(void *);
    char *p;

    if (*slot && (*slot)[_tls_index]) {
        return;
    }
    p = xt_alloc_high(QEMU_ALIGN_UP(arr, 64) + len);
    if (!p) {
        return;
    }
    memcpy(p + QEMU_ALIGN_UP(arr, 64), &_tls_start, len);
    if (*slot) {
        (*slot)[_tls_index] = p + QEMU_ALIGN_UP(arr, 64);
    } else {
        ((void **)p)[_tls_index] = p + QEMU_ALIGN_UP(arr, 64);
        *slot = (void **)p;
    }
    tls_mine = p;
}

/* The TLS allocation xt_tls_attach made for the thread of TEB, if any. */
static void *tls_alloc_of(void *teb)
{
    void **tlsp = *(void ***)((char *)teb + TEB_TLS_POINTER);
    void **own = *(void ***)((char *)NtCurrentTeb() + TEB_TLS_POINTER);
    ptrdiff_t off = (char *)&tls_mine - (char *)own[_tls_index];

    if (!tlsp || !tlsp[_tls_index]) {
        return NULL;
    }
    return *(void **)((char *)tlsp[_tls_index] + off);
}

#endif

static uint64_t read_cntvct(void)
{
    uint64_t v;

    asm volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

/*
 * The per-thread event ring: written only by its thread, from any context
 * including the exception handler (no locks, no allocation, no
 * formatting); formatted only at safe points (xt_dump).  Threads' events are
 * put in order by the counter all cores share, so that recording one
 * writes nothing that another thread's does.
 */
void xt_event(XtThread *t, XtEv kind, uint64_t a, uint64_t b)
{
    XtEvent *e = &t->ring[t->ring_pos++ & (t->ring_size - 1)];

    e->seq = e->cnt = read_cntvct();
    e->kind = kind;
    e->state = t->state;
    e->active = t->active;
    e->activation = t->activation;
    e->a = a;
    e->b = b;
    t->counts[kind]++;
}

/* Events of threads without a record (suspenders), lock-free. */
static XtEvent gring[XT_RING];
static unsigned gring_pos;

void xt_gevent(XtEv kind, uint64_t a, uint64_t b)
{
    XtEvent *e = &gring[qatomic_fetch_inc(&gring_pos) % XT_RING];

    e->seq = e->cnt = read_cntvct();
    e->kind = kind;
    e->state = 0;
    e->active = 0;
    e->activation = GetCurrentThreadId();
    e->a = a;
    e->b = b;
}

/*
 * The placement invariant: the module, its runtime, the code buffer and
 * its threads' memory live above 4 GiB, outside the guest's address space.
 * A violation is counted and logged, not fatal.
 */
uint32_t xt_low_placements;

void xt_placement(const char *what, const void *p)
{
    if ((uintptr_t)p <= UINT32_MAX) {
        qatomic_inc(&xt_low_placements);
    }
    xt_gevent(XT_EV_PLACE, (uintptr_t)what, (uintptr_t)p);
}

/* XtThread's round trip fields, within the CPU state's QOM header */
QEMU_BUILD_BUG_ON(offsetof(XtThread, ec_doorbell) + sizeof(ULONG *) >
                  sizeof(DeviceState));

/*
 * A handle of the module's own to the thread H names, with H's access,
 * protected from being closed: Windows itself may close a number twice.  A
 * thread terminated just as it lets a cooperative suspension through has
 * closed the event it signalled, and the suspender (wow64.dll's
 * Wow64SuspendLocalThread) closes it again; by then the number may be that
 * of a handle made since.  NULL if there is none to be had.
 */
HANDLE xt_handle_dup(HANDLE h)
{
    HANDLE own = NULL;

    if (NtDuplicateObject(GetCurrentProcess(), h, GetCurrentProcess(), &own,
                          0, OBJ_PROTECT_CLOSE, DUPLICATE_SAME_ACCESS) < 0) {
        return NULL;
    }
    return own;
}

void xt_handle_close(HANDLE h)
{
    /* OBJECT_HANDLE_FLAG_INFORMATION: inherit, protect from close */
    BOOLEAN flags[2] = { false, false };

    NtSetInformationObject(h, OBJECT_HANDLE_FLAGS, flags, sizeof(flags));
    NtClose(h);
}

XtThread *xt_thread_new(bool wow64)
{
    /* The record and its events in one block. */
    unsigned events = xt_log_file ? XT_RING : XT_RING_SHORT;
    XtThread *t = g_malloc0(ROUND_UP(sizeof(XtThread), 16) +
                            events * sizeof(XtEvent));

    t->ring = (void *)((char *)t + ROUND_UP(sizeof(XtThread), 16));
    t->ring_size = events;

    t->tid = GetCurrentThreadId();
    t->teb = NtCurrentTeb();
    /* Its own: whatever other threads' handles to it allow. */
    t->handle = xt_handle_dup(GetCurrentThread());
    t->wow64 = wow64;
    t->state = XT_WINDOWS;
    t->cpu = xt_cpu_get(&t->cpu_image);
    t->env = cpu_env(t->cpu);
    t->cpu->opaque = t;
    /* The thread runs this CPU until its record is freed (tcg_cpu_bound). */
    current_cpu = t->cpu;
    t->heap = xt_heap_current();
    tcg_register_thread();
    xt_self = t;
    if (wow64) {
        xt_tls_slots(t->teb)[XT_TLS_THREAD] = t;
    }
    xt_event(t, XT_EV_THREAD_INIT, t->cpu->cpu_index, (uintptr_t)t->teb);
    xt_placement("thread record", t);
    xt_placement("TLS block", &xt_self);
    return t;
}

/*
 * Records found by another thread, through a TEB or the CPU list (one that
 * suspends, terminates or lists threads; BTCpuSuspendLocalThread runs on a
 * thread of Windows' own, without a TLS block), are used between
 * xt_record_hold and xt_record_release.  A record is unlinked from its TEB
 * first, and freed only once no user is left: a user that found it before
 * the unlink is still counted.
 */
static int record_users;

void xt_record_hold(void)
{
    qatomic_inc(&record_users);
    /* The count before the record's look-up (pairs with the unlink). */
    smp_mb();
}

void xt_record_release(void)
{
    /* The record's last use before the count drops. */
    smp_mb();
    qatomic_dec(&record_users);
}

#ifdef TARGET_X86_64
/* Testing: where the count is, for the test points' controller. */
void xt_record_tp_publish(void)
{
    xt_tp_publish(XT_TPA_RECORD_USERS, &record_users);
}
#endif

static void wait_record_users(void)
{
    /* The unlink before the count is read (pairs with the hold). */
    smp_mb();
    while (qatomic_read(&record_users)) {
        NtYieldExecution();
    }
}

static void unlink_record(XtThread *t)
{
    if (t->wow64) {
        qatomic_set(&xt_tls_slots(t->teb)[XT_TLS_THREAD], NULL);
    }
}

/*
 * The CPU leaves the CPU list and is freed (xt_cpu_free), as in
 * linux-user's exit, with an RCU reader of the calling thread's: in the
 * WOW64 module the one it has registered (xt_acquire_begin), else one for
 * the duration, in the x64 module one for the thread's life
 * (xt_rcu_ensure).  T's own reader, in its TLS block, which outlives the
 * record, is unregistered after.  The
 * thread T belonged to no longer runs it; its allocator heap goes back,
 * from whatever thread this is (the loader may have freed T's TLS, or T
 * may have been terminated).
 */
static void free_record(XtThread *t, bool own_end)
{
    CPUState *cs = t->cpu;
    void *heap = t->heap;

    xt_log_flush(t);
    xt_direct_thread_end(t);
#ifdef TARGET_X86_64
    xt_rcu_ensure();
    xt_cpu_put(cs, t->cpu_image, own_end);
#else
    {
        struct rcu_reader_data *mine = get_ptr_rcu_reader();
        /* By the records: the registry's links are under its lock. */
        bool had = own_end ? t->rcu_registered :
                   xt_self && xt_self->rcu_registered;

        if (!had) {
            rcu_register_thread();
        }
        xt_cpu_put(cs, t->cpu_image, own_end);
        if (t->rcu_registered) {
            rcu_unregister_reader(t->rcu_reader);
        }
        if (!had) {
            rcu_unregister_reader(mine);
        }
    }
#endif
    if (t->handle) {
        xt_handle_close(t->handle);
    }
    g_free(t);
    xt_heap_release(heap);
}

/*
 * What threads leave behind for after they have ended: a TLS block, and
 * for a thread another one terminated, its record.  A thread runs on after
 * its own BTCpuThreadTerm (into ntdll's exit, which may call back here),
 * and a termination can fail after BTCpuThreadTerm, so each is freed only
 * once Windows reports the thread ended (its handle signalled), by the
 * next thread to start or end.
 */
typedef struct XtReap {
    HANDLE thread;
    void *tls;
    XtThread *t;
    struct XtReap *next;
} XtReap;

static XtReap *reap_list;
static int reap_lock;

static void reap_add(HANDLE thread, void *tls, XtThread *t)
{
    XtReap *r = g_new0(XtReap, 1);

    r->thread = thread;
    r->tls = tls;
    r->t = t;
    while (qatomic_xchg(&reap_lock, 1)) {
        NtYieldExecution();
    }
    r->next = reap_list;
    reap_list = r;
    qatomic_store_release(&reap_lock, 0);
}

int xt_reap(void)
{
    LARGE_INTEGER zero = { .QuadPart = 0 };
    XtReap **pp, *dead = NULL, *r;
    int n = 0, nrec = 0;

#ifdef TARGET_X86_64
    xt_emutls_reap();
#endif

    if (!qatomic_read(&reap_list)) {
        return 0;
    }
    while (qatomic_xchg(&reap_lock, 1)) {
        NtYieldExecution();
    }
    for (pp = &reap_list; (r = *pp);) {
        if (NtWaitForSingleObject(r->thread, FALSE, &zero) == STATUS_SUCCESS) {
            *pp = r->next;
            r->next = dead;
            dead = r;
        } else {
            pp = &r->next;
        }
    }
    qatomic_store_release(&reap_lock, 0);
    if (dead) {
        wait_record_users();
    }
    while ((r = dead)) {
        dead = r->next;
        if (r->t) {
            free_record(r->t, false);
            nrec++;
        }
        if (r->tls) {
            SIZE_T size = 0;
            void *base = r->tls;

            NtFreeVirtualMemory(GetCurrentProcess(), &base, &size,
                                MEM_RELEASE);
        }
        xt_handle_close(r->thread);
        g_free(r);
        n++;
    }
    if (n) {
        xt_gevent(XT_EV_REAP, nrec, n);
    }
    return n;
}

/*
 * A thread's own exit: the record and CPU go now, the TLS block once the
 * thread has ended.  A suspension that found the record first finishes
 * before it is freed.
 */
void xt_thread_free(XtThread *t)
{
#ifndef TARGET_X86_64
    HANDLE self = NULL;

    self = xt_handle_dup(t->handle);
#endif

    xt_event(t, XT_EV_THREAD_TERM, 0, 0);
    unlink_record(t);
    wait_record_users();
    if (xt_self == t) {
        xt_self = NULL;
        /* The CPU may be another thread's next, while this one runs on. */
        current_cpu = NULL;
    }
    free_record(t, true);
#ifndef TARGET_X86_64
    if (self) {
        reap_add(self, tls_mine, NULL);
    }
#endif
}

/*
 * Another thread is about to terminate T: T is to stop where it can.  The
 * mark lasts XT_TERMINATING_MS, and is set again at each try to stop T: the
 * other thread may be terminated first, or be stopped by T's own mark.
 */
#define XT_TERMINATING_MS 1000

void xt_mark_terminating(XtThread *t)
{
    qatomic_set(&t->terminating, NtGetTickCount() | 1);
}

/* xt_park_if_terminating's wait */
void xt_park(XtThread *t)
{
    LARGE_INTEGER tick = { .QuadPart = -100000 };
    uint32_t mark;

    while ((mark = qatomic_read(&t->terminating))) {
        uint32_t age = NtGetTickCount() + 1 - mark;

        if (age > XT_TERMINATING_MS) {
            qatomic_cmpxchg(&t->terminating, mark, 0);
        } else {
            NtDelayExecution(FALSE, &tick);
        }
    }
}

#ifndef TARGET_X86_64
/*
 * Another thread of this process that no record is listed for: it may be
 * making or freeing its own, with the engine's locks.  As thread_by_handle,
 * TBI being what THREAD was queried for.
 */
static DWORD unrecorded_thread(HANDLE thread, const XtThreadBasicInfo *tbi,
                               void **teb, HANDLE *own)
{
    DWORD tid = (DWORD)(uintptr_t)tbi->ClientId.UniqueThread;
    OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa) };
    CLIENT_ID cid = tbi->ClientId;
    HANDLE h;

    if ((DWORD)(uintptr_t)cid.UniqueProcess != GetCurrentProcessId() ||
        tid == GetCurrentThreadId() || !tbi->TebBaseAddress ||
        NtOpenThread(&h, THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                     SYNCHRONIZE, &oa, &cid) < 0) {
        return 0;
    }
    /* The ID may be another thread's by now. */
    if (NtCompareObjects(thread, h) == 0) {
        *own = xt_handle_dup(h);
    }
    NtClose(h);
    *teb = tbi->TebBaseAddress;
    return *own ? tid : 0;
}
#endif

/*
 * The engine's thread THREAD names, if it has a record of it and it hasn't
 * ended: its ID and TEB, and in OWN a handle to suspend it, read its
 * context and wait for it, whatever THREAD allows: a copy of the record's
 * own (XtThread.handle, with all access), or of THREAD if the record has
 * none.  The WOW64 module also finds a thread without a record
 * (unrecorded_thread).  0 if there is none.  A handle that can't be queried
 * for the thread it names (THREAD_TERMINATE alone does for TerminateThread)
 * is compared, as an object, with each record's own, which needs no access.
 * The look is a short adapter scope, so that this thread, if it is
 * terminated meanwhile, is stopped outside the records and the CPU list.
 */
static DWORD thread_by_handle(HANDLE thread, void **teb, HANDLE *own)
{
    LARGE_INTEGER zero = { .QuadPart = 0 };
    XtThreadBasicInfo tbi;
    bool queried, began;
    DWORD tid = 0;
    CPUState *cs;

    *own = NULL;
    queried = NtQueryInformationThread(thread, 0, &tbi, sizeof(tbi),
                                       NULL) >= 0;
    began = xt_adapter_begin();
    xt_record_hold();
    cpu_list_lock();
    XT_TP(XT_TP_TERM_LISTS, NULL, 0);
    CPU_FOREACH(cs) {
        XtThread *t = cs->opaque;
        HANDLE h;

        if (!t || (queried ? (HANDLE)(uintptr_t)t->tid !=
                             tbi.ClientId.UniqueThread
                           : !t->handle ||
                             NtCompareObjects(thread, t->handle) != 0)) {
            continue;
        }
        h = t->handle ? t->handle : thread;
        if (NtWaitForSingleObject(h, FALSE, &zero) != STATUS_TIMEOUT &&
            t->handle) {
            /*
             * Ended, its TEB gone, or not to be waited for.  A new thread
             * may have its ID and a record of its own.
             */
            continue;
        }
        *own = xt_handle_dup(h);
        if (*own) {
            tid = t->tid;
            *teb = t->teb;
        }
        break;
    }
    cpu_list_unlock();
    xt_record_release();
#ifndef TARGET_X86_64
    if (!tid && queried) {
        tid = unrecorded_thread(thread, &tbi, teb, own);
    }
#endif
    xt_adapter_end(began);
    return tid;
}

/*
 * The thread Windows will end for its caller through THREAD, as
 * thread_by_handle has it; 0 also if Windows won't end it (THREAD lacks
 * THREAD_TERMINATE, which TerminateThread needs alone).  The caller's own
 * thread is found without a handle (OWN NULL).  ThreadTerm and
 * BTCpuThreadTerm run before Windows checks the handle, and a thread whose
 * termination fails must be left as it was.
 */
DWORD xt_terminated_thread(HANDLE thread, void **teb, HANDLE *own)
{
    PUBLIC_OBJECT_BASIC_INFORMATION obi;

    *own = NULL;
    if (!thread || thread == GetCurrentThread()) {
        *teb = NtCurrentTeb();
        return GetCurrentThreadId();
    }
    if (NtQueryObject(thread, ObjectBasicInformation, &obi, sizeof(obi),
                      NULL) < 0 ||
        !(obi.GrantedAccess & THREAD_TERMINATE)) {
        return 0;
    }
    return thread_by_handle(thread, teb, own);
}

/* An allocation of a thread's (MEM_RELEASE), freed once the thread ended. */
void xt_reap_later(void *thread_handle, void *alloc)
{
    reap_add(thread_handle, alloc, NULL);
}

/*
 * Another thread's termination, before Windows terminates it: the thread
 * is suspended already, in Windows' hands and holding nothing of the
 * engine's.  Its record is unlinked, so later suspensions find none, and
 * freed with its TLS block once the thread has ended (THREAD_HANDLE, which
 * must allow SYNCHRONIZE).  If the termination fails, the thread stays
 * suspended and the record stays.
 */
void xt_thread_retire(XtThread *t, void *thread_handle)
{
    void *tls = tls_alloc_of(t->teb);

    xt_event(t, XT_EV_THREAD_TERM, 1, 0);
    /*
     * The last use of its TEB: once the record is unlinked, another thread
     * terminating this one too lets Windows end it.
     */
    unlink_record(t);
    reap_add(thread_handle, tls, t);
}

/*
 * Every export that can run on any thread starts here: the thread's TLS
 * block (a native thread of wow64.dll's may never have entered the
 * engine) and its TCG context pointer.
 */
void xt_enter(void)
{
    xt_tls_attach();
    if (!tcg_ctx) {
        tcg_register_thread();
    }
}

static bool slot2_running(XtThread *t)
{
    if (!t->wow64) {
        return t->state != XT_WINDOWS;
    }
    return qatomic_read((uint64_t *)
                        &xt_tls_slots(t->teb)[WOW64_TLS_CPURESERVED_FLAGS]) & 1;
}

/*
 * The invariants of each state, checked at every transition.  A failure
 * is an event (and a count); XTAJIT_STRICT makes it fatal at the next
 * safe point.
 */
enum {
    XT_BAD_STATE = 1 << 0,
    XT_BAD_SLOT2 = 1 << 1,
    XT_BAD_MMAP_LOCK = 1 << 2,
    XT_BAD_RETADDR = 1 << 3,
    XT_BAD_ACTIVE = 1 << 4,
    XT_BAD_RCU = 1 << 5,
    XT_BAD_RUNNING = 1 << 6,
    XT_BAD_FAULT = 1 << 7,
};

uint32_t xt_check(XtThread *t, XtState expect, int where)
{
    uint32_t bad = 0;
    if (t->state != expect) {
        bad |= XT_BAD_STATE;
    }
    if (slot2_running(t) != (expect != XT_WINDOWS)) {
        bad |= XT_BAD_SLOT2;
    }
    if (have_mmap_lock() || tb_gen_active()) {
        bad |= XT_BAD_MMAP_LOCK;
    }
    if (helper_retaddr) {
        bad |= XT_BAD_RETADDR;
    }
    if (t->active != XT_ACT_NONE) {
        bad |= XT_BAD_ACTIVE;
    }
    /*
     * Registered for the thread's life once it first entered: the engine
     * owns it only after that; where Windows owns it, outside any read
     * section.
     */
    {
        struct rcu_reader_data *r = get_ptr_rcu_reader();

        if (expect == XT_ENGINE &&
            (!t->rcu_registered || t->rcu_reader != r)) {
            bad |= XT_BAD_RCU;
        }
        if (expect == XT_WINDOWS && (r->depth || qatomic_read(&r->ctr))) {
            bad |= XT_BAD_RCU;
        }
    }
    if (t->cpu->running) {
        bad |= XT_BAD_RUNNING;
    }
    if (t->fault.busy) {
        bad |= XT_BAD_FAULT;
    }
    if (bad) {
        t->violations++;
        xt_event(t, XT_EV_CHECK, bad, where);
    }
    return bad;
}

/*
 * XTAJIT_INJECT: at the chosen transition, wait (up to 50 ms) for a
 * suspension request, so that a test suspending a thread in a loop lands
 * one there.  Around a suspension exit's publish and the acquire after
 * it, where a test suspending in a loop asks next; publish and notify
 * also on any exit of a thread that has been suspended before, since
 * Windows serializes the suspensions of a thread and a second request
 * never arrives during a suspension's own handshake.  Not on other
 * threads' system calls.  Where Windows owns the thread the suspension is
 * plain and the wait just times out.
 */
void xt_inject_wait(XtThread *t, int point)
{
    uint64_t freq, end;
    bool exit_point = point == XT_INJ_PUBLISH || point == XT_INJ_CALLBACK;

    if (xt_inject_point != point ||
        !(t->after_suspend || (exit_point && t->suspensions))) {
        return;
    }
    asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    /* By the counter: a sleep lasts at least a timer tick (15.6 ms). */
    end = read_cntvct() + freq / 20;
    while (!qatomic_read(&t->suspend_req) && read_cntvct() < end) {
        NtYieldExecution();
    }
    xt_event(t, XT_EV_INJECT, point, qatomic_read(&t->suspend_req));
}

void xt_acquire(XtThread *t, const XtGuestContext *c)
{
    xt_acquire_begin(t);
    xt_import(t, c);
    xt_acquire_end(t);
}

/*
 * A guest access by the adapter outside cpu_exec (the system-call
 * arguments): a fault comes back here through the continuation
 * (XT_FK_ADAPTER) instead of ending the process.
 */
bool xt_guest_read(XtThread *t, vaddr addr, void *buf, size_t len)
{
    volatile XtActive prev = t->active;

    if (addr > guest_addr_max || len > guest_addr_max - addr + 1) {
        return false;
    }
    if (sigsetjmp(t->adapter_jmp, 0)) {
        t->active = prev;
        return false;
    }
    t->active = XT_ACT_ADAPTER;
    memcpy(buf, (void *)(uintptr_t)addr, len);
    t->active = prev;
    return true;
}

/* Logging: XTAJIT_LOG names a directory; one file per process. */
HANDLE xt_log_file;
NTSTATUS xt_log_status = -1;

void xt_log_open(void)
{
    WCHAR dir[260], path[300];
    SIZE_T n = 0;
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    char name[64];
    int k;

    xt_log_status = RtlQueryEnvironmentVariable(NULL, L"XTAJIT_LOG", 10, dir,
                                                ARRAY_SIZE(dir) - 1, &n);
    if (xt_log_status < 0 || !n) {
        return;
    }
    snprintf(name, sizeof(name), "\\xtajit-%lu.log", GetCurrentProcessId());
    k = 0;
    for (const char *p = "\\??\\"; *p; p++) {
        path[k++] = *p;
    }
    for (SIZE_T i = 0; i < n && k < (int)ARRAY_SIZE(path) - 64; i++) {
        path[k++] = dir[i];
    }
    for (int i = 0; name[i]; i++) {
        path[k++] = name[i];
    }
    path[k] = 0;
    us.Buffer = path;
    us.Length = k * sizeof(WCHAR);
    us.MaximumLength = us.Length + sizeof(WCHAR);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    xt_log_status = NtCreateFile(&xt_log_file, FILE_APPEND_DATA | SYNCHRONIZE,
                                 &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 FILE_OVERWRITE_IF,
                                 FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (xt_log_status < 0) {
        xt_log_file = NULL;
    } else {
        xt_diag = true;
    }
}

static const char *const ev_names[XT_EV__MAX] = {
    [XT_EV_NONE] = "-",
    [XT_EV_THREAD_INIT] = "thread-init",
    [XT_EV_ACTIVATE] = "activate",
    [XT_EV_ACQUIRE] = "acquire",
    [XT_EV_EXIT] = "exit",
    [XT_EV_PUBLISH] = "publish",
    [XT_EV_NOTIFY] = "notify",
    [XT_EV_SYSCALL] = "syscall",
    [XT_EV_RAISE] = "raise",
    [XT_EV_FAULT] = "fault",
    [XT_EV_RESUME] = "resume",
    [XT_EV_RETRY] = "retry",
    [XT_EV_SMC] = "smc",
    [XT_EV_SUSPEND_SEEN] = "suspend",
    [XT_EV_ATOMIC] = "atomic",
    [XT_EV_INT81] = "int81",
    [XT_EV_CHECK] = "CHECK",
    [XT_EV_INJECT] = "inject",
    [XT_EV_THREAD_TERM] = "thread-term",
    [XT_EV_PLACE] = "place",
    [XT_EV_MEMNOTE] = "memnote",
    [XT_EV_REFRESH] = "refresh",
    [XT_EV_REAP] = "reap",
    [XT_EV_CROSS] = "cross",
};

static void put(HANDLE h, const char *s, int n)
{
    IO_STATUS_BLOCK io;

    if (h) {
        NtWriteFile(h, NULL, NULL, NULL, &io, (void *)s, n, NULL, NULL);
    } else {
        fwrite(s, 1, n, stderr);
    }
}

/* With XTAJIT_LOG, a line of text as it is. */
void xt_log_text(const char *s)
{
    if (xt_log_file) {
        put(xt_log_file, s, strlen(s));
    }
}

static void dump_range(HANDLE h, const XtEvent *ring, unsigned size,
                       unsigned start, unsigned pos, const char *who)
{
    char line[200];

    for (unsigned i = start; i < pos; i++) {
        const XtEvent *e = &ring[i % size];
        int n;

        if (e->kind == XT_EV_PLACE) {
            n = snprintf(line, sizeof(line), "%s %8llu place %s %llx%s\n",
                         who, (unsigned long long)e->seq,
                         (const char *)(uintptr_t)e->a,
                         (unsigned long long)e->b,
                         e->b <= UINT32_MAX ? " BELOW 4 GiB" : "");
            put(h, line, n);
            continue;
        }
        n = snprintf(line, sizeof(line),
                         "%s %8llu %16llx %-11s st%u act%u #%u %llx %llx\n",
                         who, (unsigned long long)e->seq,
                         (unsigned long long)e->cnt,
                         e->kind < XT_EV__MAX ? ev_names[e->kind] : "?",
                         e->state, e->active, e->activation,
                         (unsigned long long)e->a, (unsigned long long)e->b);
        put(h, line, n);
    }
}

/*
 * Format T's ring (and the process ring) to HANDLE, or the log, or
 * stderr.  Only at safe points: never from the exception handler.
 */
static void dump_ring(HANDLE h, const XtEvent *ring, unsigned size,
                      unsigned pos, const char *who)
{
    dump_range(h, ring, size, pos > size ? pos - size : 0, pos, who);
}

/*
 * With XTAJIT_LOG, a thread's new events, at safe points where a later
 * hang or crash would lose them (guest exceptions, thread end).
 */
void xt_log_flush(XtThread *t)
{
    char who[32];

    if (!xt_log_file || t->ring_pos == t->logged) {
        return;
    }
    snprintf(who, sizeof(who), "t%lu", (unsigned long)t->tid);
    dump_range(xt_log_file, t->ring, t->ring_size,
               MAX(t->logged, t->ring_pos > t->ring_size ?
                              t->ring_pos - t->ring_size : 0),
               t->ring_pos, who);
    t->logged = t->ring_pos;
}

/*
 * A native exception as a line of text: its code, address, and the pc and
 * lr as offsets into the allocations (modules) holding them.  It calls
 * nothing that allocates or takes a lock: it runs in the exception path.
 */
static int native_line(char *line, size_t len, EXCEPTION_RECORD *er,
                       XtNativeContext *ctx)
{
    MEMORY_BASIC_INFORMATION pm, lm;

    if (NtQueryVirtualMemory(GetCurrentProcess(), (void *)ctx->Pc, 0, &pm,
                             sizeof(pm), NULL) < 0) {
        pm.AllocationBase = NULL;
    }
    if (NtQueryVirtualMemory(GetCurrentProcess(), (void *)ctx->Lr, 0, &lm,
                             sizeof(lm), NULL) < 0) {
        lm.AllocationBase = NULL;
    }
    return snprintf(line, len,
                    "native t%lu code %08lx addr %llx info %llx %llx "
                    "pc %llx (%p+%llx) lr %llx (%p+%llx) sp %llx\n",
                    GetCurrentThreadId(), er->ExceptionCode,
                    (unsigned long long)(uintptr_t)er->ExceptionAddress,
                    (unsigned long long)er->ExceptionInformation[0],
                    (unsigned long long)er->ExceptionInformation[1],
                    ctx->Pc, pm.AllocationBase,
                    ctx->Pc - (uintptr_t)pm.AllocationBase, ctx->Lr,
                    lm.AllocationBase, ctx->Lr - (uintptr_t)lm.AllocationBase,
                    ctx->Sp);
}

/*
 * With XTAJIT_LOG, a native exception that isn't the engine's, written at
 * once (dispatch may end the process).
 */
void xt_log_native(EXCEPTION_RECORD *er, XtNativeContext *ctx)
{
    char line[200];

    if (xt_log_file) {
        put(xt_log_file, line, native_line(line, sizeof(line), er, ctx));
    }
}

/* The report of a fault that ends the process: stderr, and the log. */
void xt_report_native(EXCEPTION_RECORD *er, XtNativeContext *ctx)
{
    static const char head[] =
        "xtajit: a fault in the emulator itself; ending the process\n";
    char line[200];
    int n = native_line(line, sizeof(line), er, ctx);

    put(NULL, head, sizeof(head) - 1);
    put(NULL, line, n);
    if (xt_log_file) {
        put(xt_log_file, head, sizeof(head) - 1);
        put(xt_log_file, line, n);
    }
}

void xt_dump(XtThread *t, void *handle)
{
    HANDLE h = handle ? handle : xt_log_file;
    char who[32], line[400];
    int n;

    if (t) {
        snprintf(who, sizeof(who), "t%lu", (unsigned long)t->tid);
        n = snprintf(line, sizeof(line),
                     "%s: cpu %d, %u activations, %u invariant failures, "
                     "%u events\n", who, t->cpu->cpu_index, t->activation,
                     t->violations, t->ring_pos);
        put(h, line, n);
        dump_ring(h, t->ring, t->ring_size, t->ring_pos, who);
    } else {
        dump_ring(h, gring, XT_RING, gring_pos, "g");
    }
}
