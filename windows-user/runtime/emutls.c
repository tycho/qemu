/*
 * Thread-local variables in an x64 process.
 *
 * The x64 module is built with -femulated-tls: each access asks
 * __emutls_get_address for this thread's copy of a variable.  The copies
 * live in storage of the module's own, a root per thread reached through
 * a TEB TLS slot the module allocates.  The module has no PE TLS: the
 * loader counts the threads it gives TLS vectors, and gives each one a
 * new block when a module with TLS loads.  The module's code runs on
 * threads the loader doesn't count (its internal ones, ones past the
 * loader's thread shutdown, ones it hasn't initialized yet), and a vector
 * on one of those takes a block meant for another thread.
 *
 * A root is made at a thread's first access, and goes once the thread has
 * ended (xt_emutls_reap), whether or not the thread ever had a guest
 * record.  Making one, or a variable's copy, calls no code that can come
 * back into the module: not the allocator (whose own state is
 * thread-local) or ntdll, only system calls (xt_alloc_direct), and the
 * root is in the thread's slot before anything else is done.  A
 * variable's index is claimed without a lock, so no thread's suspension
 * or end can hold up another's.  The slot is taken in ProcessInit.
 * Before it (the native test harness only), storage comes through ntdll.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/units.h"
#include <winternl.h>
#include "runtime.h"
#include "xtajit.h"

/* The compiler's descriptor of a thread-local variable (GCC's layout). */
typedef struct EmutlsObject {
    size_t size;
    size_t align;
    uintptr_t index;        /* 0 until first accessed, then 1-based */
    const void *templ;      /* the initial value; NULL: zeros */
} EmutlsObject;

#define ROOT_SIZE (16 * KiB)
#define ROOT_SLOTS 1024

typedef struct TlsChunk {
    struct TlsChunk *next;
} TlsChunk;

typedef struct TlsRoot {
    struct TlsRoot *next;   /* every thread's, for the reaper */
    HANDLE thread;          /* signalled once the thread has ended */
    TlsChunk *chunks;       /* further storage, when the root's is used up */
    char *free, *end;       /* the rest of the current storage */
    /*
     * The thread's RCU reader while it is registered (xt_emutls_reader):
     * a copy in this root, which stays until the reader is retired.
     */
    void *reader;
    void *slot[ROOT_SLOTS]; /* each variable's copy, by index - 1 */
} TlsRoot;

/*
 * The PEB's TLS slot bitmap; the TEB's ClientId (process, thread) and
 * slots (64-bit layouts).
 */
#define PEB_TLS_BITMAP 0x78
#define TEB_PEB 0x60
#define TEB_TLS_SLOTS 0x1480
#define TLS_MINIMUM_SLOTS 64
#define TEB_CLIENT_ID 0x40
#define ThreadZeroTlsCell 10
#ifndef STATUS_INVALID_CID
#define STATUS_INVALID_CID ((NTSTATUS)0xC000000B)
#endif

/*
 * The test harness's hooks (xt_ec_test_tls_hook): a one-shot failure, a
 * stall of one thread at a step of a root's construction or of a sweep,
 * and counts of roots made and freed.  Read on the cold paths only.
 */
/* XT_EMUTLS_FAIL_*, cleared when taken unless XT_EMUTLS_FAIL_STICKY */
static int test_fail;
static int test_stall;      /* XT_EMUTLS_STEP_*, cleared when taken */
static LONG test_stalled, test_release;
static LONG roots_made, roots_freed;

static LONG slot_state;     /* 0 none, 1 being allocated, 2 slot_index */
static ULONG slot_index;
/*
 * The slot's cell as an offset into the TEB, 0 until the slot is taken:
 * one word, final once nonzero, published after every thread's cell has
 * been cleared (xt_emutls_init), and read with acquire, so a thread that
 * sees it also sees its own cell cleared.
 */
static uintptr_t slot_cell;
static EmutlsObject *registered[ROOT_SLOTS]; /* by index - 1 */
static TlsRoot *roots;
static uint64_t sweeper;    /* the sweeping thread's token, 0 none */

static bool test_failing(int what)
{
    int f = qatomic_read(&test_fail);

    if ((f & ~XT_EMUTLS_FAIL_STICKY) != what) {
        return false;
    }
    return (f & XT_EMUTLS_FAIL_STICKY) ||
           qatomic_cmpxchg(&test_fail, f, 0) == f;
}

/* The thread that takes an armed stall waits there for the harness. */
static void test_step(int step)
{
    if (!step || qatomic_read(&test_stall) != step ||
        qatomic_cmpxchg(&test_stall, step, 0) != step) {
        return;
    }
    qatomic_store_release(&test_stalled, 1);
    while (!qatomic_load_acquire(&test_release)) {
        NtYieldExecution();
    }
    qatomic_set(&test_release, 0);
}

static G_NORETURN void emutls_fail(const char *why)
{
    xt_stderr_write(why, strlen(why));
    NtTerminateProcess(GetCurrentProcess(), 0xE1000000 | 0x71);
    __builtin_trap();
}

/*
 * A TEB TLS slot for the roots, as kernelbase's TlsAlloc takes one: a bit
 * in the PEB's bitmap under the PEB lock, then the cell cleared in every
 * thread.  One of the first 64, which every TEB has.
 */
void xt_emutls_init(void)
{
    char *peb = *(char **)((char *)NtCurrentTeb() + TEB_PEB);
    ULONG i;

    if (qatomic_load_acquire(&slot_state) == 2) {
        return;
    }
    if (qatomic_cmpxchg(&slot_state, 0, 1) != 0) {
        while (qatomic_load_acquire(&slot_state) != 2) {
            NtYieldExecution();
        }
        return;
    }
    RtlAcquirePebLock();
    i = RtlFindClearBitsAndSet(*(void **)(peb + PEB_TLS_BITMAP), 1, 0);
    RtlReleasePebLock();
    if (i >= TLS_MINIMUM_SLOTS) {
        emutls_fail("libarm64ecxtcg: no TEB TLS slot\n");
    }
    /* A cell left set by an earlier owner of the slot would be a root. */
    if (test_failing(XT_EMUTLS_FAIL_SLOT) ||
        NtSetInformationThread(GetCurrentThread(),
                               (THREADINFOCLASS)ThreadZeroTlsCell, &i,
                               sizeof(i)) < 0) {
        emutls_fail("libarm64ecxtcg: TEB TLS slot not cleared\n");
    }
    slot_index = i;
    qatomic_store_release(&slot_cell, TEB_TLS_SLOTS + i * sizeof(void *));
    qatomic_store_release(&slot_state, 2);
}

static TlsRoot **root_cell(void)
{
    return (TlsRoot **)((char *)NtCurrentTeb() + TEB_TLS_SLOTS +
                        slot_index * sizeof(void *));
}

/* Storage, through the system call once ProcessInit has made that possible. */
static void *alloc_storage(size_t len, int fail)
{
    void *p = test_failing(fail) ? NULL :
              xt_syscalls_ready() ? xt_alloc_direct(len) : xt_alloc_high(len);

    if (!p) {
        emutls_fail("libarm64ecxtcg: no memory for thread-local storage\n");
    }
    return p;
}

/* memcpy without a call (the module's comes from ntdll). */
static void copy_bytes(uint8_t *d, const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
        barrier();
    }
}

/*
 * Onto the head of the list of roots; R is the reaper's once there.  Only
 * the head changes: R's link is set before R is listed.
 */
static void push_root(TlsRoot *r, int step)
{
    TlsRoot *head;

    do {
        head = qatomic_read(&roots);
        r->next = head;
        test_step(step);
    } while (qatomic_cmpxchg(&roots, head, r) != head);
}

static TlsRoot *new_root(void)
{
    TlsRoot *r = alloc_storage(ROOT_SIZE, XT_EMUTLS_FAIL_ALLOC);

    qatomic_inc(&roots_made);
    test_step(XT_EMUTLS_STEP_STORAGE);
    r->free = (char *)(r + 1);
    r->end = (char *)r + ROOT_SIZE;
    *root_cell() = r;
    test_step(XT_EMUTLS_STEP_CELL);
    /* A root the reaper can't see end would never go. */
    if (test_failing(XT_EMUTLS_FAIL_DUP) ||
        NtDuplicateObject(GetCurrentProcess(), GetCurrentThread(),
                          GetCurrentProcess(), &r->thread, SYNCHRONIZE, 0,
                          0) < 0) {
        emutls_fail("libarm64ecxtcg: no handle for thread-local storage\n");
    }
    test_step(XT_EMUTLS_STEP_HANDLE);
    push_root(r, XT_EMUTLS_STEP_LINK);
    return r;
}

static void *new_copy(TlsRoot *r, const EmutlsObject *o)
{
    size_t align = MAX(o->align, sizeof(void *));
    uintptr_t p = ROUND_UP((uintptr_t)r->free, align);

    if (p + o->size > (uintptr_t)r->end) {
        size_t len = ROUND_UP(sizeof(TlsChunk) + align + o->size, ROOT_SIZE);
        TlsChunk *c = alloc_storage(len, XT_EMUTLS_FAIL_CHUNK);

        c->next = r->chunks;
        r->chunks = c;
        r->end = (char *)c + len;
        p = ROUND_UP((uintptr_t)(c + 1), align);
    }
    r->free = (char *)(p + o->size);
    if (o->templ) {
        copy_bytes((uint8_t *)p, o->templ, o->size);
    }
    return (void *)p;
}

/*
 * A variable's first access, on any thread: its entry in the table, the
 * first free one if it has none, gives its index.  An entry never changes
 * once claimed, so threads racing on the same variable find the same one.
 */
static uintptr_t register_object(EmutlsObject *o)
{
    for (size_t j = 0; j < ROOT_SLOTS; j++) {
        EmutlsObject *e = qatomic_read(&registered[j]);

        if (!e) {
            e = qatomic_cmpxchg(&registered[j], NULL, o);
            e = e ? e : o;
        }
        if (e == o) {
            qatomic_store_release(&o->index, j + 1);
            return j + 1;
        }
    }
    emutls_fail("libarm64ecxtcg: too many thread-local variables\n");
}

static __attribute__((noinline)) void *emutls_get_slow(EmutlsObject *o)
{
    uintptr_t i = qatomic_load_acquire(&o->index);
    TlsRoot *r;
    void *p;

    if (!i) {
        i = register_object(o);
    }
    if (qatomic_load_acquire(&slot_state) != 2) {
        xt_emutls_init();
    }
    r = *root_cell();
    if (!r) {
        r = new_root();
    }
    p = r->slot[i - 1];
    if (!p) {
        p = r->slot[i - 1] = new_copy(r, o);
    }
    return p;
}

/*
 * The compiler's call, at every access to a thread-local variable.  On
 * the fast path a variable's index needs no ordering (final once nonzero,
 * and only an identity: the copy it finds is this thread's), and the
 * slot's cell one acquire (slot_cell).
 */
void *__emutls_get_address(EmutlsObject *o);
void *__emutls_get_address(EmutlsObject *o)
{
    uintptr_t i = qatomic_read(&o->index);
    uintptr_t cell = qatomic_load_acquire(&slot_cell);

    if (likely(i && cell)) {
        TlsRoot *r = *(TlsRoot **)((char *)NtCurrentTeb() + cell);

        if (likely(r)) {
            void *p = r->slot[i - 1];

            if (likely(p)) {
                return p;
            }
        }
    }
    return emutls_get_slow(o);
}

static void free_region(void *p)
{
    SIZE_T size = 0;

    NtFreeVirtualMemory(GetCurrentProcess(), &p, &size, MEM_RELEASE);
}

/*
 * The test harness's hooks.  XT_EMUTLS_ROOTS counts the listed roots: only
 * while nothing else sweeps them.
 */
long xt_emutls_test(int what, long arg)
{
    long n = 0;

    switch (what) {
    case XT_EMUTLS_FAIL:
        qatomic_set(&test_fail, arg);
        return qatomic_load_acquire(&slot_state) == 2;
    case XT_EMUTLS_STALL:
        qatomic_set(&test_stalled, 0);
        qatomic_set(&test_release, 0);
        qatomic_store_release(&test_stall, arg);
        return 0;
    case XT_EMUTLS_STALLED:
        return qatomic_load_acquire(&test_stalled);
    case XT_EMUTLS_RELEASE:
        qatomic_set(&test_stalled, 0);
        qatomic_store_release(&test_release, 1);
        return 0;
    case XT_EMUTLS_MADE:
        return qatomic_read(&roots_made);
    case XT_EMUTLS_FREED:
        return qatomic_read(&roots_freed);
    case XT_EMUTLS_ROOTS:
        for (TlsRoot *r = qatomic_read(&roots); r; r = r->next) {
            n++;
        }
        return n;
    }
    return -1;
}

/* How many roots there are, for the test harness, while none are reaped. */
size_t xt_emutls_roots(void)
{
    return xt_emutls_test(XT_EMUTLS_ROOTS, 0);
}

static bool thread_ended(HANDLE h)
{
    LARGE_INTEGER zero = { .QuadPart = 0 };

    return NtWaitForSingleObject(h, FALSE, &zero) == STATUS_SUCCESS;
}

/* A thread's ID, and the low half of its creation time: who sweeps. */
static uint64_t sweeper_token(HANDLE h, ULONG id)
{
    KERNEL_USER_TIMES t = { 0 };

    NtQueryInformationThread(h, ThreadTimes, &t, sizeof(t),
                             NULL);
    return (uint64_t)id << 32 | t.CreateTime.dwLowDateTime;
}

/*
 * Whether the sweeper TOKEN names has gone: no thread has its ID, one
 * that does was made at another time, or it has ended.  A thread that
 * can't be opened for another reason is taken to be there.
 */
static bool sweeper_gone(uint64_t token)
{
    CLIENT_ID cid = { .UniqueThread = (HANDLE)(uintptr_t)(token >> 32) };
    OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa) };
    HANDLE h;
    NTSTATUS st;
    bool gone;

    st = NtOpenThread(&h, SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION,
                      &oa, &cid);
    if (st < 0) {
        return st == STATUS_INVALID_CID;
    }
    gone = sweeper_token(h, token >> 32) != token || thread_ended(h);
    NtClose(h);
    return gone;
}

static void free_root(TlsRoot *r)
{
    NtClose(r->thread);
    while (r->chunks) {
        TlsChunk *c = r->chunks;

        r->chunks = c->next;
        free_region(c);
    }
    free_region(r);
    qatomic_inc(&roots_freed);
}

/*
 * The roots of threads that have ended go, with their storage.  One
 * thread sweeps at a time; a sweep that finds another thread sweeping
 * leaves the work to it, unless that thread has gone (terminated
 * mid-sweep), when the sweep takes over.  The list is swept in place:
 * new roots go on at the head, and only the sweeper changes a listed
 * root's link, so a sweeper that stops anywhere leaves the list whole,
 * and loses at most the one root it had unlinked.  The head itself is
 * taken off by a compare-and-swap, which fails if a root has gone on
 * since; the sweeper alone takes roots off, so the head it saw is still
 * listed then.
 */
/*
 * The calling thread's RCU reader, registered for the thread's life: its
 * root keeps the reader's storage until xt_emutls_reader_retired, after
 * the thread has ended.  xt_emutls_reader_intent marks the root first
 * (XT_EMUTLS_READER_INTENT), so the sweep keeps it from then on, and
 * returns it, the retirer's identity for it; xt_emutls_reader_set then
 * names the reader.
 */
void *xt_emutls_reader_intent(void)
{
    TlsRoot *r = *root_cell();

    qatomic_set(&r->reader, XT_EMUTLS_READER_INTENT);
    return r;
}

void xt_emutls_reader_set(void *reader)
{
    qatomic_set(&(*root_cell())->reader, reader);
}

void *xt_emutls_reader_get(void)
{
    TlsRoot *r = qatomic_load_acquire(&slot_cell) ? *root_cell() : NULL;

    return r ? qatomic_read(&r->reader) : NULL;
}

/* ROOT's reader, if its thread has ended, else NULL. */
void *xt_emutls_reader_ended(void *root)
{
    TlsRoot *r = root;

    return thread_ended(r->thread) ? qatomic_read(&r->reader) : NULL;
}

/* ROOT's reader is unregistered: the sweep may free the root. */
void xt_emutls_reader_retired(void *root)
{
    qatomic_store_release(&((TlsRoot *)root)->reader, NULL);
}

/* A root the sweep can free: its thread has ended, its reader retired. */
static bool root_done(TlsRoot *r)
{
    /*
     * Most ended threads' readers are yet to be retired: those need no
     * system call.  The one that counts is read after the thread's end, as
     * only the thread sets it.
     */
    if (qatomic_read(&r->reader)) {
        return false;
    }
    return thread_ended(r->thread) && !qatomic_load_acquire(&r->reader);
}

void xt_emutls_reap(void)
{
    ULONG id = *(ULONG *)((char *)NtCurrentTeb() + TEB_CLIENT_ID + 8);
    uint64_t me = sweeper_token(GetCurrentThread(), id), held;
    TlsRoot *prev, *r;

    held = qatomic_cmpxchg(&sweeper, 0, me);
    if (held && (!sweeper_gone(held) ||
                 qatomic_cmpxchg(&sweeper, held, me) != held)) {
        return;
    }
    test_step(XT_EMUTLS_STEP_SWEEP);
    for (;;) {
        prev = qatomic_load_acquire(&roots);
        if (!prev || !root_done(prev)) {
            break;
        }
        if (qatomic_cmpxchg(&roots, prev, qatomic_read(&prev->next)) == prev) {
            test_step(XT_EMUTLS_STEP_UNLINK);
            free_root(prev);
        }
    }
    while (prev && (r = qatomic_read(&prev->next))) {
        if (root_done(r)) {
            qatomic_set(&prev->next, qatomic_read(&r->next));
            test_step(XT_EMUTLS_STEP_UNLINK);
            free_root(r);
        } else {
            prev = r;
        }
    }
    qatomic_store_release(&sweeper, 0);
}
