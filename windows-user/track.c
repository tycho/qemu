/*
 * xtajit: Windows' tracking of writes to executable memory (x-smc=track).
 *
 * Windows can report the first store to a page of writable, executable,
 * private memory, for an emulator that keeps translations of the page's
 * code.  The process asks for it once.  A page is then tracked from a call
 * on; a store to it raises an exception in the storing thread, before it
 * is done, until a thread that may write to such pages has written there.
 * The kernel's own writes to a tracked page, another process's included,
 * go through, and Windows queues a note of them for the process's
 * emulator (xt_work).
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "exec/mmap-lock.h"
#include "exec/page-protection.h"
#include "user/page-protection.h"
#include "tcg/tcg.h"
#include "accel/tcg/internal-common.h"
#include "xtajit.h"

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);
NTSTATUS NTAPI NtSetInformationVirtualMemory(HANDLE, int, ULONG_PTR, PVOID,
                                             PVOID, ULONG);
NTSTATUS NTAPI NtSetInformationProcess(HANDLE, PROCESSINFOCLASS, PVOID, ULONG);
NTSTATUS NTAPI NtSetInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG);
NTSTATUS NTAPI NtReadVirtualMemory(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

/* The information classes and states Windows' tracking takes. */
#define PROCESS_WRITES_TO_EXEC      83
#define PROCESS_WRITES_TRACKED      0x102
#define THREAD_WRITES_TO_EXEC       48
#define THREAD_WRITES_MANAGED       0x002
#define THREAD_WRITES_ALLOWED       0x200
#define VM_PAGE_DIRTY_STATE         3
#define VM_PAGE_CLEAN               0

/* A tracked page's store: an in-page error with this as its reason. */
#define STATUS_WRITE_TO_EXEC        0xc0000723u

typedef struct {
    ULONG flags;
    PVOID signal;
} ManageWrites;

/*
 * Tracking is on; or what the start-up test found it to lack.  Windows
 * reports stores from the switch on, whether the test then passes or not.
 */
static bool tracking, switched;
static const char *track_why_not;
XtTrackStats xt_track_stats;

/* Nothing queued, where the queue can't be looked at. */
static const uint32_t no_work;
const uint32_t *xt_work_head = &no_work;
bool xt_work_seen;

/*
 * Work queued for this process's emulator, by other processes (a flush of
 * code they wrote, a protection change) or the kernel (its writes to
 * tracked pages): Windows delivers it through the module's notification
 * exports when asked, which takes a lock of its own.  Asked where what it
 * reports matters to the engine: before a translation (ec_foreign_pc), at
 * a system call and at a continuation (xt_ec_begin); not at every call to
 * or return from native code.
 */
void (*xt_work)(void);

/*
 * The threads asking for it now.  Windows empties the queue first, and then
 * delivers what it held, under its lock all the while: a thread that finds
 * the queue empty has yet to wait for what another is being told, which
 * asking does (xt_work_due).
 */
uint32_t xt_work_busy;

void xt_work_ask(void)
{
    if (xt_work) {
        qatomic_inc(&xt_work_busy);
        xt_work();
        qatomic_dec(&xt_work_busy);
    }
}

/*
 * One byte of memory written with its own value, atomically; a fault there
 * (xt_touch_take) makes it return false.
 */
static __attribute__((noinline)) bool touch(void *p)
{
    uint32_t ok, v, fail;

    asm volatile("   mov %w[ok], #1\n"
                 "   .globl xt_touch_start\n"
                 "xt_touch_start:\n"
                 "   ldxrb %w[v], [%[p]]\n"
                 "   stxrb %w[fail], %w[v], [%[p]]\n"
                 "   cbnz %w[fail], xt_touch_start\n"
                 "   .globl xt_touch_end\n"
                 "xt_touch_end:\n"
                 "   b 1f\n"
                 "   .globl xt_touch_failed\n"
                 "xt_touch_failed:\n"
                 "   mov %w[ok], #0\n"
                 "1:"
                 : [ok] "=&r"(ok), [v] "=&r"(v), [fail] "=&r"(fail)
                 : [p] "r"(p) : "memory");
    return ok;
}

/* The start-up test's store: the reason it was refused with. */
static uint32_t touch_why;

bool xt_touch_take(EXCEPTION_RECORD *er, uint64_t *pc)
{
    if (*pc < (uintptr_t)xt_touch_start || *pc >= (uintptr_t)xt_touch_end) {
        return false;
    }
    switch (er->ExceptionCode) {
    case STATUS_ACCESS_VIOLATION:
    case STATUS_GUARD_PAGE_VIOLATION:
    case STATUS_IN_PAGE_ERROR:
        break;
    default:
        return false;
    }
    if (unlikely(!qatomic_read(&tracking))) {
        touch_why = er->NumberParameters >= 3 ? er->ExceptionInformation[2] : 1;
    }
    *pc = (uintptr_t)xt_touch_failed;
    return true;
}

static void thread_writes(bool allow)
{
    ManageWrites m = {
        THREAD_WRITES_MANAGED | (allow ? THREAD_WRITES_ALLOWED : 0), NULL
    };

    NtSetInformationThread(GetCurrentThread(),
                           (THREADINFOCLASS)THREAD_WRITES_TO_EXEC,
                           &m, sizeof(m));
}

/* A thread of the module's own, which writes to its code buffers alone. */
void xt_track_own_thread(void)
{
    if (switched) {
        thread_writes(true);
    }
}

/* Stores to the page of ADDR go through from here on. */
static void page_dirty(uintptr_t addr)
{
    thread_writes(true);
    touch((void *)(addr & TARGET_PAGE_MASK));
    thread_writes(false);
}

static bool pages_clean(uintptr_t start, size_t size)
{
    struct {
        PVOID va;
        SIZE_T size;
    } range = { (PVOID)start, size };
    ULONG state = VM_PAGE_CLEAN;

    return NtSetInformationVirtualMemory(GetCurrentProcess(),
                                         VM_PAGE_DIRTY_STATE, 1, &range,
                                         &state, sizeof(state)) >= 0;
}

/*
 * Pages written to often: their stores cost more tracked than their blocks
 * do checked.  A page written XT_TRACK_WRITES times within XT_TRACK_MS goes
 * back to checks for XT_TRACK_PAUSE_MS, twice as long each time after, up
 * to XT_TRACK_LEVELS doublings: a page written to for hours loses its units
 * ever more rarely, whose space isn't used again.  By hash, a page a slot;
 * under the mmap lock, but for wants(), which reads it under a
 * translation's hold.
 */
#define XT_TRACK_BITS       10
#define XT_TRACK_LEVELS     14

typedef struct {
    vaddr page;
    uint64_t since, until;      /* get_clock()'s; until: 0 if not paused */
    unsigned writes;
    unsigned level;
    bool declined;              /* it can't be tracked, by what it is */
} TrackPage;

static TrackPage pages[1 << XT_TRACK_BITS];
static uint64_t ns_window, ns_pause;
static unsigned writes_max;

static TrackPage *page_slot(vaddr page)
{
    return &pages[(uint32_t)((page >> TARGET_PAGE_BITS) * 0x9e3779b1u) >>
                  (32 - XT_TRACK_BITS)];
}

static bool track_wants(vaddr page)
{
    const TrackPage *s = page_slot(page);

    return s->page != page || !s->until;
}

/* PAGE goes back to checks for a while.  Under the mmap lock. */
static void page_pause(TrackPage *s, uint64_t now)
{
    s->until = now + (ns_pause << s->level);
    s->level = MIN(s->level + 1, XT_TRACK_LEVELS);
    s->writes = 0;
    xt_track_stats.paused++;
}

static void page_written(vaddr page)
{
    TrackPage *s = page_slot(page);
    uint64_t now = get_clock();

    if (s->page != page) {
        if (s->until) {
            /* Another's, still paused: this one is simply not counted. */
            return;
        }
        *s = (TrackPage) { .page = page, .since = now };
    }
    if (s->until) {
        return;
    }
    if (now - s->since > ns_window) {
        s->since = now;
        s->writes = 0;
    }
    if (++s->writes >= writes_max) {
        page_pause(s, now);
    }
}

/*
 * The pages whose pause has ended lose their translations, which check
 * their code, for new ones on a tracked page; one that couldn't be tracked
 * keeps them, and is asked about again at its next translation.  Every
 * 20 ms or so: on a thread of the x64 module's own; in the other, at the
 * guest's system calls, and while the pages' own code runs (track_poll),
 * which may be a loop that makes none.  At a system call the thread is in
 * Windows' hands, where another may terminate it at any point: an adapter
 * scope keeps it from ending with the locks held.
 */
static uint64_t tick_seen;

static bool tick_due(uint64_t *now)
{
    static uint64_t next;

    if (!tracking || qatomic_read(&xt_track_stats.paused) == tick_seen) {
        return false;
    }
    *now = get_clock();
    if (*now < qatomic_read(&next)) {
        return false;
    }
    qatomic_set(&next, *now + 20 * SCALE_MS);
    return true;
}

static void tick_pages(uint64_t now)
{
    WITH_MMAP_LOCK_GUARD() {
        uint64_t ended = xt_track_stats.resumed;

        for (int i = 0; i < ARRAY_SIZE(pages); i++) {
            TrackPage *s = &pages[i];

            if (s->until && now >= s->until) {
                s->until = 0;
                s->since = now;
                if (!s->declined) {
                    xt_invalidate(s->page, TARGET_PAGE_SIZE);
                }
                ended++;
            }
        }
        qatomic_set(&xt_track_stats.resumed, ended);
        tick_seen = ended;
    }
}

void xt_track_tick(void)
{
    uint64_t now;

    if (tick_due(&now)) {
#ifdef TARGET_X86_64
        xt_rcu_ensure();
        tick_pages(now);
#else
        bool began = xt_adapter_begin();

        tick_pages(now);
        xt_adapter_end(began);
#endif
    }
}

#ifndef TARGET_X86_64
/* In the engine, whose threads aren't terminated there: no scope. */
static void track_poll(void)
{
    uint64_t now;

    if (tick_due(&now)) {
        tick_pages(now);
    }
}
#endif

static bool track_page(vaddr page)
{
    MEMORY_BASIC_INFORMATION mbi;
    TrackPage *s;

    if (!track_wants(page)) {
        return false;
    }
    if (!xt_page_image(page) &&
        NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)page, 0,
                             &mbi, sizeof(mbi), NULL) >= 0 &&
        mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
        mbi.Protect == PAGE_EXECUTE_READWRITE &&
        pages_clean(page, TARGET_PAGE_SIZE)) {
        xt_track_stats.tracked++;
        return true;
    }
    /* Such as a view, which may be written to through another: later. */
    s = page_slot(page);
    if (!s->until) {
        *s = (TrackPage) { .page = page, .declined = true };
        page_pause(s, get_clock() + NANOSECONDS_PER_SECOND);
    }
    return false;
}

/*
 * A store to a tracked page, before it is retried: the page's translations
 * go (page_unprotect, whose result this is, or 1), and only then may
 * stores through, all under the mmap lock.  CS and PC as page_unprotect's.
 */
int xt_track_write(CPUState *cs, vaddr addr, uintptr_t pc)
{
    int r = 0;

    mmap_lock();
    if (addr <= guest_addr_max) {
        r = page_unprotect(cs, addr, pc);
    }
    page_dirty(addr);
    xt_track_stats.writes++;
    if (r) {
        page_written(addr & TARGET_PAGE_MASK);
    } else {
        xt_track_stats.foreign++;
    }
    mmap_unlock();
    return r ? r : 1;
}

/*
 * The kernel wrote to the range: while another process does, its writes
 * and changes of protection may go on after the note of the first, and
 * leave a page tracked again meanwhile without its tracking and without
 * another note.  So its pages are checked for a while first, whatever
 * pause of another page's that ends: that one's translations check their
 * code until they go.  Under the mmap lock.
 */
void xt_track_noted(vaddr start, vaddr last)
{
    for (vaddr p = start & TARGET_PAGE_MASK; p <= last;
         p += TARGET_PAGE_SIZE) {
        TrackPage *s = page_slot(p);

        if (s->page != p) {
            if (s->until) {
                qatomic_set(&xt_track_stats.resumed,
                            xt_track_stats.resumed + 1);
            }
            *s = (TrackPage) { .page = p };
        }
        if (!s->until) {
            page_pause(s, get_clock());
        }
        if (p + TARGET_PAGE_SIZE < p) {
            break;
        }
    }
}

typedef struct {
    vaddr start, last;          /* the range asked about */
    vaddr bad, bad_last;        /* the first run in it Windows refused */
} TrackAgain;

static int track_again(void *opaque, vaddr start, vaddr end, int flags)
{
    TrackAgain *a = opaque;

    if ((flags & (PAGE_WRITE_ORG | PAGE_WRITE)) == PAGE_WRITE_ORG &&
        end - 1 >= a->start && start <= a->last) {
        start = MAX(start, a->start);
        end = MIN(end - 1, a->last);
        if (!pages_clean(start, end - start + 1)) {
            a->bad = start;
            a->bad_last = end;
            return 1;
        }
    }
    return 0;
}

/*
 * The range's code is being flushed.  Another process flushes what it has
 * written, which Windows may not have noted, and which ends the tracking:
 * its tracked pages are again, one by one where Windows refuses several at
 * once, and one it refuses isn't tracked any more.  Under the mmap lock,
 * before their translations go.
 */
void xt_track_flushed(vaddr start, vaddr last)
{
    TrackAgain a = { start & TARGET_PAGE_MASK, last | ~TARGET_PAGE_MASK };

    if (!tracking) {
        return;
    }
    while (walk_memory_regions(&a, track_again)) {
        for (vaddr p = a.bad; p < a.bad_last; p += TARGET_PAGE_SIZE) {
            if (!pages_clean(p, TARGET_PAGE_SIZE)) {
                page_unprotect(NULL, p, 0);
            }
        }
        if (a.bad_last >= a.last) {
            break;
        }
        a.start = a.bad_last + 1;
    }
}

bool xt_track_fault(const EXCEPTION_RECORD *er)
{
    return switched && er->ExceptionCode == STATUS_IN_PAGE_ERROR &&
           er->NumberParameters >= 3 && er->ExceptionInformation[0] == 1 &&
           (uint32_t)er->ExceptionInformation[2] == STATUS_WRITE_TO_EXEC;
}

/*
 * The engine's own code buffers are tracked too until first written, as
 * all such memory: the pages about to be written, up to 64 KiB, at once.
 */
bool xt_track_own(uintptr_t addr)
{
    uintptr_t p = addr & TARGET_PAGE_MASK, end = (p | 0xffff) + 1;

    if (!in_code_gen_buffer((const void *)addr) && !xt_direct_pc(addr)) {
        return false;
    }
    thread_writes(true);
    while (p < end && touch((void *)p)) {
        p += TARGET_PAGE_SIZE;
    }
    thread_writes(false);
    qatomic_inc(&xt_track_stats.own);
    return true;
}

/* The page the start-up test had the kernel write to, once noted. */
static uintptr_t note_page;

/* The kernel, or another process, wrote to the range. */
bool xt_track_note(uintptr_t addr)
{
    if (note_page && (addr & TARGET_PAGE_MASK) == note_page) {
        note_page = 0;
        return true;
    }
    if (tracking) {
        qatomic_inc(&xt_track_stats.notes);
    }
    return false;
}

/*
 * The queue of notes for this process's emulator: its list's head, a word
 * that is 0 if there is none, at the place this Windows has it.
 */
static char *read_ptr(char *at)
{
    char *p = NULL;
    SIZE_T got;

    return NtReadVirtualMemory(GetCurrentProcess(), at, &p, sizeof(p),
                               &got) >= 0 ? p : NULL;
}

static const uint32_t *work_head(void)
{
    uint32_t v;
    SIZE_T got;
#ifdef TARGET_X86_64
    char *p = (char *)NtCurrentTeb()->ProcessEnvironmentBlock;

    p = read_ptr(p + 0x338);
    p = p ? read_ptr(p + 0x10) : NULL;
#else
    /* WOW64INFO, in the TEB's slot 10: its CrossProcessWorkList. */
    char *p = read_ptr((char *)&xt_tls_slots(NtCurrentTeb())[10]);

    p = p ? read_ptr(p + 0x18) : NULL;
#endif
    return p && NtReadVirtualMemory(GetCurrentProcess(), p + 8, &v, sizeof(v),
                                    &got) >= 0 ? (uint32_t *)(p + 8) : NULL;
}

#ifndef TARGET_X86_64
/*
 * What Windows has a thread of a 32-bit process call when the kernel has
 * written to a tracked page: ACK, to clear a bit in the thread's CPU area
 * so that it is told again.  The queue is looked at at the next system
 * call; nothing of the engine's is used here, which this may interrupt.
 */
typedef NTSTATUS WINAPI GetCpuAreaInfoFn(void *, ULONG, void *);
static GetCpuAreaInfoFn *p_RtlWow64GetCpuAreaInfo;

static void WINAPI track_signal(void *arg, BOOLEAN ack)
{
    struct {
        void *context[5];
        uint8_t *pending;
        void *rest[4];
    } area = { };

    if (ack && p_RtlWow64GetCpuAreaInfo(xt_tls_slots(NtCurrentTeb())[1], 0,
                                        &area) >= 0 && area.pending) {
        qatomic_and(area.pending, (uint8_t)~1);
    }
}
#endif

static uint64_t env_number(const WCHAR *name, uint64_t def)
{
    WCHAR w[24];
    size_t n = 0;
    uint64_t v = 0;

    if (!xt_env(name, w, ARRAY_SIZE(w), &n) || !n) {
        return def;
    }
    for (size_t i = 0; i < n && w[i] >= '0' && w[i] <= '9'; i++) {
        v = v * 10 + w[i] - '0';
    }
    return v;
}

/*
 * Turn the tracking on, and see that it does what this file needs of it on
 * a page of its own: a store refused, for the reason expected, until an
 * allowed one; and the kernel's write done and queued.
 */
static bool track_try(void)
{
#ifdef TARGET_X86_64
    ManageWrites m = { PROCESS_WRITES_TRACKED, NULL };
#else
    ManageWrites m = { PROCESS_WRITES_TRACKED, track_signal };
#endif
    const uint32_t *head;
    PVOID p = NULL;
    SIZE_T size = TARGET_PAGE_SIZE, got;
    const char *why = NULL;
    static char refused[24];
    uint64_t v = 0x1234;
    NTSTATUS st;

#ifndef TARGET_X86_64
    p_RtlWow64GetCpuAreaInfo =
        (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                               "RtlWow64GetCpuAreaInfo");
    if (!p_RtlWow64GetCpuAreaInfo) {
        track_why_not = "no RtlWow64GetCpuAreaInfo";
        return false;
    }
#endif
    if (NtAllocateVirtualMemory(GetCurrentProcess(), &p, 0, &size,
                                MEM_RESERVE | MEM_COMMIT,
                                PAGE_EXECUTE_READWRITE) < 0) {
        return false;
    }
    /* Before the switch, after which the page would count as tracked. */
    *(uint64_t *)p = 0;
    st = NtSetInformationProcess(GetCurrentProcess(),
                                 (PROCESSINFOCLASS)PROCESS_WRITES_TO_EXEC,
                                 &m, sizeof(m));
    if (st < 0) {
        why = refused;
        snprintf(refused, sizeof(refused), "refused (%x)", (unsigned)st);
    }
    switched = !why;
    if (why) {
        /* Nothing to try. */
    } else if (!pages_clean((uintptr_t)p, TARGET_PAGE_SIZE)) {
        why = "a page refused";
    } else if (touch(p) || touch_why != STATUS_WRITE_TO_EXEC) {
        why = "a store not reported";
    } else {
        thread_writes(true);
        touch_why = 0;
        if (!touch(p)) {
            why = "an allowed store refused";
        }
        thread_writes(false);
    }
    if (!why && !touch(p)) {
        why = "a store refused after an allowed one";
    }
    head = work_head();
    if (!why && !head) {
        why = "no queue";
    }
    if (!why) {
        xt_work();
        note_page = pages_clean((uintptr_t)p, TARGET_PAGE_SIZE) ?
                    (uintptr_t)p : 1;
        if (NtReadVirtualMemory(GetCurrentProcess(), &v, p, sizeof(v),
                                &got) < 0 || *(uint64_t *)p != v || !*head) {
            why = "the kernel's write not queued";
        } else {
            xt_work();
            why = note_page ? "the kernel's write not noted" :
                  *head ? "the queue not emptied" : NULL;
        }
        note_page = 0;
    }
    if (!why && env_number(L"XTAJIT_TRACK_FAIL", 0)) {
        why = "told to fail";
    }
    size = 0;
    NtFreeVirtualMemory(GetCurrentProcess(), &p, &size, MEM_RELEASE);
    if (why) {
        g_autofree char *line = g_strdup_printf("smc=track: %s\n", why);

        track_why_not = why;
        xt_log_text(line);
        return false;
    }
    qatomic_set(&xt_work_head, head);
    qatomic_set(&xt_work_seen, true);
    qatomic_set(&tracking, true);
    return true;
}

static bool track_start(void)
{
    if (xt_native_harness || !xt_work) {
        return false;
    }
#ifdef TARGET_X86_64
    return track_try();
#else
    /* wow64.dll makes the queue once the module is up: xt_track_late(). */
    return true;
#endif
}

#ifndef TARGET_X86_64
/*
 * Before the process's first guest instruction: other threads that come
 * meanwhile wait for the outcome.
 */
void xt_track_late(void)
{
    static uint32_t state;      /* 0: not yet; 1: being tried; 2: done */

    if (qatomic_load_acquire(&state) == 2) {
        return;
    }
    if (qatomic_cmpxchg(&state, 0, 1) == 0) {
        if (tcg_smc_track && !track_try()) {
            tcg_smc_track = false;
        }
        qatomic_store_release(&state, 2);
        return;
    }
    while (qatomic_load_acquire(&state) != 2) {
        NtYieldExecution();
    }
}
#endif

static const TCGSmcTracker tracker = {
    .start = track_start,
    .wants = track_wants,
    .track = track_page,
#ifndef TARGET_X86_64
    .poll = track_poll,
#endif
};

void xt_track_init(void)
{
    writes_max = env_number(L"XTAJIT_TRACK_WRITES", 16);
    ns_window = env_number(L"XTAJIT_TRACK_MS", 10) * SCALE_MS;
    ns_pause = env_number(L"XTAJIT_TRACK_PAUSE", 20) * SCALE_MS;
    tcg_smc_tracker = &tracker;
}

void xt_track_report(void)
{
    const XtTrackStats *s = &xt_track_stats;

    if (tracking) {
        fprintf(stderr, "track: %" PRIu64 " pages tracked, %" PRIu64
                " stores (%" PRIu64 " to no translations' page), %" PRIu64
                " blocks of our own, %" PRIu64 " notes, %" PRIu64
                " pauses, %" PRIu64 " ended\n", s->tracked, s->writes,
                s->foreign, s->own, s->notes, s->paused, s->resumed);
    } else if (track_why_not) {
        fprintf(stderr, "track: off: %s\n", track_why_not);
    }
}
