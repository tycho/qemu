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
#include "qemu/bitmap.h"
#include "qemu/timer.h"
#include "exec/mmap-lock.h"
#include "exec/page-protection.h"
#include "user/page-protection.h"
#include "tcg/tcg.h"
#include "tcg/startup.h"
#include "accel/tcg/internal-common.h"
#include "xtajit.h"

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);
NTSTATUS NTAPI NtSetInformationVirtualMemory(HANDLE, int, ULONG_PTR, PVOID,
                                             PVOID, ULONG);
NTSTATUS NTAPI NtYieldExecution(void);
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
 * The threads being told now.  Windows empties the queue first, and then
 * delivers what it held, under its lock all the while: a thread that finds
 * the queue empty has yet to wait for what another is being told
 * (xt_work_due).  It waits for that without being counted itself: counted,
 * it would have every thread that comes meanwhile ask too, and enough
 * threads would keep each other at the lock for good.
 */
uint32_t xt_work_busy;

void xt_work_ask(void)
{
    if (!xt_work) {
        return;
    }
    if (qatomic_read(&xt_work_seen) && !qatomic_load_acquire(xt_work_head)) {
        for (int i = 0; i < 116; i++) {
            if (!qatomic_load_acquire(&xt_work_busy)) {
                return;
            }
            if (i < 100) {
                cpu_relax();
            } else {
                NtYieldExecution();
            }
        }
        /*
         * It takes long, or a thread was terminated while counted, which
         * leaves the count up for good: wait at the lock.
         */
    }
    qatomic_inc(&xt_work_busy);
    xt_work();
    qatomic_dec(&xt_work_busy);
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
 * ever more rarely, whose space isn't used again.  By hash, a page in one
 * of its set's slots: a program may have ten thousand such pages, and each
 * needs its own record, or it is tracked again after every store.  Under
 * the mmap lock, but for wants(), whose answer is a hint.
 */
#define XT_TRACK_BITS       14
#define XT_TRACK_WAYS       4
#define XT_TRACK_LEVELS     14

typedef struct {
    vaddr page;
    uint64_t since, until;      /* get_clock()'s; until: 0 if not paused */
    unsigned writes;
    unsigned level;
    bool declined;              /* it can't be tracked, by what it is */
    bool noted;                 /* paused for a note (xt_track_noted) */
} TrackPage;

static TrackPage pages[XT_TRACK_WAYS << XT_TRACK_BITS];
static DECLARE_BITMAP(pages_paused, XT_TRACK_WAYS << XT_TRACK_BITS);
static uint64_t ns_window, ns_pause;
static unsigned writes_max;

/* PAGE's set. */
static TrackPage *page_set(vaddr page)
{
    return &pages[XT_TRACK_WAYS *
                  ((uint32_t)((page >> TARGET_PAGE_BITS) * 0x9e3779b1u) >>
                   (32 - XT_TRACK_BITS))];
}

/* PAGE's record, or NULL. */
static TrackPage *page_find(vaddr page)
{
    TrackPage *s = page_set(page);

    for (int i = 0; i < XT_TRACK_WAYS; i++) {
        if (s[i].page == page) {
            return &s[i];
        }
    }
    return NULL;
}

/* The pause of S, which has one, is over. */
static void pause_end(TrackPage *s)
{
    s->until = 0;
    s->noted = false;
    clear_bit(s - pages, pages_paused);
    qatomic_set(&xt_track_stats.resumed, xt_track_stats.resumed + 1);
}

/* How much S is needed, the least first: see page_get. */
static int page_rank(const TrackPage *s)
{
    return !s->until ? 0 : s->declined ? 1 : !s->noted ? 2 : 3;
}

/*
 * PAGE's record, a new one if it has none, in place of the least needed of
 * the set's: one that isn't paused, of these the one whose count started
 * first; then a page's that couldn't be tracked; then one paused for its
 * stores; the pause that ends first of either.  A page that loses its pause
 * is only slower (its checked translations stay), but not one paused for a
 * note, which must stay checked: its record gives way to another note's
 * alone (NOTED), and otherwise NULL is returned.
 */
static TrackPage *page_get(vaddr page, uint64_t now, bool noted)
{
    TrackPage *set = page_set(page), *s = page_find(page);

    if (s) {
        return s;
    }
    s = set;
    for (int i = 1; i < XT_TRACK_WAYS; i++) {
        TrackPage *o = &set[i];
        int d = page_rank(o) - page_rank(s);

        if (d < 0 || (!d && (o->until ? o->until < s->until
                                      : o->since < s->since))) {
            s = o;
        }
    }
    if (s->noted && !noted) {
        return NULL;
    }
    if (s->until) {
        pause_end(s);
    }
    *s = (TrackPage) { .page = page, .since = now };
    return s;
}

static bool track_wants(vaddr page)
{
    const TrackPage *s = page_find(page);

    return !s || !s->until;
}

/*
 * Writable pages of images are tracked once their code is hot: until then
 * its translations check it, which lets the cache keep them, and copy
 * protection may run hundreds of megabytes of such code once.  By hash, a
 * page a slot: one that loses its slot is hot again soon if it is.  Under
 * the mmap lock.
 *
 * Checked code works on them, so they go back to it sooner than other
 * pages, and for longer: written XT_IMAGE_WRITES times within XT_IMAGE_NS,
 * for that long at first.
 */
#define XT_HOT_BITS         16
#define XT_IMAGE_WRITES     2
#define XT_IMAGE_NS         NANOSECONDS_PER_SECOND

static vaddr hot_pages[1 << XT_HOT_BITS];
static bool track_images;

static vaddr *hot_slot(vaddr page)
{
    return &hot_pages[(uint32_t)((page >> TARGET_PAGE_BITS) * 0x9e3779b1u) >>
                      (32 - XT_HOT_BITS)];
}

/* PAGE goes back to checks for a while.  Under the mmap lock. */
static void page_pause(TrackPage *s, uint64_t now)
{
    uint64_t pause = *hot_slot(s->page) == s->page ? XT_IMAGE_NS : ns_pause;

    s->until = now + (pause << s->level);
    set_bit(s - pages, pages_paused);
    s->level = MIN(s->level + 1, XT_TRACK_LEVELS);
    s->writes = 0;
    xt_track_stats.paused++;
}

static void page_written(vaddr page)
{
    uint64_t now = get_clock();
    TrackPage *s = page_get(page, now, false);
    bool image = *hot_slot(page) == page;

    if (!s || s->until) {
        return;
    }
    if (now - s->since > (image ? XT_IMAGE_NS : ns_window)) {
        s->since = now;
        s->writes = 0;
    }
    if (++s->writes >= (image ? XT_IMAGE_WRITES : writes_max)) {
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
        for (long i = find_first_bit(pages_paused, ARRAY_SIZE(pages));
             i < ARRAY_SIZE(pages);
             i = find_next_bit(pages_paused, ARRAY_SIZE(pages), i + 1)) {
            TrackPage *s = &pages[i];

            if (now >= s->until) {
                pause_end(s);
                s->since = now;
                if (!s->declined) {
                    xt_invalidate(s->page, TARGET_PAGE_SIZE);
                }
            }
        }
        tick_seen = xt_track_stats.resumed;
    }
}

/*
 * TCG's blocks are linked, and a loop in them asks for no unit: once there
 * are translations of images' writable pages, the running threads are asked
 * out every XT_SAMPLE_NS, by the x64 module's own thread (sample_ask) or,
 * in the other, by the pages' own code (track_poll), and where each was is
 * a sample (xt_track_sample, before it goes on).  A page is hot at its
 * XT_HOT_SAMPLES-th in XT_SAMPLE_ROUND asks.  It goes on to the process's
 * end: code translated long ago may become hot at any time.
 */
#define XT_SAMPLE_NS        (20 * SCALE_MS)
#define XT_SAMPLE_ROUND     64
#define XT_HOT_SAMPLES      3

bool xt_track_sampling;
static uint64_t sample_seen[256];   /* page | samples; one may be lost */
static unsigned sample_asks;

static bool sample_due(void)
{
    static uint64_t next;
    uint64_t now;

    if (!qatomic_read(&xt_track_sampling)) {
        return false;
    }
    now = get_clock();
    if (now < qatomic_read(&next)) {
        return false;
    }
    qatomic_set(&next, now + XT_SAMPLE_NS);
    if (qatomic_fetch_inc(&sample_asks) % XT_SAMPLE_ROUND == 0) {
        for (int i = 0; i < ARRAY_SIZE(sample_seen); i++) {
            qatomic_set(&sample_seen[i], 0);
        }
    }
    return true;
}

void xt_track_sample(XtThread *t, vaddr pc)
{
    vaddr page = pc & TARGET_PAGE_MASK;
    uint64_t *s = &sample_seen[(page >> TARGET_PAGE_BITS) %
                               ARRAY_SIZE(sample_seen)];
    uint64_t v = qatomic_read(s);
    unsigned asks = qatomic_read(&sample_asks);

    if (t->sample_seen == asks) {
        return;     /* asked out for something else */
    }
    t->sample_seen = asks;
    qatomic_inc(&xt_track_stats.sampled);
    xt_wc_sample(t, pc);
    v = (v & TARGET_PAGE_MASK) == page ? v + 1 : page | 1;
    if ((v & ~TARGET_PAGE_MASK) >= XT_HOT_SAMPLES) {
        xt_direct_page_hot(page);
        v = page;
    }
    qatomic_set(s, v);
}

#ifdef TARGET_X86_64
static void sample_ask(void)
{
    CPUState *cs;

    if (sample_due()) {
        cpu_list_lock();
        CPU_FOREACH(cs) {
            /* One in native code would only be asked out as it returns. */
            if (qatomic_read(&cs->running)) {
                cpu_exit(cs);
            }
        }
        cpu_list_unlock();
    }
}
#endif

void xt_track_tick(void)
{
    uint64_t now;

#ifdef TARGET_X86_64
    sample_ask();
#endif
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
    if (sample_due()) {
        cpu_exit(xt_self->cpu);
    }
}
#endif

/*
 * Whether PAGE, of an image, is this process's alone: not copied yet, or
 * its own copy.  A page of a shared section may be written by another
 * process, which Windows doesn't report.
 */
static bool page_own(vaddr page)
{
    struct {                    /* MEMORY_WORKING_SET_EX_INFORMATION */
        void *va;
        uint64_t attrs;         /* valid: 0, protection: 14:4, shared: 15 */
    } ws = { (void *)(uintptr_t)page };
    unsigned prot;

    if (NtQueryVirtualMemory(GetCurrentProcess(), NULL,
                             4 /* MemoryWorkingSetExInformation */, &ws,
                             sizeof(ws), NULL) < 0 || !(ws.attrs & 1)) {
        return false;
    }
    prot = extract64(ws.attrs, 4, 11);
    return prot == PAGE_EXECUTE_WRITECOPY ||
           (prot == PAGE_EXECUTE_READWRITE && !extract64(ws.attrs, 15, 1));
}

/*
 * Code on PAGE, a writable one of an image, is hot: true if its next
 * translation is to try to have it tracked, for the caller to drop those
 * there are.
 */
bool xt_track_ask(vaddr page)
{
    TrackPage *s = page_find(page);

    if (!track_images || !tcg_smc_track || !qatomic_read(&tracking) ||
        !page_own(page)) {
        return false;
    }
    if (s && s->until) {
        if (!s->declined || *hot_slot(page) == page) {
            return false;
        }
        /* Declined before it was hot. */
        pause_end(s);
    }
    *hot_slot(page) = page;
    xt_track_stats.hot++;
    return true;
}

static bool page_private(vaddr page)
{
    MEMORY_BASIC_INFORMATION mbi;

    return NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)page,
                                0, &mbi, sizeof(mbi), NULL) >= 0 &&
           mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
           mbi.Protect == PAGE_EXECUTE_READWRITE;
}

static bool track_page(vaddr page)
{
    TrackPage *s = page_find(page);
    uint64_t now;
    bool image;

    if (!track_wants(page)) {
        return false;
    }
    /* Asked each time: another mapping may have taken the image's place. */
    image = xt_page_image(page);
    if ((image ? *hot_slot(page) == page && page_own(page)
               : page_private(page)) &&
        pages_clean(page, TARGET_PAGE_SIZE)) {
        if (s && s->declined) {
            /* Refusals don't count towards the pauses for writes. */
            *s = (TrackPage) { .page = page };
        }
        xt_track_stats.tracked++;
        return true;
    }
    if (image && track_images && tcg_direct && tcg_direct_checked) {
        qatomic_set(&xt_track_sampling, true);
    }
    /* Such as a view, which may be written to through another: later. */
    now = get_clock();
    s = page_get(page, now, false);
    if (s) {
        *s = (TrackPage) { .page = page, .since = now, .declined = true };
        page_pause(s, now + NANOSECONDS_PER_SECOND);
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
        uint64_t now = get_clock();
        TrackPage *s = page_get(p, now, true);

        if (s->declined) {
            if (s->until) {
                pause_end(s);
            }
            *s = (TrackPage) { .page = p, .since = now };
        }
        if (!s->until) {
            page_pause(s, now);
        }
        s->noted = true;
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
    while (walk_memory_regions_in(&a, track_again, a.start, a.last)) {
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
    track_images = env_number(L"XTAJIT_TRACK_IMAGE", 1);
    tcg_smc_tracker = &tracker;
}

void xt_track_report(void)
{
    const XtTrackStats *s = &xt_track_stats;

    if (tracking) {
        fprintf(stderr, "track: %" PRIu64 " pages tracked, %" PRIu64
                " stores (%" PRIu64 " to no translations' page), %" PRIu64
                " blocks of our own, %" PRIu64 " notes, %" PRIu64
                " pauses, %" PRIu64 " ended, %" PRIu64 " samples, %" PRIu64
                " images' pages found hot\n", s->tracked, s->writes, s->foreign,
                s->own, s->notes, s->paused, s->resumed, s->sampled, s->hot);
    } else if (track_why_not) {
        fprintf(stderr, "track: off: %s\n", track_why_not);
    }
}
