/*
 * xtajit: what both CPU modules do about the guest's memory as Windows
 * reports changes to it, and what they tell Windows of the processor.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "hw/core/cpu.h"
#include "cpu.h"
#include "exec/mmap-lock.h"
#include "exec/page-protection.h"
#include "user/page-protection.h"
#include "accel/tcg/internal-common.h"
#include "xtajit.h"

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);

/*
 * Put back the guard on ADDR's page, which a read by the engine itself
 * took (Windows removes it as it raises the fault).  Under mmap_lock, as
 * every protection change the engine makes (a translation's, with
 * x-partrans, under its mutex alone), so none of those comes between the
 * query and the change.  Not atomic otherwise: a change by another thread
 * natively or by another process between the two is overwritten, and
 * another access in between finds no guard.  False if the guard couldn't
 * be put back.
 */
bool xt_guard_restore(vaddr addr)
{
    MEMORY_BASIC_INFORMATION mbi;
    PVOID base = (PVOID)(uintptr_t)(addr & TARGET_PAGE_MASK);
    SIZE_T size = TARGET_PAGE_SIZE;
    ULONG old;
    bool ok;

    mmap_lock();
    ok = NtQueryVirtualMemory(GetCurrentProcess(), base, 0, &mbi,
                              sizeof(mbi), NULL) >= 0 &&
         mbi.State == MEM_COMMIT &&
         NtProtectVirtualMemory(GetCurrentProcess(), &base, &size,
                                mbi.Protect | PAGE_GUARD, &old) >= 0;
    mmap_unlock();
    return ok;
}

/* The first page in the range that QEMU write-protected. */
int xt_find_protected(void *opaque, vaddr start, vaddr end, int flags)
{
    XtUnprotect *u = opaque;

    if (!(flags & PAGE_WRITE_ORG) || (flags & PAGE_WRITE) ||
        end - 1 < u->start || start > u->last) {
        return 0;
    }
    u->found = MAX(start, u->start);
    return 1;
}

/*
 * Whether PAGE is a mapped image's.  Not asked of the page itself, whose
 * basic information has the length of the run of pages like it: Windows
 * finds that page by page, a millisecond in an image with 250 MiB of code.
 * An allocation is of one type, and its base comes without such a walk; an
 * image's headers, there, are a short run.
 */
bool xt_page_image(vaddr page)
{
    struct {                    /* WIN32_MEMORY_REGION_INFORMATION */
        void *base;
        ULONG protect, flags;
        SIZE_T size, commit;
    } region;
    MEMORY_BASIC_INFORMATION mbi;
    void *at = (void *)(uintptr_t)page;

    if (NtQueryVirtualMemory(GetCurrentProcess(), at,
                             3 /* MemoryRegionInformation */, &region,
                             sizeof(region), NULL) >= 0) {
        at = region.base;
    }
    return NtQueryVirtualMemory(GetCurrentProcess(), at, 0, &mbi,
                                sizeof(mbi), NULL) >= 0 &&
           mbi.Type == MEM_IMAGE;
}

/* An image's writable page has the copying kind until it is copied. */
static ULONG prot_kind(ULONG prot)
{
    switch (prot & 0xff) {
    case PAGE_WRITECOPY:
        return PAGE_READWRITE;
    case PAGE_EXECUTE_WRITECOPY:
        return PAGE_EXECUTE_READWRITE;
    default:
        return prot & 0xff;
    }
}

/*
 * Memory notifications.  QEMU's page flags for the range are dropped
 * (with the translations of executable pages) and refilled from Windows
 * when next probed (xt_mem_refresh):
 * - after a change that keeps the range the caller's (an allocation, a
 *   protection change, a view mapped): Windows' protection is then what
 *   the caller asked for, except on pages QEMU write-protected since for
 *   their new translations.  Those keep their flags: dropping them would
 *   lose that the protection is QEMU's, and the next write would be the
 *   guest's fault;
 * - before a free or an unmap, while the range is still the caller's:
 *   after it, another thread may have it already.
 */
static bool protected_since(vaddr page, ULONG prot)
{
    MEMORY_BASIC_INFORMATION mbi;

    return NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)page,
                                0, &mbi, sizeof(mbi), NULL) >= 0 &&
           prot_kind(mbi.Protect) != prot_kind(prot);
}

void xt_mem_forget(int kind, ULONG prot, vaddr start, vaddr len)
{
    vaddr from, last;
    bool began, keep = kind == 1 || kind == 2 || kind == 4;

    if (xt_tls_ready() && xt_self) {
        xt_event(xt_self, XT_EV_MEMNOTE, (uint64_t)kind << 56 |
                 (uint64_t)(prot & 0xffffff) << 32 | (len & 0xffffffff),
                 start);
    }
    if (!len || start > guest_addr_max) {
        return;
    }
    /* The module's own heap, never the guest's (runtime/heap.c). */
    if (xt_tls_ready() && xt_heap_own_op()) {
        return;
    }
    from = start & TARGET_PAGE_MASK;
    last = MIN(start + len - 1, (vaddr)guest_addr_max) | ~TARGET_PAGE_MASK;
    began = xt_adapter_begin();
    mmap_lock();
    xt_cache_forget(kind, from, last);
    if (kind != 2) {
        xt_volmeta_forget(from, last);
    }
    xt_wc_forget(from, last);
    while (keep && from <= last) {
        XtUnprotect u = { from, last };
        vaddr page;

        if (!walk_memory_regions_in(&u, xt_find_protected, u.start, u.last)) {
            break;
        }
        page = u.found & TARGET_PAGE_MASK;
        if (protected_since(page, prot)) {
            if (page > from) {
                page_set_flags(from, page - 1, 0, PAGE_VALID);
                xt_guest_prot_forget(from, page - 1);
            }
        } else {
            page_set_flags(from, page | ~TARGET_PAGE_MASK, 0, PAGE_VALID);
            xt_guest_prot_forget(from, page | ~TARGET_PAGE_MASK);
        }
        from = page + TARGET_PAGE_SIZE;
    }
    if (from <= last) {
        page_set_flags(from, last, 0, PAGE_VALID);
        xt_guest_prot_forget(from, last);
    }
    mmap_unlock();
    xt_adapter_end(began);
}

/* Translations of [start, start + len) go, as for a host write. */
static void invalidate(vaddr start, vaddr len)
{
    bool began = xt_adapter_begin();

    if (xt_tls_ready() && xt_self) {
        xt_event(xt_self, XT_EV_MEMNOTE, (uint64_t)6 << 56 |
                 (len & 0xffffffff), start);
    }

    if (tcg_smc_track && len && start <= guest_addr_max) {
        WITH_MMAP_LOCK_GUARD() {
            xt_track_flushed(start,
                             MIN(start + len - 1, (vaddr)guest_addr_max));
            xt_invalidate(start, len);
        }
    } else {
        xt_invalidate(start, len);
    }
    xt_adapter_end(began);
}

/*
 * Before the guest changes a protection, pages QEMU write-protected for
 * their translations get their write permission back (page_unprotect: the
 * translations go), so that the old protection Windows reports is the
 * guest's, not QEMU's.  Queries (NtQueryVirtualMemory) still see QEMU's.
 */
static void unprotect_range(vaddr start, vaddr len)
{
    XtUnprotect u = { start, MIN(start + len - 1, (vaddr)guest_addr_max) };

    bool began;

    if (!len || start > guest_addr_max) {
        return;
    }
    began = xt_adapter_begin();
    mmap_lock();
    while (walk_memory_regions_in(&u, xt_find_protected, u.start, u.last)) {
        page_unprotect(NULL, u.found, 0);
    }
    mmap_unlock();
    xt_adapter_end(began);
}

/*
 * A store by native code, outside the engine, into a page QEMU
 * write-protected for its translations: the page gets its write
 * permission back and its translations go (page_unprotect, as for a
 * guest write), so that the store can be retried.  False if QEMU hadn't
 * protected the page.
 */
bool xt_unprotect_for_native(vaddr addr)
{
    bool began, done;

    if (addr > guest_addr_max || tcg_smc_check) {
        return false;
    }
    began = xt_adapter_begin();
    done = page_unprotect(NULL, addr, 0) != 0;
    xt_adapter_end(began);
    return done;
}

/* The allocation ADDR is in: its base and extent. */
static vaddr allocation_extent(void *addr, vaddr *len)
{
    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t base, p;

    *len = 0;
    if (NtQueryVirtualMemory(GetCurrentProcess(), addr, 0, &mbi,
                             sizeof(mbi), NULL) < 0) {
        return 0;
    }
    base = (uintptr_t)mbi.AllocationBase;
    for (p = base;; p += mbi.RegionSize) {
        if (NtQueryVirtualMemory(GetCurrentProcess(), (void *)p, 0, &mbi,
                                 sizeof(mbi), NULL) < 0 ||
            (uintptr_t)mbi.AllocationBase != base) {
            break;
        }
    }
    *len = p - base;
    return base;
}

/*
 * The notifications both modules get, as Windows describes them: before
 * (AFTER false) and after a change, with its status.
 */
void xt_note_flush(const void *addr, SIZE_T len)
{
    /* No address: the whole process, as FlushInstructionCache's NULL. */
    if (!addr) {
        invalidate(0, (vaddr)guest_addr_max + 1);
        return;
    }
    invalidate((uintptr_t)addr, len);
}

/*
 * The kernel, or another process, wrote to the range.  Pages of it that
 * were tracked no longer are; the next translation tracks them again.
 */
void xt_note_dirty(void *addr, SIZE_T len)
{
    vaddr start = (uintptr_t)addr;

    if (tcg_smc_track && len && start <= guest_addr_max) {
        bool began = xt_adapter_begin();

        mmap_lock();
        unprotect_range(start, len);
        xt_track_noted(start, MIN(start + len - 1, (vaddr)guest_addr_max));
        mmap_unlock();
        xt_adapter_end(began);
    }
    xt_note_flush(addr, len);
}

void xt_note_alloc(void *addr, SIZE_T len, ULONG type, ULONG prot, BOOL after,
                   NTSTATUS status)
{
    if (after && !status && !(type & (MEM_RESET | MEM_RESET_UNDO))) {
        xt_mem_forget(1, prot, (uintptr_t)addr, len);
    }
}

void xt_note_protect(void *addr, SIZE_T len, ULONG prot, BOOL after,
                     NTSTATUS status)
{
    if (!after) {
        unprotect_range((uintptr_t)addr, len);
    } else if (!status) {
        xt_mem_forget(2, prot, (uintptr_t)addr, len);
    }
}

/* Before: a released allocation with no size given goes whole. */
void xt_note_free(void *addr, SIZE_T len, ULONG type, BOOL after,
                  NTSTATUS status)
{
    vaddr start = (uintptr_t)addr, n = len;

    if (after) {
        return;
    }
    if (!n && (type & MEM_RELEASE)) {
        start = allocation_extent(addr, &n);
    }
    xt_mem_forget(3, 0, start, n);
}

void xt_note_map(void *addr, SIZE_T len, ULONG prot)
{
    xt_mem_forget(4, prot, (uintptr_t)addr, len);
}

/* Before: the whole view. */
void xt_note_unmap(void *addr, BOOL after)
{
    vaddr start, len;

    if (!after) {
        start = allocation_extent(addr, &len);
        xt_mem_forget(5, 0, start, len);
    }
}

/*
 * Before: pages QEMU write-protected in the buffer get write back (their
 * translations go), or the kernel's write into them fails the read.
 */
void xt_note_read_file(void *addr, SIZE_T len, BOOL after, NTSTATUS status)
{
    if (!after) {
        unprotect_range((uintptr_t)addr, len);
    } else if (!status) {
        invalidate((uintptr_t)addr, len);
    }
}

/*
 * What CPUID says, for IsProcessorFeaturePresent in the guest's code, as
 * a mask of PF_ numbers: the leaves the guest reads, since OSXSAVE follows
 * CR4 rather than a feature word.  Windows on an x86 CPU also says that
 * MXCSR.DAZ (every CPU here has it) and int 0x29 (__fastfail) work.
 */
static uint64_t cpuid_features(CPUX86State *env)
{
    static const struct {
        uint8_t pf;
        uint8_t word;
        uint32_t bit;
    } map[] = {
        { PF_COMPARE_EXCHANGE_DOUBLE, 0, CPUID_CX8 },
        { PF_MMX_INSTRUCTIONS_AVAILABLE, 0, CPUID_MMX },
        { PF_XMMI_INSTRUCTIONS_AVAILABLE, 0, CPUID_SSE },
        { PF_3DNOW_INSTRUCTIONS_AVAILABLE, 2, CPUID_EXT2_3DNOW },
        { PF_RDTSC_INSTRUCTION_AVAILABLE, 0, CPUID_TSC },
        { PF_PAE_ENABLED, 0, CPUID_PAE },
        { PF_XMMI64_INSTRUCTIONS_AVAILABLE, 0, CPUID_SSE2 },
        { PF_SSE_DAZ_MODE_AVAILABLE, 0, CPUID_SSE2 },
        { PF_NX_ENABLED, 2, CPUID_EXT2_NX },
        { PF_SSE3_INSTRUCTIONS_AVAILABLE, 1, CPUID_EXT_SSE3 },
        { PF_COMPARE_EXCHANGE128, 1, CPUID_EXT_CX16 },
        { PF_RDWRFSGSBASE_AVAILABLE, 3, CPUID_7_0_EBX_FSGSBASE },
        { PF_RDRAND_INSTRUCTION_AVAILABLE, 1, CPUID_EXT_RDRAND },
        { PF_RDTSCP_INSTRUCTION_AVAILABLE, 2, CPUID_EXT2_RDTSCP },
        { PF_SSSE3_INSTRUCTIONS_AVAILABLE, 1, CPUID_EXT_SSSE3 },
        { PF_SSE4_1_INSTRUCTIONS_AVAILABLE, 1, CPUID_EXT_SSE41 },
        { PF_SSE4_2_INSTRUCTIONS_AVAILABLE, 1, CPUID_EXT_SSE42 },
        { PF_XSAVE_ENABLED, 1, CPUID_EXT_OSXSAVE },
        { PF_AVX2_INSTRUCTIONS_AVAILABLE, 3, CPUID_7_0_EBX_AVX2 },
        { PF_ERMS_AVAILABLE, 3, CPUID_7_0_EBX_ERMS },
        { PF_BMI2_INSTRUCTIONS_AVAILABLE, 3, CPUID_7_0_EBX_BMI2 },
        { PF_RDPID_INSTRUCTION_AVAILABLE, 4, CPUID_7_0_ECX_RDPID },
    };
    uint32_t words[5], max, unused;
    uint64_t m = 1ull << PF_FASTFAIL_AVAILABLE;

    cpu_x86_cpuid(env, 0, 0, &max, &unused, &unused, &unused);
    cpu_x86_cpuid(env, 1, 0, &unused, &unused, &words[1], &words[0]);
    cpu_x86_cpuid(env, 0x80000001, 0, &unused, &unused, &unused, &words[2]);
    /* Past the maximum leaf, CPUID answers the maximum's (qemu32: 4). */
    words[3] = words[4] = 0;
    if (max >= 7) {
        cpu_x86_cpuid(env, 7, 0, &unused, &words[3], &words[4], &unused);
    }
    for (int i = 0; i < ARRAY_SIZE(map); i++) {
        if (words[map[i].word] & map[i].bit) {
            m |= 1ull << map[i].pf;
        }
    }
    if ((words[1] & (CPUID_EXT_AVX | CPUID_EXT_OSXSAVE)) ==
        (CPUID_EXT_AVX | CPUID_EXT_OSXSAVE)) {
        m |= 1ull << PF_AVX_INSTRUCTIONS_AVAILABLE;
    }
    return m;
}

/*
 * The CPU model's features (xt_cpu_model), for the questions asked before
 * the first CPU exists: Windows asks x64 code's while the process starts,
 * and keeps the answers.  The first CPU's CPUID must say the same.
 */
#ifdef TARGET_X86_64
#define MODEL_FEATURES_64 (1ull << PF_RDWRFSGSBASE_AVAILABLE)
#else
#define MODEL_FEATURES_64 0
#endif
#define MODEL_FEATURES                                                   \
    (MODEL_FEATURES_64 |                                                 \
     1ull << PF_COMPARE_EXCHANGE_DOUBLE |                                \
     1ull << PF_MMX_INSTRUCTIONS_AVAILABLE |                             \
     1ull << PF_XMMI_INSTRUCTIONS_AVAILABLE |                            \
     1ull << PF_RDTSC_INSTRUCTION_AVAILABLE |                            \
     1ull << PF_PAE_ENABLED |                                            \
     1ull << PF_XMMI64_INSTRUCTIONS_AVAILABLE |                          \
     1ull << PF_SSE_DAZ_MODE_AVAILABLE |                                 \
     1ull << PF_FASTFAIL_AVAILABLE |                                     \
     1ull << PF_RDRAND_INSTRUCTION_AVAILABLE |                           \
     1ull << PF_NX_ENABLED |                                             \
     1ull << PF_SSE3_INSTRUCTIONS_AVAILABLE |                            \
     1ull << PF_COMPARE_EXCHANGE128 |                                    \
     1ull << PF_RDTSCP_INSTRUCTION_AVAILABLE |                           \
     1ull << PF_SSSE3_INSTRUCTIONS_AVAILABLE |                           \
     1ull << PF_SSE4_1_INSTRUCTIONS_AVAILABLE |                          \
     1ull << PF_SSE4_2_INSTRUCTIONS_AVAILABLE)
#define MODEL_FEATURES_AVX2                                              \
    (MODEL_FEATURES | 1ull << PF_XSAVE_ENABLED |                         \
     1ull << PF_AVX_INSTRUCTIONS_AVAILABLE |                             \
     1ull << PF_AVX2_INSTRUCTIONS_AVAILABLE |                            \
     1ull << PF_BMI2_INSTRUCTIONS_AVAILABLE)
#define MODEL_FEATURES_MAX                                               \
    (MODEL_FEATURES_AVX2 | 1ull << PF_RDPID_INSTRUCTION_AVAILABLE)

#ifdef TARGET_X86_64
/*
 * XTAJIT_CPU selects the x64 module's model (a development switch): max
 * or unset, the max model; avx2, the AVX2 model; sse, the SSE model.
 * Decided at the first question, which may come before the engine exists.
 */
XtCpuModel xt_cpu_x64_model(void)
{
    static const struct {
        const WCHAR *name;
        SIZE_T len;
    } names[] = {
        [XT_CPU_SSE] = { L"sse", 3 },
        [XT_CPU_AVX2] = { L"avx2", 4 },
        [XT_CPU_MAX] = { L"max", 3 },
    };
    static int model = -1;

    if (model < 0) {
        WCHAR w[8];
        size_t n = 0;
        int m = XT_CPU_MAX;

        if (xt_env(L"XTAJIT_CPU", w, ARRAY_SIZE(w), &n)) {
            m = XT_CPU_SSE;
            for (int i = 0; i < ARRAY_SIZE(names); i++) {
                if (n == names[i].len &&
                    !memcmp(w, names[i].name, n * sizeof(WCHAR))) {
                    m = i;
                }
            }
        }
        model = m;
    }
    return model;
}
#else
XtCpuModel xt_cpu_x64_model(void)
{
    return XT_CPU_SSE;
}
#endif

bool xt_cpu_avx(void)
{
    return xt_cpu_x64_model() != XT_CPU_SSE;
}

/* The model's answers, which Windows asks for before the first CPU exists. */
static uint64_t model_features(void)
{
    static const uint64_t features[] = {
        [XT_CPU_SSE] = MODEL_FEATURES,
        [XT_CPU_AVX2] = MODEL_FEATURES_AVX2,
        [XT_CPU_MAX] = MODEL_FEATURES_MAX,
    };

    return features[xt_cpu_x64_model()];
}

/*
 * The save state the module's contexts carry for the model: x87 and SSE,
 * and the YMM upper halves in the x64 module's AVX models.
 */
static uint64_t context_xstate(void)
{
    return XSTATE_FP_MASK | XSTATE_SSE_MASK |
           (xt_cpu_avx() ? XSTATE_YMM_MASK : 0);
}

/*
 * Whether the first CPU says what the module told Windows before it
 * existed, and has no state Windows' contexts would lose: XCR0's
 * components, the ones leaf 0xD offers and no supervisor ones.  Windows
 * keeps the early answers, so a CPU that differs can't run the process.
 * REASON says what differed.
 */
bool xt_cpu_check(CPUState *cs, char *reason, size_t len)
{
    CPUX86State *env = cpu_env(cs);
    uint64_t m = cpuid_features(env), model = model_features();
    uint64_t carried = context_xstate();
    uint32_t max, eax, ebx, ecx, edx;

    if (m != model) {
        snprintf(reason, len, "features %016" PRIx64 ", told Windows %016"
                 PRIx64, m, model);
        return false;
    }
    if (env->xcr0 & ~carried) {
        snprintf(reason, len, "xcr0 %" PRIx64, env->xcr0);
        return false;
    }
    cpu_x86_cpuid(env, 0, 0, &max, &ebx, &ecx, &edx);
    if (max >= 0xd) {
        cpu_x86_cpuid(env, 0xd, 0, &eax, &ebx, &ecx, &edx);
        if (((uint64_t)edx << 32 | eax) & ~carried) {
            snprintf(reason, len, "xsave components %08x%08x", edx, eax);
            return false;
        }
        cpu_x86_cpuid(env, 0xd, 1, &eax, &ebx, &ecx, &edx);
        if (ecx | edx) {
            snprintf(reason, len, "supervisor xsave components %08x%08x",
                     edx, ecx);
            return false;
        }
    }
    return true;
}

/* The model's answers: the first CPU's, as xt_cpu_check makes sure. */
BOOLEAN xt_feature_present(UINT feature)
{
    return feature < 64 && (model_features() >> feature) & 1;
}

/*
 * The processor's identity for the guest's code (GetSystemInfo and
 * NtQuerySystemInformation): ARCH, level the CPUID family, revision its
 * model and stepping, as x86 Windows derives them.  Windows fills in the
 * rest of SYSTEM_CPU_INFORMATION.
 */
void xt_processor_info(void *info, USHORT arch)
{
    CPUState *cs = first_cpu;
    uint32_t eax, ebx, ecx, edx, family, model;
    USHORT *f = info;

    if (!cs) {
        return;
    }
    cpu_x86_cpuid(cpu_env(cs), 1, 0, &eax, &ebx, &ecx, &edx);
    family = (eax >> 8) & 0xf;
    model = (eax >> 4) & 0xf;
    if (family == 0xf) {
        family += (eax >> 20) & 0xff;
    }
    if (family == 6 || family >= 0xf) {
        model |= ((eax >> 16) & 0xf) << 4;
    }
    f[0] = arch;
    f[1] = family;
    f[2] = model << 8 | (eax & 0xf);
}
