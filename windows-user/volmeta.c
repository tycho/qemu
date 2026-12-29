/*
 * Volatile metadata: what a PE image says about its own accesses
 *
 * MSVC's /volatileMetadata lists, for the emulators of Windows on Arm, an
 * image's instructions that access volatile and std::atomic objects, and
 * the ranges of code that the list covers.  In a covered range, a store
 * that isn't listed is of data that threads don't synchronize through, and
 * needs no memory order (x-tso-volmeta).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/thread.h"
#include "qemu/units.h"
#include "tcg/startup.h"
#include "tcg/tcg-cache.h"
#include "tcg/tcg-cache-upkeep.h"
#include "exec/target_page.h"
#include "xtajit.h"

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);

/*
 * An allocation and, if it is an image whose metadata is followed, its
 * table: RVAs in ascending order, and ranges as {RVA, bytes}.
 */
typedef struct VolMeta {
    uintptr_t base;
    uint64_t size;
    uint32_t nacc, nrng;    /* no ranges: nothing to follow */
    uint32_t *acc;
    uint32_t (*rng)[2];
} VolMeta;

/*
 * The allocations that stores have been translated from, in the order of
 * their addresses, under meta_lock.  A change of what is mapped there
 * drops them (xt_volmeta_forget): before a free or an unmap, and after an
 * allocation or a map too, since a translation on another thread may have
 * asked again in between.
 */
static VolMeta *metas;
static size_t n_metas, max_metas;
/* Counts the changes: what was read while one happened isn't kept. */
static unsigned changes;
static QemuSpin meta_lock;

/* More than any image has; its load configuration is damaged. */
#define VOLMETA_MAX (16 * MiB)

/* BYTES at RVA of the image M: a copy, or NULL. */
static void *table_read(const VolMeta *m, uint32_t rva, uint32_t bytes)
{
    void *p;

    if (!bytes || bytes > VOLMETA_MAX || rva >= m->size ||
        bytes > m->size - rva) {
        return NULL;
    }
    p = g_malloc(bytes);
    if (!xt_code_read(p, m->base + rva, bytes)) {
        g_free(p);
        return NULL;
    }
    return p;
}

static bool ends_with(const WCHAR *s, size_t n, const char *tail)
{
    size_t t = strlen(tail);

    if (n < t) {
        return false;
    }
    for (size_t i = 0; i < t; i++) {
        if (s[n - t + i] != (unsigned char)tail[i]) {
            return false;
        }
    }
    return true;
}

/* If the *N characters at *S begin with HEAD, step over it. */
static bool skip(const WCHAR **s, size_t *n, const char *head)
{
    size_t t = strlen(head);

    if (*n < t) {
        return false;
    }
    for (size_t i = 0; i < t; i++) {
        if ((*s)[i] != (unsigned char)head[i]) {
            return false;
        }
    }
    *s += t;
    *n -= t;
    return true;
}

/*
 * Windows' own directory as the kernel names it, up to "SYSTEM32\\"; empty
 * if not known.  Found once, at the start: it takes the loader's lock.
 */
static WCHAR windows_dir[TCG_UPKEEP_PATH / sizeof(WCHAR)];
static size_t windows_dir_len;

static void find_windows_dir(void)
{
    static const char tail[] = "SYSTEM32\\NTDLL.DLL";
    int n = xt_image_path_at((uintptr_t)GetModuleHandleW(L"ntdll.dll"),
                             windows_dir, ARRAY_SIZE(windows_dir));

    windows_dir_len = n > 0 && ends_with(windows_dir, n, tail) ?
                      n - strlen(tail) : 0;
}

/*
 * The images whose tables x-tso-volmeta=auto trusts, by where Windows keeps
 * them, so that a file of the same name beside a program isn't one of them:
 *
 *   - the user-mode graphics drivers of NVIDIA and Qualcomm, in the driver
 *     store;
 *   - Windows' own DLLs.  Other programs install theirs beside them, but
 *     only Windows' carry its version as their image version (the linker's
 *     default is 0.0).
 *
 * PATH is as the kernel names the file, in upper case.
 */
static bool trusted_file(const WCHAR *path, size_t n, uint32_t image_version)
{
    size_t w = windows_dir_len;

    if (!w || n < w || memcmp(path, windows_dir, w * sizeof(WCHAR)) ||
        !ends_with(path, n, ".DLL")) {
        return false;
    }
    path += w;
    n -= w;
    if (skip(&path, &n, "SYSTEM32\\DRIVERSTORE\\FILEREPOSITORY\\")) {
        size_t name = n;

        while (name && path[name - 1] != '\\') {
            name--;
        }
        path += name;
        n -= name;
        return name && (skip(&path, &n, "NV") || skip(&path, &n, "QC"));
    }
    return image_version == 10 &&
           (skip(&path, &n, "SYSWOW64\\") || skip(&path, &n, "SYSTEM32\\") ||
            skip(&path, &n, "WINSXS\\"));
}

bool xt_volmeta_trusted(uintptr_t base, uint32_t image_version)
{
    WCHAR path[TCG_UPKEEP_PATH / sizeof(WCHAR)];
    int n;

    if (tcg_tso_volmeta != TCG_VOLMETA_AUTO) {
        return tcg_tso_volmeta == TCG_VOLMETA_ON;
    }
    n = xt_image_path_at(base, path, ARRAY_SIZE(path));
    return n > 0 && trusted_file(path, n, image_version);
}

/* Fill in the table of the image that M's allocation is. */
static void meta_read(VolMeta *m)
{
    uint8_t dos[64], nt[24 + 112 + 11 * 8], conf[0x108], tab[24];
    uint32_t lfanew, rva, len, field, bytes;
    uint64_t at;
    bool plus;

    if (!xt_code_read(dos, m->base, sizeof(dos)) || lduw_le_p(dos) != 0x5a4d) {
        return;
    }
    lfanew = ldl_le_p(dos + 60);
    if (lfanew > TARGET_PAGE_SIZE - sizeof(nt) ||
        !xt_code_read(nt, m->base + lfanew, sizeof(nt)) ||
        ldl_le_p(nt) != 0x4550) {
        return;
    }
    /* No more than SizeOfImage, which the image may have changed. */
    m->size = MIN(m->size, ldl_le_p(nt + 24 + 56));
    plus = lduw_le_p(nt + 24) == 0x20b;
    /* x86 or x64 code: an Arm image's isn't in the table's terms. */
    if (lduw_le_p(nt + 4) != (plus ? 0x8664 : 0x14c) ||
        !xt_volmeta_trusted(m->base, lduw_le_p(nt + 24 + 44))) {
        return;
    }
    /* The load configuration (data directory 10), whose size it holds. */
    if (ldl_le_p(nt + 24 + (plus ? 108 : 92)) <= 10) {
        return;
    }
    rva = ldl_le_p(nt + 24 + (plus ? 112 : 96) + 10 * 8);
    field = plus ? 0x100 : 0xa0;
    len = field + (plus ? 8 : 4);
    if (!rva || rva >= m->size || len > m->size - rva ||
        !xt_code_read(conf, m->base + rva, len) || ldl_le_p(conf) < len) {
        return;
    }
    /* A hybrid image: CHPEMetadataPointer. */
    if (plus ? ldq_le_p(conf + 0xc8) : ldl_le_p(conf + 0x7c)) {
        return;
    }
    /* VolatileMetadataPointer, an address: size, version, two tables. */
    at = plus ? ldq_le_p(conf + field) : ldl_le_p(conf + field);
    if (at < m->base || at - m->base > m->size ||
        m->size - (at - m->base) < sizeof(tab) ||
        !xt_code_read(tab, at, sizeof(tab)) || ldl_le_p(tab) < sizeof(tab)) {
        return;
    }
    bytes = ldl_le_p(tab + 12);
    if (bytes) {
        m->acc = table_read(m, ldl_le_p(tab + 8), bytes);
        if (!m->acc) {
            return;
        }
        m->nacc = bytes / 4;
    }
    for (uint32_t i = 1; i < m->nacc; i++) {
        if (m->acc[i] < m->acc[i - 1]) {
            return;
        }
    }
    bytes = ldl_le_p(tab + 20);
    m->rng = table_read(m, ldl_le_p(tab + 16), bytes);
    if (!m->rng) {
        return;
    }
    for (uint32_t i = 1; i < bytes / 8; i++) {
        if (m->rng[i][0] < m->rng[i - 1][0]) {
            return;
        }
    }
    m->nrng = bytes / 8;
}

/* Whether M's table says that the store of the instruction at RVA is plain. */
static bool meta_plain(const VolMeta *m, uint32_t rva)
{
    uint32_t lo = 0, hi = m->nrng;

    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;

        if (m->rng[mid][0] <= rva) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (!lo || rva - m->rng[lo - 1][0] >= m->rng[lo - 1][1]) {
        return false;
    }
    lo = 0;
    hi = m->nacc;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;

        if (m->acc[mid] < rva) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo == m->nacc || m->acc[lo] != rva;
}

/* How many of the allocations start at or below PC.  Under meta_lock. */
static size_t meta_index(uintptr_t pc)
{
    size_t lo = 0, hi = n_metas;

    while (lo < hi) {
        size_t mid = (lo + hi) / 2;

        if (metas[mid].base <= pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

static void meta_free(VolMeta *m)
{
    g_free(m->acc);
    g_free(m->rng);
}

/* The allocation that PC is in, as Windows has it. */
static bool meta_make(VolMeta *m, uintptr_t pc)
{
    struct {                    /* WIN32_MEMORY_REGION_INFORMATION */
        void *base;
        ULONG protect, flags;
        SIZE_T size, commit;
    } region;
    MEMORY_BASIC_INFORMATION mbi;

    if (NtQueryVirtualMemory(GetCurrentProcess(), (void *)pc,
                             3 /* MemoryRegionInformation */, &region,
                             sizeof(region), NULL) < 0 ||
        pc - (uintptr_t)region.base >= region.size) {
        return false;
    }
    m->base = (uintptr_t)region.base;
    m->size = region.size;
    /*
     * Asked of the base: of PC, Windows would look at all the pages after it
     * that are like it.  Not of private memory, where they can be many.
     */
    if (!(region.flags & MEM_PRIVATE) &&
        NtQueryVirtualMemory(GetCurrentProcess(), region.base, 0, &mbi,
                             sizeof(mbi), NULL) >= 0 &&
        mbi.Type == MEM_IMAGE) {
        meta_read(m);
        m->size = region.size;
    }
    return true;
}

/* Drop the allocations known in [START, LAST].  Under meta_lock. */
static void meta_drop(uintptr_t start, uintptr_t last)
{
    size_t j = 0;

    for (size_t i = 0; i < n_metas; i++) {
        VolMeta *m = &metas[i];

        if (m->base <= last && start < m->base + m->size) {
            meta_free(m);
        } else {
            metas[j++] = *m;
        }
    }
    n_metas = j;
}

/*
 * Whether the stores of the instruction at PC are plain; in FOLLOWED,
 * whether PC's image has a table that is followed, or may have one.
 */
static bool meta_ask(uintptr_t pc, bool *followed)
{
    /* Again if memory changed while it was read, perhaps elsewhere. */
    for (int tries = 0; tries < 4; tries++) {
        VolMeta add = {};
        bool plain, made;
        unsigned seen;
        size_t i;

        qemu_spin_lock(&meta_lock);
        i = meta_index(pc);
        if (i && pc - metas[i - 1].base < metas[i - 1].size) {
            VolMeta *m = &metas[i - 1];

            *followed = m->nrng;
            plain = m->nrng && meta_plain(m, pc - m->base);
            qemu_spin_unlock(&meta_lock);
            return plain;
        }
        seen = changes;
        qemu_spin_unlock(&meta_lock);

        made = meta_make(&add, pc);
        qemu_spin_lock(&meta_lock);
        if (made && changes == seen) {
            /* What another thread added meanwhile, or is out of date. */
            meta_drop(add.base, add.base + add.size - 1);
            if (n_metas == max_metas) {
                max_metas = max_metas ? max_metas * 2 : 64;
                metas = g_renew(VolMeta, metas, max_metas);
            }
            i = meta_index(add.base);
            memmove(&metas[i + 1], &metas[i], (n_metas - i) * sizeof(add));
            metas[i] = add;
            n_metas++;
            *followed = add.nrng;
            plain = add.nrng && meta_plain(&add, pc - add.base);
            qemu_spin_unlock(&meta_lock);
            return plain;
        }
        qemu_spin_unlock(&meta_lock);
        meta_free(&add);
        if (!made) {
            break;
        }
    }
    *followed = true;
    return false;
}

static bool volmeta_plain(vaddr pc)
{
    bool followed;

    return meta_ask(pc, &followed);
}

bool xt_volmeta_followed(vaddr pc)
{
    bool followed = false;

    if (tcg_tso_volmeta != TCG_VOLMETA_OFF) {
        meta_ask(pc, &followed);
    }
    return followed;
}

/* What is mapped in [START, LAST] changes, or has changed. */
void xt_volmeta_forget(vaddr start, vaddr last)
{
    if (tcg_tso_volmeta == TCG_VOLMETA_OFF) {
        return;
    }
    qemu_spin_lock(&meta_lock);
    changes++;
    meta_drop(start, last);
    qemu_spin_unlock(&meta_lock);
}

void xt_volmeta_init(void)
{
    if (tcg_tso_volmeta != TCG_VOLMETA_OFF) {
        find_windows_dir();
        tcg_store_unordered = volmeta_plain;
    }
}
