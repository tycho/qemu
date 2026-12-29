/*
 * xtajit: what the translation cache (tcg-cache.h) needs from Windows:
 * which guest pages hold image code, which image each is in, and the
 * follow-up of a guarded routine's fault.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "tcg/startup.h"
#include "tcg/tcg-cache.h"
#include "tcg/tcg-cache-upkeep.h"
#include "exec/mmap-lock.h"
#include "accel/tcg/tb-context.h"
#include "exec/page-protection.h"
#include "user/page-protection.h"
#include "xtajit.h"
#ifdef TARGET_X86_64
#include "arm64ec.h"
#endif

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                    PSIZE_T);
NTSTATUS NTAPI NtAllocateVirtualMemory(HANDLE, PVOID *, ULONG_PTR, PSIZE_T,
                                       ULONG, ULONG);
NTSTATUS NTAPI NtFreeVirtualMemory(HANDLE, PVOID *, PSIZE_T, ULONG);

#define MEMORY_MAPPED_FILENAME_INFORMATION 2

/*
 * The catalogue, under cat_lock: the regions queried so far (Windows'
 * runs of pages with one protection), each with the image its allocation
 * is, or none; and the images, one per allocation base.  An image's
 * identity hashes its PE headers (image_identity), not where its file is,
 * so that a DLL that programs bring with them, and a program that is moved,
 * have one store.  Two files may have one identity: what is found with it
 * is only used if the guest's bytes are right.  The memory notifications
 * drop what they reach (xt_cache_forget).  Translations query it, in
 * parallel with x-partrans; Windows' queries and the identity's reads run
 * outside the lock.
 */
typedef struct XtImage {
    uintptr_t base;
    uint64_t id;
    uint32_t size;          /* SizeOfImage */
    unsigned gen;
} XtImage;

typedef struct XtRegion {
    uintptr_t start, last;
    XtImage *img;           /* NULL: not an image's */
} XtRegion;

static XtRegion *regions;
static size_t n_regions, max_regions;
static XtImage **images;
static size_t n_images, max_images;
static unsigned image_gen;
static int last_region = -1;
static QemuSpin cat_lock;

int xt_cache_inj;
static unsigned inj_count;
static ULONG inj_old;
static bool inj_on;

XtCacheStats xt_cache_stats;

static uint64_t fnv(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;

    for (size_t i = 0; i < n; i++) {
        h = (h ^ b[i]) * 0x100000001b3ull;
    }
    return h;
}

/* LEN bytes of guest memory at FROM; false: unreadable. */
static bool image_read(void *to, uintptr_t from, size_t len)
{
    int64_t r = tcg_cache_gcopy(to, (void *)from, len);

    if (r) {
        xt_cache_fault(r);
    }
    return !r;
}

/*
 * The identity of the image at BASE and its size; false: unreadable.  From
 * the file header, the optional header up to CheckSum but for ImageBase,
 * which the loader changes, and the section headers in the first page.
 * The data directories are left out: the loader changes them in an ARM64X
 * image.  With x-tso-volmeta=auto, also whether its metadata is trusted.
 */
static bool image_identity(uintptr_t base, uint64_t *id, uint32_t *psize)
{
    uint8_t dos[64], nt[24 + 68], sec[8][40];
    uint32_t lfanew, at;
    uint16_t nsec, opt, version;
    uint64_t h = 0xcbf29ce484222325ull;
    bool plus;

    if (!image_read(dos, base, sizeof(dos))) {
        return false;
    }
    memcpy(&lfanew, dos + 0x3c, 4);
    if (dos[0] != 'M' || dos[1] != 'Z' ||
        lfanew > TARGET_PAGE_SIZE - sizeof(nt) ||
        !image_read(nt, base + lfanew, sizeof(nt)) ||
        memcmp(nt, "PE\0\0", 4)) {
        return false;
    }
    memcpy(&nsec, nt + 4 + 2, 2);
    memcpy(&opt, nt + 4 + 16, 2);
    memcpy(&version, nt + 24 + 44, 2);  /* MajorImageVersion */
    memcpy(psize, nt + 24 + 56, 4);     /* SizeOfImage */
    plus = nt[24] == 0x0b && nt[25] == 0x02;
    memset(nt + 24 + (plus ? 24 : 28), 0, plus ? 8 : 4);
    h = fnv(h, nt + 4, sizeof(nt) - 4);
    at = lfanew + 24 + opt;
    for (uint32_t n; nsec; nsec -= n, at += n * sizeof(sec[0])) {
        n = MIN(nsec, ARRAY_SIZE(sec));
        if (at + n * sizeof(sec[0]) > TARGET_PAGE_SIZE) {
            break;
        }
        if (!image_read(sec, base + at, n * sizeof(sec[0]))) {
            return false;
        }
        h = fnv(h, sec, n * sizeof(sec[0]));
    }
    /* What is translated from a trusted file isn't another file's. */
    if (tcg_tso_volmeta == TCG_VOLMETA_AUTO &&
        xt_volmeta_trusted(base, version)) {
        h = fnv(h, "volmeta", 7);
    }
    *id = h;
    return true;
}

static uintptr_t main_image(void)
{
    /* Reserved3[1]: ImageBaseAddress */
    return (uintptr_t)NtCurrentTeb()->ProcessEnvironmentBlock->Reserved3[1];
}

/*
 * The path of the file that the image at BASE is from, as the kernel names
 * it, in upper case (ASCII's): its length in characters, 0 if it can't be
 * told, or -1 if it is longer than MAX.
 */
int xt_image_path_at(uintptr_t base, WCHAR *path, size_t max)
{
    union {
        UNICODE_STRING us;
        uint8_t raw[sizeof(UNICODE_STRING) + TCG_UPKEEP_PATH + 64];
    } name;
    NTSTATUS st;
    size_t n;

    st = NtQueryVirtualMemory(GetCurrentProcess(), (void *)base,
                              MEMORY_MAPPED_FILENAME_INFORMATION, &name,
                              sizeof(name), NULL);
    if (st < 0) {
        /* STATUS_BUFFER_OVERFLOW, _INFO_LENGTH_MISMATCH, _BUFFER_TOO_SMALL */
        return st == (NTSTATUS)0x80000005 || st == (NTSTATUS)0xc0000004 ||
               st == (NTSTATUS)0xc0000023 ? -1 : 0;
    }
    n = name.us.Length / sizeof(WCHAR);
    if (n > max) {
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        WCHAR c = name.us.Buffer[i];

        path[i] = c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c;
    }
    return n;
}

/*
 * Of the main program, for what it generates: its identity and its path, as
 * the same launcher or runtime may come with several programs.
 */
uint64_t xt_main_program_id(void)
{
    WCHAR path[TCG_UPKEEP_PATH / sizeof(WCHAR)];
    int n = xt_image_path_at(main_image(), path, ARRAY_SIZE(path));
    uint32_t size;
    uint64_t id;

    if (!image_identity(main_image(), &id, &size)) {
        return 0;
    }
    return n > 0 ? fnv(id, path, n * sizeof(path[0])) : id;
}

/* The image based at BASE, if known.  Under cat_lock. */
static XtImage *image_find(uintptr_t base)
{
    for (size_t i = 0; i < n_images; i++) {
        if (images[i]->base == base) {
            return images[i];
        }
    }
    return NULL;
}

/*
 * The path (xt_image_path_at) of the file that the image ID is from, or the main
 * program's for the store of what it generates.
 */
int xt_image_path(uint64_t id, WCHAR *path, size_t max)
{
    uintptr_t base = 0;
    uint32_t size;
    uint64_t is;
    int n;

    if (tcg_cache_tidy_id && id == qatomic_read(&tcg_cache_tidy_id)) {
        return xt_image_path_at(main_image(), path, max);
    }
    qemu_spin_lock(&cat_lock);
    for (size_t i = 0; i < n_images && !base; i++) {
        base = images[i]->id == id ? images[i]->base : 0;
    }
    qemu_spin_unlock(&cat_lock);
    if (!base) {
        return 0;
    }
    n = xt_image_path_at(base, path, max);
    /* Not if another image has taken its place. */
    return image_identity(base, &is, &size) && is == id ? n : 0;
}

/*
 * The image at BASE, identified now if it isn't known, as its generation
 * (0: it can't be).  Called without cat_lock.
 */
static unsigned image_at(uintptr_t base)
{
    XtImage *img;
    unsigned gen;
    uint64_t id;
    uint32_t size;
    int64_t t0;

    qemu_spin_lock(&cat_lock);
    img = image_find(base);
    gen = img ? img->gen : 0;
    qemu_spin_unlock(&cat_lock);
    if (gen) {
        return gen;
    }
    t0 = get_clock();
    qatomic_inc(&xt_cache_stats.identities);
    if (!image_identity(base, &id, &size)) {
        qatomic_inc(&xt_cache_stats.identity_fail);
        qatomic_add(&xt_cache_stats.query_ns, get_clock() - t0);
        return 0;
    }
    qemu_spin_lock(&cat_lock);
    img = image_find(base);
    if (!img) {
        img = g_new(XtImage, 1);
        *img = (XtImage){
            .base = base, .id = id, .size = size, .gen = ++image_gen,
        };
        if (n_images == max_images) {
            max_images = max_images ? max_images * 2 : 64;
            images = g_renew(XtImage *, images, max_images);
        }
        images[n_images++] = img;
    }
    gen = img->gen;
    qemu_spin_unlock(&cat_lock);
    qatomic_add(&xt_cache_stats.query_ns, get_clock() - t0);
    return gen;
}

/* The index of the region holding ADDR, or -1. */
static int region_find(uintptr_t addr)
{
    int lo = 0, hi = (int)n_regions - 1, at = -1;

    if (last_region >= 0 && last_region < n_regions &&
        regions[last_region].start <= addr &&
        addr <= regions[last_region].last) {
        return last_region;
    }
    while (lo <= hi) {
        int mid = (lo + hi) / 2;

        if (regions[mid].start <= addr) {
            at = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if (at >= 0 && addr <= regions[at].last) {
        last_region = at;
        return at;
    }
    return -1;
}

/* Drop the regions that overlap [START, LAST], or that are IMG's. */
static void regions_drop(uintptr_t start, uintptr_t last, XtImage *img)
{
    size_t j = 0;

    for (size_t i = 0; i < n_regions; i++) {
        XtRegion *r = &regions[i];

        if ((img && r->img == img) ||
            (!img && r->start <= last && start <= r->last)) {
            continue;
        }
        regions[j++] = *r;
    }
    n_regions = j;
    last_region = -1;
}

static int region_add(uintptr_t start, uintptr_t last, XtImage *img)
{
    size_t at = 0;

    regions_drop(start, last, NULL);
    while (at < n_regions && regions[at].start < start) {
        at++;
    }
    if (n_regions == max_regions) {
        max_regions = max_regions ? max_regions * 2 : 256;
        regions = g_renew(XtRegion, regions, max_regions);
    }
    memmove(&regions[at + 1], &regions[at],
            (n_regions - at) * sizeof(*regions));
    regions[at] = (XtRegion){ start, last, img };
    n_regions++;
    return at;
}

/*
 * A page is eligible when its translations are never checked
 * (PAGE_FIXED_CODE: committed image memory that isn't writable, outside
 * this module), it is executable, nothing can write it, and it is in an
 * image the catalogue could identify.  In the x64 module, not EC code:
 * that is native, and a translation never reads it.  Both of a TB's pages
 * come here, at capture and at install.
 */
static bool page_image_flags(vaddr page, TCGCacheImage *out, int want)
{
    MEMORY_BASIC_INFORMATION mbi;
    XtImage *img = NULL;
    unsigned gen = 0;
    int i;

    if ((page_get_flags(page) & (PAGE_VALID | PAGE_EXEC | PAGE_FIXED_CODE
                                 | PAGE_WRITE)) != want) {
        return false;
    }
#ifdef TARGET_X86_64
    if (xt_is_ec_code(page)) {
        return false;
    }
#endif
    qemu_spin_lock(&cat_lock);
    i = region_find(page);
    if (i < 0) {
        int64_t t0 = get_clock();

        qemu_spin_unlock(&cat_lock);
        qatomic_inc(&xt_cache_stats.queries);
        if (NtQueryVirtualMemory(GetCurrentProcess(), (void *)(uintptr_t)page,
                                 0, &mbi, sizeof(mbi), NULL) < 0) {
            qatomic_add(&xt_cache_stats.query_ns, get_clock() - t0);
            return false;
        }
        qatomic_add(&xt_cache_stats.query_ns, get_clock() - t0);
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE &&
            !xt_is_own_image(mbi.AllocationBase)) {
            gen = image_at((uintptr_t)mbi.AllocationBase);
        }
        qemu_spin_lock(&cat_lock);
        if (gen) {
            img = image_find((uintptr_t)mbi.AllocationBase);
            /* An image a notification dropped meanwhile isn't added back. */
            if (!img || img->gen != gen) {
                qemu_spin_unlock(&cat_lock);
                return false;
            }
        }
        i = region_add((uintptr_t)mbi.BaseAddress,
                       (uintptr_t)mbi.BaseAddress + mbi.RegionSize - 1, img);
        last_region = i;
    }
    img = regions[i].img;
    if (img) {
        out->id = img->id;
        out->base = img->base;
        out->size = img->size;
    }
    qemu_spin_unlock(&cat_lock);
    return img != NULL;
}

static bool page_image(vaddr page, TCGCacheImage *out)
{
    return !(page_get_flags(page) & PAGE_WRITE_ORG)
           && page_image_flags(page, out,
                               PAGE_VALID | PAGE_EXEC | PAGE_FIXED_CODE);
}

/* The same for a writable page, whose translations are checked. */
static bool page_image_smc(vaddr page, TCGCacheImage *out)
{
    return page_image_flags(page, out, PAGE_VALID | PAGE_EXEC | PAGE_WRITE);
}

/* A guarded routine's fault: a guard page's guard goes back. */
void xt_cache_fault(int64_t code)
{
    vaddr addr = code & (TCG_CACHE_GFAULT_GUARD - 1);

    qatomic_inc(&xt_cache_stats.faults);
    if (code & TCG_CACHE_GFAULT_GUARD) {
        if (xt_guard_restore(addr)) {
            qatomic_inc(&xt_cache_stats.guard_back);
        } else {
            tcg_cache_stats.guard_lost++;
        }
    }
}

bool xt_code_read(void *dst, vaddr src, size_t len)
{
    int64_t r = tcg_cache_gcopy(dst, (const void *)(uintptr_t)src, len);

    if (r) {
        xt_cache_fault(r);
    }
    return !r;
}

/*
 * Testing (cacheinj=): every eighth comparison of a candidate's bytes, a
 * native change to the page Windows doesn't notify, undone afterwards:
 * the page inaccessible, a guard added, or one byte changed.
 */
static void inject(vaddr addr, bool before)
{
    PVOID base = (PVOID)(uintptr_t)(addr & TARGET_PAGE_MASK);
    SIZE_T size = TARGET_PAGE_SIZE;
    MEMORY_BASIC_INFORMATION mbi;
    ULONG old;

    if (before) {
        if (++inj_count % 8 ||
            NtQueryVirtualMemory(GetCurrentProcess(), base, 0, &mbi,
                                 sizeof(mbi), NULL) < 0) {
            return;
        }
        inj_old = mbi.Protect;
        switch (xt_cache_inj) {
        case XT_CACHE_INJ_NOACCESS:
            inj_on = NtProtectVirtualMemory(GetCurrentProcess(), &base, &size,
                                            PAGE_NOACCESS, &old) >= 0;
            break;
        case XT_CACHE_INJ_GUARD:
            inj_on = NtProtectVirtualMemory(GetCurrentProcess(), &base, &size,
                                            inj_old | PAGE_GUARD, &old) >= 0;
            break;
        case XT_CACHE_INJ_BYTE:
            inj_on = NtProtectVirtualMemory(GetCurrentProcess(), &base, &size,
                                            PAGE_EXECUTE_READWRITE,
                                            &old) >= 0;
            if (inj_on) {
                *(uint8_t *)(uintptr_t)addr ^= 0x40;
            }
            break;
        }
        xt_cache_stats.injected += inj_on;
        return;
    }
    if (!inj_on) {
        return;
    }
    inj_on = false;
    if (xt_cache_inj == XT_CACHE_INJ_GUARD &&
        NtQueryVirtualMemory(GetCurrentProcess(), base, 0, &mbi, sizeof(mbi),
                             NULL) >= 0 && (mbi.Protect & PAGE_GUARD)) {
        xt_cache_stats.inj_guard_seen++;
    }
    if (xt_cache_inj == XT_CACHE_INJ_BYTE) {
        *(uint8_t *)(uintptr_t)addr ^= 0x40;
    }
    NtProtectVirtualMemory(GetCurrentProcess(), &base, &size, inj_old, &old);
}

static const TCGCacheHost xt_cache_host = {
    .page_image = page_image,
    .page_image_smc = page_image_smc,
    .copy = tcg_cache_gcopy,
    .compare = tcg_cache_gcmp,
    .fault = xt_cache_fault,
};

static const TCGCacheHost xt_cache_host_inj = {
    .page_image = page_image,
    .page_image_smc = page_image_smc,
    .copy = tcg_cache_gcopy,
    .compare = tcg_cache_gcmp,
    .fault = xt_cache_fault,
    .inject = inject,
};

static void out_log(const char *line)
{
    xt_log_text(line);
}

void xt_cache_init(void)
{
    tcg_cache_host = xt_cache_inj ? &xt_cache_host_inj : &xt_cache_host;
    if (xt_log_handle()) {
        tcg_cache_out = out_log;
    }
}

/*
 * A memory notification reached [START, LAST]: the regions it overlaps
 * go, and before a free or an unmap (kinds 3 and 5) and after a map (4),
 * since another thread may have asked in between, the images based there
 * with all their regions.  Called with mmap_lock held.
 */
void xt_cache_forget(int kind, vaddr start, vaddr last)
{
    qemu_spin_lock(&cat_lock);
    if (!n_regions && !n_images) {
        qemu_spin_unlock(&cat_lock);
        return;
    }
    regions_drop(start, last, NULL);
    if (kind != 3 && kind != 4 && kind != 5) {
        qemu_spin_unlock(&cat_lock);
        return;
    }
    for (size_t i = 0; i < n_images;) {
        XtImage *img = images[i];

        if (img->base >= start && img->base <= last) {
            regions_drop(0, 0, img);
            images[i] = images[--n_images];
            g_free(img);
            xt_cache_stats.images_dropped++;
        } else {
            i++;
        }
    }
    qemu_spin_unlock(&cat_lock);
}

void xt_cache_print_stats(void)
{
    XtCacheStats *t = &xt_cache_stats;

    fprintf(stderr, "xtcg-cache: catalogue: queries %" PRIu64 " identities %"
            PRIu64 " (failed %" PRIu64 ") %.3f ms, images %zu (dropped %"
            PRIu64 "), regions %zu; guarded faults %" PRIu64
            " (guard back %" PRIu64 "); injected %" PRIu64
            " (guard seen back %" PRIu64 "); flushes completed %u\n",
            t->queries, t->identities, t->identity_fail, t->query_ns / 1e6,
            n_images, t->images_dropped, n_regions, t->faults, t->guard_back,
            t->injected, t->inj_guard_seen,
            qatomic_read(&tb_ctx.tb_flush_count));
}

static void dump_one(void *opaque, uint64_t id, uint64_t rva, uint64_t base,
                     const void *art, size_t len)
{
    char line[200];

    if (tcg_cache_dump_line(line, sizeof(line), id, rva, base, art, len)) {
        xt_log_text(line);
    }
}

void xt_cache_dump(void)
{
    if (xt_log_handle()) {
        tcg_cache_store_foreach(dump_one, NULL);
    }
}

/*
 * Testing (cacheselftest): the guarded routines, on two pages above
 * 4 GiB whose second is inaccessible, then with a guard; and the fault
 * follow-up when the guard can't go back.
 */
void xt_cache_selftest(void)
{
    PVOID base = (PVOID)0x6f00000000ull, p2;
    SIZE_T size = 2 * TARGET_PAGE_SIZE, one = TARGET_PAGE_SIZE;
    MEMORY_BASIC_INFORMATION mbi;
    uint8_t buf[32];
    int fails;
    ULONG old;
    int64_t r;

    if (NtAllocateVirtualMemory(GetCurrentProcess(), &base, 0, &size,
                                MEM_RESERVE | MEM_COMMIT,
                                PAGE_READWRITE) < 0) {
        base = NULL;
        size = 2 * TARGET_PAGE_SIZE;
        if (NtAllocateVirtualMemory(GetCurrentProcess(), &base, 0, &size,
                                    MEM_RESERVE | MEM_COMMIT,
                                    PAGE_READWRITE) < 0) {
            fprintf(stderr, "xtcg-cache selftest: no memory\n");
            return;
        }
    }
    p2 = (uint8_t *)base + TARGET_PAGE_SIZE;
    NtProtectVirtualMemory(GetCurrentProcess(), &p2, &one, PAGE_NOACCESS,
                           &old);
    fails = tcg_cache_selftest(base, TARGET_PAGE_SIZE);

    /* A guard: the fault code says so, and the guard goes back. */
    p2 = (uint8_t *)base + TARGET_PAGE_SIZE;
    one = TARGET_PAGE_SIZE;
    NtProtectVirtualMemory(GetCurrentProcess(), &p2, &one,
                           PAGE_READWRITE | PAGE_GUARD, &old);
    r = tcg_cache_gcopy(buf, (uint8_t *)base + TARGET_PAGE_SIZE - 4, 16);
    if (!(r & TCG_CACHE_GFAULT) || !(r & TCG_CACHE_GFAULT_GUARD)) {
        fprintf(stderr, "xtcg-cache selftest: guard: %" PRIx64 "\n", r);
        fails++;
    } else {
        xt_cache_fault(r);
        if (NtQueryVirtualMemory(GetCurrentProcess(), p2, 0, &mbi,
                                 sizeof(mbi), NULL) < 0 ||
            !(mbi.Protect & PAGE_GUARD)) {
            fprintf(stderr, "xtcg-cache selftest: guard not back\n");
            fails++;
        }
    }
    fprintf(stderr, "xtcg-cache selftest: guard address %" PRIx64
            " (page %p)\n", r & (TCG_CACHE_GFAULT_GUARD - 1), p2);

    /* The guard can't go back to freed memory: counted, not fatal. */
    size = 0;
    NtFreeVirtualMemory(GetCurrentProcess(), &base, &size, MEM_RELEASE);
    {
        uint64_t lost = tcg_cache_stats.guard_lost;

        xt_cache_fault(r);
        if (tcg_cache_stats.guard_lost != lost + 1) {
            fprintf(stderr, "xtcg-cache selftest: lost guard not counted\n");
            fails++;
        }
        tcg_cache_stats.guard_lost = lost;
    }
    fprintf(stderr, "xtcg-cache selftest (module): %d failed\n", fails);
}
