/*
 * linux-user: the translation cache's files (tcg-cache.h), x-cache=files,
 * the default.  XTCG_CACHE_DIR= (empty) turns them off for the programs a
 * guest runs too, which inherit that, however they are started.
 *
 * The cache is in XTCG_CACHE_DIR, or $XDG_CACHE_HOME/xtcg, or
 * $HOME/.cache/xtcg, those two if they are the user's own: su and sudo may
 * keep the caller's.  It is made once there is something to write, so that a
 * guest that removes its home isn't at odds with it.  There are no files if
 * XTCG_CACHE_DIR is empty or the program is privileged (AT_SECURE): it would
 * run code from a directory its caller chose.  Nor are there any where each
 * translation counts (cache_usable).
 *
 * The directory is dir/<version>/<target>-<fingerprint>
 * (tcg-cache-upkeep.h): a hash of everything that changes the code a
 * translation gives (QEMU's build, its resolved settings, the guest base
 * and CPU, the host's features), so another build or setting never reads
 * it.  It must be the user's and not writable by anyone else,
 * or the cache's files are off.
 *
 * What is in it is tcg/tcg-cache-images.c.inc's: a store for each image.
 *
 * An entry holds the guest's addresses, so it serves where its image is
 * mapped at the same address again.  So a library mapped without an address
 * goes where its identity says (cache_image_addr), in every program.
 *
 * The files are the writer thread's alone, in a descriptor table of its own:
 * the guest sees none of their descriptors and can't close them.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include <link.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include "qemu/thread.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "qemu/log.h"
#include "qom/object.h"
#include "qemu/accel.h"
#include "user/guest-base.h"
#include "user/guest-host.h"
#include "host/cpuinfo.h"
#include "tcg/startup.h"
#include "tcg/tcg-cache.h"
#include "tcg/tcg-cache-store.h"
#include "tcg/tcg-cache-upkeep.h"
#include "exec/translation-block.h"
#include "qemu/cutils.h"
#include "qemu/interval-tree.h"
#include "qemu/units.h"
#include "user/page-protection.h"
#include "qemu-version.h"
#include "qemu.h"
#include "user-internals.h"
#include "user-mmap.h"
#include "cache.h"

/* QEMU's own build ID, from its GNU build-id note. */
typedef struct BuildId {
    uint8_t id[64];
    size_t len;
} BuildId;

static int build_id_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    BuildId *b = data;

    /* The first object is the executable itself. */
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        const uint8_t *p, *end;

        if (ph->p_type != PT_NOTE) {
            continue;
        }
        p = (const uint8_t *)(info->dlpi_addr + ph->p_vaddr);
        end = p + ph->p_memsz;
        while (p + 12 <= end) {
            uint32_t namesz = ldl_he_p(p), descsz = ldl_he_p(p + 4);
            uint32_t type = ldl_he_p(p + 8);
            const uint8_t *name = p + 12;
            const uint8_t *desc = name + ROUND_UP(namesz, 4);

            if (desc + ROUND_UP(descsz, 4) > end) {
                break;
            }
            if (type == 3 && namesz == 4 && !memcmp(name, "GNU", 4)
                && descsz && descsz <= sizeof(b->id)) {
                memcpy(b->id, desc, descsz);
                b->len = descsz;
                return 1;
            }
            p = desc + ROUND_UP(descsz, 4);
        }
    }
    return 1;
}

/* g_ptr_array_sort passes pointers to the elements. */
static gint prop_cmp(gconstpointer a, gconstpointer b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/*
 * The fingerprint: everything that changes what a translation emits, in
 * a fixed order, hashed.  After tcg_prologue_init, which decides the
 * return stack's register.  False if QEMU has no build ID.
 */
static bool cache_fingerprint(const char *cpu_model, char *hex)
{
    g_autoptr(GString) g = g_string_new("xtcg-cache 1\n");
    Object *accel = OBJECT(current_accel());
    ObjectPropertyIterator iter;
    ObjectProperty *prop;
    g_autoptr(GPtrArray) props = g_ptr_array_new_with_free_func(g_free);
    BuildId b = { };
    uint64_t h0, h1;

    dl_iterate_phdr(build_id_cb, &b);
    if (!b.len) {
        return false;
    }
    g_string_append(g, "build ");
    for (size_t i = 0; i < b.len; i++) {
        g_string_append_printf(g, "%02x", b.id[i]);
    }
    g_string_append_printf(g, "\ntarget %s\ncpu %s\n", TARGET_NAME,
                           cpu_model ? cpu_model : "");
    g_string_append_printf(g, "guest_base %" PRIxPTR " reserved_va %"
                           PRIxPTR "\n", guest_base, reserved_va);
    g_string_append_printf(g, "page_bits %d host_page %zu\n",
                           TARGET_PAGE_BITS, qemu_real_host_page_size());
    g_string_append_printf(g, "cpuinfo %" PRIx64 " lazysync %d pin %d\n",
                           (uint64_t)cpuinfo, tcg_lazysync_user,
                           tcg_pin_user);
    g_string_append_printf(g, "loglevel %x\n", qemu_loglevel);
    g_string_append_printf(g, "sizes env %zu tb %zu slots %d\n",
                           sizeof(CPUArchState), sizeof(TranslationBlock),
                           TB_JMP_SLOTS);
    object_property_iter_init(&iter, accel);
    while ((prop = object_property_iter_next(&iter))) {
        /* How entries are kept, not what they hold. */
        if (prop->get && strcmp(prop->name, "x-cache-lz4") &&
            strcmp(prop->name, "x-cache-tidy")) {
            g_autofree char *v = object_property_print(accel, prop->name,
                                                       true, NULL);

            g_ptr_array_add(props, g_strdup_printf("%s=%s\n", prop->name,
                                                   v ? v : "?"));
        }
    }
    g_ptr_array_sort(props, prop_cmp);
    for (guint i = 0; i < props->len; i++) {
        g_string_append(g, g_ptr_array_index(props, i));
    }
    h0 = tcg_cache_hash64(0, g->str, g->len);
    h1 = tcg_cache_hash64(1, g->str, g->len);
    stq_le_p(tcg_cache_fingerprint, h0);
    stq_le_p(tcg_cache_fingerprint + 8, h1);
    snprintf(hex, 33, "%016" PRIx64 "%016" PRIx64, h0, h1);
    if (getenv("XTCG_CACHE_FPSHOW")) {
        fprintf(stderr, "xtcg-cache fingerprint %s:\n%s", hex, g->str);
    }
    return true;
}

/*
 * The images.  Under mmap_lock.  One that is unmapped in part or written
 * over may stay: its identity only says which store to look in, and the
 * guest's bytes decide.
 */
typedef struct CacheImage {
    IntervalTreeNode node;
    uint64_t id;
    bool learn;
} CacheImage;

static IntervalTreeRoot images;
static bool images_on;

bool cache_images_on(void)
{
    return images_on;
}

/*
 * A file changed in the last few seconds may be a build's, run once
 * (XTCG_CACHE_NEW_S, for testing).
 */
static int image_new_s = 10;

static uint64_t image_hash(const uint8_t *p, size_t len, uint64_t size)
{
    const Elf64_Ehdr *e = (const void *)p;
    uint64_t id;

    /* The type is in the same place for either class. */
    if (len < sizeof(Elf32_Ehdr) || memcmp(p, ELFMAG, SELFMAG)
        || (tswap16(e->e_type) != ET_DYN && tswap16(e->e_type) != ET_EXEC)) {
        return 0;
    }
    id = tcg_cache_hash64(size, p, len);
    return id ? id : 1;
}

uint64_t cache_image_id(int fd, bool *too_new)
{
    uint8_t buf[4096];
    struct timespec now;
    struct stat st;
    ssize_t n;

    *too_new = false;
    if (!images_on || fstat(fd, &st) || !S_ISREG(st.st_mode)
        || st.st_size < sizeof(Elf32_Ehdr)) {
        return 0;
    }
    n = pread(fd, buf, sizeof(buf), 0);
    if (n < 0) {
        return 0;
    }
    clock_gettime(CLOCK_REALTIME, &now);
    *too_new = st.st_ctim.tv_sec > now.tv_sec - image_new_s;
    return image_hash(buf, n, st.st_size);
}

uint64_t cache_image_id_mem(const void *image, size_t len)
{
    return images_on ? image_hash(image, len, len) : 0;
}

/*
 * The range libraries go to.  A 64-bit guest's: right below where its other
 * mappings begin, so that code a program makes near them still reaches the
 * libraries (2 GiB).  A 32-bit guest's: near the top, so that what is free
 * stays in one piece.  Two libraries that want the same place cost the
 * second its first choice, no more.
 * To a page, not a larger step: images that all began at the same offset in
 * 2 MiB would share the sets of every table indexed by low address bits.
 */
#if TARGET_ABI_BITS == 32
#define IMAGES_SIZE     (256 * MiB)
#define IMAGES_BASE     (4 * GiB - 128 * MiB - IMAGES_SIZE)
#else
#define IMAGES_SIZE     (1 * GiB)
#define IMAGES_BASE     (task_unmapped_base - IMAGES_SIZE)
#endif

abi_ulong cache_image_addr(uint64_t id, abi_ulong len, int try)
{
    uint64_t page = MAX(TARGET_PAGE_SIZE, qemu_real_host_page_size());
    uint64_t room, at;

    if (len >= IMAGES_SIZE / 2 || try >= 8 || task_unmapped_base < GiB
        || guest_user_max < IMAGES_BASE + IMAGES_SIZE - 1) {
        return 0;
    }
    room = (IMAGES_SIZE - ROUND_UP(len, page)) / page - 1;
    at = tcg_cache_hash64(try, &id, sizeof(id)) % room;
    return ROUND_UP(IMAGES_BASE, page) + at * page;
}

static CacheImage *image_at(abi_ulong start, abi_ulong last)
{
    IntervalTreeNode *n = interval_tree_iter_first(&images, start, last);

    return n ? container_of(n, CacheImage, node) : NULL;
}

void cache_image_add(abi_ulong start, abi_ulong len, uint64_t id, bool learn)
{
    abi_ulong last = start + len - 1;
    CacheImage *m;

    if (!images_on || !id) {
        return;
    }
    while ((m = image_at(start, last))) {
        interval_tree_remove(&m->node, &images);
        g_free(m);
    }
    m = g_new0(CacheImage, 1);
    m->node.start = start;
    m->node.last = last;
    m->id = id;
    m->learn = learn;
    interval_tree_insert(&m->node, &images);
}

void cache_image_exec(abi_ulong addr)
{
    CacheImage *m = images_on ? image_at(addr, addr) : NULL;

    if (m && m->learn) {
        tcg_cache_files_meet(m->id);
    }
}

void cache_image_unmap(abi_ulong start, abi_ulong len)
{
    CacheImage *m;

    if (!images_on) {
        return;
    }
    m = image_at(start, start);
    if (!m || m->node.start != start) {
        m = image_at(start, start + len - 1);
    }
    while (m) {
        IntervalTreeNode *next = interval_tree_iter_next(&m->node, start,
                                                         start + len - 1);

        if (m->node.start >= start) {
            interval_tree_remove(&m->node, &images);
            g_free(m);
        }
        m = next ? container_of(next, CacheImage, node) : NULL;
    }
}

/* Whether @page is an image's, whose translations are kept. */
static bool cache_page_learnt(vaddr page, TCGCacheImage *img)
{
    CacheImage *m = image_at(page, page);

    if (!m || !m->learn) {
        return false;
    }
    img->id = m->id;
    img->base = 0;
    img->size = 0;
    return true;
}

/*
 * A page whose translations are kept: an image's, never SMC-checked
 * (PAGE_FIXED_CODE: a private mapping) and that nothing can write.  The
 * guarded routines contain a fault from a mapping whose file was cut short.
 */
static bool cache_page_image(vaddr page, TCGCacheImage *img)
{
    int want = PAGE_VALID | PAGE_EXEC | PAGE_FIXED_CODE;

    return (page_get_flags(page) & (want | PAGE_WRITE | PAGE_WRITE_ORG))
           == want && cache_page_learnt(page, img);
}

/* The same for one that can be written, whose translations are checked. */
static bool cache_page_image_smc(vaddr page, TCGCacheImage *img)
{
    int want = PAGE_VALID | PAGE_EXEC | PAGE_WRITE;

    return (page_get_flags(page) & want) == want
           && cache_page_learnt(page, img);
}

static void cache_fault(int64_t code)
{
}

static const TCGCacheHost cache_host = {
    .page_image = cache_page_image,
    .page_image_smc = cache_page_image_smc,
    .copy = tcg_cache_gcopy,
    .compare = tcg_cache_gcmp,
    .fault = cache_fault,
    .files_only = true,
};

/* The directory. */

/*
 * The cache's is @dir_last in @dir_mid, if there is that, in @dir_parent,
 * which has to exist.
 */
static char *dir_parent, *dir_mid, *dir_last, *dir_version, *dir_name;
static uid_t start_uid[3];
static gid_t start_gid[3];

/*
 * With a debugger blocks aren't linked across pages, where a breakpoint may
 * come; kept ones are.  A log of code shows what is translated, which kept
 * code isn't.  And the marks that say which of a block's constants depend on
 * the process are made for x86 guests alone.
 */
static bool cache_usable(bool debugger)
{
#ifdef TARGET_I386
    return !debugger
           && !qemu_loglevel_mask(CPU_LOG_TB_OUT_ASM | CPU_LOG_TB_IN_ASM
                                  | CPU_LOG_TB_OP | CPU_LOG_TB_OP_OPT
                                  | CPU_LOG_TB_OP_IND);
#else
    return false;
#endif
}

void cache_init(bool debugger)
{
    const char *dir = getenv("XTCG_CACHE_DIR");
    const char *xdg = getenv("XDG_CACHE_HOME");
    const char *home = getenv("HOME");
    struct stat st;

    if (getauxval(AT_SECURE) || (dir && !*dir) || !cache_usable(debugger)) {
        tcg_cache_files = false;
        if (tcg_cache_mode == TCG_CACHE_ON) {
            tcg_cache_mode = TCG_CACHE_OFF;
        }
        return;
    }
    if (tcg_cache_mode != TCG_CACHE_ON || !tcg_cache_files) {
        return;
    }
    if (dir) {
        g_autofree char *full = g_canonicalize_filename(dir, NULL);

        dir_parent = g_path_get_dirname(full);
        dir_last = g_path_get_basename(full);
    } else if (xdg && g_path_is_absolute(xdg)) {
        dir_parent = g_path_get_dirname(xdg);
        dir_mid = g_path_get_basename(xdg);
        dir_last = g_strdup("xtcg");
    } else if (home && g_path_is_absolute(home) && !stat(home, &st)
               && st.st_uid == getuid()) {
        dir_parent = g_strdup(home);
        dir_mid = g_strdup(".cache");
        dir_last = g_strdup("xtcg");
    } else {
        tcg_cache_mode = TCG_CACHE_OFF;
        tcg_cache_files = false;
        return;
    }
    if (!tcg_cache_test_img_shift) {
        const char *s = getenv("XTCG_CACHE_NEW_S");

        image_new_s = s ? atoi(s) : image_new_s;
        images_on = true;
        tcg_cache_host = &cache_host;
    }
}

static bool close_fds(unsigned first, unsigned last, int flags)
{
#ifdef __NR_close_range
    return !syscall(__NR_close_range, first, last, flags);
#else
    return false;
#endif
}

#ifndef CLOSE_RANGE_UNSHARE
#define CLOSE_RANGE_UNSHARE     (1U << 1)
#endif

/*
 * The writer's first: a descriptor table of its own, with none of the
 * guest's descriptors in it, which would keep a pipe's end or a lock's file
 * open.  @dir_parent takes the numbers of the standard streams too, so that
 * nothing written to those ends up in a file, and stays open: its name may
 * mean another directory once the guest runs.
 */
static int cache_own_fds(void)
{
    int fd;

    if (!dir_parent || !close_fds(3, ~0u, CLOSE_RANGE_UNSHARE)
        || !close_fds(0, tcg_cache_debug ? 1 : 2, 0)) {
        return -1;
    }
    fd = open(dir_parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        while (dup(fd) < 2) {
            continue;
        }
    }
    return fd;
}

static bool cache_setup(void **root, void **top, bool create)
{
    static int parent = -1;
    const TCGStoreOps *ops = &tcg_store_host_ops;
    int at = parent;
    void *b, *v = NULL, *t = NULL;

    if (parent < 0) {
        at = parent = cache_own_fds();
        if (parent < 0) {
            return false;
        }
    }
    if (dir_mid) {
        struct stat st;

        if (create) {
            mkdirat(parent, dir_mid, 0700);
        }
        at = openat(parent, dir_mid, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (at < 0) {
            return !create && errno == ENOENT;
        }
        if (fstat(at, &st) || st.st_uid != getuid()) {
            close(at);
            return false;
        }
    }
    b = tcg_store_dir_open_at(at, dir_last, create);
    if (at != parent) {
        close(at);
    }
    if (b) {
        v = ops->dir_open(b, dir_version, create);
    }
    if (v) {
        t = ops->dir_open(v, dir_name, create);
        ops->dir_close(v);
    }
    if (!t) {
        if (b) {
            ops->dir_close(b);
        }
        return !create;
    }
    *root = b;
    *top = t;
    return true;
}

/* Not qemu_thread_create, which ends the process if it can't. */
static bool cache_spawn(void *(*fn)(void *))
{
    sigset_t set, old;
    pthread_attr_t attr;
    pthread_t th;
    int err;

    sigfillset(&set);
    sigdelset(&set, SIGSEGV);
    sigdelset(&set, SIGFPE);
    sigdelset(&set, SIGILL);
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_sigmask(SIG_SETMASK, &set, &old);
    err = pthread_create(&th, &attr, fn, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    pthread_attr_destroy(&attr);
    return !err;
}

void tcg_cache_dir_init(const char *cpu_model)
{
    int64_t t0 = get_clock();
    char hex[33], version[64];

    if (tcg_cache_mode != TCG_CACHE_ON || !tcg_cache_files) {
        return;
    }
    if (!cache_fingerprint(cpu_model, hex)) {
        return;
    }
    tcg_upkeep_version(version, QEMU_VERSION, QEMU_PKGVERSION);
    dir_version = g_strdup(version);
    dir_name = g_strdup_printf(TARGET_NAME "-%s", hex);
    getresuid(&start_uid[0], &start_uid[1], &start_uid[2]);
    getresgid(&start_gid[0], &start_gid[1], &start_gid[2]);
    if (tcg_cache_dir_start_apart(cache_setup, cache_spawn, t0)) {
        IntervalTreeNode *n = interval_tree_iter_first(&images, 0, -1);

        for (; n; n = interval_tree_iter_next(n, 0, -1)) {
            cache_image_exec(n->start);
        }
    }
}

/*
 * What a process captures once it has given up a privilege isn't written to
 * the cache of the user it was: that user's programs would run it.
 */
void cache_creds_changed(bool always)
{
    uid_t u[3];
    gid_t g[3];

    if (images_on
        && (always || getresuid(&u[0], &u[1], &u[2])
            || getresgid(&g[0], &g[1], &g[2])
            || memcmp(u, start_uid, sizeof(u))
            || memcmp(g, start_gid, sizeof(g)))) {
        tcg_cache_dir_stop();
    }
}
