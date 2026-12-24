/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The translation cache's upkeep (tcg/tcg-cache-upkeep.c): the least
 * recently used images go, nothing that isn't a cache's does, and neither
 * a process in the middle of using one nor an end at any step of a removal
 * leaves a store that doesn't work.
 */

#include "qemu/osdep.h"
#ifndef _WIN32
#include <sys/wait.h>
#include <utime.h>
#endif
#include "tcg/tcg-cache-upkeep.h"

#define ROOM    (TCG_STORE_ART_MAX + sizeof(TCGStoreEnv))
#define KIB     1024ull
#define MIB     (1024 * KIB)
#define DAY     86400
#define FP(c)   "x86_64-" c c c c c c c c c c c c c c c c
#define V1      "v11.2.0-1-g0123456"
#define V2      "v11.2.0-20-gabcdef0-dirty"

static uint8_t *room;
static TCGStoreOps ops;
static uint64_t space_free;
static int64_t clock_now;

static uint64_t test_space(void *dir)
{
    return space_free;
}

static int64_t test_now(void)
{
    return clock_now;
}

static char *root_new(TCGUpkeep *u)
{
    char *path = g_dir_make_tmp("cacheupkeep-XXXXXX", NULL);
    void *root;

    g_assert_nonnull(path);
    ops = tcg_store_host_ops;
    ops.space = test_space;
    space_free = 1ull << 50;
    clock_now = g_get_real_time() / G_USEC_PER_SEC;
    root = ops.dir_open(NULL, path, false);
    g_assert_nonnull(root);
    tcg_upkeep_init(u, &ops, root);
    u->min = u->max = MIB;
    u->now = test_now;
    return path;
}

static void tree_remove(const char *path)
{
    GDir *g = g_dir_open(path, 0, NULL);
    const char *name;

    while (g && (name = g_dir_read_name(g))) {
        g_autofree char *f = g_build_filename(path, name, NULL);

        if (g_file_test(f, G_FILE_TEST_IS_DIR)) {
            tree_remove(f);
        } else {
            g_remove(f);
        }
    }
    if (g) {
        g_dir_close(g);
    }
    g_rmdir(path);
}

static void root_free(TCGUpkeep *u, char *path)
{
    u->ops->dir_close(u->root);
    tree_remove(path);
    g_free(path);
}

/* The directory @a/@b/@c, each made, or NULL. */
static void *dir_at(const TCGUpkeep *u, const char *a, const char *b,
                    const char *c, bool create)
{
    void *d = tcg_store_host_ops.dir_open(u->root, a, create), *e;

    for (int i = 0; i < 2 && d && (i ? c : b); i++) {
        e = tcg_store_host_ops.dir_open(d, i ? c : b, create);
        tcg_store_host_ops.dir_close(d);
        d = e;
    }
    return d;
}

static void file_make(void *dir, const char *name, size_t size)
{
    g_autofree uint8_t *data = g_malloc0(size + 1);
    void *f = tcg_store_host_ops.create(dir, name);

    g_assert_nonnull(f);
    g_assert_true(tcg_store_host_ops.write(f, data, size, 0));
    tcg_store_host_ops.close(f);
}

/* @path's directory last used @ago seconds before clock_now. */
static void dir_age(const char *path, const char *a, const char *b,
                    const char *c, int64_t ago)
{
    g_autofree char *p = g_build_filename(path, a, b, c, NULL);
    int64_t t = clock_now - ago;

#ifdef _WIN32
    HANDLE h = CreateFileA(p, FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, NULL);
    ULARGE_INTEGER v = { .QuadPart = (t + 11644473600ll) * 10000000 };
    FILETIME ft = { v.LowPart, v.HighPart };

    g_assert_true(SetFileTime(h, NULL, NULL, &ft));
    CloseHandle(h);
#else
    struct utimbuf ut = { t, t };

    g_assert_cmpint(utime(p, &ut), ==, 0);
#endif
}

/* An image of @size bytes, in two files, last used @ago seconds ago. */
static void image_make(TCGUpkeep *u, const char *path, const char *a,
                       const char *b, const char *c, size_t size, int64_t ago)
{
    void *d = dir_at(u, a, b, c, true);

    g_assert_nonnull(d);
    file_make(d, "g-0000000000000001.dat", size - size / 4);
    file_make(d, "g-0000000000000001.idx-00000010", size / 4);
    file_make(d, "lock", 0);
    tcg_store_host_ops.dir_close(d);
    dir_age(path, a, b, c, ago);
}

static bool there(const char *path, const char *a, const char *b,
                  const char *c)
{
    g_autofree char *p = g_build_filename(path, a, b, c, NULL);

    return g_file_test(p, G_FILE_TEST_EXISTS);
}

static void test_version(void)
{
    static const char *const t[][3] = {
        { "11.2.0", "v11.2.0-945-g915853612f8", "v11.2.0-945-g915853612f8" },
        { "11.2.0", "", "v11.2.0" },
        { "11.2.0", "Debian 1:11.2+dfsg/1", "v11.2.0-Debian_1_11.2_dfsg_1" },
        { "11.2.0", "v11.2.0-9-gabc-dirty", "v11.2.0-9-gabc-dirty" },
        { "11.2.0", "../../v", "v11.2.0-.._.._v" },
    };
    char name[64];
    g_autofree char *lots = g_strnfill(200, 'x');

    for (int i = 0; i < ARRAY_SIZE(t); i++) {
        tcg_upkeep_version(name, t[i][0], t[i][1]);
        g_assert_cmpstr(name, ==, t[i][2]);
    }
    tcg_upkeep_version(name, "1.0", lots);
    g_assert_cmpint(strlen(name), ==, 63);
}

/* The tally, over calls, processes, damage and the clock. */
static void test_tally(void)
{
    TCGUpkeep u, v;
    char *path = root_new(&u);
    g_autofree char *f = g_build_filename(path, "upkeep", NULL);

    u.max = u.min = 1000 * KIB;
    /* None yet. */
    g_assert_true(tcg_upkeep_wrote(&u, 0));
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.looks, ==, 1);
    g_assert_false(tcg_upkeep_wrote(&u, 0));
    g_assert_false(tcg_upkeep_wrote(&u, 300 * KIB));
    /* Another process's. */
    tcg_upkeep_init(&v, &ops, u.root);
    v.min = v.max = u.max;
    v.now = test_now;
    g_assert_false(tcg_upkeep_wrote(&v, 300 * KIB));
    g_assert_cmpuint(v.total, ==, 600 * KIB);
    /* Written while the lock is taken: added later. */
    {
        void *lock = ops.trylock(u.root);

        g_assert_nonnull(lock);
        g_assert_false(tcg_upkeep_wrote(&u, 200 * KIB));
        tcg_upkeep_look(&u);
        g_assert_cmpuint(u.looks, ==, 1);
        ops.unlock(lock);
    }
    g_assert_false(tcg_upkeep_wrote(&u, 0));
    g_assert_cmpuint(u.total, ==, 800 * KIB);
    /* Too much, but looked at just now; then no longer. */
    g_assert_false(tcg_upkeep_wrote(&u, 300 * KIB));
    clock_now += 100;
    g_assert_true(tcg_upkeep_wrote(&u, 0));
    g_assert_true(tcg_upkeep_wrote(&v, 0));
    /* There is nothing, really. */
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.total, ==, 0);
    g_assert_false(tcg_upkeep_wrote(&v, 0));
    /* A week later; and with the clock set back. */
    clock_now += 8 * DAY;
    g_assert_true(tcg_upkeep_wrote(&v, 0));
    tcg_upkeep_look(&v);
    g_assert_false(tcg_upkeep_wrote(&v, 0));
    clock_now -= 30 * DAY;
    g_assert_true(tcg_upkeep_wrote(&v, 0));
    tcg_upkeep_look(&v);
    /* Damaged, or cut short. */
    for (int i = 0; i < 2; i++) {
        char *data;
        gsize len;

        g_assert_true(g_file_get_contents(f, &data, &len, NULL));
        g_assert_cmpuint(len, ==, 32);
        data[9] ^= 1;
        g_assert_true(g_file_set_contents(f, data, i ? 7 : len, NULL));
        g_free(data);
        clock_now += 100;
        g_assert_true(tcg_upkeep_wrote(&v, 0));
        g_assert_false(tcg_upkeep_wrote(&v, 0) && i > 1);
        tcg_upkeep_look(&v);
        g_assert_false(tcg_upkeep_wrote(&v, 0));
    }
    root_free(&u, path);
}

/* The oldest go, of any version and layout, to an eighth below. */
static void test_oldest(void)
{
    TCGUpkeep u;
    char *path = root_new(&u);

    image_make(&u, path, V1, FP("0a"), "0000000000000001", 200 * KIB, 9 * DAY);
    image_make(&u, path, V1, FP("0a"), "0000000000000002", 200 * KIB, 2 * DAY);
    image_make(&u, path, V1, FP("1b"), "0000000000000001", 200 * KIB, 7 * DAY);
    image_make(&u, path, V2, FP("0a"), "0000000000000003", 200 * KIB, 8 * DAY);
    image_make(&u, path, "0123456789abcdef0123456789abcdef", NULL, NULL,
               200 * KIB, 10 * DAY);
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.total, ==, 1000 * KIB);
    g_assert_cmpuint(u.removed, ==, 0);
    image_make(&u, path, V2, FP("2c"), "0000000000000009", 200 * KIB, 0);
    /* 1200 KiB; the budget is 1024, so that at most 896 stay. */
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.total, ==, 800 * KIB);
    g_assert_cmpuint(u.removed, ==, 2);
    g_assert_cmpuint(u.removed_bytes, ==, 400 * KIB);
    g_assert_false(there(path, "0123456789abcdef0123456789abcdef", NULL,
                         NULL));
    g_assert_false(there(path, V1, FP("0a"), "0000000000000001"));
    g_assert_true(there(path, V1, FP("0a"), "0000000000000002"));
    g_assert_true(there(path, V1, FP("1b"), "0000000000000001"));
    g_assert_true(there(path, V2, FP("0a"), "0000000000000003"));
    g_assert_true(there(path, V2, FP("2c"), "0000000000000009"));
    /* One used in the future is as good as never used. */
    dir_age(path, V2, FP("2c"), "0000000000000009", -40 * DAY);
    u.min = u.max = 700 * KIB;
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.total, ==, 600 * KIB);
    g_assert_false(there(path, V2, FP("2c"), "0000000000000009"));
    /* All of it, then the directories, once they are old. */
    u.min = u.max = 1;
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.total, ==, 0);
    g_assert_true(there(path, V2, FP("0a"), NULL));
    clock_now += 3 * DAY;
    tcg_upkeep_look(&u);
    g_assert_false(there(path, V2, FP("0a"), NULL));
    clock_now += 3 * DAY;
    tcg_upkeep_look(&u);
    g_assert_false(there(path, V1, NULL, NULL));
    g_assert_false(there(path, V2, NULL, NULL));
    root_free(&u, path);
}

static void test_budget(void)
{
    TCGUpkeep u;
    char *path = root_new(&u);

    image_make(&u, path, V1, FP("0a"), "0000000000000001", 500 * KIB, DAY);
    image_make(&u, path, V1, FP("0a"), "0000000000000002", 500 * KIB, 0);
    u.min = 100 * KIB;
    u.max = 5 * MIB;
    space_free = 9100 * KIB;            /* a tenth of it all: 1010 KiB */
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.removed, ==, 0);
    space_free = 8900 * KIB;
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.removed, ==, 1);
    g_assert_true(there(path, V1, FP("0a"), "0000000000000002"));
    u.free_min = 8900 * KIB;
    g_assert_true(tcg_upkeep_room(&u));
    space_free--;
    g_assert_false(tcg_upkeep_room(&u));
    root_free(&u, path);
}

/* Too little free: the stores give way, the oldest first. */
static void test_short(void)
{
    TCGUpkeep u;
    char *path = root_new(&u);
    char id[] = "0000000000000000";

    u.min = u.max = 2000 * KIB;
    u.free_min = 1000 * KIB;
    for (int i = 0; i < 10; i++) {
        id[15] = '0' + i;
        image_make(&u, path, V1, FP("0a"), id, 100 * KIB, (10 - i) * DAY);
    }
    space_free = 1000 * KIB;
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.removed, ==, 0);
    /* 100 KiB missing: 900 may stay, so an eighth less do. */
    space_free = 900 * KIB;
    g_assert_false(tcg_upkeep_room(&u));
    clock_now += 100;
    g_assert_true(tcg_upkeep_wrote(&u, 0));
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.total, ==, 700 * KIB);
    g_assert_false(there(path, V1, FP("0a"), "0000000000000002"));
    g_assert_true(there(path, V1, FP("0a"), "0000000000000003"));
    space_free += 300 * KIB;
    clock_now += 100;
    g_assert_true(tcg_upkeep_room(&u));
    g_assert_false(tcg_upkeep_wrote(&u, 0));
    /* Nothing free, not even without them: a tenth of all there is. */
    space_free = 200 * KIB;
    g_assert_true(tcg_upkeep_wrote(&u, 0));
    u.free_min = 5 * MIB;
    space_free = 800 * KIB;
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.total, ==, 100 * KIB);
    g_assert_true(there(path, V1, FP("0a"), "0000000000000009"));
    /* And that is enough, though there still is no room. */
    space_free += 600 * KIB;
    clock_now += 100;
    g_assert_false(tcg_upkeep_wrote(&u, 0));
    root_free(&u, path);
}

/* What a cache wouldn't have made stays, and what holds it. */
static void test_others(void)
{
    static const char *const names[] = {
        "v1", "version", "0123456789abcdef", FP("0a"), "photos",
        "0123456789ABCDEF0123456789ABCDEF",
    };
    TCGUpkeep u;
    char *path = root_new(&u);
    void *d;

    u.min = u.max = 1;
    for (int i = 0; i < ARRAY_SIZE(names); i++) {
        d = dir_at(&u, names[i], NULL, NULL, true);
        file_make(d, "g-mine", 10);
        tcg_store_host_ops.dir_close(d);
        d = dir_at(&u, names[i], "sub", "0000000000000001", true);
        file_make(d, "g-mine", 10);
        tcg_store_host_ops.dir_close(d);
    }
    image_make(&u, path, V1, FP("0a"), "0000000000000001", KIB, 9 * DAY);
    d = dir_at(&u, V1, FP("0a"), "0000000000000001", false);
    file_make(d, "notes.txt", 10);
    tcg_store_host_ops.dir_close(d);
    d = dir_at(&u, V1, FP("0a"), "00000000000000012", true);
    file_make(d, "g-0000000000000001.dat", 10);
    tcg_store_host_ops.dir_close(d);
#ifndef _WIN32
    {
        /* Nor behind a link. */
        g_autofree char *l = g_build_filename(path, V2, NULL);

        g_assert_cmpint(symlink(V1, l), ==, 0);
        g_free(g_steal_pointer(&l));
    }
#endif
    clock_now += 9 * DAY;
    tcg_upkeep_look(&u);
    for (int i = 0; i < ARRAY_SIZE(names); i++) {
        g_assert_true(there(path, names[i], "g-mine", NULL));
        g_assert_true(there(path, names[i], "sub", "0000000000000001"));
    }
    d = dir_at(&u, V1, FP("0a"), "0000000000000001", false);
    g_assert_nonnull(d);
    tcg_store_host_ops.dir_close(d);
    {
        g_autofree char *at = g_build_filename(path, V1, FP("0a"),
                                               "0000000000000001", NULL);

        g_assert_true(there(at, "notes.txt", NULL, NULL));
        g_assert_false(there(at, "g-0000000000000001.dat", NULL, NULL));
    }
    g_assert_true(there(path, V1, FP("0a"), "00000000000000012"));
    root_free(&u, path);
}

/* A store in use. */

static TCGStoreEnv key_of(uint64_t id, uint32_t n)
{
    return (TCGStoreEnv) { .kind = 1, .id = id, .rva = 0x1000 + n * 16ull };
}

static size_t art_make(uint32_t *a, uint32_t n)
{
    for (int i = 0; i < 64; i++) {
        a[i] = n * 0x01000193u + i * 0x9e3779b9u;
    }
    return 256;
}

static TCGStoreResult put(TCGStoreWriter *w, const TCGStoreDir *d,
                          uint32_t from, uint32_t to)
{
    g_autofree uint8_t *b = g_malloc((to - from) * TCG_STORE_ENV_ROOM(256));
    TCGStoreStats st = { 0 };
    size_t len = 0;

    for (uint32_t n = from; n < to; n++) {
        TCGStoreEnv k = key_of(d->id, n);
        uint32_t a[64];
        size_t size = art_make(a, n);

        len += tcg_store_envelope(b + len, &k, a, size);
    }
    return tcg_store_publish(w, d, b, len, &st);
}

static bool right(const TCGStoreEnv *e, void *opaque)
{
    uint32_t want[64];

    art_make(want, *(uint32_t *)opaque);
    g_assert_cmpmem(e + 1, e->len - sizeof(*e), want, 256);
    return true;
}

static int found(const TCGStoreSnap *s, uint32_t from, uint32_t to)
{
    int got = 0;

    for (uint32_t n = from; n < to; n++) {
        TCGStoreEnv k = key_of(s->id, n);

        got += tcg_store_select(s, &k, room, ROOM, right, &n, NULL);
    }
    return got;
}

static TCGStoreDir store_at(const TCGUpkeep *u, uint64_t id, bool create)
{
    TCGStoreDir d = { .ops = &tcg_store_host_ops, .id = id };
    char name[17];

    snprintf(name, sizeof(name), "%016" PRIx64, id);
    d.dir = dir_at(u, V1, FP("0a"), name, create);
    return d;
}

/*
 * Removed under a process that has it open: what is mapped stays, the
 * handle says that it is gone, and a new directory works.
 */
static void test_in_use(void)
{
    TCGUpkeep u;
    char *path = root_new(&u);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreDir d = store_at(&u, 1, true), e;
    TCGStoreSnap s;
    void *lock;

    u.min = u.max = 1;
    g_assert_cmpint(put(w, &d, 0, 500), ==, TCG_STORE_OK);
    g_assert_true(tcg_store_snap_open(&s, &d));
    g_assert_cmpint(found(&s, 0, 500), ==, 500);
    g_assert_false(ops.dir_gone(d.dir));
    /* Not while somebody writes. */
    lock = ops.trylock(d.dir);
    g_assert_nonnull(lock);
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.busy, ==, 1);
    g_assert_cmpuint(u.removed, ==, 0);
    ops.unlock(lock);
    g_assert_false(ops.dir_gone(d.dir));
    tcg_upkeep_look(&u);
    g_assert_cmpuint(u.removed, ==, 1);
    g_assert_false(there(path, V1, FP("0a"), "0000000000000001"));
    g_assert_true(ops.dir_gone(d.dir));
    g_assert_cmpint(found(&s, 0, 500), ==, 500);
    g_assert_cmpint(put(w, &d, 500, 600), >=, TCG_STORE_BUSY);
    e = store_at(&u, 1, true);
    g_assert_nonnull(e.dir);
    g_assert_cmpint(put(w, &e, 500, 600), ==, TCG_STORE_OK);
    g_assert_cmpint(put(w, &d, 600, 700), >=, TCG_STORE_BUSY);
    tcg_store_snap_close(&s);
    g_assert_true(tcg_store_snap_open(&s, &e));
    g_assert_cmpint(found(&s, 0, 600), ==, 100);
    tcg_store_snap_close(&s);
    ops.dir_close(d.dir);
    ops.dir_close(e.dir);
    tcg_store_writer_free(w);
    root_free(&u, path);
}

/* The lock's file removed by its holder: who opened it has no lock. */
static void *raced_dir;
static int raced;

static bool race_remove(void *dir, const char *name)
{
    if (!strcmp(name, "lock") && !raced++) {
        void *l;

        g_assert_true(tcg_store_host_ops.remove(dir, name));
        /* Another process, between the two steps, makes its own. */
        l = tcg_store_host_ops.trylock(raced_dir);
        g_assert_nonnull(l);
        file_make(raced_dir, "g-0000000000000005.dat", 10);
        tcg_store_host_ops.unlock(l);
        return true;
    }
    return tcg_store_host_ops.remove(dir, name);
}

static void test_filled_anew(void)
{
    TCGUpkeep u;
    char *path = root_new(&u);
    TCGStoreDir d = store_at(&u, 1, true);
    TCGStoreWriter *w = tcg_store_writer_new();

    u.min = u.max = 1;
    g_assert_cmpint(put(w, &d, 0, 100), ==, TCG_STORE_OK);
    ops.remove = race_remove;
    raced_dir = d.dir;
    raced = 0;
    tcg_upkeep_look(&u);
    g_assert_cmpint(raced, ==, 1);
    g_assert_false(ops.dir_gone(d.dir));
    {
        g_autofree char *at = g_build_filename(path, V1, FP("0a"),
                                               "0000000000000001", NULL);

        g_assert_true(there(at, "g-0000000000000005.dat", NULL, NULL));
        g_assert_false(there(at, "g-0000000000000001.dat", NULL, NULL));
    }
    ops.dir_close(d.dir);
    tcg_store_writer_free(w);
    root_free(&u, path);
}

/* An end after each step of a look. */
static int steps_left;

static bool step(void)
{
    return steps_left > 0 && steps_left--;
}

static bool step_remove(void *dir, const char *name)
{
    return step() && tcg_store_host_ops.remove(dir, name);
}

static bool step_dir_remove(void *dir, const char *name)
{
    return step() && tcg_store_host_ops.dir_remove(dir, name);
}

static bool step_write(void *fh, const void *data, size_t len, uint64_t off)
{
    if (!step()) {
        tcg_store_host_ops.write(fh, data, len / 2, off);
        return false;
    }
    return tcg_store_host_ops.write(fh, data, len, off);
}

static void *step_create(void *dir, const char *name)
{
    return step() ? tcg_store_host_ops.create(dir, name) : NULL;
}

static bool step_stop(void)
{
    return !step();
}

static void test_ended(void)
{
    for (int stop = 0; stop < 2; stop++) {
        bool done = false;

        for (int k = 0; !done; k++) {
            TCGUpkeep u;
            char *path = root_new(&u);
            TCGStoreWriter *w = tcg_store_writer_new();

            g_assert_cmpint(k, <, 200);
            for (int id = 1; id < 4; id++) {
                TCGStoreDir d = store_at(&u, id, true);

                tcg_store_writer_limits(w, 32 * KIB, 4, 8);
                for (int i = 0; i < 4; i++) {
                    g_assert_cmpint(put(w, &d, i * 100, i * 100 + 60), ==,
                                    TCG_STORE_OK);
                }
                ops.dir_close(d.dir);
            }
            u.min = u.max = 1;
            steps_left = k;
            if (stop) {
                u.stop = step_stop;
            } else {
                ops.remove = step_remove;
                ops.dir_remove = step_dir_remove;
                ops.write = step_write;
                ops.create = step_create;
            }
            if (!tcg_upkeep_look(&u)) {
                /* Not left at that by the process that stopped. */
                g_assert_true(stop);
                g_assert_true(tcg_upkeep_wrote(&u, 0));
            }
            done = steps_left > 0;
            /* Whatever is left can be written to, and read. */
            ops = tcg_store_host_ops;
            ops.space = test_space;
            u.stop = NULL;
            for (int id = 1; id < 4; id++) {
                TCGStoreDir d = store_at(&u, id, true);
                TCGStoreSnap s;

                g_assert_nonnull(d.dir);
                g_assert_cmpint(put(w, &d, 1000, 1050), ==, TCG_STORE_OK);
                g_assert_true(tcg_store_snap_open(&s, &d));
                g_assert_cmpint(found(&s, 1000, 1050), ==, 50);
                found(&s, 0, 400);
                tcg_store_snap_close(&s);
                ops.dir_close(d.dir);
            }
            /* The next one goes on. */
            tcg_upkeep_init(&u, &ops, u.root);
            u.min = u.max = 1;
            u.now = test_now;
            clock_now += 100;
            g_assert_true(tcg_upkeep_wrote(&u, KIB));
            tcg_upkeep_look(&u);
            g_assert_cmpuint(u.total, ==, 0);
            for (int id = 1; id < 4; id++) {
                g_assert_null(store_at(&u, id, false).dir);
            }
            tcg_store_writer_free(w);
            root_free(&u, path);
        }
    }
}

static void test_used(void)
{
    TCGUpkeep u;
    char *path = root_new(&u);
    void *d;

    image_make(&u, path, V1, FP("0a"), "0000000000000001", KIB, 5 * DAY);
    d = dir_at(&u, V1, FP("0a"), "0000000000000001", false);
    g_assert_cmpint(ops.dir_time(d), ==, clock_now - 5 * DAY);
    tcg_upkeep_used(&u, d);
    g_assert_cmpint(ABS(ops.dir_time(d) - clock_now), <, 60);
    dir_age(path, V1, FP("0a"), "0000000000000001", 1000);
    tcg_upkeep_used(&u, d);
    g_assert_cmpint(ops.dir_time(d), ==, clock_now - 1000);
    dir_age(path, V1, FP("0a"), "0000000000000001", -5 * DAY);
    tcg_upkeep_used(&u, d);
    g_assert_cmpint(ABS(ops.dir_time(d) - clock_now), <, 60);
    /* A file made in it renews it too, touched before or not. */
    dir_age(path, V1, FP("0a"), "0000000000000001", 5 * DAY);
    file_make(d, "tmp", 1);
    g_assert_cmpint(ABS(ops.dir_time(d) - clock_now), <, 60);
    ops.dir_close(d);
    root_free(&u, path);
}

/*
 * Processes that write to a few images and read them, while each also
 * removes what is over a small budget, killed at any moment.
 */
static void worker(const char *path, uint32_t seed)
{
    g_autoptr(GRand) r = g_rand_new_with_seed(seed);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGUpkeep u;

    ops = tcg_store_host_ops;
    ops.space = test_space;
    space_free = 1ull << 50;
    tcg_upkeep_init(&u, &ops, ops.dir_open(NULL, path, false));
    u.min = u.max = 600 * KIB;
    g_assert_nonnull(u.root);
    for (;;) {
        TCGStoreDir d = store_at(&u, g_rand_int_range(r, 1, 6), true);
        TCGStoreSnap s;

        for (int i = 0; d.dir && i < 8; i++) {
            uint32_t from = g_rand_int_range(r, 0, 5000);
            TCGStoreResult got = put(w, &d, from, from + 60);

            g_assert_cmpint(got, !=, TCG_STORE_BAD);
            if (tcg_store_snap_open(&s, &d)) {
                found(&s, from, from + 60);
            }
            tcg_store_snap_close(&s);
            if (got == TCG_STORE_OK) {
                tcg_upkeep_wrote(&u, 20 * KIB);
            }
            if (g_rand_int_range(r, 0, 4) == 0) {
                tcg_upkeep_look(&u);
            }
        }
        if (d.dir) {
            ops.dir_close(d.dir);
        }
    }
}

#ifdef _WIN32
static HANDLE worker_start(const char *path, uint32_t seed)
{
    STARTUPINFOA si = { .cb = sizeof(si) };
    PROCESS_INFORMATION pi;
    char exe[MAX_PATH], line[2 * MAX_PATH + 64];

    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(line, sizeof(line), "\"%s\" --worker \"%s\" %u", exe, path, seed);
    g_assert_true(CreateProcessA(exe, line, NULL, NULL, FALSE, 0, NULL, NULL,
                                 &si, &pi));
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static void worker_end(HANDLE h)
{
    DWORD code;

    TerminateProcess(h, 99);
    g_assert_cmpuint(WaitForSingleObject(h, 10000), ==, WAIT_OBJECT_0);
    g_assert_true(GetExitCodeProcess(h, &code));
    CloseHandle(h);
    g_assert_cmpuint(code, ==, 99);
}
#else
#define HANDLE pid_t

static pid_t worker_start(const char *path, uint32_t seed)
{
    pid_t pid = fork();

    g_assert_cmpint(pid, >=, 0);
    if (!pid) {
        worker(path, seed);
    }
    return pid;
}

static void worker_end(pid_t pid)
{
    int status;

    g_assert_cmpint(kill(pid, SIGKILL), ==, 0);
    g_assert_cmpint(waitpid(pid, &status, 0), ==, pid);
    g_assert_true(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
}
#endif

static void test_processes(void)
{
    TCGUpkeep u;
    char *path = root_new(&u);
    HANDLE pid[8] = { 0 };
    int64_t end = g_get_monotonic_time()
                  + (g_test_quick() ? 3 : 30) * G_USEC_PER_SEC;
    TCGStoreWriter *w = tcg_store_writer_new();
    int ended = 0;

    while (g_get_monotonic_time() < end) {
        int i = g_test_rand_int_range(0, ARRAY_SIZE(pid));

        if (pid[i]) {
            worker_end(pid[i]);
            ended++;
        }
        pid[i] = worker_start(path, g_test_rand_int());
        g_usleep(g_test_rand_int_range(0, 20000));
    }
    for (int i = 0; i < ARRAY_SIZE(pid); i++) {
        if (pid[i]) {
            worker_end(pid[i]);
        }
    }
    /* Nothing left behind keeps it from coming within the budget. */
    u.min = u.max = 600 * KIB;
    tcg_upkeep_look(&u);
    g_test_message("%d ended; %" PRIu64 " KiB at the end", ended,
                   u.total / 1024);
    g_assert_cmpuint(u.total, <=, 600 * KIB);
    for (int id = 1; id < 6; id++) {
        TCGStoreDir d = store_at(&u, id, true);
        TCGStoreSnap s;

        g_assert_nonnull(d.dir);
        g_assert_cmpint(put(w, &d, 9000, 9050), ==, TCG_STORE_OK);
        g_assert_true(tcg_store_snap_open(&s, &d));
        g_assert_cmpint(found(&s, 9000, 9050), ==, 50);
        found(&s, 0, 5000);
        tcg_store_snap_close(&s);
        ops.dir_close(d.dir);
    }
    tcg_store_writer_free(w);
    root_free(&u, path);
}

int main(int argc, char **argv)
{
    room = g_malloc(ROOM);
    if (argc == 4 && !strcmp(argv[1], "--worker")) {
        worker(argv[2], g_ascii_strtoull(argv[3], NULL, 10));
    }
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/cache-upkeep/version", test_version);
    g_test_add_func("/cache-upkeep/tally", test_tally);
    g_test_add_func("/cache-upkeep/oldest", test_oldest);
    g_test_add_func("/cache-upkeep/budget", test_budget);
    g_test_add_func("/cache-upkeep/short", test_short);
    g_test_add_func("/cache-upkeep/others", test_others);
    g_test_add_func("/cache-upkeep/in-use", test_in_use);
    g_test_add_func("/cache-upkeep/filled-anew", test_filled_anew);
    g_test_add_func("/cache-upkeep/ended", test_ended);
    g_test_add_func("/cache-upkeep/used", test_used);
    g_test_add_func("/cache-upkeep/processes", test_processes);
    return g_test_run();
}
