/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The translation cache's files (tcg/tcg-cache-store.c): what is
 * published is found, whatever ends a writer or damages a file.
 *
 * An artifact's bytes follow from its key and its variant, so any reader
 * can tell a wrong one.
 */

#include "qemu/osdep.h"
#ifndef _WIN32
#include <sys/wait.h>
#endif
#include "tcg/tcg-cache-store.h"

#define ID      0x1122334455667788ull
#define ROOM    (TCG_STORE_ART_MAX + sizeof(TCGStoreEnv))

typedef struct Art {
    uint32_t n, variant;
    uint32_t w[];
} Art;

static uint8_t *room;

static uint32_t mix(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x45d9f3b;
    x ^= x >> 16;
    x *= 0x45d9f3b;
    return x ^ x >> 16;
}

static TCGStoreEnv key_of(uint64_t id, uint32_t n)
{
    return (TCGStoreEnv) {
        .kind = 1, .id = id, .rva = 0x1000 + n * 7ull, .flags = n & 3,
        .cs_base = n % 5 ? 0 : 0x400000,
    };
}

/* The number of words is the key's too: from 1 to about 200. */
static size_t art_make(Art *a, uint32_t n, uint32_t variant)
{
    uint32_t words = mix(n) % 200;

    a->n = n;
    a->variant = variant;
    for (uint32_t i = 0; i < words; i++) {
        /* Half of them as in others, as code is. */
        a->w[i] = i & 2 ? mix(i) : mix(n * 31 + variant * 1009 + i);
    }
    /* Lengths that aren't a multiple of 8 too. */
    return sizeof(*a) + words * 4 - (words ? n & 3 : 0);
}

static bool art_ok(const TCGStoreEnv *e)
{
    static uint32_t want[256];
    const Art *a = (const void *)(e + 1);
    TCGStoreEnv k = key_of(e->id, a->n);
    size_t len = art_make((Art *)want, a->n, a->variant);

    return e->rva == k.rva && e->flags == k.flags && e->cs_base == k.cs_base
           && e->len == sizeof(*e) + len && !memcmp(want, a, len);
}

typedef struct Buf {
    uint8_t *b;
    size_t len, room;
} Buf;

static void buf_add(Buf *b, uint64_t id, uint32_t n, uint32_t variant)
{
    uint32_t a[256];
    TCGStoreEnv k = key_of(id, n);
    size_t len = art_make((Art *)a, n, variant);

    if (b->len + TCG_STORE_ENV_ROOM(len) > b->room) {
        b->room = 2 * b->room + 4096;
        b->b = g_realloc(b->b, b->room);
    }
    b->len += tcg_store_envelope(b->b + b->len, &k, a, len);
}

static Buf buf_of(uint32_t from, uint32_t to)
{
    Buf b = { 0 };

    for (uint32_t n = from; n < to; n++) {
        buf_add(&b, ID, n, 0);
    }
    return b;
}

/* A directory for a test, and its store. */
static char *tmp_new(TCGStoreDir *d)
{
    char *path = g_dir_make_tmp("cachestore-XXXXXX", NULL);

    g_assert_nonnull(path);
    *d = (TCGStoreDir) { .ops = &tcg_store_host_ops, .id = ID };
    memset(d->fp, 0x5a, sizeof(d->fp));
    d->dir = d->ops->dir_open(NULL, path, false);
    g_assert_nonnull(d->dir);
    return path;
}

static int dir_count(const char *path, const char *with)
{
    GDir *g = g_dir_open(path, 0, NULL);
    const char *name;
    int n = 0;

    while ((name = g_dir_read_name(g))) {
        n += !!strstr(name, with);
    }
    g_dir_close(g);
    return n;
}

static void dir_empty(const char *path)
{
    GDir *g = g_dir_open(path, 0, NULL);
    const char *name;

    while ((name = g_dir_read_name(g))) {
        g_autofree char *f = g_build_filename(path, name, NULL);

        g_remove(f);
    }
    g_dir_close(g);
}

static void tmp_free(TCGStoreDir *d, char *path)
{
    tcg_store_host_ops.dir_close(d->dir);
    dir_empty(path);
    g_rmdir(path);
    g_free(path);
}

typedef struct Got {
    int n;
    uint32_t variant[64];
    uint32_t key;
} Got;

static bool got_use(const TCGStoreEnv *e, void *opaque)
{
    Got *g = opaque;

    g_assert_true(art_ok(e));
    g_assert_cmpuint(((const Art *)(e + 1))->n, ==, g->key);
    g->variant[g->n++] = ((const Art *)(e + 1))->variant;
    return false;
}

static Got get(const TCGStoreSnap *s, uint32_t n)
{
    TCGStoreEnv k = key_of(ID, n);
    Got g = { .key = n };
    int passed = tcg_store_select(s, &k, room, ROOM, got_use, &g, NULL);

    g_assert_cmpint(passed, ==, g.n);
    return g;
}

/* How many of [@from, @to) are found; each found is right. */
static int count(const TCGStoreDir *d, uint32_t from, uint32_t to)
{
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    int found = 0;

    tcg_store_snap_open(s, d);
    for (uint32_t n = from; n < to; n++) {
        found += !!get(s, n).n;
    }
    tcg_store_snap_close(s);
    return found;
}

static TCGStoreResult put(TCGStoreWriter *w, const TCGStoreDir *d,
                          uint32_t from, uint32_t to, TCGStoreStats *st)
{
    TCGStoreStats none = { 0 };
    Buf b = buf_of(from, to);
    TCGStoreResult r = tcg_store_publish(w, d, b.b, b.len, st ? st : &none);

    g_free(b.b);
    return r;
}

/*
 * Coded entries: what each generation has after its first bytes is
 * smaller, is found, and isn't written again; with those bytes damaged,
 * none that needs them is used.
 */
static void test_coded(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreStats st = { 0 }, plain = { 0 }, again = { 0 };
    const uint32_t n = 4000;
    g_autofree char *name = NULL;
    uint8_t b;
    FILE *f;

    put(w, &d, 0, n, &plain);
    g_assert_cmpint(count(&d, 0, n), ==, n);
    dir_empty(path);
    tcg_store_writer_lz4(w, 8, NULL);
    g_assert_cmpint(put(w, &d, 0, n, &st), ==, TCG_STORE_OK);
    g_assert_cmpint(st.batches, >, 1);
    g_assert_cmpuint(st.bytes, <, plain.bytes * 9 / 10);
    g_assert_cmpint(count(&d, 0, n), ==, n);
    g_assert_cmpint(put(w, &d, 0, n, &again), ==, TCG_STORE_NOTHING);
    g_assert_cmpint(again.dups, ==, n);
    /* A writer that doesn't code reads and knows them too. */
    tcg_store_writer_lz4(w, 0, NULL);
    g_assert_cmpint(put(w, &d, 0, n + 10, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(count(&d, 0, n + 10), ==, n + 10);

    name = g_build_filename(path, "g-0000000000000001.dat", NULL);
    f = fopen(name, "r+b");
    g_assert_nonnull(f);
    fseek(f, 30000, SEEK_SET);
    g_assert_cmpint(fread(&b, 1, 1, f), ==, 1);
    b ^= 1;
    fseek(f, 30000, SEEK_SET);
    fwrite(&b, 1, 1, f);
    fclose(f);
    g_assert_cmpint(count(&d, 0, n + 10), <, n / 2);
    /* And they are written again. */
    tcg_store_writer_lz4(w, 8, NULL);
    g_assert_cmpint(put(w, &d, 0, n + 10, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(count(&d, 0, n + 10), ==, n + 10);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/*
 * The bytes that others are coded against, at the @bad_nth read of a file's
 * start from now on: not read at all, or (bad_flip) read wrong.
 */
static int bad_nth;
static bool bad_flip;

static int64_t bad_copy(void *dst, const void *src, size_t len)
{
    bool start = len >= 1024 && !((uintptr_t)src & 4095);

    memcpy(dst, src, len);
    if (!start || !bad_nth || --bad_nth) {
        return 0;
    }
    if (bad_flip) {
        ((uint8_t *)dst)[1000] ^= 1;
        return 0;
    }
    return 1;
}

static void bad_fault(int64_t code)
{
}

static void test_coded_unread(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreOps ops = tcg_store_host_ops;
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    g_autofree TCGStoreSnap *t = g_new0(TCGStoreSnap, 1);
    TCGStoreStats st = { 0 };
    const uint32_t n = 2000;

    ops.copy = bad_copy;
    ops.fault = bad_fault;
    d.ops = &ops;
    tcg_store_writer_lz4(w, 8, NULL);
    g_assert_cmpint(put(w, &d, 0, n, NULL), ==, TCG_STORE_OK);

    /* A snapshot without it says so, and isn't the same as one with it. */
    bad_nth = 1;
    tcg_store_snap_open(s, &d);
    g_assert_true(s->partial);
    tcg_store_snap_open(t, &d);
    g_assert_false(t->partial);
    g_assert_false(tcg_store_snap_same(s, t));
    tcg_store_snap_close(s);
    tcg_store_snap_close(t);
    /* A writer leaves the files alone. */
    for (int nth = 1; nth < 40; nth++) {
        TCGStoreStats again = { 0 };

        bad_nth = nth;
        put(w, &d, 0, n, &again);
        g_assert_cmpint(again.entries, ==, 0);
    }
    /* Read wrong at any time, it never makes entries that are wrong. */
    bad_flip = true;
    for (int nth = 1; nth < 40; nth++) {
        bad_nth = nth;
        put(w, &d, n + nth * 20, n + nth * 20 + 20, &st);
    }
    bad_nth = 0;
    put(w, &d, 0, n + 800, NULL);
    g_assert_cmpint(count(&d, 0, n + 800), ==, n + 800);
    tcg_store_writer_free(w);
    tcg_store_host_ops.dir_close(d.dir);
    dir_empty(path);
    g_rmdir(path);
    g_free(path);
}

/* Told to hurry, a writer codes no more; what it writes is right. */
static void test_coded_hurry(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreStats coded = { 0 }, plain = { 0 };
    int hurry = 0;

    tcg_store_writer_lz4(w, 8, &hurry);
    put(w, &d, 0, 1000, NULL);
    put(w, &d, 1000, 2000, &coded);
    hurry = 1;
    put(w, &d, 2000, 3000, &plain);
    g_assert_cmpuint(coded.bytes, <, plain.bytes * 9 / 10);
    g_assert_cmpint(count(&d, 0, 3000), ==, 3000);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

static void test_basic(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreStats st = { 0 };
    uint32_t n = 0;

    g_assert_cmpint(count(&d, 0, 10), ==, 0);
    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 4, 8);
    for (int i = 0; i < 150; i++) {
        int more = g_test_rand_int_range(1, 60);

        g_assert_cmpint(put(w, &d, n, n + more, &st), ==, TCG_STORE_OK);
        /* Again, with some more behind: only those are added. */
        if (i % 7 == 0) {
            g_assert_cmpint(put(w, &d, n, n + more, &st), ==,
                            TCG_STORE_NOTHING);
        }
        n += more;
    }
    g_assert_cmpuint(st.entries, ==, n);
    g_assert_cmpuint(st.gens, ==, 1);
    g_assert_cmpuint(st.idx, >, 5);
    g_assert_cmpint(count(&d, 0, n), ==, n);
    g_assert_cmpint(count(&d, n, n + 1000), ==, 0);
    g_assert_cmpint(dir_count(path, ".idx-"), ==, 2);
    g_assert_cmpint(dir_count(path, "tmp"), ==, 0);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

static bool seen_env(const TCGStoreEnv *e, void *opaque)
{
    g_assert_true(art_ok(e));
    return true;
}

/* Batches larger than one may be, and tables of many entries. */
static void test_large(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreStats st = { 0 };
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    uint32_t n = 60000;
    uint64_t page = 0;

    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 2, 100);
    g_assert_cmpint(put(w, &d, 0, n, &st), ==, TCG_STORE_OK);
    g_assert_cmpuint(st.batches, >, 3);
    g_assert_cmpuint(st.idx, >, 0);
    g_assert_cmpint(count(&d, 0, n), ==, n);
    g_assert_true(tcg_store_snap_open(s, &d));
    g_assert_cmpuint(tcg_store_each(s, room, ROOM, seen_env, NULL, NULL),
                     ==, n);
    while (tcg_store_touch(s, page)) {
        page++;
    }
    g_assert_cmpuint(page, >=, s->g[0].size / 4096);
    tcg_store_snap_close(s);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* Several artifacts of a key: the newest first, each once. */
static void test_variants(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    TCGStoreStats st = { 0 };
    Got g;

    for (uint32_t v = 0; v < 3; v++) {
        Buf b = { 0 };

        buf_add(&b, ID, 5, v);
        buf_add(&b, ID, 5, v);
        buf_add(&b, ID, 6, v);
        g_assert_cmpint(tcg_store_publish(w, &d, b.b, b.len, &st), ==,
                        TCG_STORE_OK);
        g_free(b.b);
    }
    g_assert_cmpuint(st.entries, ==, 6);
    g_assert_cmpuint(st.dups, ==, 3);
    tcg_store_snap_open(s, &d);
    g = get(s, 5);
    g_assert_cmpint(g.n, ==, 3);
    for (int i = 0; i < 3; i++) {
        g_assert_cmpint(g.variant[i], ==, 2 - i);
    }
    tcg_store_snap_close(s);
    /* Another build's entries, and another image's, are none of ours. */
    d.fp[3] ^= 1;
    g_assert_cmpint(count(&d, 5, 7), ==, 0);
    d.fp[3] ^= 1;
    d.id ^= 1;
    g_assert_cmpint(count(&d, 5, 7), ==, 0);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/*
 * What is in the index comes before what follows it, and neither keeps
 * the other's out.
 */
static void test_order(void)
{
    static const uint32_t want[] = { 5, 4, 3, 2, 11, 10, 9, 8 };
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    TCGStoreStats st = { 0 };
    Got g;

    for (uint32_t v = 0; v < 12; v++) {
        Buf b = { 0 };

        /* An index over the first six batches, and none after it. */
        tcg_store_writer_limits(w, TCG_STORE_FILE_MAX,
                                v == 6 ? 1 : TCG_STORE_TAIL_MAX, 100);
        buf_add(&b, ID, 5, v);
        g_assert_cmpint(tcg_store_publish(w, &d, b.b, b.len, &st), ==,
                        TCG_STORE_OK);
        g_free(b.b);
    }
    tcg_store_snap_open(s, &d);
    g_assert_cmpint(s->g[0].idx_count, ==, 6);
    g_assert_cmpint(s->g[0].n_tail, ==, 6);
    g = get(s, 5);
    g_assert_cmpint(g.n, ==, ARRAY_SIZE(want));
    for (int i = 0; i < g.n; i++) {
        g_assert_cmpint(g.variant[i], ==, want[i]);
    }
    tcg_store_snap_close(s);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* No more than a few batches follow a small index, or a share a large one. */
static void test_index_share(void)
{
    enum { N = 500 };
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    TCGStoreStats st = { 0 };
    uint32_t n = 0;

    for (int i = 0; i < 80; i++) {
        Buf b = buf_of(n, n + N);
        uint32_t in_tail = 0;

        n += N;
        g_assert_cmpint(tcg_store_publish(w, &d, b.b, b.len, &st), ==,
                        TCG_STORE_OK);
        g_free(b.b);
        tcg_store_snap_open(s, &d);
        for (int t = 0; t < s->g[0].n_tail; t++) {
            in_tail += s->g[0].tail[t].n;
        }
        g_assert_cmpint(s->g[0].idx_n + in_tail, ==, n);
        g_assert_cmpint(in_tail, <=, MAX(4 * N, s->g[0].idx_n / 8 + N));
        if (s->g[0].idx_n <= 8192) {
            g_assert_cmpint(s->g[0].n_tail, <=, 4);
        }
        g_assert_cmpint(get(s, n - 1).n, ==, 1);
        g_assert_cmpint(get(s, i).n, ==, 1);
        tcg_store_snap_close(s);
    }
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

static bool packed_use(const TCGStoreEnv *env, void *opaque)
{
    int *seen = opaque;

    g_assert_cmpint(env->method, ==, TCG_STORE_PACKED);
    g_assert_cmpint(env->full, ==, 100);
    g_assert_cmpint(env->len, ==, sizeof(*env) + 12);
    g_assert_true(tcg_store_stored(env) == (uint8_t *)(env + 1) + 100 - 12);
    g_assert_cmpmem(tcg_store_stored(env), 12, "compact form", 12);
    ++*seen;
    return true;
}

/* A compact form is given back as it is stored, once an artifact. */
static void test_packed(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    TCGStoreStats st = { 0 };
    TCGStoreEnv k = key_of(ID, 7);
    uint64_t buf[64], got[64], r[TCG_STORE_R_MAX] = { 0 };
    uint8_t art[100];
    int seen = 0;
    size_t len;

    memset(art, 0x33, sizeof(art));
    memcpy((TCGStoreEnv *)buf + 1, "compact form", 12);
    len = tcg_store_envelope_packed(buf, &k, 12, art, sizeof(art));
    g_assert_cmpint(len, ==, TCG_STORE_ENV_ROOM(12));
    for (int i = 0; i < 2; i++) {
        g_assert_cmpint(tcg_store_publish(w, &d, buf, len, &st), ==,
                        i ? TCG_STORE_NOTHING : TCG_STORE_OK);
    }
    tcg_store_snap_open(s, &d);
    g_assert_cmpint(s->g[0].n_tail, ==, 1);
    g_assert_cmpint(tcg_store_select(s, &k, got, sizeof(got), packed_use,
                                     &seen, r), ==, 1);
    g_assert_cmpint(seen, ==, 1);
    tcg_store_snap_close(s);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* A buffer of several images' envelopes, taken apart. */
static void test_images(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreStats st = { 0 };
    uint64_t id = 0;
    int images = 0;
    Buf b = { 0 };

    for (uint32_t n = 0; n < 500; n++) {
        buf_add(&b, n % 3 == 2 ? UINT64_MAX : n % 3 * 77, n, 0);
    }
    while (tcg_store_next_id(b.b, b.len, &id)) {
        d.id = id;
        images++;
        dir_empty(path);
        g_assert_cmpint(tcg_store_publish(w, &d, b.b, b.len, &st), ==,
                        TCG_STORE_OK);
        if (id++ == UINT64_MAX) {
            break;
        }
    }
    g_assert_cmpint(images, ==, 3);
    g_assert_cmpuint(st.entries, ==, 500);
    /* A buffer that isn't one is refused, whole. */
    d.id = 0;
    dir_empty(path);
    ((TCGStoreEnv *)b.b)->len += 8;
    g_assert_cmpint(tcg_store_publish(w, &d, b.b, b.len, &st), ==,
                    TCG_STORE_BAD);
    g_free(b.b);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/*
 * Files closed at a small size: few of them stay, the newest entries are
 * there, and a snapshot taken early still has all it had.
 */
static void test_generations(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    TCGStoreStats st = { 0 };

    tcg_store_writer_limits(w, 64 * 1024, 4, 8);
    g_assert_cmpint(put(w, &d, 0, 50, &st), ==, TCG_STORE_OK);
    tcg_store_snap_open(s, &d);
    for (uint32_t n = 50; n < 5000; n += 50) {
        g_assert_cmpint(put(w, &d, n, n + 50, &st), ==, TCG_STORE_OK);
        g_assert_cmpint(count(&d, n - 50, n + 50), ==, 100);
        g_assert_cmpint(dir_count(path, ".dat"), <=, 3);
    }
    g_assert_cmpuint(st.gens, >, 20);
    g_assert_cmpint(count(&d, 0, 50), ==, 0);
    for (uint32_t n = 0; n < 50; n++) {
        g_assert_cmpint(get(s, n).n, ==, 1);
    }
    tcg_store_snap_close(s);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* The name of the one file with @with in its name. */
static char *file_with(const char *path, const char *with)
{
    GDir *g = g_dir_open(path, 0, NULL);
    const char *name;
    char *best = NULL;

    while ((name = g_dir_read_name(g))) {
        if (strstr(name, with) && (!best || strcmp(best, name) < 0)) {
            g_free(best);
            best = g_strdup(name);
        }
    }
    g_dir_close(g);
    g_assert_nonnull(best);
    name = g_build_filename(path, best, NULL);
    g_free(best);
    return (char *)name;
}

static void file_set(const char *name, const void *data, size_t len)
{
    g_assert_true(g_file_set_contents(name, data, len, NULL));
    g_assert_cmpint(g_chmod(name, 0600), ==, 0);
}

/*
 * A generation cut off at every length: what is whole before it is read,
 * and the next writer starts another without touching it.
 */
static void test_truncated(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = NULL;
    g_autofree char *whole = NULL;
    int last = 0;
    gsize len;

    for (uint32_t n = 0; n < 12; n += 3) {
        g_assert_cmpint(put(w, &d, n, n + 3, NULL), ==, TCG_STORE_OK);
    }
    dat = file_with(path, ".dat");
    g_assert_true(g_file_get_contents(dat, &whole, &len, NULL));
    for (gsize cut = 0; cut <= len; cut += cut % 40 ? 1 : 3) {
        g_autofree char *now = NULL;
        gsize now_len;
        int found;

        dir_empty(path);
        file_set(dat, whole, cut);
        found = count(&d, 0, 12);
        g_assert_cmpint(found % 3, ==, 0);
        g_assert_cmpint(found, >=, last);
        last = found;
        g_assert_cmpint(put(w, &d, 0, 13, NULL), ==, TCG_STORE_OK);
        g_assert_cmpint(count(&d, 0, 13), ==, 13);
        g_assert_true(g_file_get_contents(dat, &now, &now_len, NULL));
        g_assert_cmpint(now_len, >=, cut);
        g_assert_cmpint(memcmp(now, whole, cut), ==, 0);
        if (now_len > cut) {
            /* It went on after a whole batch, and nowhere else. */
            g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
        }
    }
    g_assert_cmpint(last, ==, 12);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* Bytes changed anywhere in the files: nothing wrong is ever read. */
static void test_damaged(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = NULL;
    g_autofree char *idx = NULL;
    g_autofree char *dat0 = NULL;
    g_autofree char *idx0 = NULL;
    gsize dat_len, idx_len;
    int whole = 0;

    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 2, 100);
    for (uint32_t n = 0; n < 200; n += 20) {
        g_assert_cmpint(put(w, &d, n, n + 20, NULL), ==, TCG_STORE_OK);
    }
    dat = file_with(path, ".dat");
    idx = file_with(path, ".idx-");
    g_assert_true(g_file_get_contents(dat, &dat0, &dat_len, NULL));
    g_assert_true(g_file_get_contents(idx, &idx0, &idx_len, NULL));
    for (int i = 0; i < (g_test_quick() ? 3000 : 30000); i++) {
        g_autofree char *a = g_memdup2(dat0, dat_len);
        g_autofree char *b = g_memdup2(idx0, idx_len);
        int flips = g_test_rand_int_range(1, 4);

        for (int k = 0; k < flips; k++) {
            bool in_idx = g_test_rand_bit();
            char *f = in_idx ? b : a;
            gsize n = in_idx ? idx_len : dat_len;
            /* The headers and the ends more often than their share. */
            gsize at = g_test_rand_bit() ? g_test_rand_int_range(0, n)
                       : g_test_rand_bit() ? g_test_rand_int_range(0, 100)
                       : n - 1 - g_test_rand_int_range(0, 100);

            f[at] ^= 1 << g_test_rand_int_range(0, 8);
        }
        dir_empty(path);
        file_set(dat, a, dat_len);
        file_set(idx, b, idx_len);
        whole += count(&d, 0, 200) == 200;
        /* And a writer goes on. */
        for (uint32_t n = 200; n < 260; n += 20) {
            g_assert_cmpint(put(w, &d, n, n + 20, NULL), ==, TCG_STORE_OK);
        }
        g_assert_cmpint(count(&d, 200, 260), ==, 60);
    }
    g_test_message("%d with every entry still there", whole);
    /* An index of another file of the same number is not this one's. */
    dir_empty(path);
    g_assert_cmpint(put(w, &d, 1000, 1200, NULL), ==, TCG_STORE_OK);
    file_set(idx, idx0, idx_len);
    g_assert_cmpint(count(&d, 1000, 1200), ==, 200);
    /* No index at all, and more batches than a snapshot reads without. */
    dir_empty(path);
    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, TCG_STORE_TAIL_MAX, 1);
    for (uint32_t n = 0; n < 600; n += 3) {
        g_assert_cmpint(put(w, &d, n, n + 3, NULL), ==, TCG_STORE_OK);
    }
    g_assert_cmpint(count(&d, 0, 600), ==, 600);
    while (dir_count(path, ".idx-")) {
        g_autofree char *f = file_with(path, ".idx-");

        g_remove(f);
    }
    g_assert_cmpint(count(&d, 0, 600), ==, TCG_STORE_TAIL_MAX * 3);
    g_assert_cmpint(put(w, &d, 600, 603, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(count(&d, 0, 603), ==, 603);
    g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

static gsize file_size(const char *name)
{
    g_autofree char *b = NULL;
    gsize len;

    g_assert_true(g_file_get_contents(name, &b, &len, NULL));
    return len;
}

/* Offset @at of a file changed, and back again. */
static void file_flip(const char *name, long at)
{
    FILE *f = fopen(name, "r+b");
    int c;

    g_assert_nonnull(f);
    g_assert_cmpint(fseek(f, at, SEEK_SET), ==, 0);
    c = fgetc(f);
    g_assert_cmpint(fseek(f, at, SEEK_SET), ==, 0);
    fputc(c ^ 0x10, f);
    g_assert_cmpint(fclose(f), ==, 0);
}

/*
 * A batch counts only whole: with any byte of its header, its table or
 * its trailer changed, it and those after it are none of the file's.
 */
static void test_batch_whole(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = NULL;
    gsize was, len;

    g_assert_cmpint(put(w, &d, 0, 10, NULL), ==, TCG_STORE_OK);
    dat = file_with(path, ".dat");
    was = file_size(dat);
    g_assert_cmpint(put(w, &d, 10, 20, NULL), ==, TCG_STORE_OK);
    len = file_size(dat);
    for (gsize at = was; at < len; at++) {
        if (at == was + sizeof(TCGStoreBatch)) {
            at = len - sizeof(TCGStoreEnd) - 10 * sizeof(TCGStoreIdx);
        }
        file_flip(dat, at);
        g_assert_cmpint(count(&d, 0, 10), ==, 10);
        g_assert_cmpint(count(&d, 10, 20), ==, 0);
        file_flip(dat, at);
    }
    g_assert_cmpint(count(&d, 0, 20), ==, 20);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* A file that lost its end, its index still there. */
static void test_index_beyond(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = NULL;
    g_autofree char *whole = NULL;
    int last = 0;
    gsize len;

    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 2, 100);
    for (uint32_t n = 0; n < 1000; n += 100) {
        g_assert_cmpint(put(w, &d, n, n + 100, NULL), ==, TCG_STORE_OK);
    }
    dat = file_with(path, ".dat");
    g_assert_true(g_file_get_contents(dat, &whole, &len, NULL));
    for (gsize cut = 0; cut <= len; cut += len / 250) {
        int found;

        file_set(dat, whole, cut);
        found = count(&d, 0, 1000);
        g_assert_cmpint(found % 100, ==, 0);
        g_assert_cmpint(found, >=, last);
        last = found;
    }
    file_set(dat, whole, len);
    g_assert_cmpint(count(&d, 0, 1000), ==, 1000);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* An index's entries that lead to another key's envelope. */
static void test_index_wrong(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *idx = NULL;
    g_autofree char *was = NULL;
    TCGStoreIdx *e;
    uint64_t at;
    gsize len;

    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 1, 100);
    g_assert_cmpint(put(w, &d, 0, 100, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(put(w, &d, 100, 200, NULL), ==, TCG_STORE_OK);
    idx = file_with(path, ".idx-");
    g_assert_true(g_file_get_contents(idx, &was, &len, NULL));
    e = (TCGStoreIdx *)(was + sizeof(TCGStoreIdxHdr));
    at = e[0].at;
    for (int i = 0; i < 99; i++) {
        e[i].at = e[i + 1].at;
    }
    e[99].at = at;
    file_set(idx, was, len);
    g_assert_cmpint(count(&d, 0, 200), ==, 100);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* An entry whose bytes were damaged: another copy of it may be added. */
static void test_entry_again(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = NULL;

    g_assert_cmpint(put(w, &d, 0, 1, NULL), ==, TCG_STORE_OK);
    dat = file_with(path, ".dat");
    /* A byte of the artifact; its envelope's header is as it was. */
    file_flip(dat, sizeof(TCGStoreDat) + sizeof(TCGStoreBatch)
              + sizeof(TCGStoreEnv) + 1);
    g_assert_cmpint(count(&d, 0, 1), ==, 0);
    g_assert_cmpint(put(w, &d, 0, 1, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(count(&d, 0, 1), ==, 1);
    g_assert_cmpint(put(w, &d, 0, 1, NULL), ==, TCG_STORE_NOTHING);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/*
 * Five batches of one entry, indexed after two and after four; the file
 * then as it was with @keep of them, the indexes still there.
 */
static char *index_kept(TCGStoreWriter *w, const TCGStoreDir *d,
                        const char *path, int keep)
{
    g_autofree char *was = NULL;
    char *dat = NULL;
    gsize len = 0;

    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 2, 100);
    for (int n = 0; n < 5; n++) {
        g_assert_cmpint(put(w, d, n, n + 1, NULL), ==, TCG_STORE_OK);
        if (n + 1 == keep) {
            dat = file_with(path, ".dat");
            g_assert_true(g_file_get_contents(dat, &was, &len, NULL));
        }
    }
    g_assert_cmpint(dir_count(path, ".idx-00000002"), ==, 1);
    g_assert_cmpint(dir_count(path, ".idx-00000004"), ==, 1);
    file_set(dat, was, len);
    g_assert_cmpint(count(d, 0, 5), ==, keep);
    return dat;
}

/* An index that can't be used, of the name of the next one to be written. */
static void test_index_taken(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = index_kept(w, &d, path, 4);
    g_autofree char *idx = file_with(path, ".idx-00000004");

    file_flip(idx, offsetof(TCGStoreIdxHdr, n));
    for (uint32_t n = 4; n < 20; n++) {
        g_assert_cmpint(put(w, &d, n, n + 1, NULL), ==, TCG_STORE_OK);
        g_assert_cmpint(count(&d, 0, n + 1), ==, n + 1);
    }
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/*
 * An index of as many batches and bytes as the file has again, but of
 * other batches: it mustn't hide the last one.
 */
static void test_index_other(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = index_kept(w, &d, path, 3);
    uint32_t n = 100, a[256];

    /* Of the size of the one that was lost. */
    while (art_make((Art *)a, n, 0) != art_make((Art *)a, 3, 0)) {
        n++;
    }
    g_assert_cmpint(put(w, &d, n, n + 1, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(count(&d, 0, 5), ==, 3);
    g_assert_cmpint(count(&d, n, n + 1), ==, 1);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/*
 * A file that lost its end, as in a power cut, and grew again: indexes of
 * the batches it lost, there still, neither hide the new ones, whether the
 * file is as long as they say or not, nor keep new indexes out.
 */
static void test_index_stale(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *dat = NULL;
    g_autofree char *was = NULL;
    gsize len;

    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 2, 100);
    g_assert_cmpint(put(w, &d, 0, 10, NULL), ==, TCG_STORE_OK);
    dat = file_with(path, ".dat");
    g_assert_true(g_file_get_contents(dat, &was, &len, NULL));
    for (uint32_t n = 10; n < 300; n += 10) {
        g_assert_cmpint(put(w, &d, n, n + 10, NULL), ==, TCG_STORE_OK);
    }
    g_assert_cmpint(dir_count(path, ".idx-"), ==, 2);
    file_set(dat, was, len);
    g_assert_cmpint(count(&d, 0, 300), ==, 10);
    for (uint32_t n = 1000; n < 1600; n += 10) {
        g_assert_cmpint(put(w, &d, n, n + 10, NULL), ==, TCG_STORE_OK);
        g_assert_cmpint(count(&d, 0, 10), ==, 10);
        g_assert_cmpint(count(&d, 1000, n + 10), ==, n + 10 - 1000);
    }
    g_assert_cmpint(dir_count(path, ".idx-"), ==, 2);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* More variants of a key than are kept: no more are added for good. */
static void test_many_variants(void)
{
    enum { MANY = 1000 };
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();

    for (int way = 0; way < 2; way++) {
        /* A batch each, most of them in an index; or all in one table. */
        for (uint32_t v = 0; v < MANY; v += way ? MANY : 1) {
            TCGStoreStats st = { 0 };
            Buf b = { 0 };
            uint32_t newest;
            Got g;

            for (uint32_t k = v; k < (way ? MANY : v + 1); k++) {
                buf_add(&b, ID, 7, k);
            }
            buf_add(&b, ID, 100 + v, 0);
            for (int again = 0; again < 2; again++) {
                g_assert_cmpint(tcg_store_publish(w, &d, b.b, b.len, &st), ==,
                                again ? TCG_STORE_NOTHING : TCG_STORE_OK);
            }
            g_free(b.b);
            if (!way && v % 10 && v != MANY - 1) {
                continue;
            }
            tcg_store_snap_open(s, &d);
            newest = 0;
            g = get(s, 7);
            for (int i = 0; i < g.n; i++) {
                newest = MAX(newest, g.variant[i]);
            }
            g_assert_cmpint(newest, ==, MIN(way ? MANY : v, 63));
            tcg_store_snap_close(s);
        }
        tcg_store_host_ops.dir_close(d.dir);
        dir_empty(path);
        d.dir = d.ops->dir_open(NULL, path, false);
    }
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* What isn't a file of ours by one of their names: nothing waits for it. */
static void test_refused(void)
{
    static const char *const names[] = {
        "lock", "g-0000000000000001.dat", "g-0000000000000002.dat",
        "g-0000000000000001.idx-00000002", "g-0000000000000001.idx-00000004",
        "g-ffffffffffffffff.dat",
    };

    for (int i = 0; i < ARRAY_SIZE(names); i++) {
        TCGStoreDir d;
        char *path = tmp_new(&d);
        TCGStoreWriter *w = tcg_store_writer_new();
        g_autofree char *name = g_build_filename(path, names[i], NULL);
        void *got;

        /* A directory. */
        got = d.ops->dir_open(d.dir, names[i], true);
        g_assert_nonnull(got);
        d.ops->dir_close(got);
        tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 2, 100);
        /* A lock that can't be removed is somebody's. */
        for (uint32_t n = 0; i && n < 200; n += 10) {
            g_assert_cmpint(put(w, &d, n, n + 10, NULL), ==, TCG_STORE_OK);
            g_assert_cmpint(count(&d, 0, n + 10), ==, n + 10);
        }
        if (!i) {
            g_assert_cmpint(put(w, &d, 0, 10, NULL), ==, TCG_STORE_BUSY);
        }
        g_rmdir(name);
        g_assert_cmpint(put(w, &d, 200, 210, NULL), ==, TCG_STORE_OK);
        tcg_store_writer_free(w);
        tmp_free(&d, path);
    }
#ifndef _WIN32
    for (int i = 0; i < 2; i++) {
        TCGStoreDir d;
        char *path = tmp_new(&d);
        TCGStoreWriter *w = tcg_store_writer_new();
        g_autofree char *name = NULL;

        /* Others may write to it. */
        g_assert_cmpint(put(w, &d, 0, 10, NULL), ==, TCG_STORE_OK);
        name = file_with(path, i ? ".dat" : "lock");
        g_assert_cmpint(chmod(name, 0660), ==, 0);
        g_assert_cmpint(put(w, &d, 10, 20, NULL), ==, TCG_STORE_OK);
        g_assert_cmpint(count(&d, 0, 20), ==, i ? 10 : 20);
        tcg_store_writer_free(w);
        tmp_free(&d, path);
    }
#endif
}

/* Reads that fail, and files that can't be removed. */
static struct {
    size_t len;                 /* of what can't be read */
    bool keep;
} fail;

static int64_t fail_copy(void *dst, const void *src, size_t len)
{
    if (fail.len && len >= fail.len) {
        return 1;
    }
    return tcg_store_host_ops.copy(dst, src, len);
}

static bool fail_remove(void *dir, const char *name)
{
    return !(fail.keep && strstr(name, ".idx-"))
           && tcg_store_host_ops.remove(dir, name);
}

static void test_refusing(void)
{
    for (int i = 0; i < 4; i++) {
        TCGStoreOps ops = tcg_store_host_ops;
        TCGStoreDir d;
        char *path = tmp_new(&d);
        TCGStoreWriter *w = tcg_store_writer_new();
        g_autofree char *idx = NULL;

        ops.copy = fail_copy;
        ops.remove = fail_remove;
        d.ops = &ops;
        tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 2, 100);
        for (uint32_t n = 0; n < 1000; n += 200) {
            g_assert_cmpint(put(w, &d, n, n + 200, NULL), ==, TCG_STORE_OK);
        }
        /* The index's entries: a merge alone reads so many at once. */
        if (i & 1) {
            fail.len = 200 * sizeof(TCGStoreIdx);
        } else {
            idx = file_with(path, ".idx-00000004");
            file_flip(idx, sizeof(TCGStoreIdxHdr) + 5);
        }
        fail.keep = i & 2;
        for (uint32_t n = 1000; n < 3000; n += 100) {
            g_assert_cmpint(put(w, &d, n, n + 100, NULL), ==, TCG_STORE_OK);
            g_assert_cmpint(count(&d, n, n + 100), ==, 100);
        }
        fail.len = 0;
        fail.keep = false;
        tcg_store_writer_free(w);
        d.ops = &tcg_store_host_ops;
        tmp_free(&d, path);
    }
}

/* Small generations torn one after another: the large one stays. */
static void test_torn_often(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();

    g_assert_cmpint(put(w, &d, 0, 2000, NULL), ==, TCG_STORE_OK);
    for (uint32_t gen = 1; gen < 12; gen++) {
        /* The newest. */
        g_autofree char *dat = file_with(path, ".dat");
        FILE *f = fopen(dat, "ab");

        fputc(0, f);
        fclose(f);
        g_assert_cmpint(put(w, &d, 2000 + gen, 2001 + gen, NULL), ==,
                        TCG_STORE_OK);
        g_assert_cmpint(dir_count(path, ".dat"), ==, MIN(gen + 1, 4));
        g_assert_cmpint(count(&d, 0, 2000), ==, 2000);
        g_assert_cmpint(count(&d, 2001, 2001 + gen), ==, MIN(gen, 3));
    }
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* What a publication calls there already is there after it. */
static void test_retired(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    uint32_t n = 0;

    tcg_store_writer_limits(w, 32 * 1024, 2, 100);
    for (int i = 0; i < 400; i++) {
        uint32_t back = MIN(n, mix(i) % 120);
        TCGStoreResult r = put(w, &d, n - back, n + 10, NULL);

        g_assert_cmpint(r, ==, TCG_STORE_OK);
        g_assert_cmpint(count(&d, n - back, n + 10), ==, back + 10);
        n += 10;
    }
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/* All indexes lost: the batches past the tail come back, a round each. */
static void test_index_lost(void)
{
    for (int batches = 30; batches < 1100; batches *= 2) {
        TCGStoreDir d;
        char *path = tmp_new(&d);
        TCGStoreWriter *w = tcg_store_writer_new();
        int tries = 1;

        for (int n = 0; n < batches; n++) {
            g_assert_cmpint(put(w, &d, n, n + 1, NULL), ==, TCG_STORE_OK);
        }
        while (dir_count(path, ".idx-")) {
            g_autofree char *idx = file_with(path, ".idx-");

            g_assert_cmpint(g_remove(idx), ==, 0);
        }
        while (put(w, &d, batches, batches + 1, NULL) != TCG_STORE_OK) {
            tries++;
        }
        g_assert_cmpint(tries, <=, 1 + batches / 512);
        g_assert_cmpint(count(&d, 0, batches + 1), ==, batches + 1);
        tcg_store_writer_free(w);
        tmp_free(&d, path);
    }
}

#ifndef _WIN32
/* A child forked during a publication doesn't hold on to the lock. */
static pid_t fork_child;

static void *fork_create(void *dir, const char *name)
{
    if (!fork_child) {
        fork_child = fork();
        if (!fork_child) {
            pause();
            _exit(0);
        }
    }
    return tcg_store_host_ops.create(dir, name);
}

/*
 * The directory's descriptor closed under the store, and its number given
 * to another directory: nothing is written there.
 */
static void test_taken(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree char *other = g_strdup_printf("%s-other", path);
    int fd = *(int *)d.dir, dirfd;
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);

    g_assert_cmpint(put(w, &d, 0, 10, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(mkdir(other, 0700), ==, 0);
    dirfd = open(other, O_RDONLY | O_DIRECTORY);
    g_assert_cmpint(dup2(dirfd, fd), ==, fd);
    g_assert_cmpint(put(w, &d, 10, 20, NULL), !=, TCG_STORE_OK);
    tcg_store_snap_open(s, &d);
    g_assert_cmpint(get(s, 5).n, ==, 0);
    tcg_store_snap_close(s);
    /* Empty still. */
    g_assert_cmpint(rmdir(other), ==, 0);
    close(fd);
    close(dirfd);
    d.ops->dir_close(d.dir);
    d.dir = d.ops->dir_open(NULL, path, false);
    g_assert_cmpint(put(w, &d, 20, 30, NULL), ==, TCG_STORE_OK);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

static void test_forked(void)
{
    TCGStoreOps ops = tcg_store_host_ops;
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();

    ops.create = fork_create;
    d.ops = &ops;
    g_assert_cmpint(put(w, &d, 0, 10, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(fork_child, >, 0);
    g_assert_cmpint(put(w, &d, 10, 20, NULL), ==, TCG_STORE_OK);
    kill(fork_child, SIGKILL);
    waitpid(fork_child, NULL, 0);
    d.ops = &tcg_store_host_ops;
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}
#endif

/* Files replaced between a snapshot's listing and its opening them. */
static struct {
    TCGStoreDir *d;
    TCGStoreWriter *w;
    uint32_t n;
    int times;
} late;

static bool late_list(void *dir, TCGStoreEntryFn *fn, void *opaque, int max)
{
    bool ok = tcg_store_host_ops.list(dir, fn, opaque, max);

    if (late.times) {
        late.times--;
        for (int i = 0; i < 40; i++, late.n += 50) {
            g_assert_cmpint(put(late.w, late.d, late.n, late.n + 50, NULL),
                            ==, TCG_STORE_OK);
        }
    }
    return ok;
}

static void test_replaced(void)
{
    TCGStoreOps ops = tcg_store_host_ops;
    TCGStoreDir d, slow;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);

    ops.list = late_list;
    slow = d;
    slow.ops = &ops;
    tcg_store_writer_limits(w, 64 * 1024, 2, 100);
    g_assert_cmpint(put(w, &d, 0, 50, NULL), ==, TCG_STORE_OK);
    for (int times = 1; times < 4; times++) {
        late.d = &d;
        late.w = w;
        late.n = 10000 * times;
        late.times = times;
        g_assert_true(tcg_store_snap_open(s, &slow));
        g_assert_false(s->partial);
        for (uint32_t n = late.n - 50; n < late.n; n++) {
            g_assert_cmpint(get(s, n).n, ==, 1);
        }
        tcg_store_snap_close(s);
    }
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

/*
 * A writer that ends: at a chosen call the OS does nothing more for it,
 * half a write aside, but close its files, which gives up its lock.  Or
 * one whose disk is full, which lives on.
 */
static struct {
    int64_t calls;          /* until it ends */
    int64_t bytes;          /* until the disk is full */
    bool ended;
} die;

static bool alive(void)
{
    if (!die.ended && die.calls-- <= 0) {
        die.ended = true;
    }
    return !die.ended;
}

static bool die_list(void *dir, TCGStoreEntryFn *fn, void *opaque, int max)
{
    return alive() && tcg_store_host_ops.list(dir, fn, opaque, max);
}

static void *die_open(void *dir, const char *name, bool append,
                      uint64_t *size, bool *bad)
{
    *bad = false;
    return alive() ? tcg_store_host_ops.open(dir, name, append, size, bad)
                   : NULL;
}

static void *die_create(void *dir, const char *name)
{
    return alive() ? tcg_store_host_ops.create(dir, name) : NULL;
}

static bool die_write(void *fh, const void *data, size_t len, uint64_t off)
{
    size_t some = len;
    bool was = !die.ended;

    if (!alive()) {
        some = was ? g_test_rand_int_range(0, len) : 0;
    }
    some = MIN(some, die.bytes);
    die.bytes -= some;
    if (some) {
        g_assert_true(tcg_store_host_ops.write(fh, data, some, off));
    }
    return some == len;
}

static bool die_rename(void *dir, void *fh, const char *from, const char *to)
{
    return alive() && tcg_store_host_ops.rename(dir, fh, from, to);
}

static bool die_remove(void *dir, const char *name)
{
    return alive() && tcg_store_host_ops.remove(dir, name);
}

static const void *die_map(void *fh, size_t size)
{
    return alive() ? tcg_store_host_ops.map(fh, size) : NULL;
}

static void *die_trylock(void *dir)
{
    return alive() ? tcg_store_host_ops.trylock(dir) : NULL;
}

static void die_run(int64_t bytes, uint64_t file_max)
{
    TCGStoreOps ops = tcg_store_host_ops;
    TCGStoreDir d, bad;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    g_autofree bool *there = NULL;
    uint32_t n = 0;
    int64_t at = 0;
    bool full = bytes >= 0;

    ops.list = die_list;
    ops.open = die_open;
    ops.create = die_create;
    ops.write = die_write;
    ops.rename = die_rename;
    ops.remove = die_remove;
    ops.map = die_map;
    ops.trylock = die_trylock;
    bad = d;
    bad.ops = &ops;
    tcg_store_writer_limits(w, file_max, 3, 100);
    /*
     * Each round a writer ends one call later than the last did, or one
     * with a few more bytes of disk, until one is done; then again, from
     * where that left the files, so that every kind of publication (a
     * batch, an index, a generation) has ended everywhere.
     */
    for (int done = 0; done < 40;) {
        TCGStoreResult r;
        uint32_t from = n;

        n += 5;
        die.ended = false;
        die.calls = full ? INT64_MAX : at;
        die.bytes = full ? at * 97 : INT64_MAX;
        r = put(w, &bad, from, n, NULL);
        if (r == TCG_STORE_OK) {
            g_assert_cmpint(count(&d, from, n), ==, 5);
            at = 0;
            done++;
        } else {
            /* All of them or none. */
            g_assert_cmpint(count(&d, from, n) % 5, ==, 0);
            at++;
        }
        /* What was there before is, unless its generation was retired. */
        if (file_max == TCG_STORE_FILE_MAX && from
            && dir_count(path, ".dat") < 3) {
            g_assert_cmpint(count(&d, 0, 5), ==, 5);
        }
        g_assert_cmpint(dir_count(path, "tmp"), <=, 1);
        /* The next writer always can. */
        g_assert_cmpint(put(w, &d, from, n, NULL), <=, TCG_STORE_NOTHING);
        g_assert_cmpint(count(&d, from, n), ==, 5);
        g_assert_cmpint(dir_count(path, ".dat"), <=, TCG_STORE_GENS);
        g_assert_cmpint(dir_count(path, ".idx-"), <=, 2 * TCG_STORE_GENS);
    }
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

static void test_ended(void)
{
    die_run(-1, TCG_STORE_FILE_MAX);
}

static void test_ended_small(void)
{
    die_run(-1, 32 * 1024);
}

static void test_disk_full(void)
{
    die_run(0, TCG_STORE_FILE_MAX);
    die_run(0, 32 * 1024);
}

/*
 * Processes that publish and read one store, each ended at any moment.
 * Reading, every artifact is right, and one a process published is there
 * for it while no generation has been retired since.
 */
static void worker(const char *path, uint32_t seed, uint64_t file_max)
{
    TCGStoreDir d = { .ops = &tcg_store_host_ops, .id = ID };
    TCGStoreWriter *w = tcg_store_writer_new();
    TCGStoreSnap *s = g_new0(TCGStoreSnap, 1), *held = g_new0(TCGStoreSnap, 1);

    memset(d.fp, 0x5a, sizeof(d.fp));
    d.dir = d.ops->dir_open(NULL, path, false);
    g_assert_nonnull(d.dir);
    tcg_store_writer_limits(w, file_max, 4, 8);
    tcg_store_snap_open(held, &d);
    for (uint32_t i = 0;; i++) {
        uint32_t from = mix(seed + i) % 20000, to = from + 1 + mix(i) % 60;
        uint64_t rejects[TCG_STORE_R_MAX] = { 0 };
        TCGStoreStats st = { 0 };
        TCGStoreResult r = put(w, &d, from, to, &st);

        g_assert_cmpint(r, !=, TCG_STORE_BAD);
        g_assert_true(tcg_store_snap_open(s, &d));
        for (uint32_t n = from; n < to; n++) {
            Got g = get(s, n);

            if (r <= TCG_STORE_NOTHING && file_max == TCG_STORE_FILE_MAX
                && !g.n) {
                g_error("published, then gone: %u (%d generations)", n, s->n);
            }
        }
        if (i % 16 == 0) {
            tcg_store_each(s, room, ROOM, seen_env, NULL, rejects);
            tcg_store_each(held, room, ROOM, seen_env, NULL, rejects);
            for (int v = 0; v < TCG_STORE_R_MAX; v++) {
                g_assert_cmpuint(rejects[v], ==, 0);
            }
            tcg_store_snap_close(held);
            tcg_store_snap_open(held, &d);
        }
        tcg_store_snap_close(s);
    }
}

/* A worker's process, and its end at any moment. */
#ifdef _WIN32
static HANDLE worker_start(const char *path, uint32_t seed, uint64_t file_max)
{
    STARTUPINFOA si = { .cb = sizeof(si) };
    PROCESS_INFORMATION pi;
    char exe[MAX_PATH], line[2 * MAX_PATH + 64];

    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(line, sizeof(line), "\"%s\" --worker \"%s\" %u %" PRIu64, exe,
             path, seed, file_max);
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
    /* Not one that failed first. */
    g_assert_cmpuint(code, ==, 99);
}
#else
#define HANDLE pid_t

static pid_t worker_start(const char *path, uint32_t seed, uint64_t file_max)
{
    pid_t pid = fork();

    g_assert_cmpint(pid, >=, 0);
    if (!pid) {
        worker(path, seed, file_max);
    }
    return pid;
}

static void worker_end(pid_t pid)
{
    int status;

    g_assert_cmpint(kill(pid, SIGKILL), ==, 0);
    g_assert_cmpint(waitpid(pid, &status, 0), ==, pid);
    /* Not one that failed first. */
    g_assert_true(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
}
#endif

static void processes_run(uint64_t file_max, int ms)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    TCGStoreWriter *w = tcg_store_writer_new();
    HANDLE pid[8] = { 0 };
    int64_t end = g_get_monotonic_time() + ms * 1000ll;
    uint32_t seed = g_test_rand_int();
    int ended = 0;

    while (g_get_monotonic_time() < end) {
        int i = g_test_rand_int_range(0, ARRAY_SIZE(pid));

        if (pid[i]) {
            worker_end(pid[i]);
            ended++;
        }
        seed = mix(seed + 1);
        pid[i] = worker_start(path, seed, file_max);
        g_usleep(g_test_rand_int_range(0, 8000));
    }
    for (int i = 0; i < ARRAY_SIZE(pid); i++) {
        if (pid[i]) {
            worker_end(pid[i]);
        }
    }
    g_test_message("%d ended; %d in 20000 found, %d generations", ended,
                   count(&d, 0, 20000), dir_count(path, ".dat"));
    g_assert_cmpint(dir_count(path, ".dat"), <=, TCG_STORE_GENS + 1);
    g_assert_cmpint(put(w, &d, 30000, 30100, NULL), ==, TCG_STORE_OK);
    g_assert_cmpint(count(&d, 30000, 30100), ==, 100);
    tcg_store_writer_free(w);
    tmp_free(&d, path);
}

static void test_processes(void)
{
    processes_run(TCG_STORE_FILE_MAX, g_test_quick() ? 3000 : 30000);
}

static void test_processes_small(void)
{
    processes_run(256 * 1024, g_test_quick() ? 3000 : 30000);
}

int main(int argc, char **argv)
{
    room = g_malloc(ROOM);
    if (argc == 5 && !strcmp(argv[1], "--worker")) {
        worker(argv[2], g_ascii_strtoull(argv[3], NULL, 10),
               g_ascii_strtoull(argv[4], NULL, 10));
    }
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/cache-store/basic", test_basic);
    g_test_add_func("/cache-store/coded", test_coded);
    g_test_add_func("/cache-store/coded-unread", test_coded_unread);
    g_test_add_func("/cache-store/coded-hurry", test_coded_hurry);
    g_test_add_func("/cache-store/large", test_large);
    g_test_add_func("/cache-store/variants", test_variants);
    g_test_add_func("/cache-store/order", test_order);
    g_test_add_func("/cache-store/index-share", test_index_share);
    g_test_add_func("/cache-store/packed", test_packed);
    g_test_add_func("/cache-store/images", test_images);
    g_test_add_func("/cache-store/generations", test_generations);
    g_test_add_func("/cache-store/truncated", test_truncated);
    g_test_add_func("/cache-store/damaged", test_damaged);
    g_test_add_func("/cache-store/batch-whole", test_batch_whole);
    g_test_add_func("/cache-store/index-beyond", test_index_beyond);
    g_test_add_func("/cache-store/index-wrong", test_index_wrong);
    g_test_add_func("/cache-store/entry-again", test_entry_again);
    g_test_add_func("/cache-store/index-taken", test_index_taken);
    g_test_add_func("/cache-store/index-other", test_index_other);
    g_test_add_func("/cache-store/index-stale", test_index_stale);
    g_test_add_func("/cache-store/many-variants", test_many_variants);
    g_test_add_func("/cache-store/refused", test_refused);
    g_test_add_func("/cache-store/refusing", test_refusing);
    g_test_add_func("/cache-store/torn-often", test_torn_often);
    g_test_add_func("/cache-store/retired", test_retired);
    g_test_add_func("/cache-store/index-lost", test_index_lost);
#ifndef _WIN32
    g_test_add_func("/cache-store/forked", test_forked);
    g_test_add_func("/cache-store/taken", test_taken);
#endif
    g_test_add_func("/cache-store/replaced", test_replaced);
    g_test_add_func("/cache-store/ended", test_ended);
    g_test_add_func("/cache-store/ended-small", test_ended_small);
    g_test_add_func("/cache-store/disk-full", test_disk_full);
    g_test_add_func("/cache-store/processes", test_processes);
    g_test_add_func("/cache-store/processes-small", test_processes_small);
    return g_test_run();
}
