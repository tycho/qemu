/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * What a store's launches no longer use (tcg/tcg-cache-tidy.c) goes after
 * so many of them, and nothing else does, whatever ends a process and
 * whoever writes meanwhile.
 *
 * An artifact's bytes follow from its key, so any reader can tell a wrong
 * one.
 */

#include "qemu/osdep.h"
#include "tcg/tcg-cache-store.h"
#include "tcg/tcg-cache-tidy.h"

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

static int64_t clock_s = 1000000;
static uint64_t min_bytes = 1;
static int lz4;

static int64_t test_now(void)
{
    return clock_s;
}

/* A process: what it writes and what it uses of what is there. */
typedef struct Proc {
    TCGTidy *t;
    TCGStoreWriter *w;
    const TCGStoreDir *d;
    TCGStoreStats st;
    bool moved;
} Proc;

static Proc begin(const TCGStoreDir *d)
{
    static const int no_hurry;
    Proc p = { .t = tcg_tidy_new(), .w = tcg_store_writer_new(), .d = d };

    tcg_tidy_setup(p.t, test_now, min_bytes);
    tcg_store_writer_lz4(p.w, lz4, &no_hurry);
    return p;
}

static void use(Proc *p, uint32_t from, uint32_t to)
{
    for (uint32_t n = from; n < to; n++) {
        TCGStoreEnv k = key_of(ID, n);

        tcg_tidy_use(p->t, tcg_store_key_hash(&k));
    }
    tcg_tidy_flush(p->t, p->d);
}

/* Written, without a mark: as by a process killed right then. */
static void put(Proc *p, uint32_t from, uint32_t to)
{
    Buf b = buf_of(from, to);

    g_assert_cmpint(tcg_store_publish(p->w, p->d, b.b, b.len, &p->st), <=,
                    TCG_STORE_NOTHING);
    g_free(b.b);
}

static bool step(Proc *p)
{
    return tcg_tidy_step(p->t, p->w, p->d, &p->st, &p->moved);
}

/* Killed; or, after a leave, at an ordinary end. */
static void end(Proc *p)
{
    tcg_tidy_free(p->t, p->d);
    tcg_store_writer_free(p->w);
}

/* One that writes and uses the first range, uses the second, and tidies. */
static bool launch(const TCGStoreDir *d, uint32_t from, uint32_t to,
                   uint32_t ufrom, uint32_t uto)
{
    Proc p = begin(d);

    put(&p, from, to);
    use(&p, from, to);
    use(&p, ufrom, uto);
    while (step(&p)) {
        /* on */
    }
    g_assert_cmpuint(tcg_tidy_stats(p.t)->aborts, ==, 0);
    tcg_tidy_leave(p.t, d);
    end(&p);
    return p.moved;
}

/*
 * 1000 blocks used always and 100 more each time: those of a launch are
 * there for the five after it, and gone in the sixth.
 */
static void test_once(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);

    launch(&d, 0, 1000, 0, 0);
    for (int i = 1; i < 40; i++) {
        uint32_t at = 1000 + i * 1000;

        launch(&d, at, at + 1000, 0, 1000);
        g_assert_cmpint(count(&d, 0, 1000), ==, 1000);
        for (int k = i; k > 0; k--) {
            int there = count(&d, 1000 + k * 1000, 2000 + k * 1000);

            if (i - k <= 5) {
                g_assert_cmpint(there, ==, 1000);
            } else if (i - k > 9) {
                /* Not before a third of the store would go. */
                g_assert_cmpint(there, ==, 0);
            }
        }
        g_assert_cmpint(dir_count(path, "g-use-"), <=, 2);
        g_assert_cmpint(dir_count(path, "g-live-"), <=, 2);
        g_assert_cmpint(dir_count(path, "g-tidy"), ==, 0);
    }
    tmp_free(&d, path);
}

static void file_damage(const char *path, const char *with, int how)
{
    GDir *g = g_dir_open(path, 0, NULL);
    const char *name;

    while ((name = g_dir_read_name(g))) {
        g_autofree char *f = g_build_filename(path, name, NULL);
        g_autofree char *b = NULL;
        gsize len;

        if (!strstr(name, with)) {
            continue;
        }
        g_assert_true(g_file_get_contents(f, &b, &len, NULL));
        if (how == 0) {
            g_remove(f);
        } else if (how == 1) {
            g_assert_true(g_file_set_contents(f, b, len / 2, NULL));
        } else if (len) {
            b[g_test_rand_int_range(0, len)] ^= 1 << (how & 7);
            g_assert_true(g_file_set_contents(f, b, len, NULL));
        }
    }
    g_dir_close(g);
}

/* Used by three launches: twenty without, as by two; by four: for good. */
static void test_three(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);

    launch(&d, 0, 300, 0, 0);
    launch(&d, 0, 0, 0, 300);
    launch(&d, 0, 0, 0, 300);
    for (int i = 0; i < 20; i++) {
        launch(&d, 1000, 1001, 0, 0);
        g_assert_cmpint(count(&d, 0, 300), ==, 300);
    }
    launch(&d, 1000, 1001, 0, 0);
    g_assert_cmpint(count(&d, 0, 300), ==, 0);
    tmp_free(&d, path);
}

static void test_few(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);

    launch(&d, 0, 300, 0, 0);
    launch(&d, 0, 0, 0, 300);
    launch(&d, 0, 0, 0, 100);
    launch(&d, 0, 0, 0, 100);
    for (int i = 0; i < 18; i++) {
        launch(&d, 1000, 1001, 0, 0);
        g_assert_cmpint(count(&d, 0, 300), ==, 300);
    }
    launch(&d, 1000, 1001, 0, 0);
    g_assert_cmpint(count(&d, 0, 100), ==, 100);
    g_assert_cmpint(count(&d, 100, 300), ==, 0);
    for (int i = 0; i < 50; i++) {
        launch(&d, 1000, 1001, 0, 0);
    }
    g_assert_cmpint(count(&d, 0, 100), ==, 100);
    tmp_free(&d, path);
}

/* Everything goes, and the store is one again after it. */
static void test_all(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    Proc p;

    launch(&d, 0, 500, 0, 0);
    for (int i = 0; i < 5; i++) {
        p = begin(&d);
        use(&p, 9000, 9001);
        while (step(&p)) {
            /* on */
        }
        end(&p);
        g_assert_cmpint(count(&d, 0, 500), ==, 500);
    }
    p = begin(&d);
    use(&p, 9000, 9001);
    while (step(&p)) {
        /* on */
    }
    end(&p);
    g_assert_true(p.moved);
    g_assert_cmpint(count(&d, 0, 500), ==, 0);
    g_assert_cmpint(dir_count(path, ".dat"), ==, 0);
    launch(&d, 0, 500, 0, 0);
    g_assert_cmpint(count(&d, 0, 500), ==, 500);
    tmp_free(&d, path);
}

/* Processes that overlap are one launch; after a day they aren't. */
static void test_overlap(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    Proc a = begin(&d), b;

    put(&a, 0, 100);
    use(&a, 0, 100);
    for (int i = 0; i < 30; i++) {
        b = begin(&d);
        use(&b, 200, 201);
        g_assert_cmpuint(tcg_tidy_stats(b.t)->launch, ==, 1);
        while (step(&b)) {
            /* on */
        }
        end(&b);
    }
    clock_s += 86400 + 1;
    b = begin(&d);
    use(&b, 200, 201);
    g_assert_cmpuint(tcg_tidy_stats(b.t)->launch, ==, 2);
    end(&b);
    /* What one that lives uses stays, whatever launches pass. */
    for (int i = 0; i < 30; i++) {
        launch(&d, 1000 + i, 1001 + i, 0, 0);
        clock_s += 86400 + 1;
        g_assert_cmpint(count(&d, 0, 100), ==, 100);
    }
    end(&a);
    launch(&d, 2000, 2001, 0, 0);
    g_assert_cmpint(count(&d, 0, 100), ==, 0);
    tmp_free(&d, path);
}

/* A store of @blocks with half of them to go. */
static void half(const TCGStoreDir *d, uint32_t blocks)
{
    launch(d, 0, blocks, 0, 0);
    for (int i = 0; i < 5; i++) {
        launch(d, 0, 0, 0, blocks / 2);
    }
    g_assert_cmpint(count(d, 0, blocks), ==, blocks);
}

/* Ended after each step in turn: nothing in use goes, and it is finished. */
static void test_killed(void)
{
    enum { N = 12000 };
    bool more = true;

    for (int steps = 1; more; steps++) {
        TCGStoreDir d;
        char *path = tmp_new(&d);
        Proc p;

        half(&d, N);
        p = begin(&d);
        use(&p, 0, N / 2);
        for (int i = 0; i < steps && more; i++) {
            more = step(&p);
        }
        end(&p);
        g_assert_cmpint(count(&d, 0, N / 2), ==, N / 2);
        p = begin(&d);
        put(&p, 50000, 50100);
        use(&p, 50000, 50100);
        while (step(&p)) {
            /* on */
        }
        g_assert_true(p.moved || !more);
        end(&p);
        g_assert_cmpint(count(&d, 0, N / 2), ==, N / 2);
        g_assert_cmpint(count(&d, 50000, 50100), ==, 100);
        g_assert_cmpint(count(&d, N / 2, N), ==, 0);
        g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
        tmp_free(&d, path);
        g_assert_cmpint(steps, <, 50);
    }
}

/*
 * Every process ends after a few steps, many to a move: each goes on where
 * the one before it stopped, and knows that there is something to finish.
 */
static void test_resumed(void)
{
    enum { N = 40000 };
    TCGStoreDir d;
    char *path = tmp_new(&d);
    uint64_t moved = 0, all = 0;
    bool done = false;
    int n = 0;

    half(&d, N);
    for (; !done; n++) {
        Proc p = begin(&d);

        use(&p, 0, 1);
        g_assert_true(!n || tcg_tidy_due(p.t));
        for (int i = 0; i < 3 && step(&p); i++) {
            /* on */
        }
        done = p.moved;
        moved += tcg_tidy_stats(p.t)->kept_bytes;
        if (!n) {
            all = tcg_tidy_stats(p.t)->bytes;
        }
        end(&p);
        g_assert_cmpint(count(&d, 0, N / 2), ==, N / 2);
        g_assert_cmpint(n, <, 50);
    }
    g_assert_cmpint(n, >, 3);
    /* Nothing twice; what is counted is unpacked, @all is as stored. */
    g_assert_cmpuint(moved, <, all * 3 / 2);
    g_assert_cmpint(count(&d, N / 2, N), ==, 0);
    g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
    tmp_free(&d, path);
}

/* Resumed even if there is not enough to go for a move of its own. */
static void test_resumed_small(void)
{
    enum { N = 12000 };
    TCGStoreDir d;
    char *path = tmp_new(&d);
    Proc p;

    half(&d, N);
    p = begin(&d);
    use(&p, 0, N / 2);
    g_assert_true(step(&p));
    end(&p);
    g_assert_cmpint(dir_count(path, ".dat"), ==, 2);
    min_bytes = 1ull << 40;
    p = begin(&d);
    use(&p, 0, 1);
    while (step(&p)) {
        /* on */
    }
    g_assert_true(p.moved);
    end(&p);
    min_bytes = 1;
    g_assert_cmpint(count(&d, 0, N / 2), ==, N / 2);
    g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
    tmp_free(&d, path);
}

/* Little to go, by its size or its share: nothing is moved. */
static void test_thresholds(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);

    launch(&d, 0, 1000, 0, 0);
    for (int i = 0; i < 12; i++) {
        /* A fifth. */
        g_assert_false(launch(&d, 0, 0, 0, 800));
    }
    g_assert_cmpint(count(&d, 0, 1000), ==, 1000);
    launch(&d, 2000, 6000, 0, 0);
    min_bytes = 1ull << 40;
    for (int i = 0; i < 12; i++) {
        g_assert_false(launch(&d, 7000, 7001, 0, 0));
    }
    g_assert_cmpint(count(&d, 2000, 6000), ==, 4000);
    min_bytes = 1;
    g_assert_true(launch(&d, 7000, 7001, 0, 0));
    g_assert_cmpint(count(&d, 2000, 6000), ==, 0);
    tmp_free(&d, path);
}

/* Several flushes of a process: what each noted counts. */
static void test_flushes(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);

    launch(&d, 0, 6000, 0, 0);
    for (int i = 0; i < 8; i++) {
        Proc p = begin(&d);

        for (uint32_t n = 0; n < 2000; n += 100) {
            use(&p, n, n + 100);
        }
        end(&p);
    }
    launch(&d, 9000, 9001, 0, 0);
    g_assert_cmpint(count(&d, 0, 2000), ==, 2000);
    g_assert_cmpint(count(&d, 2000, 6000), ==, 0);
    tmp_free(&d, path);
}

/* Launches too short to tidy: the number goes up, and it is soon due. */
static void test_short(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    uint32_t last = 0;

    for (int i = 0; i < 300; i++) {
        Proc p = begin(&d);
        bool due;

        put(&p, i * 10, i * 10 + 10);
        use(&p, i * 10, i * 10 + 10);
        g_assert_cmpuint(tcg_tidy_stats(p.t)->launch, ==, ++last);
        due = tcg_tidy_due(p.t);
        g_assert_true(due || dir_count(path, "g-use-") <= 8);
        for (int k = 0; k < 3 && due; k++) {
            step(&p);
        }
        tcg_tidy_leave(p.t, &d);
        end(&p);
        g_assert_cmpint(dir_count(path, "g-use-"), <=, 9);
    }
    g_assert_cmpint(count(&d, 0, 3000), <, 400);
    g_assert_cmpint(count(&d, 2950, 3000), ==, 50);
    tmp_free(&d, path);
}

/* A process that ran for long: used as of its end, if it could say so. */
static void test_long(void)
{
    for (int killed = 0; killed < 2; killed++) {
        TCGStoreDir d;
        char *path = tmp_new(&d);
        Proc a = begin(&d);

        put(&a, 0, 100);
        use(&a, 0, 100);
        for (int i = 0; i < 10; i++) {
            clock_s += 86400 + 1;
            launch(&d, 1000, 1001, 0, 0);
        }
        if (!killed) {
            tcg_tidy_leave(a.t, &d);
        }
        end(&a);
        for (int i = 0; i < 5; i++) {
            launch(&d, 1000, 1001, 0, 0);
            g_assert_cmpint(count(&d, 0, 100), ==, killed ? 0 : 100);
        }
        launch(&d, 1000, 1001, 0, 0);
        g_assert_cmpint(count(&d, 0, 100), ==, 0);
        tmp_free(&d, path);
    }
}

/* A chain of overlapping processes: a day is of the first one's start. */
static void test_chain(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    Proc was = begin(&d), p;

    use(&was, 0, 1);
    for (int i = 1; i <= 4; i++) {
        clock_s += 86400 / 3;
        p = begin(&d);
        use(&p, 0, 1);
        g_assert_cmpuint(tcg_tidy_stats(p.t)->launch, ==, i < 3 ? 1 : 2);
        end(&was);
        was = p;
    }
    end(&was);
    tmp_free(&d, path);
}

/* A process joins while another lists the files: its notes stay. */
static TCGStoreOps join_ops;
static const TCGStoreDir *join_dir;
static Proc join_p;
static int join_at, join_n;

static bool join_list(void *dir, TCGStoreEntryFn *fn, void *opaque, int max)
{
    bool ok = tcg_store_host_ops.list(dir, fn, opaque, max);

    if (++join_n == join_at) {
        join_p = begin(join_dir);
        use(&join_p, 0, 10);
    }
    return ok;
}

static void test_joining(void)
{
    bool past = false;

    for (join_at = 1; !past; join_at++) {
        TCGStoreDir d, dj;
        char *path = tmp_new(&d);
        Proc p;

        launch(&d, 0, 100, 0, 0);
        join_ops = tcg_store_host_ops;
        join_ops.list = join_list;
        dj = d;
        dj.ops = &join_ops;
        join_dir = &d;
        p = begin(&d);
        use(&p, 0, 1);
        p.d = &dj;
        join_n = 0;
        while (step(&p)) {
            /* on */
        }
        past = join_n < join_at;
        end(&p);
        if (!past) {
            use(&join_p, 10, 20);
            g_assert_cmpint(dir_count(path, "g-use-"), >=, 1);
            g_assert_cmpint(dir_count(path, "g-use-"), ==,
                            dir_count(path, "g-live-"));
            end(&join_p);
        }
        tmp_free(&d, path);
        g_assert_cmpint(join_at, <, 30);
    }
    g_assert_cmpint(join_at, >, 4);
}

/* Another writes to the old generation at any point: nothing is lost. */
static void test_grown(void)
{
    enum { N = 12000 };

    for (int at = 0; at < 6; at++) {
        TCGStoreDir d;
        char *path = tmp_new(&d);
        g_autofree TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
        TCGStoreSnap *was = g_new0(TCGStoreSnap, 1);
        TCGStoreStats st = { 0 };
        Proc p;
        int n = 0;

        half(&d, N);
        g_assert_true(tcg_store_snap_open(was, &d));
        p = begin(&d);
        /* The old one grown, or no new one: it isn't dropped. */
        g_assert_cmpint(tcg_store_drop(p.w, &d, was, 2, false, &st), ==,
                        TCG_STORE_FAILED);
        put(&p, 30000, 30001);
        g_assert_cmpint(tcg_store_drop(p.w, &d, was, 2, true, &st), ==,
                        TCG_STORE_FAILED);
        {
            void *lock = d.ops->trylock(d.dir);

            g_assert_nonnull(lock);
            g_assert_cmpint(tcg_store_drop(p.w, &d, was, 2, true, &st), ==,
                            TCG_STORE_BUSY);
            d.ops->unlock(lock);
        }
        g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
        tcg_store_snap_close(was);
        g_free(was);

        use(&p, 0, N / 2);
        do {
            if (n++ == at) {
                put(&p, 20000, 20100);
            }
        } while (step(&p));
        g_assert_true(p.moved);
        end(&p);
        g_assert_cmpint(count(&d, 0, N / 2), ==, N / 2);
        if (n > at) {
            g_assert_cmpint(count(&d, 20000, 20100), ==, 100);
        }
        g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
        tmp_free(&d, path);
    }
}

/* The same between the plan and the first copy: planned again, and done. */
static TCGStoreOps grow_ops;
static Proc *grow_p;

static void *grow_trylock(void *dir)
{
    if (grow_p) {
        Proc *p = grow_p;

        grow_p = NULL;
        put(p, 20000, 20100);
    }
    return tcg_store_host_ops.trylock(dir);
}

static void test_grown_early(void)
{
    enum { N = 12000 };
    TCGStoreDir d, dg;
    char *path = tmp_new(&d);
    Proc p, q;

    half(&d, N);
    p = begin(&d);
    q = begin(&d);
    /* Marked, and not flushed: the plan sees to it. */
    use(&p, 0, 1);
    for (uint32_t n = 0; n < N / 2 + 100; n++) {
        TCGStoreEnv k = key_of(ID, n);

        tcg_tidy_use(p.t, tcg_store_key_hash(&k));
    }
    grow_ops = tcg_store_host_ops;
    grow_ops.trylock = grow_trylock;
    dg = d;
    dg.ops = &grow_ops;
    p.d = &dg;
    grow_p = &q;
    while (step(&p)) {
        /* on */
    }
    g_assert_true(p.moved);
    end(&p);
    end(&q);
    g_assert_cmpint(count(&d, 0, N / 2 + 100), ==, N / 2 + 100);
    g_assert_cmpint(count(&d, N / 2 + 100, N), ==, 0);
    g_assert_cmpint(count(&d, 20000, 20100), ==, 100);
    g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
    tmp_free(&d, path);
}

/* The number goes on from the ages, if no process's file tells it. */
static void test_number(void)
{
    TCGStoreDir d;
    char *path = tmp_new(&d);
    Proc p;

    for (int i = 0; i < 7; i++) {
        launch(&d, i, i + 1, 0, 0);
    }
    file_damage(path, "g-use-", 0);
    file_damage(path, "g-live-", 0);
    p = begin(&d);
    use(&p, 0, 1);
    g_assert_cmpuint(tcg_tidy_stats(p.t)->launch, ==, 8);
    end(&p);
    tmp_free(&d, path);
}

/* Another writes between any two steps: what it wrote is there. */
static void test_beside(void)
{
    enum { N = 12000 };
    TCGStoreDir d;
    char *path = tmp_new(&d);
    Proc p, q;
    int n = 0;

    half(&d, N);
    p = begin(&d);
    q = begin(&d);
    use(&p, 0, N / 2);
    use(&q, 0, 1);
    do {
        put(&q, 20000 + n * 100, 20100 + n * 100);
        n++;
        /* Only one tidies. */
        g_assert_false(step(&q) && n > 1);
        g_assert_cmpint(count(&d, 0, N / 2), ==, N / 2);
        g_assert_cmpint(count(&d, 20000, 20000 + n * 100), ==, n * 100);
    } while (step(&p));
    end(&p);
    end(&q);
    /* It gave up if the old files grew; then the next does it. */
    while (!p.moved) {
        p = begin(&d);
        use(&p, 0, 1);
        while (step(&p)) {
            /* on */
        }
        end(&p);
        g_assert_cmpint(n++, <, 100);
    }
    g_assert_cmpint(count(&d, 0, N / 2), ==, N / 2);
    g_assert_cmpint(count(&d, N / 2, N), ==, 0);
    g_assert_cmpint(dir_count(path, ".dat"), ==, 1);
    tmp_free(&d, path);
}

/* Its own files damaged: what is used is there, and no more kept for ever. */
static void test_damaged(void)
{
    static const char *const which[] = { "g-ages", "g-use-", "g-" };

    for (int k = 0; k < ARRAY_SIZE(which); k++) {
        for (int how = 0; how < 12; how++) {
            TCGStoreDir d;
            char *path = tmp_new(&d);

            half(&d, 400);
            if (k < 2 || how > 1) {
                file_damage(path, which[k], how);
            }
            for (int i = 0; i < 9; i++) {
                launch(&d, 0, 200, 0, 200);
                g_assert_cmpint(count(&d, 0, 200), ==, 200);
            }
            g_assert_cmpint(count(&d, 200, 400), <=, k < 2 ? 0 : 200);
            tmp_free(&d, path);
        }
    }
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        void (*fn)(void);
    } tests[] = {
        { "once", test_once }, { "few", test_few }, { "all", test_all },
        { "overlap", test_overlap }, { "killed", test_killed },
        { "resumed", test_resumed }, { "resumed-small", test_resumed_small },
        { "thresholds", test_thresholds }, { "flushes", test_flushes },
        { "short", test_short }, { "long", test_long },
        { "chain", test_chain }, { "joining", test_joining },
        { "grown", test_grown }, { "grown-early", test_grown_early },
        { "number", test_number }, { "three", test_three },
        { "beside", test_beside }, { "damaged", test_damaged },
    };

    g_test_init(&argc, &argv, NULL);
    room = g_malloc(ROOM);
    lz4 = getenv("TIDY_PLAIN") ? 0 : 8;
    for (int i = 0; i < ARRAY_SIZE(tests); i++) {
        g_autofree char *name = g_strdup_printf("/cache-tidy/%s",
                                                tests[i].name);

        g_test_add_func(name, tests[i].fn);
    }
    return g_test_run();
}
