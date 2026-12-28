/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a store's launches no longer use removed: tcg/tcg-cache-tidy.h. */

#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "qemu/xxh3.h"
#include "tcg/tcg-cache-tidy.h"

/* Launches without use after which a block goes, by how many used it. */
#define GO_ONCE             5
#define GO_FEW              20
#define FEW                 3

/* A process joins the launch of one that began within this. */
#define DAY_S               86400

#define AGES_MAGIC          0x31474158u     /* "XAG1" */
#define AGES_VERSION        1
#define AGES_MAX            (64u << 20)     /* of the file */
#define USE_MAX             (32u << 20)
#define NAME                48

/* Read from g-ages and written there, sorted by @kh. */
typedef struct Age {
    uint64_t kh;
    uint32_t last, count;
} Age;

typedef struct AgesHdr {
    uint32_t magic, version;
    uint32_t launch;        /* the latest it knows of */
    uint32_t pad;
    uint64_t into;          /* the generation blocks are being moved to */
    uint64_t n;
    uint64_t body;          /* the checksum of the entries */
    uint64_t check;         /* of the header up to here */
} AgesHdr;

/*
 * The blocks used: open addressing in tables that are never moved, each
 * four times the one before.  A value's lowest bit says that it is in the
 * file.
 */
#define TABLES              6
#define TABLE_LOG0          12

typedef struct Used {
    uint64_t *v[TABLES];
    uint32_t n[TABLES];
    bool dirty;
} Used;

/* What a process used, or @launch 0: one that lives. */
typedef struct Mark {
    uint64_t kh;
    uint32_t launch;
} Mark;

/* An entry of the store. */
typedef struct Ent {
    TCGStoreIdx e;
    uint8_t g;
    bool dead;
} Ent;

/* A directory's names with @prefix: in @room of them, which may @grow. */
typedef struct Names {
    char (*v)[NAME];
    int n, room;
    bool grow;
    const char *prefix;
} Names;

/* What a process that joins has room for, as it may have to at its end. */
#define JOIN_NAMES          256
/* So many files of uses are worth tidying for soon, even at an end. */
#define DUE_USES            8

enum { T_IDLE, T_MOVING, T_DONE };

struct TCGTidy {
    Used used;
    int64_t (*now)(void);
    uint64_t min_bytes;
    /* The launch, once joined: this process's files. */
    bool joined, broken, due;
    uint32_t launch, id;
    void *live, *use;
    char use_name[NAME];
    uint64_t use_off;
    uint64_t out[512];
    char join_v[JOIN_NAMES][NAME];
    /* The work. */
    int state;
    void *lock;
    TCGStoreSnap snap;
    uint64_t into;
    Ent *ents;
    size_t n_ents, room_ents, at;
    uint8_t *buf;           /* fetched, and not published yet */
    size_t len;
    int busy, again;
    TCGTidyStats stats;
};

#define BUF_SIZE            (512 * KiB)
#define BUSY_MAX            100
#define AGAIN_MAX           3

static int64_t wall_now(void)
{
    return g_get_real_time() / G_USEC_PER_SEC;
}

TCGTidy *tcg_tidy_new(void)
{
    TCGTidy *t = g_new0(TCGTidy, 1);

    t->now = wall_now;
    t->min_bytes = 1 * MiB;
    return t;
}

void tcg_tidy_setup(TCGTidy *t, int64_t (*now)(void), uint64_t min_bytes)
{
    t->now = now ? now : wall_now;
    t->min_bytes = min_bytes;
}

const TCGTidyStats *tcg_tidy_stats(const TCGTidy *t)
{
    return &t->stats;
}

/* The blocks used. */

static uint64_t used_value(uint64_t kh)
{
    return MAX(kh & ~1ull, 2);
}

void tcg_tidy_use(TCGTidy *t, uint64_t kh)
{
    uint64_t v = used_value(kh);
    Used *u = &t->used;

    for (int k = 0; k < TABLES; k++) {
        uint32_t size = 1u << (TABLE_LOG0 + 2 * k);
        uint64_t *tab = qatomic_load_acquire(&u->v[k]);
        bool full;

        if (!tab) {
            uint64_t *was, *fresh = g_new0(uint64_t, size);

            was = qatomic_cmpxchg(&u->v[k], NULL, fresh);
            if (was) {
                g_free(fresh);
            }
            tab = was ? was : fresh;
        }
        /* One that is full is only looked in. */
        full = qatomic_read(&u->n[k]) >= size / 2;
        for (uint32_t i = v >> 20; ; i++) {
            uint64_t *p = &tab[i & (size - 1)];
            uint64_t had = qatomic_read(p);

            if (!had && full) {
                break;
            }
            if (!had) {
                had = qatomic_cmpxchg(p, 0, v);
                if (!had) {
                    qatomic_inc(&u->n[k]);
                    qatomic_store_release(&u->dirty, true);
                    return;
                }
            }
            if ((had & ~1ull) == v) {
                return;
            }
        }
    }
}

/* Files. */

static void names_add(void *opaque, const char *name, uint64_t size)
{
    Names *l = opaque;

    if (strlen(name) >= NAME || !g_str_has_prefix(name, l->prefix)) {
        return;
    }
    if (l->n == l->room && l->grow) {
        l->room = MAX(64, l->room * 2);
        l->v = g_realloc(l->v, l->room * sizeof(*l->v));
    }
    if (l->n < l->room) {
        strcpy(l->v[l->n++], name);
    }
}

static bool names_of(const TCGStoreDir *d, const char *prefix, Names *l)
{
    l->n = 0;
    l->prefix = prefix;
    return d->ops->list(d->dir, names_add, l, INT_MAX);
}

/* The @n hexadecimal numbers of @name after @prefix, 8 digits each. */
static bool name_parse(const char *name, const char *prefix, uint32_t *v,
                       int n)
{
    const char *p = name + strlen(prefix);

    for (int i = 0; i < n; i++, p++) {
        v[i] = 0;
        for (int k = 0; k < 8; k++, p++) {
            int d = *p >= '0' && *p <= '9' ? *p - '0'
                    : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : -1;

            if (d < 0) {
                return false;
            }
            v[i] = v[i] << 4 | d;
        }
        if (*p != (i < n - 1 ? '-' : 0)) {
            return false;
        }
    }
    return true;
}

#define LIVE "g-live-"
#define USE  "g-use-"
#define AGES "g-ages"

static uint64_t ages_check(const AgesHdr *h)
{
    return qemu_xxh3_64(h, offsetof(AgesHdr, check));
}

static bool ages_read_file(const TCGStoreDir *d, const char *name,
                           AgesHdr *h, Age **agesp)
{
    const TCGStoreOps *ops = d->ops;
    uint64_t size = 0;
    bool bad, ok = false;
    void *fh = ops->open(d->dir, name, false, &size, &bad);

    if (!fh) {
        return false;
    }
    if (size >= sizeof(*h) && size <= AGES_MAX
        && ops->read(fh, h, sizeof(*h), 0)) {
        ok = h->magic == AGES_MAGIC && h->version == AGES_VERSION
             && h->check == ages_check(h)
             && h->n == (size - sizeof(*h)) / sizeof(Age);
    }
    if (ok && agesp) {
        size_t len = h->n * sizeof(Age);

        *agesp = g_malloc(len + 1);
        ok = (!len || ops->read(fh, *agesp, len, sizeof(*h)))
             && qemu_xxh3_64(*agesp, len) == h->body;
        for (uint64_t i = 1; i < h->n && ok; i++) {
            ok = (*agesp)[i - 1].kh < (*agesp)[i].kh;
        }
        if (!ok) {
            g_free(*agesp);
            *agesp = NULL;
        }
    }
    ops->close(fh);
    return ok;
}

/*
 * The header of the ages, and their entries if @agesp: the new ones, if
 * whoever wrote them ended before they had their name.
 */
static bool ages_read(const TCGStoreDir *d, AgesHdr *h, Age **agesp)
{
    return ages_read_file(d, AGES, h, agesp)
           || ages_read_file(d, AGES "-new", h, agesp);
}

static bool ages_write(const TCGStoreDir *d, uint32_t launch, uint64_t into,
                       const Age *a, uint64_t n)
{
    const TCGStoreOps *ops = d->ops;
    AgesHdr h = {
        .magic = AGES_MAGIC, .version = AGES_VERSION, .launch = launch,
        .into = into, .n = n, .body = qemu_xxh3_64(a, n * sizeof(*a)),
    };
    void *fh;
    bool ok;

    h.check = ages_check(&h);
    ops->remove(d->dir, AGES "-new");
    fh = ops->create(d->dir, AGES "-new");
    if (!fh) {
        return false;
    }
    ok = ops->write(fh, &h, sizeof(h), 0)
         && (!n || ops->write(fh, a, n * sizeof(*a), sizeof(h)));
    if (ok) {
        ops->remove(d->dir, AGES);
        ok = ops->rename(d->dir, fh, AGES "-new", AGES);
    }
    ops->close(fh);
    if (!ok) {
        ops->remove(d->dir, AGES "-new");
    }
    return ok;
}

/*
 * Whether a process has @name open; else it is removed, its maker having
 * ended.
 */
static bool live_check(const TCGStoreDir *d, const char *name)
{
    void *fh = d->ops->create_alone(d->dir, name);

    if (!fh) {
        return true;
    }
    d->ops->close(fh);
    d->ops->remove(d->dir, name);
    return false;
}

/* The latest launch, how many files of uses, and the oldest generation. */
typedef struct Census {
    uint32_t last;
    int uses;
    uint64_t oldest;
} Census;

static void census_add(void *opaque, const char *name, uint64_t size)
{
    Census *c = opaque;
    uint32_t v[3];

    if (g_str_has_prefix(name, USE) && name_parse(name, USE, v, 2)) {
        c->last = MAX(c->last, v[0]);
        c->uses++;
    } else if (g_str_has_prefix(name, LIVE) && name_parse(name, LIVE, v, 3)) {
        c->last = MAX(c->last, v[0]);
    } else if (strlen(name) == 22 && !strcmp(name + 18, ".dat")) {
        uint64_t gen = 0;

        for (int i = 2; i < 18; i++) {
            gen = gen << 4 | (name[i] <= '9' ? name[i] - '0'
                              : name[i] - 'a' + 10);
        }
        c->oldest = MIN(c->oldest, gen);
    }
}

/* The launch this process is of, and its files. */
static bool join(TCGTidy *t, const TCGStoreDir *d)
{
    uint64_t seed[4] = {
        g_get_real_time(), get_clock(), (uintptr_t)t, getpid()
    };
    uint32_t v[3], with = 0, now = t->now(), since = now;
    Names l = { .v = t->join_v, .room = JOIN_NAMES };
    Census c = { .oldest = UINT64_MAX };
    char name[NAME];
    AgesHdr h;

    if (!d->ops->list(d->dir, census_add, &c, INT_MAX)
        || !names_of(d, LIVE, &l)) {
        return false;
    }
    for (int i = 0; i < l.n; i++) {
        if (name_parse(l.v[i], LIVE, v, 3) && now - v[1] < DAY_S
            && v[0] > with && live_check(d, l.v[i])) {
            with = v[0];
            since = v[1];
        }
    }
    if (ages_read(d, &h, NULL)) {
        c.last = MAX(c.last, h.launch);
        t->due = h.into && c.oldest < h.into;
    }
    t->due |= c.uses >= DUE_USES;
    if (c.last >= UINT32_MAX - 1) {
        return false;
    }
    t->launch = with ? with : c.last + 1;
    t->id = qemu_xxh3_64(seed, sizeof(seed));
    snprintf(name, sizeof(name), LIVE "%08x-%08x-%08x", t->launch, since,
             t->id);
    /* First: a file of uses alone is one whose process has ended. */
    t->live = d->ops->create_alone(d->dir, name);
    if (!t->live) {
        return false;
    }
    snprintf(t->use_name, sizeof(t->use_name), USE "%08x-%08x", t->launch,
             t->id);
    t->use = d->ops->create(d->dir, t->use_name);
    t->stats.launch = t->launch;
    return t->use;
}

bool tcg_tidy_due(const TCGTidy *t)
{
    return t->due && t->state != T_DONE && !t->broken;
}

bool tcg_tidy_done(const TCGTidy *t)
{
    return t->state == T_DONE || t->broken;
}

void tcg_tidy_flush(TCGTidy *t, const TCGStoreDir *d)
{
    Used *u = &t->used;
    int n = 0;

    if (t->broken || !qatomic_xchg(&u->dirty, false)) {
        return;
    }
    if (!t->joined) {
        t->joined = true;
        t->broken = !join(t, d);
    }
    for (int k = 0; k < TABLES && !t->broken; k++) {
        uint64_t *tab = qatomic_load_acquire(&u->v[k]);

        for (uint32_t i = 0; tab && i < 1u << (TABLE_LOG0 + 2 * k); i++) {
            uint64_t v = qatomic_read(&tab[i]);

            if (!v || (v & 1)) {
                continue;
            }
            qatomic_set(&tab[i], v | 1);
            t->out[n++] = v;
            if (n == ARRAY_SIZE(t->out)) {
                t->broken |= !d->ops->write(t->use, t->out, sizeof(t->out),
                                            t->use_off);
                t->use_off += sizeof(t->out);
                n = 0;
            }
        }
    }
    if (n && !t->broken) {
        t->broken = !d->ops->write(t->use, t->out, n * sizeof(t->out[0]),
                                   t->use_off);
        t->use_off += n * sizeof(t->out[0]);
    }
}

void tcg_tidy_leave(TCGTidy *t, const TCGStoreDir *d)
{
    Census c = { 0 };
    uint64_t v;

    tcg_tidy_flush(t, d);
    if (t->joined && !t->broken
        && d->ops->list(d->dir, census_add, &c, INT_MAX)
        && c.last > t->launch) {
        v = (uint64_t)c.last << 1 | 1;
        t->broken = !d->ops->write(t->use, &v, sizeof(v), t->use_off);
        t->use_off += sizeof(v);
    }
}

/* The work. */

typedef struct Marks {
    Mark *v;
    size_t n, room;
} Marks;

static void marks_add(Marks *m, uint64_t kh, uint32_t launch)
{
    if (m->n == m->room) {
        m->room = MAX(4096, m->room * 2);
        m->v = g_renew(Mark, m->v, m->room);
    }
    m->v[m->n++] = (Mark) { kh, launch };
}

static bool marks_read(const TCGStoreDir *d, const char *name,
                       uint32_t launch, uint32_t latest, Marks *m)
{
    uint64_t size = 0;
    bool bad;
    void *fh = d->ops->open(d->dir, name, false, &size, &bad);
    g_autofree uint64_t *v = NULL;

    if (!fh) {
        return false;
    }
    size = ROUND_DOWN(MIN(size, USE_MAX), sizeof(*v));
    v = g_malloc(size + 1);
    if (size && d->ops->read(fh, v, size, 0)) {
        uint64_t end = v[size / sizeof(*v) - 1];

        /* tcg_tidy_leave: the launch it ended in, not the one it began. */
        if (launch && (end & 1)) {
            launch = MAX(launch, (uint32_t)MIN(end >> 1, latest));
        }
        for (uint64_t i = 0; i < size / sizeof(*v); i++) {
            if (v[i] && !(v[i] & 1)) {
                marks_add(m, v[i], launch);
            }
        }
    }
    d->ops->close(fh);
    return true;
}

static int mark_cmp(const void *a, const void *b)
{
    const Mark *x = a, *y = b;

    return x->kh != y->kh ? (x->kh < y->kh ? -1 : 1)
           : (x->launch > y->launch) - (x->launch < y->launch);
}

static int ent_cmp_kh(const void *a, const void *b)
{
    const Ent *x = a, *y = b;

    return (x->e.khash > y->e.khash) - (x->e.khash < y->e.khash);
}

/* The oldest generation first, and each as it was written. */
static int ent_cmp_at(const void *a, const void *b)
{
    const Ent *x = a, *y = b;

    return x->g != y->g ? y->g - x->g
           : (x->e.at > y->e.at) - (x->e.at < y->e.at);
}

typedef struct Walk {
    TCGTidy *t;
    int g;
} Walk;

static void ent_add(void *opaque, const TCGStoreIdx *e)
{
    Walk *k = opaque;
    TCGTidy *t = k->t;

    if (t->n_ents == t->room_ents) {
        t->room_ents = MAX(4096, t->room_ents * 2);
        t->ents = g_renew(Ent, t->ents, t->room_ents);
    }
    t->ents[t->n_ents++] = (Ent) { .e = *e, .g = k->g };
}

static uint64_t ent_bytes(const Ent *e)
{
    return (e->e.at & ((1u << TCG_STORE_AT_LEN_BITS) - 1)) * 8;
}

/* Whether a block last used in @a's launch goes, now that @launch runs. */
static bool age_goes(const Age *a, uint32_t launch)
{
    uint32_t past = launch > a->last ? launch - a->last - 1 : 0;

    return a->count == 1 ? past >= GO_ONCE
           : a->count <= FEW && past >= GO_FEW;
}

static void finish(TCGTidy *t, const TCGStoreDir *d)
{
    tcg_store_snap_close(&t->snap);
    g_free(t->ents);
    t->ents = NULL;
    t->n_ents = t->room_ents = 0;
    g_free(t->buf);
    t->buf = NULL;
    if (t->lock) {
        /* While it is held, where an open file can be: it is nobody's then. */
        bool gone = d->ops->remove(d->dir, "g-tidy");

        d->ops->close(t->lock);
        if (!gone) {
            d->ops->remove(d->dir, "g-tidy");
        }
        t->lock = NULL;
    }
    t->state = T_DONE;
}

/*
 * What launches that have ended used, into the ages; which blocks go; and
 * whether that is worth a move.
 */
static bool plan(TCGTidy *t, const TCGStoreDir *d)
{
    g_autofree Age *old = NULL, *ages = NULL;
    g_autofree bool *merged = NULL;
    g_autofree uint32_t *live = NULL;
    uint64_t dead = 0, total = 0;
    size_t n = 0, o = 0, m = 0;
    bool news = false, older = false, going, ok = false;
    int n_live = 0;
    AgesHdr h = { 0 };
    Marks marks = { 0 };
    Names uses = { .grow = true }, living = { .grow = true };

    t->lock = d->ops->create_alone(d->dir, "g-tidy");
    if (!t->lock || !tcg_store_snap_open(&t->snap, d) || t->snap.partial
        || !t->snap.n) {
        return false;
    }
    if (!ages_read(d, &h, &old)) {
        h = (AgesHdr) { 0 };
    }

    /*
     * The files of uses: one of a process that has ended goes once it is
     * merged.  Those that live are listed after them, as each makes its own
     * first: one that isn't among them has ended.
     */
    if (!names_of(d, USE, &uses) || !names_of(d, LIVE, &living)) {
        goto out;
    }
    live = g_new(uint32_t, living.n + 1);
    for (int i = 0; i < living.n; i++) {
        uint32_t v[3];

        if (name_parse(living.v[i], LIVE, v, 3)) {
            live[n_live] = v[2];
            n_live += live_check(d, living.v[i]);
        }
    }
    merged = g_new0(bool, uses.n + 1);
    for (int i = 0; i < uses.n; i++) {
        bool lives = false;
        uint32_t v[2];

        if (!name_parse(uses.v[i], USE, v, 2)) {
            continue;
        }
        for (int k = 0; k < n_live && !lives; k++) {
            lives = live[k] == v[1];
        }
        merged[i] = marks_read(d, uses.v[i], lives ? 0 : v[0], t->launch,
                               &marks) && !lives;
        news |= merged[i];
    }
    t->stats.dead = 0;
    qsort(marks.v, marks.n, sizeof(*marks.v), mark_cmp);

    for (int g = 0; g < t->snap.n; g++) {
        Walk k = { t, g };

        if (!tcg_store_walk(&t->snap, g, ent_add, &k)) {
            goto out;
        }
        older |= h.into && t->snap.g[g].gen < h.into;
    }
    going = older && t->snap.g[0].gen >= h.into;
    t->into = going || t->snap.n == TCG_STORE_GENS ? t->snap.g[0].gen
              : t->snap.g[0].gen + 1;
    qsort(t->ents, t->n_ents, sizeof(*t->ents), ent_cmp_kh);

    /* The three are sorted alike. */
    ages = g_new(Age, t->n_ents + 1);
    for (size_t i = 0; i < t->n_ents; ) {
        uint64_t kh = used_value(t->ents[i].e.khash);
        Age a = { .kh = kh };
        uint32_t prev = 0;
        bool lives = false, goes;

        while (o < h.n && old[o].kh < kh) {
            o++;
            news = true;
        }
        while (m < marks.n && marks.v[m].kh < kh) {
            m++;
        }
        if (o < h.n && old[o].kh == kh) {
            a = old[o++];
        }
        for (; m < marks.n && marks.v[m].kh == kh; m++) {
            uint32_t launch = marks.v[m].launch;

            if (!launch) {
                lives = true;
            } else if (launch != a.last && launch != prev) {
                a.count += a.count < UINT32_MAX;
                a.last = MAX(a.last, launch);
            }
            prev = launch;
        }
        if (!a.count && !lives) {
            /* Not known: of a process that was killed before its note. */
            a.count = 1;
            a.last = t->launch;
            news = true;
        }
        goes = !lives && age_goes(&a, t->launch);
        /* Of one that lives alone: not before its notes are merged. */
        if (a.count) {
            ages[n++] = a;
        }
        for (; i < t->n_ents && used_value(t->ents[i].e.khash) == kh; i++) {
            Ent *e = &t->ents[i];

            e->dead = goes;
            total += ent_bytes(e);
            t->stats.dead += goes;
            dead += goes && t->snap.g[e->g].gen < t->into ? ent_bytes(e) : 0;
        }
    }
    news |= o < h.n;
    t->stats.entries = t->n_ents;
    t->stats.bytes = total;
    t->stats.dead_bytes = dead;
    going |= dead >= t->min_bytes && dead >= total / 3;
    if (news || (going && h.into != t->into)) {
        if (!ages_write(d, t->launch, going ? t->into : h.into, ages, n)) {
            goto out;
        }
        for (int i = 0; i < uses.n; i++) {
            if (merged[i]) {
                d->ops->remove(d->dir, uses.v[i]);
            }
        }
    }
    if (!going) {
        goto out;
    }

    /*
     * What stays, of the generations that go, less as many of each key as
     * have been moved: at worst another variant of it is lost.
     */
    n = 0;
    for (size_t i = 0, next; i < t->n_ents; i = next) {
        size_t there = 0;

        for (next = i; next < t->n_ents
             && t->ents[next].e.khash == t->ents[i].e.khash; next++) {
            there += t->snap.g[t->ents[next].g].gen >= t->into;
        }
        for (size_t k = i; k < next; k++) {
            const Ent *e = &t->ents[k];

            if (e->dead || t->snap.g[e->g].gen >= t->into) {
                continue;
            }
            if (there) {
                there--;
            } else {
                t->ents[n++] = *e;
            }
        }
    }
    t->n_ents = n;
    qsort(t->ents, n, sizeof(*t->ents), ent_cmp_at);
    t->buf = g_malloc(BUF_SIZE + TCG_STORE_FETCH_ROOM);
    t->at = t->len = 0;
    t->busy = 0;
    ok = true;
out:
    g_free(marks.v);
    g_free(uses.v);
    g_free(living.v);
    return ok;
}

bool tcg_tidy_step(TCGTidy *t, TCGStoreWriter *w, const TCGStoreDir *d,
                   TCGStoreStats *st, bool *moved)
{
    TCGStoreResult r;

    if (t->state == T_DONE || t->broken || !t->joined) {
        return false;
    }
    if (t->state == T_IDLE) {
        tcg_tidy_flush(t, d);
        if (!plan(t, d)) {
            finish(t, d);
            return false;
        }
        t->state = T_MOVING;
        /* On, so that this process's own blocks go to the new generation. */
    }
    while (t->at < t->n_ents && t->len < BUF_SIZE) {
        const Ent *e = &t->ents[t->at];
        bool fault;
        size_t n = tcg_store_fetch(&t->snap, e->g, &e->e, t->buf + t->len,
                                   TCG_STORE_FETCH_ROOM, &fault);

        if (fault) {
            goto abort;
        }
        t->len += n;
        t->at++;
    }
    if (t->len) {
        tcg_store_writer_into(w, t->into);
        r = tcg_store_publish(w, d, t->buf, t->len, st);
        tcg_store_writer_into(w, 0);
        if (r <= TCG_STORE_NOTHING) {
            t->stats.kept_bytes += t->len;
            t->len = 0;
        }
    } else {
        r = tcg_store_drop(w, d, &t->snap, t->into, !t->n_ents, st);
        if (r == TCG_STORE_OK) {
            t->stats.moves++;
            *moved = true;
            finish(t, d);
            return false;
        }
        if (r == TCG_STORE_FAILED && t->again++ < AGAIN_MAX) {
            /* Others wrote to the old ones: planned anew, that is moved. */
            finish(t, d);
            t->state = T_IDLE;
            return true;
        }
    }
    if (r == TCG_STORE_BUSY) {
        t->stats.busy++;
        t->busy++;
    }
    if (r > TCG_STORE_BUSY || t->busy > BUSY_MAX) {
        goto abort;
    }
    return true;

abort:
    t->stats.aborts++;
    finish(t, d);
    return false;
}

void tcg_tidy_free(TCGTidy *t, const TCGStoreDir *d)
{
    void *fh[] = { t->live, t->use, t->lock };

    for (int i = 0; i < ARRAY_SIZE(fh); i++) {
        if (fh[i]) {
            d->ops->close(fh[i]);
        }
    }
    t->lock = NULL;
    finish(t, d);
    for (int k = 0; k < TABLES; k++) {
        g_free(t->used.v[k]);
    }
    g_free(t);
}
