/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The translation cache's upkeep: tcg/tcg-cache-upkeep.h. */

#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "qemu/xxh3.h"
#include "tcg/tcg-cache-upkeep.h"
#include "qemu/cutils.h"

#define GIB                 (1ull << 30)
#define DAY_S               86400
/* A tally this old is made anew. */
#define LOOK_S              (7 * DAY_S)
/* An empty directory goes once it is this old: one may be about to fill. */
#define EMPTY_S             (2 * DAY_S)

/* What was found of an image's files is asked again after this. */
#define ASK_S               DAY_S

#define FROM_NAME           "g-from"
#define FROM_MAGIC          0x31524658u     /* "XFR1" */
#define FROMS               4

/* The files an image was loaded from: the first ones. */
typedef struct From {
    uint32_t magic, n;
    /*
     * It was used once its files had been found gone, or was from more
     * places than there is room for: they don't tell whether it will be.
     */
    uint32_t back, pad;
    int64_t asked;          /* when they were last looked for */
    int64_t gone;           /* since when none has been there, or 0 */
    TCGUpkeepFile v[FROMS];
    uint64_t check;
} From;

#define TALLY_NAME          "upkeep"
#define TALLY_MAGIC         0x314b5055u     /* "UPK1" */

typedef struct Tally {
    uint32_t magic, pad;
    uint64_t total;
    int64_t looked;
    uint64_t check;
} Tally;

static int64_t wall_now(void)
{
    return g_get_real_time() / G_USEC_PER_SEC;
}

void tcg_upkeep_init(TCGUpkeep *u, const TCGStoreOps *ops, void *root)
{
    *u = (TCGUpkeep) {
        .ops = ops, .root = root, .min = 4 * GIB, .max = 32 * GIB,
        .free_min = 5 * GIB, .again = 60, .now = wall_now,
        .gone_s = 14 * DAY_S, .stale_s = 14 * DAY_S,
    };
}

bool tcg_upkeep_room(const TCGUpkeep *u)
{
    return u->ops->space(u->root) >= u->free_min;
}

/*
 * What the stores may take, now that they take @total.  Where less is free
 * than there should be, no more than leaves that much, however small; but a
 * tenth stays, for the programs in use: on a disk that others fill, less
 * and less of it.
 */
static uint64_t budget(const TCGUpkeep *u, uint64_t total)
{
    uint64_t space = u->ops->space(u->root), all = space + total;
    uint64_t most = MAX(u->min, MIN(u->max, all / 10));

    if (space < u->free_min) {
        most = MIN(most, MAX(all / 10,
                             all > u->free_min ? all - u->free_min : 0));
    }
    return most;
}

/* Whether @then is @s seconds past, or ahead: the clock was set back. */
static bool older(const TCGUpkeep *u, int64_t then, int64_t s)
{
    int64_t now = u->now();

    return then <= now - s || then > now + DAY_S;
}

/* The tally.  Its lock is the root's. */

static uint64_t tally_check(const Tally *t)
{
    return qemu_xxh3_64(t, offsetof(Tally, check));
}

static bool tally_read(const TCGUpkeep *u, Tally *t)
{
    const TCGStoreOps *ops = u->ops;
    uint64_t size = 0;
    const void *map = NULL;
    bool bad, ok = false;
    void *fh = ops->open(u->root, TALLY_NAME, false, &size, &bad);

    if (!fh) {
        return false;
    }
    if (size >= sizeof(*t)) {
        map = ops->map(fh, sizeof(*t));
    }
    if (map) {
        ok = !ops->copy(t, map, sizeof(*t)) && t->magic == TALLY_MAGIC
             && t->check == tally_check(t);
        ops->unmap(map, sizeof(*t));
    }
    ops->close(fh);
    return ok;
}

static void tally_write(const TCGUpkeep *u, uint64_t total, int64_t looked)
{
    const TCGStoreOps *ops = u->ops;
    Tally t = { .magic = TALLY_MAGIC, .total = total, .looked = looked };
    uint64_t size;
    bool bad;
    void *fh = ops->open(u->root, TALLY_NAME, true, &size, &bad);

    if (!fh && bad) {
        ops->remove(u->root, TALLY_NAME);
    }
    if (!fh) {
        fh = ops->create(u->root, TALLY_NAME);
    }
    if (fh) {
        t.check = tally_check(&t);
        ops->write(fh, &t, sizeof(t), 0);
        ops->close(fh);
    }
}

bool tcg_upkeep_wrote(TCGUpkeep *u, uint64_t bytes)
{
    void *lock;
    bool due;
    Tally t;

    u->owed += bytes;
    lock = u->ops->trylock(u->root);
    if (!lock) {
        return false;
    }
    due = !tally_read(u, &t);
    if (!due) {
        t.total += u->owed;
        if (u->owed) {
            tally_write(u, t.total, t.looked);
            u->owed = 0;
        }
        u->total = t.total;
        due = older(u, t.looked, LOOK_S)
              || (t.total > budget(u, t.total)
                  && older(u, t.looked, u->again));
    }
    u->ops->unlock(lock);
    /* Nor more often if the tally can't be kept. */
    return due && (!u->looked || older(u, u->looked, u->again));
}

/* Where an image came from.  Written under the store's lock. */

static uint64_t from_check(const From *r)
{
    return qemu_xxh3_64(r, offsetof(From, check));
}

/* False, and *@r empty, if there is none, or it is damaged. */
static bool from_read(const TCGStoreOps *ops, void *dir, From *r)
{
    uint64_t size = 0;
    bool bad, ok;
    void *fh = ops->open(dir, FROM_NAME, false, &size, &bad);

    ok = fh && size >= sizeof(*r) && ops->read(fh, r, sizeof(*r), 0)
         && r->magic == FROM_MAGIC && r->check == from_check(r)
         && r->n <= FROMS;
    for (uint32_t i = 0; ok && i < r->n; i++) {
        ok = r->v[i].len <= TCG_UPKEEP_PATH;
    }
    if (fh) {
        ops->close(fh);
    }
    if (!ok) {
        memset(r, 0, sizeof(*r));
    }
    return ok;
}

/*
 * In place, so that the directory's time stays: only a use renews it.  A
 * write cut short leaves one that isn't taken, as if there were none.
 */
static void from_write(const TCGStoreOps *ops, void *dir, From *r)
{
    uint64_t size;
    bool bad;
    void *fh = ops->open(dir, FROM_NAME, true, &size, &bad);

    if (!fh && bad) {
        ops->remove(dir, FROM_NAME);
    }
    if (!fh) {
        fh = ops->create(dir, FROM_NAME);
    }
    if (fh) {
        r->magic = FROM_MAGIC;
        r->check = from_check(r);
        ops->write(fh, r, sizeof(*r), 0);
        ops->close(fh);
    }
}

/* The one with @f's path, or r->n. */
static uint32_t from_find(const From *r, const TCGUpkeepFile *f)
{
    uint32_t at = 0;

    while (at < r->n && (r->v[at].len != f->len
                         || memcmp(r->v[at].path, f->path, f->len))) {
        at++;
    }
    return at;
}

bool tcg_upkeep_from(const TCGUpkeep *u, void *dir, const TCGUpkeepFile *f)
{
    const TCGStoreOps *ops = u->ops;
    uint32_t at;
    void *lock;
    From r;

    if (f->len > TCG_UPKEEP_PATH) {
        return true;
    }
    from_read(ops, dir, &r);
    at = from_find(&r, f);
    if (r.back || (at < r.n && !r.gone && r.v[at].file == f->file
                   && r.v[at].volume == f->volume)) {
        return true;
    }
    lock = ops->trylock(dir);
    if (!lock) {
        return false;
    }
    /* Again, now that nobody else writes it. */
    from_read(ops, dir, &r);
    at = from_find(&r, f);
    r.back |= r.gone || at == FROMS;
    r.gone = 0;
    if (at < FROMS) {
        r.n = MAX(r.n, at + 1);
        memset(&r.v[at], 0, sizeof(r.v[at]));
        r.v[at].file = f->file;
        r.v[at].volume = f->volume;
        r.v[at].len = f->len;
        memcpy(r.v[at].path, f->path, f->len);
    }
    from_write(ops, dir, &r);
    ops->unlock(lock);
    return true;
}

/*
 * Since when the image of the store @dir has not been there to be run, as
 * far as is known, or 0.
 */
static int64_t from_gone(const TCGUpkeep *u, void *dir)
{
    const TCGStoreOps *ops = u->ops;
    int64_t now = u->now();
    bool gone = true;
    void *lock;
    From r, is;

    if (!u->file || !from_read(ops, dir, &r) || !r.n || r.back) {
        return 0;
    }
    /* Always asked where it may go for it. */
    if (!older(u, r.asked, ASK_S)
        && !(r.gone && older(u, r.gone, u->gone_s))) {
        return r.gone;
    }
    for (uint32_t i = 0; i < r.n && gone; i++) {
        gone = u->file(&r.v[i]) == TCG_FILE_GONE;
    }
    if (u->stop && u->stop()) {
        /* Perhaps not all were asked: nothing is known anew. */
        return 0;
    }
    lock = ops->trylock(dir);
    if (!lock) {
        /* In use. */
        return 0;
    }
    if (!from_read(ops, dir, &is) || memcmp(&is, &r, sizeof(r))) {
        /* Used meanwhile, from elsewhere perhaps. */
        ops->unlock(lock);
        return 0;
    }
    if (!gone) {
        r.gone = 0;
    } else if (!r.gone || r.gone > now) {
        r.gone = now;
    }
    r.asked = now;
    from_write(ops, dir, &r);
    ops->unlock(lock);
    return r.gone;
}

/* Names. */

static bool hex_ok(const char *s, int n)
{
    return strspn(s, "0123456789abcdef") == n && !s[n];
}

static bool version_ok(const char *s)
{
    return s[0] == 'v' && g_ascii_isdigit(s[1]);
}

static bool fingerprint_ok(const char *s)
{
    size_t n = strlen(s);

    return n > 33 && s[n - 33] == '-' && hex_ok(s + n - 32, 32);
}

static bool image_ok(const char *s)
{
    return hex_ok(s, 16);
}

/* One of an earlier layout: a fingerprint, its files in it. */
static bool flat_ok(const char *s)
{
    return hex_ok(s, 32);
}

static bool file_ok(const char *s)
{
    return g_str_has_prefix(s, "g-") || g_str_has_prefix(s, "tmp")
           || g_str_has_suffix(s, ".xtc") || g_str_has_suffix(s, ".xtp");
}

void tcg_upkeep_version(char name[64], const char *version,
                        const char *pkgversion)
{
    int n;

    n = version_ok(pkgversion)
        ? snprintf(name, 64, "%s", pkgversion)
        : snprintf(name, 64, "v%s%s%s", version, *pkgversion ? "-" : "",
                   pkgversion);
    for (int i = 0; i < MIN(n, 63); i++) {
        if (!g_ascii_isalnum(name[i]) && !strchr("-._", name[i])) {
            name[i] = '_';
        }
    }
}

/* A directory's names that @ok takes. */
typedef struct Names {
    bool (*ok)(const char *);
    char (*v)[64];
    int n, room;
    uint64_t size;          /* of all its files */
    bool other;             /* a name that isn't one of ours */
} Names;

static void names_add(void *opaque, const char *name, uint64_t size)
{
    Names *l = opaque;

    if (!strcmp(name, ".") || !strcmp(name, "..")) {
        return;
    }
    l->size += size;
    if (!l->ok(name) || strlen(name) >= sizeof(*l->v)) {
        l->other |= strcmp(name, "lock") != 0;
        return;
    }
    if (l->n == l->room) {
        l->room = MAX(16, l->room * 2);
        l->v = g_realloc(l->v, l->room * sizeof(*l->v));
    }
    strcpy(l->v[l->n++], name);
}

static bool names_of(const TCGUpkeep *u, void *dir, bool (*ok)(const char *),
                     Names *l)
{
    *l = (Names) { .ok = ok };
    return u->ops->list(dir, names_add, l, INT_MAX);
}

/* An image's directory: up to three names from the root. */
typedef struct Unit {
    char at[3][64];
    uint64_t size;
    int64_t used;
    int64_t gone;           /* since when its image has been, or 0 */
    bool stale;             /* its version isn't used any more */
    bool left;              /* either: it goes */
} Unit;

typedef struct Look {
    TCGUpkeep *u;
    Unit *v;
    int n, room;
    uint64_t total;
    bool stopped;
} Look;

static bool look_stop(Look *k)
{
    k->stopped = k->stopped || (k->u->stop && k->u->stop());
    return k->stopped;
}

/* Found in @dir, whose names from the root are @at. */
static void look_unit(Look *k, void *dir, const char *const at[3])
{
    Names l;
    Unit *m;

    if (names_of(k->u, dir, file_ok, &l)) {
        if (k->n == k->room) {
            k->room = MAX(64, k->room * 2);
            k->v = g_renew(Unit, k->v, k->room);
        }
        m = &k->v[k->n++];
        for (int i = 0; i < 3; i++) {
            pstrcpy(m->at[i], sizeof(m->at[i]), at[i] ? at[i] : "");
        }
        m->size = l.size;
        m->used = k->u->ops->dir_time(dir);
        if (m->used > k->u->now() + DAY_S) {
            m->used = 0;
        }
        m->gone = at[2] ? from_gone(k->u, dir) : 0;
        m->stale = false;
        if (l.n == 1 && !strcmp(l.v[0], FROM_NAME)) {
            m->size = 0;        /* empty, but for the note */
        }
        k->total += l.size;
    }
    g_free(l.v);
}

/*
 * The directories in @dir, at @depth from the root: a version's, a
 * fingerprint's, an image's.  One of the first two that is empty, and has
 * been for a while, goes.
 */
static void look_in(Look *k, void *dir, const char *at[3], int depth)
{
    static bool (*const ok[3])(const char *) = {
        version_ok, fingerprint_ok, image_ok
    };
    const TCGStoreOps *ops = k->u->ops;
    Names l;

    if (names_of(k->u, dir, ok[depth], &l)) {
        for (int i = 0; i < l.n && !look_stop(k); i++) {
            void *d = ops->dir_open(dir, l.v[i], false);
            int64_t used;

            if (!d) {
                continue;
            }
            used = ops->dir_time(d);
            at[depth] = l.v[i];
            if (depth == 2) {
                look_unit(k, d, at);
            } else {
                look_in(k, d, at, depth + 1);
            }
            at[depth] = NULL;
            ops->dir_close(d);
            if (depth < 2 && older(k->u, used, EMPTY_S)) {
                ops->dir_remove(dir, l.v[i]);
            }
        }
    }
    g_free(l.v);
}

static void look_flat(Look *k)
{
    const TCGStoreOps *ops = k->u->ops;
    Names l;

    if (names_of(k->u, k->u->root, flat_ok, &l)) {
        for (int i = 0; i < l.n && !look_stop(k); i++) {
            const char *at[3] = { l.v[i] };
            void *d = ops->dir_open(k->u->root, l.v[i], false);

            if (d) {
                look_unit(k, d, at);
                ops->dir_close(d);
            }
        }
    }
    g_free(l.v);
}

/* Found together, as they are in one directory. */
static void look_stale(Look *k)
{
    const char *own = k->u->version;

    for (int i = 0, end; own && i < k->n; i = end) {
        int64_t used = 0;

        for (end = i; end < k->n && !strcmp(k->v[end].at[0], k->v[i].at[0]);
             end++) {
            used = MAX(used, k->v[end].used);
        }
        /* A time that isn't known, or can't be, is none to go by. */
        for (int j = i; j < end; j++) {
            k->v[j].stale = used && strcmp(k->v[j].at[0], own)
                            && older(k->u, used, k->u->stale_s);
        }
    }
}

/* Whether @m's image has been gone for long enough, and it wasn't used. */
static bool unit_gone(const TCGUpkeep *u, const Unit *m)
{
    return m->gone && m->used && older(u, m->gone, u->gone_s)
           && older(u, m->used, u->gone_s);
}

/* The order to go in. */
static int unit_cmp(const void *a, const void *b)
{
    const Unit *x = a, *y = b;

    if (x->left != y->left) {
        return y->left - x->left;
    }
    return x->used < y->used ? -1 : x->used > y->used;
}

/*
 * @m's files removed, holding its lock, so that nobody writes to it: one
 * that was used since it was looked at stays.  Its lock file goes last,
 * and then the directory, unless somebody has begun to fill it anew.  The
 * bytes that went.
 */
static uint64_t unit_remove(TCGUpkeep *u, const Unit *m)
{
    const TCGStoreOps *ops = u->ops;
    void *d[4] = { u->root }, *lock = NULL;
    uint64_t size = 0;
    int n = 0;

    while (n < 3 && m->at[n][0]) {
        d[n + 1] = ops->dir_open(d[n], m->at[n], false);
        if (!d[n + 1]) {
            break;
        }
        n++;
    }
    if (n && (n == 3 || !m->at[n][0])) {
        int64_t used = ops->dir_time(d[n]);
        bool all = true;
        Names l, left = { 0 };

        if (used <= m->used || !m->used) {
            lock = ops->trylock(d[n]);
            u->busy += !lock;
        }
        if (lock) {
            if (names_of(u, d[n], file_ok, &l)) {
                for (int i = 0; i < l.n; i++) {
                    all &= ops->remove(d[n], l.v[i]);
                }
                size = l.size;
                if (!all && names_of(u, d[n], file_ok, &left)) {
                    /* One that is in use may stay. */
                    size -= MIN(size, left.size);
                }
                g_free(left.v);
                all &= !l.other;
            }
            g_free(l.v);
            if (all) {
                ops->remove(d[n], "lock");
            }
            ops->unlock(lock);
            if (all) {
                ops->dir_close(d[n]);
                ops->dir_remove(d[n - 1], m->at[n - 1]);
                n--;
            }
            u->removed += all;
            u->removed_bytes += size;
        }
    }
    for (; n; n--) {
        ops->dir_close(d[n]);
    }
    return size;
}

bool tcg_upkeep_look(TCGUpkeep *u)
{
    const char *at[3] = { NULL };
    Look k = { .u = u };
    int64_t t0 = get_clock();
    uint64_t most;
    void *lock = u->ops->trylock(u->root);

    if (!lock) {
        return false;
    }
    look_in(&k, u->root, at, 0);
    look_flat(&k);
    if (!look_stop(&k)) {
        most = budget(u, k.total);
        look_stale(&k);
        for (int i = 0; i < k.n; i++) {
            k.v[i].left = k.v[i].stale || unit_gone(u, &k.v[i]);
        }
        qsort(k.v, k.n, sizeof(*k.v), unit_cmp);
        if (k.total > most) {
            most -= most / 8;
        }
        for (int i = 0; i < k.n; i++) {
            uint64_t removed = u->removed;

            if (!(k.total > most || k.v[i].left
                  || (!k.v[i].size && older(u, k.v[i].used, EMPTY_S)))) {
                continue;
            }
            if (look_stop(&k)) {
                break;
            }
            k.total -= unit_remove(u, &k.v[i]);
            if (u->removed > removed) {
                u->stale += k.v[i].stale;
                u->gone += k.v[i].left && !k.v[i].stale;
            }
        }
        /* If it was cut short, whoever comes next goes on at once. */
        u->looked = k.stopped ? 0 : u->now();
        tally_write(u, k.total, u->looked);
        u->total = k.total;
        u->owed = 0;
        u->looks++;
    }
    g_free(k.v);
    u->ops->unlock(lock);
    u->look_ns += get_clock() - t0;
    return !k.stopped;
}

void tcg_upkeep_used(const TCGUpkeep *u, void *dir)
{
    if (older(u, u->ops->dir_time(dir), DAY_S)) {
        u->ops->dir_touch(dir);
    }
}
