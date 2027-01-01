/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The translation cache's files: include/tcg/tcg-cache-store.h.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/timer.h"
#include "qemu/xxh3.h"
#include "tcg/tcg-cache-store.h"

#define FIND_CHUNK      16              /* entries read at a time by a find */
#define FIND_MAX        64              /* a generation's of one key's hash */
#define CHUNK_N         4096            /* entries, for an index's checksum */
#define DICT_RUN        1024            /* hashed at a time */
#define RUN_N           64              /* entries read ahead, of a table */
#define FOUND_GENS      16
#define FOUND_IDX       32
#define INDEX_ROUNDS    16              /* a publication */
#define INDEX_TAIL      16              /* batches, whatever they hold */
#define INDEX_SMALL     8192            /* entries: an index soon written */
#define INDEX_SHARE     8               /* 1/this of a larger one's */

QEMU_BUILD_BUG_ON(sizeof(TCGStoreEnv) != 64);
QEMU_BUILD_BUG_ON(sizeof(TCGStoreIdx) != 16);
QEMU_BUILD_BUG_ON(sizeof(TCGStoreDat) != 64);
QEMU_BUILD_BUG_ON(sizeof(TCGStoreBatch) != 40);
QEMU_BUILD_BUG_ON(sizeof(TCGStoreEnd) != 48);
QEMU_BUILD_BUG_ON(sizeof(TCGStoreIdxHdr) != 96);
QEMU_BUILD_BUG_ON(TCG_STORE_BATCH_MAX >= 8ull << TCG_STORE_AT_LEN_BITS);

/* Checksums. */

static uint64_t hash2(uint64_t a, uint64_t b)
{
    uint64_t v[2] = { a, b };

    return qemu_xxh3_64(v, sizeof(v));
}

/* An envelope's: its header before @check, and what is stored after it. */
static uint64_t env_check(const TCGStoreEnv *e, const void *art)
{
    return hash2(qemu_xxh3_64(e, offsetof(TCGStoreEnv, check)),
                 qemu_xxh3_64(art, e->len - sizeof(*e)));
}

/*
 * A trailer's: its batch's header, then the table before it, RUN_N
 * entries at a time, as a reader copies them.
 */
static uint64_t end_check(const TCGStoreEnd *e)
{
    return qemu_xxh3_64(&e->b, sizeof(e->b));
}

static uint64_t end_check_run(uint64_t h, const TCGStoreIdx *t, uint32_t n)
{
    return hash2(h, qemu_xxh3_64(t, n * sizeof(*t)));
}

#include "tcg-cache-lz4.c.inc"
QEMU_BUILD_BUG_ON(LZ4_DICT != TCG_STORE_DICT);

/* Envelopes. */

uint64_t tcg_store_key_hash(const TCGStoreEnv *k)
{
    uint64_t v[5] = { k->id, k->rva, k->cs_base,
                      (uint64_t)k->flags << 32 | k->cflags, k->kind };

    return qemu_xxh3_64(v, sizeof(v));
}

static bool same_key(const TCGStoreEnv *a, const TCGStoreEnv *b)
{
    return a->kind == b->kind && a->id == b->id && a->rva == b->rva
           && a->cs_base == b->cs_base && a->flags == b->flags
           && a->cflags == b->cflags;
}

/* The header at @out, and what follows the @n bytes stored after it. */
static size_t env_finish(void *out, const TCGStoreEnv *key, uint8_t method,
                         size_t n, const void *art, size_t len)
{
    TCGStoreEnv *e = out;
    size_t room = TCG_STORE_ENV_ROOM(n);

    *e = (TCGStoreEnv) {
        .magic = TCG_STORE_ENV_MAGIC, .len = sizeof(*e) + n, .full = len,
        .kind = key->kind, .method = method, .id = key->id,
        .rva = key->rva, .cs_base = key->cs_base, .flags = key->flags,
        .cflags = key->cflags, .content = qemu_xxh3_64(art, len),
    };
    memset((uint8_t *)(e + 1) + n, 0, room - sizeof(*e) - n);
    e->check = env_check(e, e + 1);
    return room;
}

size_t tcg_store_envelope(void *out, const TCGStoreEnv *key,
                          const void *art, size_t len)
{
    memcpy((TCGStoreEnv *)out + 1, art, len);
    return env_finish(out, key, TCG_STORE_RAW, len, art, len);
}

size_t tcg_store_envelope_packed(void *out, const TCGStoreEnv *key,
                                 size_t packed, const void *art, size_t len)
{
    return env_finish(out, key, TCG_STORE_PACKED, packed, art, len);
}

/* The header at @buf, of @left bytes of envelopes; its room, 0 if bad. */
static size_t env_room(const void *buf, size_t left)
{
    const TCGStoreEnv *e = buf;

    if (left < sizeof(*e) || e->magic != TCG_STORE_ENV_MAGIC
        || e->len < sizeof(*e) || e->len - sizeof(*e) > TCG_STORE_ART_MAX
        || ROUND_UP(e->len, 8) > left) {
        return 0;
    }
    return ROUND_UP(e->len, 8);
}

bool tcg_store_next_id(const void *buf, size_t len, uint64_t *id)
{
    uint64_t least = UINT64_MAX;
    bool found = false;
    size_t at = 0, room;

    for (; at < len; at += room) {
        const TCGStoreEnv *e = buf + at;

        room = env_room(e, len - at);
        if (!room) {
            break;
        }
        if (e->id >= *id && e->id <= least) {
            least = e->id;
            found = true;
        }
    }
    *id = least;
    return found;
}

/* An entry's envelope. */
static uint64_t idx_off(const TCGStoreIdx *e)
{
    return e->at >> TCG_STORE_AT_LEN_BITS << 3;
}

static uint32_t idx_len(const TCGStoreIdx *e)
{
    return (e->at & MAKE_64BIT_MASK(0, TCG_STORE_AT_LEN_BITS)) << 3;
}

static uint64_t idx_at(uint64_t off, uint32_t len)
{
    return off >> 3 << TCG_STORE_AT_LEN_BITS | len >> 3;
}

static bool idx_less(const TCGStoreIdx *a, const TCGStoreIdx *b)
{
    return a->khash < b->khash || (a->khash == b->khash && a->at < b->at);
}

/* In place: qsort may allocate. */
static void idx_sort(TCGStoreIdx *t, uint32_t n)
{
    for (uint32_t end = n, root = n / 2; end > 1;) {
        TCGStoreIdx v;
        uint32_t hole, child;

        if (root) {
            v = t[--root];
        } else {
            v = t[--end];
            t[end] = t[0];
        }
        hole = root;
        while ((child = 2 * hole + 1) < end) {
            if (child + 1 < end && idx_less(&t[child], &t[child + 1])) {
                child++;
            }
            if (!idx_less(&v, &t[child])) {
                break;
            }
            t[hole] = t[child];
            hole = child;
        }
        t[hole] = v;
    }
}

/* Reads of a mapped file. */

static bool map_read(const TCGStoreOps *ops, const uint8_t *map, size_t size,
                     uint64_t off, void *dst, size_t len)
{
    int64_t r;

    if (off > size || len > size - off) {
        return false;
    }
    r = ops->copy(dst, map + off, len);
    if (r) {
        ops->fault(r);
        return false;
    }
    return true;
}

/*
 * The entries for @kh, at most @max, among the @n sorted ones at @off.
 * The hashes are uniform, so their place can be guessed: two or three
 * reads.  Whatever the entries hold, each round leaves fewer.
 */
static int table_find(const TCGStoreOps *ops, const uint8_t *map, size_t size,
                      uint64_t off, uint64_t n, uint64_t kh,
                      TCGStoreIdx *out, int max)
{
    TCGStoreIdx t[FIND_CHUNK];
    uint64_t lo = 0, hi = n, klo = 0, khi = UINT64_MAX;
    int found = 0;

    for (int round = 0; lo < hi; round++) {
        uint32_t c = MIN(hi - lo, FIND_CHUNK), i = 0;
        uint64_t at = (hi - lo) / 2;

        if (round < FIND_CHUNK && khi > klo && kh >= klo && kh <= khi) {
            at = ((__uint128_t)(kh - klo) * (hi - lo)) / (khi - klo);
        }
        at = lo + MIN(at > c / 2 ? at - c / 2 : 0, hi - lo - c);
        if (!map_read(ops, map, size, off + at * sizeof(t[0]), t,
                      c * sizeof(t[0]))) {
            return found;
        }
        if (t[0].khash >= kh && at > lo) {
            hi = at;
            khi = t[0].khash;
            /* The entry at @hi may be the first: it is looked at below. */
            continue;
        }
        while (i < c && t[i].khash < kh) {
            i++;
        }
        lo = at + i;
        if (i < c) {
            break;
        }
        klo = t[c - 1].khash;
    }
    while (lo < n && found < max) {
        uint32_t c = MIN(n - lo, FIND_CHUNK);

        if (!map_read(ops, map, size, off + lo * sizeof(t[0]), t,
                      c * sizeof(t[0]))) {
            break;
        }
        for (uint32_t i = 0; i < c && found < max; i++) {
            if (t[i].khash != kh) {
                return found;
            }
            out[found++] = t[i];
        }
        lo += c;
    }
    return found;
}

/* A generation's tables: the tail's, newest first, then the index. */
static bool gen_table(const TCGStoreGen *g, int i, const uint8_t **map,
                      size_t *size, uint64_t *off, uint64_t *n)
{
    if (i < g->n_tail) {
        *map = g->map;
        *size = g->end;
        *off = g->tail[g->n_tail - 1 - i].at;
        *n = g->tail[g->n_tail - 1 - i].n;
        return true;
    }
    *map = g->idx;
    *size = g->idx_size;
    *off = sizeof(TCGStoreIdxHdr);
    *n = g->idx_n;
    return i == g->n_tail && g->idx;
}

/* As gen_dict takes it, a run at a time. */
static uint64_t dict_hash(const uint8_t *d)
{
    uint64_t h = 0;

    for (uint32_t at = 0; at < TCG_STORE_DICT; at += DICT_RUN) {
        h = hash2(h, qemu_xxh3_64(d + at, DICT_RUN));
    }
    return h;
}

/*
 * @g's dictionary in memory of our own: decoding reads it all over, and a
 * mapped file's bytes can fail to be read at any time.  NULL if they can't
 * be now, or are no longer those of its hash.
 */
static const uint8_t *gen_dict_copy(const TCGStoreOps *ops,
                                    const TCGStoreGen *cg)
{
    TCGStoreGen *g = (TCGStoreGen *)cg;
    uint8_t *was = qatomic_load_acquire(&g->dict), *d;

    if (was) {
        return was;
    }
    d = g_malloc(TCG_STORE_DICT);
    if (!map_read(ops, g->map, g->end, 0, d, TCG_STORE_DICT)) {
        g_free(d);
        return NULL;
    }
    if (dict_hash(d) != g->dict_hash) {
        g_free(d);
        return NULL;
    }
    was = qatomic_cmpxchg(&g->dict, NULL, d);
    if (was) {
        g_free(d);
        return was;
    }
    return d;
}

/* The envelope of entry @e, copied to @buf and checked: TCG_STORE_R_*. */
static int env_get(const TCGStoreOps *ops, const TCGStoreGen *g,
                   const TCGStoreIdx *e, const TCGStoreEnv *key,
                   void *buf, size_t size)
{
    uint32_t len = idx_len(e);
    TCGStoreEnv *env = buf;
    uint8_t method;
    void *stored;
    size_t n;
    bool lz4;

    if (len < sizeof(*env) || len > size) {
        return TCG_STORE_R_LIMIT;
    }
    if (!map_read(ops, g->map, g->end, idx_off(e), env, sizeof(*env))) {
        return TCG_STORE_R_FAULT;
    }
    if (env_room(env, len) != len) {
        return TCG_STORE_R_HEADER;
    }
    if (key && !same_key(env, key)) {
        return TCG_STORE_R_KEY;
    }
    lz4 = env->method & TCG_STORE_LZ4;
    method = env->method & ~TCG_STORE_LZ4;
    n = lz4 ? env->coded : env->len - sizeof(*env);
    if (method > TCG_STORE_PACKED || (env->coded && !lz4)
        || env->full > size - sizeof(*env)
        || (method == TCG_STORE_PACKED ? env->full < n : env->full != n)) {
        return TCG_STORE_R_LIMIT;
    }
    if (lz4) {
        /* Read to the end of @buf, past where it is decoded to. */
        size_t clen = env->len - sizeof(*env);

        const uint8_t *dict;

        if (!g->has_dict
            || sizeof(*env) + env->full + LZ4_SLACK + clen > size) {
            return TCG_STORE_R_LIMIT;
        }
        stored = buf + size - clen;
        if (!map_read(ops, g->map, g->end, idx_off(e) + sizeof(*env), stored,
                      clen)) {
            return TCG_STORE_R_FAULT;
        }
        if (hash2(env_check(env, stored), g->dict_hash) != env->check) {
            return TCG_STORE_R_CHECK;
        }
        dict = gen_dict_copy(ops, g);
        if (!dict) {
            return TCG_STORE_R_FAULT;
        }
        env->method = method;
        env->coded = 0;
        env->len = sizeof(*env) + n;
        return lz4_decode(tcg_store_stored(env), n, stored, clen, dict)
               ? TCG_STORE_R_OK : TCG_STORE_R_CHECK;
    }
    stored = tcg_store_stored(env);
    if (!map_read(ops, g->map, g->end, idx_off(e) + sizeof(*env), stored,
                  env->len - sizeof(*env))) {
        return TCG_STORE_R_FAULT;
    }
    return env_check(env, stored) == env->check ? TCG_STORE_R_OK
                                                : TCG_STORE_R_CHECK;
}

int tcg_store_select(const TCGStoreSnap *s, const TCGStoreEnv *key,
                     void *buf, size_t size,
                     bool (*use)(const TCGStoreEnv *env, void *opaque),
                     void *opaque, uint64_t *rejects)
{
    uint64_t seen[TCG_STORE_GENS * 2 * TCG_STORE_CANDS];
    uint64_t kh = tcg_store_key_hash(key);
    int passed = 0;

    for (int i = 0; i < s->n; i++) {
        const TCGStoreGen *g = &s->g[i];
        int limit = passed + TCG_STORE_CANDS;

        /*
         * The index first: it has most of what is there, and each table
         * of the tail costs about as much to search.
         */
        for (int t = 0; t <= g->n_tail; t++) {
            TCGStoreIdx e[FIND_MAX];
            const uint8_t *map;
            size_t msize;
            uint64_t off, n;
            int found;

            if (t == 1) {
                /* The tail's own, however many the index had. */
                limit = passed + TCG_STORE_CANDS;
            }
            if (passed == limit) {
                break;
            }
            if (!gen_table(g, t ? t - 1 : g->n_tail, &map, &msize, &off,
                           &n)) {
                continue;
            }
            found = table_find(s->ops, map, msize, off, n, kh, e, FIND_MAX);
            while (found-- && passed < limit) {
                const TCGStoreEnv *env = buf;
                int r = env_get(s->ops, g, &e[found], key, buf, size);
                bool dup = false;

                if (r) {
                    if (rejects) {
                        rejects[r]++;
                    }
                    continue;
                }
                for (int k = 0; k < passed && !dup; k++) {
                    dup = seen[k] == env->content;
                }
                if (dup) {
                    continue;
                }
                seen[passed++] = env->content;
                if (use(env, opaque)) {
                    return passed;
                }
            }
        }
    }
    return passed;
}

uint64_t tcg_store_each(const TCGStoreSnap *s, void *buf, size_t size,
                        bool (*fn)(const TCGStoreEnv *env, void *opaque),
                        void *opaque, uint64_t *rejects)
{
    uint64_t good = 0;

    for (int i = 0; i < s->n; i++) {
        const uint8_t *map;
        size_t msize;
        uint64_t off, n;

        for (int t = 0; gen_table(&s->g[i], t, &map, &msize, &off, &n); t++) {
            for (uint64_t k = 0; k < n; k++) {
                TCGStoreIdx e;
                int r = TCG_STORE_R_FAULT;

                if (map_read(s->ops, map, msize, off + k * sizeof(e), &e,
                             sizeof(e))) {
                    r = env_get(s->ops, &s->g[i], &e, NULL, buf, size);
                }
                if (r) {
                    if (rejects) {
                        rejects[r]++;
                    }
                    continue;
                }
                good++;
                if (fn && !fn(buf, opaque)) {
                    return good;
                }
            }
        }
    }
    return good;
}

bool tcg_store_walk(const TCGStoreSnap *s, int i,
                    void (*fn)(void *opaque, const TCGStoreIdx *e),
                    void *opaque)
{
    const TCGStoreGen *g = &s->g[i];
    const uint8_t *map;
    uint64_t off, n;
    size_t size;

    for (int t = 0; gen_table(g, t, &map, &size, &off, &n); t++) {
        while (n) {
            TCGStoreIdx e[64];
            int run = MIN(n, ARRAY_SIZE(e));

            if (!map_read(s->ops, map, size, off, e, run * sizeof(e[0]))) {
                return false;
            }
            for (int k = 0; k < run; k++) {
                fn(opaque, &e[k]);
            }
            off += run * sizeof(e[0]);
            n -= run;
        }
    }
    return !g->more;
}

size_t tcg_store_fetch(const TCGStoreSnap *s, int i, const TCGStoreIdx *e,
                       void *buf, size_t size, bool *fault)
{
    TCGStoreEnv *env = buf;
    int r = env_get(s->ops, &s->g[i], e, NULL, buf, size);
    size_t n;

    *fault = r == TCG_STORE_R_FAULT;
    if (r) {
        return 0;
    }
    n = env->len - sizeof(*env);
    memmove(env + 1, tcg_store_stored(env), n);
    memset((uint8_t *)(env + 1) + n, 0, ROUND_UP(n, 8) - n);
    env->check = env_check(env, env + 1);
    return ROUND_UP(env->len, 8);
}

bool tcg_store_touch(const TCGStoreSnap *s, uint64_t page)
{
    uint8_t b;

    for (int i = 0; i < 2 * s->n; i++) {
        const TCGStoreGen *g = &s->g[i / 2];
        const uint8_t *map = i & 1 ? g->map : g->idx;
        size_t size = i & 1 ? g->end : g->idx_size;
        uint64_t pages = DIV_ROUND_UP(size, 4096);

        if (page < pages) {
            return map_read(s->ops, map, size, page * 4096, &b, 1);
        }
        page -= pages;
    }
    return false;
}

/* What a directory holds: the newest generations and their indexes. */
typedef struct Found {
    int n_gen, n_idx;
    uint64_t gen[FOUND_GENS];
    struct {
        uint64_t gen;
        uint32_t count;
    } idx[FOUND_IDX];
} Found;

static bool parse_hex(const char *s, int digits, uint64_t *v)
{
    *v = 0;
    for (int i = 0; i < digits; i++) {
        int d = s[i] >= '0' && s[i] <= '9' ? s[i] - '0'
                : s[i] >= 'a' && s[i] <= 'f' ? s[i] - 'a' + 10 : -1;

        if (d < 0) {
            return false;
        }
        *v = *v << 4 | d;
    }
    return true;
}

#define NAME_LEN 40

static void dat_name(char *name, uint64_t gen)
{
    snprintf(name, NAME_LEN, "g-%016" PRIx64 ".dat", gen);
}

static void idx_name(char *name, uint64_t gen, uint32_t count)
{
    snprintf(name, NAME_LEN, "g-%016" PRIx64 ".idx-%08x", gen, count);
}

/* Kept newest first; what no longer fits is the oldest. */
static void found_entry(void *opaque, const char *name, uint64_t size)
{
    Found *f = opaque;
    uint64_t gen, count;
    int at;

    /* Numbers go up from 1: none of ours is so high that they'd wrap. */
    if (strncmp(name, "g-", 2) || !parse_hex(name + 2, 16, &gen)
        || gen > INT64_MAX) {
        return;
    }
    if (!strcmp(name + 18, ".dat")) {
        for (at = f->n_gen; at > 0 && f->gen[at - 1] < gen; at--) {
            /* its place */
        }
        if (at < FOUND_GENS) {
            f->n_gen = MIN(f->n_gen + 1, FOUND_GENS);
            memmove(&f->gen[at + 1], &f->gen[at],
                    (f->n_gen - 1 - at) * sizeof(f->gen[0]));
            f->gen[at] = gen;
        }
    } else if (!strncmp(name + 18, ".idx-", 5)
               && parse_hex(name + 23, 8, &count) && !name[31]) {
        for (at = f->n_idx; at > 0 && (f->idx[at - 1].gen < gen
             || (f->idx[at - 1].gen == gen && f->idx[at - 1].count < count));
             at--) {
            /* its place */
        }
        if (at < FOUND_IDX) {
            f->n_idx = MIN(f->n_idx + 1, FOUND_IDX);
            memmove(&f->idx[at + 1], &f->idx[at],
                    (f->n_idx - 1 - at) * sizeof(f->idx[0]));
            f->idx[at].gen = gen;
            f->idx[at].count = count;
        }
    }
}

static bool find_files(const TCGStoreDir *d, Found *f)
{
    f->n_gen = f->n_idx = 0;
    return d->ops->list(d->dir, found_entry, f, INT_MAX);
}

/* Snapshots. */

/*
 * The index @name of @g mapped, if it is one of this generation's file as
 * mapped: its header's say, and the trailer it ends at.  Each trailer's
 * checksum covers the one before it, so that is the end of the very batches
 * it was made from, and not of others written since the file lost some.
 * Its entries are checked by a merge alone, as a wrong one finds an
 * envelope of another key, or no envelope.
 */
static bool gen_index(const TCGStoreDir *d, TCGStoreGen *g, const char *name,
                      uint32_t count, bool *gone)
{
    const TCGStoreOps *ops = d->ops;
    TCGStoreIdxHdr h;
    TCGStoreEnd e;
    uint64_t size;
    bool bad = false;
    void *fh = ops->open(d->dir, name, false, &size, &bad);

    *gone = !fh && !bad;
    if (!fh) {
        return false;
    }
    g->idx = size >= sizeof(h) && size <= TCG_STORE_FILE_MAX
             ? ops->map(fh, size) : NULL;
    ops->close(fh);
    if (!g->idx) {
        return false;
    }
    g->idx_size = size;
    if (map_read(ops, g->idx, size, 0, &h, sizeof(h))
        && h.magic == TCG_STORE_IDX_MAGIC && h.version == TCG_STORE_VERSION
        && h.check == qemu_xxh3_64(&h, offsetof(TCGStoreIdxHdr, check))
        && !memcmp(h.fp, d->fp, sizeof(h.fp)) && h.id == d->id
        && h.gen == g->gen && h.uid == g->uid && h.count == count
        && h.n == (size - sizeof(h)) / sizeof(TCGStoreIdx)
        && !((size - sizeof(h)) % sizeof(TCGStoreIdx))
        && h.end >= sizeof(TCGStoreDat) + sizeof(e) && h.end <= g->size
        && !(h.end & 7)
        && map_read(ops, g->map, g->size, h.end - sizeof(e), &e, sizeof(e))
        && e.b.magic == TCG_STORE_END_MAGIC && e.b.uid == g->uid
        && e.b.seq == count - 1 && e.b.start + e.b.len == h.end
        && e.check == h.last) {
        g->idx_n = h.n;
        g->idx_count = g->count = count;
        g->end = h.end;
        g->last = h.last;
        return true;
    }
    ops->unmap(g->idx, g->idx_size);
    g->idx = NULL;
    g->idx_size = 0;
    return false;
}

/* The batch at @g's end, if it is whole: @g covers it too. */
static bool gen_batch(const TCGStoreOps *ops, TCGStoreGen *g)
{
    size_t left = g->size - g->end, table;
    TCGStoreIdx t[RUN_N];
    TCGStoreEnd e;
    TCGStoreBatch b;
    uint64_t check;

    if (left < sizeof(b) + sizeof(e)
        || !map_read(ops, g->map, g->size, g->end, &b, sizeof(b))
        || b.magic != TCG_STORE_BATCH_MAGIC || b.seq != g->count
        || b.uid != g->uid || b.start != g->end || b.prev != g->last
        || b.len > left || (b.len & 7)
        || !b.n || b.n > TCG_STORE_BATCH_N
        || b.len < sizeof(b) + sizeof(e)
                   + b.n * (sizeof(TCGStoreEnv) + sizeof(TCGStoreIdx))
        || !map_read(ops, g->map, g->size, g->end + b.len - sizeof(e), &e,
                     sizeof(e))) {
        return false;
    }
    b.magic = TCG_STORE_END_MAGIC;
    if (memcmp(&b, &e.b, sizeof(b))) {
        return false;
    }
    table = g->end + b.len - sizeof(e) - b.n * sizeof(TCGStoreIdx);
    check = end_check(&e);
    for (uint32_t i = 0; i < b.n; i += RUN_N) {
        uint32_t n = MIN(b.n - i, RUN_N);

        if (!map_read(ops, g->map, g->size, table + i * sizeof(t[0]), t,
                      n * sizeof(t[0]))) {
            return false;
        }
        check = end_check_run(check, t, n);
    }
    if (check != e.check) {
        return false;
    }
    g->tail[g->n_tail].at = table;
    g->tail[g->n_tail++].n = b.n;
    g->end += b.len;
    g->last = e.check;
    g->count++;
    return true;
}

/*
 * False if it can't be read now.  What is coded is refused then, and the
 * snapshot is partial: a reader tries again later, a writer leaves the
 * files alone.
 */
static bool gen_dict(const TCGStoreOps *ops, TCGStoreGen *g)
{
    uint8_t b[DICT_RUN];
    uint64_t h = 0;

    for (uint32_t at = 0; at < TCG_STORE_DICT; at += sizeof(b)) {
        if (!map_read(ops, g->map, g->end, at, b, sizeof(b))) {
            return false;
        }
        h = hash2(h, qemu_xxh3_64(b, sizeof(b)));
    }
    g->dict_hash = h;
    g->has_dict = true;
    return true;
}

/*
 * False if the file, listed, is gone or can't be read now.  One that isn't
 * a generation of ours at all is an empty one, which another follows.
 * @unread: it is there, but its dictionary can't be read now.
 */
static bool gen_open(const TCGStoreDir *d, const Found *f, uint64_t gen,
                     TCGStoreGen *g, bool *gone, bool *unread)
{
    const TCGStoreOps *ops = d->ops;
    TCGStoreDat h;
    char name[NAME_LEN];
    uint64_t size;
    bool bad = false;
    void *fh;

    memset(g, 0, offsetof(TCGStoreGen, tail));
    g->gen = gen;
    g->sealed = true;
    dat_name(name, gen);
    fh = ops->open(d->dir, name, false, &size, &bad);
    *gone = !fh && !bad;
    if (!fh) {
        return bad;
    }
    g->size = MIN(size, TCG_STORE_FILE_MAX);
    if (g->size < sizeof(h)) {
        ops->close(fh);
        g->size = 0;
        return true;
    }
    g->map = ops->map(fh, g->size);
    ops->close(fh);
    if (!g->map) {
        return false;
    }
    if (!map_read(ops, g->map, g->size, 0, &h, sizeof(h))
        || h.magic != TCG_STORE_DAT_MAGIC || h.version != TCG_STORE_VERSION
        || h.check != qemu_xxh3_64(&h, offsetof(TCGStoreDat, check))
        || memcmp(h.fp, d->fp, sizeof(h.fp)) || h.id != d->id
        || h.gen != gen) {
        return true;
    }
    g->uid = h.uid;
    g->end = sizeof(h);
    for (int i = 0; i < f->n_idx && !g->idx; i++) {
        if (f->idx[i].gen == gen) {
            bool idx_gone;

            idx_name(name, gen, f->idx[i].count);
            if (!gen_index(d, g, name, f->idx[i].count, &idx_gone)
                && idx_gone) {
                /* Replaced since the listing: another shows the next. */
                *gone = true;
            }
        }
    }
    while (g->n_tail < TCG_STORE_TAIL_MAX && gen_batch(ops, g)) {
        /* the next */
    }
    if (g->end >= TCG_STORE_DICT && !gen_dict(ops, g)) {
        *unread = true;
    }
    g->more = g->end < size && g->n_tail == TCG_STORE_TAIL_MAX;
    g->sealed = g->end < size && !g->more;
    return true;
}

static void gen_close(const TCGStoreOps *ops, TCGStoreGen *g)
{
    if (g->map) {
        ops->unmap(g->map, g->size);
    }
    if (g->idx) {
        ops->unmap(g->idx, g->idx_size);
    }
    g_free(g->dict);
    g->map = g->idx = g->dict = NULL;
}

void tcg_store_snap_close(TCGStoreSnap *s)
{
    for (int i = 0; i < s->n; i++) {
        gen_close(s->ops, &s->g[i]);
    }
    s->n = 0;
}

bool tcg_store_snap_open(TCGStoreSnap *s, const TCGStoreDir *d)
{
    s->ops = d->ops;
    s->id = d->id;
    s->n = 0;
    /*
     * A file listed can be gone when it is opened, replaced by a newer
     * one: another listing has that.
     */
    for (int try = 0; try < 4; try++) {
        bool gone = false;
        Found f;

        tcg_store_snap_close(s);
        s->partial = false;
        if (!find_files(d, &f)) {
            s->partial = true;
            return false;
        }
        for (int i = 0; i < f.n_gen && s->n < TCG_STORE_GENS; i++) {
            TCGStoreGen *g = &s->g[s->n];
            bool g_gone;

            if (gen_open(d, &f, f.gen[i], g, &g_gone, &s->partial)) {
                s->n++;
            } else {
                gen_close(d->ops, g);
                s->partial = true;
            }
            gone |= g_gone;
        }
        if (!gone) {
            break;
        }
    }
    return true;
}

bool tcg_store_snap_same(const TCGStoreSnap *a, const TCGStoreSnap *b)
{
    bool same = a->n == b->n;

    for (int i = 0; same && i < a->n; i++) {
        same = a->g[i].uid == b->g[i].uid && a->g[i].end == b->g[i].end
               && a->g[i].last == b->g[i].last
               && a->g[i].has_dict == b->g[i].has_dict;
    }
    return same;
}

/* The writer. */

/* The longest artifact it codes: a lookup's buffer has it both ways. */
#define CODE_MAX        (30u << 10)

/* Entries read ahead from one table or index. */
typedef struct Run {
    const uint8_t *map;
    size_t size;
    uint64_t off, left;         /* those not read yet */
    TCGStoreIdx *buf;
    uint32_t cap, at, n;
    uint64_t body;              /* the checksum of those read */
} Run;

struct TCGStoreWriter {
    uint64_t file_max;
    int tail_min, tail_div;
    uint64_t made;                          /* for a generation's uid */
    TCGStoreSnap snap;
    TCGStoreIdx tab[TCG_STORE_BATCH_N];
    uint8_t out[CHUNK_N * sizeof(TCGStoreIdx)];
    TCGStoreIdx chunk[CHUNK_N];             /* the old index's entries */
    TCGStoreIdx run[TCG_STORE_TAIL_MAX][RUN_N];
    Run runs[TCG_STORE_TAIL_MAX];
    int heap[TCG_STORE_TAIL_MAX];
    uint64_t into;                          /* tcg_store_writer_into */
    int lz4_depth;
    const int *hurry;
    Lz4Enc *lz4;
    /* batch_code's: those coded for generation pre_uid, and from where. */
    uint8_t *coded;
    uint64_t pre_uid, pre_hash;             /* and its dictionary */
    int n_pre;
    struct {
        uint32_t in, out;                   /* offsets in @buf, in coded */
    } pre[TCG_STORE_BATCH_N];
    uint8_t had[sizeof(TCGStoreEnv) + TCG_STORE_ART_MAX] QEMU_ALIGNED(8);
};

QEMU_BUILD_BUG_ON(TCG_STORE_FILE_MAX > UINT32_MAX);

TCGStoreWriter *tcg_store_writer_new(void)
{
    TCGStoreWriter *w = g_new0(TCGStoreWriter, 1);

    tcg_store_writer_limits(w, TCG_STORE_FILE_MAX, 4, 8);
    return w;
}

void tcg_store_writer_lz4(TCGStoreWriter *w, int depth, const int *hurry)
{
    if (depth && !w->lz4) {
        w->lz4 = g_new(Lz4Enc, 1);
        w->coded = g_malloc(TCG_STORE_BATCH_MAX / 2);
    }
    w->lz4_depth = depth;
    w->hurry = hurry;
}

void tcg_store_writer_into(TCGStoreWriter *w, uint64_t gen)
{
    w->into = gen;
}

void tcg_store_writer_free(TCGStoreWriter *w)
{
    g_free(w->lz4);
    g_free(w->coded);
    g_free(w);
}

void tcg_store_writer_limits(TCGStoreWriter *w, uint64_t file_max,
                             int tail_min, int tail_div)
{
    w->file_max = MIN(file_max, TCG_STORE_FILE_MAX);
    w->tail_min = MIN(tail_min, TCG_STORE_TAIL_MAX);
    w->tail_div = tail_div;
}

/*
 * Whether @g's next batch waits for an index of those there are.  Each
 * batch past the newest index is a table more for every lookup to search,
 * while an index costs what there is to write.  So a few batches are
 * enough where that is little, or where they hold a good share of it, as
 * all the indexes together then cost a few times the last; and many are
 * whatever they hold.
 */
static bool index_due(const TCGStoreWriter *w, const TCGStoreGen *g)
{
    int most = MAX(MAX(g->count / w->tail_div, INDEX_TAIL), w->tail_min);
    uint64_t n = 0;

    if (g->more || g->n_tail >= MIN(most, TCG_STORE_TAIL_MAX)) {
        return true;
    }
    for (int i = 0; i < g->n_tail; i++) {
        n += g->tail[i].n;
    }
    return g->n_tail >= w->tail_min
           && (g->idx_n <= INDEX_SMALL || n >= g->idx_n / INDEX_SHARE);
}

/* A file written front to back through the writer's buffer. */
typedef struct Out {
    TCGStoreWriter *w;
    const TCGStoreOps *ops;
    void *fh;
    uint64_t off;
    size_t used;
    bool ok;
} Out;

static void out_flush(Out *o)
{
    if (o->used && o->ok) {
        o->ok = o->ops->write(o->fh, o->w->out, o->used, o->off);
    }
    o->off += o->used;
    o->used = 0;
}

static void out_put(Out *o, const void *data, size_t len)
{
    while (len && o->ok) {
        size_t n = MIN(len, sizeof(o->w->out) - o->used);

        memcpy(o->w->out + o->used, data, n);
        o->used += n;
        data += n;
        len -= n;
        if (o->used == sizeof(o->w->out)) {
            out_flush(o);
        }
    }
}

/* "tmp" anew: the lock's last holder may have ended with one. */
static void *tmp_create(const TCGStoreDir *d)
{
    void *fh = d->ops->create(d->dir, "tmp");

    if (!fh) {
        d->ops->remove(d->dir, "tmp");
        fh = d->ops->create(d->dir, "tmp");
    }
    return fh;
}

static bool tmp_finish(const TCGStoreDir *d, void *fh, bool ok,
                       const char *name)
{
    ok = ok && d->ops->rename(d->dir, fh, "tmp", name);
    d->ops->close(fh);
    if (!ok) {
        d->ops->remove(d->dir, "tmp");
    }
    return ok;
}

static bool gen_kept(const TCGStoreSnap *s, uint64_t gen, uint64_t which)
{
    bool kept = which == gen;

    for (int i = 0; i < s->n; i++) {
        kept |= s->g[i].gen == which;
    }
    return kept;
}

/*
 * Files no longer read: generations not in @s, but for @gen; indexes
 * without their generation, those of @gen past @count, its newest one that
 * can be used, and then all but the two newest of each.  A file that can't
 * be removed now is found again next time.
 */
static void clean(const TCGStoreDir *d, const TCGStoreSnap *s, uint64_t gen,
                  uint32_t count, TCGStoreStats *st)
{
    char name[NAME_LEN];
    int kept = 0;
    Found f;

    if (!find_files(d, &f)) {
        return;
    }
    for (int i = 0; i < f.n_idx; i++) {
        bool keep = false;

        for (int k = 0; k < f.n_gen; k++) {
            keep |= f.gen[k] == f.idx[i].gen;
        }
        keep = keep && gen_kept(s, gen, f.idx[i].gen);
        if (i && f.idx[i - 1].gen != f.idx[i].gen) {
            kept = 0;
        }
        if (keep && kept < 2
            && (f.idx[i].gen != gen || f.idx[i].count <= count)) {
            kept++;
            continue;
        }
        idx_name(name, f.idx[i].gen, f.idx[i].count);
        st->removed += d->ops->remove(d->dir, name);
    }
    for (int k = 0; k < f.n_gen; k++) {
        if (!gen_kept(s, gen, f.gen[k])) {
            dat_name(name, f.gen[k]);
            st->removed += d->ops->remove(d->dir, name);
        }
    }
}

/* The run's next entry in @buf[@at], if there is one: false on a fault. */
static bool run_fill(const TCGStoreOps *ops, Run *r)
{
    if (r->at < r->n || !r->left) {
        return true;
    }
    r->n = MIN(r->left, r->cap);
    r->at = 0;
    if (!map_read(ops, r->map, r->size, r->off, r->buf,
                  r->n * sizeof(r->buf[0]))) {
        return false;
    }
    r->body = hash2(r->body, qemu_xxh3_64(r->buf, r->n * sizeof(r->buf[0])));
    r->off += r->n * sizeof(r->buf[0]);
    r->left -= r->n;
    return true;
}

static void heap_down(TCGStoreWriter *w, int n, int hole)
{
    int v = w->heap[hole], child;

#define HEAD(i) (&w->runs[i].buf[w->runs[i].at])
    while ((child = 2 * hole + 1) < n) {
        if (child + 1 < n
            && idx_less(HEAD(w->heap[child + 1]), HEAD(w->heap[child]))) {
            child++;
        }
        if (!idx_less(HEAD(w->heap[child]), HEAD(v))) {
            break;
        }
        w->heap[hole] = w->heap[child];
        hole = child;
    }
    w->heap[hole] = v;
#undef HEAD
}

typedef enum IndexResult {
    INDEX_OK,
    INDEX_BAD,                  /* the old one */
    INDEX_FAILED,
} IndexResult;

/*
 * A new index of @g: its present one and its tail's tables merged, all
 * sorted, through buffers of fixed size.  An old index whose entries can't
 * be read, or fail their checksum, has to go: then the next one starts from
 * an older one.
 */
static IndexResult index_write(TCGStoreWriter *w, const TCGStoreDir *d,
                               const TCGStoreSnap *s, TCGStoreStats *st)
{
    const TCGStoreOps *ops = d->ops;
    const TCGStoreGen *g = &s->g[0];
    TCGStoreIdxHdr h = {
        .magic = TCG_STORE_IDX_MAGIC, .version = TCG_STORE_VERSION,
        .id = d->id, .gen = g->gen, .uid = g->uid, .end = g->end,
        .last = g->last, .count = g->count,
    }, was = { 0 };
    Run old = {
        .map = g->idx, .size = g->idx_size, .off = sizeof(h),
        .left = g->idx_n, .buf = w->chunk, .cap = CHUNK_N,
    };
    Out o = { .w = w, .ops = ops, .off = sizeof(h), .ok = true };
    int n = 0;
    bool same = true;
    char name[NAME_LEN];

    memcpy(h.fp, d->fp, sizeof(h.fp));
    if (g->idx && !map_read(ops, g->idx, g->idx_size, 0, &was,
                            sizeof(was))) {
        return INDEX_FAILED;
    }
    for (int i = 0; i < g->n_tail; i++) {
        w->runs[i] = (Run) {
            .map = g->map, .size = g->end, .off = g->tail[i].at,
            .left = g->tail[i].n, .buf = w->run[i], .cap = RUN_N,
        };
        if (!run_fill(ops, &w->runs[i])) {
            return INDEX_FAILED;
        }
        w->heap[n++] = i;
    }
    for (int i = n / 2; i-- > 0;) {
        heap_down(w, n, i);
    }
    o.fh = tmp_create(d);
    if (!o.fh) {
        return INDEX_FAILED;
    }
    while (o.ok) {
        Run *r = n ? &w->runs[w->heap[0]] : NULL;

        same = run_fill(ops, &old);
        if (!same || (old.at == old.n && !r)) {
            break;
        }
        if (old.at < old.n
            && (!r || !idx_less(&r->buf[r->at], &old.buf[old.at]))) {
            r = &old;
        }
        out_put(&o, &r->buf[r->at++], sizeof(TCGStoreIdx));
        h.n++;
        if (!o.used) {
            h.body = hash2(h.body, qemu_xxh3_64(w->out, sizeof(w->out)));
        }
        if (r != &old) {
            o.ok = o.ok && run_fill(ops, r);
            if (r->at == r->n) {
                w->heap[0] = w->heap[--n];
            }
            if (n) {
                heap_down(w, n, 0);
            }
        }
    }
    same = same && (!g->idx || old.left || old.at < old.n
                    || old.body == was.body);
    if (o.used) {
        h.body = hash2(h.body, qemu_xxh3_64(w->out, o.used));
        out_flush(&o);
    }
    h.check = qemu_xxh3_64(&h, offsetof(TCGStoreIdxHdr, check));
    o.ok = o.ok && same && ops->write(o.fh, &h, sizeof(h), 0);
    idx_name(name, g->gen, g->count);
    if (o.ok) {
        /* One already there couldn't be used, or @g would start from it. */
        ops->remove(d->dir, name);
    }
    if (!tmp_finish(d, o.fh, o.ok, name)) {
        return same ? INDEX_FAILED : INDEX_BAD;
    }
    st->idx++;
    st->idx_bytes += o.off;
    clean(d, s, g->gen, g->count, st);
    return INDEX_OK;
}

/* The @len bytes at @off of @g are an envelope of @env's artifact, whole. */
static bool gen_has(TCGStoreWriter *w, const TCGStoreOps *ops,
                    const TCGStoreGen *g, uint64_t off, uint32_t len,
                    const TCGStoreEnv *env)
{
    const TCGStoreEnv *e = (void *)w->had;
    uint64_t check;

    if (len > sizeof(w->had) || !map_read(ops, g->map, g->end, off, w->had,
                                          sizeof(*e))
        || !same_key(e, env) || e->full != env->full
        || e->content != env->content || env_room(e, len) != len
        || !map_read(ops, g->map, g->end, off + sizeof(*e), w->had + sizeof(*e),
                     len - sizeof(*e))) {
        return false;
    }
    check = env_check(e, e + 1);
    if (e->method & TCG_STORE_LZ4) {
        check = hash2(check, g->dict_hash);
        return g->has_dict && check == e->check;
    }
    return check == e->check;
}

/*
 * @env is among @s's, whole: one whose bytes were damaged mustn't keep
 * another copy out.
 */
static bool snap_has(TCGStoreWriter *w, const TCGStoreSnap *s, uint64_t kh,
                     const TCGStoreEnv *env)
{
    for (int i = 0; i < s->n && s->g[i].gen >= w->into; i++) {
        const uint8_t *map;
        size_t size;
        uint64_t off, n;

        for (int t = 0; gen_table(&s->g[i], t, &map, &size, &off, &n); t++) {
            TCGStoreIdx e[FIND_MAX];
            int found = table_find(s->ops, map, size, off, n, kh, e,
                                   FIND_MAX);

            for (int k = 0; k < found; k++) {
                if (gen_has(w, s->ops, &s->g[i], idx_off(&e[k]),
                            idx_len(&e[k]), env)) {
                    return true;
                }
            }
        }
    }
    return false;
}

/* The entries of hash @kh that the newest generation has. */
static int gen_variants(const TCGStoreWriter *w, const TCGStoreSnap *s,
                        uint64_t kh)
{
    const uint8_t *map;
    size_t size;
    uint64_t off, n;
    int found = 0;

    for (int t = 0; s->n && s->g[0].gen >= w->into
         && gen_table(&s->g[0], t, &map, &size, &off, &n); t++) {
        TCGStoreIdx e[FIND_MAX];

        found += table_find(s->ops, map, size, off, n, kh, e, FIND_MAX);
    }
    return found;
}

/*
 * The envelopes to write: from @pos of @buf on, those of @d's image that
 * @s lacks, as many as a batch holds and to about @max bytes, in w->tab in
 * the order they are in @buf: each's offset there (in khash, which sorts
 * them), its hash (in at).  Their number, in @bytes their size, and in
 * @end where the next batch's begin.  Negative if @buf is bad.
 */
static int pick(TCGStoreWriter *w, const TCGStoreDir *d,
                const TCGStoreSnap *s, const void *buf, size_t len,
                size_t pos, size_t max, size_t *end, size_t *bytes,
                TCGStoreStats *st)
{
    uint32_t n = 0, kept = 0;

    *bytes = 0;
    while (pos < len && n < TCG_STORE_BATCH_N) {
        const TCGStoreEnv *e = buf + pos;
        size_t room = env_room(e, len - pos);

        if (!room) {
            return -1;
        }
        if (e->id == d->id) {
            uint64_t kh = tcg_store_key_hash(e);

            if (*bytes >= max
                || *bytes + room > TCG_STORE_BATCH_MAX / 2) {
                break;
            }
            if (snap_has(w, s, kh, e)) {
                st->dups++;
            } else {
                w->tab[n++] = (TCGStoreIdx) { kh, pos };
                *bytes += room;
            }
        }
        pos += room;
    }
    *end = pos;
    /*
     * One of each among them: the first, by where it is.  And no more than
     * FIND_MAX of a key in a generation: one that varies so isn't worth its
     * room, and a lookup would no longer see the newest.
     */
    idx_sort(w->tab, n);
    for (uint32_t i = 0, run = 0, had = 0; i < n; i++) {
        const TCGStoreEnv *e = buf + w->tab[i].at;
        bool dup;

        if (!i || w->tab[i].khash != w->tab[i - 1].khash) {
            run = kept;
            had = gen_variants(w, s, w->tab[i].khash);
        }
        dup = had + kept - run >= FIND_MAX;
        for (uint32_t k = run; k < kept && !dup; k++) {
            const TCGStoreEnv *o = buf + w->tab[k].at;

            dup = same_key(o, e) && o->full == e->full
                  && o->content == e->content;
        }
        if (dup) {
            st->dups++;
            *bytes -= ROUND_UP(e->len, 8);
        } else {
            w->tab[kept++] = w->tab[i];
        }
    }
    for (uint32_t i = 0; i < kept; i++) {
        w->tab[i] = (TCGStoreIdx) { w->tab[i].at, w->tab[i].khash };
    }
    idx_sort(w->tab, kept);
    return kept;
}

/*
 * The @n envelopes of w->tab (batch_take) as batch @seq, in the order they were
 * captured, which is about the order they will be wanted in.
 */
static void batch_put(Out *o, uint64_t uid, uint32_t seq, uint64_t prev,
                      int n, size_t bytes)
{
    TCGStoreIdx *t = o->w->tab;
    TCGStoreEnd e = { .b = {
        .magic = TCG_STORE_BATCH_MAGIC, .seq = seq, .uid = uid,
        .start = o->off + o->used, .n = n,
        .len = sizeof(TCGStoreBatch) + bytes + n * sizeof(TCGStoreIdx)
               + sizeof(e),
        .prev = prev,
    } };
    uint64_t off = e.b.start + sizeof(e.b);

    out_put(o, &e.b, sizeof(e.b));
    for (int i = 0; i < n; i++) {
        const TCGStoreEnv *env = (void *)(uintptr_t)t[i].khash;
        size_t room = ROUND_UP(env->len, 8);

        out_put(o, env, room);
        t[i] = (TCGStoreIdx) { t[i].at, idx_at(off, room) };
        off += room;
    }
    idx_sort(t, n);
    out_put(o, t, n * sizeof(t[0]));
    e.b.magic = TCG_STORE_END_MAGIC;
    e.check = end_check(&e);
    for (int i = 0; i < n; i += RUN_N) {
        e.check = end_check_run(e.check, &t[i], MIN(n - i, RUN_N));
    }
    /* All before it handed to the OS first: the trailer makes it whole. */
    out_flush(o);
    out_put(o, &e, sizeof(e));
    out_flush(o);
}

/*
 * What the next batch from @pos of @buf on would hold, coded into w->coded
 * against the newest generation's dictionary.  It takes the longest by far,
 * so it is done before the lock is taken, for which others wait only
 * briefly: batch_take uses what still fits then.
 */
static void batch_code(TCGStoreWriter *w, const TCGStoreDir *d,
                       const void *buf, size_t len, size_t pos)
{
    TCGStoreSnap *s = &w->snap;
    const TCGStoreGen *g = &s->g[0];
    TCGStoreStats st = { 0 };
    size_t end, bytes, at = 0;
    int n = 0;

    w->n_pre = 0;
    if (!w->lz4_depth || (w->hurry && qatomic_read(w->hurry))) {
        return;
    }
    if (tcg_store_snap_open(s, d) && !s->partial && s->n && g->has_dict
        && !g->sealed && g->gen >= w->into) {
        n = pick(w, d, s, buf, len, pos, TCG_STORE_BATCH_MAX, &end, &bytes,
                 &st);
    }
    /* The bytes that readers will have, or none. */
    if (n > 0 && map_read(d->ops, g->map, g->end, 0, w->lz4->win, LZ4_DICT)
        && dict_hash(w->lz4->win) == g->dict_hash) {
        w->pre_uid = g->uid;
        w->pre_hash = g->dict_hash;
        lz4_enc_dict(w->lz4);
        for (int i = 0; i < n && !(w->hurry && qatomic_read(w->hurry)); i++) {
            const TCGStoreEnv *in = buf + w->tab[i].khash;
            TCGStoreEnv *e = (void *)(w->coded + at);
            size_t n_in = in->len - sizeof(*in);
            size_t c = in->full <= CODE_MAX
                       ? lz4_encode(w->lz4, (uint8_t *)(e + 1), in + 1, n_in,
                                    w->lz4_depth) : 0;

            if (c) {
                *e = *in;
                e->method |= TCG_STORE_LZ4;
                e->coded = n_in;
                e->len = sizeof(*e) + c;
                memset((uint8_t *)(e + 1) + c, 0, ROUND_UP(c, 8) - c);
                e->check = hash2(env_check(e, e + 1), g->dict_hash);
                w->pre[w->n_pre].in = w->tab[i].khash;
                w->pre[w->n_pre++].out = at;
                at += ROUND_UP(e->len, 8);
            }
        }
    }
    tcg_store_snap_close(s);
}

/*
 * The @n envelopes of w->tab (pick): each as batch_code left it, if it did
 * and generation @g is the one it did it for (NULL: a new one), or else as
 * it is in @buf.  Their addresses replace the offsets; their size.
 */
static size_t batch_take(TCGStoreWriter *w, const TCGStoreGen *g,
                         const void *buf, int n)
{
    bool same = g && g->has_dict && g->uid == w->pre_uid
                && g->dict_hash == w->pre_hash;
    int k = 0, n_pre = same ? w->n_pre : 0;
    size_t bytes = 0;

    for (int i = 0; i < n; i++) {
        uint64_t in = w->tab[i].khash;
        const TCGStoreEnv *e = buf + in;

        /* Both are in the order of @buf. */
        while (k < n_pre && w->pre[k].in < in) {
            k++;
        }
        if (k < n_pre && w->pre[k].in == in) {
            e = (void *)(w->coded + w->pre[k].out);
        }
        w->tab[i].khash = (uintptr_t)e;
        bytes += ROUND_UP(e->len, 8);
    }
    return bytes;
}

/* A batch's size with @n envelopes of @bytes. */
static size_t batch_len(int n, size_t bytes)
{
    return sizeof(TCGStoreBatch) + bytes + n * sizeof(TCGStoreIdx)
           + sizeof(TCGStoreEnd);
}

/* What stays of @s beside a new generation of @len bytes. */
static void snap_trim(TCGStoreSnap *s, uint64_t len, uint64_t file_max)
{
    uint64_t total = len;
    int n = 0;

    /* By number the smallest goes, one that was torn early as a rule. */
    while (s->n >= TCG_STORE_GENS) {
        int least = 0;

        for (int i = 1; i < s->n; i++) {
            if (s->g[i].size <= s->g[least].size) {
                least = i;
            }
        }
        gen_close(s->ops, &s->g[least]);
        s->n--;
        memmove(&s->g[least], &s->g[least + 1],
                (s->n - least) * sizeof(s->g[0]));
    }
    /* By size the oldest. */
    while (n < s->n && (total += s->g[n].size) <= 2 * file_max) {
        n++;
    }
    while (s->n > n) {
        gen_close(s->ops, &s->g[--s->n]);
    }
}

/* Generation @gen, of one batch; then those that aren't in @s removed. */
static bool gen_new(TCGStoreWriter *w, const TCGStoreDir *d,
                    const TCGStoreSnap *s, uint64_t gen, int n,
                    size_t bytes, TCGStoreStats *st)
{
    uint64_t seed[4] = {
        g_get_real_time(), get_clock(), (uintptr_t)w, w->made++
    };
    TCGStoreDat h = {
        .magic = TCG_STORE_DAT_MAGIC, .version = TCG_STORE_VERSION,
        .id = d->id, .gen = gen, .uid = qemu_xxh3_64(seed, sizeof(seed)),
    };
    Out o = { .w = w, .ops = d->ops, .ok = true };
    char name[NAME_LEN];

    memcpy(h.fp, d->fp, sizeof(h.fp));
    h.check = qemu_xxh3_64(&h, offsetof(TCGStoreDat, check));
    o.fh = tmp_create(d);
    if (!o.fh) {
        return false;
    }
    out_put(&o, &h, sizeof(h));
    batch_put(&o, h.uid, 0, 0, n, bytes);
    dat_name(name, gen);
    if (!tmp_finish(d, o.fh, o.ok, name)) {
        return false;
    }
    st->gens++;
    st->bytes += o.off;
    clean(d, s, gen, 0, st);
    return true;
}

/*
 * The next batch from *@posp of @buf on, which is moved past it, or past
 * what is there already (TCG_STORE_NOTHING).  Under the lock.
 */
static TCGStoreResult publish_batch(TCGStoreWriter *w, const TCGStoreDir *d,
                                    const void *buf, size_t len,
                                    size_t *posp, TCGStoreStats *st)
{
    const TCGStoreOps *ops = d->ops;
    TCGStoreSnap *s = &w->snap;
    TCGStoreResult res = TCG_STORE_NOTHING;
    bool closed = false;
    int rounds = 0;
    size_t pos = *posp;

    while (res == TCG_STORE_NOTHING && pos < len) {
        TCGStoreGen *g = &s->g[0];
        uint64_t dups = st->dups;
        size_t end, bytes, max;
        bool anew;
        int n;

        /*
         * What can't be read now isn't known to be damaged: the files are
         * left alone.
         */
        if (!tcg_store_snap_open(s, d) || s->partial) {
            res = TCG_STORE_FAILED;
            break;
        }
        anew = closed || !s->n || g->sealed || g->gen < w->into;
        /* A generation begins with a small batch, what others are coded by. */
        max = w->lz4_depth && (anew || !g->has_dict)
              ? TCG_STORE_DICT : TCG_STORE_BATCH_MAX;
        n = pick(w, d, s, buf, len, pos, max, &end, &bytes, st);
        if (n < 0) {
            res = TCG_STORE_BAD;
            break;
        }
        if (!n) {
            tcg_store_snap_close(s);
            pos = end;
            continue;
        }
        if (anew || g->size + batch_len(n, bytes) > w->file_max) {
            uint64_t gen = MAX(s->n ? g->gen + 1 : 1, w->into);
            int had;

            if (w->lz4_depth && max > TCG_STORE_DICT) {
                max = TCG_STORE_DICT;
                st->dups = dups;
                n = pick(w, d, s, buf, len, pos, max, &end, &bytes, st);
            }
            /* What is only in a generation that goes isn't there already. */
            do {
                had = s->n;
                if (g->gen < w->into) {
                    break;      /* they go once all is moved */
                }
                snap_trim(s, sizeof(TCGStoreDat) + batch_len(n, bytes),
                          w->file_max);
                if (s->n < had) {
                    st->dups = dups;
                    n = pick(w, d, s, buf, len, pos, max, &end, &bytes, st);
                }
            } while (s->n < had && n);
            if (!n) {
                tcg_store_snap_close(s);
                pos = end;
                continue;
            }
            bytes = batch_take(w, NULL, buf, n);
            if (!gen_new(w, d, s, gen, n, bytes, st)) {
                res = TCG_STORE_FAILED;
                break;
            }
            closed = false;
        } else if (index_due(w, g)) {
            uint64_t gen = g->gen;
            uint32_t count = g->idx_count;
            char name[NAME_LEN];
            IndexResult r;

            /*
             * The index first, so that no more batches than that ever
             * follow the newest.  Without its index, an old generation
             * takes several rounds: each leaves a longer one.
             */
            if (rounds++ == INDEX_ROUNDS) {
                res = TCG_STORE_FAILED;
                break;
            }
            r = index_write(w, d, s, st);
            tcg_store_snap_close(s);
            if (r == INDEX_BAD) {
                /* No longer mapped, which would keep it on some volumes. */
                idx_name(name, gen, count);
                closed = !ops->remove(d->dir, name);
            } else {
                closed = r != INDEX_OK;
            }
            /* If there can be none, a new generation needs none yet. */
            st->dups = dups;
            continue;
        } else {
            Out o = { .w = w, .ops = ops, .off = g->end, .ok = true };
            char name[NAME_LEN];
            uint64_t size;
            bool bad;

            bytes = batch_take(w, g, buf, n);
            dat_name(name, g->gen);
            o.fh = ops->open(d->dir, name, true, &size, &bad);
            if (o.fh && size == g->end) {
                batch_put(&o, g->uid, g->count, g->last, n, bytes);
            } else {
                o.ok = false;
            }
            if (o.fh) {
                ops->close(o.fh);
            }
            if (!o.ok) {
                res = TCG_STORE_FAILED;
                break;
            }
            st->bytes += batch_len(n, bytes);
        }
        st->batches++;
        st->entries += n;
        res = TCG_STORE_OK;
        tcg_store_snap_close(s);
        pos = end;
    }
    tcg_store_snap_close(s);
    *posp = pos;
    return res;
}

TCGStoreResult tcg_store_drop(TCGStoreWriter *w, const TCGStoreDir *d,
                              const TCGStoreSnap *was, uint64_t gen,
                              bool empty, TCGStoreStats *st)
{
    TCGStoreSnap *s = &w->snap;
    void *lock = d->ops->trylock(d->dir);
    bool ok;
    int n = 0;

    if (!lock) {
        return TCG_STORE_BUSY;
    }
    ok = tcg_store_snap_open(s, d) && !s->partial;
    while (n < s->n && s->g[n].gen >= gen) {
        n++;
    }
    ok = ok && (n || empty);
    /* One that has grown meanwhile holds what wasn't moved. */
    for (int i = n; i < s->n && ok; i++) {
        ok = false;
        for (int k = 0; k < was->n && !ok; k++) {
            ok = s->g[i].uid == was->g[k].uid && s->g[i].end == was->g[k].end;
        }
    }
    if (ok) {
        while (s->n > n) {
            gen_close(s->ops, &s->g[--s->n]);
        }
        clean(d, s, n ? s->g[0].gen : 0, n ? s->g[0].idx_count : 0, st);
    }
    tcg_store_snap_close(s);
    d->ops->unlock(lock);
    return ok ? TCG_STORE_OK : TCG_STORE_FAILED;
}

TCGStoreResult tcg_store_publish(TCGStoreWriter *w, const TCGStoreDir *d,
                                 const void *buf, size_t len,
                                 TCGStoreStats *st)
{
    TCGStoreResult res = TCG_STORE_NOTHING;
    size_t pos = 0;

    do {
        TCGStoreResult r;
        void *lock;

        batch_code(w, d, buf, len, pos);
        lock = d->ops->trylock(d->dir);
        if (!lock) {
            return TCG_STORE_BUSY;
        }
        r = publish_batch(w, d, buf, len, &pos, st);
        d->ops->unlock(lock);
        if (r > TCG_STORE_NOTHING) {
            return r;
        }
        if (r == TCG_STORE_OK) {
            res = r;
        }
    } while (pos < len);
    return res;
}
