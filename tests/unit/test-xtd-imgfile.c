/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Files of an image's direct units (windows-user/imgfile.c): random units
 * of a random image made into a file, which is read back at the image's
 * base and at others and compared with the units there; and damaged files.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/xxh3.h"
#include "../../windows-user/imgfile.h"

#define PAGE        4096
#define NOP         0xd503201fu
#define B           0x14000000u
#define HFLAGS      0x40c0b3u

static const uint8_t test_fp[16] = "a fingerprint..";

/* The branch in the word at FROM of the code to its word TO. */
static uint32_t branch(uint32_t from, int32_t to)
{
    return B | ((to - (int32_t)from) & 0x3ffffff);
}

typedef struct Guest {
    const uint8_t *bytes;       /* the image's */
    uint32_t size;
} Guest;

static bool guest_read(void *opaque, uint32_t rva, void *to)
{
    const Guest *g = opaque;

    if (rva + 4 > g->size) {
        return false;
    }
    memcpy(to, g->bytes + rva, 4);
    return true;
}

/*
 * The file at F of SIZE bytes, made from the N units V (views where the
 * image is at BASE), brought in there: whether it passes its checks, all in
 * it then being what the views say.  G, the image's bytes, or NULL for the
 * views' own alone.
 */
static bool file_check(const uint8_t *file, size_t size, uint64_t id,
                       const XtdUnitView *v, uint32_t n, uint64_t base,
                       const Guest *g)
{
    ImgHdr h;
    ImgFile f;
    g_autofree uint8_t *tab = NULL, *cold = NULL;
    g_autofree uint32_t *code = NULL;
    uint32_t linked = 0, exits = 0, recs = 0, recs_in = 0, listed = 0;
    uint64_t d;

    memcpy(&h, file, sizeof(h));
    if (!imgfile_head(&h, size, test_fp, id)) {
        return false;
    }
    tab = g_memdup2(file + h.tab_at, h.tab_size);
    cold = g_malloc0(h.cold_size);
    if (!imgfile_tables(&f, &h, tab, cold)) {
        return false;
    }
    code = g_malloc0(h.code_size);
    d = base - h.base;
    /* Its chunks in any order: here from the last to the first. */
    for (uint32_t k = f.nchunk; k-- > 0;) {
        uint32_t at, len = imgfile_cold(&f, k, &at);

        memcpy(cold + at, file + h.cold_at + at, len);
        len = imgfile_code(&f, k, &at);
        g_assert_cmpuint(at, ==, 4 * k * IMGFILE_CHUNK);
        memcpy(code + at / 4, file + h.code_at + at, len);
        if (!imgfile_chunk(&f, k, code)) {
            return false;
        }
        imgfile_move(&f, k, code, d);
        recs_in += f.chunk[k].nrec;
    }
    g_assert_cmpuint(f.nunit, ==, n);
    g_assert_cmpuint(f.h.left, ==, 7);
    for (uint32_t k = 0; g && k < f.npage; k++) {
        uint8_t page[PAGE];

        memcpy(page, g->bytes + f.page[k].rva, PAGE);
        g_assert_true(imgfile_page(&f, k, page, d, guest_read, (void *)g));
    }
    for (uint32_t i = 0; i < n; i++) {
        const XtdUnitView *w = &v[i];
        const ImgUnit *u = &f.unit[i];
        const uint32_t *c = code + u->word;
        g_autofree uint32_t *want = g_memdup2(w->code, 4 * w->words);
        const ImgEnt *e;
        uint32_t lo, hi, stub, k, count;
        uint32_t s = 0;

        g_assert_cmpuint(u->rva, ==, w->pc - base);
        g_assert_cmpuint(u->words, ==, w->words);
        imgfile_span(&f, i, &lo, &hi);
        g_assert_cmpuint(lo, ==, w->lo - base);
        g_assert_cmpuint(hi, ==, w->hi - base);
        g_assert_cmpint(imgfile_unit(&f, u->word), ==, i);
        g_assert_cmpint(imgfile_unit(&f, u->word + u->words - 1), ==, i);
        for (int j = 0; j < w->ndisp; j++) {
            want[w->disp_at[j]] = branch(u->word + w->disp_at[j],
                                         -IMGFILE_LEAD / 4);
        }
        for (int j = 0; j < w->nflt; j++) {
            want[w->flt_at[j]] = branch(u->word + w->flt_at[j],
                                        (IMGFILE_OUT - IMGFILE_LEAD) / 4);
        }
        for (int j = 0; j < w->nlink; j++) {
            uint64_t to = w->link_rip[j] - base;
            uint32_t site = u->word + w->link_word[j];

            e = imgfile_ent(&f, to);
            if (e) {
                want[w->link_word[j]] = branch(site, e->word);
                linked++;
            } else {
                const ImgExit *x = imgfile_exits(&f, to, &count);
                bool found = false;

                for (k = 0; k < count; k++) {
                    g_assert_cmpuint(x[k].rva, ==, to);
                    found |= x[k].site == site;
                }
                g_assert_true(found == (to < h.image_size));
                exits += found;
            }
        }
        g_assert_true(!memcmp(want, c, 4 * w->words));
        e = imgfile_ent(&f, u->rva);
        g_assert_true(e && e->word == u->word);
        for (int j = 0; j < w->nland + w->njoin; j++) {
            uint64_t rip = j < w->nland ? w->land_rip[j]
                                        : w->join_rip[j - w->nland];

            e = imgfile_ent(&f, rip - base);
            g_assert_true(e || rip < w->lo || rip >= w->hi);
        }
        for (int j = 0; j < w->nrec; j++) {
            const ImgRec *r = imgfile_rec(&f, u->word + w->rec_at[j], &stub);
            uint32_t at = 0;

            if (s < w->nstub && w->stub_rec[s] == j) {
                at = u->word + w->stub_word[s++];
            }
            g_assert_nonnull(r);
            g_assert_cmpuint(r->word_live & 0xff, ==, w->rec_live[j]);
            g_assert_cmpuint(r->rva, ==, w->insn[w->rec_insn[j]] - base);
            g_assert_cmpuint(stub, ==, at);
            recs++;
        }
        g_assert_cmpuint(u->ninsn, ==, w->insns);
        for (int j = 0; j < w->insns; j++) {
            g_assert_true(imgfile_holds(&f, i, w->insn[j] - base));
            g_assert_true(w->insn_len[j] == 1 ||
                          !imgfile_holds(&f, i, w->insn[j] - base + 1));
        }
        k = 0;
        while ((e = imgfile_next(&f, i, &k))) {
            g_assert_cmpint(imgfile_unit(&f, e->word), ==, i);
            listed++;
        }
        g_assert_null(imgfile_next(&f, i, &k));
    }
    g_assert_cmpuint(listed, ==, f.nent);
    g_assert_cmpuint(recs, ==, recs_in);
    g_assert_cmpuint(exits, ==, f.nexit);
    g_assert_cmpuint(linked, ==, f.nlink);
    linked = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t count;
        const ImgLink *l = imgfile_links(&f, f.unit[i].word, f.unit[i].words,
                                         &count);

        for (uint32_t k = 0; k < count; k++) {
            uint32_t word = f.ent[l[k].ent].word;

            g_assert_cmpint(imgfile_unit(&f, word), ==, i);
            g_assert_cmpuint(code[l[k].site], ==, branch(l[k].site, word));
        }
        linked += count;
    }
    g_assert_cmpuint(linked, ==, f.nlink);
    /* The chunks' lists: every link and exit once, in its site's. */
    for (uint32_t k = 0; k < f.nchunk; k++) {
        const ImgChunk *c = &f.chunk[k];

        for (uint32_t u = c->unit; u < c[1].unit; u++) {
            g_assert_cmpuint(f.unit[u].word / IMGFILE_CHUNK, ==, k);
        }
        for (uint32_t i = c->site; i < c[1].site; i++) {
            uint32_t site = f.link[f.site[i]].site;

            g_assert_cmpuint(site / IMGFILE_CHUNK, ==, k);
            g_assert_true(!i || site > f.link[f.site[i - 1]].site);
        }
        for (uint32_t i = c->out; i < c[1].out; i++) {
            uint32_t site = f.exit[f.out[i]].site;

            g_assert_cmpuint(site / IMGFILE_CHUNK, ==, k);
            g_assert_true(!i || site > f.exit[f.out[i - 1]].site);
        }
    }
    return true;
}

static int rnd(int lo, int hi)
{
    return g_test_rand_int_range(lo, hi + 1);
}

/* The image: instructions one after another, and fields in some. */
typedef struct Image {
    uint32_t size, ninsn, nfield;
    uint32_t *insn;             /* their RVAs; a last one, their end */
    uint32_t *field;            /* the RVAs of moving fields */
    uint8_t *bytes;             /* where the fields are as at base 0 */
    bool c32;
} Image;

static void image_make(Image *g, bool c32, bool big)
{
    g->size = rnd(2, big ? 60 : 12) * PAGE;
    g->c32 = c32;
    g->ninsn = g->nfield = 0;
    g->insn = g_new(uint32_t, g->size + 1);
    g->field = g_new(uint32_t, g->size);
    g->bytes = g_malloc(g->size);
    for (uint32_t i = 0; i < g->size; i++) {
        g->bytes[i] = rnd(0, 255);
    }
    for (uint32_t at = 0; at + 15 < g->size;) {
        int len = rnd(1, 15);

        g->insn[g->ninsn++] = at;
        for (int i = 1; c32 && i + 4 <= len && rnd(0, 2); i += 4) {
            g->field[g->nfield++] = at + i;
            stl_le_p(g->bytes + at + i, rnd(0, g->size - 1));
        }
        at += len;
        g->insn[g->ninsn] = at;
    }
}

/* Its bytes at BASE. */
static uint8_t *image_at(const Image *g, uint64_t base)
{
    uint8_t *b = g_memdup2(g->bytes, g->size);

    for (uint32_t i = 0; i < g->nfield; i++) {
        stl_le_p(b + g->field[i], ldl_le_p(b + g->field[i]) + (uint32_t)base);
    }
    return b;
}

static void image_free(Image *g)
{
    g_free(g->insn);
    g_free(g->field);
    g_free(g->bytes);
}

/* What a unit is anywhere: its view's lists, RIPs as RVAs. */
typedef struct Unit {
    uint32_t first, insns, words, pool, nfield;
    uint32_t code[400];
    int32_t disp[8], flt[8], link[8], rec[8], recinsn[8], land[4], join[4];
    int32_t stub_rec[8], stub[8], mov[8], half[8], half_of[8];
    uint32_t link_to[8], land_to[4], join_to[4], mov_to[8];
    int ndisp, nflt, nlink, nrec, nland, njoin, nstub, nmov, nhalf;
    uint8_t live[8];
} Unit;

static uint32_t any_insn(const Image *g)
{
    return g->insn[rnd(0, g->ninsn - 1)];
}

static void unit_make(Unit *u, const Image *g, uint32_t first)
{
    int w = 0;

    memset(u, 0, sizeof(*u));
    u->first = first;
    u->insns = rnd(1, 40);
    while (first + u->insns > g->ninsn ||
           g->insn[first + u->insns] >
           ROUND_DOWN(g->insn[first], PAGE) + 2 * PAGE) {
        u->insns--;
    }
    for (int i = 0; i < 400; i++) {
        u->code[i] = g_test_rand_int();
    }
#define LIST(count, max, ...)                                               \
    for (int n = rnd(0, max); u->count < n; u->count++) {                   \
        w += rnd(1, 6);                                                     \
        __VA_ARGS__;                                                        \
    }
    LIST(ndisp, 8, u->disp[u->ndisp] = w)
    LIST(nflt, 8, u->flt[u->nflt] = w)
    LIST(nlink, 8, u->link[u->nlink] = w; u->code[w] = NOP;
         u->link_to[u->nlink] = rnd(0, 9) ? any_insn(g) : 0x7fffffff)
    LIST(nrec, 8, u->rec[u->nrec] = w; u->live[u->nrec] = rnd(0, 255);
         u->recinsn[u->nrec] = rnd(0, u->insns - 1))
    for (int k = 0; k < u->nrec; k++) {
        if (rnd(0, 3) == 0) {
            u->stub_rec[u->nstub] = k;
            u->stub[u->nstub++] = w += rnd(1, 4);
        }
    }
    LIST(nland, 4, u->land[u->nland] = w;
         u->land_to[u->nland] = g->insn[first + rnd(0, u->insns)])
    LIST(njoin, 4, u->join[u->njoin] = w;
         u->join_to[u->njoin] = g->insn[first + rnd(0, u->insns - 1)])
    if (g->c32) {
        LIST(nhalf, 8, u->half[u->nhalf] = w;
             u->half_of[u->nhalf] = rnd(0, 100))
    }
#undef LIST
    u->pool = w = ROUND_UP(w + 2, 2);
    for (int n = rnd(0, 8); u->nmov < n; u->nmov++) {
        u->mov[u->nmov] = w += 2 * rnd(0, 2);
        u->mov_to[u->nmov] = any_insn(g);
        w += 2;
    }
    u->words = w + rnd(0, 5);
    g_assert_cmpuint(u->words, <=, 400);
}

typedef struct Room {
    XtdUnitView v;
    uint32_t code[400];
    uint64_t insn[64], link[8], land[4], join[4];
    uint8_t len[64], bytes[1024];
    int32_t field[1024];
} Room;

/* U where G is at BASE, its bytes being AT. */
static void unit_view(Room *r, const Unit *u, const Image *g, uint64_t base,
                      const uint8_t *at)
{
    XtdUnitView *v = &r->v;

    memset(v, 0, sizeof(*v));
    memcpy(r->code, u->code, sizeof(r->code));
    v->pc = v->lo = base + g->insn[u->first];
    v->hi = base + g->insn[u->first + u->insns];
    v->hflags = HFLAGS;
    v->c32 = g->c32;
    v->moves = true;
    v->words = u->words;
    v->insns = u->insns;
    for (uint32_t k = 0, f = 0; k < u->insns; k++) {
        uint32_t rva = g->insn[u->first + k];
        uint32_t len = g->insn[u->first + k + 1] - rva;

        while (f < g->nfield && g->field[f] < rva) {
            f++;
        }
        while (f < g->nfield && g->field[f] < rva + len) {
            r->field[v->nfield++] = v->nbytes + g->field[f++] - rva;
        }
        r->insn[k] = base + rva;
        r->len[k] = len;
        memcpy(r->bytes + v->nbytes, at + rva, len);
        v->nbytes += len;
    }
    for (int k = 0; k < u->nlink; k++) {
        r->link[k] = base + u->link_to[k];
    }
    for (int k = 0; k < u->nland; k++) {
        r->land[k] = base + u->land_to[k];
    }
    for (int k = 0; k < u->njoin; k++) {
        r->join[k] = base + u->join_to[k];
    }
    for (int k = 0; k < u->nmov; k++) {
        r->code[u->mov[k]] = r->code[u->mov[k] + 1] = 0;
        unitrec_lit_add(r->code + u->mov[k], base + u->mov_to[k]);
    }
    if (v->nfield) {
        v->nhalf = u->nhalf;
    }
    for (int k = 0; k < v->nhalf; k++) {
        uint32_t x = ldl_le_p(r->bytes +
                              r->field[u->half_of[k] % v->nfield]);

        r->code[u->half[k]] = 0xf2a00000 | (x >> 16) << 5 | k;
    }
    v->code = r->code;
    v->insn = r->insn;
    v->insn_len = r->len;
    v->bytes = r->bytes;
    v->field_at = r->field;
    v->half_at = u->half;
    v->mov_at = u->mov;
    v->pool_at = u->pool;
    v->nmov = u->nmov;
    v->disp_at = u->disp;
    v->ndisp = u->ndisp;
    v->flt_at = u->flt;
    v->nflt = u->nflt;
    v->link_word = u->link;
    v->link_rip = r->link;
    v->nlink = u->nlink;
    v->rec_at = u->rec;
    v->rec_insn = u->recinsn;
    v->rec_live = u->live;
    v->nrec = u->nrec;
    v->stub_rec = u->stub_rec;
    v->stub_word = u->stub;
    v->nstub = u->nstub;
    v->land_rip = r->land;
    v->land_word = u->land;
    v->nland = u->nland;
    v->join_rip = r->join;
    v->join_word = u->join;
    v->njoin = u->njoin;
}

static bool go_on(void)
{
    return false;
}

static bool stop(void)
{
    return true;
}

static uint64_t any_base(bool c32)
{
    return c32 ? (uint64_t)rnd(1, 0xff00) << 16
               : ((uint64_t)rnd(1, 0x7fff) << 32) + ((uint64_t)rnd(0, 9) << 16);
}

static void test_units(gconstpointer c32)
{
    for (int round = 0; round < 60; round++) {
        Image g;
        uint32_t n = 0, cap;
        g_autofree Unit *u = NULL;
        g_autofree Room *r = NULL;
        g_autofree XtdUnitView *v = NULL;
        g_autofree uint8_t *file = NULL;
        uint64_t id = g_test_rand_int(), base = any_base(c32);
        size_t size = 0;
        ImgMaker *m;
        ImgHdr h;

        image_make(&g, c32, round % 10 == 0);
        cap = rnd(1, MIN(g.ninsn, round % 10 ? 300 : 2000));
        u = g_new(Unit, cap);
        r = g_new(Room, cap);
        v = g_new(XtdUnitView, cap);
        for (uint32_t k = rnd(0, 3); k < g.ninsn && n < cap;
             k += rnd(1, 2 * g.ninsn / cap)) {
            unit_make(&u[n++], &g, k);
        }
        for (int place = 0; place < 4; place++) {
            uint64_t at = place ? any_base(c32) : base;
            g_autofree uint8_t *bytes = image_at(&g, at);
            Guest guest = { bytes, g.size };

            for (uint32_t k = 0; k < n; k++) {
                unit_view(&r[k], &u[k], &g, at, bytes);
                v[k] = r[k].v;
            }
            if (!place) {
                m = imgfile_maker(test_fp, id, base, g.size, HFLAGS);
                for (uint32_t k = 0; k < n; k++) {
                    g_assert_true(imgfile_add(m, &v[k]));
                    /* Not again, nor one before it. */
                    g_assert_false(imgfile_add(m, &v[rnd(0, k)]));
                }
                g_assert_cmpuint(imgfile_added(m), ==, n);
                file = imgfile_done(m, 7, &size, go_on);
                g_assert_nonnull(file);
            }
            g_assert_true(file_check(file, size, id, v, n, at, &guest));
        }
        /* A page whose bytes changed, where a unit was made from them. */
        for (int i = 0; i < 40; i++) {
            g_autofree uint8_t *bytes = image_at(&g, base);
            uint32_t at = rnd(0, g.size - 1);
            bool in = false;
            ImgFile f;

            for (uint32_t k = 0; k < n; k++) {
                in |= at >= v[k].lo - v[0].lo + g.insn[u[0].first] &&
                      at < v[k].hi - v[0].lo + g.insn[u[0].first];
            }
            bytes[at] ^= 1 << rnd(0, 7);
            memcpy(&h, file, sizeof(h));
            g_assert_true(imgfile_tables(&f, &h, file + h.tab_at, NULL));
            for (uint32_t k = 0; k < f.npage; k++) {
                uint8_t page[PAGE];

                memcpy(page, bytes + f.page[k].rva, PAGE);
                g_assert_true(imgfile_page(&f, k, page, 0, NULL, NULL) ==
                              !(in && f.page[k].rva == ROUND_DOWN(at, PAGE)));
            }
        }
        /* Damage, and another image's or build's: refused. */
        for (int i = 0; i < 60; i++) {
            uint32_t at = rnd(0, size - 1), end;
            uint8_t was = file[at];
            size_t cut = rnd(0, 3) ? size : rnd(0, size - 1);

            file[at] ^= 1 << rnd(0, 7);
            memcpy(&h, file, sizeof(h));
            end = h.code_at + h.code_size;
            if (at < sizeof(h) || cut < size ||
                (at >= h.tab_at && at < end)) {
                g_assert_false(cut >= sizeof(h) &&
                               file_check(file, cut, id, v, n, base, NULL));
            }
            file[at] = was;
        }
        g_assert_false(file_check(file, size, id + 1, v, n, base, NULL));
        image_free(&g);
    }
}

/* What doesn't belong in a file, and one that isn't finished. */
static void test_left_out(void)
{
    Image g;
    Unit u;
    Room r;
    ImgMaker *m;
    size_t size;
    g_autofree uint8_t *bytes = NULL;

    image_make(&g, true, false);
    bytes = image_at(&g, 0x400000);
    unit_make(&u, &g, 2);
    unit_view(&r, &u, &g, 0x400000, bytes);
    m = imgfile_maker(test_fp, 1, 0x400000, g.size, HFLAGS);
#define LEFT_OUT(set, unset) do {                       \
        set;                                            \
        g_assert_false(imgfile_add(m, &r.v));           \
        unset;                                          \
    } while (0)
    LEFT_OUT(r.v.hflags ^= 1, r.v.hflags ^= 1);
    LEFT_OUT(r.v.x87 = 1, r.v.x87 = 0);
    LEFT_OUT(r.v.nhost = 1, r.v.nhost = 0);
    LEFT_OUT(r.v.moves = false, r.v.moves = true);
#undef LEFT_OUT
    g_assert_null(imgfile_done(m, 7, &size, go_on));
    m = imgfile_maker(test_fp, 1, 0x400000, g.size, HFLAGS);
    g_assert_true(imgfile_add(m, &r.v));
    /* The same bytes, but for one, for the next unit. */
    unit_make(&u, &g, 3);
    unit_view(&r, &u, &g, 0x400000, bytes);
    if (r.v.insn[0] < 0x400000 + g.insn[4]) {
        XtdUnitView before = r.v;
        ImgMaker *k = imgfile_maker(test_fp, 1, 0x400000, g.size, HFLAGS);

        g_assert_true(imgfile_add(k, &before));
        r.bytes[0] ^= 1;
        r.v.pc++;       /* a unit after it, with its bytes */
        if (r.v.pc < r.v.hi) {
            g_assert_false(imgfile_add(k, &r.v));
        }
        imgfile_drop(k);
    }
    g_assert_null(imgfile_done(m, 7, &size, stop));
    image_free(&g);
}

/* A 32-bit unit of one instruction of LEN bytes, FIELD (or -1) in it. */
static XtdUnitView one_insn(uint64_t *pc, uint8_t *len, int32_t *field,
                            const uint8_t *bytes, uint32_t *code)
{
    static const int32_t lit = 2;

    return (XtdUnitView) {
        .pc = *pc, .lo = *pc, .hi = *pc + *len, .hflags = HFLAGS, .c32 = true,
        .moves = true, .code = code, .words = 4, .insn = pc, .insn_len = len,
        .insns = 1, .bytes = bytes, .nbytes = *len, .field_at = field,
        .nfield = *field >= 0, .mov_at = &lit, .nmov = 1, .pool_at = 2,
    };
}

/*
 * A unit from the middle of another's field, whose bytes say one thing here
 * and another where the image moves, and one with an address elsewhere.
 */
static void test_moving(void)
{
    static const uint8_t bytes[5] = { 0xb8, 0x90, 0x90, 0x41, 0x00 };
    const uint64_t base = 0x400000;

    for (int k = 0; k < 4; k++) {
        ImgMaker *m = imgfile_maker(test_fp, 1, base, 4 * PAGE, HFLAGS);
        uint64_t pc = base + 0x10, inner = pc + 2;
        uint8_t len = 5, two = 1;
        int32_t field = k == 0 ? 1 : -1, none = -1;
        uint32_t code[4] = { 0 };
        XtdUnitView v = one_insn(&pc, &len, &field, bytes, code);

        stq_le_p(code + 2, base + (k == 2 ? 4 * PAGE : k == 3 ? -1 : 0));
        g_assert_true(imgfile_add(m, &v) == (k < 2));
        stq_le_p(code + 2, base + 4 * PAGE - 1);
        v = one_insn(&inner, &two, &none, bytes + 2, code);
        g_assert_true(imgfile_add(m, &v) == (k > 0));
        imgfile_drop(m);
    }
}

/*
 * Tables whose sum is right but that say anything: refused, or every answer
 * within the file.
 */
static void test_anything(void)
{
    for (int round = 0; round < 400; round++) {
        Image g;
        Unit u[8];
        Room r;
        ImgMaker *m;
        ImgHdr h;
        ImgFile f;
        size_t size;
        g_autofree uint8_t *file = NULL, *bytes = NULL;
        g_autofree uint32_t *code = NULL;
        uint32_t words;
        int n = 0;

        image_make(&g, true, false);
        bytes = image_at(&g, 0x400000);
        m = imgfile_maker(test_fp, 1, 0x400000, g.size, HFLAGS);
        for (uint32_t k = 0; k < g.ninsn && n < 8; k += rnd(1, 9), n++) {
            unit_make(&u[n], &g, k);
            unit_view(&r, &u[n], &g, 0x400000, bytes);
            imgfile_add(m, &r.v);
        }
        file = imgfile_done(m, 7, &size, go_on);
        memcpy(&h, file, sizeof(h));
        for (int i = rnd(1, 6); i; i--) {
            /* The tables', or the chunks' own right after them. */
            stl_le_p(file + h.tab_at + 4 * rnd(0, (h.tab_size + h.cold_size) /
                                                  4 - 1),
                     rnd(0, 1) ? g_test_rand_int() : rnd(0, 5000));
        }
        h.tab_sum = qemu_xxh3_64(file + h.tab_at, h.tab_size);
        words = h.code_size / 4;
        if (!imgfile_tables(&f, &h, file + h.tab_at, file + h.cold_at)) {
            image_free(&g);
            continue;
        }
        code = g_memdup2(file + h.code_at, h.code_size);
        for (uint32_t k = 0; k < f.nchunk; k++) {
            imgfile_move(&f, k, code, 0x120000);
        }
        for (uint32_t k = 0; k < f.npage; k++) {
            uint8_t page[PAGE] = { 0 };
            Guest guest = { bytes, g.size };

            imgfile_page(&f, k, page, 0x120000, guest_read, &guest);
        }
        for (uint32_t k = 0; k < f.nunit; k++) {
            uint32_t at = 0, count;
            const ImgLink *l = imgfile_links(&f, f.unit[k].word,
                                             f.unit[k].words, &count);
            const ImgEnt *e;

            g_assert_true(!count || (l >= f.link &&
                                     l + count <= f.link + f.nlink));
            while ((e = imgfile_next(&f, k, &at))) {
                g_assert_true(e >= f.ent && e < f.ent + f.nent);
            }
            imgfile_holds(&f, k, rnd(0, g.size));
        }
        for (int i = 0; i < 200; i++) {
            uint32_t stub, count, w = rnd(0, words - 1);
            int k = imgfile_unit(&f, w);

            g_assert_true(k < (int)f.nunit);
            if (imgfile_rec(&f, w, &stub)) {
                g_assert_cmpuint(stub, <, words);
            }
            imgfile_exits(&f, rnd(0, g.size), &count);
            g_assert_cmpuint(count, <=, f.nexit);
            imgfile_ent(&f, rnd(0, g.size));
        }
        image_free(&g);
    }
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_data_func("/xtd/imgfile/units64", (void *)0, test_units);
    g_test_add_data_func("/xtd/imgfile/units32", (void *)1, test_units);
    g_test_add_func("/xtd/imgfile/left-out", test_left_out);
    g_test_add_func("/xtd/imgfile/moving", test_moving);
    g_test_add_func("/xtd/imgfile/anything", test_anything);
    return g_test_run();
}
