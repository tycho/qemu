/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * An image's direct units as one file: see imgfile.h.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/xxh3.h"
#include "imgfile.h"

#define IMGFILE_MAGIC   0x49445458      /* "XTDI" */
#define IMGFILE_VERSION 2
#define PAGE            4096u
#define ALIGN           64              /* a table's, and the code's */

static const uint8_t part_size[IMGFILE_PARTS] = {
    [IMGFILE_PAGES] = sizeof(ImgPage),
    [IMGFILE_UNITS] = sizeof(ImgUnit),
    [IMGFILE_ENTS] = sizeof(ImgEnt),
    [IMGFILE_RUNS] = sizeof(ImgRun),
    [IMGFILE_LINKS] = sizeof(ImgLink),
    [IMGFILE_EXITS] = sizeof(ImgExit),
    [IMGFILE_SITES] = sizeof(uint32_t),
    [IMGFILE_OUTS] = sizeof(uint32_t),
    [IMGFILE_FIELDS] = sizeof(uint32_t),
    [IMGFILE_CHUNKS] = sizeof(ImgChunk),
};

/* A chunk's own tables. */
static const ImgRec *chunk_recs(const ImgFile *f, const ImgChunk *c)
{
    return (const void *)(f->cold + c->at);
}

static const ImgStub *chunk_stubs(const ImgFile *f, const ImgChunk *c)
{
    return (const void *)(chunk_recs(f, c) + c->nrec);
}

static const uint32_t *chunk_fixes(const ImgFile *f, const ImgChunk *c)
{
    return (const void *)(chunk_stubs(f, c) + c->nstub);
}

static const uint16_t *chunk_insns(const ImgFile *f, const ImgChunk *c)
{
    return (const void *)(chunk_fixes(f, c) + c->nfix);
}

static uint64_t chunk_size(const ImgChunk *c)
{
    return (uint64_t)c->nrec * sizeof(ImgRec) +
           (uint64_t)c->nstub * sizeof(ImgStub) +
           (uint64_t)c->nfix * sizeof(uint32_t) +
           (uint64_t)c->ninsn * sizeof(uint16_t);
}

static uint64_t head_check(const ImgHdr *h)
{
    return qemu_xxh3_64(h, offsetof(ImgHdr, check));
}

bool imgfile_head(const ImgHdr *h, uint64_t size, const uint8_t fp[16],
                  uint64_t id)
{
    if (size < sizeof(*h) || h->magic != IMGFILE_MAGIC ||
        h->version != IMGFILE_VERSION || h->check != head_check(h) ||
        memcmp(h->fp, fp, sizeof(h->fp)) || h->id != id ||
        !h->image_size || h->image_size > IMGFILE_IMAGE_MAX ||
        h->tab_at < sizeof(*h) || h->tab_at % 8 || h->tab_at > size ||
        h->tab_size > size - h->tab_at || h->cold_at > size ||
        h->cold_size > size - h->cold_at || h->code_at > size ||
        h->code_size > size - h->code_at || !h->code_size ||
        h->code_size > IMGFILE_CODE_MAX || h->code_size % 16) {
        return false;
    }
    for (int i = 0; i < IMGFILE_PARTS; i++) {
        if (h->part[i].at % 8 || h->part[i].at > h->tab_size ||
            h->part[i].n > (h->tab_size - h->part[i].at) / part_size[i]) {
            return false;
        }
    }
    return true;
}

/*
 * What is checked here is what is used without another look: the pages, the
 * units and the entries.  The rest is where it is used.
 */
bool imgfile_tables(ImgFile *f, const ImgHdr *h, const void *tab,
                    const void *cold)
{
    const uint32_t words = h->code_size / 4;
    const uint8_t *t = tab;
    uint64_t end = 0;

    if (qemu_xxh3_64(tab, h->tab_size) != h->tab_sum) {
        return false;
    }
    f->h = *h;
    f->cold = cold;
#define PART(list, count, which)                                            \
    do {                                                                    \
        f->list = (const void *)(t + h->part[which].at);                    \
        f->count = h->part[which].n;                                        \
    } while (0)
    PART(page, npage, IMGFILE_PAGES);
    PART(unit, nunit, IMGFILE_UNITS);
    PART(ent, nent, IMGFILE_ENTS);
    PART(link, nlink, IMGFILE_LINKS);
    PART(exit, nexit, IMGFILE_EXITS);
    PART(field, nfield, IMGFILE_FIELDS);
    PART(chunk, nchunk, IMGFILE_CHUNKS);
#undef PART
    f->run = (const void *)(t + h->part[IMGFILE_RUNS].at);
    f->site = (const void *)(t + h->part[IMGFILE_SITES].at);
    f->out = (const void *)(t + h->part[IMGFILE_OUTS].at);
    if (!f->npage || !f->nunit ||
        f->nchunk != DIV_ROUND_UP(words, IMGFILE_CHUNK) + 1 ||
        h->part[IMGFILE_SITES].n != f->nlink ||
        h->part[IMGFILE_OUTS].n != f->nexit) {
        return false;
    }
    f->nchunk--;
    for (uint32_t k = 0; k <= f->nchunk; k++) {
        const ImgChunk *c = &f->chunk[k];

        if (k == f->nchunk ? c->unit != f->nunit || c->site != f->nlink ||
                             c->out != f->nexit || c->at != h->cold_size
                           : c->unit >= f->nunit || c->unit >= c[1].unit ||
                             c->site > c[1].site || c->out > c[1].out ||
                             c->at % 8 || c->at > c[1].at ||
                             chunk_size(c) > c[1].at - c->at ||
                             f->unit[c->unit].word != k * IMGFILE_CHUNK) {
            return false;
        }
    }
    if (f->chunk->unit || f->chunk->site || f->chunk->out) {
        return false;
    }
    for (uint32_t k = 0; k < f->npage; k++) {
        const ImgPage *p = &f->page[k];
        uint32_t runs = h->part[IMGFILE_RUNS].n;

        if (p->rva % PAGE || p->rva >= h->image_size ||
            (k && p->rva <= p[-1].rva) || p->run > runs ||
            p->nrun > runs - p->run) {
            return false;
        }
    }
    for (uint32_t k = 0; k < f->nunit; k++) {
        const ImgUnit *u = &f->unit[k];
        uint32_t insns, chunk = u->word >> IMGFILE_CHUNK_BITS;

        if (chunk < f->nchunk && k == f->chunk[chunk].unit &&
            u->word >= end) {
            /* The chunk before may end short of it. */
            end = u->word;
        }
        insns = chunk < f->nchunk ? f->chunk[chunk].ninsn : 0;
        if (u->word != end || !u->words || u->words > words - end ||
            (k && u->rva <= u[-1].rva) || u->rva >= h->image_size ||
            u->lo >= u->hi || u->lo > u->rva % PAGE ||
            u->hi <= u->rva % PAGE || u->hi > 2 * PAGE ||
            (u->rva & ~(PAGE - 1)) + (uint64_t)u->hi > h->image_size ||
            u->insn > insns || u->ninsn > insns - u->insn ||
            (u->word + u->words - 1) >> IMGFILE_CHUNK_BITS != chunk) {
            return false;
        }
        end = MIN(ROUND_UP(end + u->words, 4), words);
    }
    for (uint32_t k = 0; k < f->nent; k++) {
        if (f->ent[k].word >= words || (k && f->ent[k].rva <=
                                        f->ent[k - 1].rva)) {
            return false;
        }
    }
    for (uint32_t k = 0; k < f->nlink; k++) {
        if (f->link[k].site >= words || f->link[k].ent >= f->nent ||
            (k && f->ent[f->link[k].ent].word <
                  f->ent[f->link[k - 1].ent].word)) {
            return false;
        }
    }
    for (uint32_t k = 0; k < f->nexit; k++) {
        if (f->exit[k].site >= words) {
            return false;
        }
    }
    for (uint32_t k = 0; k < f->nlink; k++) {
        if (f->site[k] >= f->nlink) {
            return false;
        }
    }
    for (uint32_t k = 0; k < f->nexit; k++) {
        if (f->out[k] >= f->nexit) {
            return false;
        }
    }
    return true;
}

bool imgfile_chunk(const ImgFile *f, uint32_t k, const uint32_t *code)
{
    const ImgChunk *c = &f->chunk[k];
    uint32_t at, size = imgfile_cold(f, k, &at);

    if (qemu_xxh3_64(f->cold + at, size) != c->cold_sum) {
        return false;
    }
    size = imgfile_code(f, k, &at);
    return qemu_xxh3_64(code + at / 4, size) == c->code_sum;
}

void imgfile_move(const ImgFile *f, uint32_t k, uint32_t *code, uint64_t d)
{
    const ImgChunk *c = &f->chunk[k];
    const uint32_t *fix = chunk_fixes(f, c);
    uint32_t at, words = imgfile_code(f, k, &at) / 4;

    code += at / 4;
    for (uint32_t i = 0; d && i < c->nfix; i++) {
        uint32_t w = (fix[i] >> 1) - at / 4;

        if (w >= words || w + 1 >= words) {
            continue;
        }
        if (fix[i] & 1) {
            /* A MOVZ's or MOVK's: a field's upper half, D's lower one 0. */
            uint32_t imm = (code[w] >> 5) + (uint32_t)(d >> 16);

            code[w] = (code[w] & ~(0xffffu << 5)) | (imm & 0xffff) << 5;
        } else {
            unitrec_lit_add(code + w, d);
        }
    }
}

/* The first of the N at LIST, SIZE bytes apart, whose first is >= KEY. */
static uint32_t lower(const void *list, uint32_t n, size_t size, uint32_t key)
{
    uint32_t a = 0;

    while (a < n) {
        uint32_t m = a + (n - a) / 2;
        const uint32_t *v = (const void *)((const uint8_t *)list + m * size);

        if (*v < key) {
            a = m + 1;
        } else {
            n = m;
        }
    }
    return a;
}

bool imgfile_page(const ImgFile *f, uint32_t k, uint8_t *bytes, uint64_t d,
                  bool (*read)(void *opaque, uint32_t rva, void *to),
                  void *opaque)
{
    const ImgPage *p = &f->page[k];
    uint8_t runs[PAGE];
    size_t n = 0;

    if (d) {
        uint32_t i = lower(f->field, f->nfield, 4, p->rva < 3 ? 0 :
                           p->rva - 3);

        for (; i < f->nfield && f->field[i] < p->rva + PAGE; i++) {
            int64_t at = (int64_t)f->field[i] - p->rva;
            uint8_t x[4];

            if (at >= 0 && at <= PAGE - 4) {
                memcpy(x, bytes + at, 4);
            } else if (!read(opaque, f->field[i], x)) {
                return false;
            }
            stl_le_p(x, ldl_le_p(x) - (uint32_t)d);
            for (int b = 0; b < 4; b++) {
                if (at + b >= 0 && at + b < PAGE) {
                    bytes[at + b] = x[b];
                }
            }
        }
    }
    for (uint32_t i = 0; i < p->nrun; i++) {
        const ImgRun *r = &f->run[p->run + i];

        if (r->off + r->len > PAGE || n + r->len > PAGE) {
            return false;
        }
        memcpy(runs + n, bytes + r->off, r->len);
        n += r->len;
    }
    return qemu_xxh3_64(runs, n) == p->sum;
}

uint32_t imgfile_page_from(const ImgFile *f, uint32_t rva)
{
    return lower(f->page, f->npage, sizeof(ImgPage), rva);
}

const ImgEnt *imgfile_ent(const ImgFile *f, uint64_t rva)
{
    uint32_t k;

    if (rva >= f->h.image_size) {
        return NULL;
    }
    k = lower(f->ent, f->nent, sizeof(ImgEnt), rva);
    return k < f->nent && f->ent[k].rva == rva ? &f->ent[k] : NULL;
}

int imgfile_unit(const ImgFile *f, uint32_t word)
{
    /* By their words, the second member, as by the first. */
    uint32_t k = word < f->h.code_size / 4 ?
        lower(&f->unit->word, f->nunit, sizeof(ImgUnit), word + 1) : 0;

    return k && word < f->unit[k - 1].word + f->unit[k - 1].words
           ? k - 1 : -1;
}

const ImgRec *imgfile_rec(const ImgFile *f, uint32_t word, uint32_t *stub)
{
    const ImgChunk *c = &f->chunk[word >> IMGFILE_CHUNK_BITS];
    const ImgRec *rec = chunk_recs(f, c);
    const ImgStub *st = chunk_stubs(f, c);
    uint32_t k = lower(rec, c->nrec, sizeof(ImgRec), word << 8), s;

    if (k == c->nrec || rec[k].word_live >> 8 != word) {
        return NULL;
    }
    s = lower(st, c->nstub, sizeof(ImgStub), word);
    *stub = s < c->nstub && st[s].word == word &&
            st[s].stub < f->h.code_size / 4 ? st[s].stub : 0;
    return &rec[k];
}

/* The first link to WORD or past it. */
static uint32_t links_from(const ImgFile *f, uint32_t word)
{
    uint32_t a = 0, b = f->nlink;

    while (a < b) {
        uint32_t m = a + (b - a) / 2;

        if (f->ent[f->link[m].ent].word < word) {
            a = m + 1;
        } else {
            b = m;
        }
    }
    return a;
}

const ImgLink *imgfile_links(const ImgFile *f, uint32_t word, uint32_t words,
                             uint32_t *n)
{
    uint32_t a = links_from(f, word);

    *n = links_from(f, word + words) - a;
    return f->link + a;
}

const ImgExit *imgfile_exits(const ImgFile *f, uint64_t rva, uint32_t *n)
{
    uint32_t a = 0, b = 0;

    if (rva < f->h.image_size) {
        a = lower(f->exit, f->nexit, sizeof(ImgExit), rva);
        for (b = a; b < f->nexit && f->exit[b].rva == rva; b++) {
            /* another */
        }
    }
    *n = b - a;
    return f->exit + a;
}

bool imgfile_holds(const ImgFile *f, uint32_t u, uint64_t rva)
{
    const uint16_t *v = f->unit[u].insn +
        chunk_insns(f, &f->chunk[f->unit[u].word >> IMGFILE_CHUNK_BITS]);
    uint64_t off = rva - (f->unit[u].rva & ~(PAGE - 1));
    uint32_t a = 0, b = f->unit[u].ninsn;

    while (a < b) {
        uint32_t m = (a + b) / 2;

        if (v[m] == off) {
            return true;
        }
        if (v[m] < off) {
            a = m + 1;
        } else {
            b = m;
        }
    }
    return false;
}

const ImgEnt *imgfile_next(const ImgFile *f, uint32_t u, uint32_t *k)
{
    const ImgUnit *v = &f->unit[u];
    uint32_t lo, hi, i;

    imgfile_span(f, u, &lo, &hi);
    /* 1 + the last one given. */
    i = *k ? *k : lower(f->ent, f->nent, sizeof(ImgEnt), lo);
    for (; i < f->nent && f->ent[i].rva < hi; i++) {
        if (f->ent[i].word - v->word < v->words) {
            *k = i + 1;
            return &f->ent[i];
        }
    }
    *k = MAX(i, 1);
    return NULL;
}

/* Making one. */

/* A growing array of elements of SIZE bytes. */
typedef struct List {
    uint8_t *p;
    uint32_t n, room;
    uint8_t size;
} List;

static void *list_room(List *l, uint32_t n)
{
    void *to;

    if (l->n + n > l->room) {
        l->room = MAX(l->n + n, MAX(2 * l->room, 1024));
        l->p = g_realloc_n(l->p, l->room, l->size);
    }
    to = l->p + (size_t)l->n * l->size;
    l->n += n;
    return to;
}

/* What is known of a page of the image. */
typedef struct Bytes {
    uint8_t b[PAGE];
    uint8_t have[PAGE / 8];
    uint8_t field[PAGE / 8], moves[PAGE / 8];   /* one's first byte; any */
} Bytes;

/* An entry before the best of its RIP is chosen, or a link. */
typedef struct Pair {
    uint32_t rva, key;
} Pair;

struct ImgMaker {
    ImgHdr h;
    List part[IMGFILE_PARTS];
    List code, ents, links;     /* uint32_t, Pair, Pair */
    /* The chunks' own tables: ImgRec, ImgStub, uint32_t, uint16_t */
    List recs, stubs, fixes, insns;
    Bytes **page;               /* by its number in the image */
    uint32_t last;              /* 1 + the RVA of the last unit added */
};

ImgMaker *imgfile_maker(const uint8_t fp[16], uint64_t id, uint64_t base,
                        uint32_t image_size, uint32_t hflags)
{
    ImgMaker *m = g_new0(ImgMaker, 1);

    m->h.magic = IMGFILE_MAGIC;
    m->h.version = IMGFILE_VERSION;
    memcpy(m->h.fp, fp, sizeof(m->h.fp));
    m->h.id = id;
    m->h.base = base;
    m->h.image_size = MIN(image_size, IMGFILE_IMAGE_MAX);
    m->h.hflags = hflags;
    for (int i = 0; i < IMGFILE_PARTS; i++) {
        m->part[i].size = part_size[i];
    }
    m->code.size = m->fixes.size = 4;
    m->recs.size = sizeof(ImgRec);
    m->stubs.size = sizeof(ImgStub);
    m->insns.size = 2;
    m->ents.size = m->links.size = sizeof(Pair);
    m->page = g_new0(Bytes *, DIV_ROUND_UP(m->h.image_size, PAGE));
    return m;
}

void imgfile_drop(ImgMaker *m)
{
    for (uint32_t i = 0; i < DIV_ROUND_UP(m->h.image_size, PAGE); i++) {
        g_free(m->page[i]);
    }
    g_free(m->page);
    for (int i = 0; i < IMGFILE_PARTS; i++) {
        g_free(m->part[i].p);
    }
    g_free(m->code.p);
    g_free(m->recs.p);
    g_free(m->stubs.p);
    g_free(m->fixes.p);
    g_free(m->insns.p);
    g_free(m->ents.p);
    g_free(m->links.p);
    g_free(m);
}

uint32_t imgfile_added(const ImgMaker *m)
{
    return m->part[IMGFILE_UNITS].n;
}

static bool bit(const uint8_t *map, uint32_t i)
{
    return map[i / 8] >> i % 8 & 1;
}

static void bit_set(uint8_t *map, uint32_t i)
{
    map[i / 8] |= 1 << i % 8;
}

/*
 * V's guest bytes and fields noted, once none of them is found to differ
 * from what another unit had there.
 */
static bool bytes_add(ImgMaker *m, const XtdUnitView *v)
{
    for (int pass = 0; pass < 2; pass++) {
        int at = 0, field = 0, rest = 0;    /* of a field's bytes */

        for (int k = 0; k < v->insns; k++) {
            for (int i = 0; i < v->insn_len[k]; i++, at++) {
                uint32_t rva = v->insn[k] + i - m->h.base;
                Bytes **p = &m->page[rva / PAGE];
                uint32_t o = rva % PAGE;
                bool f = field < v->nfield && v->field_at[field] == at;

                field += f;
                rest = f ? 4 : MAX(rest - 1, 0);
                if (!pass) {
                    if (*p && bit((*p)->have, o) &&
                        ((*p)->b[o] != v->bytes[at] ||
                         bit((*p)->field, o) != f ||
                         bit((*p)->moves, o) != !!rest)) {
                        return false;
                    }
                    continue;
                }
                if (!*p) {
                    *p = g_new0(Bytes, 1);
                }
                (*p)->b[o] = v->bytes[at];
                bit_set((*p)->have, o);
                if (f) {
                    bit_set((*p)->field, o);
                }
                if (rest) {
                    bit_set((*p)->moves, o);
                }
            }
        }
    }
    return true;
}

static void pair_add(List *l, uint32_t rva, uint32_t key)
{
    *(Pair *)list_room(l, 1) = (Pair){ rva, key };
}

/* An entry of V at RIP, WORD of it: of KIND, the lower the better. */
static void ent_add(ImgMaker *m, const XtdUnitView *v, uint64_t rip, int word,
                    int kind)
{
    /* Retiring a unit finds its entries among its own code's RIPs. */
    if (rip >= v->lo && rip < v->hi) {
        pair_add(&m->ents, rip - m->h.base,
                 (uint32_t)kind << 30 | (m->code.n + word));
    }
}

/* A chunk from here on: until they are done, its counts are where it is. */
static void chunk_begin(ImgMaker *m)
{
    *(ImgChunk *)list_room(&m->part[IMGFILE_CHUNKS], 1) = (ImgChunk) {
        .unit = m->part[IMGFILE_UNITS].n, .nrec = m->recs.n,
        .nstub = m->stubs.n, .nfix = m->fixes.n, .ninsn = m->insns.n,
    };
}

bool imgfile_add(ImgMaker *m, const XtdUnitView *v)
{
    uint64_t base = m->h.base, page = v->pc & ~(uint64_t)(PAGE - 1);
    uint32_t rva = v->pc - base, words = ROUND_UP(v->words, 4), *c;
    uint32_t start = m->code.n, in = start % IMGFILE_CHUNK;
    const ImgChunk *chunk;
    ImgUnit *u;
    int s = 0;

    if (in + words > IMGFILE_CHUNK) {
        start += IMGFILE_CHUNK - in;
        in = 0;
    }
    if (v->hflags != m->h.hflags || v->x87 || v->nhost || !v->moves ||
        v->pc < base || v->lo < base || v->lo < page || v->lo > v->pc ||
        v->hi <= v->pc || v->hi > page + 2 * PAGE ||
        v->hi - base > m->h.image_size || rva < m->last ||
        words > IMGFILE_CHUNK ||
        4 * (size_t)(start + words) > IMGFILE_CODE_MAX) {
        return false;
    }
    /* What is outside a 32-bit image may be no address where that moves. */
    for (int k = 0; v->c32 && k < v->nmov; k++) {
        uint64_t x = ldq_le_p(v->code + v->mov_at[k]) &
                     ~(UNITREC_RIP_TAG | UNITREC_RIP_TAG32);

        if (x - base >= m->h.image_size) {
            return false;
        }
    }
    if (!bytes_add(m, v)) {
        return false;
    }
    m->last = rva + 1;
    memset(list_room(&m->code, start - m->code.n), 0,
           4 * (size_t)(start - m->code.n));
    if (!in) {
        chunk_begin(m);
    }
    chunk = (const ImgChunk *)m->part[IMGFILE_CHUNKS].p +
            m->part[IMGFILE_CHUNKS].n - 1;
    u = list_room(&m->part[IMGFILE_UNITS], 1);
    *u = (ImgUnit){ .rva = rva, .word = start, .words = v->words,
                    .insn = m->insns.n - chunk->ninsn, .lo = v->lo - page,
                    .hi = v->hi - page, .ninsn = v->insns };
    for (int k = 0; k < v->insns; k++) {
        *(uint16_t *)list_room(&m->insns, 1) =
            v->insn[k] - page;
    }
    ent_add(m, v, v->pc, 0, 0);
    for (int k = 0; k < v->nland; k++) {
        ent_add(m, v, v->land_rip[k], v->land_word[k], 1);
    }
    for (int k = 0; k < v->njoin; k++) {
        ent_add(m, v, v->join_rip[k], v->join_word[k], 2);
    }
    c = list_room(&m->code, words);
    memcpy(c, v->code, 4 * (size_t)v->words);
    for (uint32_t k = v->words; k < words; k++) {
        c[k] = 0;
    }
    for (int i = 0; i < v->ndisp + v->nflt; i++) {
        int at = i < v->ndisp ? v->disp_at[i] : v->flt_at[i - v->ndisp];
        int32_t to = (i < v->ndisp ? 0 : IMGFILE_OUT) - IMGFILE_LEAD;

        c[at] = 0x14000000 |
                ((to / 4 - (int32_t)(start + at)) & 0x3ffffff);
    }
    for (int k = 0; k < v->nlink; k++) {
        uint64_t to = v->link_rip[k] - base;

        /* An exit for TCG has more than a RIP, and is never linked. */
        if (to < m->h.image_size) {
            pair_add(&m->links, to, start + v->link_word[k]);
        }
    }
    for (int k = 0; k < v->nrec; k++) {
        uint32_t w = start + v->rec_at[k];

        *(ImgRec *)list_room(&m->recs, 1) =
            (ImgRec){ w << 8 | v->rec_live[k],
                      v->insn[v->rec_insn[k]] - base };
        if (s < v->nstub && v->stub_rec[s] == k) {
            *(ImgStub *)list_room(&m->stubs, 1) =
                (ImgStub){ w, start + v->stub_word[s++] };
        }
    }
    for (int k = 0; k < v->nmov; k++) {
        *(uint32_t *)list_room(&m->fixes, 1) =
            (start + v->mov_at[k]) << 1;
    }
    for (int k = 0; k < v->nhalf; k++) {
        *(uint32_t *)list_room(&m->fixes, 1) =
            (start + v->half_at[k]) << 1 | 1;
    }
    return true;
}

static int pair_cmp(const void *a, const void *b)
{
    const Pair *x = a, *y = b;

    return x->rva != y->rva ? (x->rva < y->rva ? -1 : 1)
                            : (x->key > y->key) - (x->key < y->key);
}

/* The pages' runs, sums and fields. */
static void pages_done(ImgMaker *m)
{
    uint8_t runs[PAGE];

    for (uint32_t i = 0; i < DIV_ROUND_UP(m->h.image_size, PAGE); i++) {
        const Bytes *b = m->page[i];
        ImgPage p = { .rva = i * PAGE, .run = m->part[IMGFILE_RUNS].n };
        size_t n = 0;

        for (uint32_t o = 0, e; b && o < PAGE; o = e + 1) {
            for (e = o; e < PAGE && bit(b->have, e); e++) {
                runs[n++] = b->b[e];
                if (bit(b->field, e)) {
                    *(uint32_t *)list_room(&m->part[IMGFILE_FIELDS], 1) =
                        p.rva + e;
                }
            }
            if (e > o) {
                *(ImgRun *)list_room(&m->part[IMGFILE_RUNS], 1) =
                    (ImgRun){ o, e - o };
            }
        }
        if (n) {
            p.nrun = m->part[IMGFILE_RUNS].n - p.run;
            p.sum = qemu_xxh3_64(runs, n);
            *(ImgPage *)list_room(&m->part[IMGFILE_PAGES], 1) = p;
        }
    }
}

/* The entries, one a RIP, and the links to them, or the exits. */
static void links_done(ImgMaker *m)
{
    const Pair *e = (const void *)m->ents.p, *l = (const void *)m->links.p;
    List *ents = &m->part[IMGFILE_ENTS];
    List to = { .size = sizeof(Pair) };     /* a link by its word there */
    const ImgEnt *ent;
    uint32_t k = 0;

    for (uint32_t i = 0; i < m->ents.n; i++) {
        if (!i || e[i].rva != e[i - 1].rva) {
            *(ImgEnt *)list_room(ents, 1) =
                (ImgEnt){ e[i].rva, e[i].key & 0x3fffffff };
        }
    }
    ent = (const void *)ents->p;
    for (uint32_t i = 0; i < m->links.n; i++) {
        uint32_t site = l[i].key;

        while (k < ents->n && ent[k].rva < l[i].rva) {
            k++;
        }
        if (k < ents->n && ent[k].rva == l[i].rva) {
            ((uint32_t *)m->code.p)[site] =
                0x14000000 | ((ent[k].word - site) & 0x3ffffff);
            /* By the word; the entry of a word is found again below. */
            pair_add(&to, ent[k].word, i);
        } else {
            *(ImgExit *)list_room(&m->part[IMGFILE_EXITS], 1) =
                (ImgExit){ l[i].rva, site };
        }
    }
    if (to.n) {
        qsort(to.p, to.n, sizeof(Pair), pair_cmp);
    }
    for (uint32_t i = 0; i < to.n; i++) {
        const Pair *t = (const Pair *)to.p + i;

        *(ImgLink *)list_room(&m->part[IMGFILE_LINKS], 1) = (ImgLink){
            lower(ent, ents->n, sizeof(ImgEnt), l[t->key].rva), l[t->key].key
        };
    }
    g_free(to.p);
}

/*
 * The N indices of the elements of 8 bytes at ELEM, whose second member is
 * a site, by that: in part WHICH, each chunk's first in its member at FIRST.
 */
static void sites_done(ImgMaker *m, int which, const ImgExit *elem,
                       uint32_t n, size_t first)
{
    List by = { .size = sizeof(Pair) };
    ImgChunk *c = (ImgChunk *)m->part[IMGFILE_CHUNKS].p;
    uint32_t i = 0;

    for (uint32_t k = 0; k < n; k++) {
        pair_add(&by, elem[k].site, k);
    }
    if (n) {
        qsort(by.p, n, sizeof(Pair), pair_cmp);
    }
    for (uint32_t k = 0; k < m->part[IMGFILE_CHUNKS].n; k++) {
        while (i < n && ((Pair *)by.p)[i].rva < k * IMGFILE_CHUNK) {
            i++;
        }
        *(uint32_t *)((uint8_t *)&c[k] + first) = i;
    }
    for (uint32_t k = 0; k < n; k++) {
        *(uint32_t *)list_room(&m->part[which], 1) = ((Pair *)by.p)[k].key;
    }
    g_free(by.p);
}

/* The chunks' own tables, all of them; and the chunks told of them. */
static uint8_t *chunks_done(ImgMaker *m, uint32_t *size)
{
    uint32_t n = m->part[IMGFILE_CHUNKS].n - 1;
    ImgChunk *c = (ImgChunk *)m->part[IMGFILE_CHUNKS].p;
    const uint32_t *code = (const void *)m->code.p;
    uint64_t at = 0;
    uint8_t *cold;

    for (uint32_t k = 0; k <= n; k++) {
        ImgChunk own = c[k];

        if (k < n) {
            own.nrec = c[k + 1].nrec - own.nrec;
            own.nstub = c[k + 1].nstub - own.nstub;
            own.nfix = c[k + 1].nfix - own.nfix;
            own.ninsn = c[k + 1].ninsn - own.ninsn;
        }
        c[k].at = at;
        at += k < n ? ROUND_UP(chunk_size(&own), ALIGN) : 0;
    }
    *size = at;
    cold = g_malloc0(at);
    for (uint32_t k = 0; k < n; k++) {
        const List *from[] = { &m->recs, &m->stubs, &m->fixes, &m->insns };
        uint32_t *count[] = { &c[k].nrec, &c[k].nstub, &c[k].nfix,
                              &c[k].ninsn };
        const uint32_t end[] = { c[k + 1].nrec, c[k + 1].nstub,
                                 c[k + 1].nfix, c[k + 1].ninsn };
        uint32_t words = MIN(IMGFILE_CHUNK, m->code.n - k * IMGFILE_CHUNK);
        uint8_t *to = cold + c[k].at;

        for (int i = 0; i < ARRAY_SIZE(from); i++) {
            uint32_t first = *count[i];
            size_t bytes;

            *count[i] = end[i] - first;
            bytes = (size_t)*count[i] * from[i]->size;
            if (bytes) {
                memcpy(to, from[i]->p + (size_t)first * from[i]->size, bytes);
            }
            to += bytes;
        }
        c[k].cold_sum = qemu_xxh3_64(cold + c[k].at, c[k + 1].at - c[k].at);
        c[k].code_sum = qemu_xxh3_64(code + k * IMGFILE_CHUNK,
                                     4 * (size_t)words);
    }
    c[n].nrec = c[n].nstub = c[n].nfix = c[n].ninsn = 0;
    return cold;
}

uint8_t *imgfile_done(ImgMaker *m, uint32_t left, size_t *size,
                      bool (*stop)(void))
{
    g_autofree uint8_t *cold = NULL;
    uint8_t *f = NULL;
    size_t n = 0;

    if (!m->part[IMGFILE_UNITS].n || stop()) {
        goto out;
    }
    qsort(m->ents.p, m->ents.n, sizeof(Pair), pair_cmp);
    if (stop()) {
        goto out;
    }
    if (m->links.n) {
        qsort(m->links.p, m->links.n, sizeof(Pair), pair_cmp);
    }
    if (stop()) {
        goto out;
    }
    links_done(m);
    if (stop()) {
        goto out;
    }
    pages_done(m);
    if (stop()) {
        goto out;
    }
    chunk_begin(m);
    QEMU_BUILD_BUG_ON(offsetof(ImgLink, site) != offsetof(ImgExit, site));
    sites_done(m, IMGFILE_SITES, (const void *)m->part[IMGFILE_LINKS].p,
               m->part[IMGFILE_LINKS].n, offsetof(ImgChunk, site));
    sites_done(m, IMGFILE_OUTS, (const void *)m->part[IMGFILE_EXITS].p,
               m->part[IMGFILE_EXITS].n, offsetof(ImgChunk, out));
    if (stop()) {
        goto out;
    }
    cold = chunks_done(m, &m->h.cold_size);
    if (stop()) {
        goto out;
    }
    for (int i = 0; i < IMGFILE_PARTS; i++) {
        m->h.part[i].at = n;
        m->h.part[i].n = m->part[i].n;
        n = ROUND_UP(n + (size_t)m->part[i].n * part_size[i], ALIGN);
    }
    m->h.left = left;
    m->h.tab_at = ROUND_UP(sizeof(ImgHdr), ALIGN);
    m->h.tab_size = n;
    m->h.cold_at = m->h.tab_at + n;
    m->h.code_at = m->h.cold_at + m->h.cold_size;
    m->h.code_size = 4 * m->code.n;
    *size = (size_t)m->h.code_at + m->h.code_size;
    f = g_malloc0(*size);
    for (int i = 0; i < IMGFILE_PARTS; i++) {
        if (m->part[i].n) {
            memcpy(f + m->h.tab_at + m->h.part[i].at, m->part[i].p,
                   (size_t)m->part[i].n * part_size[i]);
        }
    }
    memcpy(f + m->h.cold_at, cold, m->h.cold_size);
    memcpy(f + m->h.code_at, m->code.p, m->h.code_size);
    m->h.tab_sum = qemu_xxh3_64(f + m->h.tab_at, n);
    m->h.check = head_check(&m->h);
    memcpy(f, &m->h, sizeof(m->h));
out:
    imgfile_drop(m);
    return f;
}
