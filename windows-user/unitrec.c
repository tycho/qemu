/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Records of direct units: see unitrec.h.
 *
 * In order: a byte of flags; the counts, each an LEB128 number; the code,
 * its words as they are; the instructions, a length in 4 bits each, then
 * where one doesn't follow the one before and by how much; the other
 * lists, each element the difference from the one before; which of the
 * pool's literals move, a bit each; the instructions' bytes.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "unitrec.h"

#define UNITREC_MOVES       1
#define UNITREC_C32         2

#define UNITREC_WORDS_MAX   (1 << 20)
#define UNITREC_INSNS_MAX   4096
#define UNITREC_SPAN_MAX    (2 * 4096)      /* two pages of the guest's */

#define A64_NOP             0xd503201f

/*
 * The 32-bit lists of V, in a record's order, their counts and what their
 * elements are less than.
 */
#define UNITREC_LISTS32(X, v)                       \
    X(disp_at, (v)->ndisp, (v)->words)              \
    X(flt_at, (v)->nflt, (v)->words)                \
    X(link_word, (v)->nlink, (v)->words)            \
    X(rec_at, (v)->nrec, (v)->words)                \
    X(rec_stub, (v)->nrec, (v)->words)              \
    X(land_word, (v)->nland, (v)->words)            \
    X(join_word, (v)->njoin, (v)->words)            \
    X(host_at, (v)->nhost, (v)->words)              \
    X(field_at, (v)->nfield, (v)->nbytes)           \
    X(half_at, (v)->nhalf, (v)->words)              \
    X(half_field, (v)->nhalf, (v)->nfield)

/* The lists of RIPs but the instructions'. */
#define UNITREC_LISTS64(X, v)       \
    X(link_rip, (v)->nlink)         \
    X(land_rip, (v)->nland)         \
    X(join_rip, (v)->njoin)

/* The counts, and the other numbers of the header. */
#define UNITREC_COUNTS(X)           \
    X(words) X(insns) X(nrec) X(nland) X(njoin) X(nlink) X(ndisp)   \
    X(nflt) X(nmov) X(nhost) X(nstop_unit) X(nkept) X(nbytes)   \
    X(nfield) X(nhalf)

/* The bytes of the bits for V's pool, a word pair each. */
static size_t pool_bits(const XtdUnitView *v)
{
    return v->moves ? DIV_ROUND_UP((v->words - v->pool_at) / 2, 8) : 0;
}

size_t unitrec_bound(const XtdUnitView *v)
{
    /* A 32-bit number takes 5 bytes at most, a 64-bit one 10. */
    size_t n = 1 + 19 * 10 + 4 * (size_t)v->words + 11 * (size_t)v->insns +
               v->nrec + pool_bits(v) + v->nbytes;

#define X(list, count, max) n += 5 * (size_t)(count);
    UNITREC_LISTS32(X, v)
#undef X
#define X(list, count) n += 10 * (size_t)(count);
    UNITREC_LISTS64(X, v)
#undef X
    return n;
}

static uint8_t *put(uint8_t *p, uint64_t x)
{
    while (x > 0x7f) {
        *p++ = x | 0x80;
        x >>= 7;
    }
    *p++ = x;
    return p;
}

/* A difference: small either way in few bytes. */
static uint8_t *put_diff(uint8_t *p, uint64_t d)
{
    return put(p, d << 1 ^ -(d >> 63));
}

static uint8_t *put_list32(uint8_t *p, const int32_t *list, int n)
{
    int64_t prev = 0;

    for (int k = 0; k < n; k++) {
        p = put_diff(p, list[k] - prev);
        prev = list[k];
    }
    return p;
}

static uint8_t *put_list64(uint8_t *p, const uint64_t *list, int n,
                           uint64_t prev)
{
    for (int k = 0; k < n; k++) {
        p = put_diff(p, list[k] - prev);
        prev = list[k];
    }
    return p;
}

/* A MOVZ's or MOVK's immediate. */
#define HALF_IMM            (0xffffu << 5)

/* The moving field at P, D added to it. */
static void field_add(uint8_t *p, uint32_t d)
{
    stl_le_p(p, ldl_le_p(p) + d);
}

size_t unitrec_pack(const XtdUnitView *v, uint64_t host_base, uint8_t *out)
{
    uint8_t *p = out;
    uint32_t *code;
    int gaps = 0, last = 0;

    *p++ = (v->moves ? UNITREC_MOVES : 0) | (v->c32 ? UNITREC_C32 : 0);
#define X(count) p = put(p, v->count);
    UNITREC_COUNTS(X)
#undef X
    p = put(p, v->lut_at + 1);
    p = put(p, v->pool_at + 1);
    p = put(p, v->pc - v->lo);

    /* The code's words may be anywhere in the record: patched aligned. */
    code = g_memdup2(v->code, 4 * (size_t)v->words);
    if (v->lut_at >= 0) {
        code[v->lut_at] = code[v->lut_at + 1] = 0;
    }
    for (int k = 0; k < v->nmov; k++) {
        unitrec_lit_add(code + v->mov_at[k], -v->pc);
    }
    for (int k = 0; k < v->nhost; k++) {
        unitrec_lit_add(code + v->host_at[k], v->host_base - host_base);
    }
    for (int k = 0; k < v->nhalf; k++) {
        code[v->half_at[k]] &= ~HALF_IMM;
    }
    memcpy(p, code, 4 * (size_t)v->words);
    p += 4 * (size_t)v->words;
    g_free(code);

    for (int k = 0; k < v->insns; k += 2) {
        *p++ = v->insn_len[k] |
               (k + 1 < v->insns ? v->insn_len[k + 1] << 4 : 0);
    }
    for (int k = 1; k < v->insns; k++) {
        gaps += v->insn[k] != v->insn[k - 1] + v->insn_len[k - 1];
    }
    p = put(p, gaps);
    for (int k = 1; k < v->insns; k++) {
        uint64_t gap = v->insn[k] - (v->insn[k - 1] + v->insn_len[k - 1]);

        if (gap) {
            p = put(p, k - last);
            p = put(p, gap);
            last = k;
        }
    }
#define X(list, count, max) p = put_list32(p, v->list, count);
    UNITREC_LISTS32(X, v)
#undef X
#define X(list, count) p = put_list64(p, v->list, count, v->lo);
    UNITREC_LISTS64(X, v)
#undef X
    memcpy(p, v->rec_live, v->nrec);
    p += v->nrec;
    memset(p, 0, pool_bits(v));
    for (int k = 0; k < v->nmov; k++) {
        int i = (v->mov_at[k] - v->pool_at) / 2;

        p[i / 8] |= 1 << i % 8;
    }
    p += pool_bits(v);
    memcpy(p, v->bytes, v->nbytes);
    for (int k = 0; k < v->nfield; k++) {
        field_add(p + v->field_at[k], -v->pc);
    }
    return p + v->nbytes - out;
}

size_t unitrec_room(const XtdUnitView *v)
{
    size_t n = 9 * (size_t)v->insns + 4 * (size_t)v->words + v->nrec +
               4 * (size_t)v->nmov + (v->nfield ? v->nbytes : 0);

#define X(list, count, max) n += 4 * (size_t)(count);
    UNITREC_LISTS32(X, v)
#undef X
#define X(list, count) n += 8 * (size_t)(count);
    UNITREC_LISTS64(X, v)
#undef X
    return n;
}

size_t unitrec_run(const XtdUnitView *v, int *k, uint64_t *pc)
{
    int i = *k;
    uint64_t end;

    if (i >= v->insns) {
        return 0;
    }
    end = *pc = v->insn[i];
    for (; i < v->insns && v->insn[i] == end; i++) {
        end += v->insn_len[i];
    }
    *k = i;
    return end - *pc;
}

bool unitrec_moves(const uint8_t *rec, size_t len)
{
    return len && rec[0] & UNITREC_MOVES;
}

/* What is left of a record; once a read fails, every later one does. */
typedef struct Reader {
    const uint8_t *p, *end;
    bool bad;
} Reader;

static uint64_t get(Reader *r)
{
    uint64_t x = 0;

    for (int shift = 0; shift < 64 && r->p < r->end; shift += 7) {
        uint8_t b = *r->p++;

        x |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) {
            return x;
        }
    }
    r->bad = true;
    r->p = r->end;
    return 0;
}

/* A count or place of at most MAX. */
static int get_max(Reader *r, int max)
{
    uint64_t x = get(r);

    if (x > max) {
        r->bad = true;
        return 0;
    }
    return x;
}

static uint64_t get_diff(Reader *r)
{
    uint64_t x = get(r);

    return x >> 1 ^ -(x & 1);
}

static const uint8_t *get_bytes(Reader *r, size_t n)
{
    const uint8_t *p = r->p;

    if (r->bad || n > r->end - p) {
        r->bad = true;
        r->p = r->end;
        return NULL;
    }
    r->p += n;
    return p;
}

/* A list of N numbers less than MAX into TO: false if it isn't one. */
static bool get_list32(Reader *r, int32_t *to, int n, int max)
{
    int64_t x = 0;

    for (int k = 0; k < n; k++) {
        x += (uint64_t)get_diff(r);
        if (x < 0 || x >= max) {
            return false;
        }
        to[k] = x;
    }
    return true;
}

static void get_list64(Reader *r, uint64_t *to, int n, uint64_t x)
{
    for (int k = 0; k < n; k++) {
        x += get_diff(r);
        to[k] = x;
    }
}

/* N elements' room at *AT, which moves past them. */
static uint64_t *take64(uint64_t **at, int n)
{
    uint64_t *p = *at;

    *at += n;
    return p;
}

static int32_t *take32(int32_t **at, int n)
{
    int32_t *p = *at;

    *at += n;
    return p;
}

/* Whether PC starts one of V's instructions (in address order). */
static bool has_insn(const XtdUnitView *v, uint64_t pc)
{
    int lo = 0, hi = v->insns;

    while (lo < hi) {
        int mid = (lo + hi) / 2;

        if (v->insn[mid] < pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < v->insns && v->insn[lo] == pc;
}

/* Whether word W of V's code is a branch (B), or a NOP if NOP_OK. */
static bool is_branch(const XtdUnitView *v, int32_t w, bool nop_ok)
{
    return (v->code[w] & 0xfc000000) == 0x14000000 ||
           (nop_ok && v->code[w] == A64_NOP);
}

/* Whether MAP, of V's pool, has the literal at word W. */
static bool pool_has(const XtdUnitView *v, const uint8_t *map, int32_t w)
{
    int i = (w - v->pool_at) / 2;

    return v->moves && w >= v->pool_at && map[i / 8] >> i % 8 & 1;
}

/*
 * Whether V's moving fields are in order and don't overlap, and the halves
 * in order, each a MOVZ or MOVK of bits 16 to 31 alone (and the
 * MOVK after a MOVZ of the lower half) of its field.
 */
static bool fields_ok(const XtdUnitView *v)
{
    int end = 0;

    if (!v->moves || !v->c32) {
        return !v->nfield && !v->nhalf;
    }
    for (int k = 0; k < v->nfield; k++) {
        if (v->field_at[k] < end || v->field_at[k] + 4 > v->nbytes) {
            return false;
        }
        end = v->field_at[k] + 4;
    }
    for (int k = 0; k < v->nhalf; k++) {
        int32_t word = v->half_at[k];
        uint32_t w = v->code[word];
        uint16_t lo = lduw_le_p(v->bytes + v->field_at[v->half_field[k]]) +
                      (uint16_t)v->pc;

        if ((k && word <= v->half_at[k - 1]) || w & HALF_IMM ||
            (lo ? (w & ~31) != 0xf2a00000 || !word ||
                  v->code[word - 1] != (0xd2800000 | lo << 5 | (w & 31))
                : (w & ~31) != 0xd2a00000)) {
            return false;
        }
    }
    return true;
}

/* Whether RIP, an exit's perhaps, is an address of V's code size. */
static bool rip_ok(const XtdUnitView *v, uint64_t rip)
{
    return !v->c32 ||
           (rip & ~(UNITREC_RIP_TAG | UNITREC_RIP_TAG32)) <= UINT32_MAX;
}

/*
 * V, its lists checked, moved to its PC: false if it can't be there, as an
 * address of 32-bit code is not one.  MAP, the literals of its pool that
 * move, listed in MOV_AT; BYTES, room for its guest bytes if it has moving
 * fields.
 */
static bool view_move(XtdUnitView *v, uint32_t *code, const uint8_t *map,
                      int32_t *mov_at, uint8_t *bytes)
{
    int n = 0, pairs = v->moves ? (v->words - v->pool_at) / 2 : 0;
    uint64_t rips = 0;

    if (!v->moves) {
        return !v->nmov;
    }
    for (int i = 0; i < pairs; i += 8) {
        for (uint32_t b = map[i / 8]; b; b &= b - 1) {
            int k = i + ctz32(b);
            uint32_t *w = code + v->pool_at + 2 * k;

            if (k >= pairs || n == v->nmov) {
                return false;
            }
            mov_at[n++] = v->pool_at + 2 * k;
            unitrec_lit_add(w, v->pc);
            rips |= w[1];
        }
    }
    if (n != v->nmov || !rip_ok(v, rips << 32)) {
        return false;
    }
    for (int k = 0; k < v->nlink; k++) {
        if (!rip_ok(v, v->link_rip[k])) {
            return false;
        }
    }
    if (!rip_ok(v, v->hi - 1)) {
        return false;
    }
    if (v->nfield) {
        memcpy(bytes, v->bytes, v->nbytes);
        v->bytes = bytes;
    }
    for (int k = 0; k < v->nfield; k++) {
        uint8_t *p = bytes + v->field_at[k];
        int64_t x = v->pc + (int32_t)ldl_le_p(p);

        /* No image has an address below 64 KiB. */
        if (x < 0x10000 || x > UINT32_MAX) {
            return false;
        }
        stl_le_p(p, x);
    }
    for (int k = 0; k < v->nhalf; k++) {
        code[v->half_at[k]] |=
            lduw_le_p(bytes + v->field_at[v->half_field[k]] + 2) << 5;
    }
    return true;
}

/*
 * Whether V, whose lists are in bounds (every place in the code one of
 * its words), is consistent: what publishing it patches and enters are
 * words of the right kind, and its RIPs its own instructions'.
 */
static bool view_ok(const XtdUnitView *v, const uint8_t *map,
                    uint64_t host_size)
{
    int end = 0;

    if (!has_insn(v, v->pc)) {
        return false;
    }
    for (int k = 0; k < v->ndisp; k++) {
        if (!is_branch(v, v->disp_at[k], false)) {
            return false;
        }
    }
    for (int k = 0; k < v->nflt; k++) {
        if (!is_branch(v, v->flt_at[k], false)) {
            return false;
        }
    }
    for (int k = 0; k < v->nlink; k++) {
        if (!is_branch(v, v->link_word[k], true)) {
            return false;
        }
    }
    for (int k = 1; k < v->nrec; k++) {
        if (v->rec_at[k] <= v->rec_at[k - 1]) {
            return false;
        }
    }
    for (int k = 0; k < v->nland; k++) {
        if (!has_insn(v, v->land_rip[k])) {
            return false;
        }
    }
    for (int k = 0; k < v->njoin; k++) {
        if (!has_insn(v, v->join_rip[k])) {
            return false;
        }
    }
    if (v->lut_at >= 0 &&
        (v->lut_at > v->words - 2 || v->lut_at & 1 ||
         v->code[v->lut_at] || v->code[v->lut_at + 1])) {
        return false;
    }

    /* The words the lists name are code; the literals come after it. */
#define X(list, count)                      \
    for (int k = 0; k < (count); k++) {     \
        end = MAX(end, v->list[k] + 1);     \
    }
    X(disp_at, v->ndisp)
    X(flt_at, v->nflt)
    X(link_word, v->nlink)
    X(rec_at, v->nrec)
    X(rec_stub, v->nrec)
    X(land_word, v->nland)
    X(join_word, v->njoin)
    X(half_at, v->nhalf)
#undef X
    if (!fields_ok(v)) {
        return false;
    }
    if (v->moves) {
        /* The pool: word pairs from pool_at to the end. */
        if (v->pool_at < end || (v->pool_at | v->words) & 1 ||
            (v->lut_at >= 0 &&
             (v->lut_at < v->pool_at || pool_has(v, map, v->lut_at)))) {
            return false;
        }
    }
    /*
     * The host's literals: pairs after the code, 8-byte aligned, in order,
     * none the lookup table's or one that moves.
     */
    for (int k = 0; k < v->nhost; k++) {
        int32_t at = v->host_at[k];

        if (at < end || at > v->words - 2 || at & 1 ||
            (k && at < v->host_at[k - 1] + 2) || at == v->lut_at ||
            pool_has(v, map, at) || v->code[at + 1] || !v->code[at] ||
            v->code[at] >= host_size) {
            return false;
        }
    }
    return true;
}

bool unitrec_unpack(const uint8_t *rec, size_t len, uint64_t pc,
                    uint32_t hflags, uint64_t host_base, uint64_t host_size,
                    void *room, size_t room_size, XtdUnitView *v)
{
    Reader r = { rec, rec + len, false };
    const uint8_t *flags = get_bytes(&r, 1), *p, *map;
    int32_t *mov_at;
    uint8_t *w8;
    uint32_t *code;
    uint64_t *w64 = room, *insn;
    int32_t *w32;
    uint32_t off = 0, entry;
    int gaps, at = 0, nbytes = 0;

    if (!flags || *flags & ~(UNITREC_MOVES | UNITREC_C32)) {
        return false;
    }
    *v = (XtdUnitView){
        .pc = pc, .hflags = hflags, .moves = *flags & UNITREC_MOVES,
        .c32 = *flags & UNITREC_C32, .host_base = host_base,
    };
#define X(count) v->count = get_max(&r, UNITREC_WORDS_MAX);
    UNITREC_COUNTS(X)
#undef X
    v->lut_at = get_max(&r, UNITREC_WORDS_MAX) - 1;
    v->pool_at = get_max(&r, UNITREC_WORDS_MAX) - 1;
    entry = get_max(&r, UNITREC_SPAN_MAX);
    /* Each count is at most 2^20, so the sum can't wrap. */
    if (r.bad || !v->words || !v->insns || v->insns > UNITREC_INSNS_MAX ||
        (v->moves && (v->pool_at < 0 || v->pool_at > v->words)) ||
        unitrec_room(v) > room_size) {
        return false;
    }

    /* The 64-bit lists, the 32-bit ones, then the bytes. */
    insn = take64(&w64, v->insns);
    v->insn = insn;
#define X(list, count) v->list = take64(&w64, count);
    UNITREC_LISTS64(X, v)
#undef X
    w32 = (int32_t *)w64;
#define X(list, count, max) v->list = take32(&w32, count);
    UNITREC_LISTS32(X, v)
#undef X
    mov_at = take32(&w32, v->nmov);
    v->mov_at = mov_at;
    code = (uint32_t *)w32;
    v->code = code;
    w8 = (uint8_t *)(code + v->words);
    v->insn_len = w8;

    p = get_bytes(&r, 4 * (size_t)v->words);
    if (!p) {
        return false;
    }
    memcpy(code, p, 4 * (size_t)v->words);
    p = get_bytes(&r, (v->insns + 1) / 2);
    if (!p) {
        return false;
    }
    v->lo = pc - entry;
    for (int k = 0; k < v->insns; k++) {
        w8[k] = k & 1 ? p[k / 2] >> 4 : p[k / 2] & 15;
        insn[k] = 0;
        if (!w8[k]) {
            return false;
        }
    }
    if (v->insns & 1 && p[v->insns / 2] >> 4) {
        return false;
    }
    gaps = get_max(&r, v->insns - 1);
    for (int k = 0; k < gaps; k++) {
        int d = get_max(&r, v->insns);

        if (!d || d >= v->insns - at) {
            return false;
        }
        at += d;
        insn[at] = get_max(&r, UNITREC_SPAN_MAX);
        if (!insn[at]) {
            return false;
        }
    }
    for (int k = 0; k < v->insns; k++) {
        off += insn[k];
        insn[k] = v->lo + off;
        off += w8[k];
        nbytes += w8[k];
        if (off > UNITREC_SPAN_MAX) {
            return false;
        }
    }
    v->hi = v->lo + off;
    if (v->hi < v->lo || nbytes != v->nbytes) {
        return false;
    }
    w8 += v->insns;

#define X(list, count, max)                                         \
    if (!get_list32(&r, (int32_t *)v->list, count, max)) {          \
        return false;                                               \
    }
    UNITREC_LISTS32(X, v)
#undef X
#define X(list, count) get_list64(&r, (uint64_t *)v->list, count, v->lo);
    UNITREC_LISTS64(X, v)
#undef X
    p = get_bytes(&r, v->nrec);
    if (!p) {
        return false;
    }
    memcpy(w8, p, v->nrec);
    v->rec_live = w8;
    map = get_bytes(&r, pool_bits(v));
    v->bytes = get_bytes(&r, nbytes);
    if (r.bad || r.p != r.end || !view_ok(v, map, host_size)) {
        return false;
    }
    return view_move(v, code, map, mov_at, w8 + v->nrec);
}
