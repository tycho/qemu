/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The LZ4 block format, of a short record against a dictionary: the 64 KiB
 * that come before it, as far as the format's offsets reach.
 *
 * The coder keeps a hash chain of the dictionary.  A record's own positions
 * are added while it is coded and taken off again after, so that the next
 * finds the dictionary's alone.
 */

#define LZ4_DICT        (64u << 10)
#define LZ4_RECORD_MAX  (64u << 10)     /* exclusive */
#define LZ4_HASH_BITS   15
#define LZ4_MIN_MATCH   4
#define LZ4_LAST_LIT    5               /* the format's: the end is literals */
#define LZ4_MATCH_LIMIT 12              /* and no match begins this near it */
#define LZ4_GOOD        64              /* long enough to stop looking */

typedef struct Lz4Enc {
    uint32_t head[1 << LZ4_HASH_BITS];  /* a position + 1 */
    uint32_t prev[LZ4_DICT + LZ4_RECORD_MAX];
    uint8_t win[LZ4_DICT + LZ4_RECORD_MAX];
} Lz4Enc;

static inline uint32_t lz4_hash(const uint8_t *p)
{
    return (uint32_t)ldl_he_p(p) * 2654435761u >> (32 - LZ4_HASH_BITS);
}

static inline void lz4_insert(Lz4Enc *z, uint32_t at)
{
    uint32_t *h = &z->head[lz4_hash(z->win + at)];

    z->prev[at] = *h;
    *h = at + 1;
}

/* The dictionary is in z->win. */
static void lz4_enc_dict(Lz4Enc *z)
{
    memset(z->head, 0, sizeof(z->head));
    for (uint32_t i = 0; i + LZ4_MIN_MATCH <= LZ4_DICT; i++) {
        lz4_insert(z, i);
    }
}

/* How far @a and @b, before it, are alike; @b's end is @end. */
static inline uint32_t lz4_alike(const uint8_t *a, const uint8_t *b,
                                 const uint8_t *end)
{
    const uint8_t *from = b;

    while (b + 8 <= end) {
        uint64_t d = ldq_le_p(a) ^ ldq_le_p(b);

        if (d) {
            return b - from + ctz64(d) / 8;
        }
        a += 8;
        b += 8;
    }
    while (b < end && *a == *b) {
        a++;
        b++;
    }
    return b - from;
}

/* The longest of the first @depth candidates for @at. */
static uint32_t lz4_match(const Lz4Enc *z, uint32_t at, const uint8_t *end,
                          int depth, uint32_t *off)
{
    const uint8_t *p = z->win + at;
    uint32_t best = LZ4_MIN_MATCH - 1;
    uint32_t c = z->head[lz4_hash(p)];

    for (; c && at - (c - 1) < LZ4_DICT && depth--; c = z->prev[c - 1]) {
        const uint8_t *q = z->win + c - 1;

        if (p + best < end && q[best] == p[best]
            && ldl_he_p(q) == ldl_he_p(p)) {
            uint32_t n = lz4_alike(q, p, end);

            if (n > best) {
                best = n;
                *off = at - (c - 1);
                if (n >= LZ4_GOOD) {
                    break;
                }
            }
        }
    }
    return best;
}

static uint8_t *lz4_len(uint8_t *o, uint32_t n)
{
    for (; n >= 255; n -= 255) {
        *o++ = 255;
    }
    *o++ = n;
    return o;
}

/*
 * The @len bytes at @in coded at @out, which has room for as many; their
 * size, or 0 if that would be no less.
 */
static size_t lz4_encode(Lz4Enc *z, uint8_t *out, const void *in, size_t len,
                         int depth)
{
    uint32_t at = LZ4_DICT, lit = at, added = at, off = 0;
    uint32_t end = at + len;
    const uint8_t *mend = z->win + end - LZ4_LAST_LIT;
    uint8_t *o = out;
    bool ok = true;

    if (len >= LZ4_RECORD_MAX || len <= LZ4_MATCH_LIMIT) {
        return 0;
    }
    memcpy(z->win + LZ4_DICT, in, len);
    while (at + LZ4_MATCH_LIMIT < end) {
        uint32_t n = lz4_match(z, at, mend, depth, &off), nlit;

        lz4_insert(z, added++);
        if (n < LZ4_MIN_MATCH) {
            at++;
            continue;
        }
        /* One that begins a byte later may be longer. */
        while (n < LZ4_GOOD && at + 1 + LZ4_MATCH_LIMIT < end) {
            uint32_t off2 = 0;
            uint32_t n2 = lz4_match(z, at + 1, mend, depth, &off2);

            if (n2 <= n + 1) {
                break;
            }
            lz4_insert(z, added++);
            n = n2;
            off = off2;
            at++;
        }
        nlit = at - lit;
        /* A token, the lengths' further bytes, the literals, the offset. */
        if (o - out + 1 + nlit / 255 + 1 + nlit + 2 + n / 255 + 1 >= len) {
            ok = false;
            break;
        }
        *o++ = MIN(nlit, 15) << 4 | MIN(n - LZ4_MIN_MATCH, 15);
        if (nlit >= 15) {
            o = lz4_len(o, nlit - 15);
        }
        memcpy(o, z->win + lit, nlit);
        o += nlit;
        stw_le_p(o, off);
        o += 2;
        if (n - LZ4_MIN_MATCH >= 15) {
            o = lz4_len(o, n - LZ4_MIN_MATCH - 15);
        }
        at += n;
        lit = at;
        for (; added < at; added++) {
            lz4_insert(z, added);
        }
    }
    while (added-- > LZ4_DICT) {
        z->head[lz4_hash(z->win + added)] = z->prev[added];
    }
    lit = end - lit;
    if (!ok || o - out + 1 + lit / 255 + 1 + lit >= len) {
        return 0;
    }
    *o++ = MIN(lit, 15) << 4;
    if (lit >= 15) {
        o = lz4_len(o, lit - 15);
    }
    memcpy(o, z->win + end - lit, lit);
    return o + lit - out;
}

/* A length's further bytes. */
static inline bool lz4_more(const uint8_t **in, const uint8_t *iend,
                            size_t *n)
{
    uint8_t b;

    do {
        if (*in == iend) {
            return false;
        }
        b = *(*in)++;
        *n += b;
    } while (b == 255);
    return true;
}

#define LZ4_SLACK   16

/*
 * The @ilen bytes at @in decoded to @len at @out, after which LZ4_SLACK
 * bytes may be written too, with LZ4_DICT bytes of @dict before them.
 * False unless it is exactly that long.  Stays within these, whatever @in
 * holds.
 */
static bool lz4_decode(uint8_t *out, size_t len, const uint8_t *in,
                       size_t ilen, const uint8_t *dict)
{
    const uint8_t *iend = in + ilen;
    uint8_t *o = out, *oend = out + len;

    while (in < iend) {
        uint8_t token = *in++;
        size_t n = token >> 4, off;

        if (n == 15 && !lz4_more(&in, iend, &n)) {
            return false;
        }
        if (n > iend - in || n > oend - o) {
            return false;
        }
        if (n <= 16 && iend - in >= 16) {
            memcpy(o, in, 16);
        } else {
            memcpy(o, in, n);
        }
        o += n;
        in += n;
        if (in == iend) {
            return o == oend;
        }

        if (iend - in < 2) {
            return false;
        }
        off = lduw_le_p(in);
        in += 2;
        n = token & 15;
        if (n == 15 && !lz4_more(&in, iend, &n)) {
            return false;
        }
        n += LZ4_MIN_MATCH;
        if (!off || n > oend - o || off > o - out + LZ4_DICT) {
            return false;
        }
        if (off > o - out) {
            size_t back = off - (o - out), m = MIN(n, back);
            const uint8_t *d = dict + LZ4_DICT - back;

            if (m <= 16 && back >= 16) {
                memcpy(o, d, 16);
            } else {
                memcpy(o, d, m);
            }
            o += m;
            n -= m;
            if (!n) {
                continue;
            }
        }
        if (off >= 16) {
            /* At most 15 bytes too many, within the slack. */
            for (uint8_t *e = o + n; o < e; o += 16) {
                memcpy(o, o - off, 16);
                if (e - o <= 16) {
                    o = e;
                    break;
                }
            }
        } else {
            for (; n; n--, o++) {
                *o = *(o - off);
            }
        }
    }
    return false;
}
