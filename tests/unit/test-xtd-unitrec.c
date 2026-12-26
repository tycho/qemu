/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Records of direct units (windows-user/unitrec.c): random units packed
 * and unpacked, at their own address and at others, and damaged records;
 * of 64-bit code and 32-bit, the latter's with moving fields.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "../../windows-user/unitrec.h"

#define HOST_BASE   0x180000000ull
#define HOST_SIZE   0x1000000u
#define NOP         0xd503201fu
#define B           0x14000000u
#define MOVZ        0xd2800000u     /* X-form */
#define MOVK        0xf2800000u
#define HW1         (1u << 21)

typedef struct Unit {
    XtdUnitView v;
    uint32_t *code;
    int32_t *l32[14];
    uint64_t *l64[4];
    uint8_t *len, *live, *bytes;
} Unit;

static uint64_t rnd64(void)
{
    return (uint64_t)g_test_rand_int() << 32 | (uint32_t)g_test_rand_int();
}

static int rnd(int lo, int hi)
{
    return g_test_rand_int_range(lo, hi + 1);
}

static void unit_free(Unit *u)
{
    g_free(u->code);
    for (int i = 0; i < 14; i++) {
        g_free(u->l32[i]);
    }
    for (int i = 0; i < 4; i++) {
        g_free(u->l64[i]);
    }
    g_free(u->len);
    g_free(u->live);
    g_free(u->bytes);
}

/* N words below MAX (each at most once if INCREASING, so N <= MAX). */
static int32_t *words(int n, int max, bool increasing)
{
    int32_t *a = g_new0(int32_t, n + 1);
    int k = 0;

    if (increasing) {
        for (int w = 0; w < max && k < n; w++) {
            if (rnd(0, max - w - 1) < n - k) {
                a[k++] = w;
            }
        }
    } else {
        for (; k < n; k++) {
            a[k] = rnd(0, max - 1);
        }
    }
    return a;
}

/*
 * Moving fields and what loads them, in 32-bit code that moves: addresses
 * in [LO, LO + 16 MiB), at 4-byte places of some instructions, up to three;
 * and words of U's code free of the lists' that load their upper halves.
 */
static void fields_make(Unit *u, int body, uint64_t lo)
{
    XtdUnitView *v = &u->v;
    g_autofree bool *used = g_new0(bool, body + 1);

    u->l32[9] = g_new(int32_t, 3 * v->insns);
    u->l32[10] = g_new(int32_t, body);
    u->l32[11] = g_new(int32_t, body);
    v->field_at = u->l32[9];
    v->half_at = u->l32[10];
    v->half_field = u->l32[11];
    if (!v->moves || !v->c32) {
        return;
    }
    for (int k = 0, at = 0; k < v->insns; at += u->len[k++]) {
        for (int i = at + 1; i + 4 <= at + u->len[k] && rnd(0, 1); i += 4) {
            u->l32[9][v->nfield++] = i;
            stl_le_p(u->bytes + i,
                     lo + (rnd(0, 9) ? rnd(0, 0xffffff) : rnd(0, 255) << 16));
        }
    }
    for (int k = 0; k < v->ndisp; k++) {
        used[v->disp_at[k]] = true;
    }
    for (int k = 0; k < v->nflt; k++) {
        used[v->flt_at[k]] = true;
    }
    for (int k = 0; k < v->nlink; k++) {
        used[v->link_word[k]] = true;
    }
    for (int w = 0; v->nfield && w + 1 < body; w++) {
        int f = rnd(0, v->nfield - 1), rd = rnd(0, 30);
        uint32_t x = ldl_le_p(u->bytes + u->l32[9][f]);

        if (used[w] || used[w + 1] || rnd(0, 3)) {
            continue;
        }
        if (x & 0xffff) {
            u->code[w++] = MOVZ | (x & 0xffff) << 5 | rd;
        }
        u->code[w] = (x & 0xffff ? MOVK : MOVZ) | HW1 | (x >> 16) << 5 | rd;
        u->l32[10][v->nhalf] = w;
        u->l32[11][v->nhalf++] = f;
    }
}

/*
 * A consistent unit at PC's page; one that moves if MOVES; of 32-bit code
 * if C32, its addresses all in [PC's page - 16 MiB, PC's page + 16 MiB).
 */
static void unit_make(Unit *u, uint64_t page, bool moves, bool c32)
{
    XtdUnitView *v = &u->v;
    int body = rnd(8, 300), pairs = rnd(0, 12), at;
    uint32_t off = rnd(0, 4000), start = off;

    memset(u, 0, sizeof(*u));
    v->moves = moves;
    v->c32 = c32;
    v->hflags = g_test_rand_int();
    v->insns = rnd(1, 200);
    u->l64[0] = g_new(uint64_t, v->insns);
    u->len = g_new(uint8_t, v->insns);
    for (int k = 0; k < v->insns; k++) {
        if (k && !rnd(0, 9)) {
            off += rnd(1, 40);
        }
        if (k && off + 15 > 8192) {
            v->insns = k;
            break;
        }
        u->l64[0][k] = page + off;
        u->len[k] = rnd(1, 15);
        off += u->len[k];
    }
    v->insn = u->l64[0];
    v->insn_len = u->len;
    v->lo = page + start;
    v->hi = page + off;
    v->pc = v->insn[rnd(0, v->insns - 1)];
    for (int k = 0; k < v->insns; k++) {
        v->nbytes += u->len[k];
    }
    v->bytes = u->bytes = g_malloc(v->nbytes);
    for (int i = 0; i < v->nbytes; i++) {
        u->bytes[i] = g_test_rand_int();
    }

    body += body & 1;
    v->words = body + 2 * pairs;
    u->code = g_new(uint32_t, v->words);
    for (int i = 0; i < v->words; i++) {
        u->code[i] = g_test_rand_int();
    }
    v->code = u->code;
    v->ndisp = rnd(0, 6);
    v->nflt = rnd(0, 6);
    v->nlink = rnd(0, 6);
    v->nrec = rnd(0, MIN(40, body));
    v->nland = rnd(0, 10);
    v->njoin = rnd(0, 10);
    v->disp_at = u->l32[0] = words(v->ndisp, body, false);
    v->flt_at = u->l32[1] = words(v->nflt, body, false);
    v->link_word = u->l32[2] = words(v->nlink, body, false);
    v->rec_at = u->l32[3] = words(v->nrec, body, true);
    v->rec_insn = u->l32[4] = words(v->nrec, v->insns, false);
    v->nstub = rnd(0, v->nrec);
    v->stub_rec = u->l32[12] = words(v->nstub, v->nrec, true);
    v->stub_word = u->l32[13] = words(v->nstub, body, false);
    v->land_word = u->l32[5] = words(v->nland, body, false);
    v->join_word = u->l32[6] = words(v->njoin, body, false);
    for (int k = 0; k < v->nlink; k++) {
        u->code[v->link_word[k]] = rnd(0, 1) ? NOP : B | rnd(0, 0x3ffffff);
    }
    for (int k = 0; k < v->ndisp; k++) {
        u->code[v->disp_at[k]] = B | rnd(0, 0x3ffffff);
    }
    for (int k = 0; k < v->nflt; k++) {
        u->code[v->flt_at[k]] = B | rnd(0, 0x3ffffff);
    }
    u->live = g_malloc(v->nrec + 1);
    for (int k = 0; k < v->nrec; k++) {
        u->live[k] = g_test_rand_int();
    }
    v->rec_live = u->live;
    v->link_rip = u->l64[1] = g_new(uint64_t, v->nlink + 1);
    v->land_rip = u->l64[2] = g_new(uint64_t, v->nland + 1);
    v->join_rip = u->l64[3] = g_new(uint64_t, v->njoin + 1);
    for (int k = 0; k < v->nlink; k++) {
        u->l64[1][k] = v->pc + (c32 ? rnd(-0xffffff, 0xffffff)
                                : (int32_t)g_test_rand_int());
        u->l64[1][k] |= rnd(0, 3) ? 0 : UNITREC_RIP_TAG;
    }
    for (int k = 0; k < v->nland; k++) {
        u->l64[2][k] = v->insn[rnd(0, v->insns - 1)];
    }
    for (int k = 0; k < v->njoin; k++) {
        u->l64[3][k] = v->insn[rnd(0, v->insns - 1)];
    }

    /* The pool: moving, the host's and constants. */
    v->pool_at = moves ? body : -1;
    v->mov_at = u->l32[7] = g_new(int32_t, pairs + 1);
    v->host_at = u->l32[8] = g_new(int32_t, pairs + 1);
    v->host_base = HOST_BASE;
    for (at = body; at < v->words; at += 2) {
        if (moves && rnd(0, 1)) {
            u->l32[7][v->nmov++] = at;
            if (c32) {
                /* An address, or an exit's tagged one. */
                u->code[at] = page + rnd(-0xffffff, 0xffffff);
                u->code[at + 1] = rnd(0, 3) ? 0 : UNITREC_RIP_TAG >> 32;
            }
        } else if (!rnd(0, 3)) {
            u->l32[8][v->nhost++] = at;
            u->code[at] = rnd(1, HOST_SIZE - 1);
            u->code[at + 1] = 0;
        }
    }
    v->nstop_unit = rnd(0, 20);
    v->nkept = rnd(0, 300);
    fields_make(u, body, page - 0x1000000);
}

/* The runs of V are its instructions, and no two meet. */
static void runs(const XtdUnitView *v)
{
    uint64_t pc, end = 0;
    size_t n, sum = 0;
    int k = 0, from = 0;

    while ((n = unitrec_run(v, &k, &pc))) {
        g_assert_cmpint(k, >, from);
        g_assert_cmphex(pc, ==, v->insn[from]);
        g_assert_cmphex(pc, !=, end);
        end = pc + n;
        g_assert_cmphex(end, ==, v->insn[k - 1] + v->insn_len[k - 1]);
        sum += n;
        from = k;
    }
    g_assert_cmpint(k, ==, v->insns);
    g_assert_cmpuint(sum, ==, v->nbytes);
}

/* W is U moved D bytes on. */
static void same(const Unit *u, const XtdUnitView *w, uint64_t d)
{
    const XtdUnitView *v = &u->v;
    g_autofree uint32_t *code = g_memdup2(v->code, 4 * v->words);
    g_autofree uint8_t *moved = g_memdup2(v->bytes, v->nbytes);

    g_assert_cmphex(w->pc, ==, v->pc + d);
    g_assert_cmphex(w->lo, ==, v->lo + d);
    g_assert_cmphex(w->hi, ==, v->hi + d);
    g_assert_cmphex(w->hflags, ==, v->hflags);
    g_assert_cmpint(w->moves, ==, v->moves);
#define SAME(x) g_assert_cmpint(w->x, ==, v->x)
    SAME(words);
    SAME(insns);
    SAME(nrec);
    SAME(nland);
    SAME(njoin);
    SAME(nlink);
    SAME(ndisp);
    SAME(nflt);
    SAME(nstub);
    SAME(nstop_unit);
    SAME(nkept);
    SAME(nmov);
    SAME(nhost);
    SAME(pool_at);
    SAME(nbytes);
    SAME(c32);
    SAME(nfield);
    SAME(nhalf);
#undef SAME
#define SAME(x, n) g_assert_cmpmem(w->x, (n) * sizeof(*w->x), \
                                   v->x, (n) * sizeof(*v->x))
    SAME(disp_at, v->ndisp);
    SAME(flt_at, v->nflt);
    SAME(link_word, v->nlink);
    SAME(rec_at, v->nrec);
    SAME(rec_insn, v->nrec);
    SAME(stub_rec, v->nstub);
    SAME(stub_word, v->nstub);
    SAME(land_word, v->nland);
    SAME(join_word, v->njoin);
    SAME(mov_at, v->nmov);
    SAME(host_at, v->nhost);
    SAME(insn_len, v->insns);
    SAME(rec_live, v->nrec);
    SAME(field_at, v->nfield);
    SAME(half_at, v->nhalf);
    SAME(half_field, v->nhalf);
#undef SAME
    for (int k = 0; k < v->insns; k++) {
        g_assert_cmphex(w->insn[k], ==, v->insn[k] + d);
    }
    for (int k = 0; k < v->nlink; k++) {
        g_assert_cmphex(w->link_rip[k], ==, v->link_rip[k] + d);
    }
    for (int k = 0; k < v->nland; k++) {
        g_assert_cmphex(w->land_rip[k], ==, v->land_rip[k] + d);
    }
    for (int k = 0; k < v->njoin; k++) {
        g_assert_cmphex(w->join_rip[k], ==, v->join_rip[k] + d);
    }
    for (int k = 0; k < v->nmov; k++) {
        unitrec_lit_add(code + v->mov_at[k], d);
    }
    for (int k = 0; k < v->nfield; k++) {
        stl_le_p(moved + v->field_at[k], ldl_le_p(moved + v->field_at[k]) + d);
    }
    g_assert_cmpmem(w->bytes, w->nbytes, moved, v->nbytes);
    for (int k = 0; k < v->nhalf; k++) {
        code[v->half_at[k]] += (uint32_t)(d >> 16) << 5;
    }
    g_assert_cmpmem(w->code, 4 * w->words, code, 4 * v->words);
    runs(w);
}

/* REC unpacked from and into buffers of just its size. */
static bool unpack(const uint8_t *rec, size_t len, uint64_t pc,
                   uint32_t hflags, size_t room_size, void **room,
                   uint8_t **own, XtdUnitView *v)
{
    *own = g_memdup2(rec, len);
    *room = g_malloc(room_size);
    return unitrec_unpack(*own, len, pc, hflags, HOST_BASE, HOST_SIZE, *room,
                          room_size, v);
}

static void test_roundtrip(void)
{
    for (int i = 0; i < 3000; i++) {
        bool moves = i & 1, c32 = i & 2;
        uint64_t page = c32 ? 0x1010000 + (rnd64() & 0x3ffff000)
                        : (rnd64() & 0x3ffffffff000ull) + 0x100000000ull;
        uint64_t d = !moves ? 0 : c32 ? rnd64() & 0xbdff0000
                     : rnd64() & 0xfffffff000ull;
        g_autofree uint8_t *rec = NULL, *rec2 = NULL, *own = NULL;
        g_autofree void *room = NULL;
        XtdUnitView w;
        size_t n;
        Unit u;

        unit_make(&u, page, moves, c32);
        n = unitrec_bound(&u.v);
        rec = g_malloc(n);
        n = unitrec_pack(&u.v, HOST_BASE, rec);
        g_assert_cmpuint(n, <=, unitrec_bound(&u.v));
        g_assert_cmpint(unitrec_moves(rec, n), ==, moves);
        g_assert_true(unpack(rec, n, u.v.pc + d, u.v.hflags,
                             unitrec_room(&u.v), &room, &own, &w));
        same(&u, &w, d);

        /* The record of the unit where it is now is the same. */
        rec2 = g_malloc(unitrec_bound(&w));
        g_assert_cmpmem(rec, n, rec2, unitrec_pack(&w, HOST_BASE, rec2));

        /* Not where an address of 32-bit code would be past 4 GiB. */
        if (moves && c32) {
            g_free(g_steal_pointer(&own));
            g_free(g_steal_pointer(&room));
            d = 0xffffff000ull - page;
            g_assert_false(unpack(rec, n, u.v.pc + d, u.v.hflags,
                                  unitrec_room(&u.v), &room, &own, &w));
        }
        unit_free(&u);
    }
}

static void test_damage(void)
{
    int accepted = 0;

    for (int i = 0; i < 400; i++) {
        g_autofree uint8_t *rec = NULL;
        size_t n;
        Unit u;

        unit_make(&u, i & 2 ? 0x70000000 : 0x7ff600000000ull, i & 1, i & 2);
        rec = g_malloc(unitrec_bound(&u.v));
        n = unitrec_pack(&u.v, HOST_BASE, rec);
        for (int k = 0; k < 400; k++) {
            g_autofree uint8_t *bad = g_memdup2(rec, n), *own = NULL;
            g_autofree void *room = NULL;
            size_t room_size = unitrec_room(&u.v) + rnd(0, 1) * 65536;
            size_t len = k < 200 ? n - 1 - (k < 100 ? k : rnd(0, n - 1)) : n;
            XtdUnitView w;

            if (k >= 200) {
                /* Most often in the counts, where it does the most. */
                for (int c = rnd(1, 4); c; c--) {
                    bad[rnd(0, rnd(0, 1) ? MIN(30, n - 1) : n - 1)] =
                        g_test_rand_int();
                }
            }
            if (unpack(bad, len, u.v.pc, 0, room_size, &room, &own, &w)) {
                g_autofree uint8_t *again = g_malloc(unitrec_bound(&w));

                /* Consistent all the same: whole, and it packs. */
                g_assert_cmpuint(len, ==, n);
                g_assert_cmpuint(unitrec_room(&w), <=, room_size);
                unitrec_pack(&w, HOST_BASE, again);
                accepted++;
            }
        }
        unit_free(&u);
    }
    g_test_message("%d damaged records accepted as other units", accepted);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/xtd-unitrec/roundtrip", test_roundtrip);
    g_test_add_func("/xtd-unitrec/damage", test_damage);
    return g_test_run();
}
