/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The compact form in which the translation cache's files keep a TB's
 * artifact (TCGCacheArt).  Included in tcg.c after tcg-cache.c.inc.
 *
 * About half of an artifact is what describes its code: the header, jump
 * slots and relocations, in fields wide enough for any value.  Nearly all
 * of them are small, or repeat the envelope's key.  The compact form has
 * narrow fields of fixed width, so that unpacking, which every hit does,
 * has little to decide.  An artifact with a value that doesn't fit has no
 * compact form, but for a relocation, which may be kept whole.
 *
 * In this order: PackHdr, the whole relocations and the constraints as
 * the artifact has them, the slots (PackSlot), the relocations (REL_*),
 * the acquire/release sites from the TB's pc (int16_t), padding to 8
 * bytes, and the artifact's tail as it is: from the guards on, the code
 * included.
 *
 * Unpacking is in place.  The store puts the stored bytes where they end
 * as the artifact will (tcg_store_stored), so the tail is never moved.
 * What is before it is expanded front to back, and, but for what is read
 * first, no part of it gets shorter: so nothing is overwritten unread.
 */

typedef struct PackHdr {
    uint32_t base;          /* the image's address, >> PACK_BASE_SHIFT */
    uint16_t hot, pool, cold;   /* lengths, / 4 */
    uint16_t search, ext_bytes;
    uint16_t size, icount;
    uint16_t jmp_call;
    uint16_t n_rel, n_acq;
    uint8_t jmp_cold, jmp_far;
    uint8_t flags;          /* the artifact's, and PACK_* */
    uint8_t nb_slots, n_ext, n_guard;
    uint8_t n_whole, n_con;
} PackHdr;
QEMU_BUILD_BUG_ON(sizeof(PackHdr) != 32);

/* After it with TCG_CACHE_ART_SMC: the artifact's fields. */
typedef struct PackSmc {
    uint32_t crc, stale;
    uint16_t len, check_end;
} PackSmc;
QEMU_BUILD_BUG_ON(sizeof(PackSmc) != 12);

#define PACK_BASE_SHIFT 16
#define PACK_FLAGS      0x0f    /* TCGCacheArt.flags */
#define PACK_LOOPS      0x10
#define PACK_EDGE_END   0x20
#define PACK_DEAD_IN    0x40

#define PACK_WHOLE_MAX  32
#define PACK_CON_MAX    TB_JMP_SLOTS

/* A place: its offset / 4, << 1, and whether it is in the cold part. */
#define PLACE_NONE      0xffff

typedef struct PackSlot {
    uint16_t reset, insn, cond;
    uint8_t dead, key;
} PackSlot;

/*
 * A relocation: its place in the low bits, its form, kind and value, the
 * sign in the lowest bit.  Form 0: the next of the whole ones.
 */
#define REL_PLACE_BITS  12
#define REL_FORM_BITS   4
#define REL_KIND_BITS   3
#define REL_VAL_BITS    13
#define REL_FORM_SHIFT  REL_PLACE_BITS
#define REL_KIND_SHIFT  (REL_FORM_SHIFT + REL_FORM_BITS)
#define REL_VAL_SHIFT   (REL_KIND_SHIFT + REL_KIND_BITS)
QEMU_BUILD_BUG_ON(REL_VAL_SHIFT + REL_VAL_BITS != 32);
QEMU_BUILD_BUG_ON(TCG_CAPF_NONE != 0);

/* What unpacking in place relies on. */
QEMU_BUILD_BUG_ON(sizeof(PackSlot) > sizeof(TCGCacheArtSlot));
QEMU_BUILD_BUG_ON(sizeof(uint32_t) > sizeof(TCGCacheArtRel));

static bool pack_place(uint32_t place, uint32_t *p)
{
    uint32_t off = place & ~TCG_CACHE_COLD_BIT;

    *p = off >> 1 | !!(place & TCG_CACHE_COLD_BIT);
    return !(off & 3) && *p < PLACE_NONE;
}

static inline uint32_t unpack_place(uint32_t p)
{
    QEMU_BUILD_BUG_ON(TCG_CACHE_COLD_BIT != 1u << 31);
    return (p >> 1) << 2 | p << 31;
}

static bool pack_rel(const TCGCacheArtRel *r, uint32_t *w)
{
    uint64_t v = r->val << 1 ^ -(r->val >> 63);
    uint32_t place;

    if (r->aux || !r->form || r->form >> REL_FORM_BITS
        || r->kind >> REL_KIND_BITS || v >> REL_VAL_BITS
        || !pack_place(r->site, &place) || place >> REL_PLACE_BITS) {
        *w = 0;
        return false;
    }
    *w = place | r->form << REL_FORM_SHIFT | r->kind << REL_KIND_SHIFT
         | (uint32_t)v << REL_VAL_SHIFT;
    return true;
}

static bool pack_slot(const TCGCacheArtSlot *s, PackSlot *p)
{
    uint32_t reset = PLACE_NONE, insn = PLACE_NONE, cond = PLACE_NONE;

    if ((s->reset != TB_JMP_OFFSET_INVALID && !pack_place(s->reset, &reset))
        || (s->insn != TB_JMP_OFFSET_INVALID && !pack_place(s->insn, &insn))
        || (s->cond && !pack_place(s->cond - 1, &cond))) {
        return false;
    }
    *p = (PackSlot) {
        .reset = reset, .insn = insn, .cond = cond,
        .dead = s->dead, .key = s->key,
    };
    return true;
}

/* The lengths before the tail, packed and not. */
static size_t pack_head(const PackHdr *p)
{
    return ROUND_UP(sizeof(*p)
                    + (p->flags & TCG_CACHE_ART_SMC ? sizeof(PackSmc) : 0)
                    + sizeof(TCGCacheArtRel) * p->n_whole
                    + sizeof(TCGCacheArtCon) * p->n_con
                    + sizeof(PackSlot) * p->nb_slots
                    + sizeof(uint32_t) * p->n_rel
                    + sizeof(int16_t) * p->n_acq, 8);
}

static size_t pack_full_head(const PackHdr *p)
{
    return sizeof(TCGCacheArt) + sizeof(TCGCacheArtSlot) * p->nb_slots
           + sizeof(TCGCacheArtRel) * p->n_rel
           + sizeof(TCGCacheArtCon) * p->n_con
           + sizeof(uint64_t) * p->n_acq;
}

/*
 * @art, of @len bytes, for @key, in its compact form at @out, which has
 * room for @len; the bytes used, or 0 if it has none that is shorter.
 */
static size_t tcg_cache_pack(void *out, const TCGStoreEnv *key,
                             const void *art, size_t len)
{
    TCGCacheArtView v;
    const TCGCacheArt *h;
    uint8_t *o = out;
    size_t whole = 0, head, full_head;
    uint64_t base;
    uint32_t w;
    PackHdr p;

    if (!tcg_cache_art_view(art, len, &v)) {
        return 0;
    }
    h = v.h;
    base = h->pc - key->rva;
    for (int i = 0; i < h->n_rel; i++) {
        whole += !pack_rel(&v.rel[i], &w);
    }
    if (h->cs_base != key->cs_base || h->tb_flags != key->flags
        || h->cflags != key->cflags
        || base & MAKE_64BIT_MASK(0, PACK_BASE_SHIFT)
        || base >> PACK_BASE_SHIFT > UINT32_MAX
        || (h->hot_len | h->pool_off | h->cold_len) & 3
        || h->hot_len / 4 > UINT16_MAX || h->cold_len / 4 > UINT16_MAX
        || h->search_len > UINT16_MAX || h->ext_bytes > UINT16_MAX
        || h->n_con > PACK_CON_MAX || whole > PACK_WHOLE_MAX
        || h->n_ext > UINT8_MAX || h->n_guard > UINT8_MAX
        || h->nb_slots > UINT8_MAX || h->flags & ~PACK_FLAGS
        || h->smc_check_end > UINT16_MAX) {
        return 0;
    }
    p = (PackHdr) {
        .base = base >> PACK_BASE_SHIFT, .hot = h->hot_len / 4,
        .pool = h->pool_off / 4, .cold = h->cold_len / 4,
        .search = h->search_len, .ext_bytes = h->ext_bytes,
        .size = h->size, .icount = h->icount, .jmp_call = h->jmp_call,
        .n_rel = h->n_rel, .n_acq = h->n_acq, .jmp_cold = h->jmp_cold,
        .jmp_far = h->jmp_far,
        .flags = h->flags | (h->loops ? PACK_LOOPS : 0)
                 | (h->edge_end ? PACK_EDGE_END : 0)
                 | (h->chain_dead_in ? PACK_DEAD_IN : 0),
        .nb_slots = h->nb_slots, .n_ext = h->n_ext, .n_guard = h->n_guard,
        .n_whole = whole, .n_con = h->n_con,
    };
    head = pack_head(&p);
    full_head = pack_full_head(&p);
    if (head >= full_head || full_head > len) {
        return 0;
    }

    memset(out, 0, head);
    memcpy(o, &p, sizeof(p));
    o += sizeof(p);
    if (h->flags & TCG_CACHE_ART_SMC) {
        PackSmc smc = {
            .crc = h->smc_crc, .stale = h->smc_stale, .len = h->smc_len,
            .check_end = h->smc_check_end,
        };

        memcpy(o, &smc, sizeof(smc));
        o += sizeof(smc);
    }
    for (int i = 0; i < h->n_rel; i++) {
        if (!pack_rel(&v.rel[i], &w)) {
            memcpy(o, &v.rel[i], sizeof(v.rel[i]));
            o += sizeof(v.rel[i]);
        }
    }
    memcpy(o, v.con, sizeof(*v.con) * h->n_con);
    o += sizeof(*v.con) * h->n_con;
    for (int i = 0; i < h->nb_slots; i++) {
        PackSlot s;

        if (!pack_slot(&v.slot[i], &s)) {
            return 0;
        }
        memcpy(o, &s, sizeof(s));
        o += sizeof(s);
    }
    for (int i = 0; i < h->n_rel; i++) {
        pack_rel(&v.rel[i], &w);
        memcpy(o, &w, sizeof(w));
        o += sizeof(w);
    }
    for (int i = 0; i < h->n_acq; i++) {
        int64_t d = v.acq[i] - h->pc;
        int16_t d16 = d;

        if (d != d16) {
            return 0;
        }
        memcpy(o, &d16, sizeof(d16));
        o += sizeof(d16);
    }
    memcpy((uint8_t *)out + head, (const uint8_t *)art + full_head,
           len - full_head);
    return head + len - full_head;
}

/*
 * The compact form that follows @env, at tcg_store_stored(), made the
 * artifact @env is for.  False if it isn't one of @env->full bytes.
 * Checks what it needs to stay within those; what the artifact holds is
 * its validation's to check.
 */
static bool tcg_cache_unpack(TCGStoreEnv *env)
{
    size_t full = env->full, len = env->len - sizeof(*env);
    const uint8_t *in = tcg_store_stored(env);
    TCGCacheArt *h = (void *)(env + 1);
    TCGCacheArtRel whole[PACK_WHOLE_MAX];
    TCGCacheArtCon con[PACK_CON_MAX];
    TCGCacheArtSlot *slot = (void *)(h + 1);
    TCGCacheArtRel *rel;
    uint64_t *acq;
    PackHdr p;
    PackSmc smc = { };
    int n_whole = 0;
    uint64_t pc;

    if (len < sizeof(p)) {
        return false;
    }
    memcpy(&p, in, sizeof(p));
    if (pack_head(&p) > len || pack_full_head(&p) > full
        || len - pack_head(&p) != full - pack_full_head(&p)
        || p.n_whole > PACK_WHOLE_MAX || p.n_con > PACK_CON_MAX) {
        return false;
    }
    in += sizeof(p);
    if (p.flags & TCG_CACHE_ART_SMC) {
        memcpy(&smc, in, sizeof(smc));
        in += sizeof(smc);
    }
    if (p.n_whole | p.n_con) {
        memcpy(whole, in, sizeof(whole[0]) * p.n_whole);
        in += sizeof(whole[0]) * p.n_whole;
        memcpy(con, in, sizeof(con[0]) * p.n_con);
        in += sizeof(con[0]) * p.n_con;
    }

    pc = env->rva + ((uint64_t)p.base << PACK_BASE_SHIFT);
    *h = (TCGCacheArt) {
        .magic = TCG_CACHE_MAGIC, .len = full, .version = TCG_CACHE_VERSION,
        .flags = p.flags & PACK_FLAGS, .nb_slots = p.nb_slots,
        .n_rel = p.n_rel, .n_con = p.n_con, .n_acq = p.n_acq,
        .n_ext = p.n_ext, .size = p.size, .icount = p.icount,
        .jmp_call = p.jmp_call, .jmp_cold = p.jmp_cold,
        .jmp_far = p.jmp_far, .loops = !!(p.flags & PACK_LOOPS),
        .edge_end = !!(p.flags & PACK_EDGE_END),
        .chain_dead_in = !!(p.flags & PACK_DEAD_IN),
        .tb_flags = env->flags, .cflags = env->cflags, .pc = pc,
        .cs_base = env->cs_base, .hot_len = 4 * p.hot,
        .pool_off = 4 * p.pool, .cold_len = 4 * p.cold,
        .search_len = p.search, .ext_bytes = p.ext_bytes,
        .n_guard = p.n_guard, .smc_crc = smc.crc, .smc_len = smc.len,
        .smc_stale = smc.stale, .smc_check_end = smc.check_end,
    };
    for (int i = 0; i < p.nb_slots; i++) {
        PackSlot s;

        memcpy(&s, in, sizeof(s));
        in += sizeof(s);
        slot[i] = (TCGCacheArtSlot) {
            .reset = s.reset == PLACE_NONE ? TB_JMP_OFFSET_INVALID
                                           : unpack_place(s.reset),
            .insn = s.insn == PLACE_NONE ? TB_JMP_OFFSET_INVALID
                                         : unpack_place(s.insn),
            .cond = s.cond == PLACE_NONE ? 0 : unpack_place(s.cond) + 1,
            .dead = s.dead, .key = s.key,
        };
    }
    rel = (void *)(slot + p.nb_slots);
    for (int i = 0; i < p.n_rel; i++) {
        uint32_t w, form, v;

        memcpy(&w, in, sizeof(w));
        in += sizeof(w);
        form = extract32(w, REL_FORM_SHIFT, REL_FORM_BITS);
        if (unlikely(!form)) {
            if (n_whole == p.n_whole) {
                return false;
            }
            rel[i] = whole[n_whole++];
            continue;
        }
        v = w >> REL_VAL_SHIFT;
        rel[i] = (TCGCacheArtRel) {
            .site = unpack_place(extract32(w, 0, REL_PLACE_BITS)),
            .form = form,
            .kind = extract32(w, REL_KIND_SHIFT, REL_KIND_BITS),
            .val = (uint64_t)(v >> 1) ^ -(uint64_t)(v & 1),
        };
    }
    acq = (void *)(rel + p.n_rel);
    if (p.n_con) {
        memcpy(acq, con, sizeof(con[0]) * p.n_con);
        acq = (void *)((uint8_t *)acq + sizeof(con[0]) * p.n_con);
    }
    for (int i = 0; i < p.n_acq; i++) {
        int16_t d;

        memcpy(&d, in, sizeof(d));
        in += sizeof(d);
        acq[i] = pc + d;
    }
    env->method = TCG_STORE_RAW;
    env->len = sizeof(*env) + full;
    return n_whole == p.n_whole;
}
