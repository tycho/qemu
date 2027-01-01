/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Translation artifacts in files (tcg-cache.h): the validator an artifact
 * read from a file passes before anything in it is used.  Included at the
 * end of tcg.c, after tcg-cache.c.inc, for the back end's decode and zero.
 *
 * Files are untrusted.  What reads them (tcg-cache-store.c) has checked an
 * artifact's length, key and checksum, and copied it out.  The validator
 * checks that it is well formed: every count and length has a hard limit.
 * It can't check that its code does what its guest bytes say, which the
 * directory's ownership vouches for.
 */

#include "qemu/xxh3.h"
#include "tcg/insn-start-words.h"

uint8_t tcg_cache_fingerprint[16];
bool (*tcg_cache_insn_ok)(const uint64_t *data, bool pcrel);
const uint64_t *tcg_cache_insn_bad;
int tcg_cache_insn_nbad;

/* XXH64 (Yann Collet's xxHash, 64-bit), for checksums and identities. */
#define XXH_P1 0x9E3779B185EBCA87ull
#define XXH_P2 0xC2B2AE3D27D4EB4Full
#define XXH_P3 0x165667B19E3779F9ull
#define XXH_P4 0x85EBCA77C2B2AE63ull
#define XXH_P5 0x27D4EB2F165667C5ull

static uint64_t xxh_round(uint64_t acc, uint64_t in)
{
    acc += in * XXH_P2;
    acc = rol64(acc, 31);
    return acc * XXH_P1;
}

static uint64_t xxh_merge(uint64_t acc, uint64_t v)
{
    acc ^= xxh_round(0, v);
    return acc * XXH_P1 + XXH_P4;
}

uint64_t tcg_cache_hash64(uint64_t seed, const void *data, size_t len)
{
    const uint8_t *p = data, *end = p + len;
    uint64_t h;

    if (len >= 32) {
        uint64_t v1 = seed + XXH_P1 + XXH_P2, v2 = seed + XXH_P2;
        uint64_t v3 = seed, v4 = seed - XXH_P1;

        do {
            v1 = xxh_round(v1, ldq_le_p(p));
            v2 = xxh_round(v2, ldq_le_p(p + 8));
            v3 = xxh_round(v3, ldq_le_p(p + 16));
            v4 = xxh_round(v4, ldq_le_p(p + 24));
            p += 32;
        } while (p + 32 <= end);
        h = rol64(v1, 1) + rol64(v2, 7) + rol64(v3, 12) + rol64(v4, 18);
        h = xxh_merge(h, v1);
        h = xxh_merge(h, v2);
        h = xxh_merge(h, v3);
        h = xxh_merge(h, v4);
    } else {
        h = seed + XXH_P5;
    }
    h += len;
    for (; p + 8 <= end; p += 8) {
        h ^= xxh_round(0, ldq_le_p(p));
        h = rol64(h, 27) * XXH_P1 + XXH_P4;
    }
    if (p + 4 <= end) {
        h ^= (uint64_t)ldl_le_p(p) * XXH_P1;
        h = rol64(h, 23) * XXH_P2 + XXH_P3;
        p += 4;
    }
    for (; p < end; p++) {
        h ^= *p * XXH_P5;
        h = rol64(h, 11) * XXH_P1;
    }
    h ^= h >> 33;
    h *= XXH_P2;
    h ^= h >> 29;
    h *= XXH_P3;
    return h ^ (h >> 32);
}

static const char *const tcg_cache_v_names[TCG_CACHE_V_MAX] = {
    [TCG_CACHE_V_OK] = "ok",
    [TCG_CACHE_V_HEADER] = "header",
    [TCG_CACHE_V_LIMIT] = "limit",
    [TCG_CACHE_V_SPAN] = "span",
    [TCG_CACHE_V_EXTENT] = "extent",
    [TCG_CACHE_V_REL_ORDER] = "rel-order",
    [TCG_CACHE_V_REL_FORM] = "rel-form",
    [TCG_CACHE_V_REL_SITE] = "rel-site",
    [TCG_CACHE_V_REL_CANON] = "rel-canon",
    [TCG_CACHE_V_REL_TARGET] = "rel-target",
    [TCG_CACHE_V_SLOT] = "slot",
    [TCG_CACHE_V_CON] = "constraint",
    [TCG_CACHE_V_UNWIND] = "unwind",
    [TCG_CACHE_V_LAZY] = "lazy",
    [TCG_CACHE_V_KEY] = "key",
    [TCG_CACHE_V_CHECK] = "checksum",
    [TCG_CACHE_V_FAULT] = "fault",
    [TCG_CACHE_V_INSN] = "insn-state",
};

const char *tcg_cache_v_name(int v)
{
    return v >= 0 && v < TCG_CACHE_V_MAX ? tcg_cache_v_names[v] : "?";
}

/* The validator. */

typedef struct ValParts {
    const uint8_t *hot, *cold;
    uint32_t hot_len, cold_len;
    uint32_t code_len;      /* the hot part's code, before its pool */
} ValParts;

#ifdef TCG_TARGET_HAS_CACHE
/*
 * A place where code executes: @need bytes of instructions in the hot
 * part's code (not its pool) or in the cold part.  Slot templates, reset
 * labels, trampolines and conditional branches must be such places.
 */
static const uint8_t *val_code(const ValParts *vp, uint32_t place,
                               uint32_t need)
{
    uint32_t off = place & ~TCG_CACHE_COLD_BIT;
    bool cold = place & TCG_CACHE_COLD_BIT;
    uint32_t len = cold ? vp->cold_len : vp->code_len;

    if ((off & 3) || need == 0 || off > len || need > len - off) {
        return NULL;
    }
    return (cold ? vp->cold : vp->hot) + off;
}

/*
 * A place's bytes: @need of them inside its part, or with @end, a place
 * up to the part's end itself (a label there; @need 0).
 */
static const uint8_t *val_place(const ValParts *vp, uint32_t place,
                                uint32_t need, bool end)
{
    uint32_t off = place & ~TCG_CACHE_COLD_BIT;
    bool cold = place & TCG_CACHE_COLD_BIT;
    uint32_t len = cold ? vp->cold_len : vp->hot_len;

    if (off > len || need > len - off || (!end && need == 0)) {
        return NULL;
    }
    return (cold ? vp->cold : vp->hot) + off;
}

/* The bytes a form patches. */
static uint32_t val_form_len(int form, uint16_t aux)
{
    switch (form) {
    case TCG_CAPF_B26:
    case TCG_CAPF_BCOND19:
    case TCG_CAPF_TBZ14:
    case TCG_CAPF_LDRLIT19:
    case TCG_CAPF_ADR21:
    case TCG_CAPF_ADRP:
    case TCG_CAPF_REL32:
        return 4;
    case TCG_CAPF_ADRP_ADD:
    case TCG_CAPF_ADRP_LDR:
    case TCG_CAPF_POOL64:
        return 8;
    case TCG_CAPF_MOVW:
        return 4 * ctpop32(aux & TCG_CAP_MOVW_MASK);
    default:
        return 0;
    }
}

static bool val_aux_ok(int form, uint16_t aux)
{
    if (form != TCG_CAPF_MOVW) {
        return aux == 0;
    }
    if (aux & ~(TCG_CAP_MOVW_MASK | TCG_CAP_MOVW_MOVN | TCG_CAP_MOVW_X)
        || !(aux & TCG_CAP_MOVW_MASK)) {
        return false;
    }
    return (aux & TCG_CAP_MOVW_X) || !(aux & TCG_CAP_MOVW_MASK & ~3);
}

#define VAL_NOP     0xd503201f
#define VAL_BR_X16  0xd61f0200
#define VAL_BTI_J   0xd503249f

static bool val_is_branch(uint32_t insn)
{
    return (insn & 0xfc000000) == 0x14000000 || insn == VAL_NOP;
}

/* A bounded signed LEB128, as encode_sleb128 writes it (64-bit). */
static bool val_sleb(const uint8_t **pp, const uint8_t *end, int64_t *out)
{
    const uint8_t *p = *pp;
    uint64_t val = 0;
    int byte, shift = 0;

    do {
        if (p == end || shift > 63) {
            return false;
        }
        byte = *p++;
        /* The tenth byte holds bit 63 alone: 0x00 or 0x7f, and ends it. */
        if (shift == 63 && byte != 0x00 && byte != 0x7f) {
            return false;
        }
        val |= (uint64_t)(byte & 0x7f) << shift;
        shift += 7;
    } while (byte & 0x80);
    if (shift < 64 && (byte & 0x40)) {
        val |= -(uint64_t)1 << shift;
    }
    *pp = p;
    *out = val;
    return true;
}

#define VAL_MAX_LAZY_MAPS 4096

/*
 * The globals a lazy-writeback record may name: each TCG global whose
 * memory base is a fixed register, as (base register, offset, type),
 * sorted.  Built once the target's globals exist, before anything is
 * translated, and immutable after, so that a check in fault context reads
 * it without a lock.
 */
typedef struct ValWbGlobal {
    int64_t ofs;
    uint8_t base, type;
} ValWbGlobal;

static ValWbGlobal val_wb_table[TCG_MAX_TEMPS];
static int val_wb_n, val_wb_nb_globals;
static bool val_wb_built;

static int val_wb_cmp(const ValWbGlobal *a, const ValWbGlobal *b)
{
    if (a->base != b->base) {
        return a->base < b->base ? -1 : 1;
    }
    if (a->ofs != b->ofs) {
        return a->ofs < b->ofs ? -1 : 1;
    }
    return a->type < b->type ? -1 : a->type > b->type;
}

static int val_wb_sort(const void *a, const void *b)
{
    return val_wb_cmp(a, b);
}

void tcg_cache_wb_init(void)
{
    TCGContext *s = &tcg_init_ctx;
    int n = 0;

    if (qatomic_load_acquire(&val_wb_built)) {
        return;
    }
    for (int i = 0; i < s->nb_globals; i++) {
        const TCGTemp *ts = &s->temps[i];

        /*
         * A pinned scalar global's slot too: with tcg_flagdesc a
         * writeback list may describe its value (ldst_record_writeback).
         */
        if ((ts->kind == TEMP_GLOBAL
             || (ts->kind == TEMP_FIXED && ts->pinned
                 && ts->base_type <= TCG_TYPE_I64))
            && ts->mem_base && ts->mem_base->kind == TEMP_FIXED) {
            val_wb_table[n++] = (ValWbGlobal) {
                .ofs = ts->mem_offset,
                .base = ts->mem_base->reg,
                .type = ts->type,
            };
        }
    }
    qsort(val_wb_table, n, sizeof(val_wb_table[0]), val_wb_sort);
    val_wb_n = n;
    val_wb_nb_globals = s->nb_globals;
    qatomic_store_release(&val_wb_built, true);
}

#ifdef CONFIG_USER_ONLY
/* A lazy-writeback record must name a global, with its type. */
static bool val_wb_global(unsigned base, int64_t ofs, unsigned type)
{
    ValWbGlobal key = { .ofs = ofs, .base = base, .type = type };
    int lo = 0, hi;

    if (!qatomic_load_acquire(&val_wb_built)) {
        return false;
    }
    hi = val_wb_n;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        int c = val_wb_cmp(&key, &val_wb_table[mid]);

        if (c == 0) {
            return true;
        }
        if (c < 0) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    return false;
}
#endif

/*
 * The unwind rows, then (tcg_lazysync_user) the lazy-sync map: @search_len
 * bytes at @search, for @icount insns of a TB at @pc with @cflags, whose
 * host offsets lie below @code_len.  Reads nothing but its arguments,
 * the target's row check and the writeback table, and allocates nothing,
 * so that it may run in a host signal handler; @quiet in that case, which
 * prints nothing.
 */
static int val_unwind(const uint8_t *search, uint32_t search_len,
                      uint32_t icount, uint32_t cflags, uint64_t pc,
                      uint32_t code_len, bool quiet)
{
    const uint8_t *p = search, *end = p + search_len;
    int64_t x, host = 0;

    uint64_t data[INSN_START_WORDS] = { };

    if (!tcg_cache_insn_ok) {
        return TCG_CACHE_V_UNWIND;
    }
    if (!(cflags & CF_PCREL)) {
        data[0] = pc;
    }
    for (int i = 0; i < icount; i++) {
        /* Each row as cpu_unwind_data_from_tb rebuilds it, for the target. */
        for (int j = 0; j < INSN_START_WORDS; j++) {
            if (!val_sleb(&p, end, &x)) {
                return TCG_CACHE_V_UNWIND;
            }
            data[j] += x;
        }
        if (!tcg_cache_insn_ok(data, cflags & CF_PCREL)) {
            if (!quiet && tcg_cache_debug) {
                fprintf(stderr, "insn-state: pc %" PRIx64 " row %d: %" PRIx64
                        " %" PRIx64 " %" PRIx64 "\n", pc, i, data[0],
                        data[1], data[2]);
            }
            return TCG_CACHE_V_INSN;
        }
        if (!val_sleb(&p, end, &x) || x < 0 || x > code_len - host) {
            return TCG_CACHE_V_UNWIND;
        }
        host += x;
    }
#ifdef CONFIG_USER_ONLY
    if (tcg_lazysync_user) {
        int64_t n;

        if (!val_sleb(&p, end, &n) || n < 0 || n > VAL_MAX_LAZY_MAPS) {
            return TCG_CACHE_V_LAZY;
        }
        for (int64_t i = 0; i < n; i++) {
            int64_t start, len, nb_wb;

            if (!val_sleb(&p, end, &start) || !val_sleb(&p, end, &len)
                || !val_sleb(&p, end, &nb_wb) || start < 0 || len < 0
                || start > code_len || len > code_len - start
                || nb_wb < 0 || nb_wb > val_wb_nb_globals) {
                return TCG_CACHE_V_LAZY;
            }
            for (int64_t j = 0; j < nb_wb; j++) {
                unsigned reg, base, type;
                int64_t ofs, val;
                bool is_const;

                if (end - p < 3) {
                    return TCG_CACHE_V_LAZY;
                }
                reg = p[0];
                base = p[1];
                type = p[2];
                p += 3;
                is_const = reg == TCG_CACHE_LAZY_WB_CONST;
                if (!val_sleb(&p, end, &ofs)
                    || (!is_const && reg >= TCG_TARGET_NB_REGS)
                    || base >= TCG_TARGET_NB_REGS
                    || (type != TCG_TYPE_I32 && type != TCG_TYPE_I64
                        && type != TCG_TYPE_V64 && type != TCG_TYPE_V128)
                    || (is_const && type != TCG_TYPE_I32
                        && type != TCG_TYPE_I64)
                    || !val_wb_global(base, ofs, type)) {
                    return TCG_CACHE_V_LAZY;
                }
                if (is_const && !val_sleb(&p, end, &val)) {
                    return TCG_CACHE_V_LAZY;
                }
            }
        }
    }
#endif
    return p == end ? TCG_CACHE_V_OK : TCG_CACHE_V_UNWIND;
}

/* @v in exactly @n bytes of SLEB128 at @p, if it fits. */
static bool val_sleb_put(uint8_t *p, int n, int64_t v)
{
    if (n < 1 || n > 9 || v < -((int64_t)1 << (7 * n - 1))
        || v >= ((int64_t)1 << (7 * n - 1))) {
        return false;
    }
    for (int i = 0; i < n - 1; i++) {
        p[i] = ((uint64_t)v >> (7 * i) & 0x7f) | 0x80;
    }
    p[n - 1] = (uint64_t)v >> (7 * (n - 1)) & 0x7f;
    return true;
}

bool tcg_cache_unwind_damage(uint8_t *search, uint32_t len, uint32_t icount,
                             int kind)
{
    const uint8_t *p = search, *end = search + len;
    int64_t x;

    switch (kind) {
    case TCG_CACHE_DAMAGE_TRUNCATED:
        if (!len) {
            return false;
        }
        search[len - 1] |= 0x80;
        return true;
    case TCG_CACHE_DAMAGE_OVERLONG:
        if (len < 10) {
            return false;
        }
        memset(search, 0x80, 10);
        return true;
    case TCG_CACHE_DAMAGE_ROW:
        /* The first row's second word, as a value the target refuses. */
        if (INSN_START_WORDS < 2 || !val_sleb(&p, end, &x)) {
            return false;
        }
        {
            uint8_t *w = search + (p - search);

            if (!val_sleb(&p, end, &x)) {
                return false;
            }
            for (int i = 0; i < tcg_cache_insn_nbad; i++) {
                if (val_sleb_put(w, p - w, tcg_cache_insn_bad[i])) {
                    return true;
                }
            }
        }
        return false;
    case TCG_CACHE_DAMAGE_WB:
        /* The first writeback record's type, as one no global has. */
        for (uint32_t i = 0; i < icount * (INSN_START_WORDS + 1); i++) {
            if (!val_sleb(&p, end, &x)) {
                return false;
            }
        }
        {
            int64_t n, start, l, nb_wb;

            if (!tcg_lazysync_user || !val_sleb(&p, end, &n)) {
                return false;
            }
            for (int64_t i = 0; i < n; i++) {
                if (!val_sleb(&p, end, &start) || !val_sleb(&p, end, &l)
                    || !val_sleb(&p, end, &nb_wb)) {
                    return false;
                }
                if (nb_wb > 0 && end - p >= 3) {
                    uint8_t *t = search + (p - search) + 2;

                    *t = *t == TCG_TYPE_I32 ? TCG_TYPE_I64
                         : *t == TCG_TYPE_I64 ? TCG_TYPE_I32
                         : *t == TCG_TYPE_V64 ? TCG_TYPE_V128 : TCG_TYPE_V64;
                    return true;
                }
            }
        }
        return false;
    }
    return false;
}

/* Every check, or (!@unwind) all but the unwind data's. */
static int val_artifact(const void *art, size_t len, bool unwind)
{
    TCGCacheArtView v;
    const TCGCacheArt *h;
    ValParts vp;
    uintptr_t img_lo, img_hi;
    uint64_t page_off, span_last;
    uint32_t total = 0, prev_end = 0, slots_mask, con_need = 0, con_seen = 0;
    size_t tbsz;

    if (len > TCG_CACHE_ART_MAX || !tcg_cache_art_view(art, len, &v)) {
        return TCG_CACHE_V_HEADER;
    }
    h = v.h;
    if (h->flags & TCG_CACHE_ART_SMC
        ? (!h->smc_len || h->smc_len > h->size || !h->smc_check_end
           || h->smc_check_end > h->pool_off || h->smc_check_end & 3
           || h->smc_stale & 3
           || (h->smc_stale & ~TCG_CACHE_COLD_BIT)
              >= (h->smc_stale & TCG_CACHE_COLD_BIT ? h->cold_len
                                                    : h->pool_off))
        : (h->smc_crc || h->smc_len || h->smc_stale || h->smc_check_end)) {
        return TCG_CACHE_V_HEADER;
    }
    if (h->pad[0] || h->pad[1] || h->pad[2]
        || h->flags & ~(TCG_CACHE_ART_SPLIT | TCG_CACHE_ART_PAGE2
                        | TCG_CACHE_ART_SMC)
        || h->loops > 1 || h->edge_end > 1 || h->chain_dead_in > 1
        || h->hot_len == 0 || (h->hot_len & 3) || (h->pool_off & 3)
        || (h->cold_len & 3)
        || (!(h->flags & TCG_CACHE_ART_SPLIT) && h->cold_len)) {
        return TCG_CACHE_V_HEADER;
    }
    if (h->n_ext == 0 || h->n_ext > TCG_CACHE_MAX_EXT
        || h->n_rel > TCG_CACHE_MAX_REL || h->n_con > TB_JMP_SLOTS
        || h->n_acq > TCG_CACHE_MAX_ACQ
        || h->n_guard > TCG_CACHE_MAX_GUARD || h->icount == 0
        || h->icount > TCG_MAX_INSNS) {
        return TCG_CACHE_V_LIMIT;
    }
    for (int i = 0; i < h->n_guard; i++) {
        if ((v.guard[i].size != 4 && v.guard[i].size != 8) || v.guard[i].pad) {
            return TCG_CACHE_V_LIMIT;
        }
    }
    tbsz = tb_struct_size(h->nb_slots);
    slots_mask = (1u << h->nb_slots) - 1;
    if ((h->jmp_call & ~(slots_mask | TB_JMP_RET_LANDING))
        || (h->jmp_cold & ~slots_mask) || (h->jmp_far & ~slots_mask)) {
        return TCG_CACHE_V_SLOT;
    }

    /* The span: within the head's page and the next. */
    page_off = h->pc & ~TARGET_PAGE_MASK;
    span_last = page_off + h->size - 1;
    if (h->size == 0 || span_last >= 2 * TARGET_PAGE_SIZE
        || (span_last >= TARGET_PAGE_SIZE)
           != !!(h->flags & TCG_CACHE_ART_PAGE2)) {
        return TCG_CACHE_V_SPAN;
    }

    /* Extents: sorted, apart, adding up, covering the first insn. */
    {
        bool head = false;

        for (int i = 0; i < h->n_ext; i++) {
            const TCGCacheArtExt *e = &v.ext[i];

            if (e->len == 0 || (i && e->off <= prev_end)
                || e->off + e->len > 2 * TARGET_PAGE_SIZE) {
                return TCG_CACHE_V_EXTENT;
            }
            head |= e->off <= page_off && page_off < e->off + e->len;
            prev_end = e->off + e->len;
            total += e->len;
        }
        if (!head || total != h->ext_bytes) {
            return TCG_CACHE_V_EXTENT;
        }
    }

    vp = (ValParts){ v.hot, v.cold, h->hot_len, h->cold_len, h->pool_off };
    tcg_cache_image(&img_lo, &img_hi);

    /* Relocations: sorted, apart, decoding as their forms, canonical. */
    {
        uint64_t last_end = 0;

        for (int i = 0; i < h->n_rel; i++) {
            const TCGCacheArtRel *r = &v.rel[i];
            uint32_t need = val_form_len(r->form, r->aux);
            uint64_t site = r->site, at;
            const uint8_t *p;
            uint8_t canon[16];
            uintptr_t dummy;
            uintptr_t res;

            if (need == 0 || !val_aux_ok(r->form, r->aux)) {
                return TCG_CACHE_V_REL_FORM;
            }
            at = (site & TCG_CACHE_COLD_BIT ? 1ull << 32 : 0)
                 + (site & ~TCG_CACHE_COLD_BIT);
            if (i && at < last_end) {
                return TCG_CACHE_V_REL_ORDER;
            }
            last_end = at + need;
            p = val_place(&vp, r->site, need, false);
            if (!p || (site & 3)
                || (r->form == TCG_CAPF_POOL64 && (site & 7))) {
                return TCG_CACHE_V_REL_SITE;
            }
            memcpy(canon, p, need);
            tcg_cache_zero(canon, r->form, r->aux);
            if (memcmp(canon, p, need)) {
                return TCG_CACHE_V_REL_CANON;
            }
            if (!tcg_cache_decode(p, 0, r->form, r->aux, &dummy)) {
                return TCG_CACHE_V_REL_FORM;
            }
            switch (r->kind) {
            case TCG_CAP_ABS:
                break;
            case TCG_CAP_HELPER:
                res = tcg_cache_anchor() + r->val;
                if (img_lo == img_hi || res < img_lo || res >= img_hi) {
                    return TCG_CACHE_V_REL_TARGET;
                }
                break;
            case TCG_CAP_STUB:
                if (r->val >= TCG_STUB_MAX) {
                    return TCG_CACHE_V_REL_TARGET;
                }
                break;
            case TCG_CAP_OWN_TB:
                if (r->val >= tbsz) {
                    return TCG_CACHE_V_REL_TARGET;
                }
                break;
            case TCG_CAP_THUNK:
                if (!(h->flags & TCG_CACHE_ART_SPLIT)) {
                    return TCG_CACHE_V_REL_TARGET;
                }
                break;
            case TCG_CAP_HOT:
                if (r->val > h->hot_len) {
                    return TCG_CACHE_V_REL_TARGET;
                }
                break;
            case TCG_CAP_COLD:
                if (r->val > h->cold_len) {
                    return TCG_CACHE_V_REL_TARGET;
                }
                break;
            default:
                return TCG_CACHE_V_REL_TARGET;
            }
        }
    }

    /*
     * Slots, by the templates the back end emits (tcg_out_goto_tb and its
     * variants), since linking and unlinking patch them in place:
     * - plain: B, then BR x16, the reset label right after (linking may
     *   make the B an LDR of target_addr: a constraint, below);
     * - next (cold, reset the next insn): a NOP;
     * - cold or call: B, and before the reset label a trampoline loading
     *   this slot's target_addr into x16 and branching to it, LDR literal
     *   or (jmp_far) ADRP and LDR, then BR x16.  A call slot always has
     *   one: an out-of-range link is a BL to it.
     * With BTI, every reset label after a BR is a landing pad.  A slot's
     * cond branch, which linking points at the same TB, lies in the same
     * part as the slot and branches to it.  dead names a live slot.
     */
    for (int n = 0; n < h->nb_slots; n++) {
        const TCGCacheArtSlot *sl = &v.slot[n];
        bool cold = h->jmp_cold & (1u << n), call = h->jmp_call & (1u << n);
        bool far_ = h->jmp_far & (1u << n), bti = (cpuinfo & CPUINFO_BTI)
                                                 && tcg_bti;
        const uint8_t *ip, *rp;
        uint32_t insn;
        bool tramp;

        if (sl->pad[0] || sl->pad[1] || sl->dead > h->nb_slots
            || (sl->key && (!tcg_ccentry || sl->insn == TB_JMP_OFFSET_INVALID))
            || (sl->dead
                && v.slot[sl->dead - 1].insn == TB_JMP_OFFSET_INVALID)) {
            return TCG_CACHE_V_SLOT;
        }
        if (sl->insn == TB_JMP_OFFSET_INVALID) {
            if (sl->reset != TB_JMP_OFFSET_INVALID || sl->cond || cold
                || call || far_ || sl->dead) {
                return TCG_CACHE_V_SLOT;
            }
            continue;
        }
        ip = val_code(&vp, sl->insn, 4);
        rp = sl->reset == TB_JMP_OFFSET_INVALID
             ? NULL : val_code(&vp, sl->reset, 4);
        if (!ip || !rp || (sl->insn & 3) || (sl->reset & 3)
            || (!(cold || call)
                && (sl->insn & TCG_CACHE_COLD_BIT)
                   != (sl->reset & TCG_CACHE_COLD_BIT))) {
            return TCG_CACHE_V_SLOT;
        }
        insn = ldl_he_p(ip);
        if (!(cold || call)) {
            const uint8_t *br = val_code(&vp, sl->insn + 4, 4);

            if ((insn & 0xfc000000) != 0x14000000 || far_ || sl->cond
                || !br || ldl_he_p(br) != VAL_BR_X16
                || sl->reset != sl->insn + 8) {
                return TCG_CACHE_V_SLOT;
            }
            if (bti && ldl_he_p(rp) != VAL_BTI_J) {
                return TCG_CACHE_V_SLOT;
            }
            con_need |= 1u << n;
            continue;
        }
        tramp = sl->reset != sl->insn + 4;
        if (!tramp) {
            /* goto_tb_next: no trampoline, so not a call. */
            if (call || far_ || insn != VAL_NOP) {
                return TCG_CACHE_V_SLOT;
            }
        } else {
            uint32_t tsz = far_ ? 12 : 8;
            uint32_t toff = sl->reset - tsz;
            const uint8_t *tp;
            bool found = false;

            if ((insn & 0xfc000000) != 0x14000000
                || (sl->reset & ~TCG_CACHE_COLD_BIT) < tsz) {
                return TCG_CACHE_V_SLOT;
            }
            tp = val_code(&vp, toff, tsz);
            if (!tp) {
                return TCG_CACHE_V_SLOT;
            }
            if (far_ ? (ldl_he_p(tp) & 0x9f00001f) != 0x90000010
                      || (ldl_he_p(tp + 4) & 0xffc003ff) != 0xf9400210
                      || ldl_he_p(tp + 8) != VAL_BR_X16
                    : (ldl_he_p(tp) & 0xff00001f) != 0x58000010
                      || ldl_he_p(tp + 4) != VAL_BR_X16) {
                return TCG_CACHE_V_SLOT;
            }
            if (bti && ldl_he_p(rp) != VAL_BTI_J) {
                return TCG_CACHE_V_SLOT;
            }
            for (int i = 0; i < h->n_rel; i++) {
                found |= v.rel[i].site == toff
                         && v.rel[i].kind == TCG_CAP_OWN_TB
                         && v.rel[i].val
                            == offsetof(TranslationBlock, jmp)
                               + n * sizeof(struct TBJmpSlot)
                               + offsetof(struct TBJmpSlot, target_addr)
                         && v.rel[i].form
                            == (far_ ? TCG_CAPF_ADRP_LDR : TCG_CAPF_LDRLIT19);
            }
            if (!found) {
                return TCG_CACHE_V_SLOT;
            }
        }
        if (sl->cond) {
            uint32_t c = sl->cond - 1;
            const uint8_t *cp = val_code(&vp, c, 4);
            uintptr_t to;

            /* Decoded at its offset in the part, it must reach the slot. */
            if (call || !cp || (c & 3)
                || (c & TCG_CACHE_COLD_BIT) != (sl->insn & TCG_CACHE_COLD_BIT)
                || !tcg_cache_decode(cp, c & ~TCG_CACHE_COLD_BIT,
                                     TCG_CAPF_BCOND19, 0, &to)
                || to != (sl->insn & ~TCG_CACHE_COLD_BIT)) {
                return TCG_CACHE_V_SLOT;
            }
            for (int i = 0; i < h->n_rel; i++) {
                if (v.rel[i].site == c) {
                    return TCG_CACHE_V_SLOT;
                }
            }
        }
    }

    /* Constraints: exactly the plain slots, each at its patch site. */
    for (int i = 0; i < h->n_con; i++) {
        const TCGCacheArtCon *c = &v.con[i];

        if (c->kind != TCG_CAPC_SLOT_LDRLIT || c->pad
            || c->slot >= h->nb_slots || (con_seen & (1u << c->slot))
            || c->site != v.slot[c->slot].insn) {
            return TCG_CACHE_V_CON;
        }
        con_seen |= 1u << c->slot;
    }
    if (con_seen != con_need) {
        return TCG_CACHE_V_CON;
    }
    if (!unwind) {
        return TCG_CACHE_V_OK;
    }
    return val_unwind(v.search, h->search_len, h->icount, h->cflags, h->pc,
                      h->pool_off, false);
}

int tcg_cache_validate(const void *art, size_t len)
{
    return val_artifact(art, len, true);
}

int tcg_cache_validate_hit(const void *art, size_t len)
{
    return val_artifact(art, len, tcg_cache_validate_always);
}

/* A hit's checks, whatever XTCG_CACHE_VALIDATE says. */
static int val_hit_only(const void *art, size_t len)
{
    return val_artifact(art, len, false);
}

TCGCacheFatal tcg_cache_fatal_record;
void (*tcg_cache_terminate)(void);

void tcg_cache_unwind_fatal(uint64_t pc, int consumer, int reason)
{
    TCGCacheFatal *f = &tcg_cache_fatal_record;

    /* One writer; nobody waits for it, and nothing waits for the record. */
    if (qatomic_cmpxchg(&f->claim, 0, 1) == 0) {
        qatomic_set(&f->pc, pc);
        qatomic_set(&f->consumer, consumer);
        qatomic_set(&f->reason, reason);
        qatomic_store_release(&f->complete, 1);
    }
    if (tcg_cache_terminate) {
        tcg_cache_terminate();
    }
    abort();
}

void tcg_cache_unwind_first_use(TranslationBlock *tb, int consumer)
{
    int64_t t0 = tcg_cache_timing ? get_clock() : 0;
    int r;

    r = val_unwind(tb->tc.search, tb->search_len, tb->icount, tb_cflags(tb),
                   tb->pc, tb->code_len, true);
    if (r) {
        tcg_cache_unwind_fatal(tb->pc, consumer, r);
    }
    if (unlikely(tcg_cache_test_firstuse_pause_ms)) {
        g_usleep(tcg_cache_test_firstuse_pause_ms * 1000);
    }
    if (qatomic_xchg(&tb->unwind_unchecked, 0)) {
        qatomic_inc(&tcg_cache_stats.unwind_checks[consumer]);
    } else {
        qatomic_inc(&tcg_cache_stats.unwind_repeats);
    }
    if (tcg_cache_timing) {
        qatomic_add(&tcg_cache_stats.unwind_ns, get_clock() - t0);
    }
}
#else
void tcg_cache_wb_init(void)
{
}

int tcg_cache_validate(const void *art, size_t len)
{
    return TCG_CACHE_V_HEADER;
}

int tcg_cache_validate_hit(const void *art, size_t len)
{
    return TCG_CACHE_V_HEADER;
}

TCGCacheFatal tcg_cache_fatal_record;
void (*tcg_cache_terminate)(void);

void tcg_cache_unwind_first_use(TranslationBlock *tb, int consumer)
{
    abort();
}

bool tcg_cache_unwind_damage(uint8_t *search, uint32_t len, uint32_t icount,
                             int kind)
{
    return false;
}
#endif

/* Envelopes. */

int (*tcg_cache_kind_validate[TCG_CACHE_KINDS])(const void *env);

#ifdef TCG_TARGET_HAS_CACHE
/*
 * Testing (XTCG_CACHE_FUZZ): damage a valid file and its artifacts in
 * every way the readers must survive, and count what each check caught.
 * Returns the number of failures: a damaged artifact accepted, or
 * rejected by another check than the one the case is about.  A crash or
 * hang is a failure too, by not returning.  The targeted and random
 * damage is to an artifact copied out of its envelope, validated
 * directly.
 */

/* An artifact's mutable view, in a copy. */
typedef struct FuzzArt {
    uint8_t *b;
    size_t len;
    TCGCacheArtView v;
    TCGCacheArt *h;
    TCGCacheArtSlot *slot;
    TCGCacheArtRel *rel;
    TCGCacheArtCon *con;
    TCGCacheArtGuard *guard;
    TCGCacheArtExt *ext;
    uint8_t *hot, *cold, *search;
} FuzzArt;

static bool fuzz_view(FuzzArt *a)
{
    if (!tcg_cache_art_view(a->b, a->len, &a->v)) {
        return false;
    }
    a->h = (TCGCacheArt *)a->v.h;
    a->slot = (TCGCacheArtSlot *)a->v.slot;
    a->rel = (TCGCacheArtRel *)a->v.rel;
    a->con = (TCGCacheArtCon *)a->v.con;
    a->guard = (TCGCacheArtGuard *)a->v.guard;
    a->ext = (TCGCacheArtExt *)a->v.ext;
    a->hot = (uint8_t *)a->v.hot;
    a->cold = (uint8_t *)a->v.cold;
    a->search = (uint8_t *)a->v.search;
    return true;
}

/* A place's bytes in the copy (no checks: the place came from it). */
static uint8_t *fuzz_at(FuzzArt *a, uint32_t place)
{
    return place & TCG_CACHE_COLD_BIT
           ? a->cold + (place & ~TCG_CACHE_COLD_BIT) : a->hot + place;
}

/* Replace @len bytes at @off of the copy with @n bytes of @with. */
static void fuzz_splice(FuzzArt *a, size_t off, size_t len, const void *with,
                        size_t n)
{
    size_t nl = a->len - len + n;
    uint8_t *b = g_malloc(nl);

    memcpy(b, a->b, off);
    if (n) {
        memcpy(b + off, with, n);
    }
    memcpy(b + off + n, a->b + off + len, a->len - off - len);
    g_free(a->b);
    a->b = b;
    a->len = nl;
    ((TCGCacheArt *)b)->len = nl;
}

static uint8_t *fuzz_sleb_enc(uint8_t *p, int64_t val)
{
    int more, byte;

    do {
        byte = val & 0x7f;
        val >>= 7;
        more = !((val == 0 && (byte & 0x40) == 0)
                 || (val == -1 && (byte & 0x40) != 0));
        *p++ = byte | (more ? 0x80 : 0);
    } while (more);
    return p;
}

/*
 * The unwind rows' deltas: @set changes row 0's column @col to @val, and
 * the rows are encoded again in front of the rest (the lazy-sync map).
 */
static bool fuzz_rows_set(FuzzArt *a, int col, int64_t val)
{
    const uint8_t *p = a->search, *end = p + a->h->search_len;
    size_t n = a->h->icount * (INSN_START_WORDS + 1), soff;
    int64_t *d = g_new(int64_t, n);
    uint8_t *enc, *q;
    bool ok = true;

    for (size_t i = 0; i < n && ok; i++) {
        ok = val_sleb(&p, end, &d[i]);
    }
    if (!ok) {
        g_free(d);
        return false;
    }
    d[col] = val;
    enc = g_malloc(n * 10 + (end - p) + 8);
    q = enc;
    for (size_t i = 0; i < n; i++) {
        q = fuzz_sleb_enc(q, d[i]);
    }
    memcpy(q, p, end - p);
    q += end - p;
    soff = a->search - a->b;
    {
        size_t nlen = q - enc, pad = ROUND_UP(nlen, 8) - nlen;

        memset(q, 0, pad);
        fuzz_splice(a, soff, a->len - soff, enc, nlen + pad);
        ((TCGCacheArt *)a->b)->search_len = nlen;
    }
    g_free(d);
    g_free(enc);
    return fuzz_view(a);
}

/* The first lazy-writeback record: its reg, base, type bytes. */
static uint8_t *fuzz_first_wb(FuzzArt *a)
{
#ifdef CONFIG_USER_ONLY
    const uint8_t *p = a->search, *end = p + a->h->search_len;
    int64_t x, nm;

    if (!tcg_lazysync_user) {
        return NULL;
    }
    for (int i = 0; i < a->h->icount * (INSN_START_WORDS + 1); i++) {
        if (!val_sleb(&p, end, &x)) {
            return NULL;
        }
    }
    if (!val_sleb(&p, end, &nm)) {
        return NULL;
    }
    for (int64_t i = 0; i < nm; i++) {
        int64_t st, ln, nwb;

        if (!val_sleb(&p, end, &st) || !val_sleb(&p, end, &ln)
            || !val_sleb(&p, end, &nwb)) {
            return NULL;
        }
        if (nwb > 0) {
            return (uint8_t *)p;
        }
    }
#endif
    return NULL;
}

/* A targeted damage: false if it doesn't apply to this artifact. */
typedef bool (*FuzzRule)(FuzzArt *a, uint64_t r);

static bool fr_no_ext(FuzzArt *a, uint64_t r)
{
    a->h->n_ext = 0;
    return true;
}

static bool fr_ext_order(FuzzArt *a, uint64_t r)
{
    TCGCacheArtExt t;

    if (a->h->n_ext < 2) {
        return false;
    }
    t = a->ext[0];
    a->ext[0] = a->ext[1];
    a->ext[1] = t;
    return true;
}

static bool fr_ext_touch(FuzzArt *a, uint64_t r)
{
    if (a->h->n_ext < 2) {
        return false;
    }
    a->ext[1].off = a->ext[0].off + a->ext[0].len;
    return true;
}

static bool fr_ext_short(FuzzArt *a, uint64_t r)
{
    if (a->ext[0].len < 2) {
        return false;
    }
    a->ext[0].len--;
    return true;
}

static bool fr_ext_far(FuzzArt *a, uint64_t r)
{
    TCGCacheArtExt *e = &a->ext[a->h->n_ext - 1];

    /* Its last byte past the second page. */
    e->off = 2 * TARGET_PAGE_SIZE - e->len + 1;
    return true;
}

static bool fr_ext_head(FuzzArt *a, uint64_t r)
{
    uint32_t po = a->h->pc & ~TARGET_PAGE_MASK;

    if (a->h->n_ext != 1 || a->ext[0].off != po || a->ext[0].len < 2
        || po + 1 + a->ext[0].len > 2 * TARGET_PAGE_SIZE) {
        return false;
    }
    a->ext[0].off = po + 1;
    return true;
}

static bool fr_size0(FuzzArt *a, uint64_t r)
{
    a->h->size = 0;
    return true;
}

static bool fr_page2(FuzzArt *a, uint64_t r)
{
    a->h->flags ^= TCG_CACHE_ART_PAGE2;
    return true;
}

static bool fr_icount0(FuzzArt *a, uint64_t r)
{
    a->h->icount = 0;
    return true;
}

static bool fr_flags(FuzzArt *a, uint64_t r)
{
    a->h->flags |= 0x80;
    return true;
}

static bool fr_pad(FuzzArt *a, uint64_t r)
{
    a->h->pad[0] = 1;
    return true;
}

static bool fr_split_cold(FuzzArt *a, uint64_t r)
{
    if (!(a->h->flags & TCG_CACHE_ART_SPLIT) || !a->h->cold_len) {
        return false;
    }
    a->h->flags &= ~TCG_CACHE_ART_SPLIT;
    return true;
}

#define FUZZ_REL(r_) (&a->rel[(r_) % a->h->n_rel])

/* The last relocation, so that the order check can't come first. */
static bool fr_rel_misalign(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_rel) {
        return false;
    }
    a->rel[a->h->n_rel - 1].site += 2;
    return true;
}

static bool fr_rel_form(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_rel) {
        return false;
    }
    (FUZZ_REL(r))->form = TCG_CAPF_MAX + (r & 3);
    return true;
}

static bool fr_rel_raw(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_rel) {
        return false;
    }
    (FUZZ_REL(r))->form = TCG_CAPF_RAW_ADRP;
    return true;
}

static bool fr_rel_aux(FuzzArt *a, uint64_t r)
{
    TCGCacheArtRel *x;

    if (!a->h->n_rel) {
        return false;
    }
    x = FUZZ_REL(r);
    x->aux = x->form == TCG_CAPF_MOVW ? x->aux | 0x40 : 1;
    return true;
}

static bool fr_rel_out(FuzzArt *a, uint64_t r)
{
    TCGCacheArtRel *x;

    if (!a->h->n_rel) {
        return false;
    }
    x = &a->rel[a->h->n_rel - 1];
    x->site = (x->site & TCG_CACHE_COLD_BIT)
              | ((x->site & TCG_CACHE_COLD_BIT) ? a->h->cold_len
                                                : a->h->hot_len);
    return true;
}

static bool fr_rel_canon(FuzzArt *a, uint64_t r)
{
    TCGCacheArtRel *x;
    uint8_t *p;

    if (!a->h->n_rel) {
        return false;
    }
    x = FUZZ_REL(r);
    p = fuzz_at(a, x->site);
    switch (x->form) {
    case TCG_CAPF_POOL64:
    case TCG_CAPF_REL32:
    case TCG_CAPF_B26:
        p[0] ^= 1;
        break;
    default:
        /* Bit 5: inside every other form's field. */
        p[0] ^= 0x20;
        break;
    }
    return true;
}

static bool fr_rel_order(FuzzArt *a, uint64_t r)
{
    TCGCacheArtRel t;

    if (a->h->n_rel < 2) {
        return false;
    }
    t = a->rel[0];
    a->rel[0] = a->rel[1];
    a->rel[1] = t;
    return true;
}

static bool fr_rel_kind(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_rel) {
        return false;
    }
    (FUZZ_REL(r))->kind = (r & 1) ? TCG_CAP_NONE : TCG_CAP_UNSUPPORTED;
    return true;
}

/* Out of range for its kind, where its kind has a range. */
static bool fr_rel_val(FuzzArt *a, uint64_t r)
{
    for (int i = 0; i < a->h->n_rel; i++) {
        TCGCacheArtRel *x = &a->rel[(i + r) % a->h->n_rel];

        switch (x->kind) {
        case TCG_CAP_STUB:
            x->val = TCG_STUB_MAX;
            return true;
        case TCG_CAP_OWN_TB:
            x->val = tb_struct_size(a->h->nb_slots);
            return true;
        case TCG_CAP_HOT:
            x->val = a->h->hot_len + 4;
            return true;
        case TCG_CAP_COLD:
            x->val = a->h->cold_len + 4;
            return true;
        case TCG_CAP_HELPER:
            x->val = (uint64_t)1 << 40;
            return true;
        }
    }
    return false;
}

static bool fr_thunk_packed(FuzzArt *a, uint64_t r)
{
    if (a->h->flags & TCG_CACHE_ART_SPLIT || !a->h->n_rel) {
        return false;
    }
    (FUZZ_REL(r))->kind = TCG_CAP_THUNK;
    return true;
}

/* A slot matching @want: 0 live, 1 plain, 2 next (NOP), 3 trampoline. */
static int fuzz_slot(FuzzArt *a, uint64_t r, int want)
{
    for (int i = 0; i < a->h->nb_slots; i++) {
        int n = (i + r) % a->h->nb_slots;
        const TCGCacheArtSlot *sl = &a->slot[n];
        bool cold = (a->h->jmp_cold | a->h->jmp_call) & (1u << n);

        if (sl->insn == TB_JMP_OFFSET_INVALID) {
            continue;
        }
        if (want == 0 || (want == 1 && !cold)
            || (want == 2 && cold && sl->reset == sl->insn + 4)
            || (want == 3 && cold && sl->reset != sl->insn + 4)) {
            return n;
        }
    }
    return -1;
}

static bool fr_guard_size(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_guard) {
        return false;
    }
    a->guard[r % a->h->n_guard].size ^= 1 + (r >> 8) % 3;
    return true;
}

static bool fr_guard_pad(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_guard) {
        return false;
    }
    a->guard[r % a->h->n_guard].pad = 1;
    return true;
}

static bool fr_slot_dead(FuzzArt *a, uint64_t r)
{
    if (!a->h->nb_slots) {
        return false;
    }
    a->slot[r % a->h->nb_slots].dead = a->h->nb_slots + 1;
    return true;
}

/* dead naming a slot in range but unused: chaining would patch it. */
static bool fr_dead_unused(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 0);

    for (int m = 0; n >= 0 && m < a->h->nb_slots; m++) {
        if (a->slot[m].insn == TB_JMP_OFFSET_INVALID) {
            a->slot[n].dead = m + 1;
            return true;
        }
    }
    return false;
}

static bool fr_slot_insn(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 0);

    if (n < 0 || val_is_branch(ldl_he_p(a->hot))) {
        return false;
    }
    a->slot[n].insn = 0;
    return true;
}

static bool fr_slot_reset(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 0);

    if (n < 0) {
        return false;
    }
    a->slot[n].reset = (a->slot[n].reset & TCG_CACHE_COLD_BIT)
                       | (((a->slot[n].reset & TCG_CACHE_COLD_BIT)
                           ? a->h->cold_len : a->h->hot_len) + 4);
    return true;
}

static bool fr_slot_cond(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 3);

    if (n < 0) {
        return false;
    }
    a->slot[n].cond = a->h->hot_len + 8;
    return true;
}

static bool fr_slot_bits(FuzzArt *a, uint64_t r)
{
    if (a->h->nb_slots >= 8) {
        return false;
    }
    a->h->jmp_cold |= 1u << a->h->nb_slots;
    return true;
}

/* A cold slot's cond in the other part from the slot. */
static bool fr_cond_cross(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 3);
    uint32_t other;

    if (n < 0 || !(a->h->flags & TCG_CACHE_ART_SPLIT) || !a->h->cold_len) {
        return false;
    }
    other = (a->slot[n].insn & TCG_CACHE_COLD_BIT) ^ TCG_CACHE_COLD_BIT;
    a->slot[n].cond = 1 + other;
    return true;
}

/* A cold slot's cond a B.cond in its part that doesn't reach the slot. */
static bool fr_cond_target(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 3);
    uint32_t part, len;
    uint8_t *base;

    if (n < 0) {
        return false;
    }
    part = a->slot[n].insn & TCG_CACHE_COLD_BIT;
    base = part ? a->cold : a->hot;
    len = part ? a->h->cold_len : a->h->hot_len;
    for (uint32_t o = 0; o + 4 <= len; o += 4) {
        uintptr_t to;

        if (tcg_cache_decode(base + o, o, TCG_CAPF_BCOND19, 0, &to)
            && to != (a->slot[n].insn & ~TCG_CACHE_COLD_BIT)) {
            a->slot[n].cond = 1 + (part | o);
            return true;
        }
    }
    return false;
}

/* A slot with a trampoline made a call slot without one. */
static bool fr_call_notramp(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 2);

    if (n < 0) {
        n = fuzz_slot(a, r, 3);
        if (n < 0) {
            return false;
        }
        a->slot[n].reset = a->slot[n].insn + 4;
        a->slot[n].cond = 0;
        a->h->jmp_far &= ~(1u << n);
    }
    a->h->jmp_cold &= ~(1u << n);
    a->h->jmp_call |= 1u << n;
    return true;
}

/* The trampoline's BR made a BR x17. */
static bool fr_tramp_br(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 3);

    if (n < 0) {
        return false;
    }
    stl_he_p(fuzz_at(a, a->slot[n].reset - 4), VAL_BR_X16 | (1 << 5));
    return true;
}

/* The trampoline's load made a load of another register. */
static bool fr_tramp_ldr(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 3);
    uint32_t tsz;
    uint8_t *p;

    if (n < 0) {
        return false;
    }
    tsz = a->h->jmp_far & (1u << n) ? 12 : 8;
    p = fuzz_at(a, a->slot[n].reset - tsz);
    stl_he_p(p, ldl_he_p(p) ^ 1);
    return true;
}

/* A plain slot's BR made a NOP. */
static bool fr_plain_br(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 1);

    if (n < 0) {
        return false;
    }
    stl_he_p(fuzz_at(a, a->slot[n].insn + 4), VAL_NOP);
    return true;
}

static bool fr_con_slot(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_con) {
        return false;
    }
    a->con[r % a->h->n_con].slot = a->h->nb_slots;
    return true;
}

static bool fr_con_site(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_con) {
        return false;
    }
    a->con[r % a->h->n_con].site += 4;
    return true;
}

static bool fr_con_kind(FuzzArt *a, uint64_t r)
{
    if (!a->h->n_con) {
        return false;
    }
    a->con[r % a->h->n_con].kind = TCG_CAPC_SLOT_LDRLIT + 1;
    return true;
}

/* A plain slot's constraint removed. */
static bool fr_con_missing(FuzzArt *a, uint64_t r)
{
    size_t off;

    if (!a->h->n_con) {
        return false;
    }
    off = (uint8_t *)&a->con[r % a->h->n_con] - a->b;
    fuzz_splice(a, off, sizeof(TCGCacheArtCon), NULL, 0);
    ((TCGCacheArt *)a->b)->n_con--;
    return fuzz_view(a);
}

/* A constraint for a slot that isn't plain. */
static bool fr_con_extra(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 3);
    TCGCacheArtCon c;

    if (n < 0) {
        n = fuzz_slot(a, r, 2);
    }
    if (n < 0) {
        return false;
    }
    c = (TCGCacheArtCon){ .site = a->slot[n].insn,
                          .kind = TCG_CAPC_SLOT_LDRLIT, .slot = n };
    fuzz_splice(a, (uint8_t *)a->con - a->b, 0, &c, sizeof(c));
    ((TCGCacheArt *)a->b)->n_con++;
    return fuzz_view(a);
}

static bool fr_icount_more(FuzzArt *a, uint64_t r)
{
    a->h->icount++;
    return true;
}

static bool fr_search_unterminated(FuzzArt *a, uint64_t r)
{
    memset(a->search, 0x80, a->h->search_len);
    return a->h->search_len > 0;
}

/* Row 0's host offset past the code. */
static bool fr_search_host(FuzzArt *a, uint64_t r)
{
    return fuzz_rows_set(a, INSN_START_WORDS, a->h->pool_off + 4);
}

/* Row 0's CC_OP, past what the target stores. */
static bool fr_insn_ccop(FuzzArt *a, uint64_t r)
{
    return INSN_START_WORDS > 1 && fuzz_rows_set(a, 1, 0x7fffffff);
}

/* Row 0's third word: a YMM-clear mask naming a register past 31. */
static bool fr_insn_ymm(FuzzArt *a, uint64_t r)
{
    return INSN_START_WORDS > 2 && fuzz_rows_set(a, 2, 1ll << 47);
}

/* Row 0's second word, a value inside the range the target refuses. */
static bool fr_insn_gap(FuzzArt *a, uint64_t r)
{
    uint64_t v;

    if (INSN_START_WORDS < 2 || !tcg_cache_insn_nbad) {
        return false;
    }
    v = tcg_cache_insn_bad[r % tcg_cache_insn_nbad];
    return fuzz_rows_set(a, 1, v);
}

/* A slot's reset label moved to where the pool starts, or the end. */
static bool fr_reset_pool(FuzzArt *a, uint64_t r)
{
    int n = fuzz_slot(a, r, 0);

    if (n < 0 || (a->slot[n].reset & TCG_CACHE_COLD_BIT)) {
        return false;
    }
    a->slot[n].reset = a->h->pool_off;
    return true;
}

/* A writeback whose type doesn't match the global at its place. */
static bool fr_lazy_type(FuzzArt *a, uint64_t r)
{
    uint8_t *w = fuzz_first_wb(a);

    if (!w || (w[2] != TCG_TYPE_I32 && w[2] != TCG_TYPE_I64)) {
        return false;
    }
    w[2] = w[2] == TCG_TYPE_I32 ? TCG_TYPE_I64 : TCG_TYPE_I32;
    return true;
}

/* A writeback from another base register. */
static bool fr_lazy_base(FuzzArt *a, uint64_t r)
{
    uint8_t *w = fuzz_first_wb(a);

    if (!w) {
        return false;
    }
    w[1] ^= 1;
    return true;
}

typedef struct FuzzCase {
    const char *name;
    FuzzRule fn;
    int want;           /* the check expected to catch it */
    int alt;            /* another that may, as the damage allows */
} FuzzCase;

static const FuzzCase fuzz_cases[] = {
    { "no-extents", fr_no_ext, TCG_CACHE_V_LIMIT },
    { "extent-order", fr_ext_order, TCG_CACHE_V_EXTENT },
    { "extent-touch", fr_ext_touch, TCG_CACHE_V_EXTENT },
    { "extent-short", fr_ext_short, TCG_CACHE_V_EXTENT },
    { "extent-far", fr_ext_far, TCG_CACHE_V_EXTENT },
    { "extent-head", fr_ext_head, TCG_CACHE_V_EXTENT },
    { "size0", fr_size0, TCG_CACHE_V_SPAN },
    { "page2-flag", fr_page2, TCG_CACHE_V_SPAN },
    { "icount0", fr_icount0, TCG_CACHE_V_LIMIT },
    { "icount+1", fr_icount_more, TCG_CACHE_V_UNWIND, TCG_CACHE_V_INSN },
    { "flags", fr_flags, TCG_CACHE_V_HEADER },
    { "pad", fr_pad, TCG_CACHE_V_HEADER },
    { "split-cold", fr_split_cold, TCG_CACHE_V_HEADER },
    { "rel-misalign", fr_rel_misalign, TCG_CACHE_V_REL_SITE },
    { "rel-form", fr_rel_form, TCG_CACHE_V_REL_FORM },
    { "rel-raw-adrp", fr_rel_raw, TCG_CACHE_V_REL_FORM },
    { "rel-aux", fr_rel_aux, TCG_CACHE_V_REL_FORM },
    { "rel-out", fr_rel_out, TCG_CACHE_V_REL_SITE },
    { "rel-canon", fr_rel_canon, TCG_CACHE_V_REL_CANON },
    { "rel-order", fr_rel_order, TCG_CACHE_V_REL_ORDER },
    { "rel-kind", fr_rel_kind, TCG_CACHE_V_REL_TARGET },
    { "rel-val", fr_rel_val, TCG_CACHE_V_REL_TARGET },
    { "thunk-packed", fr_thunk_packed, TCG_CACHE_V_REL_TARGET },
    { "guard-size", fr_guard_size, TCG_CACHE_V_LIMIT },
    { "guard-pad", fr_guard_pad, TCG_CACHE_V_LIMIT },
    { "slot-dead", fr_slot_dead, TCG_CACHE_V_SLOT },
    { "dead-unused", fr_dead_unused, TCG_CACHE_V_SLOT },
    { "slot-insn", fr_slot_insn, TCG_CACHE_V_SLOT },
    { "slot-reset", fr_slot_reset, TCG_CACHE_V_SLOT },
    { "slot-cond", fr_slot_cond, TCG_CACHE_V_SLOT },
    { "slot-bits", fr_slot_bits, TCG_CACHE_V_SLOT },
    { "cond-cross", fr_cond_cross, TCG_CACHE_V_SLOT },
    { "cond-target", fr_cond_target, TCG_CACHE_V_SLOT },
    { "call-notramp", fr_call_notramp, TCG_CACHE_V_SLOT },
    { "tramp-br", fr_tramp_br, TCG_CACHE_V_SLOT },
    /* A far trampoline's ADRP: its LDR no longer consumes it. */
    { "tramp-ldr", fr_tramp_ldr, TCG_CACHE_V_SLOT, TCG_CACHE_V_REL_FORM },
    { "plain-br", fr_plain_br, TCG_CACHE_V_SLOT },
    { "con-slot", fr_con_slot, TCG_CACHE_V_CON },
    { "con-site", fr_con_site, TCG_CACHE_V_CON },
    { "con-kind", fr_con_kind, TCG_CACHE_V_CON },
    { "con-missing", fr_con_missing, TCG_CACHE_V_CON },
    { "con-extra", fr_con_extra, TCG_CACHE_V_CON },
    { "search-unterminated", fr_search_unterminated, TCG_CACHE_V_UNWIND },
    { "search-host", fr_search_host, TCG_CACHE_V_UNWIND },
    { "insn-ccop", fr_insn_ccop, TCG_CACHE_V_INSN },
    { "insn-ymm", fr_insn_ymm, TCG_CACHE_V_INSN },
    { "insn-gap", fr_insn_gap, TCG_CACHE_V_INSN },
    { "reset-pool", fr_reset_pool, TCG_CACHE_V_SLOT },
    { "lazy-type", fr_lazy_type, TCG_CACHE_V_LAZY },
    { "lazy-base", fr_lazy_base, TCG_CACHE_V_LAZY },
};

static uint64_t fuzz_rng(uint64_t *s)
{
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return *s;
}

/*
 * XXH3_64's known answers (xxHash's own values for its sanity buffer, at
 * lengths through each of its paths); the number of failures.
 */
static int xxh3_known_answers(void)
{
    static const struct {
        size_t len, off;
        uint64_t hash;
    } want[] = {
        { 0, 0, 0x2d06800538d394c2ULL },
        { 3, 0, 0x54247382a8d6b94dULL },
        { 8, 0, 0x24ccc9acaa9f65e4ULL },
        { 16, 0, 0x981b17d36c7498c9ULL },
        { 128, 0, 0xfcff24126754d861ULL },
        { 240, 0, 0x81c3c2b67f568ccfULL },
        { 241, 0, 0xc5a639ecd2030e5eULL },
        { 1025, 0, 0xd870c0fa13211c6aULL },
        { 4096, 0, 0xe91206429d1f48f9ULL },
        { 777, 3, 0xa0212fd2fa7ca084ULL },
    };
    g_autofree uint8_t *buf = g_malloc(4096);
    uint64_t gen = 2654435761U;
    int fails = 0;

    for (size_t i = 0; i < 4096; i++) {
        buf[i] = gen >> 56;
        gen *= 11400714785074694797ULL;
    }
    for (int i = 0; i < ARRAY_SIZE(want); i++) {
        if (qemu_xxh3_64(buf + want[i].off, want[i].len) != want[i].hash) {
            fprintf(stderr, "xtcg-cache fuzz: xxh3 at %zu+%zu wrong\n",
                    want[i].off, want[i].len);
            fails++;
        }
    }
    return fails;
}

/* Known answers: LEB128 bounds and XXH64. The number failing. */
static int fuzz_known(void)
{
    static const int64_t vals[] = {
        0, 1, -1, 63, 64, -64, -65, INT32_MAX, INT32_MIN,
        (int64_t)1 << 40, INT64_MAX, INT64_MIN, INT64_MIN + 1,
    };
    static const uint8_t bad[][11] = {
        /* Ten bytes, the last 0x7e or 0x01: past 64 bits. */
        { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7e },
        { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 },
        /* Eleven. */
        { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 },
    };
    static const size_t bad_len[] = { 10, 10, 11 };
    static const struct {
        const char *s;
        size_t n;
        uint64_t h;
    } kat[] = {
        { "", 0, 0xef46db3751d8e999ull },
        { "a", 1, 0xd24ec4f1a98c6e5bull },
        { "abc", 3, 0x44bc2cf5ad770999ull },
    };
    uint8_t buf[16], r100[100];
    int fails = 0;

    for (int i = 0; i < ARRAY_SIZE(vals); i++) {
        const uint8_t *p = buf, *end = fuzz_sleb_enc(buf, vals[i]);
        int64_t x;

        if (!val_sleb(&p, end, &x) || x != vals[i] || p != end) {
            fprintf(stderr, "xtcg-cache fuzz: leb %" PRId64 " wrong\n",
                    vals[i]);
            fails++;
        }
    }
    for (int i = 0; i < ARRAY_SIZE(bad); i++) {
        const uint8_t *p = bad[i];
        int64_t x;

        if (val_sleb(&p, bad[i] + bad_len[i], &x)) {
            fprintf(stderr, "xtcg-cache fuzz: bad leb %d accepted\n", i);
            fails++;
        }
    }
    for (int i = 0; i < ARRAY_SIZE(kat); i++) {
        if (tcg_cache_hash64(0, kat[i].s, kat[i].n) != kat[i].h) {
            fprintf(stderr, "xtcg-cache fuzz: xxh64 \"%s\" wrong\n",
                    kat[i].s);
            fails++;
        }
    }
    for (int i = 0; i < 100; i++) {
        r100[i] = i;
    }
    if (tcg_cache_hash64(0, r100, 100) != 0x6ac1e58032166597ull) {
        fprintf(stderr, "xtcg-cache fuzz: xxh64 of 0..99 wrong\n");
        fails++;
    }
    fails += xxh3_known_answers();
    fprintf(stderr, "xtcg-cache fuzz: known answers: %d failures\n", fails);
    return fails;
}

/*
 * A hit's check (all but the unwind data's) refuses what the full check
 * refuses, for the same reason, except damage to the unwind data alone,
 * which it accepts: @full is tcg_cache_validate's result for @art.
 */
static bool fuzz_split_agrees(const void *art, size_t len, int full)
{
    int hit = val_hit_only(art, len);

    if (full == TCG_CACHE_V_UNWIND || full == TCG_CACHE_V_LAZY
        || full == TCG_CACHE_V_INSN) {
        return hit == TCG_CACHE_V_OK;
    }
    return hit == full;
}

typedef struct Fuzz {
    uint64_t rng;
    unsigned arts;              /* left to damage */
    unsigned applied[ARRAY_SIZE(fuzz_cases)], caught[ARRAY_SIZE(fuzz_cases)];
    unsigned other[ARRAY_SIZE(fuzz_cases)], accepted[ARRAY_SIZE(fuzz_cases)];
    uint64_t sem[3][TCG_CACHE_V_MAX], sem_tried[3];
    uint64_t split_tried, split_mismatch, refused;
    uint64_t packed, pack_len, pack_full, pack_tried, pack_none, pack_bad;
    uint64_t pack_accepted, pack_over;
} Fuzz;

#ifdef CONFIG_USER_ONLY
/*
 * @art packed and unpacked, then its compact form damaged or cut short:
 * nothing is written past the room given, and what comes out has the
 * length asked for or is refused.
 */
static void fuzz_pack(Fuzz *o, uint64_t rva, const void *art, size_t len)
{
    const TCGCacheArt *h = art;
    TCGStoreEnv env = {
        .kind = TCG_CACHE_KIND_TB, .rva = rva, .cs_base = h->cs_base,
        .flags = h->tb_flags, .cflags = h->cflags, .full = len,
    };
    enum { OVER = 64 };
    /* Blocks of their own sizes: a checker sees what goes past them. */
    g_autofree uint8_t *p = g_malloc(len);
    g_autofree uint8_t *b = g_malloc(sizeof(env) + len + OVER);
    TCGStoreEnv *e = (void *)b;
    uint8_t over[OVER], *end = b + sizeof(env) + len;
    size_t n = tcg_cache_pack(p, &env, art, len);

    if (!n) {
        return;
    }
    o->packed++;
    o->pack_len += n;
    o->pack_full += len;
    memset(over, 0xa5, OVER);
    memcpy(end, over, OVER);
    for (int k = -1; k < 96; k++) {
        bool cut = k >= 80, ok;
        size_t m = cut ? fuzz_rng(&o->rng) % n : n;

        env.method = TCG_STORE_PACKED;
        env.len = sizeof(env) + m;
        *e = env;
        memcpy(tcg_store_stored(e), p, m);
        if (k < 0) {
            o->pack_bad += !tcg_cache_unpack(e) || memcmp(e + 1, art, len);
            continue;
        }
        if (!cut) {
            /* The header, which all the rest depends on, most often. */
            size_t at = fuzz_rng(&o->rng)
                        % (k & 1 ? n : MIN(n, sizeof(PackHdr)));

            *((uint8_t *)tcg_store_stored(e) + at) = fuzz_rng(&o->rng);
        }
        ok = tcg_cache_unpack(e);
        o->pack_tried++;
        o->pack_none += !ok;
        o->pack_bad += ok && e->len != sizeof(*e) + len;
        o->pack_over += !!memcmp(end, over, OVER);
        /* What damages neither a length nor a place is the checksum's. */
        o->pack_accepted += ok && !tcg_cache_validate(e + 1, len);
    }
}
#endif

/* An artifact damaged on purpose, then at random, each time validated. */
static void fuzz_one(void *opaque, uint64_t id, uint64_t rva, uint64_t base,
                     const void *art, size_t len)
{
    Fuzz *o = opaque;
    FuzzArt a = { };
    int r;

    if (!o->arts) {
        return;
    }
    o->arts--;
    if (tcg_cache_validate(art, len)) {
        o->refused++;
        return;
    }
#ifdef CONFIG_USER_ONLY
    fuzz_pack(o, rva, art, len);
#endif
    for (int t = 0; t < ARRAY_SIZE(fuzz_cases); t++) {
        uint64_t rr = fuzz_rng(&o->rng);

        a.b = g_memdup2(art, len);
        a.len = len;
        if (fuzz_view(&a) && fuzz_cases[t].fn(&a, rr)) {
            o->applied[t]++;
            r = tcg_cache_validate(a.b, a.len);
            o->split_mismatch += !fuzz_split_agrees(a.b, a.len, r);
            o->split_tried++;
            if (r == fuzz_cases[t].want) {
                o->caught[t]++;
            } else if (r && r == fuzz_cases[t].alt) {
                o->caught[t]++;
            } else if (r) {
                o->other[t]++;
                if (tcg_cache_debug) {
                    fprintf(stderr, "xtcg-cache fuzz: %s caught by %s"
                            " at pc %" PRIx64 "\n", fuzz_cases[t].name,
                            tcg_cache_v_name(r), a.h->pc);
                }
            } else {
                o->accepted[t]++;
                if (tcg_cache_debug) {
                    fprintf(stderr, "xtcg-cache fuzz: %s accepted at pc %"
                            PRIx64 "\n", fuzz_cases[t].name, a.h->pc);
                }
            }
        }
        g_free(a.b);
    }
    /* Random bytes: metadata, code, unwind data. */
    a.b = g_memdup2(art, len);
    a.len = len;
    if (fuzz_view(&a)) {
        size_t meta = a.v.hot - (const uint8_t *)a.v.h;
        size_t code = a.v.search - a.v.hot;
        size_t srch = a.h->search_len;
        size_t lo[3] = { 0, meta, meta + code };
        size_t len3[3] = { meta, code, srch };

        for (int part = 0; part < 3; part++) {
            for (int k = 0; k < 32 && len3[part]; k++) {
                uint8_t *m = g_memdup2(art, len);

                m[lo[part] + fuzz_rng(&o->rng) % len3[part]] =
                    fuzz_rng(&o->rng);
                r = tcg_cache_validate(m, len);
                o->sem[part][r]++;
                o->split_mismatch += !fuzz_split_agrees(m, len, r);
                o->split_tried++;
                o->sem_tried[part]++;
                g_free(m);
            }
        }
    }
    g_free(a.b);
}

int tcg_cache_fuzz(uint64_t seed, unsigned arts)
{
    Fuzz o = { .rng = seed | 1, .arts = arts };
    int fails = fuzz_known();

    tcg_cache_store_foreach(fuzz_one, &o);
    fprintf(stderr, "xtcg-cache fuzz: %u artifacts, %" PRIu64
            " refused undamaged\n", arts - o.arts, o.refused);
    fails += o.refused;
    for (int t = 0; t < ARRAY_SIZE(fuzz_cases); t++) {
        fprintf(stderr, "xtcg-cache fuzz: %-20s applied %5u caught %5u"
                " OTHER %u ACCEPTED %u%s\n", fuzz_cases[t].name, o.applied[t],
                o.caught[t], o.other[t], o.accepted[t],
                o.applied[t] ? "" : " (applies to none)");
        fails += o.accepted[t] + o.other[t];
    }
    fprintf(stderr, "xtcg-cache fuzz: hit check against full: %" PRIu64
            " damaged artifacts, %" PRIu64 " disagree\n", o.split_tried,
            o.split_mismatch);
    fails += o.split_mismatch;
    fprintf(stderr, "xtcg-cache fuzz: packed %" PRIu64 " of them, to %" PRIu64
            " of %" PRIu64 " bytes; damaged %" PRIu64 ": refused %" PRIu64
            ", valid as they are %" PRIu64 ", WRONG %" PRIu64
            ", OVERRUN %" PRIu64 "\n", o.packed, o.pack_len, o.pack_full,
            o.pack_tried, o.pack_none, o.pack_accepted, o.pack_bad,
            o.pack_over);
    fails += o.pack_bad + o.pack_over;
    for (int part = 0; part < 3; part++) {
        static const char *const pn[] = { "metadata", "code", "unwind" };

        fprintf(stderr, "xtcg-cache fuzz: %" PRIu64 " random %s bytes:",
                o.sem_tried[part], pn[part]);
        for (int i = 0; i < TCG_CACHE_V_MAX; i++) {
            if (o.sem[part][i]) {
                fprintf(stderr, " %s=%" PRIu64, tcg_cache_v_name(i),
                        o.sem[part][i]);
            }
        }
        fprintf(stderr, "\n");
    }
    fprintf(stderr, "xtcg-cache fuzz: %d failures\n", fails);
    return fails;
}
#else
/* No artifacts to damage without the back end's support. */
int tcg_cache_fuzz(uint64_t seed, unsigned arts)
{
    return 1;
}
#endif /* TCG_TARGET_HAS_CACHE */
