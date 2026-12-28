/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Translation artifacts: a TB's code and metadata as a self-contained
 * record that can be installed again at another place in the code buffer.
 *
 * While a translation is captured, the back end records every site whose
 * encoding depends on where the code lies, with what the value at that
 * site means (its provenance): a helper, a stub generated at start-up, the
 * TB's own struct, the chunk's slow-path thunk, a place in the TB's own
 * code, or a value that must stay as it is.  A PC-relative reference whose
 * meaning isn't known fails the capture.  The front end records the guest
 * bytes the translation read, the sites it ordered with acquire/release,
 * and anything that makes the translation unfit to keep.
 */

#ifndef TCG_CACHE_H
#define TCG_CACHE_H

#include "exec/vaddr.h"
#include "qemu/rcu.h"
#include "tcg/tcg-cache-store.h"

typedef struct TCGContext TCGContext;
typedef struct TranslationBlock TranslationBlock;

/* tcg_cache_mode */
enum {
    TCG_CACHE_OFF,
    TCG_CACHE_CAPTURE,      /* record and check; install nothing */
    TCG_CACHE_STRESS,       /* install every captured TB from its artifact */
    TCG_CACHE_ON,           /* keep eligible artifacts, install from them */
};

/*
 * x-cache sets both: off (TCG_CACHE_OFF), on (TCG_CACHE_ON) or files
 * (TCG_CACHE_ON, and tcg_cache_files: the artifacts in files too, by the
 * OS's directory back end).  The capture and stress modes are
 * development modes outside the setting (tcg_cache_init).
 */
extern int tcg_cache_mode;
extern bool tcg_cache_files;
/* Development: move each install by up to this many 16-byte steps. */
extern unsigned tcg_cache_skew;
extern bool tcg_cache_stats_at_exit;
extern bool tcg_cache_debug;
/* XTCG_CACHE_COSTS: lookups and installs timed by part (tcg_cache_part). */
extern bool tcg_cache_costs;
/*
 * Testing: XTCG_CACHE_TEST_REJECT=n, each lookup's first n candidates
 * rejected.
 */
extern unsigned tcg_cache_test_reject;
void tcg_cache_part(uint64_t *acc, int64_t *t);
/*
 * The statistics' times are read only when they are printed
 * (XTCG_CACHE_STATS, the module's cachestats, XTCG_CACHE_COSTS): reading
 * the clock costs about 80 ns on Windows on Arm, a hit's share otherwise.
 */
extern bool tcg_cache_timing;
#define TCG_CACHE_CLOCK() (tcg_cache_timing ? get_clock() : 0)
/*
 * XTCG_CACHE_NOWRITE (the module's cachenowrite), development: files are
 * read, never written: no captures published, no maintenance.
 */
extern bool tcg_cache_no_write;
/* Testing: queue a code-buffer flush every this many translations. */
extern unsigned tcg_cache_flush_every;
/* The store's bound, in bytes. */
extern size_t tcg_cache_max;
/* Testing: promote an install's first acquire/release site after its check. */
extern bool tcg_cache_inj_promote;

/*
 * Why a translation isn't captured.  Front-end reasons latch for the
 * whole translation attempt; back-end ones for an emission attempt.
 */
enum {
    TCG_CACHE_X_NONE,
    TCG_CACHE_X_SMC,        /* an SMC check in the TB */
    TCG_CACHE_X_REGION,     /* a region head, trial or probation counter */
    TCG_CACHE_X_PROMOTED,   /* a promoted TSO crossing site */
    TCG_CACHE_X_HOSTPTR,    /* a host pointer as an IR constant */
    TCG_CACHE_X_GUARD,      /* a guarded pointer to code that isn't kept */
    TCG_CACHE_X_PLUGIN,
    TCG_CACHE_X_TORN,       /* a guest byte read twice, differently */
    TCG_CACHE_X_SPAN,       /* a guest read outside the TB's two pages */
    TCG_CACHE_X_FAKE,       /* bytes not read from guest memory */
    TCG_CACHE_X_FRONT_MAX,
    /* Back end */
    TCG_CACHE_X_UNKNOWN_REF = TCG_CACHE_X_FRONT_MAX, /* outward, no meaning */
    TCG_CACHE_X_RAW_ADRP,   /* an ADRP without a declared consumer */
    TCG_CACHE_X_ORR_PTR,    /* a relocatable value as a logical immediate */
    TCG_CACHE_X_POOL_MIX,   /* pool dedup merged different meanings */
    TCG_CACHE_X_UNSUPPORTED,/* an emitter that can't be relocated */
    TCG_CACHE_X_TOO_MANY,   /* the record list overflowed */
    TCG_CACHE_X_PROV,       /* a recorded meaning didn't match the code */
    TCG_CACHE_X_LAZY,       /* lazy-sync data outside the hot part */
    TCG_CACHE_X_VERIFY,     /* the verifier found an unrecorded site */
    TCG_CACHE_X_INVALID,    /* the artifact fails the readers' validation */
    TCG_CACHE_X_MAX
};

/* Keep TBs that check their own code, from images' writable pages. */
extern bool tcg_cache_smc;
/* x-cache-lz4: entries are written coded; coded ones are always read. */
extern bool tcg_cache_lz4;
/*
 * x-cache-tidy: the store tcg_cache_tidy_id, a program's generated code,
 * loses what its launches no longer use (tcg-cache-tidy.h).  The ID is set
 * by the store's owner before its first lookup; 0: there is none.
 */
extern bool tcg_cache_tidy;
extern uint64_t tcg_cache_tidy_id;

extern const char *const tcg_cache_x_names[TCG_CACHE_X_MAX];
/* Why the last capture returned NULL. */
extern __thread unsigned tcg_cache_last_reason;

/* Provenance: what the value at a site is. */
enum {
    TCG_CAP_NONE,           /* not declared */
    TCG_CAP_ABS,            /* the value itself, unchanged */
    TCG_CAP_HELPER,         /* code or data in QEMU's image */
    TCG_CAP_STUB,           /* code generated at start-up (TCG_STUB_*) */
    TCG_CAP_OWN_TB,         /* the TB's struct (RX alias), plus an addend */
    TCG_CAP_THUNK,          /* the chunk's slow-path thunk */
    TCG_CAP_HOT,            /* a place in the TB's hot part */
    TCG_CAP_COLD,           /* a place in the TB's cold part */
    TCG_CAP_UNSUPPORTED,
};

enum {
    TCG_STUB_EPILOGUE0,     /* tcg_code_gen_epilogue */
    TCG_STUB_RET,           /* the epilogue's return path, tb_ret_addr */
    TCG_STUB_XPAGE,         /* tcg_xpage_stub */
    TCG_STUB_MAX
};

/* Forms: how a site encodes its value. */
enum {
    TCG_CAPF_NONE,
    TCG_CAPF_B26,           /* B, BL */
    TCG_CAPF_BCOND19,       /* B.cond, CBZ, CBNZ */
    TCG_CAPF_TBZ14,         /* TBZ, TBNZ */
    TCG_CAPF_LDRLIT19,      /* LDR (literal) */
    TCG_CAPF_ADR21,         /* ADR */
    TCG_CAPF_ADRP,          /* ADRP alone: a page-aligned value */
    TCG_CAPF_ADRP_ADD,      /* ADRP, then ADD of the low 12 bits */
    TCG_CAPF_ADRP_LDR,      /* ADRP, then LDR (unsigned offset), scaled */
    TCG_CAPF_RAW_ADRP,      /* ADRP whose consumer wasn't declared */
    TCG_CAPF_MOVW,          /* MOVZ or MOVN, then MOVKs (aux below) */
    TCG_CAPF_POOL64,        /* a 64-bit pool word */
    TCG_CAPF_REL32,         /* a 32-bit offset from the word to the target */
    TCG_CAPF_MAX
};

/* TCG_CAPF_MOVW's aux: the halfwords set, MOVN first, 64-bit. */
#define TCG_CAP_MOVW_MASK   0xf
#define TCG_CAP_MOVW_MOVN   0x10
#define TCG_CAP_MOVW_X      0x20

/* Constraints that later patching relies on. */
enum {
    TCG_CAPC_SLOT_LDRLIT = 1,   /* the slot reaches its target_addr by LDR */
};

/*
 * The serialized artifact.  Every offset is from the artifact's start;
 * every multi-byte field is in host order.
 */
#define TCG_CACHE_MAGIC     0x41435458      /* "XTCA" */
#define TCG_CACHE_VERSION   4

/* TCGCacheArt.flags */
#define TCG_CACHE_ART_SPLIT     1   /* hot and cold parts (tcg_tblayout) */
#define TCG_CACHE_ART_PAGE2     2   /* the TB uses the next page too */
#define TCG_CACHE_ART_SMC       4   /* checks its own code at its start */

/* A place in the TB: bit 31 says the cold part. */
#define TCG_CACHE_COLD_BIT      0x80000000u

typedef struct TCGCacheArt {
    uint32_t magic;
    uint32_t len;
    uint16_t version;
    uint16_t flags;
    uint16_t nb_slots;
    uint16_t n_rel;
    uint16_t n_con;
    uint16_t n_acq;
    uint16_t n_ext;
    uint16_t size;
    uint16_t icount;
    uint16_t jmp_call;
    uint8_t jmp_cold;
    uint8_t jmp_far;
    uint8_t loops;
    uint8_t edge_end;
    uint8_t chain_dead_in;
    uint8_t pad[3];
    uint32_t tb_flags;
    uint32_t cflags;
    uint32_t smc_crc;       /* TCG_CACHE_ART_SMC: the TB's, as below */
    uint64_t pc;
    uint64_t cs_base;
    uint32_t hot_len;       /* code and pool */
    uint32_t pool_off;      /* where the pool starts, or hot_len */
    uint32_t cold_len;      /* cold code */
    uint32_t search_len;    /* unwind data, after the cold code */
    uint32_t ext_bytes;     /* the guest bytes of all extents */
    uint16_t n_guard;
    uint16_t smc_len;
    uint32_t smc_stale;     /* a place */
    uint32_t smc_check_end;
} TCGCacheArt;

typedef struct TCGCacheArtSlot {
    uint32_t reset;         /* a place, or TB_JMP_OFFSET_INVALID */
    uint32_t insn;          /* a place, or TB_JMP_OFFSET_INVALID */
    uint32_t cond;          /* 0, or 1 + a place */
    uint8_t dead;
    uint8_t key;            /* the slot's entry key (TBJmpSlot.key) */
    uint8_t pad[2];
} TCGCacheArtSlot;

typedef struct TCGCacheArtRel {
    uint32_t site;          /* a place */
    uint8_t form;
    uint8_t kind;
    uint16_t aux;
    uint64_t val;           /* by kind: offset, stub, addend, value, place */
} TCGCacheArtRel;

typedef struct TCGCacheArtCon {
    uint32_t site;          /* a place */
    uint8_t kind;
    uint8_t slot;
    uint16_t pad;
} TCGCacheArtCon;

typedef struct TCGCacheArtExt {
    uint16_t off;           /* from the page of pc */
    uint16_t len;
} TCGCacheArtExt;

/*
 * A guard from translator_ptr_guard(): the code leaves directly to @val
 * for the jump at @pc if the pointer at @addr holds it.  The artifact is
 * for use only while it does.
 */
typedef struct TCGCacheArtGuard {
    uint64_t pc;
    uint64_t addr;
    uint64_t val;
    uint32_t size;          /* the pointer's: 4 or 8 */
    uint32_t pad;
} TCGCacheArtGuard;

/* The artifact's arrays and parts, located and bounds-checked. */
typedef struct TCGCacheArtView {
    const TCGCacheArt *h;
    const TCGCacheArtSlot *slot;
    const TCGCacheArtRel *rel;
    const TCGCacheArtCon *con;
    const uint64_t *acq;
    const TCGCacheArtGuard *guard;
    const TCGCacheArtExt *ext;
    const uint8_t *ext_bytes;
    const uint8_t *hot;
    const uint8_t *cold;
    const uint8_t *search;
} TCGCacheArtView;

bool tcg_cache_art_view(const void *art, size_t len, TCGCacheArtView *v);

/* Front end, during translation (with tcg_ctx->cap_on). */
void tcg_cache_tb_start(TCGContext *s, vaddr pc_first, unsigned page_bits);
void tcg_cache_exclude(TCGContext *s, unsigned reason);
void tcg_cache_read(TCGContext *s, vaddr pc, const void *p, size_t len);
void tcg_cache_acqrel(TCGContext *s, uint64_t pc);
void tcg_cache_guard(TCGContext *s, uint64_t pc, uint64_t addr, uint64_t val,
                     unsigned size);

/*
 * After translation, before the TB is published: the artifact (g_free
 * it), its length in *@lenp; or NULL, the reason counted.  @search is the
 * unwind data's RW address.
 */
void *tcg_cache_capture(TCGContext *s, TranslationBlock *tb,
                        const void *search, size_t search_len, size_t *lenp);

/*
 * Install: reserve the TB's places in the current layout (nothing moves
 * until commit), place and relocate it, then commit or abort.
 */
typedef struct TCGCacheRes {
    void *tb;               /* RW */
    void *hot;              /* RW */
    void *cold;             /* RW: cold code, then the unwind data */
    void *search;           /* RW */
    void *code_gen_ptr;     /* after commit */
    void *lay_cold;         /* after commit, split layout */
    const void *thunk;
    bool split;
} TCGCacheRes;

bool tcg_cache_reserve(TCGContext *s, const TCGCacheArtView *v,
                       TCGCacheRes *r);
TranslationBlock *tcg_cache_place(TCGContext *s, const TCGCacheArtView *v,
                                  const TCGCacheRes *r);
void tcg_cache_commit(TCGContext *s, const TCGCacheRes *r);

/*
 * What the OS layer provides for TCG_CACHE_ON.  An image is a mapped
 * executable: an identity (a hash of what names its contents) and the base
 * it is mapped at now; and how many bytes it takes there, or 0 where the
 * OS layer doesn't say.
 */
typedef struct TCGCacheImage {
    uint64_t id;
    uint64_t base;
    uint64_t size;
} TCGCacheImage;

/* A guarded routine's fault: this bit, the guard bit, and the address. */
#define TCG_CACHE_GFAULT        (1ull << 63)
#define TCG_CACHE_GFAULT_GUARD  (1ull << 62)

typedef struct TCGCacheHost {
    /*
     * Whether the guest page @page holds code a cached translation may
     * come from, and its image.  Called with mmap_lock held.
     */
    bool (*page_image)(vaddr page, TCGCacheImage *img);
    /*
     * The same for a page of an image that is writable, for a TB that
     * checks its own code (tcg_cache_smc); may be NULL.
     */
    bool (*page_image_smc)(vaddr page, TCGCacheImage *img);
    /*
     * Copy or compare host memory that may change or go under the
     * caller: 0 when copied or equal, 1 when different, or a fault code
     * (TCG_CACHE_GFAULT), after which @fault is called with it.
     */
    int64_t (*copy)(void *dst, const void *src, size_t len);
    int64_t (*compare)(const void *a, const void *b, size_t len);
    void (*fault)(int64_t code);
    /*
     * With files, artifacts are kept in them alone, not in memory too: what
     * a flush of the code buffer drops is then translated again, or comes
     * from the files if it has been published.
     */
    bool files_only;
    /* Testing: around the guest-byte comparison of a candidate. */
    void (*inject)(vaddr addr, bool before);
} TCGCacheHost;

extern const TCGCacheHost *tcg_cache_host;

/*
 * The guarded routines, for TCGCacheHost's copy and compare: leaf
 * functions whose source loads a fault handler recognises by PC
 * (tcg_cache_guard_pc).  The handler then resumes at the caller (the
 * routine's LR) with a fault code in the result register.  Elsewhere
 * they are plain copies and comparisons.
 */
int64_t tcg_cache_gcopy(void *dst, const void *src, size_t len);
int64_t tcg_cache_gcmp(const void *a, const void *b, size_t len);
bool tcg_cache_guard_pc(uintptr_t pc);
/* Where the guarded routines are assembly: their source loads' PCs. */
#define TCG_CACHE_GLOADS 6
extern const uintptr_t tcg_cache_gloads[TCG_CACHE_GLOADS];
/*
 * Testing: exercise the guarded routines on @p, two pages of @page bytes,
 * the first readable and writable, the second inaccessible.  The number
 * of failed checks; each is printed.
 */
int tcg_cache_selftest(uint8_t *p, size_t page);

/*
 * Testing (XTCG_CACHE_TRACE, the module's cachetrace): a line for each
 * translation with its key, outcome, guest-bytes hash and cost, through
 * tcg_cache_out (stderr unless the OS layer sets it).
 */
extern bool tcg_cache_trace;
extern void (*tcg_cache_out)(const char *line);
/*
 * Testing (cachetrace): the TBs installed from artifacts, with their key,
 * and a line for each link from one (and its slot), unlink, invalidation,
 * and for a flush ("flush", @tb NULL).
 */
void tcg_cache_trace_installed(const TranslationBlock *tb, uint64_t id,
                               uint64_t rva);
void tcg_cache_trace_event(const char *what, const TranslationBlock *tb,
                           int n, const TranslationBlock *dest);
/* Testing (XTCG_CACHE_TEST_RELOCFAIL): a relocation form that never fits. */
extern int tcg_cache_test_reloc_fail;

/*
 * The store: artifacts by image, rva, flags, cs_base and cflags, newest
 * first.  Under its own lock: tcg_cache_store_find's caller holds it while
 * it uses the candidates' artifacts (tcg_cache_store_lock); the other
 * functions take it.
 */
typedef struct TCGCacheCand {
    const void *art;
    size_t len;
    uint64_t base;
    int64_t fault;          /* for the caller: copying it out faulted */
} TCGCacheCand;

void tcg_cache_store_lock(void);
void tcg_cache_store_unlock(void);

#define TCG_CACHE_CANDS 4

/*
 * Keep @art (g_malloc'd; the store owns it now, or frees it): "stored",
 * "dup" (an identical candidate is kept) or "full".  A fifth candidate
 * for a key replaces the oldest.  One stored goes to the files too, with
 * @file_key, unless that is NULL.
 */
const char *tcg_cache_store_put(const TCGCacheImage *img, void *art,
                                size_t len,
                                const struct TCGStoreEnv *file_key);
bool tcg_cache_store_is_full(size_t len);
/* A hash of the guest bytes an artifact read: offsets, lengths, bytes. */
uint64_t tcg_cache_art_ghash(const void *art, size_t len);
int tcg_cache_store_find(uint64_t id, uint64_t rva, uint32_t flags,
                         uint64_t cs_base, uint32_t cflags,
                         TCGCacheCand *c);
/* Each stored artifact, for the dump. */
void tcg_cache_store_foreach(void (*fn)(void *opaque, uint64_t id,
                                        uint64_t rva, uint64_t base,
                                        const void *art, size_t len),
                             void *opaque);
/* A line describing a stored artifact, for the dump. */
int tcg_cache_dump_line(char *buf, size_t size, uint64_t id, uint64_t rva,
                        uint64_t base, const void *art, size_t len);

/*
 * Files: tcg-cache-store.h's, one store an image; what they hold and its
 * checks are in tcg-cache-file.c.inc, their users in tcg-cache-images.c.inc.
 */

/*
 * What an envelope holds.  Keys, content identities and lookups are each
 * kind's own.  A TB's artifact is this file's; other kinds are validated
 * by their owner (tcg_cache_kind_validate), and an unknown kind, or one
 * without its validator, is refused.
 */
enum {
    TCG_CACHE_KIND_TB,
    TCG_CACHE_KIND_UNIT,    /* a unit of the Windows modules' x-direct */
    TCG_CACHE_KIND_UNIT_COPY, /* an x64 one outside any image */
    TCG_CACHE_KINDS
};

/*
 * A kind's validation of an envelope's artifact (env + 1, env->len less
 * the envelope's header), against the envelope's key: TCG_CACHE_V_*.  It is
 * a lookup's candidate, which its @use gets next if it is valid.  Set by
 * the kind's owner before any lookup.
 */
extern int (*tcg_cache_kind_validate[TCG_CACHE_KINDS])(const void *env);

/* The readers' hard limits. */
#define TCG_CACHE_ART_MAX           (64 * 1024)
#define TCG_CACHE_MAX_EXT           64
#define TCG_CACHE_MAX_REL           1024
#define TCG_CACHE_MAX_ACQ           4096
#define TCG_CACHE_MAX_GUARD         64

/* The lazy-sync map's register byte for a constant. */
#define TCG_CACHE_LAZY_WB_CONST     0xff

/*
 * Testing (XTCG_CACHE_TEST_IMG_SHIFT): qemu-user's keys in an image a
 * 2^shift-byte region of the address space, not one image, so that there
 * are several.
 */
extern unsigned tcg_cache_test_img_shift;

/* What a check found (tcg_cache_validate and the readers). */
enum {
    TCG_CACHE_V_OK,
    TCG_CACHE_V_HEADER,
    TCG_CACHE_V_LIMIT,
    TCG_CACHE_V_SPAN,
    TCG_CACHE_V_EXTENT,
    TCG_CACHE_V_REL_ORDER,
    TCG_CACHE_V_REL_FORM,
    TCG_CACHE_V_REL_SITE,
    TCG_CACHE_V_REL_CANON,
    TCG_CACHE_V_REL_TARGET,
    TCG_CACHE_V_SLOT,
    TCG_CACHE_V_CON,
    TCG_CACHE_V_UNWIND,
    TCG_CACHE_V_LAZY,
    TCG_CACHE_V_KEY,
    TCG_CACHE_V_CHECK,
    TCG_CACHE_V_FAULT,
    TCG_CACHE_V_INSN,
    TCG_CACHE_V_MAX
};

extern uint8_t tcg_cache_fingerprint[16];
/*
 * The target's check of one insn's unwind data, as its
 * restore_state_to_opc will read it; unset, no artifact validates.
 */
extern bool (*tcg_cache_insn_ok)(const uint64_t *data, bool pcrel);
/* Testing: values of the second word the target's check must refuse. */
extern const uint64_t *tcg_cache_insn_bad;
extern int tcg_cache_insn_nbad;

const char *tcg_cache_v_name(int v);
uint64_t tcg_cache_hash64(uint64_t seed, const void *data, size_t len);
/*
 * Build the table of globals that lazy-writeback records may name, once
 * the target's globals exist and before anything is validated; until
 * then every record naming one is refused.  Idempotent.
 */
void tcg_cache_wb_init(void);
/* An artifact as it may be installed: TCG_CACHE_V_OK, or why not. */
int tcg_cache_validate(const void *art, size_t len);
/*
 * A hit's check: tcg_cache_validate's but the unwind data's, which each
 * TB installed from an artifact checks at its first use instead
 * (tcg_cache_unwind_first_use).  The checksum binds the artifact's bytes
 * to what this build validated when it captured them; every check left
 * here guards what installing reads and writes.  With
 * XTCG_CACHE_VALIDATE=always (testing), every check.
 */
int tcg_cache_validate_hit(const void *art, size_t len);
extern bool tcg_cache_validate_always;

/* The readers of a TB's unwind data. */
enum {
    TCG_CACHE_UNWIND_RESTORE,   /* cpu_unwind_data_from_tb */
    TCG_CACHE_UNWIND_LAZYSYNC,  /* tb_lazysync_unwind */
    TCG_CACHE_UNWIND_MAX
};

/*
 * Check the unwind data of @tb, installed from an artifact, before
 * @consumer's first decode of it: no lock, allocation or output, so that
 * it may run in a host signal handler.  Threads may check one TB at once.
 * Data that fails ends the process (tcg_cache_unwind_fatal): the TB may
 * already have run, and nothing can rebuild a state from it.
 */
void tcg_cache_unwind_first_use(TranslationBlock *tb, int consumer);

/*
 * A failed first-use check, for a debugger or a core: the first thread to
 * claim the record writes it, then sets @complete.  Termination never
 * waits for it.
 */
typedef struct TCGCacheFatal {
    uint32_t claim, complete;
    uint32_t consumer, reason;
    uint64_t pc;
} TCGCacheFatal;

extern TCGCacheFatal tcg_cache_fatal_record;
/*
 * How the OS layer ends the process at once, without exit handlers or
 * output; async-signal-safe, never returns.  Unset, abort().
 */
extern void (*tcg_cache_terminate)(void);
G_NORETURN void tcg_cache_unwind_fatal(uint64_t pc, int consumer,
                                       int reason);

/*
 * Testing: damage the unwind data at @search in place, its length kept,
 * as damage a checksum missed would; false if nothing in it applies.
 * XTCG_CACHE_TEST_UNWIND_DAMAGE=kind damages every TB installed from an
 * artifact; XTCG_CACHE_TEST_CAPTURE_DAMAGE=n every nth capture, before
 * its validation (a truncated LEB), and _AFTER=n after it, so that the
 * damage is published under a good checksum, as a writer the validation
 * missed would.  XTCG_CACHE_TEST_FIRSTUSE_PAUSE_MS=ms pauses a first-use
 * check before it completes.
 */
enum {
    TCG_CACHE_DAMAGE_NONE,
    TCG_CACHE_DAMAGE_TRUNCATED, /* the last LEB runs past the end */
    TCG_CACHE_DAMAGE_OVERLONG,  /* the first LEB longer than 64 bits */
    TCG_CACHE_DAMAGE_ROW,       /* a row the target's check refuses */
    TCG_CACHE_DAMAGE_WB,        /* a writeback record naming no global */
    TCG_CACHE_DAMAGE_MAX
};

bool tcg_cache_unwind_damage(uint8_t *search, uint32_t len, uint32_t icount,
                             int kind);
extern int tcg_cache_test_unwind_damage;
extern unsigned tcg_cache_test_capture_damage;
extern unsigned tcg_cache_test_capture_damage_after;
extern unsigned tcg_cache_test_firstuse_pause_ms;
/* Testing: forced duplicate installs, page tracking's oracle and cap. */
extern unsigned tcg_cache_test_dup;
extern bool tcg_cache_test_pt_verify;
extern unsigned tcg_cache_test_pt_cap;
#ifdef CONFIG_USER_ONLY
/* TBs waiting for page tracking (accel/tcg/tb-maint.c). */
size_t tb_pending_count(void);
/* Testing: the pending list and its page set on synthetic TBs. */
void tb_pending_selftest(void);
#endif
/* The slot forms placement resets (statistics). */
enum {
    TCG_CACHE_SLOT_PLAIN, TCG_CACHE_SLOT_COLD, TCG_CACHE_SLOT_NOP,
    TCG_CACHE_SLOT_CALL, TCG_CACHE_SLOT_COND,
};
/* Set once the files' directory is there. */
extern bool tcg_cache_have_files;
/* Whether captures are taken for them. */
extern bool tcg_cache_sink_on;
/* An artifact, by @key's kind and key fields (its others ignored). */
void tcg_cache_sink_put(const TCGStoreEnv *key, const void *art, size_t len,
                        int64_t now);

/* Their upkeep's statistics, printed. */
void tcg_cache_dir_stats(void);
/*
 * Start the writer over the stores in @top, in the cache's directory
 * @root (tcg-cache-upkeep.h), both of tcg_store_host_ops's; @t0 when
 * start-up began.
 */
void tcg_cache_dir_start(void *root, void *top, int64_t t0);
/*
 * The same with a writer that alone opens, reads and writes the cache's
 * files, so that they can be in a descriptor table of its own: @setup, run
 * by it, opens @root and @top.  First without @create, before this returns,
 * leaving them NULL if they aren't there; if so again, with it, once there
 * is something to write.  False from it, or if @spawn can't make the
 * writer's thread: the files are off.
 * The writer opens an image once it is met: a lookup before that waits a
 * little for it.
 */
typedef bool TCGCacheDirSetup(void **root, void **top, bool create);
bool tcg_cache_dir_start_apart(TCGCacheDirSetup *setup,
                               bool (*spawn)(void *(*fn)(void *)), int64_t t0);
/* With it: @id's code is about to run; its files opened ahead of that. */
void tcg_cache_files_meet(uint64_t id);
/* With it: what was captured is published now, before an exec. */
void tcg_cache_dir_flush(void);
/* With it: nothing is captured or written from here on. */
void tcg_cache_dir_stop(void);
/*
 * The process is ending and only this thread will run guest code: the
 * writer is stopped after its round, and what the sink holds published.
 */
void tcg_cache_dir_quiesce(void);
/*
 * After a quiesce, or for an end that can't have one (abandon: no
 * publication begins), whether the writer holds nothing and never will;
 * its thread id in @tid.
 */
bool tcg_cache_dir_writer_settled(int *tid);
void tcg_cache_dir_abandon(void);
/* A clean exit: captures stop, and what is left is published, at best. */
void tcg_cache_dir_exit(void);
void tcg_cache_dir_fork_start(void);
void tcg_cache_dir_fork_end(bool child);

/*
 * The candidates for a key in the files, each to @use until it returns
 * true, validated, with @buf holding it.  False if there are no files for
 * @id yet.
 */
bool tcg_cache_files_select(uint32_t kind, uint64_t id, uint64_t rva,
                            uint32_t flags, uint64_t cs_base, uint32_t cflags,
                            void *buf, size_t bufsz,
                            bool (*use)(const TCGStoreEnv *env, void *opaque),
                            void *opaque, uint64_t *rejects);
/* A lookup for @id found nothing it could use: its files may have more. */
void tcg_cache_files_missed(uint64_t id);
/*
 * Page @page of @id's files read, in the snapshot *@gen, or whichever
 * there is if that is 0, which it is then set to: 1; 0 past the last, or if
 * there are none or it can't be read; -1 if that snapshot is gone.
 */
int tcg_cache_files_touch(uint64_t id, uint64_t *gen, uint64_t page);
/*
 * @id's directory opened as @d, for a file of the caller's beside its store
 * (tcg-cache-upkeep.h: what names it may have): the caller's, to close.
 * False if there is none.  Not with tcg_cache_dir_start_apart.  Any thread.
 */
bool tcg_cache_files_dir(uint64_t id, TCGStoreDir *d);
/*
 * More work for the writer, between its rounds: run once for each time it
 * is asked for, if files may be written, until @stop says so, and soon, as
 * the process's end waits for it; publications wait until it is done.
 * Returns the bytes it wrote to files beside the stores.
 */
extern uint64_t (*tcg_cache_dir_extra)(bool (*stop)(void));
void tcg_cache_dir_extra_ask(void);
/*
 * With x-cache-tidy, for the stores that updates leave behind
 * (tcg-cache-upkeep.h): the version's directory's name; @from, which file
 * the image @id was loaded from, false if it can't be told; @file, whether
 * one is there still.  The writer calls them.  Before the start.
 */
struct TCGUpkeepFile;
void tcg_cache_dir_leftover(const char *version,
                            bool (*from)(uint64_t id,
                                         struct TCGUpkeepFile *f),
                            int (*file)(const struct TCGUpkeepFile *f));
/*
 * Testing (XTCG_CACHE_FUZZ=seed): the stored artifacts, at most @arts,
 * damaged in every way their check must catch: the number it didn't.
 * Under mmap_lock.
 */
int tcg_cache_fuzz(uint64_t seed, unsigned arts);

/*
 * Why an eligible lookup translated: no file candidate, or the last one
 * tried failed (tcg_cache_w_names).
 */
enum {
    TCG_CACHE_W_NONE,
    TCG_CACHE_W_HELPER,     /* a relocation to QEMU's image didn't fit */
    TCG_CACHE_W_STUB,       /* ... to a start-up stub */
    TCG_CACHE_W_THUNK,      /* ... to the chunk's slow-path thunk */
    TCG_CACHE_W_RELOC,      /* any other relocation or constraint */
    TCG_CACHE_W_KEYPC,      /* captured at another guest address */
    TCG_CACHE_W_KEY,        /* other key fields, or the page split */
    TCG_CACHE_W_OTHER,      /* guest bytes, promotion, eligibility, ... */
    TCG_CACHE_W_MAX
};

/* Why tcg_cache_place last returned NULL: the relocation's kind and form. */
extern __thread unsigned tcg_cache_fail_kind, tcg_cache_fail_form;

/* Counters, printed at exit with XTCG_CACHE_STATS. */
typedef struct TCGCacheStats {
    uint64_t tried, captured, bytes, excluded[TCG_CACHE_X_MAX];
    uint64_t installs, inst_fail_reserve, inst_fail_reloc, inst_fail_bytes;
    uint64_t inst_fail_con, inst_fail_promoted, inst_fail_key, inst_dup;
    uint64_t inst_fail_guard;
    uint64_t rel_kind[TCG_CAP_UNSUPPORTED + 1], rel_form[TCG_CAPF_MAX];
    uint64_t hot_bytes, cold_bytes, search_bytes, ext_total;
    uint64_t capture_ns, install_ns, capture_val_ns;
    /* First-use checks of unwind data (tcg_cache_unwind_first_use). */
    uint64_t unwind_checks[TCG_CACHE_UNWIND_MAX], unwind_repeats, unwind_ns;
    uint64_t test_unwind_damaged, test_capture_damaged, unwind_installed_wb;
    /* Installation: slot forms reset (TCG_CACHE_SLOT_*), duplicates forced. */
    uint64_t slot_forms[5], test_dups;
    /* Deferred page tracking (accel/tcg/tb-maint.c). */
    uint64_t pt_catch_query, pt_catch_cap, pt_caught, pt_pending_peak;
    uint64_t pt_pages_peak, pt_verified, pt_pending_removed;
    /* TCG_CACHE_ON */
    uint64_t translations, inel_capture, stored, store_dup, store_full;
    uint64_t store_bytes, lookups, look_inel, look_none, hits;
    uint64_t miss_base, miss_struct, miss_region, miss_inel, miss_fault;
    uint64_t flushes, inj_promote, copies, checks, guard_lost;
    /* Files */
    uint64_t file_lookups, file_hits, file_reject[TCG_CACHE_V_MAX];
    uint64_t sink_put, sink_raw, sink_dropped, sink_invalid, seal_ns;
    uint64_t published, publish_fail, publish_ns;
    uint64_t snaps, snap_skipped, snap_files, startup_ns, refresh_ns;
    uint64_t open_waits, open_wait_ns, asks, ask_late, ask_ns;
    uint64_t opens, open_ns, publish_busy, publish_bytes, img_full;
    uint64_t publish_no_room;
    uint64_t map_faults;
    uint64_t look_ns, copy_ns, check_ns, hit_ns;
    /* An install's parts (XTCG_CACHE_COSTS). */
    uint64_t inst_prep_ns, inst_res_ns, inst_place_ns, inst_flush_ns;
    uint64_t inst_link_ns;
    /* Files' candidates that didn't install: why, and what it cost. */
    uint64_t inst_fail_rk[TCG_CAP_UNSUPPORTED + 1];
    uint64_t inst_fail_rf[TCG_CAPF_MAX], inst_fail_kpc;
    uint64_t file_fail, file_fail_ns;
    uint64_t gen[TCG_CACHE_W_MAX], gen_ns[TCG_CACHE_W_MAX];
} TCGCacheStats;

/*
 * Each translation context counts its own translations' (x-partrans), and
 * everything else counts in tcg_cache_stats_shared; tcg_cache_stats is
 * the set the caller counts in, and tcg_cache_stats_sum adds them up.
 */
extern TCGCacheStats tcg_cache_stats_shared;
TCGCacheStats *tcg_cache_stats_here(void);
void tcg_cache_stats_sum(TCGCacheStats *sum);
#define tcg_cache_stats (*tcg_cache_stats_here())
void tcg_cache_print_stats(void);

#endif
