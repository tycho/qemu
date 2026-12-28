/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The translation cache's files (tcg/tcg-cache-store.c): one store an
 * image, a directory holding
 *
 *   lock                   held by the one writer, which only tries it
 *   tmp                    a file being written, by the lock's holder
 *   g-<number>.dat         a generation: a header, then batches
 *   g-<number>.idx-<count> an index over its first <count> batches
 *
 * (numbers in hexadecimal, of fixed width).  A batch is a header, the
 * envelopes captured, a table of them sorted by their keys' hashes, and a
 * trailer, written front to back: its trailer makes it whole.  A file is
 * written under another name and renamed, except that a generation's
 * batches are appended to it.  A published file is never shortened,
 * repaired or written over: the first batch that isn't whole ends what
 * can be read, and a writer that finds one there starts another
 * generation, since readers may have the file mapped.
 *
 * Files are untrusted, and may be damaged (nothing is synced to disk, so
 * a power cut can leave a whole trailer after bytes that never arrived):
 * every read of a mapped file goes through the guarded copy, every offset
 * is checked before its use, and every envelope has its own checksum.
 *
 * The store knows nothing of translation: an artifact is bytes, and the
 * caller validates it.
 */
#ifndef TCG_CACHE_STORE_H
#define TCG_CACHE_STORE_H

#define TCG_STORE_VERSION       2
#define TCG_STORE_ENV_MAGIC     0x56455458  /* "XTEV" */
#define TCG_STORE_DAT_MAGIC     0x54445458  /* "XTDT" */
#define TCG_STORE_BATCH_MAGIC   0x42425458  /* "XTBB" */
#define TCG_STORE_END_MAGIC     0x45425458  /* "XTBE" */
#define TCG_STORE_IDX_MAGIC     0x58495458  /* "XTIX" */

/* How an artifact is stored. */
enum {
    TCG_STORE_RAW,              /* as it is */
    TCG_STORE_PACKED,           /* in its kind's compact form */
    TCG_STORE_LZ4 = 0x80,       /* either, coded; a lookup decodes it */
};

/* An envelope: this header, then the stored artifact, padded to 8 bytes. */
typedef struct TCGStoreEnv {
    uint32_t magic;
    uint32_t len;           /* this header and the artifact as stored */
    uint32_t full;          /* the artifact's length */
    uint8_t kind;           /* the caller's kind of artifact */
    uint8_t method;         /* TCG_STORE_RAW... */
    uint16_t coded;         /* TCG_STORE_LZ4: what is stored, decoded */
    uint64_t id, rva, cs_base;
    uint32_t flags, cflags;
    uint64_t content;       /* XXH3_64 of the artifact */
    /* Of the header up to here, what is stored, and its dictionary. */
    uint64_t check;
} TCGStoreEnv;

/*
 * What is stored for @env, in the buffer it was read to: right after it,
 * or, in a compact form, where it ends as the artifact unpacked will.
 */
static inline void *tcg_store_stored(const TCGStoreEnv *env)
{
    size_t lead = env->method == TCG_STORE_PACKED
                  ? env->full - (env->len - sizeof(*env)) : 0;

    return (uint8_t *)(env + 1) + lead;
}

/* A table's or an index's entry, sorted by khash, then by where it is. */
typedef struct TCGStoreIdx {
    uint64_t khash;
    uint64_t at;            /* the envelope's offset / 8, its size / 8 */
} TCGStoreIdx;

#define TCG_STORE_AT_LEN_BITS   24

/*
 * A generation's header.  @uid is its own: a number may come again once
 * a directory has been emptied, and an index names both.
 */
typedef struct TCGStoreDat {
    uint32_t magic, version;
    uint8_t fp[16];         /* the build's and its settings' fingerprint */
    uint64_t id;            /* the image */
    uint64_t gen, uid;
    uint64_t pad;
    uint64_t check;         /* of the header up to here */
} TCGStoreDat;

typedef struct TCGStoreBatch {
    uint32_t magic;
    uint32_t seq;           /* its number in its generation, from 0 */
    uint64_t uid;
    uint64_t start;         /* its offset */
    uint32_t len;           /* from its header to its trailer's end */
    uint32_t n;             /* its envelopes */
    uint64_t prev;          /* the trailer's checksum before it, or 0 */
} TCGStoreBatch;

typedef struct TCGStoreEnd {
    TCGStoreBatch b;        /* its header again, with its own magic */
    uint64_t check;         /* of @b and the table before it */
} TCGStoreEnd;

typedef struct TCGStoreIdxHdr {
    uint32_t magic, version;
    uint8_t fp[16];
    uint64_t id, gen, uid;
    uint64_t end;           /* where the batches it covers end */
    uint64_t last;          /* the checksum of the last one's trailer */
    uint64_t n;             /* its entries */
    uint32_t count;         /* the batches it covers */
    uint32_t pad;
    uint64_t body;          /* of the entries (a merge checks it) */
    uint64_t check;         /* of the header up to here */
} TCGStoreIdxHdr;

/* The hard limits. */
#define TCG_STORE_FILE_MAX      (2048u << 20)
#define TCG_STORE_BATCH_MAX     (8u << 20)
#define TCG_STORE_BATCH_N       16384   /* envelopes */
#define TCG_STORE_ART_MAX       (256u << 10)
#define TCG_STORE_DICT          (64u << 10)
#define TCG_STORE_GENS          4       /* read by a snapshot */
#define TCG_STORE_TAIL_MAX      32      /* batches past an index */
#define TCG_STORE_CANDS         4       /* passed, of an index or a tail */

/* The OS's side, over directories, each a handle. */
typedef void TCGStoreEntryFn(void *opaque, const char *name, uint64_t size);

typedef struct TCGStoreOps {
    /* @name under @parent opened, or created first: ours, and checked. */
    void *(*dir_open)(void *parent, const char *name, bool create);
    void (*dir_close)(void *dir);
    /*
     * Each entry's name and size (0 but for a file), up to @max; false if
     * the listing failed.
     */
    bool (*list)(void *dir, TCGStoreEntryFn *fn, void *opaque, int max);
    /*
     * A file of ours, checked, to read or to append to.  Else NULL, and
     * *@bad if it isn't one and trying again won't help.
     */
    void *(*open)(void *dir, const char *name, bool append, uint64_t *size,
                  bool *bad);
    /* A new file; none of the name may exist. */
    void *(*create)(void *dir, const char *name);
    /*
     * The same in place of one that nobody has open like this, which its
     * maker left when it ended: NULL if somebody has.
     */
    void *(*create_alone)(void *dir, const char *name);
    bool (*write)(void *fh, const void *data, size_t len, uint64_t off);
    /* @len bytes of a file that open returned; false if not all of them. */
    bool (*read)(void *fh, void *data, size_t len, uint64_t off);
    /* A file that create returned renamed, never replacing one. */
    bool (*rename)(void *dir, void *fh, const char *from, const char *to);
    void (*close)(void *fh);
    /* The name goes at once, though the file may be open or mapped. */
    bool (*remove)(void *dir, const char *name);
    /* An empty directory. */
    bool (*dir_remove)(void *parent, const char *name);
    /*
     * Whether it has been removed, though its handle is still good.  May
     * make the lock file.
     */
    bool (*dir_gone)(void *dir);
    /* When an entry was last made or removed in it, or it was touched. */
    int64_t (*dir_time)(void *dir);
    void (*dir_touch)(void *dir);
    /* The bytes its disk has free, for this user. */
    uint64_t (*space)(void *dir);
    /* The first @size bytes mapped read-only, or NULL. */
    const void *(*map)(void *fh, size_t size);
    void (*unmap)(const void *map, size_t size);
    /*
     * The lock file's lock, if free at once.  Its holder may remove the
     * file.  A fork meanwhile would give the child a share in it: the
     * caller keeps the two apart.
     */
    void *(*trylock)(void *dir);
    void (*unlock)(void *lock);
    /*
     * From a mapped file: 0, or what @fault is called with if it couldn't
     * be read.  The host's own is a plain memcpy, which such a read ends
     * the process in: who can guard one puts that in a copy of these.
     */
    int64_t (*copy)(void *dst, const void *src, size_t len);
    void (*fault)(int64_t code);
} TCGStoreOps;

/* The first directory is opened before other threads use these. */
extern const TCGStoreOps tcg_store_host_ops;
/* POSIX hosts: its dir_open, below a directory's descriptor @at. */
void *tcg_store_dir_open_at(int at, const char *name, bool create);

/* An image's store. */
typedef struct TCGStoreDir {
    const TCGStoreOps *ops;
    void *dir;
    uint64_t id;
    uint8_t fp[16];
} TCGStoreDir;

/* A generation, as a snapshot sees it: fixed, whatever is appended. */
typedef struct TCGStoreGen {
    uint64_t gen, uid;
    const uint8_t *map;
    size_t size;            /* mapped */
    size_t end;             /* where the last whole batch ends; 0: none */
    uint64_t last;          /* that batch's trailer's checksum */
    uint32_t count;         /* its whole batches */
    bool sealed;            /* bytes that aren't a whole batch follow */
    bool more;              /* batches follow that this doesn't cover */
    const uint8_t *idx;     /* the index's file */
    size_t idx_size;
    uint64_t idx_n;
    uint32_t idx_count;     /* the batches it covers */
    /*
     * Its first TCG_STORE_DICT bytes, once it has them, are what those
     * after are coded against (TCG_STORE_LZ4): their hash, and a copy,
     * which the first lookup that needs one makes.
     */
    bool has_dict;
    uint64_t dict_hash;
    uint8_t *dict;
    int n_tail;
    struct {
        uint32_t at, n;     /* a table: its offset, its entries */
    } tail[TCG_STORE_TAIL_MAX];
} TCGStoreGen;

/* The newest generations first. */
typedef struct TCGStoreSnap {
    const TCGStoreOps *ops;
    uint64_t id;
    bool partial;           /* something listed couldn't be read: try later */
    int n;
    TCGStoreGen g[TCG_STORE_GENS];
} TCGStoreSnap;

/*
 * Fill in @s, or let it go.  Neither allocates or waits.  False, with an
 * empty snapshot, if the directory couldn't be listed.  A snapshot that lookups
 * were made in has memory that closing it frees.
 */
bool tcg_store_snap_open(TCGStoreSnap *s, const TCGStoreDir *d);
void tcg_store_snap_close(TCGStoreSnap *s);
/* Whether both cover the same batches. */
bool tcg_store_snap_same(const TCGStoreSnap *a, const TCGStoreSnap *b);

uint64_t tcg_store_key_hash(const TCGStoreEnv *key);
/*
 * An envelope of @art, stored as it is, for @key (its kind, id, rva,
 * cs_base, flags and cflags) at @out; the bytes used, a multiple of 8.
 */
size_t tcg_store_envelope(void *out, const TCGStoreEnv *key,
                          const void *art, size_t len);
/*
 * The same, but stored in the kind's compact form: its @packed bytes are
 * already at @out + sizeof(TCGStoreEnv).
 */
size_t tcg_store_envelope_packed(void *out, const TCGStoreEnv *key,
                                 size_t packed, const void *art, size_t len);
#define TCG_STORE_ENV_ROOM(len) ROUND_UP(sizeof(TCGStoreEnv) + (len), 8)

/* Why an entry was refused: tcg_store_select's and _each's @rejects. */
enum {
    TCG_STORE_R_OK,
    TCG_STORE_R_LIMIT,      /* a size or a method we don't have */
    TCG_STORE_R_FAULT,      /* outside the file, or it can't be read */
    TCG_STORE_R_HEADER,
    TCG_STORE_R_KEY,        /* another key's: the hashes are alike */
    TCG_STORE_R_CHECK,
    TCG_STORE_R_MAX
};

/*
 * The candidates for @key, each copied to @buf, its checksum checked, and
 * passed to @use until that returns true: the newest generation's first,
 * and of each those in its index, then those after it, either newest
 * first and at most TCG_STORE_CANDS; each artifact once.  @use returns
 * false for one it can't use.  A compact form is passed as it is stored,
 * at tcg_store_stored(), with room to unpack it in @buf.  The number
 * passed; the others counted in @rejects, by TCG_STORE_R_*.
 */
int tcg_store_select(const TCGStoreSnap *s, const TCGStoreEnv *key,
                     void *buf, size_t size,
                     bool (*use)(const TCGStoreEnv *env, void *opaque),
                     void *opaque, uint64_t *rejects);
/*
 * Every envelope of @s that passes its checksum, to @fn, until that returns
 * false; the count.
 */
uint64_t tcg_store_each(const TCGStoreSnap *s, void *buf, size_t size,
                        bool (*fn)(const TCGStoreEnv *env, void *opaque),
                        void *opaque, uint64_t *rejects);
/*
 * Page @page (4 KiB) of what @s maps read; false past the last, or if it
 * can't be read.
 */
bool tcg_store_touch(const TCGStoreSnap *s, uint64_t page);

/*
 * What a writer needs, allocated once, so that a publication allocates
 * nothing: a process publishes at its end, when another thread may have
 * been stopped anywhere.  One publication at a time.
 */
typedef struct TCGStoreWriter TCGStoreWriter;

TCGStoreWriter *tcg_store_writer_new(void);
void tcg_store_writer_free(TCGStoreWriter *w);
/*
 * The bytes at which a generation is closed, and the batches allowed
 * past the newest index: @tail_min where an index costs little for what
 * they hold, else 16 or 1/@tail_div of the batches there are; at most
 * TCG_STORE_TAIL_MAX.
 */
void tcg_store_writer_limits(TCGStoreWriter *w, uint64_t file_max,
                             int tail_min, int tail_div);

/*
 * Code what is written with LZ4, looking at @depth earlier places for each
 * match: more is smaller and slower.  0, the default: not at all.  Once
 * *@hurry isn't 0 (it may be NULL), the rest is written as it is.
 */
void tcg_store_writer_lz4(TCGStoreWriter *w, int depth, const int *hurry);

typedef enum TCGStoreResult {
    TCG_STORE_OK,
    TCG_STORE_NOTHING,      /* all of it was there */
    TCG_STORE_BUSY,         /* another writer has the lock */
    TCG_STORE_FAILED,       /* the files refused */
    TCG_STORE_BAD,          /* @buf doesn't hold envelopes */
} TCGStoreResult;

typedef struct TCGStoreStats {
    uint64_t batches, entries, bytes, dups;
    uint64_t idx, idx_bytes, gens, removed;
} TCGStoreStats;

/*
 * The envelopes of @d's image among the @len bytes of envelopes at @buf
 * appended, less those there already and those of a key that has 64 in the
 * newest generation.  Waits for nothing and allocates nothing (the host's
 * own list may).  What it did is added to @st.
 */
TCGStoreResult tcg_store_publish(TCGStoreWriter *w, const TCGStoreDir *d,
                                 const void *buf, size_t len,
                                 TCGStoreStats *st);
/*
 * For moving what is worth keeping to a new generation.
 *
 * Each entry of generation @i of @s to @fn, from its tables: nothing of
 * the entry itself is read.  False if not all of them could be.
 */
bool tcg_store_walk(const TCGStoreSnap *s, int i,
                    void (*fn)(void *opaque, const TCGStoreIdx *e),
                    void *opaque);
/*
 * Entry @e of generation @i of @s at @buf, as an envelope to publish: its
 * size, or 0 if it is damaged.  *@fault: it couldn't be read.
 */
size_t tcg_store_fetch(const TCGStoreSnap *s, int i, const TCGStoreIdx *e,
                       void *buf, size_t size, bool *fault);
#define TCG_STORE_FETCH_ROOM    (2 * TCG_STORE_ART_MAX + 4096)
/*
 * Publications go to generation @gen or a later one, a new one if there is
 * none, and only what those hold counts as there.  0, the default: off.
 */
void tcg_store_writer_into(TCGStoreWriter *w, uint64_t gen);
/*
 * The generations before @gen removed, if they are as in @was.  Without a
 * generation from @gen on, only if @empty.
 */
TCGStoreResult tcg_store_drop(TCGStoreWriter *w, const TCGStoreDir *d,
                              const TCGStoreSnap *was, uint64_t gen,
                              bool empty, TCGStoreStats *st);

/* The smallest image ID in @buf that is at least *@id: false if none. */
bool tcg_store_next_id(const void *buf, size_t len, uint64_t *id);

#endif
