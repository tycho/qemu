/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The translation cache's upkeep: how much all its stores
 * (tcg-cache-store.h) may take together, and which go first.
 *
 * The cache's directory has one for each version of QEMU, in it one for
 * each target and fingerprint, and in that an image's store each:
 *
 *   v11.2.0-945-g915853612f8/x86_64-<fingerprint>/<image>/
 *
 * An image's last use is its directory's modification time, which a file
 * made in it renews, and a process that uses it, once it is a day old.
 * Over the budget, the least recently used images go, of any version.  An
 * image that goes takes only names with it: whoever has its files mapped
 * keeps them.  A removal can stop anywhere, and the next one goes on.
 *
 * Two kinds of store go earlier, if TCGUpkeep's @version and @file say so
 * (and first where there is too much):
 *
 * - Those of another version of QEMU, once a fortnight has passed without a
 *   use of any of that version's.
 * - One whose image is no longer there to be run: a file in it, "g-from",
 *   names the files the image was loaded from.  Once none of them has been
 *   there for a fortnight, or each is another by now, as after an update,
 *   and the store wasn't used meanwhile.  What can't be told, as with a
 *   disk that is away, counts as there; so does an image that came back
 *   from elsewhere, as a library that is unpacked at each start.
 *
 * With too little free, nothing is written, and the budget shrinks until
 * there is enough again.
 *
 * What the stores take is kept in a file, "upkeep", which each process
 * adds to as it writes.  Only once that passes the budget, or is a week
 * old, does a process look at them all.  Every lock is only tried.
 */

#ifndef TCG_TCG_CACHE_UPKEEP_H
#define TCG_TCG_CACHE_UPKEEP_H

#include "tcg/tcg-cache-store.h"

/* A file that an image was loaded from. */
#define TCG_UPKEEP_PATH     1000

typedef struct TCGUpkeepFile {
    uint64_t file;          /* a hash of what tells it from another version */
    uint64_t volume;        /* the disk's identity */
    uint32_t len;           /* of the path, in bytes */
    uint8_t path[TCG_UPKEEP_PATH];
} TCGUpkeepFile;

typedef enum {
    TCG_FILE_THERE,
    TCG_FILE_GONE,          /* not there, or another in its place */
    TCG_FILE_UNKNOWN,
} TCGUpkeepFound;

typedef struct TCGUpkeep {
    const TCGStoreOps *ops;
    void *root;             /* the cache's directory */
    /*
     * The budget: a tenth of what is free and the cache, within these,
     * unless free_min is not met.
     */
    uint64_t min, max;
    uint64_t free_min;      /* nothing is written with less free */
    int again;              /* the seconds between two looks, at least */
    int gone_s, stale_s;    /* the fortnights above */
    /* Asked between steps: whether to leave the rest.  May be NULL. */
    bool (*stop)(void);
    int64_t (*now)(void);   /* seconds since the epoch */
    const char *version;    /* this QEMU's directory, or NULL */
    /* Whether @f is there still.  May be NULL. */
    TCGUpkeepFound (*file)(const TCGUpkeepFile *f);

    uint64_t owed;          /* written, and not added yet */
    int64_t looked;         /* when this process last looked, or 0 */
    /* Statistics. */
    uint64_t total;         /* as last known */
    uint64_t looks, look_ns, removed, removed_bytes, busy;
    uint64_t gone, stale;   /* of those removed: the two kinds above */
} TCGUpkeep;

/* The limits' defaults over the cache at @root. */
void tcg_upkeep_init(TCGUpkeep *u, const TCGStoreOps *ops, void *root);

/* Whether the disk has room for writing at all. */
bool tcg_upkeep_room(const TCGUpkeep *u);

/*
 * @bytes were written.  True if tcg_upkeep_look is due.  Allocates
 * nothing.
 */
bool tcg_upkeep_wrote(TCGUpkeep *u, uint64_t bytes);

/*
 * What the stores take, found anew, and the oldest removed if too much.
 * False if it didn't get to the end: another process is at it, or it was
 * stopped.
 */
bool tcg_upkeep_look(TCGUpkeep *u);

/* @dir, an image's or the fingerprint's, is in use: its time renewed. */
void tcg_upkeep_used(const TCGUpkeep *u, void *dir);

/*
 * @dir, an image's, is used with the image loaded from @f: noted in it.
 * False if another process holds its lock.
 */
bool tcg_upkeep_from(const TCGUpkeep *u, void *dir, const TCGUpkeepFile *f);

/*
 * The version's directory's name: @pkgversion, as git describe gives it,
 * or else @version and that.
 */
void tcg_upkeep_version(char name[64], const char *version,
                        const char *pkgversion);

#endif /* TCG_TCG_CACHE_UPKEEP_H */
