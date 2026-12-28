/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Which blocks of a store (tcg-cache-store.h) launches still use, and the
 * others removed: for a store of one program's generated code, which may
 * be other code at each launch.  Beside the store's own files, in its
 * directory (numbers in hexadecimal):
 *
 *   g-live-<launch>-<time>-<id>  open while a process of the launch lives
 *   g-use-<launch>-<id>          the key hashes of the blocks it used
 *   g-ages                       each block's last launch, and how many
 *                                have used it
 *   g-tidy                       open while a process tidies
 *
 * Processes that overlap are one launch.  When one has ended, the next to
 * tidy adds its blocks to the ages, as of the launch in which it ended.  A
 * block goes once enough launches have passed without it: by moving the
 * others to a new generation, a piece at a time, and then removing the older
 * ones.  This can stop anywhere, and the next process goes on.
 *
 * None of it decides whether a block is right: a loss or damage here costs
 * a translation, or room.
 */
#ifndef TCG_TCG_CACHE_TIDY_H
#define TCG_TCG_CACHE_TIDY_H

#include "tcg/tcg-cache-store.h"

typedef struct TCGTidy TCGTidy;

TCGTidy *tcg_tidy_new(void);
/* As a process's end leaves it, at any point: the files stay, not open. */
void tcg_tidy_free(TCGTidy *t, const TCGStoreDir *d);

/* For tests: the seconds since the epoch, and what is worth moving for. */
void tcg_tidy_setup(TCGTidy *t, int64_t (*now)(void), uint64_t min_bytes);

/* The block of key hash @kh is installed, or written.  Any thread. */
void tcg_tidy_use(TCGTidy *t, uint64_t kh);

/*
 * What was used since the last time added to this process's file in @d;
 * the first time, the process joins a launch.  Allocates nothing (the
 * host's own list may).
 */
void tcg_tidy_flush(TCGTidy *t, const TCGStoreDir *d);

/* The last flush, at the process's end.  Allocates nothing either. */
void tcg_tidy_leave(TCGTidy *t, const TCGStoreDir *d);

/*
 * Whether the work is overdue, as the processes before this one ended
 * before they could do it: then it is worth doing sooner, or at the end.
 */
bool tcg_tidy_due(const TCGTidy *t);
/* Whether there is none left for this process. */
bool tcg_tidy_done(const TCGTidy *t);

/*
 * A piece of the work, once a flush has joined the store.  True if there
 * is more: call it again.  @moved is set once a move has ended.
 */
bool tcg_tidy_step(TCGTidy *t, TCGStoreWriter *w, const TCGStoreDir *d,
                   TCGStoreStats *st, bool *moved);

/* Statistics: launches, blocks and bytes; @busy: a step found the lock held. */
typedef struct TCGTidyStats {
    uint32_t launch;
    uint64_t entries, bytes, dead, dead_bytes, kept_bytes, moves, aborts;
    uint64_t busy;
} TCGTidyStats;

const TCGTidyStats *tcg_tidy_stats(const TCGTidy *t);

#endif /* TCG_TCG_CACHE_TIDY_H */
