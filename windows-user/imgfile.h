/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The direct units (x-direct) of one image as one file, to be brought into a
 * process whole: their code, linked to each other, and tables of what
 * the engine must know of them.
 *
 * Everything in it is an offset: a place in the code in words from its
 * start, a RIP from the image's base (its RVA).  The code is made for one
 * base of the image and moved to another by a list of what differs.  It has
 * room for a dispatcher in front of it, IMGFILE_LEAD bytes, which its
 * branches go to; that is not in the file.
 *
 * The units are there one after another by the RVA they are entered at.
 * What doesn't depend on the process, as another image, is left out: units
 * with addresses of the module, built for one state of the x87, or for
 * other flags than the image's.
 */

#ifndef WINDOWS_USER_IMGFILE_H
#define WINDOWS_USER_IMGFILE_H

#include "unitrec.h"

#define IMGFILE_LEAD        96
#define IMGFILE_OUT         32          /* in it, the fault exit's place */
#define IMGFILE_CODE_MAX    (16u << 20)
#define IMGFILE_CHUNK_BITS  15          /* words of code */
#define IMGFILE_CHUNK       (1u << IMGFILE_CHUNK_BITS)
#define IMGFILE_CHUNKS_MAX  (IMGFILE_CODE_MAX / 4 / IMGFILE_CHUNK)
#define IMGFILE_IMAGE_MAX   (1u << 30)

/*
 * The code is in chunks of IMGFILE_CHUNK words, the last one shorter, no
 * unit in two: a user reads those it needs.  A chunk has parts of its own
 * of the tables that are used only with its code (ImgFile's cold); the
 * others are for the whole file.
 */

/* The tables for all of it, each sorted. */
enum {
    IMGFILE_PAGES,      /* ImgPage, by rva */
    IMGFILE_UNITS,      /* ImgUnit, by rva and by word */
    IMGFILE_ENTS,       /* ImgEnt, by rva */
    IMGFILE_RUNS,       /* ImgRun, a page's by off */
    IMGFILE_LINKS,      /* ImgLink, by the word linked to */
    IMGFILE_EXITS,      /* ImgExit, by rva */
    IMGFILE_SITES,      /* uint32_t: a link, by its site */
    IMGFILE_OUTS,       /* uint32_t: an exit, by its site */
    IMGFILE_FIELDS,     /* uint32_t: the RVA of a moving field */
    IMGFILE_CHUNKS,     /* ImgChunk, and one more, where all of them end */
    IMGFILE_PARTS
};

/* The fixed part, first in the file; the tables follow it, then the code. */
typedef struct ImgHdr {
    uint32_t magic, version;
    uint8_t fp[16];         /* the build's and its settings' fingerprint */
    uint64_t id, base;      /* the image's */
    uint32_t image_size;
    uint32_t hflags;        /* every unit's */
    uint32_t left;          /* units it could not take (imgfile_done) */
    uint32_t pad;
    uint32_t tab_at, tab_size, cold_at, cold_size, code_at, code_size;
    struct {
        uint32_t at, n;     /* from the tables' start, its elements */
    } part[IMGFILE_PARTS];
    uint64_t tab_sum;
    uint64_t check;         /* of the header up to here */
} ImgHdr;

/* A page of the image that units were made from. */
typedef struct ImgPage {
    uint32_t rva;
    uint32_t run, nrun;
    uint32_t pad;
    uint64_t sum;           /* of the bytes of its runs, one after another */
} ImgPage;

/* LEN bytes at OFF in the page that are units' instructions. */
typedef struct ImgRun {
    uint16_t off, len;
} ImgRun;

typedef struct ImgUnit {
    uint32_t rva;           /* where it is entered */
    uint32_t word, words;
    uint32_t insn;          /* its first in its chunk's instructions */
    uint16_t lo, hi;        /* its code's, from the start of RVA's page */
    uint16_t ninsn;
    uint16_t pad;
} ImgUnit;

/* Where a unit can be entered: its entry, a landing or a join; one a RIP. */
typedef struct ImgEnt {
    uint32_t rva, word;
} ImgEnt;

/* An access that may fault: its word << 8 | XTD_REC_*, its instruction. */
typedef struct ImgRec {
    uint32_t word_live, rva;
} ImgRec;

typedef struct ImgStub {
    uint32_t word, stub;    /* the access's word, its recovery stub's */
} ImgStub;

/* A unit's exit that is a branch to an entry; ENT, which one. */
typedef struct ImgLink {
    uint32_t ent, site;
} ImgLink;

/* One to a RIP of the image that has no unit, unlinked. */
typedef struct ImgExit {
    uint32_t rva, site;
} ImgExit;

/*
 * A chunk: its first unit, site and out, and its own tables, one after
 * another from AT of the cold ones: ImgRecs by the access's word, ImgStubs
 * by the access's word, the words to move by the image's (a word << 1, 1 if
 * a half) as uint32_t, and the instructions, uint16_t from their unit's
 * first page's start.
 */
typedef struct ImgChunk {
    uint32_t unit, site, out;
    uint32_t at, nrec, nstub, nfix, ninsn;
    uint64_t cold_sum, code_sum;
} ImgChunk;

/* A file read: its header and its tables. */
typedef struct ImgFile {
    ImgHdr h;
    uint32_t npage, nunit, nent, nlink, nexit, nfield, nchunk;
    const ImgPage *page;
    const ImgUnit *unit;
    const ImgEnt *ent;
    const ImgRun *run;
    const ImgLink *link;
    const ImgExit *exit;
    const uint32_t *site, *out, *field;
    const ImgChunk *chunk;
    const uint8_t *cold;    /* the chunks' own: valid where one was read */
} ImgFile;

/*
 * Whether H is the header of a file of SIZE bytes for the image ID and the
 * fingerprint FP, its places all in the file.
 */
bool imgfile_head(const ImgHdr *h, uint64_t size, const uint8_t fp[16],
                  uint64_t id);
/*
 * *F the file of H (which passed imgfile_head), with its tables at TAB, 8-byte
 * aligned, H->tab_size bytes, which stay the caller's: false if they are not
 * those that were written, or don't agree with each other.  COLD, aligned
 * alike, is room for H->cold_size bytes, its chunks' own tables.
 */
bool imgfile_tables(ImgFile *f, const ImgHdr *h, const void *tab,
                    const void *cold);
/*
 * Chunk K's own tables and its code: how many bytes, from the start of the
 * cold ones (or of the file's code) that far on.
 */
static inline uint32_t imgfile_cold(const ImgFile *f, uint32_t k, uint32_t *at)
{
    *at = f->chunk[k].at;
    return f->chunk[k + 1].at - *at;
}

static inline uint32_t imgfile_code(const ImgFile *f, uint32_t k, uint32_t *at)
{
    *at = 4 * k * IMGFILE_CHUNK;
    return MIN(4 * IMGFILE_CHUNK, f->h.code_size - *at);
}

/*
 * Whether chunk K is the file's, its own tables read to their place and all
 * the code's to be at CODE.
 */
bool imgfile_chunk(const ImgFile *f, uint32_t k, const uint32_t *code);
/*
 * Chunk K of that code for the image D on from the file's base (modulo 2^32
 * or 2^64).
 */
void imgfile_move(const ImgFile *f, uint32_t k, uint32_t *code, uint64_t d);
/*
 * Whether the bytes units were made from in page K are what the image holds
 * D on from the file's base.  BYTES, the page's, are changed.  READ gives
 * the four bytes of a field that lies across two pages.
 */
bool imgfile_page(const ImgFile *f, uint32_t k, uint8_t *bytes, uint64_t d,
                  bool (*read)(void *opaque, uint32_t rva, void *to),
                  void *opaque);

/* The first page at RVA or past it: npage if there is none. */
uint32_t imgfile_page_from(const ImgFile *f, uint32_t rva);
/* The entry at RVA, or NULL. */
const ImgEnt *imgfile_ent(const ImgFile *f, uint64_t rva);
/* The unit that has WORD of the code, or -1. */
int imgfile_unit(const ImgFile *f, uint32_t word);
/*
 * The record of the access at WORD, whose chunk was read, or NULL; *STUB, or
 * 0.
 */
const ImgRec *imgfile_rec(const ImgFile *f, uint32_t word, uint32_t *stub);
/* The first of *N links to WORDS words of the code from WORD on. */
const ImgLink *imgfile_links(const ImgFile *f, uint32_t word, uint32_t words,
                             uint32_t *n);
/* The first of *N exits to RVA. */
const ImgExit *imgfile_exits(const ImgFile *f, uint64_t rva, uint32_t *n);
/* Whether unit U, whose chunk was read, has an instruction at RVA. */
bool imgfile_holds(const ImgFile *f, uint32_t u, uint64_t rva);
/*
 * The next of unit U's entries, *K 0 at first and kept by the caller, or
 * NULL after the last.
 */
const ImgEnt *imgfile_next(const ImgFile *f, uint32_t u, uint32_t *k);

/* Unit U's guest code: from *LO to before *HI. */
static inline void imgfile_span(const ImgFile *f, uint32_t u, uint32_t *lo,
                                uint32_t *hi)
{
    uint32_t page = f->unit[u].rva & ~4095u;

    *lo = page + f->unit[u].lo;
    *hi = page + f->unit[u].hi;
}

/*
 * Making one.  The units are added by the RVA they are entered at, each a
 * view where the image is at BASE, whose bytes are the image's own.
 */
typedef struct ImgMaker ImgMaker;

ImgMaker *imgfile_maker(const uint8_t fp[16], uint64_t id, uint64_t base,
                        uint32_t image_size, uint32_t hflags);
/* V added: false if it is one that is left out, or there is no more room. */
bool imgfile_add(ImgMaker *m, const XtdUnitView *v);
/* The units added. */
uint32_t imgfile_added(const ImgMaker *m);
/*
 * The file, *SIZE bytes, to be freed with g_free, and M gone: NULL if it has
 * no units, or if STOP, asked between its steps, said so.  LEFT is how many
 * units there were for it that imgfile_add wouldn't take, for its users to
 * know that making it again won't bring those.
 */
uint8_t *imgfile_done(ImgMaker *m, uint32_t left, size_t *size,
                      bool (*stop)(void));
void imgfile_drop(ImgMaker *m);

#endif
