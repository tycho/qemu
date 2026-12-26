/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * A direct unit (x-direct) as compiled, and its record: the same in few
 * bytes, for keeping it outside the process.
 */

#ifndef WINDOWS_USER_UNITREC_H
#define WINDOWS_USER_UNITREC_H

/*
 * A unit to publish, as compiled: its code before placement, the words
 * placing it patches (its branches to the dispatcher and the fault exit),
 * its links, instructions, records, landings and joins.  From the builder
 * or a record.
 */
typedef struct XtdUnitView {
    uint64_t pc, lo, hi;
    uint32_t hflags;
    uint32_t x87;           /* XtdBuild's: not in a record */
    int words, insns, nrec, nland, njoin, nlink, ndisp, nflt;
    int nstop_unit, nkept, nmov, nhost, pool_at, nbytes, nfield, nhalf;
    int nstub;
    bool moves;             /* built with xtd_build_reloc */
    bool c32;               /* of 32-bit code */
    /*
     * What the literals that are host code's addresses (at host_at) are
     * less than: 0 in a unit just built, the module's base in a record.
     */
    uint64_t host_base;
    const uint32_t *code;
    const int32_t *disp_at, *flt_at, *link_word, *rec_at, *rec_insn;
    const int32_t *land_word, *join_word, *mov_at, *host_at;
    const uint64_t *link_rip, *insn, *land_rip, *join_rip;
    const uint8_t *insn_len, *rec_live;
    /* The records with a recovery stub, in order, and the stubs. */
    const int32_t *stub_rec, *stub_word;
    /* The guest's: the instructions' bytes one after another, nbytes. */
    const uint8_t *bytes;
    /*
     * In 32-bit code that moves: where in BYTES its moving fields are, 4
     * bytes each; the words loading the upper half of one, and which.
     */
    const int32_t *field_at, *half_at, *half_field;
} XtdUnitView;

/* XTD_RIP_TCG: an exit's literal and link may have it, besides the RIP. */
#define UNITREC_RIP_TAG     (1ull << 63)
#define UNITREC_RIP_TAG32   (1ull << 62)    /* 32-bit code's alone */

/*
 * A record is the view's counts, code and lists, then the bytes of its
 * instructions.  What lies between them the unit doesn't depend on, as
 * every way there is an exit.  It holds no address: RIPs are differences
 * from the unit's first, the moving literals from its entry, those of host
 * code from the module's base.  A moving field is its difference from the
 * entry too, and the halves loaded from it are zero, made from it again
 * when the record is read.  So one unit's records are the same bytes in
 * every process, and those of a unit that moves wherever its page is.  Its
 * entry's RIP and hflags are its key's, for the reader to give; so is a
 * checksum, for the record's keeper.
 */

/* At most this many bytes for V's record. */
size_t unitrec_bound(const XtdUnitView *v);
/* V's record at OUT, HOST_BASE the module's base: its length. */
size_t unitrec_pack(const XtdUnitView *v, uint64_t host_base, uint8_t *out);
/* The room the lists of V take unpacked. */
size_t unitrec_room(const XtdUnitView *v);
/* Whether the record REC, not checked otherwise, says its unit moves. */
bool unitrec_moves(const uint8_t *rec, size_t len);
/*
 * The record REC, LEN bytes on, of a unit entered at PC under HFLAGS: *V
 * viewing it in ROOM (ROOM_SIZE bytes, 8-byte aligned) and REC, as it is
 * where PC is: its literals, moving fields and what loads them moved.
 * False if it isn't the record of a consistent unit, whatever its bytes,
 * or its unit can't be there: nothing past REC + LEN is read, nor past
 * ROOM + ROOM_SIZE written.  HOST_BASE and HOST_SIZE are the module's.
 */
bool unitrec_unpack(const uint8_t *rec, size_t len, uint64_t pc,
                    uint32_t hflags, uint64_t host_base, uint64_t host_size,
                    void *room, size_t room_size, XtdUnitView *v);
/*
 * V's next run of instructions that follow each other, the first of them
 * *K (0 at first): its first RIP into *PC, and its length, or 0 after the
 * last.  Their bytes are the next so many of V->bytes.
 */
size_t unitrec_run(const XtdUnitView *v, int *k, uint64_t *pc);

/* The 64-bit literal, a pair of words, at W, D added to it. */
static inline void unitrec_lit_add(uint32_t *w, uint64_t d)
{
    uint64_t x = ((uint64_t)w[1] << 32 | w[0]) + d;

    w[0] = x;
    w[1] = x >> 32;
}

#endif
