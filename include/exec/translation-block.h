/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Definition of TranslationBlock.
 *  Copyright (c) 2003 Fabrice Bellard
 */

#ifndef EXEC_TRANSLATION_BLOCK_H
#define EXEC_TRANSLATION_BLOCK_H

#include "qemu/atomic.h"
#include "qemu/thread.h"
#include "exec/cpu-common.h"
#include "exec/vaddr.h"
#ifdef CONFIG_USER_ONLY
#include "qemu/interval-tree.h"
#include "exec/target_page.h"
#else
#include "system/ram_addr.h"
#endif

/*
 * Page tracking code uses ram addresses in system mode, and virtual
 * addresses in userspace mode.  Define tb_page_addr_t to be an
 * appropriate type.
 */
#if defined(CONFIG_USER_ONLY)
typedef vaddr tb_page_addr_t;
#define TB_PAGE_ADDR_FMT "%" VADDR_PRIx
#else
typedef ram_addr_t tb_page_addr_t;
#define TB_PAGE_ADDR_FMT RAM_ADDR_FMT
#endif

/*
 * Translation Cache-related fields of a TB.
 * This struct exists just for convenience; we keep track of TB's in a binary
 * search tree, and the only fields needed to compare TB's in the tree are
 * @ptr and @size.
 * Note: the address of search data can be obtained by adding @size to @ptr.
 */
struct tb_tc {
    const void *ptr;    /* pointer to the translated code */
    size_t size;
    const uint8_t *search;  /* the unwind data */
};

struct TranslationBlock {
    /*
     * Guest PC corresponding to this block.  This must be the true
     * virtual address.  Therefore e.g. x86 stores EIP + CS_BASE, and
     * targets like Arm, MIPS, HP-PA, which reuse low bits for ISA or
     * privilege, must store those bits elsewhere.
     *
     * If CF_PCREL, the opcodes for the TranslationBlock are written
     * such that the TB is associated only with the physical page and
     * may be run in any virtual address context.  In this case, PC
     * must always be taken from ENV in a target-specific manner.
     * Unwind information is taken as offsets from the page, to be
     * deposited into the "current" PC.
     */
    vaddr pc;

    /*
     * Target-specific data associated with the TranslationBlock, e.g.:
     * x86: the original user, the Code Segment virtual base,
     * arm: an extension of tb->flags,
     * s390x: instruction data for EXECUTE,
     * sparc: the next pc of the instruction queue (for delay slots),
     * riscv: an extension of tb->flags.
     */
    uint64_t cs_base;

    uint32_t flags; /* flags defining in which context the code was generated */
    uint32_t cflags;    /* compile flags */

/* Note that TCG_MAX_INSNS is 512; we validate this match elsewhere. */
#define CF_COUNT_MASK    0x000001ff
#define CF_NO_GOTO_TB    0x00000200 /* Do not chain with goto_tb */
#define CF_NO_GOTO_PTR   0x00000400 /* Do not chain with goto_ptr */
#define CF_SINGLE_STEP   0x00000800 /* gdbstub single-step in effect */
#define CF_MEMI_ONLY     0x00001000 /* Only instrument memory ops */
#define CF_USE_ICOUNT    0x00002000
#define CF_INVALID       0x00004000 /* TB is stale. Set with @jmp_lock held */
#define CF_PARALLEL      0x00008000 /* Generate code for a parallel context */
#define CF_NOIRQ         0x00010000 /* Generate an uninterruptible TB */
#define CF_PCREL         0x00020000 /* Opcodes in TB are PC-relative */
#define CF_BP_PAGE       0x00040000 /* Breakpoint present in code page */
#define CF_STEP_ATOMIC   0x00080000 /* Running in cpu_exec_step_atomic */
#define CF_BP_CHECK      0x00100000 /* User mode: enter each page by a lookup */
#define CF_CLUSTER_MASK  0xff000000 /* Top 8 bits are cluster ID */
#define CF_CLUSTER_SHIFT 24

    /*
     * Above fields used for comparing
     */

    /*
     * The TB branches back to its own start (tcg_region), so unlinking
     * jumps does not get a vCPU out of it; invalidating it asks every vCPU to
     * leave its TB (do_tb_phys_invalidate).
     */
    bool loops;
    /*
     * System mode (tcg_edge_sys): an I/O access in the TB's last insn
     * needn't end a TB of its own: every exit checks the exit request,
     * or the TB has no edge checks (its successors check on entry).
     */
    bool edge_end;

    /* size of target code for this block (1 <= size <= TARGET_PAGE_SIZE) */
    uint16_t size;
    uint16_t icount;
    /*
     * Installed from a translation artifact (tcg-cache.h), its unwind
     * data not yet checked: both readers of tc.search check it first
     * (tb_unwind_check).  Set before the TB is published; cleared once.
     */
    uint8_t unwind_unchecked;

    struct tb_tc tc;
    /* Installed from an artifact: the unwind data's bytes, and its bound. */
    uint32_t search_len;
    uint32_t code_len;

    /*
     * Track tb_page_addr_t intervals that intersect this TB.
     * For user-only, the virtual addresses are always contiguous,
     * and we use a unified interval tree.  For system, we use a
     * linked list headed in each PageDesc.  Within the list, the lsb
     * of the previous pointer tells the index of page_next[], and the
     * list is protected by the PageDesc lock(s).
     */
#ifdef CONFIG_USER_ONLY
    IntervalTreeNode itree;
    /*
     * x-smc=check: whether the TB checks its guest bytes at entry; the
     * bytes its translation read, from its start (smc_len), and their
     * CRC32C then; smc_reject if they changed while it was translated.
     * smc_inline: the check is emitted in the TB, ending smc_check_end
     * bytes from tc.ptr; a fault of its reads resumes at smc_stale, its
     * path that discards the TB.
     */
    bool smc_check;
    bool smc_reject;
    bool smc_inline;
    /*
     * Page tracking's state (TB_PT_*), and while pending, the TB's index
     * in the pending list (accel/tcg/tb-maint.c).
     */
    uint8_t pt_state;
    uint16_t smc_len;
    uint16_t smc_check_end;
    uint32_t smc_crc;
    uint32_t pt_index;
    const void *smc_stale;
#else
    uintptr_t page_next[2];
    tb_page_addr_t page_addr[2];
#endif

    /* jmp_lock placed here to fill a 4-byte hole. Its documentation is below */
    QemuSpin jmp_lock;

    /* The following data are used to directly call another TB from
     * the code of this one. This can be done either by emitting direct or
     * indirect native jump instructions. These jumps are reset so that the TB
     * just continues its execution. The TB can be linked to another one by
     * setting one of the jump targets (or patching the jump instruction).
     * Jumps are numbered 0 to TB_JMP_SLOTS - 1, except TB_EXIT_REQUESTED.
     */
#define TB_JMP_SLOTS 8
#define TB_JMP_OFFSET_INVALID UINT32_MAX /* indicates no jump generated */
    /*
     * The goto_tb slots that leave by a host call (tcg_gen_call_tb), and
     * TB_JMP_RET_LANDING if host returns may enter the TB
     * (tcg_gen_push_ret).
     */
    uint16_t jmp_call;
#define TB_JMP_RET_LANDING (1u << TB_JMP_SLOTS)
    /*
     * Whether this TB writes the chain-dead globals before it reads
     * them, so that jumps to it may skip storing them (TBJmpSlot.dead).
     */
    bool chain_dead_in;
    /*
     * The goto_tb slots whose unlinked path is out of line, at the TB's
     * end (tcg_goto_tb_cold): a slot is one direct branch, to the TB it
     * is linked to if in range, else to a trampoline right before its
     * reset address, else to the reset address.
     */
    uint8_t jmp_cold;
    /*
     * The slots whose trampoline loads the target address from afar
     * (the TB struct out of literal range): one insn longer.
     */
    uint8_t jmp_far;
    /*
     * The number of slots in jmp[]: one past the highest slot the
     * translation issued, or none (tcg_tb_trim_slots).
     */
    uint8_t nb_slots;

    /*
     * Each TB has a NULL-terminated list (jmp_list_head) of incoming jumps.
     * Each TB can have several outgoing jumps, and therefore can participate
     * in several lists. The list entries are kept in jmp[].list_next. The
     * low bits of the pointers in these lists (TB_JMP_TAG_MASK) encode
     * which of the list entries is to be used in the pointed TB.
     *
     * List traversals are protected by jmp_lock. The destination TB of each
     * outgoing jump is kept in jmp[].dest so that the appropriate jmp_lock
     * can be acquired from any origin TB.
     *
     * jmp[].dest are tagged pointers as well. The LSB is set when the TB is
     * being invalidated, so that no further outgoing jumps from it can be
     * set.
     *
     * jmp_lock also protects the CF_INVALID cflag; a jump must not be chained
     * to a destination TB that has CF_INVALID set.
     */
    uintptr_t jmp_list_head;

    /* The goto_tb slots, nb_slots of them (tb_struct_size). */
    struct TBJmpSlot {
        uint32_t reset_offset;  /* offset of original target */
        uint32_t insn_offset;   /* offset of direct jump insn */
        /*
         * For a slot that is the first insn at a label which one
         * conditional branch reaches: 1 + that branch's offset, else 0.
         * Linking the slot points the branch at the same TB when it can
         * reach it, so that the taken path doesn't take a second branch.
         */
        uint32_t cond;
        /* 1 + the slot of its tcg_gen_goto_tb_dead(), or 0. */
        uint8_t dead;
        /*
         * tcg_ccentry: the entry key (tb_entry_key) a TB must have for
         * this slot to link to it, or 0: the slot doesn't leave the
         * target's entry state in the CPU state when linked.
         */
        uint8_t key;
        uintptr_t target_addr;  /* target address */
        uintptr_t list_next;
        uintptr_t dest;
    } jmp[];
};

/*
 * tcg_ccentry: the target's entry key of @tb (x86: its entry flags state
 * + 1), kept in cs_base's bits 32-39, which targets that use it leave
 * free; 0 for an ordinary TB.
 */
#define TB_ENTRY_KEY_SHIFT 32

static inline unsigned tb_entry_key(const TranslationBlock *tb)
{
    return (tb->cs_base >> TB_ENTRY_KEY_SHIFT) & 0xff;
}

/* The bytes a TB struct with @nb_slots goto_tb slots takes. */
static inline size_t tb_struct_size(unsigned nb_slots)
{
    return offsetof(TranslationBlock, jmp) +
           nb_slots * sizeof(struct TBJmpSlot);
}

#define TB_JMP_TAG_MASK ((uintptr_t)TB_JMP_SLOTS - 1)

/* The alignment given to TranslationBlock during allocation. */
#define CODE_GEN_ALIGN  16

/* Hide the qatomic_read to make code a little easier on the eyes */
static inline uint32_t tb_cflags(const TranslationBlock *tb)
{
    return qatomic_read(&tb->cflags);
}

bool tcg_cflags_has(CPUState *cpu, uint32_t flags);
void tcg_cflags_set(CPUState *cpu, uint32_t flags);

/*
 * tcg_breakpoints_changed() - @cpu's breakpoints were inserted or removed
 *
 * For user mode where the guest sets breakpoints itself
 * (gdb_may_set_breakpoints() is false).  Called by @cpu's own thread,
 * outside generated code.  The pages of @cpu's breakpoints join those that
 * code on other pages enters only through a TB lookup, and so
 * check_for_breakpoints() (tcg_breakpoint_page()).  Once there is no room
 * for more, a CPU with a breakpoint elsewhere runs translations of its own
 * (CF_BP_CHECK), which enter every page so.
 */
void tcg_breakpoints_changed(CPUState *cpu);
#ifdef CONFIG_USER_ONLY
/*
 * tcg_breakpoint_page() - whether a CPU set a breakpoint in @addr's page
 *
 * Once a page is one, it stays one, for all CPUs.  No TB on another page
 * links to one there or contains code of the page.
 */
bool tcg_breakpoint_page(vaddr addr);
#endif

#ifdef CONFIG_USER_ONLY
/* TranslationBlock.pt_state */
enum {
    TB_PT_ABSENT,       /* not in page tracking */
    TB_PT_PENDING,      /* recorded, not yet in the interval tree */
    TB_PT_IN_TREE,
};
#endif

static inline tb_page_addr_t tb_page_addr0(const TranslationBlock *tb)
{
#ifdef CONFIG_USER_ONLY
    return tb->itree.start;
#else
    return tb->page_addr[0];
#endif
}

static inline tb_page_addr_t tb_page_addr1(const TranslationBlock *tb)
{
#ifdef CONFIG_USER_ONLY
    tb_page_addr_t next = tb->itree.last & TARGET_PAGE_MASK;
    return next == (tb->itree.start & TARGET_PAGE_MASK) ? -1 : next;
#else
    return tb->page_addr[1];
#endif
}

static inline void tb_set_page_addr0(TranslationBlock *tb,
                                     tb_page_addr_t addr)
{
#ifdef CONFIG_USER_ONLY
    tb->itree.start = addr;
    /*
     * To begin, we record an interval of one byte.  When the translation
     * loop encounters a second page, the interval will be extended to
     * include the first byte of the second page, which is sufficient to
     * allow tb_page_addr1() above to work properly.  The final corrected
     * interval will be set by tb_page_add() from tb->size before the
     * node is added to the interval tree.
     */
    tb->itree.last = addr;
#else
    tb->page_addr[0] = addr;
#endif
}

static inline void tb_set_page_addr1(TranslationBlock *tb,
                                     tb_page_addr_t addr)
{
#ifdef CONFIG_USER_ONLY
    /* Extend the interval to the first byte of the second page.  See above. */
    tb->itree.last = addr;
#else
    tb->page_addr[1] = addr;
#endif
}

/* TranslationBlock invalidate API */
void tb_invalidate_phys_range(CPUState *cpu, tb_page_addr_t start,
                              tb_page_addr_t last);

#endif /* EXEC_TRANSLATION_BLOCK_H */
