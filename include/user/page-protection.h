/*
 * QEMU page protection declarations.
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * SPDX-License-Identifier: LGPL-2.1+
 */
#ifndef USER_PAGE_PROTECTION_H
#define USER_PAGE_PROTECTION_H

#ifndef CONFIG_USER_ONLY
#error Cannot include this header from system emulation
#endif

#include "exec/vaddr.h"
#include "exec/translation-block.h"
#include "exec/mmu-access-type.h"

int page_unprotect(CPUState *cpu, tb_page_addr_t address, uintptr_t pc);

/*
 * A host fault while cpu->smc_check_tb is set, from reading that TB's
 * guest bytes at its entry (x-smc=check): the TB has gone stale.  Leaves
 * through the CPU loop with execution at the TB's start.
 */
G_NORETURN void tb_smc_check_fault(CPUState *cpu);

/*
 * tb_smc_stale_exit: @tb left through its TB-start exit because its code
 * check failed (tcg_smc_lean): discard it and resume at its start.
 */
G_NORETURN void tb_smc_stale_exit(CPUState *cpu, TranslationBlock *tb);

/*
 * x-smc-store=test: @tb left through its TB-start exit before its insn
 * number @insn, which would store into the code of a later one: discard it
 * and resume at that insn, which ends its TB from now on.
 */
G_NORETURN void tb_smc_store_exit(CPUState *cpu, TranslationBlock *tb,
                                  unsigned insn);

/* x-smc-store=test: whether the insn at @pc has stored into its own TB. */
bool tb_smc_store_known(vaddr pc);

/*
 * A host fault at HOST_PC in generated code, a read of HOST_ADDR: if it is
 * a TB's own check of its guest bytes at entry, emitted in the TB (before
 * any guest insn, reading those bytes), the TB has gone stale: returns
 * the code to resume at with the context of the fault, which discards the
 * TB.  Otherwise 0.
 */
uintptr_t tb_smc_inline_fault(uintptr_t host_pc, uintptr_t host_addr);

/*
 * x-smc=track: an OS layer that can have the guest's next store to a page
 * reported before it is done (tcg_smc_tracker, set before the accelerator's
 * initialization).  On the report it calls page_unprotect, and only then
 * lets the store through; both under the mmap lock, so that no store gets
 * through while translations of the page can still be entered.
 */
typedef struct TCGSmcTracker {
    /* Once, first: whether the host can. */
    bool (*start)(void);
    /*
     * Whether PAGE, writable and executable, is to be tracked.  A hint
     * without the mmap lock: another thread may change the answer at any
     * time, and track() asks again.
     */
    bool (*wants)(vaddr page);
    /* Track PAGE, writable: false if it isn't.  Under the mmap lock. */
    bool (*track)(vaddr page);
    /*
     * May be NULL.  Pages that aren't wanted for a time, and no other
     * thread to end that time: called now and then while TBs of such pages
     * run, even in a loop that never leaves generated code.  Its thread is
     * in cpu_exec(), between TBs.
     */
    void (*poll)(void);
} TCGSmcTracker;

extern const TCGSmcTracker *tcg_smc_tracker;

int page_get_flags(vaddr address);

/**
 * page_refresh_flags:
 * @address: guest address
 * @access: the access about to be made
 *
 * Fill or update the flags of @address's page from the host, for a user
 * mode that keeps them lazily.  True if they now allow @access by the
 * page's own protection (a store: PAGE_WRITE_ORG); QEMU may still have
 * write-protected the page, so callers check the flags they need.  Where
 * the flags are always current, this returns false.
 */
bool page_refresh_flags(vaddr address, MMUAccessType access);

/**
 * page_set_flags:
 * @start: first byte of range
 * @last: last byte of range
 * @set_flags: flags to set
 * @clr_flags: flags to clear
 * Context: holding mmap lock
 *
 * Modify the flags of a page and invalidate the code if necessary.
 * The flag PAGE_WRITE_ORG is positioned automatically depending
 * on PAGE_WRITE.  The mmap_lock should already be held.
 *
 * For each page, flags = (flags & ~clr_flags) | set_flags.
 * If clr_flags includes PAGE_VALID, this indicates a new mapping
 * and page_reset_target_data will be called as well.
 */
void page_set_flags(vaddr start, vaddr last, int set_flags, int clr_flags);

void page_reset_target_data(vaddr start, vaddr last);

/**
 * page_check_range
 * @start: first byte of range
 * @len: length of range
 * @flags: flags required for each page
 *
 * Return true if every page in [@start, @start+@len) has @flags set.
 * Return false if any page is unmapped.  Thus testing flags == 0 is
 * equivalent to testing for flags == PAGE_VALID.
 */
bool page_check_range(vaddr start, vaddr last, int flags);

/**
 * page_check_range_empty:
 * @start: first byte of range
 * @last: last byte of range
 * Context: holding mmap lock
 *
 * Return true if the entire range [@start, @last] is unmapped.
 * The memory lock must be held so that the caller will can ensure
 * the result stays true until a new mapping can be installed.
 */
bool page_check_range_empty(vaddr start, vaddr last);

/**
 * page_find_range_empty
 * @min: first byte of search range
 * @max: last byte of search range
 * @len: size of the hole required
 * @align: alignment of the hole required (power of 2)
 *
 * If there is a range [x, x+@len) within [@min, @max] such that
 * x % @align == 0, then return x.  Otherwise return -1.
 * The memory lock must be held, as the caller will want to ensure
 * the returned range stays empty until a new mapping can be installed.
 */
vaddr page_find_range_empty(vaddr min, vaddr max, vaddr len, vaddr align);

/**
 * page_get_target_data
 * @address: guest virtual address
 * @size: per-page size
 *
 * Return @size bytes of out-of-band data to associate
 * with the guest page at @address, allocating it if necessary.  The
 * caller should already have verified that the address is valid.
 * The value of @size must be the same for every call.
 *
 * The memory will be freed when the guest page is deallocated,
 * e.g. with the munmap system call.
 */
__attribute__((returns_nonnull))
void *page_get_target_data(vaddr address, size_t size);

typedef int (*walk_memory_regions_fn)(void *, vaddr, vaddr, int);
int walk_memory_regions(void *, walk_memory_regions_fn);
/* The same for the regions that overlap [@start, @last], each whole. */
int walk_memory_regions_in(void *, walk_memory_regions_fn,
                           vaddr start, vaddr last);

void page_dump(FILE *f);

#endif
