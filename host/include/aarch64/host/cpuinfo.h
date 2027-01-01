/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Host specific cpu identification for AArch64.
 */

#ifndef HOST_CPUINFO_H
#define HOST_CPUINFO_H

#define CPUINFO_ALWAYS          (1u << 0)  /* so cpuinfo is nonzero */
#define CPUINFO_LSE             (1u << 1)
#define CPUINFO_LSE2            (1u << 2)
#define CPUINFO_AES             (1u << 3)
#define CPUINFO_PMULL           (1u << 4)
#define CPUINFO_BTI             (1u << 5)
#define CPUINFO_CSSC            (1u << 6)
#define CPUINFO_LRCPC           (1u << 7)
#define CPUINFO_LRCPC2          (1u << 8)
#define CPUINFO_AFP             (1u << 9)
#define CPUINFO_RPRES           (1u << 10)
#define CPUINFO_LRCPC3          (1u << 11)
#define CPUINFO_SHA1            (1u << 12)
#define CPUINFO_DOTPROD         (1u << 13)
#define CPUINFO_I8MM            (1u << 14)
#define CPUINFO_FRINTTS         (1u << 15)
#define CPUINFO_CRC32           (1u << 16)
#define CPUINFO_SHA2            (1u << 17)
#define CPUINFO_FPTRAP          (1u << 18)  /* FPCR keeps its trap enables */
#define CPUINFO_APPLE           (1u << 19)  /* an Apple core (MIDR 0x61) */
#define CPUINFO_FLAGM2          (1u << 20)
#define CPUINFO_SLOW_LDAPUR     (1u << 21) /* some core: LDAPUR as LDAR */

/* Initialized with a constructor. */
extern unsigned cpuinfo;

/*
 * We cannot rely on constructor ordering, so other constructors must
 * use the function interface rather than the variable above.
 */
unsigned cpuinfo_init(void);

#ifdef _WIN32
/*
 * CTR_EL0, which Windows doesn't let user mode read, from the registry;
 * 0 if Windows doesn't list it.
 */
uint64_t cpuinfo_win32_ctr_el0(void);
#endif

#endif /* HOST_CPUINFO_H */
