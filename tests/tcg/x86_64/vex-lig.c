/*
 * VEX-encoded scalar instructions ignore VEX.L: each one runs from the
 * same register state encoded with VEX.L = 0 and with VEX.L = 1, and the
 * whole YMM destination, the GPR result and the arithmetic flags must be
 * the same, with bits 255:128 of an XMM destination zeroed.  Memory forms
 * read their 4- or 8-byte operand from the end of a page followed by an
 * unmapped page, so neither encoding may read more.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#define _GNU_SOURCE
#include <cpuid.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define PAGE_SIZE 4096
#define FLAGS_MASK 0x8d5 /* OF SF ZF AF PF CF */

typedef struct {
    uint8_t ymm0[32], ymm1[32], ymm2[32]; /* inputs */
    uint64_t rax;                         /* GPR source or address */
    uint8_t out[32];                      /* ymm1 after */
    uint64_t rax_out, flags;
} State;

/*
 * Three-byte VEX: C4, RXB.mmmmm (R, X, B set: registers 0-7), W.vvvv.L.pp,
 * opcode, ModRM.  Operands: reg field xmm1 (or rax), vvvv xmm2, r/m xmm0
 * (or rax), or [rax] in memory forms.
 */
#define S_(x) #x
#define S(x) S_(x)
#define VEX(map, w, v, l, pp, op, modrm)                                \
    ".byte 0xc4, (0xe0 | " S(map) "), ((" S(w) " << 7) | (((~" S(v)    \
    ") & 15) << 3) | (" S(l) " << 2) | " S(pp) "), " S(op) ", "        \
    S(modrm) "\n\t"

#define RUN(body)                                                       \
    asm volatile("vmovdqu 0(%0), %%ymm0\n\t"                            \
                 "vmovdqu 32(%0), %%ymm1\n\t"                           \
                 "vmovdqu 64(%0), %%ymm2\n\t"                           \
                 "mov 96(%0), %%rax\n\t"                                \
                 "xor %%ecx, %%ecx\n\t"                                 \
                 body                                                   \
                 "vmovdqu %%ymm1, 104(%0)\n\t"                          \
                 "mov %%rax, 136(%0)\n\t"                               \
                 "pushfq\n\t"                                           \
                 "popq 144(%0)\n\t"                                     \
                 "vzeroupper"                                           \
                 : : "D"(st)                                            \
                 : "rax", "rcx", "xmm0", "xmm1", "xmm2", "memory", "cc")

#define TEST(name, map, w, v, pp, op, modrm, imm)                       \
    static void name##_0(State *st)                                     \
    {                                                                   \
        RUN(VEX(map, w, v, 0, pp, op, modrm) imm);                      \
    }                                                                   \
    static void name##_1(State *st)                                     \
    {                                                                   \
        RUN(VEX(map, w, v, 1, pp, op, modrm) imm);                      \
    }

#define IMM(x) ".byte " S(x) "\n\t"
#define NOIMM ""

/*
 * map: 1 = 0F, 2 = 0F38, 3 = 0F3A; pp: 0 none, 1 = 66, 2 = F3, 3 = F2.
 * ModRM: C8 xmm1, xmm0; 08 xmm1, [rax]; C0 rax, xmm0; 00 rax, [rax];
 * C1 (0F 11 stores) xmm1 destination, xmm0 source.
 */
TEST(vaddss_r, 1, 0, 2, 2, 0x58, 0xc8, NOIMM)
TEST(vaddss_m, 1, 0, 2, 2, 0x58, 0x08, NOIMM)
TEST(vaddsd_r, 1, 0, 2, 3, 0x58, 0xc8, NOIMM)
TEST(vaddsd_m, 1, 0, 2, 3, 0x58, 0x08, NOIMM)
TEST(vsubss_r, 1, 0, 2, 2, 0x5c, 0xc8, NOIMM)
TEST(vmulsd_r, 1, 0, 2, 3, 0x59, 0xc8, NOIMM)
TEST(vmulsd_m, 1, 0, 2, 3, 0x59, 0x08, NOIMM)
TEST(vdivss_r, 1, 0, 2, 2, 0x5e, 0xc8, NOIMM)
TEST(vdivss_m, 1, 0, 2, 2, 0x5e, 0x08, NOIMM)
TEST(vminsd_r, 1, 0, 2, 3, 0x5d, 0xc8, NOIMM)
TEST(vmaxss_m, 1, 0, 2, 2, 0x5f, 0x08, NOIMM)
TEST(vsqrtss_r, 1, 0, 2, 2, 0x51, 0xc8, NOIMM)
TEST(vsqrtsd_m, 1, 0, 2, 3, 0x51, 0x08, NOIMM)
TEST(vrcpss_r, 1, 0, 2, 2, 0x53, 0xc8, NOIMM)
TEST(vrsqrtss_m, 1, 0, 2, 2, 0x52, 0x08, NOIMM)
TEST(vcvtss2sd_r, 1, 0, 2, 2, 0x5a, 0xc8, NOIMM)
TEST(vcvtss2sd_m, 1, 0, 2, 2, 0x5a, 0x08, NOIMM)
TEST(vcvtsd2ss_r, 1, 0, 2, 3, 0x5a, 0xc8, NOIMM)
TEST(vcvtsd2ss_m, 1, 0, 2, 3, 0x5a, 0x08, NOIMM)
TEST(vmovss_rr, 1, 0, 2, 2, 0x10, 0xc8, NOIMM)
TEST(vmovss_m, 1, 0, 0, 2, 0x10, 0x08, NOIMM)
TEST(vmovsd_rr, 1, 0, 2, 3, 0x10, 0xc8, NOIMM)
TEST(vmovsd_m, 1, 0, 0, 3, 0x10, 0x08, NOIMM)
TEST(vmovss_rr11, 1, 0, 2, 2, 0x11, 0xc1, NOIMM)
TEST(vmovsd_rr11, 1, 0, 2, 3, 0x11, 0xc1, NOIMM)
TEST(vcomiss_r, 1, 0, 0, 0, 0x2f, 0xc8, NOIMM)
TEST(vcomisd_m, 1, 0, 0, 1, 0x2f, 0x08, NOIMM)
TEST(vucomiss_m, 1, 0, 0, 0, 0x2e, 0x08, NOIMM)
TEST(vucomisd_r, 1, 0, 0, 1, 0x2e, 0xc8, NOIMM)
TEST(vcvtsi2ss_r32, 1, 0, 2, 2, 0x2a, 0xc8, NOIMM)
TEST(vcvtsi2sd_r64, 1, 1, 2, 3, 0x2a, 0xc8, NOIMM)
TEST(vcvtsi2ss_m64, 1, 1, 2, 2, 0x2a, 0x08, NOIMM)
TEST(vcvtsi2sd_m32, 1, 0, 2, 3, 0x2a, 0x08, NOIMM)
TEST(vcvttss2si_r32, 1, 0, 0, 2, 0x2c, 0xc0, NOIMM)
TEST(vcvtsd2si_r64, 1, 1, 0, 3, 0x2d, 0xc0, NOIMM)
TEST(vcvttsd2si_m32, 1, 0, 0, 3, 0x2c, 0x00, NOIMM)
TEST(vcvtss2si_m64, 1, 1, 0, 2, 0x2d, 0x00, NOIMM)
TEST(vcmpss_r, 1, 0, 2, 2, 0xc2, 0xc8, IMM(1))
TEST(vcmpsd_m, 1, 0, 2, 3, 0xc2, 0x08, IMM(6))
TEST(vroundss_r, 3, 0, 2, 1, 0x0a, 0xc8, IMM(1))
TEST(vroundsd_m, 3, 0, 2, 1, 0x0b, 0x08, IMM(2))
TEST(vfmadd231ss_r, 2, 0, 2, 1, 0xb9, 0xc8, NOIMM)
TEST(vfmadd231ss_m, 2, 0, 2, 1, 0xb9, 0x08, NOIMM)
TEST(vfmadd132sd_r, 2, 1, 2, 1, 0x99, 0xc8, NOIMM)
TEST(vfmadd213sd_m, 2, 1, 2, 1, 0xa9, 0x08, NOIMM)
TEST(vfnmsub132ss_m, 2, 0, 2, 1, 0x9f, 0x08, NOIMM)
TEST(vfmsub231sd_r, 2, 1, 2, 1, 0xbb, 0xc8, NOIMM)
TEST(vfnmadd213ss_r, 2, 0, 2, 1, 0xad, 0xc8, NOIMM)
TEST(vfmsub132sd_m, 2, 1, 2, 1, 0x9b, 0x08, NOIMM)

enum { REG, MEM4, MEM8, GPR };

static const struct {
    const char *name;
    void (*f0)(State *);
    void (*f1)(State *);
    int kind;
    int xmm;
} tests[] = {
#define T(n, k, x) { #n, n##_0, n##_1, k, x }
    T(vaddss_r, REG, 1),        T(vaddss_m, MEM4, 1),
    T(vaddsd_r, REG, 1),        T(vaddsd_m, MEM8, 1),
    T(vsubss_r, REG, 1),        T(vmulsd_r, REG, 1),
    T(vmulsd_m, MEM8, 1),       T(vdivss_r, REG, 1),
    T(vdivss_m, MEM4, 1),       T(vminsd_r, REG, 1),
    T(vmaxss_m, MEM4, 1),       T(vsqrtss_r, REG, 1),
    T(vsqrtsd_m, MEM8, 1),      T(vrcpss_r, REG, 1),
    T(vrsqrtss_m, MEM4, 1),     T(vcvtss2sd_r, REG, 1),
    T(vcvtss2sd_m, MEM4, 1),    T(vcvtsd2ss_r, REG, 1),
    T(vcvtsd2ss_m, MEM8, 1),    T(vmovss_rr, REG, 1),
    T(vmovss_m, MEM4, 1),       T(vmovsd_rr, REG, 1),
    T(vmovsd_m, MEM8, 1),       T(vmovss_rr11, REG, 1),
    T(vmovsd_rr11, REG, 1),     T(vcomiss_r, REG, 0),
    T(vcomisd_m, MEM8, 0),      T(vucomiss_m, MEM4, 0),
    T(vucomisd_r, REG, 0),      T(vcvtsi2ss_r32, GPR, 1),
    T(vcvtsi2sd_r64, GPR, 1),   T(vcvtsi2ss_m64, MEM8, 1),
    T(vcvtsi2sd_m32, MEM4, 1),  T(vcvttss2si_r32, REG, 0),
    T(vcvtsd2si_r64, REG, 0),   T(vcvttsd2si_m32, MEM8, 0),
    T(vcvtss2si_m64, MEM4, 0),  T(vcmpss_r, REG, 1),
    T(vcmpsd_m, MEM8, 1),       T(vroundss_r, REG, 1),
    T(vroundsd_m, MEM8, 1),     T(vfmadd231ss_r, REG, 1),
    T(vfmadd231ss_m, MEM4, 1),  T(vfmadd132sd_r, REG, 1),
    T(vfmadd213sd_m, MEM8, 1),  T(vfnmsub132ss_m, MEM4, 1),
    T(vfmsub231sd_r, REG, 1),   T(vfnmadd213ss_r, REG, 1),
    T(vfmsub132sd_m, MEM8, 1),
};

static sigjmp_buf jmp;

static void on_fault(int sig)
{
    siglongjmp(jmp, sig);
}

static void fill(State *s, int round)
{
    /* Distinct finite values in every lane, upper halves included.  */
    static const float f[] = { 2.5f, -3.75f, 0.3f, 7.0f, -0.125f, 11.0f,
                               0.001f, -6.5f };
    static const double d[] = { 1.25, -2.5e3, 0.1, 3.0 };

    memset(s, 0, sizeof(*s));
    for (int i = 0; i < 8; i++) {
        float a = f[(i + round) & 7];
        float b = f[(i + 3 + round) & 7] * 1.5f;
        float c = f[(i + 5) & 7] - 0.75f;

        memcpy(s->ymm0 + 4 * i, &a, 4);
        memcpy(s->ymm1 + 4 * i, &b, 4);
        memcpy(s->ymm2 + 4 * i, &c, 4);
    }
    if (round & 1) {
        /* Double operands in the low quadword.  */
        double a = d[round & 3];
        double b = d[(round + 1) & 3];
        double c = d[(round + 2) & 3];

        memcpy(s->ymm0, &a, 8);
        memcpy(s->ymm1, &b, 8);
        memcpy(s->ymm2, &c, 8);
    }
}

static void dump(const State *s, int l)
{
    printf("  L=%d ymm1 ", l);
    for (int b = 31; b >= 0; b--) {
        printf("%02x%s", s->out[b], b == 16 ? "_" : "");
    }
    printf(" rax %016llx flags %03llx\n", (unsigned long long)s->rax_out,
           (unsigned long long)s->flags);
}

int main(void)
{
    static const uint8_t zero[16];
    struct sigaction sa = { .sa_handler = on_fault };
    unsigned int a, b, c, d;
    char *page;
    /* Static: kept across siglongjmp.  */
    static int bad, round, l;
    static unsigned i;

    if (!__get_cpuid(1, &a, &b, &c, &d) ||
        !(c & bit_AVX) || !(c & bit_FMA) || !(c & bit_OSXSAVE)) {
        printf("SKIP: no AVX and FMA\n");
        return EXIT_SUCCESS;
    }
    page = mmap(NULL, 2 * PAGE_SIZE, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }
    munmap(page + PAGE_SIZE, PAGE_SIZE);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    for (round = 0; round < 4; round++) {
        for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
            State s[2];

            for (l = 0; l < 2; l++) {
                fill(&s[l], round);
                if (tests[i].kind == MEM4 || tests[i].kind == MEM8) {
                    int size = tests[i].kind == MEM4 ? 4 : 8;
                    char *p = page + PAGE_SIZE - size;

                    memcpy(p, s[l].ymm0, size);
                    s[l].rax = (uintptr_t)p;
                } else if (tests[i].kind == GPR) {
                    s[l].rax = 0x123456789abcdefull >> (4 * round);
                } else {
                    s[l].rax = 0x5a5a5a5a5a5a5a5aull;
                }
                if (sigsetjmp(jmp, 1)) {
                    printf("%s round %d VEX.L=%d: signal\n", tests[i].name,
                           round, l);
                    bad++;
                    break;
                }
                (l ? tests[i].f1 : tests[i].f0)(&s[l]);
                s[l].flags &= FLAGS_MASK;
            }
            if (l < 2) {
                continue;
            }
            if (memcmp(s[0].out, s[1].out, 32) ||
                s[0].rax_out != s[1].rax_out || s[0].flags != s[1].flags) {
                printf("%s round %d: VEX.L=0 and VEX.L=1 differ\n",
                       tests[i].name, round);
                dump(&s[0], 0);
                dump(&s[1], 1);
                bad++;
            } else if (tests[i].xmm && memcmp(s[0].out + 16, zero, 16)) {
                printf("%s round %d: bits 255:128 not zeroed\n",
                       tests[i].name, round);
                bad++;
            }
        }
    }
    return bad ? EXIT_FAILURE : EXIT_SUCCESS;
}
