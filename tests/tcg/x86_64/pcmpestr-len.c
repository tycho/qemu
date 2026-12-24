/*
 * Test the string lengths of PCMPESTRI and PCMPESTRM: EAX and EDX, or with
 * REX.W (VEX.W) all of RAX and RDX
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdint.h>
#include <stdio.h>

/* Equal each, bytes: ECX is the index of the first difference. */
#define IMM     "0x18"

#define ESTRI(name, w)                                                  \
static uint32_t name(int64_t la, int64_t lb)                            \
{                                                                       \
    static const char s[17] = "0123456789abcdef";                       \
    uint32_t c;                                                         \
                                                                        \
    /* PCMPESTRI $IMM, %xmm1, %xmm0 */                                  \
    asm("movdqu %1, %%xmm0; movdqa %%xmm0, %%xmm1\n"                    \
        ".byte 0x66, " w " 0x0f, 0x3a, 0x61, 0xc1, " IMM                \
        : "=c"(c) : "m"(*(const char (*)[16])s), "a"(la), "d"(lb)       \
        : "xmm0", "xmm1", "cc");                                        \
    return c;                                                           \
}

/* The mask form, a bit an element: those that differ. */
#define ESTRM(name, w)                                                  \
static uint32_t name(int64_t la, int64_t lb)                            \
{                                                                       \
    static const char s[17] = "0123456789abcdef";                       \
    uint32_t m;                                                         \
                                                                        \
    /* PCMPESTRM $IMM, %xmm1, %xmm0 */                                  \
    asm("movdqu %1, %%xmm0; movdqa %%xmm0, %%xmm1\n"                    \
        ".byte 0x66, " w " 0x0f, 0x3a, 0x60, 0xc1, " IMM "\n"           \
        "movd %%xmm0, %0"                                               \
        : "=r"(m) : "m"(*(const char (*)[16])s), "a"(la), "d"(lb)       \
        : "xmm0", "xmm1", "cc");                                        \
    return m;                                                           \
}

ESTRI(estri32, "")
ESTRI(estri64, "0x48,")
ESTRM(estrm32, "")
ESTRM(estrm64, "0x48,")

/* The magnitude of LEN, 16 at most. */
static unsigned saturate(int64_t len)
{
    return len < -16 || len > 16 ? 16 : len < 0 ? -len : len;
}

int main(void)
{
    static const int64_t len[] = {
        0, 5, -5, 16, 17, -17, 0x100000003, 0x100000000, 0xfffffffd,
        -0x100000003, INT32_MIN, INT64_MIN, INT64_MIN + 7, INT64_MAX,
    };
    enum { N = sizeof(len) / sizeof(len[0]) };
    int err = 0;

    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            for (int w = 0; w < 2; w++) {
                unsigned a = saturate(w ? len[i] : (int32_t)len[i]);
                unsigned b = saturate(w ? len[j] : (int32_t)len[j]);
                unsigned lo = a < b ? a : b, hi = a < b ? b : a;
                /* Elements valid in one string alone differ. */
                uint32_t mask = ((1u << hi) - 1) & ~((1u << lo) - 1);
                uint32_t index = mask ? lo : 16;
                uint32_t c = (w ? estri64 : estri32)(len[i], len[j]);
                uint32_t m = (w ? estrm64 : estrm32)(len[i], len[j]);

                if (c != index || m != mask) {
                    printf("REX.W %d, lengths %llx, %llx: ECX %u, not %u; "
                           "mask %04x, not %04x\n", w,
                           (long long)len[i], (long long)len[j], c, index,
                           m, mask);
                    err = 1;
                }
            }
        }
    }
    return err;
}
