/*
 * The module's random numbers: what QEMU's qcrypto_random_bytes gets for
 * the guest's RDRAND and RDSEED (CryptGenRandom, crypto/random-platform.c).
 *
 * They come from software alone, whatever the host CPU: FEAT_RNG is
 * missing on many Windows machines.  Each process asks Windows' generator
 * for a 256-bit key once, as the module starts, before a sandbox can take
 * the device away; the numbers are ChaCha20's key stream under it (RFC
 * 8439), a block for each request, numbered by a process-wide counter.  So
 * no request takes a lock, which a terminated thread could leave held, or
 * makes a system call.  Without a key every request fails, which the guest
 * sees as RDRAND's own failure (CF clear).
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/bitops.h"
#include <winternl.h>
#include "runtime.h"

/* IOCTL_KSEC_RNG: fill the output buffer from the system's generator. */
#define KSEC_RNG 0x390004

static uint32_t key[8];
static bool have_key;
static uint64_t next_block;

bool xt_random_init(void)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE h;
    NTSTATUS st;

    RtlInitUnicodeString(&name, L"\\Device\\KsecDD");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NtOpenFile(&h, FILE_READ_DATA | SYNCHRONIZE, &oa, &io,
                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                   FILE_SYNCHRONOUS_IO_NONALERT) < 0) {
        return false;
    }
    st = NtDeviceIoControlFile(h, NULL, NULL, NULL, &io, KSEC_RNG, NULL, 0,
                               key, sizeof(key));
    NtClose(h);
    have_key = st >= 0 && io.Information == sizeof(key);
    return have_key;
}

static inline void quarter(uint32_t *x, int a, int b, int c, int d)
{
    x[a] += x[b];
    x[d] = rol32(x[d] ^ x[a], 16);
    x[c] += x[d];
    x[b] = rol32(x[b] ^ x[c], 12);
    x[a] += x[b];
    x[d] = rol32(x[d] ^ x[a], 8);
    x[c] += x[d];
    x[b] = rol32(x[b] ^ x[c], 7);
}

static void chacha20(uint32_t out[16], uint64_t block)
{
    uint32_t in[16] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };

    memcpy(&in[4], key, sizeof(key));
    in[12] = block;
    in[13] = block >> 32;
    memcpy(out, in, sizeof(in));
    for (int i = 0; i < 10; i++) {
        quarter(out, 0, 4, 8, 12);
        quarter(out, 1, 5, 9, 13);
        quarter(out, 2, 6, 10, 14);
        quarter(out, 3, 7, 11, 15);
        quarter(out, 0, 5, 10, 15);
        quarter(out, 1, 6, 11, 12);
        quarter(out, 2, 7, 8, 13);
        quarter(out, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) {
        out[i] += in[i];
    }
}

bool xt_random_bytes(void *buf, size_t len)
{
    uint8_t *p = buf;

    if (!have_key) {
        return false;
    }
    while (len) {
        size_t n = MIN(len, 64);
        uint32_t block[16];

        chacha20(block, qatomic_fetch_inc(&next_block));
        memcpy(p, block, n);
        p += n;
        len -= n;
    }
    return true;
}
