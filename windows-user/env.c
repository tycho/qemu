/*
 * xtajit: the module's variables (XTAJIT_SETTINGS, XTAJIT_CPU,
 * XTCG_CACHE_DIR) and the user's local application data directory, for a
 * process whose environment block lacks them.
 *
 * A process another runtime starts may have a reduced Windows environment:
 * Cygwin and MSYS2 give a program of theirs that they start PATH,
 * SYSTEMDRIVE, SYSTEMROOT and WINDIR alone, and pass the rest their own
 * way.  A variable the block lacks is read where Windows keeps the
 * environment it gives a logon: the user's (HKCU\Environment), then the
 * system's (Session Manager\Environment), the user's first, as in the
 * block Windows builds from them.  So a variable set there (setx, the
 * System Properties dialog) reaches every process; one set in a parent's
 * block alone doesn't reach a process started with a reduced one.  A
 * variable in the block is used as it is, even if empty.
 *
 * LOCALAPPDATA is none of those: Windows sets it for a logon from the
 * user's profile.  Without it, the profile's directory (ProfileList) and
 * AppData\Local below it stand for it.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "xtajit.h"

NTSTATUS NTAPI RtlQueryEnvironmentVariable(PVOID, PCWSTR, SIZE_T, PWSTR,
                                           SIZE_T, PSIZE_T);
NTSTATUS NTAPI RtlExpandEnvironmentStrings_U(PVOID, PUNICODE_STRING,
                                             PUNICODE_STRING, PULONG);
NTSTATUS NTAPI NtOpenProcessToken(HANDLE, ACCESS_MASK, PHANDLE);
NTSTATUS NTAPI NtQueryInformationToken(HANDLE, TOKEN_INFORMATION_CLASS,
                                       PVOID, ULONG, PULONG);
NTSTATUS NTAPI NtOpenKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
NTSTATUS NTAPI NtQueryValueKey(HANDLE, PUNICODE_STRING, int, PVOID, ULONG,
                               PULONG);

#ifndef STATUS_VARIABLE_NOT_FOUND
#define STATUS_VARIABLE_NOT_FOUND ((NTSTATUS)0xC0000100)
#endif
#define XT_KEY_VALUE_PARTIAL_INFORMATION 2

/* A value as NtQueryValueKey gives it (KEY_VALUE_PARTIAL_INFORMATION). */
typedef struct XtKeyValue {
    ULONG title_index;
    ULONG type;
    ULONG length;
    uint8_t data[];
} XtKeyValue;

static size_t wlen(const WCHAR *s)
{
    size_t n = 0;

    while (s[n]) {
        n++;
    }
    return n;
}

/* Append @s to @buf at @at, within @size; the new length, or 0. */
static size_t wcat(WCHAR *buf, size_t at, size_t size, const WCHAR *s,
                   size_t n)
{
    if (at + n >= size) {
        return 0;
    }
    memcpy(buf + at, s, n * sizeof(WCHAR));
    buf[at + n] = 0;
    return at + n;
}

/* The process's user as a SID string ("S-1-5-..."); its length, or 0. */
static size_t user_sid_string(WCHAR *buf, size_t size)
{
    union {
        TOKEN_USER tu;
        uint8_t b[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } u;
    UNICODE_STRING us = {
        .Buffer = buf,
        .MaximumLength = MIN(size - 1, 1024) * sizeof(WCHAR),
    };
    HANDLE tok;
    ULONG n;
    NTSTATUS st;

    if (NtOpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) < 0) {
        return 0;
    }
    st = NtQueryInformationToken(tok, TokenUser, &u, sizeof(u), &n);
    NtClose(tok);
    if (st < 0 ||
        RtlConvertSidToUnicodeString(&us, u.tu.User.Sid, FALSE) < 0) {
        return 0;
    }
    buf[us.Length / sizeof(WCHAR)] = 0;
    return us.Length / sizeof(WCHAR);
}

/*
 * String value @name of the key at NT path @path, in @buf: a REG_EXPAND_SZ
 * expanded against the process's environment.  Its length, or -1.
 */
static ptrdiff_t reg_string(const WCHAR *path, const WCHAR *name, WCHAR *buf,
                            size_t size)
{
    union {
        XtKeyValue v;
        uint8_t b[sizeof(XtKeyValue) + 2048];
    } kv;
    UNICODE_STRING key, value, src, dst;
    OBJECT_ATTRIBUTES oa;
    HANDLE h;
    ULONG n;
    NTSTATUS st;
    size_t len;

    RtlInitUnicodeString(&key, path);
    RtlInitUnicodeString(&value, name);
    InitializeObjectAttributes(&oa, &key, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NtOpenKey(&h, KEY_QUERY_VALUE, &oa) < 0) {
        return -1;
    }
    st = NtQueryValueKey(h, &value, XT_KEY_VALUE_PARTIAL_INFORMATION, &kv,
                         sizeof(kv), &n);
    NtClose(h);
    if (st < 0 || (kv.v.type != REG_SZ && kv.v.type != REG_EXPAND_SZ) ||
        kv.v.length > sizeof(kv) - sizeof(XtKeyValue)) {
        return -1;
    }
    len = kv.v.length / sizeof(WCHAR);
    while (len && !((WCHAR *)kv.v.data)[len - 1]) {
        len--;
    }
    if (kv.v.type == REG_SZ) {
        if (len >= size) {
            return -1;
        }
        memcpy(buf, kv.v.data, len * sizeof(WCHAR));
        buf[len] = 0;
        return len;
    }
    src.Buffer = (PWSTR)kv.v.data;
    src.Length = src.MaximumLength = len * sizeof(WCHAR);
    dst.Buffer = buf;
    dst.Length = 0;
    dst.MaximumLength = MIN(size - 1, 16384) * sizeof(WCHAR);
    if (RtlExpandEnvironmentStrings_U(NULL, &src, &dst, &n) < 0) {
        return -1;
    }
    buf[dst.Length / sizeof(WCHAR)] = 0;
    return dst.Length / sizeof(WCHAR);
}

bool xt_env(const WCHAR *name, WCHAR *buf, size_t size, size_t *lenp)
{
    static const WCHAR user[] = L"\\Registry\\User\\";
    static const WCHAR system[] = L"\\Registry\\Machine\\System\\"
        L"CurrentControlSet\\Control\\Session Manager\\Environment";
    WCHAR path[256];
    SIZE_T n = 0;
    size_t k;
    ptrdiff_t r = -1;
    NTSTATUS st = RtlQueryEnvironmentVariable(NULL, name, wlen(name), buf,
                                              size - 1, &n);

    if (st != STATUS_VARIABLE_NOT_FOUND) {
        if (st < 0) {
            return false;
        }
        buf[n] = 0;
        *lenp = n;
        return true;
    }
    k = wcat(path, 0, ARRAY_SIZE(path), user, wlen(user));
    n = user_sid_string(path + k, ARRAY_SIZE(path) - k);
    k = n ? wcat(path, k + n, ARRAY_SIZE(path), L"\\Environment", 12) : 0;
    if (k) {
        r = reg_string(path, name, buf, size);
    }
    if (r < 0) {
        r = reg_string(system, name, buf, size);
    }
    if (r < 0) {
        return false;
    }
    *lenp = r;
    return true;
}

size_t xt_local_appdata(WCHAR *buf, size_t size)
{
    static const WCHAR list[] = L"\\Registry\\Machine\\Software\\Microsoft\\"
        L"Windows NT\\CurrentVersion\\ProfileList\\";
    WCHAR path[256];
    size_t n, k;
    ptrdiff_t r;

    if (xt_env(L"LOCALAPPDATA", buf, size, &n)) {
        return n;
    }
    k = wcat(path, 0, ARRAY_SIZE(path), list, wlen(list));
    if (!k || !user_sid_string(path + k, ARRAY_SIZE(path) - k)) {
        return 0;
    }
    r = reg_string(path, L"ProfileImagePath", buf, size);
    if (r <= 0) {
        return 0;
    }
    return wcat(buf, r, size, L"\\AppData\\Local", 14);
}
