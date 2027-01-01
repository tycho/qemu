/*
 * The translation cache's files on Windows: tcg/tcg-cache-store.h, over
 * ntdll alone, as the modules are.
 *
 * Directories and files are made owned by the user, with a DACL granting
 * the user and SYSTEM alone, and one that exists is refused unless the
 * user owns it and nobody else may write to it.  Files are opened
 * relative to their directory's handle, never through a reparse point,
 * and mapped above 4 GiB, outside a WOW64 guest's address space.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include <winternl.h>
#include "qemu/xxh3.h"
#include "tcg/tcg-cache-upkeep.h"
#include "runtime/runtime.h"

void *xt_store_path(const WCHAR *path, size_t len, bool plain);
void xt_store_file(TCGUpkeepFile *f);
int xt_store_file_found(const TCGUpkeepFile *f);

NTSTATUS NTAPI NtReadFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                          PVOID, ULONG, PLARGE_INTEGER, PULONG);
NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                           PVOID, ULONG, PLARGE_INTEGER, PULONG);
NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE, HANDLE, PVOID, PVOID,
                                    PIO_STATUS_BLOCK, PVOID, ULONG,
                                    FILE_INFORMATION_CLASS, BOOLEAN,
                                    PUNICODE_STRING, BOOLEAN);
NTSTATUS NTAPI NtQueryVolumeInformationFile(HANDLE, PIO_STATUS_BLOCK, PVOID,
                                            ULONG, FS_INFORMATION_CLASS);
NTSTATUS NTAPI NtQuerySecurityObject(HANDLE, SECURITY_INFORMATION,
                                     PSECURITY_DESCRIPTOR, ULONG, PULONG);
NTSTATUS NTAPI NtSetInformationObject(HANDLE, int, PVOID, ULONG);
NTSTATUS NTAPI NtCreateSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                               PLARGE_INTEGER, ULONG, ULONG, HANDLE);
NTSTATUS NTAPI NtMapViewOfSectionEx(HANDLE, HANDLE, PVOID *, PLARGE_INTEGER,
                                    PSIZE_T, ULONG, ULONG,
                                    MEM_EXTENDED_PARAMETER *, ULONG);
NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE, PVOID);
NTSTATUS NTAPI NtOpenProcessToken(HANDLE, ACCESS_MASK, PHANDLE);
NTSTATUS NTAPI NtQueryInformationToken(HANDLE, TOKEN_INFORMATION_CLASS,
                                       PVOID, ULONG, PULONG);
NTSTATUS NTAPI RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR, ULONG);
NTSTATUS NTAPI RtlSetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR, PSID,
                                             BOOLEAN);
NTSTATUS NTAPI RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR, BOOLEAN,
                                            PACL, BOOLEAN);
NTSTATUS NTAPI RtlGetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR, PSID *,
                                             PBOOLEAN);
NTSTATUS NTAPI RtlGetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR, PBOOLEAN,
                                            PACL *, PBOOLEAN);
NTSTATUS NTAPI RtlCreateAcl(PACL, ULONG, ULONG);
NTSTATUS NTAPI RtlAddAccessAllowedAceEx(PACL, ULONG, ULONG, ACCESS_MASK,
                                        PSID);
NTSTATUS NTAPI RtlGetAce(PACL, ULONG, void **ace);
BOOLEAN NTAPI RtlEqualSid(PSID, PSID);
ULONG NTAPI RtlLengthSid(PSID);
BOOLEAN NTAPI RtlValidSid(PSID);
NTSTATUS NTAPI NtLockFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                          PLARGE_INTEGER, PLARGE_INTEGER, ULONG, BOOLEAN,
                          BOOLEAN);

#define XT_STATUS_NO_MORE_FILES ((NTSTATUS)0x80000006)
#define XT_STATUS_NO_MEMORY ((NTSTATUS)0xc0000017)
#define XT_STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xc0000034)
#define XT_STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xc000003a)
#define XT_STATUS_SHARING_VIOLATION ((NTSTATUS)0xc0000043)
#define XT_STATUS_QUOTA_EXCEEDED ((NTSTATUS)0xc0000044)
#define XT_STATUS_DELETE_PENDING ((NTSTATUS)0xc0000056)
#define XT_STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xc000009a)
#define XT_STATUS_TOO_MANY_OPENED_FILES ((NTSTATUS)0xc000011f)
#define XT_FILE_OPEN 1
#define XT_FILE_CREATE 2
#define XT_FILE_OPEN_IF 3
#define XT_FILE_DIRECTORY_FILE 0x01
#define XT_FILE_SYNCHRONOUS_IO_NONALERT 0x20
#define XT_FILE_NON_DIRECTORY_FILE 0x40
#define XT_FILE_OPEN_REPARSE_POINT 0x200000
#define XT_FILE_OPEN_NO_RECALL 0x400000
#define XT_HIGH_BASE 0x100000000ull
#define XT_SHARE_ALL (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

typedef struct XtFileDisposition {
    BOOLEAN DeleteFile;
} XtFileDisposition;

/* FileDispositionInformationEx: delete, POSIX semantics. */
#define XT_FILE_DISPOSITION_INFORMATION_EX ((FILE_INFORMATION_CLASS)64)
#define XT_FILE_DISPOSITION_DELETE 0x1
#define XT_FILE_DISPOSITION_POSIX_SEMANTICS 0x2

/* Anything that changes a file or a directory's entries, or its rights. */
#define XT_WRITE_RIGHTS (GENERIC_WRITE | GENERIC_ALL | WRITE_DAC |      \
                         WRITE_OWNER | DELETE | FILE_WRITE_DATA |       \
                         FILE_APPEND_DATA | FILE_WRITE_EA |             \
                         FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD)

static union {
    SID sid;
    uint8_t b[SECURITY_MAX_SID_SIZE];
} user_sid;
static SID system_sid = {
    SID_REVISION, 1, { SECURITY_NT_AUTHORITY }, { SECURITY_LOCAL_SYSTEM_RID }
};
static SECURITY_DESCRIPTOR sd_dir, sd_file;
static uint64_t acl_dir[32], acl_file[32];

static void *user_max;

/* The user and SYSTEM, full access; inherited by a directory's files. */
static bool make_sd(SECURITY_DESCRIPTOR *sd, void *acl, size_t acl_size,
                    ULONG inherit)
{
    if (RtlCreateSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) < 0 ||
        RtlCreateAcl(acl, acl_size, ACL_REVISION) < 0 ||
        RtlAddAccessAllowedAceEx(acl, ACL_REVISION, inherit, FILE_ALL_ACCESS,
                                 &user_sid.sid) < 0 ||
        RtlAddAccessAllowedAceEx(acl, ACL_REVISION, inherit, FILE_ALL_ACCESS,
                                 &system_sid) < 0 ||
        RtlSetDaclSecurityDescriptor(sd, TRUE, acl, FALSE) < 0 ||
        RtlSetOwnerSecurityDescriptor(sd, &user_sid.sid, FALSE) < 0) {
        return false;
    }
    sd->Control |= SE_DACL_PROTECTED;
    return true;
}

static bool get_user(void)
{
    union {
        TOKEN_USER tu;
        uint8_t b[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } u;
    HANDLE tok;
    ULONG n;
    NTSTATUS st;

    if (NtOpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) < 0) {
        return false;
    }
    st = NtQueryInformationToken(tok, TokenUser, &u, sizeof(u), &n);
    NtClose(tok);
    if (st < 0 || !RtlValidSid(u.tu.User.Sid) ||
        RtlLengthSid(u.tu.User.Sid) > sizeof(user_sid)) {
        return false;
    }
    memcpy(&user_sid, u.tu.User.Sid, RtlLengthSid(u.tu.User.Sid));
    return true;
}

/*
 * @h's file is the user's and nobody else may change it: not a reparse
 * point, a directory iff @dir, owned by the user, and its DACL granting
 * write access to no one but the user and SYSTEM.  Its size in @sizep.
 */
static bool nt_owned(HANDLE h, bool dir, uint64_t *sizep)
{
    union {
        SECURITY_DESCRIPTOR_RELATIVE sd;
        uint64_t b[512];
    } sd;
    FILE_ATTRIBUTE_TAG_INFO tag;
    FILE_STANDARD_INFORMATION std;
    IO_STATUS_BLOCK io;
    PSID owner;
    PACL dacl;
    BOOLEAN def, present;
    ULONG need;

    if (NtQueryInformationFile(h, &io, &tag, sizeof(tag),
                               FileAttributeTagInformation) < 0 ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        NtQueryInformationFile(h, &io, &std, sizeof(std),
                               FileStandardInformation) < 0 ||
        !std.Directory != !dir || std.EndOfFile.QuadPart < 0) {
        return false;
    }
    if (NtQuerySecurityObject(h, OWNER_SECURITY_INFORMATION |
                              DACL_SECURITY_INFORMATION, &sd, sizeof(sd),
                              &need) < 0 ||
        RtlGetOwnerSecurityDescriptor(&sd, &owner, &def) < 0 || !owner ||
        !RtlEqualSid(owner, &user_sid.sid) ||
        RtlGetDaclSecurityDescriptor(&sd, &present, &dacl, &def) < 0 ||
        !present || !dacl) {
        return false;
    }
    for (ULONG i = 0; i < dacl->AceCount; i++) {
        ACE_HEADER *a;
        ACCESS_ALLOWED_ACE *aa;

        if (RtlGetAce(dacl, i, (PVOID *)&a) < 0) {
            return false;
        }
        if ((a->AceFlags & INHERIT_ONLY_ACE) ||
            a->AceType == ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        if (a->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            return false;
        }
        aa = (ACCESS_ALLOWED_ACE *)a;
        if ((aa->Mask & XT_WRITE_RIGHTS) &&
            !RtlEqualSid((PSID)&aa->SidStart, &user_sid.sid) &&
            !RtlEqualSid((PSID)&aa->SidStart, &system_sid)) {
            return false;
        }
    }
    if (sizep) {
        *sizep = std.EndOfFile.QuadPart;
    }
    return true;
}

static void nt_name(UNICODE_STRING *us, WCHAR *w, const char *name)
{
    int n = 0;

    while (name[n] && n < 63) {
        w[n] = (unsigned char)name[n];
        n++;
    }
    w[n] = 0;
    us->Buffer = w;
    us->Length = n * sizeof(WCHAR);
    us->MaximumLength = us->Length + sizeof(WCHAR);
}

/*
 * Whether the guest closing @h does nothing.  Some programs close all the
 * handles they find; then one of ours would be, by its value, whatever file
 * they open next, and what we write would go there.
 */
static void nt_protect(HANDLE h, bool on)
{
    /* ObjectHandleFlagInformation */
    struct {
        BOOLEAN inherit, protect;
    } f = { FALSE, on };

    NtSetInformationObject(h, 4, &f, sizeof(f));
}

static void nt_close(void *h)
{
    nt_protect(h, false);
    NtClose(h);
}

/* Directory @name under @root opened, or created as ours; checked. */
static HANDLE nt_open_dir(HANDLE root, const WCHAR *name, size_t len,
                          bool create)
{
    UNICODE_STRING us = {
        .Buffer = (PWSTR)name, .Length = len * sizeof(WCHAR),
        .MaximumLength = len * sizeof(WCHAR),
    };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE h;

    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, root, &sd_dir);
    if (NtCreateFile(&h, FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_TRAVERSE |
                     FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                     READ_CONTROL | SYNCHRONIZE, &oa, &io, NULL,
                     FILE_ATTRIBUTE_NORMAL, XT_SHARE_ALL,
                     create ? XT_FILE_OPEN_IF : XT_FILE_OPEN,
                     XT_FILE_DIRECTORY_FILE |
                     XT_FILE_SYNCHRONOUS_IO_NONALERT |
                     XT_FILE_OPEN_REPARSE_POINT, NULL, 0) < 0) {
        return NULL;
    }
    nt_protect(h, true);
    if (!nt_owned(h, true, NULL)) {
        nt_close(h);
        return NULL;
    }
    return h;
}

/* Who the user is and where memory ends: before the first directory. */
static bool nt_init(void)
{
    static bool done;
    SYSTEM_BASIC_INFORMATION sbi;

    if (!done && get_user() &&
        make_sd(&sd_dir, acl_dir, sizeof(acl_dir),
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) &&
        make_sd(&sd_file, acl_file, sizeof(acl_file), 0) &&
        NtQuerySystemInformation(SystemBasicInformation, &sbi, sizeof(sbi),
                                 NULL) >= 0) {
        user_max = (void *)sbi.HighestUserAddress;
        done = true;
    }
    return done;
}

/* One without a parent by its full path, as Win32 writes it. */
static void *nt_dir(void *parent, const char *name, bool create)
{
    WCHAR w[300];
    size_t n = 0;

    if (!nt_init()) {
        return NULL;
    }
    for (const char *p = parent ? "" : "\\??\\"; *p; p++) {
        w[n++] = *p;
    }
    for (; *name && n < ARRAY_SIZE(w); name++) {
        w[n++] = (unsigned char)*name;
    }
    return *name ? NULL : nt_open_dir(parent, w, n, create);
}

/*
 * The directory at the Win32 path @path: made if need be and checked as
 * ours, or if @plain, one of the system's, to open ours under.
 */
void *xt_store_path(const WCHAR *path, size_t len, bool plain)
{
    WCHAR full[300] = L"\\??\\";
    UNICODE_STRING us = { .Buffer = full };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE h;

    if (len > ARRAY_SIZE(full) - 8 || !nt_init()) {
        return NULL;
    }
    memcpy(full + 4, path, len * sizeof(WCHAR));
    len += 4;
    if (!plain) {
        return nt_open_dir(NULL, full, len, true);
    }
    us.Length = us.MaximumLength = len * sizeof(WCHAR);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NtOpenFile(&h, FILE_TRAVERSE | SYNCHRONIZE, &oa, &io, XT_SHARE_ALL,
                   XT_FILE_DIRECTORY_FILE |
                   XT_FILE_SYNCHRONOUS_IO_NONALERT) < 0) {
        return NULL;
    }
    nt_protect(h, true);
    return h;
}

static bool nt_list(void *dir, TCGStoreEntryFn *fn, void *opaque, int max)
{
    UNICODE_STRING us = { 0 };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    uint64_t buf[1024];
    BOOLEAN restart = TRUE;
    NTSTATUS st = 0;
    HANDLE h;

    /* Its own handle: the directory's scan position is the handle's. */
    InitializeObjectAttributes(&oa, &us, 0, dir, NULL);
    if (NtOpenFile(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io,
                   XT_SHARE_ALL, XT_FILE_DIRECTORY_FILE |
                   XT_FILE_SYNCHRONOUS_IO_NONALERT |
                   XT_FILE_OPEN_REPARSE_POINT) < 0) {
        return false;
    }
    nt_protect(h, true);
    while (max > 0) {
        FILE_DIRECTORY_INFORMATION *e = (void *)buf;

        st = NtQueryDirectoryFile(h, NULL, NULL, NULL, &io, buf, sizeof(buf),
                                  FileDirectoryInformation, FALSE, NULL,
                                  restart);
        if (st < 0) {
            break;
        }
        restart = FALSE;
        for (;;) {
            ULONG len = e->FileNameLength / sizeof(WCHAR);
            char name[64] = "";

            for (ULONG i = 0; i < len && len < sizeof(name); i++) {
                name[i] = e->FileName[i] < 0x80 ? e->FileName[i] : '?';
            }
            if (name[0]) {
                fn(opaque, name, e->FileAttributes & FILE_ATTRIBUTE_DIRECTORY
                   ? 0 : e->EndOfFile.QuadPart);
            }
            max--;
            if (!e->NextEntryOffset) {
                break;
            }
            e = (void *)((uint8_t *)e + e->NextEntryOffset);
        }
    }
    nt_close(h);
    return st >= 0 || st == XT_STATUS_NO_MORE_FILES;
}

static NTSTATUS nt_named(HANDLE *h, void *dir, const char *name,
                         ACCESS_MASK access, ULONG share, ULONG how, void *sd,
                         ULONG kind)
{
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    WCHAR w[64];
    NTSTATUS st;

    nt_name(&us, w, name);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, dir, sd);
    st = NtCreateFile(h, access | SYNCHRONIZE, &oa, &io, NULL,
                      FILE_ATTRIBUTE_NORMAL, share, how, kind |
                      XT_FILE_SYNCHRONOUS_IO_NONALERT |
                      XT_FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (st < 0) {
        *h = NULL;
    } else {
        nt_protect(*h, true);
    }
    return st;
}

static NTSTATUS nt_file(HANDLE *h, void *dir, const char *name,
                        ACCESS_MASK access, ULONG how, void *sd)
{
    return nt_named(h, dir, name, access, XT_SHARE_ALL, how, sd,
                    XT_FILE_NON_DIRECTORY_FILE);
}

/* A refusal that may not come again: anything else is about the file. */
static bool nt_passing(NTSTATUS st)
{
    return st == XT_STATUS_OBJECT_NAME_NOT_FOUND
           || st == XT_STATUS_SHARING_VIOLATION
           || st == XT_STATUS_DELETE_PENDING || st == XT_STATUS_NO_MEMORY
           || st == XT_STATUS_QUOTA_EXCEEDED
           || st == XT_STATUS_INSUFFICIENT_RESOURCES
           || st == XT_STATUS_TOO_MANY_OPENED_FILES;
}

/* Shared for writing: a batch may be appended while others read. */
static void *nt_open(void *dir, const char *name, bool append,
                     uint64_t *size, bool *bad)
{
    HANDLE h;
    NTSTATUS st = nt_file(&h, dir, name,
                          (append ? FILE_WRITE_DATA : FILE_READ_DATA)
                          | FILE_READ_ATTRIBUTES | READ_CONTROL, XT_FILE_OPEN,
                          NULL);

    *bad = !h && !nt_passing(st);
    if (h && !nt_owned(h, false, size)) {
        *bad = true;
        nt_close(h);
        h = NULL;
    }
    return h;
}

static void *nt_create(void *dir, const char *name)
{
    HANDLE h;

    nt_file(&h, dir, name, FILE_WRITE_DATA | DELETE, XT_FILE_CREATE, &sd_file);
    return h;
}

static bool nt_write(void *fh, const void *data, size_t len, uint64_t off)
{
    IO_STATUS_BLOCK io;

    while (len) {
        LARGE_INTEGER at = { .QuadPart = off };
        ULONG chunk = MIN(len, 1u << 20);

        if (NtWriteFile(fh, NULL, NULL, NULL, &io, (void *)data, chunk, &at,
                        NULL) < 0 || !io.Information) {
            return false;
        }
        data += io.Information;
        off += io.Information;
        len -= io.Information;
    }
    return true;
}

static bool nt_read(void *fh, void *data, size_t len, uint64_t off)
{
    IO_STATUS_BLOCK io;

    while (len) {
        LARGE_INTEGER at = { .QuadPart = off };
        ULONG chunk = MIN(len, 1u << 30);

        if (NtReadFile(fh, NULL, NULL, NULL, &io, data, chunk, &at,
                       NULL) < 0 || !io.Information) {
            return false;
        }
        data += io.Information;
        off += io.Information;
        len -= io.Information;
    }
    return true;
}

static bool nt_rename(void *dir, void *fh, const char *from, const char *to)
{
    union {
        FILE_RENAME_INFORMATION r;
        uint8_t b[sizeof(FILE_RENAME_INFORMATION) + 64 * sizeof(WCHAR)];
    } ri;
    IO_STATUS_BLOCK io;
    int n;

    memset(&ri, 0, sizeof(ri));
    ri.r.ReplaceIfExists = FALSE;
    ri.r.RootDirectory = dir;
    for (n = 0; to[n] && n < 63; n++) {
        ri.r.FileName[n] = (unsigned char)to[n];
    }
    ri.r.FileNameLength = n * sizeof(WCHAR);
    return NtSetInformationFile(fh, &io, &ri,
                                offsetof(FILE_RENAME_INFORMATION, FileName) +
                                ri.r.FileNameLength,
                                FileRenameInformation) >= 0;
}

/*
 * With POSIX semantics, so that the name goes at once even while a view
 * of the file is mapped (the classic disposition waits for the last
 * view, and refuses while one is mapped); the classic one where that
 * class is refused.
 */
static bool nt_delete(void *dir, const char *name, ULONG kind)
{
    struct {
        ULONG Flags;
    } dx = { XT_FILE_DISPOSITION_DELETE | XT_FILE_DISPOSITION_POSIX_SEMANTICS };
    XtFileDisposition del = { TRUE };
    IO_STATUS_BLOCK io;
    HANDLE h;
    NTSTATUS st = nt_named(&h, dir, name, DELETE, XT_SHARE_ALL, XT_FILE_OPEN,
                           NULL, kind);

    if (st < 0) {
        return false;
    }
    st = NtSetInformationFile(h, &io, &dx, sizeof(dx),
                              XT_FILE_DISPOSITION_INFORMATION_EX);
    if (st < 0) {
        st = NtSetInformationFile(h, &io, &del, sizeof(del),
                                  FileDispositionInformation);
    }
    nt_close(h);
    return st >= 0;
}

static bool nt_remove(void *dir, const char *name)
{
    return nt_delete(dir, name, XT_FILE_NON_DIRECTORY_FILE);
}

/* Not shared for deletion: one that somebody has open can't be removed. */
static void *nt_create_alone(void *dir, const char *name)
{
    HANDLE h;

    nt_remove(dir, name);
    nt_named(&h, dir, name, FILE_WRITE_DATA | DELETE,
             FILE_SHARE_READ | FILE_SHARE_WRITE, XT_FILE_CREATE, &sd_file,
             XT_FILE_NON_DIRECTORY_FILE);
    return h;
}

static bool nt_dir_remove(void *parent, const char *name)
{
    return nt_delete(parent, name, XT_FILE_DIRECTORY_FILE);
}

static const void *nt_map(void *fh, size_t size)
{
    LARGE_INTEGER max = { .QuadPart = size }, off = { 0 };
    MEM_ADDRESS_REQUIREMENTS req = {
        .LowestStartingAddress = (void *)MAX(XT_HIGH_BASE, xt_own_base()),
        .HighestEndingAddress = user_max,
    };
    MEM_EXTENDED_PARAMETER ext = {
        .Type = MemExtendedParameterAddressRequirements, .Pointer = &req,
    };
    PVOID base = NULL;
    SIZE_T view = 0;
    HANDLE sec;
    NTSTATUS st;

    if (NtCreateSection(&sec, SECTION_MAP_READ | SECTION_QUERY, NULL, &max,
                        PAGE_READONLY, SEC_COMMIT, fh) < 0) {
        return NULL;
    }
    st = NtMapViewOfSectionEx(sec, GetCurrentProcess(), &base, &off, &view, 0,
                              PAGE_READONLY, &ext, 1);
    NtClose(sec);
    return st < 0 ? NULL : base;
}

static void nt_unmap(const void *map, size_t size)
{
    NtUnmapViewOfSection(GetCurrentProcess(), (PVOID)map);
}

/*
 * Images' files (tcg-cache-upkeep.h), others' that is: only read, shared
 * with everything, and held open no longer than it takes.
 */

/* PATH, LEN bytes of it, as the kernel names it. */
static NTSTATUS nt_image(HANDLE *h, const void *path, size_t len, bool dir)
{
    UNICODE_STRING us = {
        .Buffer = (PWSTR)path, .Length = len, .MaximumLength = len,
    };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    NTSTATUS st;

    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = NtOpenFile(h, (dir ? 0 : FILE_READ_DATA) | FILE_READ_ATTRIBUTES |
                    SYNCHRONIZE, &oa, &io, XT_SHARE_ALL,
                    (dir ? XT_FILE_DIRECTORY_FILE
                         : XT_FILE_NON_DIRECTORY_FILE |
                           XT_FILE_OPEN_NO_RECALL) |
                    XT_FILE_SYNCHRONOUS_IO_NONALERT);
    if (st >= 0) {
        nt_protect(*h, true);
    }
    return st;
}

/*
 * The bytes of PATH, which is in upper case (xt_image_path_at), up to its
 * volume's root directory, or 0: no disk's.
 */
static size_t nt_volume(const WCHAR *path, size_t len)
{
    static const WCHAR disk[] = L"\\DEVICE\\HARDDISKVOLUME";
    size_t n = ARRAY_SIZE(disk) - 1;

    len /= sizeof(WCHAR);
    if (len < n || memcmp(path, disk, n * sizeof(WCHAR))) {
        return 0;
    }
    while (n < len && path[n] != '\\') {
        n++;
    }
    return n < len ? (n + 1) * sizeof(WCHAR) : 0;
}

/* The identity of the volume that H is on; false: it can't be told. */
static bool nt_volume_id(HANDLE h, uint64_t *id)
{
    union {
        FILE_FS_VOLUME_INFORMATION v;
        uint8_t b[sizeof(FILE_FS_VOLUME_INFORMATION) + 64 * sizeof(WCHAR)];
    } u;
    IO_STATUS_BLOCK io;
    struct {
        int64_t made;
        uint64_t serial;
    } of;

    if (NtQueryVolumeInformationFile(h, &io, &u, sizeof(u),
                                     FileFsVolumeInformation) < 0) {
        return false;
    }
    of.made = u.v.VolumeCreationTime.QuadPart;
    of.serial = u.v.VolumeSerialNumber;
    *id = qemu_xxh3_64(&of, sizeof(of));
    return true;
}

/*
 * A hash of the file's size and its first bytes, which the PE headers are
 * in: another version's differ in the sections, the time stamp or the
 * checksum.
 */
static bool nt_file_id(HANDLE h, uint64_t *id)
{
    FILE_STANDARD_INFORMATION std;
    IO_STATUS_BLOCK io;
    uint8_t head[4096 + 8] = { 0 };
    uint64_t size;

    if (NtQueryInformationFile(h, &io, &std, sizeof(std),
                               FileStandardInformation) < 0) {
        return false;
    }
    size = std.EndOfFile.QuadPart;
    memcpy(head, &size, 8);
    if (!nt_read(h, head + 8, MIN(size, 4096), 0)) {
        return false;
    }
    *id = qemu_xxh3_64(head, sizeof(head));
    return true;
}

/*
 * The rest of *F for its path.  If it can't be told now, or not later on, as
 * on a network's disk, then as no volume's: always unknown.
 */
void xt_store_file(TCGUpkeepFile *f)
{
    HANDLE h;

    f->volume = f->file = 0;
    if (!nt_volume((const WCHAR *)f->path, f->len) ||
        nt_image(&h, f->path, f->len, false) < 0) {
        return;
    }
    if (!nt_volume_id(h, &f->volume) || !nt_file_id(h, &f->file)) {
        f->volume = 0;
    }
    nt_close(h);
}

/* TCGUpkeepFound */
int xt_store_file_found(const TCGUpkeepFile *f)
{
    size_t root = nt_volume((const WCHAR *)f->path, f->len);
    TCGUpkeepFound found = TCG_FILE_UNKNOWN;
    uint64_t volume, file;
    NTSTATUS st;
    HANDLE h;

    /* First the disk: another may have its name now. */
    if (!root || nt_image(&h, f->path, root, true) < 0) {
        return found;
    }
    if (nt_volume_id(h, &volume) && volume == f->volume) {
        HANDLE i;

        st = nt_image(&i, f->path, f->len, false);
        if (st >= 0) {
            if (nt_file_id(i, &file)) {
                found = file == f->file ? TCG_FILE_THERE : TCG_FILE_GONE;
            }
            nt_close(i);
        } else if (st == XT_STATUS_OBJECT_NAME_NOT_FOUND ||
                   st == XT_STATUS_OBJECT_PATH_NOT_FOUND ||
                   st == XT_STATUS_DELETE_PENDING) {
            found = TCG_FILE_GONE;
        }
    }
    nt_close(h);
    return found;
}

static bool nt_dir_gone(void *dir)
{
    FILE_STANDARD_INFORMATION std;
    IO_STATUS_BLOCK io;

    return NtQueryInformationFile(dir, &io, &std, sizeof(std),
                                  FileStandardInformation) < 0
           || std.DeletePending || !std.NumberOfLinks;
}

#define XT_1970 116444736000000000ll        /* in 100 ns since 1601 */

static int64_t nt_dir_time(void *dir)
{
    FILE_BASIC_INFORMATION b;
    IO_STATUS_BLOCK io;

    return NtQueryInformationFile(dir, &io, &b, sizeof(b),
                                  FileBasicInformation) < 0
           ? 0 : (b.LastWriteTime.QuadPart - XT_1970) / 10000000;
}

static void nt_dir_touch(void *dir)
{
    FILE_BASIC_INFORMATION b = { 0 };       /* 0: as it is */
    IO_STATUS_BLOCK io;

    NtQuerySystemTime(&b.LastWriteTime);
    NtSetInformationFile(dir, &io, &b, sizeof(b), FileBasicInformation);
}

static uint64_t nt_space(void *dir)
{
    FILE_FS_SIZE_INFORMATION s;
    IO_STATUS_BLOCK io;
    uint64_t unit;

    if (NtQueryVolumeInformationFile(dir, &io, &s, sizeof(s),
                                     FileFsSizeInformation) < 0) {
        return 0;
    }
    unit = s.SectorsPerAllocationUnit;
    unit *= s.BytesPerSector;
    return unit * s.AvailableAllocationUnits.QuadPart;
}

/* Held by its handle, so that a process that ends gives it up. */
static void *nt_trylock(void *dir)
{
    LARGE_INTEGER at = { .QuadPart = 0 }, len = { .QuadPart = 1 };
    IO_STATUS_BLOCK io;
    HANDLE h = NULL;

    for (int try = 0; try < 2 && !h; try++) {
        NTSTATUS st = nt_file(&h, dir, "lock", FILE_READ_DATA |
                              FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
                              READ_CONTROL, XT_FILE_OPEN_IF, &sd_file);

        if (h && !nt_owned(h, false, NULL)) {
            nt_close(h);
            h = NULL;
        }
        /* One that isn't ours is nobody's lock: all of us refuse it. */
        if (!h && ((st < 0 && nt_passing(st)) || !nt_remove(dir, "lock"))) {
            return NULL;
        }
    }
    /* Its last holder may have removed it: the next one makes another. */
    if (h && (NtLockFile(h, NULL, NULL, NULL, &io, &at, &len, 0, TRUE,
                         TRUE) < 0 || nt_dir_gone(h))) {
        nt_close(h);
        h = NULL;
    }
    return h;
}

static int64_t nt_copy(void *dst, const void *src, size_t len)
{
    memcpy(dst, src, len);
    return 0;
}

static void nt_fault(int64_t code)
{
}

const TCGStoreOps tcg_store_host_ops = {
    .dir_open = nt_dir,
    .dir_close = nt_close,
    .list = nt_list,
    .open = nt_open,
    .create = nt_create,
    .create_alone = nt_create_alone,
    .write = nt_write,
    .read = nt_read,
    .rename = nt_rename,
    .close = nt_close,
    .remove = nt_remove,
    .dir_remove = nt_dir_remove,
    .dir_gone = nt_dir_gone,
    .dir_time = nt_dir_time,
    .dir_touch = nt_dir_touch,
    .space = nt_space,
    .map = nt_map,
    .unmap = nt_unmap,
    .trylock = nt_trylock,
    .unlock = nt_close,
    .copy = nt_copy,
    .fault = nt_fault,
};
