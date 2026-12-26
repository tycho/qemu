/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The translation cache's files on a POSIX host: tcg/tcg-cache-store.h.
 * A file's handle is its descriptor and one, so that none is NULL.  Opening
 * and listing a directory allocate, which a publication otherwise doesn't.
 */

#include "qemu/osdep.h"
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include "tcg/tcg-cache-store.h"

static int fd_of(void *h)
{
    return (intptr_t)h - 1;
}

static void *of_fd(int fd)
{
    return (void *)(intptr_t)(fd + 1);
}

/*
 * A directory's stays open, and qemu-user's guest may close any descriptor
 * and be given its number for a file of its own.
 */
typedef struct Dir {
    int fd;
    dev_t dev;
    ino_t ino;
} Dir;

/* @h's descriptor, or -1 if that isn't its directory any more. */
static int dir_fd(void *h)
{
    Dir *d = h;
    struct stat st;

    return fstat(d->fd, &st) || st.st_dev != d->dev || st.st_ino != d->ino
           ? -1 : d->fd;
}

/* Ours, and nobody else may write to it. */
static bool owned(int fd, bool dir, struct stat *stp)
{
    struct stat st;

    if (fstat(fd, &st) || st.st_uid != getuid()
        || (st.st_mode & (S_IWGRP | S_IWOTH))
        || !(dir ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode))) {
        return false;
    }
    *stp = st;
    return true;
}

void *tcg_store_dir_open_at(int at, const char *name, bool create)
{
    int fd;
    struct stat st;
    Dir *d;

    if (create && mkdirat(at, name, 0700) && errno != EEXIST) {
        return NULL;
    }
    fd = openat(at, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return NULL;
    }
    if (!owned(fd, true, &st)) {
        close(fd);
        return NULL;
    }
    d = g_new(Dir, 1);
    *d = (Dir) { .fd = fd, .dev = st.st_dev, .ino = st.st_ino };
    return d;
}

static void *posix_dir_open(void *parent, const char *name, bool create)
{
    return tcg_store_dir_open_at(parent ? dir_fd(parent) : AT_FDCWD, name,
                                 create);
}

static void posix_dir_close(void *h)
{
    int fd = dir_fd(h);

    if (fd >= 0) {
        close(fd);
    }
    g_free(h);
}

static void posix_close(void *h)
{
    close(fd_of(h));
}

static bool posix_list(void *dir, TCGStoreEntryFn *fn, void *opaque, int max)
{
    /* Its own open file description: a dup would share the position. */
    int fd = openat(dir_fd(dir), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    struct dirent *de;

    if (!d) {
        if (fd >= 0) {
            close(fd);
        }
        return false;
    }
    errno = 0;
    while (max-- > 0 && (de = readdir(d))) {
        struct stat st;

        fn(opaque, de->d_name,
           !fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW)
           && S_ISREG(st.st_mode) ? st.st_size : 0);
        errno = 0;
    }
    fd = errno;
    closedir(d);
    return !fd;
}

static void *posix_open(void *dir, const char *name, bool append,
                        uint64_t *size, bool *bad)
{
    /* Not blocking: a FIFO by that name must not hold the caller. */
    int fd = openat(dir_fd(dir), name, (append ? O_WRONLY : O_RDONLY)
                    | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;

    *bad = fd < 0 && errno != ENOENT && errno != EINTR && errno != EMFILE
           && errno != ENFILE && errno != ENOMEM && errno != EAGAIN
           && errno != EBADF;
    if (fd < 0) {
        return NULL;
    }
    if (!owned(fd, false, &st)) {
        close(fd);
        *bad = true;
        return NULL;
    }
    *size = st.st_size;
    return of_fd(fd);
}

static void *posix_create(void *dir, const char *name)
{
    int fd = openat(dir_fd(dir), name, O_WRONLY | O_CREAT | O_EXCL
                    | O_NOFOLLOW | O_CLOEXEC, 0600);

    return fd < 0 ? NULL : of_fd(fd);
}

static bool posix_write(void *fh, const void *data, size_t len, uint64_t off)
{
    while (len) {
        ssize_t n = pwrite(fd_of(fh), data, len, off);

        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        data += n;
        off += n;
        len -= n;
    }
    return true;
}

static bool posix_rename(void *dir, void *fh, const char *from,
                         const char *to)
{
    int fd = dir_fd(dir);
    struct stat st;

#ifdef RENAME_NOREPLACE
    if (!renameat2(fd, from, fd, to, RENAME_NOREPLACE)) {
        return true;
    }
    if (errno != EINVAL && errno != ENOSYS) {
        return false;
    }
#endif
    /* Only the lock's holder makes files. */
    return fstatat(fd, to, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT
           && !renameat(fd, from, fd, to);
}

/* Its lock tells that somebody has it open, and goes with who does. */
static void *posix_create_alone(void *dir, const char *name)
{
    struct stat st, now;
    int fd = openat(dir_fd(dir), name, O_WRONLY | O_CREAT | O_NOFOLLOW
                    | O_NONBLOCK | O_CLOEXEC, 0600);

    if (fd < 0) {
        return NULL;
    }
    /* Renamed or removed since it was opened, it isn't the one there. */
    if (flock(fd, LOCK_EX | LOCK_NB) || fstat(fd, &st) || !S_ISREG(st.st_mode)
        || fstatat(dir_fd(dir), name, &now, AT_SYMLINK_NOFOLLOW)
        || now.st_ino != st.st_ino || now.st_dev != st.st_dev
        || ftruncate(fd, 0)) {
        close(fd);
        return NULL;
    }
    return of_fd(fd);
}

static bool posix_read(void *fh, void *data, size_t len, uint64_t off)
{
    while (len) {
        ssize_t n = pread(fd_of(fh), data, len, off);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        data += n;
        off += n;
        len -= n;
    }
    return true;
}

static bool posix_remove(void *dir, const char *name)
{
    return !unlinkat(dir_fd(dir), name, 0);
}

static bool posix_dir_remove(void *parent, const char *name)
{
    return !unlinkat(dir_fd(parent), name, AT_REMOVEDIR);
}

/* Nothing can be made in one that is; its links don't tell everywhere. */
static bool posix_dir_gone(void *dir)
{
    int fd = openat(dir_fd(dir), "lock", O_RDWR | O_CREAT | O_NOFOLLOW
                    | O_NONBLOCK | O_CLOEXEC, 0600);

    if (fd < 0) {
        return errno == ENOENT || errno == ESTALE || errno == EBADF;
    }
    close(fd);
    return false;
}

static int64_t posix_dir_time(void *dir)
{
    struct stat st;

    return fstat(dir_fd(dir), &st) ? 0 : st.st_mtime;
}

static void posix_dir_touch(void *dir)
{
    struct timespec t[2] = {
        { .tv_nsec = UTIME_OMIT }, { .tv_nsec = UTIME_NOW }
    };

    futimens(dir_fd(dir), t);
}

static uint64_t posix_space(void *dir)
{
    struct statvfs st;

    return fstatvfs(dir_fd(dir), &st)
           ? 0 : (uint64_t)st.f_bavail * st.f_frsize;
}

static const void *posix_map(void *fh, size_t size)
{
    void *p = mmap(NULL, size, PROT_READ, MAP_SHARED, fd_of(fh), 0);

    return p == MAP_FAILED ? NULL : p;
}

static void posix_unmap(const void *map, size_t size)
{
    munmap((void *)map, size);
}

static void *posix_trylock(void *dir)
{
    struct stat st;
    void *h = NULL;

    for (int try = 0; try < 2 && !h; try++) {
        uint64_t size;
        bool bad;
        int fd = openat(dir_fd(dir), "lock", O_RDWR | O_CREAT | O_NOFOLLOW
                        | O_NONBLOCK | O_CLOEXEC, 0600);

        if (fd >= 0) {
            close(fd);
        }
        /* One that isn't ours is nobody's lock: all of us refuse it. */
        h = posix_open(dir, "lock", true, &size, &bad);
        if (!h && (!bad || !posix_remove(dir, "lock"))) {
            return NULL;
        }
    }
    /* Its last holder may have removed it: the next one makes another. */
    if (h && (flock(fd_of(h), LOCK_EX | LOCK_NB) || fstat(fd_of(h), &st)
              || !st.st_nlink)) {
        posix_close(h);
        h = NULL;
    }
    return h;
}

/* Unlocked, not just closed: a child forked meanwhile has it open too. */
static void posix_unlock(void *h)
{
    flock(fd_of(h), LOCK_UN);
    posix_close(h);
}

static int64_t posix_copy(void *dst, const void *src, size_t len)
{
    memcpy(dst, src, len);
    return 0;
}

static void posix_fault(int64_t code)
{
}

const TCGStoreOps tcg_store_host_ops = {
    .dir_open = posix_dir_open,
    .dir_close = posix_dir_close,
    .list = posix_list,
    .open = posix_open,
    .create = posix_create,
    .create_alone = posix_create_alone,
    .write = posix_write,
    .read = posix_read,
    .rename = posix_rename,
    .close = posix_close,
    .remove = posix_remove,
    .dir_remove = posix_dir_remove,
    .dir_gone = posix_dir_gone,
    .dir_time = posix_dir_time,
    .dir_touch = posix_dir_touch,
    .space = posix_space,
    .map = posix_map,
    .unmap = posix_unmap,
    .trylock = posix_trylock,
    .unlock = posix_unlock,
    .copy = posix_copy,
    .fault = posix_fault,
};
