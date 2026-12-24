/*
 * linux-user: the translation cache's files, and the images they are kept
 * by: linux-user/cache.c.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef LINUX_USER_CACHE_H
#define LINUX_USER_CACHE_H

/*
 * Before the guest's program is loaded: whether there will be files.
 * @debugger: one may connect.
 */
void cache_init(bool debugger);
/* After tcg_prologue_init: the files' directory, and their writer. */
void tcg_cache_dir_init(const char *cpu_model);

/*
 * The images mapped, for the files (all false or nothing without them):
 * an ELF file's identity, 0 if it has none to be kept by.  From its first
 * bytes and its size (@fd), or a whole image in memory.
 */
bool cache_images_on(void);
uint64_t cache_image_id(int fd, bool *too_new);
uint64_t cache_image_id_mem(const void *image, size_t len);
/* The @try'th address (from 0) for that image, @len long, or 0. */
abi_ulong cache_image_addr(uint64_t id, abi_ulong len, int try);
/* It is mapped there; @learn: and its code is kept.  With mmap_lock. */
void cache_image_add(abi_ulong start, abi_ulong len, uint64_t id, bool learn);
/* Code of the image around @addr, if there is one, is about to run. */
void cache_image_exec(abi_ulong addr);
void cache_image_unmap(abi_ulong start, abi_ulong len);

/* After a system call that changes who the process is or what it sees. */
void cache_creds_changed(bool always);

#endif
