/*
 * linux-user: the translation cache's files (tcg-cache.h), for testing
 * the format, publication and refresh on a host where processes come and
 * go cheaply.  x-cache=files (QEMU_XTCG=cache=files) with
 * XTCG_CACHE_DIR=dir turns it on.
 *
 * The directory is dir/<version>/<target>-<fingerprint>
 * (tcg-cache-upkeep.h): a hash of everything that changes the code a
 * translation gives (QEMU's build, its resolved settings, the guest base
 * and CPU, the host's features), so another build or setting never reads
 * it.  It must be the user's and not writable by anyone else,
 * or the cache's files are off.
 *
 * What is in it is tcg/tcg-cache-images.c.inc's.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include <link.h>
#include "qemu/thread.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "qemu/log.h"
#include "qom/object.h"
#include "qemu/accel.h"
#include "user/guest-base.h"
#include "user/guest-host.h"
#include "host/cpuinfo.h"
#include "tcg/startup.h"
#include "tcg/tcg-cache.h"
#include "tcg/tcg-cache-store.h"
#include "tcg/tcg-cache-upkeep.h"
#include "exec/translation-block.h"
#include "qemu/cutils.h"
#include "qemu-version.h"
#include "qemu.h"
#include "user-internals.h"

/* QEMU's own build ID, from its GNU build-id note. */
typedef struct BuildId {
    uint8_t id[64];
    size_t len;
} BuildId;

static int build_id_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    BuildId *b = data;

    /* The first object is the executable itself. */
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        const uint8_t *p, *end;

        if (ph->p_type != PT_NOTE) {
            continue;
        }
        p = (const uint8_t *)(info->dlpi_addr + ph->p_vaddr);
        end = p + ph->p_memsz;
        while (p + 12 <= end) {
            uint32_t namesz = ldl_he_p(p), descsz = ldl_he_p(p + 4);
            uint32_t type = ldl_he_p(p + 8);
            const uint8_t *name = p + 12;
            const uint8_t *desc = name + ROUND_UP(namesz, 4);

            if (desc + ROUND_UP(descsz, 4) > end) {
                break;
            }
            if (type == 3 && namesz == 4 && !memcmp(name, "GNU", 4)
                && descsz && descsz <= sizeof(b->id)) {
                memcpy(b->id, desc, descsz);
                b->len = descsz;
                return 1;
            }
            p = desc + ROUND_UP(descsz, 4);
        }
    }
    return 1;
}

/* g_ptr_array_sort passes pointers to the elements. */
static gint prop_cmp(gconstpointer a, gconstpointer b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/*
 * The fingerprint: everything that changes what a translation emits, in
 * a fixed order, hashed.  After tcg_prologue_init, which decides the
 * return stack's register.  False if QEMU has no build ID.
 */
static bool cache_fingerprint(const char *cpu_model, char *hex)
{
    g_autoptr(GString) g = g_string_new("xtcg-cache 1\n");
    Object *accel = OBJECT(current_accel());
    ObjectPropertyIterator iter;
    ObjectProperty *prop;
    g_autoptr(GPtrArray) props = g_ptr_array_new_with_free_func(g_free);
    BuildId b = { };
    uint64_t h0, h1;

    dl_iterate_phdr(build_id_cb, &b);
    if (!b.len) {
        return false;
    }
    g_string_append(g, "build ");
    for (size_t i = 0; i < b.len; i++) {
        g_string_append_printf(g, "%02x", b.id[i]);
    }
    g_string_append_printf(g, "\ntarget %s\ncpu %s\n", TARGET_NAME,
                           cpu_model ? cpu_model : "");
    g_string_append_printf(g, "guest_base %" PRIxPTR " reserved_va %"
                           PRIxPTR "\n", guest_base, reserved_va);
    g_string_append_printf(g, "page_bits %d host_page %zu\n",
                           TARGET_PAGE_BITS, qemu_real_host_page_size());
    g_string_append_printf(g, "cpuinfo %" PRIx64 " lazysync %d pin %d\n",
                           (uint64_t)cpuinfo, tcg_lazysync_user,
                           tcg_pin_user);
    g_string_append_printf(g, "loglevel %x\n", qemu_loglevel);
    g_string_append_printf(g, "sizes env %zu tb %zu slots %d\n",
                           sizeof(CPUArchState), sizeof(TranslationBlock),
                           TB_JMP_SLOTS);
    object_property_iter_init(&iter, accel);
    while ((prop = object_property_iter_next(&iter))) {
        if (prop->get) {
            g_autofree char *v = object_property_print(accel, prop->name,
                                                       true, NULL);

            g_ptr_array_add(props, g_strdup_printf("%s=%s\n", prop->name,
                                                   v ? v : "?"));
        }
    }
    g_ptr_array_sort(props, prop_cmp);
    for (guint i = 0; i < props->len; i++) {
        g_string_append(g, g_ptr_array_index(props, i));
    }
    h0 = tcg_cache_hash64(0, g->str, g->len);
    h1 = tcg_cache_hash64(1, g->str, g->len);
    stq_le_p(tcg_cache_fingerprint, h0);
    stq_le_p(tcg_cache_fingerprint + 8, h1);
    snprintf(hex, 33, "%016" PRIx64 "%016" PRIx64, h0, h1);
    if (getenv("XTCG_CACHE_FPSHOW")) {
        fprintf(stderr, "xtcg-cache fingerprint %s:\n%s", hex, g->str);
    }
    return true;
}

/* After tcg_prologue_init: the fingerprint, the directory, the writer. */
void tcg_cache_dir_init(const char *cpu_model)
{
    const char *base = getenv("XTCG_CACHE_DIR");
    char hex[33];
    const TCGStoreOps *ops = &tcg_store_host_ops;
    int64_t t0 = get_clock();
    char version[64], name[64];
    void *b, *v, *top;

    if (tcg_cache_mode != TCG_CACHE_ON || !tcg_cache_files) {
        return;
    }
    if (!base) {
        fprintf(stderr, "xtcg-cache: x-cache=files without XTCG_CACHE_DIR: "
                "files off\n");
        return;
    }
    if (!cache_fingerprint(cpu_model, hex)) {
        fprintf(stderr, "xtcg-cache: no build ID: files off\n");
        return;
    }
    b = ops->dir_open(NULL, base, true);
    tcg_upkeep_version(version, QEMU_VERSION, QEMU_PKGVERSION);
    snprintf(name, sizeof(name), TARGET_NAME "-%s", hex);
    v = b ? ops->dir_open(b, version, true) : NULL;
    top = v ? ops->dir_open(v, name, true) : NULL;
    if (v) {
        ops->dir_close(v);
    }
    if (!top) {
        if (b) {
            ops->dir_close(b);
        }
        fprintf(stderr, "xtcg-cache: %s/%s/%s: no directory of ours: files "
                "off\n", base, version, name);
        return;
    }
    tcg_cache_dir_start(b, top, t0);
}
