/*
 * xtajit: the translation cache's files (tcg-cache.h) on Windows: the
 * fingerprint and the directory.  The setting cachefiles turns them on,
 * with cache.
 *
 * The directory is XTCG_CACHE_DIR, or %LOCALAPPDATA%\xtcg\cache (both
 * found in a reduced environment as env.c finds them), then one for the
 * version, for the reader's sake (tcg-cache-upkeep.h), and in that one
 * named by the fingerprint: a hash of everything that changes the code a
 * translation gives (the module's build, its resolved settings, the guest
 * CPU, the host's features), so that another build or setting never reads
 * it.  Each is opened as cache-store.c does, refused
 * unless it is the user's alone; the path above (the profile, or
 * XTCG_CACHE_DIR's parents) is resolved as Windows resolves any path.
 *
 * Copyright (c) 2026 Steven Noonan
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "qemu/cacheinfo.h"
#include "qemu/log.h"
#include "qom/object.h"
#include "qemu/accel.h"
#include "host/cpuinfo.h"
#include "host/counter.h"
#include "tcg/startup.h"
#include "tcg/tcg.h"
#include "tcg/tcg-cache.h"
#include "tcg/tcg-cache-store.h"
#include "tcg/tcg-cache-upkeep.h"
#include "exec/translation-block.h"
#include "qemu-version.h"
#include "xtajit.h"

bool xt_cache_fresh;

/* The module's own build: the 8 bytes lld's CodeView record hashes. */
static bool build_id(uint64_t *id)
{
    const uint8_t *b = (const uint8_t *)&__ImageBase;
    const IMAGE_NT_HEADERS *nt = (const void *)(b + __ImageBase.e_lfanew);
    const IMAGE_DATA_DIRECTORY *dd =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    const IMAGE_DEBUG_DIRECTORY *d = (const void *)(b + dd->VirtualAddress);

    for (size_t i = 0; dd->VirtualAddress &&
         i < dd->Size / sizeof(*d); i++) {
        const uint8_t *cv = b + d[i].AddressOfRawData;

        if (d[i].Type == IMAGE_DEBUG_TYPE_CODEVIEW &&
            d[i].AddressOfRawData && d[i].SizeOfData >= 24 &&
            !memcmp(cv, "RSDS", 4) && !memcmp(cv + 12, "LLD PDB.", 8)) {
            memcpy(id, cv + 4, 8);
            return *id != 0;
        }
    }
    return false;
}

static gint prop_cmp(gconstpointer a, gconstpointer b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/*
 * The fingerprint: everything that changes what a translation emits, in
 * a fixed order, hashed.  After the first CPU's prologue, which decides
 * the return stack's register.  False without the module's build ID.
 */
static bool fingerprint(CPUState *first, char hex[33])
{
    g_autoptr(GString) g = g_string_new("xtcg-cache 1 windows\n");
    GPtrArray *props;
    Object *accel = OBJECT(current_accel());
    CPUX86State *env = cpu_env(first);
    ObjectPropertyIterator iter;
    ObjectProperty *prop;
    uint64_t id, h0, h1;

    if (!build_id(&id)) {
        return false;
    }
    props = g_ptr_array_new();
    g_string_append_printf(g, "build %016" PRIx64 "\ntarget %s\ncpu %s\n",
                           id, TARGET_NAME, xt_cpu_model);
    g_string_append(g, "features");
    for (int i = 0; i < FEATURE_WORDS; i++) {
        g_string_append_printf(g, " %" PRIx64, (uint64_t)env->features[i]);
    }
    g_string_append_printf(g, "\ncpuid %x %x %x %x %x %x\n", env->cpuid_level,
                           env->cpuid_xlevel, env->cpuid_version,
                           env->cpuid_vendor1, env->cpuid_vendor2,
                           env->cpuid_vendor3);
    g_string_append_printf(g, "guest_addr_max %" PRIx64 "\n",
                           (uint64_t)guest_addr_max);
    g_string_append_printf(g, "page_bits %d host_page %zu\n",
                           TARGET_PAGE_BITS, qemu_real_host_page_size());
    g_string_append_printf(g, "cpuinfo %" PRIx64 " icache %d dcache %d\n",
                           (uint64_t)cpuinfo, qemu_icache_linesize,
                           qemu_dcache_linesize);
    g_string_append_printf(g, "lazysync %d pin %d partial %d native %d "
                           "retstack %d cross-faults %d\n",
                           tcg_lazysync_user, tcg_pin_user,
                           xt_fault_context_partial, xt_native_harness,
                           tcg_retstack, tcg_tso_cross_faults);
    g_string_append_printf(g, "loglevel %x\n", qemu_loglevel);
    /* RDTSC's scale is in the code. */
    g_string_append_printf(g, "tsc %" PRIx64 " %u\n", host_counter_mult,
                           host_counter_shift);
    g_string_append_printf(g, "sizes env %zu tb %zu slots %d\n",
                           sizeof(CPUArchState), sizeof(TranslationBlock),
                           TB_JMP_SLOTS);
    object_property_iter_init(&iter, accel);
    while ((prop = object_property_iter_next(&iter))) {
        /*
         * What is kept and how, when pages fault or which engine runs a
         * RIP, not what is emitted.
         */
        if (prop->get && strcmp(prop->name, "x-cache-lz4") &&
            strcmp(prop->name, "x-cache-tidy") &&
            strcmp(prop->name, "x-direct-cache") &&
            strcmp(prop->name, "x-direct-image") &&
            strcmp(prop->name, "x-direct-prefault") &&
            strcmp(prop->name, "x-direct-resident") &&
            strcmp(prop->name, "x-direct-checked")) {
            g_autofree char *v = object_property_print(accel, prop->name,
                                                       true, NULL);

            g_ptr_array_add(props, g_strdup_printf("%s=%s\n", prop->name,
                                                   v ? v : "?"));
        }
    }
    g_ptr_array_sort(props, prop_cmp);
    for (guint i = 0; i < props->len; i++) {
        g_string_append(g, g_ptr_array_index(props, i));
        g_free(g_ptr_array_index(props, i));
    }
    g_ptr_array_free(props, TRUE);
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

/* @name under @dir, which is closed; NULL if that is or it can't be. */
static void *under(void *dir, const char *name)
{
    const TCGStoreOps *ops = &tcg_store_host_ops;
    void *d = dir ? ops->dir_open(dir, name, true) : NULL;

    if (dir) {
        ops->dir_close(dir);
    }
    return d;
}

/* tcg_cache_dir_leftover */
static bool image_from(uint64_t id, TCGUpkeepFile *f)
{
    int n = xt_image_path(id, (WCHAR *)f->path,
                          sizeof(f->path) / sizeof(WCHAR));

    if (!n) {
        return false;
    }
    /* One too long is noted as such: xt_store_file_found can't tell. */
    f->len = MAX(n, 0) * sizeof(WCHAR);
    xt_store_file(f);
    return true;
}

/* After the first CPU: the fingerprint, the directory, the writer. */
void xt_cache_files_init(CPUState *first)
{
    WCHAR base[260];
    char hex[33];
    int64_t t0 = get_clock();
    size_t n;
    char version[64], name[64];
    void *d, *v;

    if (!tcg_cache_files || tcg_cache_mode != TCG_CACHE_ON) {
        return;
    }
    if (!fingerprint(first, hex)) {
        fprintf(stderr, "xtcg-cache: no build ID: files off\n");
        return;
    }
    if (xt_env(L"XTCG_CACHE_DIR", base, ARRAY_SIZE(base), &n) && n) {
        d = xt_store_path(base, n, false);
    } else {
        n = xt_local_appdata(base, ARRAY_SIZE(base));
        d = n ? xt_store_path(base, n, true) : NULL;
        d = under(under(d, "xtcg"), "cache");
    }
    if (xt_cache_fresh) {
        char fresh[16];

        snprintf(fresh, sizeof(fresh), "fresh-%08lx", GetCurrentProcessId());
        d = under(d, fresh);
    }
    tcg_upkeep_version(version, QEMU_VERSION, QEMU_PKGVERSION);
    snprintf(name, sizeof(name), TARGET_NAME "-%s", hex);
    v = d ? tcg_store_host_ops.dir_open(d, version, true) : NULL;
    v = under(v, name);
    if (!v) {
        if (d) {
            tcg_store_host_ops.dir_close(d);
        }
        fprintf(stderr, "xtcg-cache: no directory of ours: files off\n");
        return;
    }
    tcg_cache_dir_leftover(version, image_from, xt_store_file_found);
    tcg_cache_dir_start(d, v, t0);
}
