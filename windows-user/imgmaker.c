/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Making the files of images' units (imgfile.h) from the units that the
 * translation cache's files have (x-direct-image).
 *
 * The engine asks for an image's once it has installed enough of them one by
 * one, and the cache's writer makes it, between its own rounds.  What goes
 * in are the units whose guest bytes are what the image has in memory, on
 * pages nobody has written to since they were read from the image.
 *
 * The file is beside the image's store, named so that the store leaves it
 * alone and the upkeep counts and removes it with that.  It is written under
 * another name, which one maker at a time can have, and then renamed.
 */

#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "exec/target_page.h"
#include "cpu.h"
#include "tcg/startup.h"
#include "xtajit.h"
#include "imgfile.h"
#include "imgmaker.h"

NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T,
                                     PSIZE_T);

#define MAKER_TMP       "tmp-units"
#define MAKER_PIECE     (1u << 20)      /* written at once */

/* Asked for under the mmap lock, taken by the writer. */
#define MAKER_ASKS      64
static struct Ask {
    TCGCacheImage img;
    uint32_t hflags, had;
} asks[MAKER_ASKS];
static uint32_t asked, taken;

XtImageStats xt_image_stats;

bool xt_image_ask(const TCGCacheImage *img, uint32_t hflags, uint32_t had)
{
    uint32_t n = asked;

    if (tcg_cache_no_write || n - qatomic_load_acquire(&taken) == MAKER_ASKS) {
        return false;
    }
    asks[n % MAKER_ASKS] = (struct Ask){ *img, hflags, had };
    qatomic_store_release(&asked, n + 1);
    tcg_cache_dir_extra_ask();
    return true;
}

bool xt_page_shared(vaddr page)
{
    /* MemoryWorkingSetExInformation: Shared is bit 15 of the attributes. */
    struct {
        void *va;
        uint64_t flags;
    } ws = { (void *)(uintptr_t)page, 0 };

    return NtQueryVirtualMemory(GetCurrentProcess(), NULL, 4, &ws, sizeof(ws),
                                NULL) >= 0 && (ws.flags >> 15 & 1);
}

/* A unit of the store: its record, in Make's bytes. */
typedef struct Rec {
    uint32_t rva, len;
    size_t at;
} Rec;

typedef struct Make {
    const struct Ask *a;
    bool (*stop)(void);
    Rec *rec;
    uint8_t *bytes;
    uint32_t n, room;
    size_t used, size;
    /* The image's two last pages compared with, by their numbers' last bit. */
    struct MakePage {
        vaddr page;             /* 0: none */
        bool ok;
        uint8_t b[TARGET_PAGE_SIZE];
    } page[2];
    uint8_t unit[2][XTD_UREC_ROOM] QEMU_ALIGNED(8);
} Make;

/* tcg_store_each's: the units that may go in the file kept. */
static bool rec_note(const TCGStoreEnv *env, void *opaque)
{
    Make *m = opaque;
    size_t len = env->len - sizeof(*env);

    if (env->kind == TCG_CACHE_KIND_UNIT && env->method == TCG_STORE_RAW &&
        !env->cs_base && !env->cflags && env->flags == m->a->hflags &&
        env->rva < m->a->img.size) {
        if (m->n == m->room) {
            m->room = MAX(2 * m->room, 1024);
            m->rec = g_renew(Rec, m->rec, m->room);
        }
        if (m->used + len > m->size) {
            m->size = MAX(2 * m->size, 1 * MiB);
            m->bytes = g_realloc(m->bytes, m->size);
        }
        m->rec[m->n++] = (Rec){ env->rva, len, m->used };
        memcpy(m->bytes + m->used, env + 1, len);
        m->used += len;
    }
    return !m->stop();
}

static int rec_cmp(const void *a, const void *b)
{
    const Rec *x = a, *y = b;

    return x->rva != y->rva ? (x->rva < y->rva ? -1 : 1)
                            : (x->at > y->at) - (x->at < y->at);
}

/* The image's bytes at PAGE as they were read from it, or NULL. */
static const uint8_t *page_bytes(Make *m, vaddr page)
{
    struct MakePage *p = &m->page[page / TARGET_PAGE_SIZE % 2];

    if (p->page != page) {
        p->page = page;
        /* Shared after the copy, it was meanwhile. */
        p->ok = xt_code_read(p->b, page, TARGET_PAGE_SIZE) &&
                xt_page_shared(page);
    }
    return p->ok ? p->b : NULL;
}

/* Whether V's guest bytes are the image's. */
static bool bytes_same(Make *m, const XtdUnitView *v)
{
    const uint8_t *b = v->bytes;
    uint64_t pc;
    size_t n;

    for (int k = 0; (n = unitrec_run(v, &k, &pc)); b += n) {
        for (size_t i = 0, len; i < n; i += len) {
            vaddr at = pc + i, page = at & TARGET_PAGE_MASK;
            const uint8_t *p = page_bytes(m, page);

            len = MIN(n - i, page + TARGET_PAGE_SIZE - at);
            if (!p || memcmp(b + i, p + (at - page), len)) {
                return false;
            }
        }
    }
    return true;
}

/* The file of the store's units: its *SIZE bytes, and count, or NULL. */
static uint8_t *units_file(Make *m, const TCGStoreDir *d, size_t *size,
                           uint32_t *units, uint32_t *left)
{
    size_t room = sizeof(TCGStoreEnv) + TCG_CACHE_ART_MAX;
    TCGStoreSnap *s = g_new0(TCGStoreSnap, 1);
    void *env = g_malloc(room);
    const TCGCacheImage *img = &m->a->img;
    /* Testing: made for another base, so that it is moved wherever used. */
    uint64_t shift = xt_image_test & XT_IMAGE_TEST_SHIFT ? 0x1230000 : 0;
    uint32_t last = UINT32_MAX;
    ImgMaker *k;

    if (tcg_store_snap_open(s, d)) {
        tcg_store_each(s, env, room, rec_note, m, NULL);
    }
    tcg_store_snap_close(s);
    g_free(s);
    g_free(env);
    if (!m->n || m->stop()) {
        return NULL;
    }
    qsort(m->rec, m->n, sizeof(Rec), rec_cmp);
    k = imgfile_maker(d->fp, img->id, img->base + shift, img->size,
                      m->a->hflags);
    *left = 0;
    for (uint32_t i = 0; i < m->n; i++) {
        const Rec *r = &m->rec[i];
        const uint8_t *rec = m->bytes + r->at;
        XtdUnitView v;

        if (m->stop()) {
            imgfile_drop(k);
            return NULL;
        }
        if (r->rva == last ||
            !xt_unit_unpack(rec, r->len, img->base + r->rva, m->a->hflags,
                            m->unit[0], &v) ||
            !v.moves || v.nhost || !bytes_same(m, &v) ||
            (shift && !xt_unit_unpack(rec, r->len, img->base + shift + r->rva,
                                      m->a->hflags, m->unit[1], &v))) {
            continue;
        }
        if (imgfile_add(k, &v)) {
            last = r->rva;
        } else {
            ++*left;
        }
    }
    *units = imgfile_added(k);
    return imgfile_done(k, *left, size, m->stop);
}

/* The header of the file there is, if it is one. */
static bool file_head(const TCGStoreDir *d, ImgHdr *h)
{
    uint64_t size;
    bool bad, ok;
    void *fh = d->ops->open(d->dir, XT_IMAGE_FILE, false, &size, &bad);

    ok = fh && size >= sizeof(*h) && d->ops->read(fh, h, sizeof(*h), 0) &&
         imgfile_head(h, size, d->fp, d->id);
    if (fh) {
        d->ops->close(fh);
    }
    return ok;
}

/* The bytes written. */
static uint64_t image_make(const struct Ask *a, bool (*stop)(void))
{
    int64_t t0 = get_clock();
    uint32_t units = 0, left = 0;
    uint8_t *file = NULL;
    size_t size = 0;
    bool there, ok;
    TCGStoreDir d;
    ImgHdr h;
    Make *m;
    void *fh;

    if (!tcg_cache_files_dir(a->img.id, &d)) {
        return 0;
    }
    fh = d.ops->create_alone(d.dir, MAKER_TMP);
    if (!fh) {
        d.ops->dir_close(d.dir);
        return 0;
    }
    there = file_head(&d, &h) && a->had != XT_IMAGE_DAMAGED;
    /* Made since by another process, there is nothing to do. */
    if (!there || h.hflags != a->hflags ||
        h.part[IMGFILE_UNITS].n <= a->had) {
        m = g_new0(Make, 1);
        m->a = a;
        m->stop = stop;
        file = units_file(m, &d, &size, &units, &left);
        g_free(m->rec);
        g_free(m->bytes);
        g_free(m);
    }
    ok = file && (!there || units > h.part[IMGFILE_UNITS].n ||
                  (units == h.part[IMGFILE_UNITS].n && left > h.left));
    for (size_t at = 0; ok && at < size; at += MAKER_PIECE) {
        ok = !stop() && d.ops->write(fh, file + at,
                                     MIN(size - at, MAKER_PIECE), at);
    }
    if (ok) {
        d.ops->remove(d.dir, XT_IMAGE_FILE);
        ok = d.ops->rename(d.dir, fh, MAKER_TMP, XT_IMAGE_FILE);
    }
    d.ops->close(fh);
    if (!ok) {
        d.ops->remove(d.dir, MAKER_TMP);
    }
    d.ops->dir_close(d.dir);
    g_free(file);
    if (ok) {
        qatomic_inc(&xt_image_stats.made);
        qatomic_add(&xt_image_stats.made_units, units);
        qatomic_add(&xt_image_stats.left, left);
    }
    qatomic_inc(&xt_image_stats.makes);
    qatomic_add(&xt_image_stats.make_ns, get_clock() - t0);
    return ok ? size : 0;
}

/* tcg_cache_dir_extra: one image at a time, so that rounds go between. */
uint64_t xt_images_make(bool (*stop)(void))
{
    uint32_t n = taken;
    struct Ask a;

    if (n == qatomic_load_acquire(&asked)) {
        return 0;
    }
    a = asks[n % MAKER_ASKS];
    qatomic_store_release(&taken, n + 1);
    if (n + 1 != qatomic_read(&asked)) {
        tcg_cache_dir_extra_ask();
    }
    return image_make(&a, stop);
}
