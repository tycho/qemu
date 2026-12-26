/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Making the files of images' units (x-direct-image): imgmaker.c. */

#ifndef WINDOWS_USER_IMGMAKER_H
#define WINDOWS_USER_IMGMAKER_H

#include "exec/vaddr.h"
#include "tcg/tcg-cache.h"

#define XT_IMAGE_FILE       "g-units"   /* in the image's store's directory */
#define XT_IMAGE_DAMAGED    UINT32_MAX
/*
 * A file for IMG with the units of HFLAGS asked for: a new one, if there will
 * be more than HAD in it, or whatever there is, if that is of no use
 * (XT_IMAGE_DAMAGED).  Under the mmap lock.
 */
bool xt_image_ask(const TCGCacheImage *img, uint32_t hflags, uint32_t had);
/* tcg_cache_dir_extra */
uint64_t xt_images_make(bool (*stop)(void));
/* Whether PAGE, of an image, is as it was read from it. */
bool xt_page_shared(vaddr page);
typedef struct XtImageStats {
    uint32_t makes, made, made_units, left;
    uint64_t make_ns;
} XtImageStats;
extern XtImageStats xt_image_stats;     /* read and written atomically */
/* XTCG_DIRECT_TEST_IMG, the sum of: */
#define XT_IMAGE_TEST_SHIFT 1   /* files are made for another base */
#define XT_IMAGE_TEST_SOON  2   /* and as soon as there is one unit for them */
#define XT_IMAGE_TEST_PAGES 4   /* some pages are taken to have changed */
#define XT_IMAGE_TEST_CHUNKS 8  /* no file comes at once, but by its chunks */
extern int xt_image_test;

#endif
