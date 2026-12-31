/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The translation cache's files, between their store (tcg-cache-store.h),
 * one an image, and the translators (tcg-cache.h): the images lookups have
 * met, each with a snapshot they read; the writer thread, which publishes
 * the sink's buffers image by image and keeps the snapshots fresh; the
 * exit's publication, and fork.  Included in tcg.c after
 * tcg-cache-file.c.inc.
 */

/*
 * An image met: added once, by whichever thread met it first, and never
 * removed.  Lookups read @snap under RCU.  The rest is the writer's, or the
 * exit's in its place, once the thread that met it is done (@opening).
 */
typedef struct ImgSnap {
    struct rcu_head rcu;
    struct Img *img;
    uint64_t gen;               /* which one, for the prefault's walk */
    TCGStoreSnap s;
} ImgSnap;

typedef struct Img {
    uint64_t id;
    ImgSnap *snap;
    bool opening;               /* its first snapshot is being made */
    bool late;                  /* a lookup has waited for that in vain */
    bool missed;                /* a lookup found nothing: refresh it */
    bool noted;                 /* which file it is from (dir_from) */
    bool retiring;              /* an old snapshot waits for its readers */
    void *dir;                  /* the store's, NULL until it is opened */
    int64_t refreshed;
    ImgSnap room[2];            /* one read, the other retired or free */
} Img;

#define IMGS_LOG            11
#define IMGS                (1 << IMGS_LOG)
#define IMGS_PROBES         64
static Img *imgs[IMGS];

/*
 * XTCG_CACHE_BUDGET_MB, XTCG_CACHE_FREE_MB, XTCG_CACHE_LOOK_S and
 * XTCG_CACHE_LEFT_S (for both kinds of leftover): the upkeep's limits.
 * Testing: XTCG_CACHE_HOLD_MS, each of the writer's locks held;
 * XTCG_CACHE_PAUSE_<where>_MS, a pause at a point of the work (CLAIM:
 * the exit's, once it has taken the shutdown);
 * XTCG_CACHE_REFRESH_ALWAYS, a refresh every second regardless;
 * XTCG_CACHE_EXIT_NOLOCK, the exit's publication without dir_wwork;
 * XTCG_CACHE_TEST_LOSE, a quiesce that finds an exit publishing.
 * Read at start, so that the writer never reads the environment.
 */
static unsigned dir_hold_ms, dir_pause_publish_ms, dir_pause_snap_ms;
static unsigned dir_pause_exit_ms, dir_pause_claim_ms, dir_pause_retire_ms;
static bool dir_refresh_always, dir_exit_nolock, dir_test_lose;

static TCGStoreOps dir_ops;         /* the host's, with a guarded copy */
bool tcg_cache_have_files;
static void *dir_top;               /* the fingerprint's directory */
static bool dir_started;            /* the back end's start is done */
static bool dir_child;              /* a fork's child: read only */
/*
 * With tcg_cache_dir_start_apart, the writer alone opens, reads and writes
 * files, in a descriptor table of its own: @dir_setup gives it the
 * directories, at first those there are, then for the first publication
 * any missing, made.  @dir_open_wanted asks it to open the images met, and
 * @dir_asked (a count, up to which @dir_answered has come) to publish what
 * the sink holds.  Who waits for it does so on dir_ocond.  All under
 * dir_wlock but @dir_answered and an image's @opening (dir_olock).
 */
static TCGCacheDirSetup *dir_setup;
static bool dir_open_wanted, dir_asked_last;
static unsigned dir_asked, dir_answered;
static bool dir_dead;               /* there will be no files */
/* The writer's setup: over before the guest starts, or given up. */
enum { DIR_SETUP_BEGUN, DIR_SETUP_DONE, DIR_SETUP_LATE };
static int dir_setup_state;
static QemuMutex dir_olock;
static QemuCond dir_ocond;
static bool dir_missed;             /* some image's @missed is set */
/*
 * Who ends the back end: one terminating thread takes it, by
 * compare-and-exchange from DIR_RUNNING, to quiesce it (DIR_QUIESCED) or
 * to publish at exit (DIR_EXITING).  Once it is taken the writer starts no
 * refresh; one already started is waited for by the quiesce.  The OS runs
 * these calls where a terminating thread can't be suspended inside them,
 * so none is left holding a lock.
 */
enum { DIR_RUNNING, DIR_QUIESCED, DIR_EXITING };
static int dir_shutdown;
static int dir_shutdown_tid;        /* DIR_QUIESCED's thread, holding wwork */
static bool dir_quiescing;          /* a quiesce has begun */
static bool dir_quiet;              /* and is complete */
static QemuThread dir_writer;
static QemuMutex dir_wlock;
static QemuCond dir_wcond;
static bool dir_writer_on;
static bool dir_abandoned;          /* an end where no publication begins */
/*
 * The writer at a process's end (tcg_cache_dir_writer_settled): blocked
 * on dir_wwork, which a quiesce holds for good, from just after its last
 * release of dir_wlock until it has dir_wwork; or parked for good once its
 * loop is over, holding nothing, rather than return into the thread's
 * teardown.  Its thread id once it runs.
 */
enum {
    DIR_WRITER_NONE,
    DIR_WRITER_STARTING,
    DIR_WRITER_ACTIVE,
    DIR_WRITER_BLOCKED,
    DIR_WRITER_PARKED,
};
static int dir_writer_state;
static int dir_writer_id;

/*
 * The writer's work (publishing, building and publishing snapshots) is
 * done holding dir_wwork, which fork and the exit's publication take: a
 * fork never happens in the middle of it, with files open, a snapshot
 * half open or a call_rcu half queued, and the exit never publishes
 * beside it.
 */
static QemuMutex dir_wwork;

#define DIR_AGE_NS          (2 * NANOSECONDS_PER_SECOND)
#define DIR_REFRESH_NS      NANOSECONDS_PER_SECOND
#define DIR_TIDY_NS         (3 * NANOSECONDS_PER_SECOND)
#define DIR_TIDY_RUN        (15 * SCALE_MS)     /* a round */
#define DIR_TIDY_END        (60 * SCALE_MS)     /* at a quiesce */
/* The extra work's, at most, once the process ends. */
#define DIR_EXTRA_NS        (100 * SCALE_MS)
/* The same at a direct exit, and how much longer that waits for its end. */
#define DIR_EXTRA_EXIT_NS   (60 * SCALE_MS)
#define DIR_EXTRA_REST_NS   (30 * SCALE_MS)
/* An image whose lock another process holds is tried again. */
#define DIR_BUSY_TRIES      4
#define DIR_BUSY_US         3000
#define DIR_BUSY_MAX        256
/* x-cache-lz4: the earlier places the coder looks at, see lz4_match. */
#define DIR_LZ4_DEPTH       8
/* What a process's end codes, in some ms; more is written as it is. */
#define DIR_LZ4_EXIT_MAX    (1024 * 1024)
/* The longest wait for the writer: an image's opening, a publication. */
#define DIR_OPEN_MS         50
#define DIR_ASK_MS          250
/* And for the setup and, by a fork, for the end of the writer's round. */
#define DIR_SETUP_MS        250
#define DIR_FORK_MS         250

/*
 * On Windows not alertable, as g_usleep is: this may be the guest's thread,
 * ending the process, and its queued calls would run here.
 */
static void dir_busy_sleep(void)
{
#ifdef _WIN32
    Sleep(DIR_BUSY_US / 1000);
#else
    g_usleep(DIR_BUSY_US);
#endif
}

static TCGStoreWriter *dir_store_writer;
static TCGUpkeep dir_upkeep;        /* the writer's, or the exit's */
static TCGTidy *dir_tidy;           /* x-cache-tidy: its work, likewise */
#define DIR_USED_NS         (3600 * NANOSECONDS_PER_SECOND)
static bool dir_first = true;       /* the writer's first round */
static bool dir_look_cut;           /* the upkeep's look is to be finished */
static int dir_wanted;              /* a fork waits for dir_wwork */
static uint8_t *dir_last;           /* the exit's buffers, put together */

/* Images. */

static uint32_t img_home(uint64_t id)
{
    return id * 0x9e3779b97f4a7c15ull >> (64 - IMGS_LOG);
}

static Img *img_find(uint64_t id)
{
    for (uint32_t i = 0, at = img_home(id); i < IMGS_PROBES; i++) {
        Img *m = qatomic_load_acquire(&imgs[(at + i) % IMGS]);

        if (!m || m->id == id) {
            return m;
        }
    }
    return NULL;
}

/*
 * @id's image, added if it is new, then with @opening; NULL if there is no
 * room.
 */
static Img *img_get(uint64_t id, bool opening, bool *new)
{
    Img *m = img_find(id), *fresh = NULL;

    *new = false;
    if (m) {
        return m;
    }
    for (uint32_t i = 0, at = img_home(id); i < IMGS_PROBES; i++) {
        Img **slot = &imgs[(at + i) % IMGS];

        m = qatomic_load_acquire(slot);
        if (!m) {
            if (!fresh) {
                fresh = g_new0(Img, 1);
                fresh->id = id;
                fresh->opening = opening;
            }
            m = qatomic_cmpxchg(slot, NULL, fresh);
            if (!m) {
                *new = true;
                return fresh;
            }
        }
        if (m->id == id) {
            g_free(fresh);
            return m;
        }
    }
    g_free(fresh);
    tcg_cache_stats.img_full++;
    return NULL;
}

/* @m's store, its directory opened (@create: or made) if it isn't yet. */
static bool img_store(Img *m, bool create, TCGStoreDir *d)
{
    char name[17];

    void *dir = qatomic_load_acquire(&m->dir);

    if (!dir) {
        void *had;

        if (!dir_top) {
            return false;
        }
        snprintf(name, sizeof(name), "%016" PRIx64, m->id);
        dir = dir_ops.dir_open(dir_top, name, create);
        if (!dir) {
            return false;
        }
        /* Two may open it at once: a publication, and the first lookup. */
        had = qatomic_cmpxchg(&m->dir, NULL, dir);
        if (had) {
            dir_ops.dir_close(dir);
            dir = had;
        }
    }
    *d = (TCGStoreDir) { .ops = &dir_ops, .dir = dir, .id = m->id };
    memcpy(d->fp, tcg_cache_fingerprint, sizeof(d->fp));
    return true;
}

/*
 * @m's directory forgotten if another process has removed it, to be opened
 * or made anew.  The writer's, but not while the thread that met @m may
 * be using it.
 */
static bool img_lost(Img *m)
{
    if (!m->dir || qatomic_load_acquire(&m->opening)
        || !dir_ops.dir_gone(m->dir)) {
        return false;
    }
    dir_ops.dir_close(m->dir);
    qatomic_set(&m->dir, NULL);
    m->noted = false;
    return true;
}

/* For the writer (dir_setup): @opening over, whoever waits for it woken. */
static void img_opened(Img *m)
{
    qemu_mutex_lock(&dir_olock);
    qatomic_store_release(&m->opening, false);
    qemu_cond_broadcast(&dir_ocond);
    qemu_mutex_unlock(&dir_olock);
}

/* Wait on dir_ocond until @done of @opaque, not longer than @ms. */
static bool dir_wait(bool (*done)(void *opaque), void *opaque, int ms)
{
    int64_t end = get_clock() + ms * SCALE_MS;
    bool ok;

    qemu_mutex_lock(&dir_olock);
    while (!(ok = done(opaque) || qatomic_read(&dir_dead))) {
        int64_t left = end - get_clock();

        if (left <= 0) {
            break;
        }
        qemu_cond_timedwait(&dir_ocond, &dir_olock,
                            DIV_ROUND_UP(left, SCALE_MS));
    }
    qemu_mutex_unlock(&dir_olock);
    return ok;
}

static bool img_is_open(void *opaque)
{
    Img *m = opaque;

    return !qatomic_load_acquire(&m->opening);
}

/* The writer asked to open the images met. */
static void dir_ask_open(void)
{
    qemu_mutex_lock(&dir_wlock);
    dir_open_wanted = true;
    qemu_cond_signal(&dir_wcond);
    qemu_mutex_unlock(&dir_wlock);
}

/* Snapshots. */

static void img_snap_free(ImgSnap *p)
{
    if (dir_pause_retire_ms) {
        g_usleep(dir_pause_retire_ms * 1000);
    }
    tcg_store_snap_close(&p->s);
    qatomic_store_release(&p->img->retiring, false);
}

/*
 * A snapshot of @m's store as it is now in place of the one it has, which
 * goes once nothing reads it.  Not while an earlier one waits to go.
 */
static void img_refresh(Img *m)
{
    ImgSnap *was = m->snap;
    ImgSnap *p = &m->room[was == &m->room[0]];
    static uint64_t gen;
    TCGStoreDir d;

    if (qatomic_load_acquire(&m->retiring)) {
        tcg_cache_stats.snap_skipped++;
        return;
    }
    if (!img_store(m, false, &d)) {
        return;
    }
    if (dir_pause_snap_ms) {
        g_usleep(dir_pause_snap_ms * 1000);
    }
    if (!tcg_store_snap_open(&p->s, &d) || (p->s.partial && was)
        || (was && tcg_store_snap_same(&p->s, &was->s))) {
        tcg_store_snap_close(&p->s);
        return;
    }
    p->img = m;
    p->gen = qatomic_inc_fetch(&gen);
    tcg_cache_stats.snaps++;
    tcg_cache_stats.snap_files += p->s.n;
    if (was) {
        qatomic_set(&m->retiring, true);
    }
    qatomic_rcu_set(&m->snap, p);
    if (was) {
        call_rcu(was, img_snap_free, rcu);
    }
}

/*
 * The image of a lookup.  The thread that meets it opens its store, so
 * that its first lookup can hit; others that come meanwhile find nothing.
 */
static Img *img_met(uint64_t id)
{
    bool new;
    Img *m = img_get(id, true, &new);

    if (dir_setup) {
        if (new && !dir_child) {
            dir_ask_open();
        }
        if (m && !img_is_open(m) && !m->late && !dir_child) {
            int64_t t0 = get_clock();

            m->late = !dir_wait(img_is_open, m, DIR_OPEN_MS);
            tcg_cache_stats.open_waits++;
            tcg_cache_stats.open_wait_ns += get_clock() - t0;
        }
        return m;
    }
    if (new && dir_top) {
        int64_t t0 = get_clock();

        img_refresh(m);
        if (m->dir && !tcg_cache_no_write) {
            tcg_upkeep_used(&dir_upkeep, m->dir);
        }
        tcg_cache_stats.opens++;
        tcg_cache_stats.open_ns += get_clock() - t0;
        m->refreshed = t0;
    }
    if (new) {
        qatomic_store_release(&m->opening, false);
    }
    return m;
}

void tcg_cache_files_meet(uint64_t id)
{
    bool new;

    if (dir_setup && !dir_child && !qatomic_read(&dir_dead)
        && img_get(id, true, &new) && new) {
        dir_ask_open();
    }
}

/*
 * An envelope's artifact against its key and validated, the envelope's
 * checksum already checked: a TB's as a hit (@hit) or in full, another
 * kind's by its owner.
 */
static int env_art_check(const TCGStoreEnv *env, bool hit)
{
    const TCGCacheArt *h = (const void *)(env + 1);
    size_t alen = env->len - sizeof(*env);

    if (env->kind != TCG_CACHE_KIND_TB) {
        if (env->kind >= TCG_CACHE_KINDS ||
            !tcg_cache_kind_validate[env->kind]) {
            return TCG_CACHE_V_HEADER;
        }
        return tcg_cache_kind_validate[env->kind](env);
    }
    if (alen < sizeof(TCGCacheArt) || h->tb_flags != env->flags
        || h->cflags != env->cflags || h->cs_base != env->cs_base) {
        return TCG_CACHE_V_KEY;
    }
    return hit ? tcg_cache_validate_hit(h, alen) : tcg_cache_validate(h, alen);
}

/* An entry was installed, or handed to the sink. */
static void dir_tidy_use(const TCGStoreEnv *key)
{
    if (key->id == qatomic_read(&tcg_cache_tidy_id) && dir_tidy && key->id) {
        tcg_tidy_use(dir_tidy, tcg_store_key_hash(key));
    }
}

/* A candidate, validated, then the translator's to use. */
typedef struct ImgUse {
    bool (*use)(const TCGStoreEnv *env, void *opaque);
    void *opaque;
    uint64_t *rejects;
    TCGStoreEnv *buf;       /* the candidates', unpacked in it */
} ImgUse;

static bool img_use(const TCGStoreEnv *env, void *opaque)
{
    ImgUse *u = opaque;
    int v;

    if (env->method == TCG_STORE_PACKED
        && (env->kind != TCG_CACHE_KIND_TB || !tcg_cache_unpack(u->buf))) {
        v = TCG_CACHE_V_HEADER;
    } else {
        v = env_art_check(env, true);
    }
    if (v) {
        if (u->rejects) {
            u->rejects[v]++;
        }
        return false;
    }
    if (!u->use(env, u->opaque)) {
        return false;
    }
    dir_tidy_use(env);
    return true;
}

bool tcg_cache_files_select(uint32_t kind, uint64_t id, uint64_t rva,
                            uint32_t flags, uint64_t cs_base, uint32_t cflags,
                            void *buf, size_t bufsz,
                            bool (*use)(const TCGStoreEnv *env, void *opaque),
                            void *opaque, uint64_t *rejects)
{
    static const uint8_t why[TCG_STORE_R_MAX] = {
        [TCG_STORE_R_LIMIT] = TCG_CACHE_V_LIMIT,
        [TCG_STORE_R_FAULT] = TCG_CACHE_V_FAULT,
        [TCG_STORE_R_HEADER] = TCG_CACHE_V_HEADER,
        [TCG_STORE_R_KEY] = TCG_CACHE_V_KEY,
        [TCG_STORE_R_CHECK] = TCG_CACHE_V_CHECK,
    };
    TCGStoreEnv key = {
        .kind = kind, .id = id, .rva = rva, .cs_base = cs_base,
        .flags = flags, .cflags = cflags,
    };
    uint64_t r[TCG_STORE_R_MAX] = { 0 };
    ImgUse u = { use, opaque, rejects, buf };
    Img *m = img_met(id);
    bool any = false;
    ImgSnap *p;

    if (!m) {
        return false;
    }
    RCU_READ_LOCK_GUARD();
    p = qatomic_rcu_read(&m->snap);
    if (p) {
        any = p->s.n;
        tcg_store_select(&p->s, &key, buf, bufsz, img_use, &u, r);
        for (int i = 1; rejects && i < TCG_STORE_R_MAX; i++) {
            rejects[why[i]] += r[i];
        }
    }
    return any;
}

void tcg_cache_files_missed(uint64_t id)
{
    Img *m = img_find(id);

    if (m && !qatomic_read(&m->missed)) {
        qatomic_set(&m->missed, true);
        /* After it: dir_refresh reads them the other way round. */
        qatomic_store_release(&dir_missed, true);
    }
}

int tcg_cache_files_touch(uint64_t id, uint64_t *gen, uint64_t page)
{
    Img *m = img_find(id);
    ImgSnap *p;

    if (!m) {
        return 0;
    }
    RCU_READ_LOCK_GUARD();
    p = qatomic_rcu_read(&m->snap);
    if (!p || (*gen && *gen != p->gen)) {
        return *gen ? -1 : 0;
    }
    *gen = p->gen;
    return tcg_store_touch(&p->s, page);
}

bool tcg_cache_files_dir(uint64_t id, TCGStoreDir *d)
{
    char name[17];

    if (!qatomic_read(&tcg_cache_have_files) || dir_setup || !dir_top) {
        return false;
    }
    snprintf(name, sizeof(name), "%016" PRIx64, id);
    *d = (TCGStoreDir) { .ops = &dir_ops, .id = id,
                         .dir = dir_ops.dir_open(dir_top, name, false) };
    if (!d->dir) {
        return false;
    }
    memcpy(d->fp, tcg_cache_fingerprint, sizeof(d->fp));
    if (!tcg_cache_no_write) {
        tcg_upkeep_used(&dir_upkeep, d->dir);
    }
    return true;
}

static void dir_writer_wake(void)
{
    qemu_cond_signal(&dir_wcond);
}

uint64_t (*tcg_cache_dir_extra)(bool (*stop)(void));
static bool dir_extra_wanted;

void tcg_cache_dir_extra_ask(void)
{
    qatomic_store_release(&dir_extra_wanted, true);
    dir_writer_wake();
}

/*
 * The sink: captured artifacts in a queue of buffers the back end's writer
 * makes envelopes of (sink_seal) and publishes.  A buffer is free, filling
 * (the producer's, at most one), queued (full, or handed over), or being
 * written.  All of it under sink_lock, held to copy.  With no free buffer,
 * captures are dropped and counted.
 *
 * The buffers' size follows the rate of capture, so that a burst (a
 * program's start) is published as a few large batches, not many small
 * ones, while a quiet process keeps small buffers: the size wanted
 * is sink_max once a buffer fills, and halves, down to sink_min, when
 * the age publishes one less than a quarter full.  Only the
 * writer resizes them (sink_resize), while free.
 */
#define TCG_CACHE_BUF_MIN   (256 * 1024)
#define TCG_CACHE_BUF_MAX   (8 * 1024 * 1024)
#define TCG_CACHE_BUFS      4

enum { BUF_FREE, BUF_FILLING, BUF_QUEUED, BUF_WRITING };

typedef struct SinkBuf {
    uint8_t *data;
    size_t cap;
    size_t len;
    int64_t first_ns;
    int state;
} SinkBuf;

static unsigned sink_pause_ms;
static QemuMutex sink_lock;
static SinkBuf sink[TCG_CACHE_BUFS];
static int sink_cur = -1;
static size_t sink_min = TCG_CACHE_BUF_MIN, sink_max = TCG_CACHE_BUF_MAX;
static size_t sink_want;

/* Room for one artifact, as it is and packed, and to unpack it. */
typedef struct SinkScratch {
    uint8_t art[TCG_CACHE_ART_MAX];
    uint8_t packed[TCG_CACHE_ART_MAX];
    TCGStoreEnv env;
    uint8_t room[TCG_CACHE_ART_MAX];
} SinkScratch;

/* The writer's, and the exit's, which may run while the writer does. */
static SinkScratch *sink_scratch[2];

static void sink_init(void)
{
    qemu_mutex_init(&sink_lock);
    for (int i = 0; i < ARRAY_SIZE(sink_scratch); i++) {
        sink_scratch[i] = g_new(SinkScratch, 1);
    }
    sink_want = sink_min;
    for (int i = 0; i < TCG_CACHE_BUFS; i++) {
        sink[i] = (SinkBuf){ .data = g_malloc(sink_min), .cap = sink_min };
    }
    sink_cur = -1;
    qatomic_set(&tcg_cache_sink_on, true);
}

static int sink_free_buf(void)
{
    for (int i = 0; i < TCG_CACHE_BUFS; i++) {
        if (sink[i].state == BUF_FREE) {
            return i;
        }
    }
    return -1;
}

/*
 * An artifact waits in the sink as it is, after a header with its key and
 * length alone, so that the thread that translated it only copies it.
 * sink_seal makes envelopes of a buffer's.
 */
#define SINK_RAW_MAGIC  0x56455452

static size_t sink_raw(void *out, const TCGStoreEnv *key, const void *art,
                       size_t len)
{
    TCGStoreEnv *e = out;

    *e = *key;
    e->magic = SINK_RAW_MAGIC;
    e->len = sizeof(*e) + len;
    memcpy(e + 1, art, len);
    return TCG_STORE_ENV_ROOM(len);
}

/*
 * An envelope of @x->art at @out: a TB's in its compact form, if it has one
 * that gives it back.  0 if the artifact isn't valid.
 */
static size_t sink_envelope(SinkScratch *x, void *out, const TCGStoreEnv *key,
                            size_t len)
{
    if (key->kind == TCG_CACHE_KIND_TB) {
        size_t n;

        if (tcg_cache_validate(x->art, len)) {
            qatomic_inc(&tcg_cache_stats.sink_invalid);
            return 0;
        }
        n = tcg_cache_pack(x->packed, key, x->art, len);
        if (n) {
            x->env = *key;
            x->env.method = TCG_STORE_PACKED;
            x->env.len = sizeof(*key) + n;
            x->env.full = len;
            memcpy(tcg_store_stored(&x->env), x->packed, n);
            if (tcg_cache_unpack(&x->env)
                && !memcmp(&x->env + 1, x->art, len)) {
                memcpy((TCGStoreEnv *)out + 1, x->packed, n);
                return tcg_store_envelope_packed(out, key, n, x->art, len);
            }
        }
        qatomic_inc(&tcg_cache_stats.sink_raw);
    }
    return tcg_store_envelope(out, key, x->art, len);
}

/*
 * Make envelopes of what @buf holds, in place: none is longer than what it
 * is made from.  Returns their size; what follows them there is no envelope,
 * so that a buffer sealed before is known to end there.
 */
static size_t sink_seal(void *buf, size_t len, bool exit)
{
    SinkScratch *x = sink_scratch[exit];
    size_t in = 0, out = 0;
    int64_t t0 = get_clock();

    while (len - in >= sizeof(TCGStoreEnv)) {
        TCGStoreEnv key = *(TCGStoreEnv *)(buf + in);
        size_t n = key.len - sizeof(key);

        if (key.magic != SINK_RAW_MAGIC) {
            break;
        }
        memcpy(x->art, buf + in + sizeof(key), n);
        in += TCG_STORE_ENV_ROOM(n);
        out += sink_envelope(x, buf + out, &key, n);
    }
    if (in) {
        memset(buf + out, 0, MIN(sizeof(TCGStoreEnv), len - out));
        tcg_cache_stats.seal_ns += get_clock() - t0;
        return out;
    }
    while (len - out >= sizeof(TCGStoreEnv)
           && ((TCGStoreEnv *)(buf + out))->magic == TCG_STORE_ENV_MAGIC) {
        out += ROUND_UP(((TCGStoreEnv *)(buf + out))->len, 8);
    }
    return out;
}

void tcg_cache_sink_put(const TCGStoreEnv *key, const void *art, size_t len,
                        int64_t now)
{
    size_t need = ROUND_UP(sizeof(TCGStoreEnv) + len, 8);
    bool queued = false;

    if (tcg_cache_no_write) {
        return;
    }
    /* An image there was no room for has no store. */
    if (!qatomic_read(&tcg_cache_sink_on) || need > sink_min
        || !img_find(key->id)) {
        tcg_cache_stats.sink_dropped++;
        return;
    }
    if (sink_pause_ms) {
        g_usleep(sink_pause_ms * 1000);
    }
    qemu_mutex_lock(&sink_lock);
    /* Closed meanwhile (an exit): nothing more is taken. */
    if (!qatomic_read(&tcg_cache_sink_on)) {
        qemu_mutex_unlock(&sink_lock);
        tcg_cache_stats.sink_dropped++;
        return;
    }
    if (sink_cur >= 0 && sink[sink_cur].len + need > sink[sink_cur].cap) {
        sink[sink_cur].state = BUF_QUEUED;
        sink_cur = -1;
        queued = true;
    }
    if (sink_cur < 0) {
        sink_cur = sink_free_buf();
        if (sink_cur >= 0) {
            sink[sink_cur].state = BUF_FILLING;
            sink[sink_cur].len = 0;
            sink[sink_cur].first_ns = now;
        }
    }
    if (sink_cur < 0) {
        qemu_mutex_unlock(&sink_lock);
        tcg_cache_stats.sink_dropped++;
        if (queued) {
            dir_writer_wake();
        }
        return;
    }
    sink[sink_cur].len += sink_raw(sink[sink_cur].data + sink[sink_cur].len,
                                   key, art, len);
    tcg_cache_stats.sink_put++;
    qemu_mutex_unlock(&sink_lock);
    dir_tidy_use(key);
    if (queued) {
        dir_writer_wake();
    }
}

/* Whether the sink holds anything not taken yet. */
static bool sink_any(void)
{
    bool any = false;

    qemu_mutex_lock(&sink_lock);
    for (int i = 0; i < TCG_CACHE_BUFS; i++) {
        any |= sink[i].len;
    }
    qemu_mutex_unlock(&sink_lock);
    return any;
}

/*
 * For the writer: a queued buffer, or the filling one if it is older
 * than @age_ns or @force; NULL if none.  It is the caller's until
 * sink_give.
 */
static void *sink_take(int64_t now, int64_t age_ns, bool force, size_t *lenp)
{
    void *d = NULL;

    qemu_mutex_lock(&sink_lock);
    for (int i = 0; i < TCG_CACHE_BUFS && !d; i++) {
        if (sink[i].state == BUF_QUEUED) {
            sink[i].state = BUF_WRITING;
            d = sink[i].data;
            *lenp = sink[i].len;
            sink_want = sink_max;
        }
    }
    if (!d && sink_cur >= 0 && sink[sink_cur].len
        && (force || now - sink[sink_cur].first_ns >= age_ns)) {
        SinkBuf *b = &sink[sink_cur];

        b->state = BUF_WRITING;
        d = b->data;
        *lenp = b->len;
        sink_cur = -1;
        if (!force && b->len < b->cap / 4) {
            sink_want = MAX(MIN(sink_want, b->cap / 2), sink_min);
        }
    }
    qemu_mutex_unlock(&sink_lock);
    return d;
}

/* Testing: hold the sink's lock for @ms. */
static void sink_hold(unsigned ms)
{
    qemu_mutex_lock(&sink_lock);
    g_usleep(ms * 1000);
    qemu_mutex_unlock(&sink_lock);
}

/* @data given back, @done with or to be published yet. */
static void sink_give(void *data, bool done)
{
    qemu_mutex_lock(&sink_lock);
    for (int i = 0; i < TCG_CACHE_BUFS; i++) {
        if (sink[i].data == data) {
            sink[i].state = done ? BUF_FREE : BUF_QUEUED;
            sink[i].len = done ? 0 : sink[i].len;
        }
    }
    qemu_mutex_unlock(&sink_lock);
}

/*
 * The writer's: reallocate the free buffers that are not of the size
 * wanted, outside the sink's lock (a buffer being resized is held as if
 * written).  One that can't be allocated stays as it is.
 */
static void sink_resize(void)
{
    for (int i = 0; i < TCG_CACHE_BUFS; i++) {
        size_t want;
        void *old = NULL, *fresh;

        qemu_mutex_lock(&sink_lock);
        want = sink_want;
        if (sink[i].state != BUF_FREE || sink[i].cap == want) {
            qemu_mutex_unlock(&sink_lock);
            continue;
        }
        sink[i].state = BUF_WRITING;
        qemu_mutex_unlock(&sink_lock);
        fresh = g_try_malloc(want);
        qemu_mutex_lock(&sink_lock);
        if (fresh) {
            old = sink[i].data;
            sink[i].data = fresh;
            sink[i].cap = want;
        }
        sink[i].state = BUF_FREE;
        qemu_mutex_unlock(&sink_lock);
        g_free(old);
    }
}

/*
 * A clean exit: stop taking captures and claim every buffer with data,
 * at most TCG_CACHE_BUFS, without waiting for the lock (if it is busy,
 * nothing).  The claimed buffers are the caller's, never given back.
 */
static int sink_close(void **data, size_t *lens)
{
    int n = 0;

    if (!qatomic_read(&tcg_cache_sink_on) || qemu_mutex_trylock(&sink_lock)) {
        return 0;
    }
    qatomic_set(&tcg_cache_sink_on, false);
    for (int i = 0; i < TCG_CACHE_BUFS; i++) {
        if ((sink[i].state == BUF_QUEUED || sink[i].state == BUF_FILLING)
            && sink[i].len) {
            sink[i].state = BUF_WRITING;
            data[n] = sink[i].data;
            lens[n++] = sink[i].len;
        }
    }
    sink_cur = -1;
    qemu_mutex_unlock(&sink_lock);
    return n;
}

/* fork: the lock held across it; a child drops every buffer, and stops. */
static void sink_fork_start(void)
{
    if (sink[0].data) {
        qemu_mutex_lock(&sink_lock);
    }
}

static void sink_fork_end(bool child)
{
    if (!sink[0].data) {
        return;
    }
    if (child) {
        qemu_mutex_init(&sink_lock);
        for (int i = 0; i < TCG_CACHE_BUFS; i++) {
            sink[i].state = BUF_FREE;
            sink[i].len = 0;
        }
        sink_cur = -1;
        qatomic_set(&tcg_cache_sink_on, false);
    } else {
        qemu_mutex_unlock(&sink_lock);
    }
}

/* Publication. */

/* Asked by the upkeep between its steps: the rest is for another process. */
static bool dir_upkeep_stop(void)
{
    return qatomic_read(&dir_shutdown) || qatomic_read(&dir_wanted)
           || qatomic_read(&dir_abandoned) || qatomic_read(&dir_open_wanted)
           || qatomic_read(&dir_asked) != qatomic_read(&dir_answered);
}

/*
 * @bytes published: added to what the cache takes, too much removed.  What
 * is cut short by more pressing work is taken up again when there is none:
 * a program that has nothing to write would not come here again.
 */
static void dir_account(uint64_t bytes, bool exit)
{
    uint64_t looks = dir_upkeep.looks, ns = dir_upkeep.look_ns;

    dir_look_cut = tcg_upkeep_wrote(&dir_upkeep, bytes) && !exit
                   && !tcg_upkeep_look(&dir_upkeep);
    if (tcg_cache_debug && dir_upkeep.looks > looks) {
        fprintf(stderr, "xtcg-cache upkeep: looked in %.1f ms; removed %"
                PRIu64 ", their file gone %" PRIu64 ", of other versions %"
                PRIu64 "\n", (dir_upkeep.look_ns - ns) / 1e6,
                dir_upkeep.removed, dir_upkeep.gone, dir_upkeep.stale);
    }
}

/*
 * About once an hour: the images in use, and the directory they are in,
 * marked as such, for a process that runs for days.
 */
static void dir_used(void)
{
    static int64_t last;
    int64_t now = get_clock();

    if (last && now - last < DIR_USED_NS) {
        return;
    }
    last = now;
    tcg_upkeep_used(&dir_upkeep, dir_top);
    for (int i = 0; i < IMGS && !dir_upkeep_stop(); i++) {
        Img *m = qatomic_load_acquire(&imgs[i]);

        if (m && qatomic_load_acquire(&m->dir)) {
            tcg_upkeep_used(&dir_upkeep, m->dir);
        }
    }
}

/* The upkeep's limits, if given (read at start). */
static uint64_t dir_budget = UINT64_MAX, dir_free_min = UINT64_MAX;
static int dir_look_s = -1, dir_left_s = -1;

/* What tcg_cache_dir_leftover was given. */
static char dir_version[64];
static bool (*dir_from)(uint64_t id, TCGUpkeepFile *f);
static int (*dir_file)(const TCGUpkeepFile *f);

void tcg_cache_dir_leftover(const char *version,
                            bool (*from)(uint64_t id, TCGUpkeepFile *f),
                            int (*file)(const TCGUpkeepFile *f))
{
    pstrcpy(dir_version, sizeof(dir_version), version);
    dir_from = from;
    dir_file = file;
}

/*
 * The upkeep's, in the writer.  It may take seconds, where a disk has to
 * start: dir_wwork is given up meanwhile, so that the process's end needn't
 * wait for it.  As in the writer's loop, one that has quiesced keeps it.
 */
static TCGUpkeepFound dir_file_found(const TCGUpkeepFile *f)
{
    TCGUpkeepFound found;

    if (dir_upkeep_stop()) {
        return TCG_FILE_UNKNOWN;
    }
    qatomic_store_release(&dir_writer_state, DIR_WRITER_BLOCKED);
    qemu_mutex_unlock(&dir_wwork);
    found = dir_file(f);
    qemu_mutex_lock(&dir_wwork);
    qatomic_set(&dir_writer_state, DIR_WRITER_ACTIVE);
    return found;
}

/*
 * Which files the images met are from, noted in their stores, once each,
 * for @ns: in rounds that had nothing else to do.
 */
static void dir_from_step(int64_t ns)
{
    static int64_t took;
    int64_t t0 = get_clock(), t1;
    int noted = 0;

    if (!dir_tidy || !dir_from || !tcg_upkeep_room(&dir_upkeep)) {
        return;
    }
    for (int i = 0; i < IMGS && !dir_upkeep_stop(); i++) {
        Img *m = qatomic_load_acquire(&imgs[i]);
        TCGUpkeepFile f;
        TCGStoreDir d;

        if (!m || m->noted || qatomic_load_acquire(&m->opening)
            || !qatomic_load_acquire(&m->dir) || !img_store(m, false, &d)) {
            continue;
        }
        t1 = get_clock();
        if (t1 - t0 >= ns) {
            break;
        }
        m->noted = !dir_from(m->id, &f)
                   || tcg_upkeep_from(&dir_upkeep, d.dir, &f);
        noted += m->noted;
        took += get_clock() - t1;
    }
    if (noted && tcg_cache_debug) {
        fprintf(stderr, "xtcg-cache from: %d images, %.1f ms in all\n", noted,
                took / 1e6);
    }
}

static void dir_upkeep_start(void *root)
{
    tcg_upkeep_init(&dir_upkeep, &dir_ops, root);
    dir_upkeep.stop = dir_upkeep_stop;
    if (dir_budget != UINT64_MAX) {
        dir_upkeep.min = dir_upkeep.max = dir_budget;
    }
    if (dir_free_min != UINT64_MAX) {
        dir_upkeep.free_min = dir_free_min;
    }
    if (dir_look_s >= 0) {
        dir_upkeep.again = dir_look_s;
    }
    if (dir_left_s >= 0) {
        dir_upkeep.gone_s = dir_upkeep.stale_s = dir_left_s;
    }
    if (dir_tidy && dir_from) {
        dir_upkeep.version = dir_version;
        dir_upkeep.file = dir_file_found;
    }
}

/*
 * The writer's (dir_setup): the directories opened, with @create any that is
 * missing made.  False if they aren't there; @dir_dead if they can't be.
 */
static bool dir_open_top(bool create)
{
    void *root = NULL, *top = NULL;

    if (!dir_setup(&root, &top, create)) {
        qatomic_set(&tcg_cache_have_files, false);
        qatomic_set(&tcg_cache_sink_on, false);
        qatomic_set(&dir_dead, true);
        return false;
    }
    if (top) {
        dir_upkeep_start(root);
        dir_top = top;
    }
    return top;
}

/* The store that x-cache-tidy is for, if it is there. */
static Img *dir_tidy_store(TCGStoreDir *d)
{
    Img *m = dir_tidy && tcg_cache_tidy_id && !tcg_cache_no_write
             ? img_find(tcg_cache_tidy_id) : NULL;

    return m && !qatomic_load_acquire(&m->opening) && img_store(m, false, d)
           ? m : NULL;
}

/* What was used of it since the last time, noted: now and then, or @last. */
static void dir_tidy_flush(bool last)
{
    static int64_t then;
    int64_t now = get_clock();
    TCGStoreDir d;

    if (qatomic_read(&dir_abandoned) || (!last && now - then < DIR_AGE_NS)) {
        return;
    }
    then = now;
    if (!dir_tidy_store(&d) || !tcg_upkeep_room(&dir_upkeep)) {
        return;
    }
    if (last) {
        tcg_tidy_leave(dir_tidy, &d);
    } else {
        tcg_tidy_flush(dir_tidy, &d);
    }
}

/*
 * x-cache-lz4 for a publication of @len bytes.  The writer's thread stops
 * coding once the process ends, which waits for it.
 */
static void dir_writer_lz4(bool exit, size_t len)
{
    bool code = tcg_cache_lz4 && !(exit && len > DIR_LZ4_EXIT_MAX);

    tcg_store_writer_lz4(dir_store_writer, code ? DIR_LZ4_DEPTH : 0,
                         exit ? NULL : &dir_shutdown);
}

/*
 * The envelopes at @buf, image by image: what couldn't be published now,
 * as another process holds the lock, tried again a few times.  The exit's
 * (@exit) allocates nothing, as a thread may have ended holding the heap's
 * lock: every image captured from has been looked up in, so is there.  The
 * writer's stops between images once the process ends, and returns false:
 * the rest is the exit's.
 */
static bool dir_publish(void *buf, size_t len, bool exit,
                        unsigned pause_ms)
{
    int64_t t0 = get_clock();
    TCGStoreStats st = { 0 };
    uint64_t busy[DIR_BUSY_MAX], id = 0;
    bool done = true;
    int nbusy = 0;

    if (tcg_cache_debug) {
        fprintf(stderr, "xtcg-cache publish: %zu bytes\n", len);
    }
    if (pause_ms) {
        g_usleep(pause_ms * 1000);
    }
    len = sink_seal(buf, len, exit);
    if (!len) {
        return true;
    }
    if (!dir_top && !(dir_setup && !qatomic_read(&dir_dead)
                      && dir_open_top(true))) {
        tcg_cache_stats.publish_fail++;
        return true;
    }
    if (!tcg_upkeep_room(&dir_upkeep)) {
        tcg_cache_stats.publish_no_room++;
        dir_account(0, exit);
        return true;
    }
    dir_writer_lz4(exit, len);
    for (int try = 0; try < DIR_BUSY_TRIES && done; try++) {
        int n = 0;

        if (try) {
            dir_busy_sleep();
        }
        for (int i = 0; try ? i < nbusy : tcg_store_next_id(buf, len, &id);
             i++) {
            uint64_t which = try ? busy[i] : id;
            TCGStoreResult r = TCG_STORE_FAILED;
            TCGStoreDir d;
            bool new;
            Img *m;

            if (qatomic_read(&dir_abandoned)) {
                return true;
            }
            if (!exit && qatomic_read(&dir_shutdown)) {
                done = false;
                break;
            }
            m = exit ? img_find(which) : img_get(which, false, &new);
            if (m && img_store(m, true, &d)) {
                r = tcg_store_publish(dir_store_writer, &d, buf, len, &st);
            }
            if (r > TCG_STORE_NOTHING && m && !exit && img_lost(m)) {
                r = TCG_STORE_BUSY;
            }
            if (r == TCG_STORE_BUSY && n < ARRAY_SIZE(busy)) {
                tcg_cache_stats.publish_busy++;
                busy[n++] = which;
            } else if (r > TCG_STORE_NOTHING) {
                tcg_cache_stats.publish_fail++;
            }
            if (!try && !++id) {
                break;
            }
        }
        nbusy = n;
        if (!n) {
            break;
        }
    }
    if (done) {
        tcg_cache_stats.publish_fail += nbusy;
    }
    tcg_cache_stats.published += st.batches;
    tcg_cache_stats.publish_bytes += st.bytes + st.idx_bytes;
    if (st.bytes + st.idx_bytes) {
        dir_account(st.bytes + st.idx_bytes, exit);
    }
    tcg_cache_stats.publish_ns += get_clock() - t0;
    return done;
}

/*
 * A process's last buffers, together as far as they fit: a publication is
 * one an image, and takes about as long for a few entries as for many.
 */
static void dir_publish_last(void **data, size_t *lens, int n)
{
    for (int i = 0; i < n; i++) {
        lens[i] = sink_seal(data[i], lens[i], true);
    }
    for (int i = 0, next; i < n; i = next) {
        size_t len = lens[i];

        for (next = i + 1; next < n && len + lens[next] <= TCG_CACHE_BUF_MAX;
             next++) {
            if (next == i + 1) {
                memcpy(dir_last, data[i], len);
            }
            memcpy(dir_last + len, data[next], lens[next]);
            len += lens[next];
        }
        dir_publish(next > i + 1 ? dir_last : data[i], len, true,
                    dir_pause_exit_ms);
    }
    dir_tidy_flush(true);
}

/*
 * At most one round of the buffers, so that refresh isn't put off.  The
 * cache's directory isn't made for a program's first buffers: a short one
 * that removes the directory it would be in must not find it there.
 */
static void dir_drain(void)
{
    static int64_t start;
    size_t len;
    void *d;

    if (!dir_top) {
        if (!start) {
            start = get_clock();
        }
        if (get_clock() - start < DIR_AGE_NS) {
            return;
        }
    }
    for (int i = 0; i < TCG_CACHE_BUFS; i++) {
        d = sink_take(get_clock(), DIR_AGE_NS, false, &len);
        if (!d) {
            break;
        }
        if (!dir_publish(d, len, false, dir_pause_publish_ms)) {
            sink_give(d, false);
            break;
        }
        sink_give(d, true);
    }
}

/* The images in which a lookup missed, each once a second at most. */
static void dir_refresh(void)
{
    int64_t now = get_clock();
    bool later = false;

    qatomic_set(&dir_missed, false);
    smp_mb(); /* pairs with tcg_cache_files_missed's release */
    for (int i = 0; i < IMGS; i++) {
        Img *m = qatomic_load_acquire(&imgs[i]);

        if (!m || !(qatomic_read(&m->missed) || dir_refresh_always)) {
            continue;
        }
        if (qatomic_load_acquire(&m->opening)) {
            later = true;
            continue;
        }
        if (qatomic_read(&dir_shutdown)) {
            return;
        }
        if (now - m->refreshed < DIR_REFRESH_NS) {
            later = true;
            continue;
        }
        qatomic_set(&m->missed, false);
        m->refreshed = now;
        img_lost(m);
        img_refresh(m);
        tcg_cache_stats.refresh_ns += get_clock() - now;
        now = get_clock();
    }
    if (later) {
        qatomic_set(&dir_missed, true);
    }
}

/*
 * Some of the tidying, for @ns: in a round that had nothing else to do, and
 * not in a program's first seconds, or @end: at a quiesce, once.  If it is
 * overdue, as where each launch ends sooner, these don't count.
 */
static void dir_tidy_step(int64_t ns, bool end)
{
    static int64_t start;
    static int64_t took, longest;
    static bool shown;
    int64_t now = get_clock();
    const TCGTidyStats *t;
    uint64_t busy;
    TCGStoreStats st = { 0 };
    bool moved = false;
    TCGStoreDir d;
    Img *m;

    if (!start) {
        start = now;
    }
    if (!dir_tidy || tcg_tidy_done(dir_tidy)
        || (!end && dir_upkeep_stop())
        || ((end || now - start < DIR_TIDY_NS) && !tcg_tidy_due(dir_tidy))) {
        return;
    }
    m = dir_tidy_store(&d);
    if (!m || !tcg_upkeep_room(&dir_upkeep)) {
        return;
    }
    t = tcg_tidy_stats(dir_tidy);
    dir_writer_lz4(end, 0);
    busy = t->busy;
    while (tcg_tidy_step(dir_tidy, dir_store_writer, &d, &st, &moved)
           && get_clock() - now < ns && t->busy == busy
           && !(end ? qatomic_read(&dir_abandoned) : dir_upkeep_stop())) {
        /* on */
    }
    took += get_clock() - now;
    longest = MAX(longest, get_clock() - now);
    if (tcg_cache_debug && (moved || (t->entries && !shown))) {
        shown = true;
        fprintf(stderr, "xtcg-cache tidy: launch %u, %" PRIu64 " blocks, %"
                PRIu64 " bytes, %" PRIu64 " to go, moved %" PRIu64
                " in %.1f ms (a round: at most %.1f)%s\n",
                t->launch, t->entries, t->bytes, t->dead_bytes, t->kept_bytes,
                took / 1e6, longest / 1e6,
                moved ? ", done" : "");
    }
    if (st.bytes + st.idx_bytes) {
        dir_account(st.bytes + st.idx_bytes, end);
    }
    if (moved && !end) {
        /* The old files are only this snapshot's now. */
        img_refresh(m);
    }
}

/*
 * Short programs often end while the extra work is under way, each time
 * they are run: it may go on a little then, or it would never be done.  A
 * process that ends itself without a quiesce waits for it too, until
 * dir_extra_end and a little longer (tcg_cache_dir_exit).
 */
static bool dir_extra_busy;
static int64_t dir_extra_end;

static bool dir_extra_stop(void)
{
    static int64_t since;
    int shutdown = qatomic_read(&dir_shutdown);

    if (shutdown == DIR_RUNNING) {
        return qatomic_read(&dir_abandoned) || qatomic_read(&dir_wanted);
    }
    if (shutdown == DIR_EXITING) {
        int64_t end = qatomic_read(&dir_extra_end);

        return qatomic_read(&dir_abandoned) || (end && get_clock() > end);
    }
    if (!since) {
        since = get_clock();
    }
    return qatomic_read(&dir_abandoned)
           || get_clock() - since > DIR_EXTRA_NS;
}

/* The images met, opened (dir_setup). */
static void dir_open_images(void)
{
    qatomic_set(&dir_open_wanted, false);
    smp_mb(); /* pairs with dir_ask_open's lock: an image met is seen */
    for (int i = 0; i < IMGS && !qatomic_read(&dir_shutdown); i++) {
        Img *m = qatomic_load_acquire(&imgs[i]);
        int64_t t0;

        if (!m || !m->opening) {
            continue;
        }
        t0 = get_clock();
        img_refresh(m);
        m->refreshed = t0;
        img_opened(m);
        tcg_cache_stats.opens++;
        tcg_cache_stats.open_ns += get_clock() - t0;
        if (m->dir && !tcg_cache_no_write) {
            tcg_upkeep_used(&dir_upkeep, m->dir);
        }
    }
    /* A fork waits for none to be left, whether or not there were any. */
    qemu_mutex_lock(&dir_olock);
    qemu_cond_broadcast(&dir_ocond);
    qemu_mutex_unlock(&dir_olock);
}

/* What the sink holds, published for a thread that waits for it. */
static void dir_answer(void)
{
    void *data[TCG_CACHE_BUFS];
    size_t lens[TCG_CACHE_BUFS];
    unsigned asked;
    bool last;
    int n = 0;

    qemu_mutex_lock(&dir_wlock);
    asked = dir_asked;
    last = dir_asked_last;
    qemu_mutex_unlock(&dir_wlock);
    if (last) {
        n = sink_close(data, lens);
    } else {
        while (n < TCG_CACHE_BUFS
               && (data[n] = sink_take(get_clock(), 0, true, &lens[n]))) {
            n++;
        }
    }
    dir_publish_last(data, lens, n);
    while (n && !last) {
        sink_give(data[--n], true);
    }
    qemu_mutex_lock(&dir_olock);
    qatomic_set(&dir_answered, asked);
    qemu_cond_broadcast(&dir_ocond);
    qemu_mutex_unlock(&dir_olock);
}

static bool dir_is_answered(void *opaque)
{
    return (int)(qatomic_read(&dir_answered) - *(unsigned *)opaque) >= 0;
}

/* Have the writer publish what the sink holds; @last: and take no more. */
static void dir_ask(bool last)
{
    unsigned asked;
    int64_t t0 = get_clock();

    qemu_mutex_lock(&dir_wlock);
    asked = qatomic_inc_fetch(&dir_asked);
    dir_asked_last |= last;
    qemu_cond_signal(&dir_wcond);
    qemu_mutex_unlock(&dir_wlock);
    if (!dir_wait(dir_is_answered, &asked, DIR_ASK_MS)) {
        tcg_cache_stats.ask_late++;
    }
    tcg_cache_stats.asks++;
    tcg_cache_stats.ask_ns += get_clock() - t0;
}

static bool dir_is_set_up(void *opaque)
{
    return qatomic_read(&dir_setup_state) != DIR_SETUP_BEGUN;
}

/*
 * The writer's own start (dir_setup): false if there will be no files.  Not
 * if nobody waits for it any more: the guest may have changed what the
 * directories' names mean (chroot).
 */
static bool dir_writer_setup(void)
{
    qemu_mutex_lock(&dir_wwork);
    dir_open_top(false);
    if (qatomic_cmpxchg(&dir_setup_state, DIR_SETUP_BEGUN, DIR_SETUP_DONE)
        != DIR_SETUP_BEGUN) {
        qatomic_set(&dir_dead, true);
    }
    qemu_mutex_lock(&dir_olock);
    qemu_cond_broadcast(&dir_ocond);
    qemu_mutex_unlock(&dir_olock);
    qemu_mutex_unlock(&dir_wwork);
    return !dir_dead;
}

static void *dir_writer_main(void *arg)
{
#ifndef _WIN32
    /*
     * A QEMU thread starts with it blocked, but a mapped file that can't be
     * read raises it, which the guarded copy is there for.
     */
    sigset_t bus;

    sigemptyset(&bus);
    sigaddset(&bus, SIGBUS);
    pthread_sigmask(SIG_UNBLOCK, &bus, NULL);
#endif
    qatomic_set(&dir_writer_id, qemu_get_thread_id());
    qatomic_store_release(&dir_writer_state, DIR_WRITER_ACTIVE);
    if (dir_setup && !dir_writer_setup()) {
        return NULL;
    }
    qemu_mutex_lock(&dir_wlock);
    while (qatomic_read(&dir_writer_on)) {
        bool idle = false;

        if (!(dir_open_wanted && !qatomic_read(&dir_shutdown))
            && dir_asked == dir_answered
            && !(qatomic_read(&dir_extra_wanted)
                 && !qatomic_read(&dir_shutdown))) {
            idle = !qemu_cond_timedwait(&dir_wcond, &dir_wlock, 100);
        }
        if (!qatomic_read(&dir_writer_on)) {
            break;
        }
        qemu_mutex_unlock(&dir_wlock);
        qatomic_store_release(&dir_writer_state, DIR_WRITER_BLOCKED);
        qemu_mutex_lock(&dir_wwork);
        qatomic_set(&dir_writer_state, DIR_WRITER_ACTIVE);
        if (qatomic_read(&dir_open_wanted)
            && !qatomic_read(&dir_shutdown)) {
            dir_open_images();
        }
        if (qatomic_read(&dir_asked) != dir_answered) {
            dir_answer();
        }
        dir_drain();
        sink_resize();
        if (dir_hold_ms) {
            sink_hold(dir_hold_ms);
            qemu_mutex_lock(&dir_wlock);
            g_usleep(dir_hold_ms * 1000);
            qemu_mutex_unlock(&dir_wlock);
        }
        if ((qatomic_read(&dir_missed) || dir_refresh_always)
            && !qatomic_read(&dir_shutdown)) {
            dir_refresh();
        }
        if (!tcg_cache_no_write && !qatomic_read(&dir_shutdown) && dir_top) {
            uint64_t extra = 0;

            if (qatomic_xchg(&dir_extra_wanted, false)
                && tcg_upkeep_room(&dir_upkeep)) {
                qatomic_set(&dir_extra_busy, true);
                extra = tcg_cache_dir_extra(dir_extra_stop);
                qatomic_set(&dir_extra_busy, false);
            }
            if (dir_first || (dir_look_cut && idle) || extra) {
                dir_first = false;
                dir_account(extra, false);
            }
            dir_used();
            dir_tidy_flush(false);
            if (idle) {
                dir_from_step(DIR_TIDY_RUN);
                dir_tidy_step(DIR_TIDY_RUN, false);
            }
        }
        qemu_mutex_unlock(&dir_wwork);
        qemu_mutex_lock(&dir_wlock);
    }
    qemu_mutex_unlock(&dir_wlock);
    /* Only a process's end stops the writer. */
    qatomic_store_release(&dir_writer_state, DIR_WRITER_PARKED);
    for (;;) {
        g_usleep(G_USEC_PER_SEC);
    }
    return NULL;
}

static void dir_fault(int64_t code)
{
    tcg_cache_stats.map_faults++;
}

static unsigned dir_env_ms(const char *name)
{
    const char *v = getenv(name);

    return v ? atoi(v) : 0;
}

static void dir_env_mb(const char *name, uint64_t *bytes)
{
    const char *v = getenv(name);
    uint64_t mb;

    if (v && !qemu_strtou64(v, NULL, 10, &mb)) {
        *bytes = mb << 20;
    }
}

void tcg_cache_dir_stats(void)
{
    const TCGUpkeep *u = &dir_upkeep;

    fprintf(stderr, "xtcg-cache: upkeep: all %.1f MiB, looked at %" PRIu64
            " times (%.3f ms); images removed %" PRIu64 " (%.1f MiB), in use "
            "%" PRIu64 ", of other versions %" PRIu64 ", their file gone %"
            PRIu64 "; buffers not written, the disk full %" PRIu64 "\n",
            u->total / 1048576.0, u->looks, u->look_ns / 1e6, u->removed,
            u->removed_bytes / 1048576.0, u->busy, u->stale, u->gone,
            tcg_cache_stats.publish_no_room);
}

/* Everything of the start but the directories and the writer. */
static void dir_start(int64_t t0)
{
    const char *v = getenv("XTCG_CACHE_LOOK_S");

    dir_ops = tcg_store_host_ops;
    dir_ops.copy = tcg_cache_gcopy;
    dir_ops.fault = dir_fault;
    dir_env_mb("XTCG_CACHE_BUDGET_MB", &dir_budget);
    dir_env_mb("XTCG_CACHE_FREE_MB", &dir_free_min);
    dir_look_s = v ? atoi(v) : -1;
    v = getenv("XTCG_CACHE_LEFT_S");
    dir_left_s = v ? atoi(v) : -1;
    dir_store_writer = tcg_store_writer_new();
    dir_writer_lz4(false, 0);
    if (tcg_cache_tidy) {
        dir_tidy = tcg_tidy_new();
    }
    dir_last = g_malloc(TCG_CACHE_BUF_MAX);
    dir_hold_ms = dir_env_ms("XTCG_CACHE_HOLD_MS");
    dir_pause_publish_ms = dir_env_ms("XTCG_CACHE_PAUSE_PUBLISH_MS");
    dir_pause_snap_ms = dir_env_ms("XTCG_CACHE_PAUSE_SNAP_MS");
    dir_pause_exit_ms = dir_env_ms("XTCG_CACHE_PAUSE_EXIT_MS");
    dir_pause_claim_ms = dir_env_ms("XTCG_CACHE_PAUSE_CLAIM_MS");
    dir_pause_retire_ms = dir_env_ms("XTCG_CACHE_PAUSE_RETIRE_MS");
    sink_pause_ms = dir_env_ms("XTCG_CACHE_PAUSE_PUT_MS");
    dir_refresh_always = getenv("XTCG_CACHE_REFRESH_ALWAYS");
    dir_exit_nolock = getenv("XTCG_CACHE_EXIT_NOLOCK");
    dir_test_lose = getenv("XTCG_CACHE_TEST_LOSE");
    qemu_mutex_init(&dir_wlock);
    qemu_mutex_init(&dir_wwork);
    qemu_cond_init(&dir_wcond);
    qemu_mutex_init(&dir_olock);
    qemu_cond_init(&dir_ocond);
    tcg_cache_stats.startup_ns = get_clock() - t0;
    sink_init();
    dir_writer_on = true;
    dir_started = true;
}

bool tcg_cache_dir_start_apart(TCGCacheDirSetup *setup,
                               bool (*spawn)(void *(*fn)(void *)), int64_t t0)
{
    dir_setup = setup;
    dir_start(t0);
    dir_open_wanted = true;
    qatomic_set(&tcg_cache_have_files, true);
    qatomic_set(&dir_writer_state, DIR_WRITER_STARTING);
    if (!spawn(dir_writer_main)) {
        dir_writer_state = DIR_WRITER_NONE;
        dir_started = false;
        dir_dead = true;
    } else if (!dir_wait(dir_is_set_up, NULL, DIR_SETUP_MS)
               && qatomic_cmpxchg(&dir_setup_state, DIR_SETUP_BEGUN,
                                  DIR_SETUP_LATE) == DIR_SETUP_BEGUN) {
        qatomic_set(&dir_dead, true);
    }
    if (dir_dead) {
        qatomic_set(&tcg_cache_have_files, false);
        qatomic_set(&tcg_cache_sink_on, false);
        return false;
    }
    if (!dir_top) {
        /* Room for what dir_drain holds back. */
        sink_want = sink_max / TCG_CACHE_BUFS;
        sink_resize();
    }
    return true;
}

void tcg_cache_dir_start(void *root, void *top, int64_t t0)
{
    dir_start(t0);
    dir_top = top;
    dir_upkeep_start(root);
    qatomic_set(&tcg_cache_have_files, true);
    /*
     * Against an abandonment meanwhile (tcg_cache_dir_abandon): either it
     * sees the writer starting, its objects ready, and stops it, or this
     * sees it and starts nothing, captures closed.
     */
    qatomic_store_release(&dir_writer_state, DIR_WRITER_STARTING);
    smp_mb(); /* pairs with tcg_cache_dir_abandon's */
    if (qatomic_read(&dir_abandoned)) {
        qatomic_set(&tcg_cache_sink_on, false);
        qatomic_set(&dir_writer_state, DIR_WRITER_NONE);
        return;
    }
    qemu_thread_create(&dir_writer, "xtcg-cache", dir_writer_main, NULL,
                       QEMU_THREAD_DETACHED);
}

/*
 * The writer finishes its round, if it is in one, and never starts
 * another: from here this thread holds dir_wwork, so that the writer
 * holds none of the back end's locks when the process kills it.  Then
 * what the sink holds is published, and the snapshots already retired are
 * reclaimed, so that QEMU's RCU thread, which reclaims them, holds none of
 * its locks either (a thread that enters the engine later registers with
 * it); nothing retires another.  Only while the process's other threads
 * are alive, and none of them in the engine; not inside an RCU read-side
 * section.
 *
 * If a thread is publishing at exit (DIR_EXITING), this one still stops
 * the writer, after that publication, but publishes nothing.  Once done,
 * a quiesce returns at once.  Two never overlap: a process ends by
 * ExitProcess on one thread at a time.  A call that finds one in progress
 * nonetheless only stops captures, and submits no work to the RCU thread.
 */
void tcg_cache_dir_quiesce(void)
{
    int64_t t0;
    int was;

    if (qatomic_load_acquire(&dir_writer_state) == DIR_WRITER_NONE ||
        !dir_started || dir_child) {
        return;
    }
    if (qatomic_read(&dir_quiet)) {
        return;
    }
    if (qatomic_xchg(&dir_quiescing, true)) {
        qatomic_set(&tcg_cache_sink_on, false);
        return;
    }
    if (dir_test_lose) {
        qatomic_cmpxchg(&dir_shutdown, DIR_RUNNING, DIR_EXITING);
    }
    was = qatomic_cmpxchg(&dir_shutdown, DIR_RUNNING, DIR_QUIESCED);
    t0 = get_clock();
    qemu_mutex_lock(&dir_wwork);
    if (was == DIR_RUNNING) {
        qatomic_set(&dir_shutdown_tid, qemu_get_thread_id());
    } else {
        qatomic_set(&tcg_cache_sink_on, false);
    }
    qemu_mutex_lock(&dir_wlock);
    qatomic_set(&dir_writer_on, false);
    qemu_cond_signal(&dir_wcond);
    qemu_mutex_unlock(&dir_wlock);
    if (tcg_cache_debug) {
        fprintf(stderr, "xtcg-cache: quiesce (%s): the writer stopped after "
                "%.3f ms\n", was == DIR_RUNNING ? "owner" : "after an exit",
                (get_clock() - t0) / 1e6);
    }
    if (was == DIR_RUNNING) {
        void *data[TCG_CACHE_BUFS];
        size_t lens[TCG_CACHE_BUFS];
        int n = 0;

        while (n < TCG_CACHE_BUFS) {
            data[n] = sink_take(t0, 0, true, &lens[n]);
            if (!data[n]) {
                break;
            }
            n++;
        }
        dir_publish_last(data, lens, n);
        while (n) {
            sink_give(data[--n], true);
        }
        dir_tidy_step(DIR_TIDY_END, true);
    }
    t0 = get_clock();
    drain_call_rcu();
    qatomic_set(&dir_quiet, true);
    if (tcg_cache_debug) {
        fprintf(stderr, "xtcg-cache: quiesced, reclamation %.3f ms\n",
                (get_clock() - t0) / 1e6);
    }
}

/*
 * Whether the writer, if there is one, holds nothing and never will:
 * parked, or blocked on the work that a complete quiesce holds for good.
 * Its thread id in @tid, 0 before it runs.  For a process's end, after
 * a quiesce or an abandonment.
 */
bool tcg_cache_dir_writer_settled(int *tid)
{
    int state = qatomic_load_acquire(&dir_writer_state);

    *tid = qatomic_read(&dir_writer_id);
    return state == DIR_WRITER_NONE || state == DIR_WRITER_PARKED ||
           (state == DIR_WRITER_BLOCKED && qatomic_read(&dir_quiet));
}

/*
 * A process's end that can't quiesce, as another thread may hold what a
 * quiesce needs: captures stop and no publication begins, the exit's
 * included (one already begun completes, or, its thread killed, leaves
 * only a temporary).  It holds from any point of the back end's start,
 * which then starts no writer.  A writer already started is asked without
 * a lock to stop after its round, then parks
 * (tcg_cache_dir_writer_settled); its round may wait on what that thread
 * holds.
 */
void tcg_cache_dir_abandon(void)
{
    qatomic_set(&dir_abandoned, true);
    smp_mb(); /* pairs with tcg_cache_dir_start's */
    qatomic_set(&tcg_cache_sink_on, false);
    if (qatomic_load_acquire(&dir_writer_state) == DIR_WRITER_NONE ||
        dir_child) {
        return;
    }
    qatomic_cmpxchg(&dir_shutdown, DIR_RUNNING, DIR_QUIESCED);
    qatomic_set(&dir_writer_on, false);
    qemu_cond_signal(&dir_wcond);
}

/*
 * A clean exit: captures stop here, and what the buffers hold is
 * published from this thread, allocating nothing and only trying locks:
 * by the thread that quiesced the back end, or else by the first to end
 * it, if the sink's lock and the writer's work are free.
 */
void tcg_cache_dir_exit(void)
{
    void *data[TCG_CACHE_BUFS];
    size_t lens[TCG_CACHE_BUFS];
    bool locked = false;
    int n;

    /*
     * Not before the back end's start has published its locks and the
     * sink (the writer's state past DIR_WRITER_NONE).
     */
    if (qatomic_load_acquire(&dir_writer_state) == DIR_WRITER_NONE ||
        !dir_started || dir_child) {
        return;
    }
    if (qatomic_read(&dir_abandoned)) {
        qatomic_set(&tcg_cache_sink_on, false);
        return;
    }
    if (qatomic_read(&dir_shutdown) == DIR_QUIESCED) {
        if (qatomic_read(&dir_shutdown_tid) != qemu_get_thread_id()) {
            qatomic_set(&tcg_cache_sink_on, false);
            return;
        }
    } else if (qatomic_cmpxchg(&dir_shutdown, DIR_RUNNING, DIR_EXITING)
               != DIR_RUNNING) {
        qatomic_set(&tcg_cache_sink_on, false);
        return;
    }
    if (dir_pause_claim_ms) {
        g_usleep(dir_pause_claim_ms * 1000);
    }
    if (dir_setup) {
        dir_ask(true);
        return;
    }
    /*
     * The writer, in a round, gives back what it hasn't published, so this
     * waits a little for it, and longer for extra work (dir_extra_stop).
     * Testing (XTCG_CACHE_EXIT_NOLOCK): without dir_wwork, as a hazard.
     */
    if (qatomic_read(&dir_shutdown) == DIR_EXITING && !dir_exit_nolock) {
        int64_t end = get_clock() + DIR_EXTRA_EXIT_NS;
        bool extra = false;

        qatomic_set(&dir_extra_end, end);
        for (int try = 0; !locked; try++) {
            if (try) {
                extra |= qatomic_read(&dir_extra_busy);
                if (extra ? get_clock() > end + DIR_EXTRA_REST_NS
                          : try >= DIR_BUSY_TRIES) {
                    break;
                }
                dir_busy_sleep();
            }
            locked = !qemu_mutex_trylock(&dir_wwork);
        }
        if (!locked) {
            qatomic_set(&tcg_cache_sink_on, false);
            if (tcg_cache_debug) {
                fprintf(stderr, "xtcg-cache: exit: the writer is busy, "
                        "nothing published\n");
            }
            return;
        }
    }
    n = sink_close(data, lens);
    dir_publish_last(data, lens, n);
    if (locked) {
        qemu_mutex_unlock(&dir_wwork);
    }
}

/* Whether the writer is there to be asked (dir_setup). */
static bool dir_can_ask(void)
{
    return dir_setup && dir_started && !dir_child
           && !qatomic_read(&dir_dead) && !qatomic_read(&dir_shutdown);
}

void tcg_cache_dir_flush(void)
{
    if (dir_can_ask() && sink_any()) {
        dir_ask(false);
    }
}

void tcg_cache_dir_stop(void)
{
    if (dir_can_ask() && !tcg_cache_no_write) {
        qatomic_set(&tcg_cache_sink_on, false);
        tcg_cache_no_write = true;
    }
}

/*
 * A fork's child: a snapshot being retired belongs to the parent's RCU
 * thread, which the child doesn't have; its callback may run in the
 * child's new one or not at all.  Nothing in the child uses it and the
 * child never refreshes, so it is forgotten: at worst its mappings stay.
 */
static void img_fork_child(void)
{
    for (int i = 0; i < IMGS; i++) {
        if (imgs[i]) {
            imgs[i]->retiring = false;
        }
    }
}

/*
 * dir_wwork for a fork, which every other thread waits for.  With dir_setup,
 * the directory may be on a file system that hangs, or that this very guest
 * serves: then without it, and the child has no files.
 */
static bool dir_fork_locked;

static bool dir_lock_work(void)
{
    int64_t end = get_clock() + DIR_FORK_MS * SCALE_MS;

    if (!dir_setup) {
        qemu_mutex_lock(&dir_wwork);
        return true;
    }
    while (qemu_mutex_trylock(&dir_wwork)) {
        if (get_clock() > end) {
            return false;
        }
        g_usleep(50);
    }
    return true;
}

/* No image met waits to be opened. */
static bool dir_none_wanted(void *opaque)
{
    if (qatomic_read(&dir_open_wanted)) {
        return false;
    }
    for (int i = 0; i < IMGS; i++) {
        Img *m = qatomic_load_acquire(&imgs[i]);

        if (m && qatomic_read(&m->opening)) {
            return false;
        }
    }
    return true;
}

/*
 * fork: the writer's work, its lock and the sink's held across it.  The
 * child has no writer; it keeps its snapshot's mappings for lookups,
 * publishes nothing, and its locks are made afresh, so that it may fork
 * again.
 */
void tcg_cache_dir_fork_start(void)
{
    if (!dir_started || qatomic_read(&dir_shutdown) == DIR_QUIESCED) {
        return;
    }
    /* The child can't have an image opened: those met are, first. */
    if (dir_can_ask()) {
        dir_wait(dir_none_wanted, NULL, DIR_OPEN_MS);
    }
    qatomic_inc(&dir_wanted);
    dir_fork_locked = dir_lock_work();
    qatomic_dec(&dir_wanted);
    qemu_mutex_lock(&dir_wlock);
    sink_fork_start();
}

void tcg_cache_dir_fork_end(bool child)
{
    if (!dir_started || qatomic_read(&dir_shutdown) == DIR_QUIESCED) {
        return;
    }
    sink_fork_end(child);
    if (child) {
        img_fork_child();
        if (!dir_fork_locked) {
            tcg_cache_have_files = false;
        }
        qemu_mutex_init(&dir_wlock);
        qemu_mutex_init(&dir_wwork);
        qemu_cond_init(&dir_wcond);
        qemu_mutex_init(&dir_olock);
        qemu_cond_init(&dir_ocond);
        dir_writer_on = false;
        dir_writer_state = DIR_WRITER_NONE;
        dir_child = true;
    } else {
        qemu_mutex_unlock(&dir_wlock);
        if (dir_fork_locked) {
            qemu_mutex_unlock(&dir_wwork);
        }
    }
}
