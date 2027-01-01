/*
 * Tiny Code Generator for QEMU
 *
 * Copyright (c) 2008 Fabrice Bellard
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "qemu/osdep.h"

/* Define to jump the ELF file used to communicate with GDB.  */
#undef DEBUG_JIT

#include "qemu/error-report.h"
#include "qemu/cutils.h"
#include "qemu/host-utils.h"
#include "qemu/qemu-print.h"
#include "qemu/cacheflush.h"
#include "qemu/cacheinfo.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "exec/target_page.h"
#include "exec/translation-block.h"
#include "exec/tlb-common.h"
#include "tcg/startup.h"
#include "tcg/tcg-op-common.h"

#if UINTPTR_MAX == UINT32_MAX
# define ELF_CLASS  ELFCLASS32
#else
# define ELF_CLASS  ELFCLASS64
#endif
#if HOST_BIG_ENDIAN
# define ELF_DATA   ELFDATA2MSB
#else
# define ELF_DATA   ELFDATA2LSB
#endif

#include "elf.h"
#include "exec/log.h"
#include "tcg/tcg-ldst.h"
#include "accel/tcg/cpu-ldst-common.h"
#include "tcg/tcg-temp-internal.h"
#include "tcg-internal.h"
#include "tcg-cache-rec.h"
#include "tcg/tcg-cache-store.h"
#include "tcg/tcg-cache-tidy.h"
#include "tcg/tcg-cache-upkeep.h"
#include "qemu/xxhash.h"

static void tcg_cache_init(void);
#include "tcg/perf.h"
#include "tcg-has.h"
#ifdef CONFIG_USER_ONLY
#include "user/guest-base.h"
#endif

/* Forward declarations for functions declared in tcg-target.c.inc and
   used here. */
static void tcg_target_init(TCGContext *s);
static void tcg_target_qemu_prologue(TCGContext *s);
static bool patch_reloc(tcg_insn_unit *code_ptr, int type,
                        intptr_t value, intptr_t addend);
static void tcg_out_nop_fill(tcg_insn_unit *p, int count);

typedef struct TCGLabelQemuLdst TCGLabelQemuLdst;
static bool tcg_out_qemu_ld_slow_path(TCGContext *s, TCGLabelQemuLdst *l);
static bool tcg_out_qemu_st_slow_path(TCGContext *s, TCGLabelQemuLdst *l);
#ifdef TCG_TARGET_HAS_QEMU_ATOMIC
static bool tcg_out_qemu_atomic_slow_path(TCGContext *s,
                                          TCGLabelQemuLdst *l);
#endif
#ifdef TCG_TARGET_HAS_SMC_STORE_TEST
static bool tcg_out_smc_hit_path(TCGContext *s, TCGLabelQemuLdst *l);
#endif
#ifdef TCG_TARGET_HAS_PINNED_ST_PAIRS
static void tcg_out_pinned_st_pairs(TCGContext *s);
static void tcg_out_pinned_st_tail(TCGContext *s);
#endif

/* The CIE and FDE header definitions will be common to all hosts.  */
typedef struct {
    uint32_t len __attribute__((aligned((sizeof(void *)))));
    uint32_t id;
    uint8_t version;
    char augmentation[1];
    uint8_t code_align;
    uint8_t data_align;
    uint8_t return_column;
} DebugFrameCIE;

typedef struct QEMU_PACKED {
    uint32_t len __attribute__((aligned((sizeof(void *)))));
    uint32_t cie_offset;
    uintptr_t func_start;
    uintptr_t func_len;
} DebugFrameFDEHeader;

typedef struct QEMU_PACKED {
    DebugFrameCIE cie;
    DebugFrameFDEHeader fde;
} DebugFrameHeader;

/*
 * tcg_lazysync: the globals whose values die at a guest access, used only by
 * its slow path, for the register allocator to release after the access.
 * Liveness pushes one per access walking backward; the allocator pops them
 * walking forward.
 */
typedef struct TCGLazyDead {
    const TCGOp *op;
    unsigned long *dead;    /* bitmap over the globals, or NULL */
} TCGLazyDead;

struct TCGLabelQemuLdst {
    bool is_ld;             /* qemu_ld: true, qemu_st: false */
    MemOpIdx oi;
    TCGType type;           /* result type of a load */
    TCGReg addr_reg;        /* reg index for guest virtual addr */
    TCGReg datalo_reg;      /* reg index for low word to be loaded or stored */
    TCGReg datahi_reg;      /* reg index for high word to be loaded or stored */
    const tcg_insn_unit *raddr;   /* addr of the next IR of qemu_ld/st IR */
    tcg_insn_unit *label_ptr[2]; /* label pointers to be updated */
    bool fallback;          /* backend-specific out-of-line code, no helper */
    uint64_t site;          /* fallback: guest pc of the access's insn */
    TCGRegSet save_regs;    /* to save around the slow path's call */
    /* tcg_lazysync: dirty globals the slow path stores before its call */
    const TCGLdstWriteback *wb;
    unsigned nb_wb;
    /* label_ptr[0] is a B to the slow path, in cold code (tcg_tblayout). */
    bool veneer;
    /* qemu_atomic: its TCGAtomicOp + 1 (else 0), and its compare operand */
    int atomic;
    TCGReg cmp_reg;
    /* x-smc=check: helper_smc_hit, which leaves: the TB's code changes */
    bool smc_hit;
    bool smc_entry;         /* ... at its entry: smc_ck_stale */
    /* qemu_ld_vec_x, qemu_st_vec_x: the address is addr_reg + addr_ofs */
    int addr_ofs;
    QSIMPLEQ_ENTRY(TCGLabelQemuLdst) next;
};

static void tcg_register_jit_int(const void *buf, size_t size,
                                 const void *debug_frame,
                                 size_t debug_frame_size)
    __attribute__((unused));

/* Forward declarations for functions declared and used in tcg-target.c.inc. */
static void tcg_out_tb_start(TCGContext *s);
static void tcg_out_ld(TCGContext *s, TCGType type, TCGReg ret, TCGReg arg1,
                       intptr_t arg2);
static bool tcg_out_mov(TCGContext *s, TCGType type, TCGReg ret, TCGReg arg);
static void tcg_out_movi(TCGContext *s, TCGType type,
                         TCGReg ret, tcg_target_long arg);
static void tcg_out_ext8s(TCGContext *s, TCGType type, TCGReg ret, TCGReg arg);
static void tcg_out_ext16s(TCGContext *s, TCGType type, TCGReg ret, TCGReg arg);
static void tcg_out_ext8u(TCGContext *s, TCGReg ret, TCGReg arg);
static void tcg_out_ext16u(TCGContext *s, TCGReg ret, TCGReg arg);
static void tcg_out_ext32s(TCGContext *s, TCGReg ret, TCGReg arg);
static void tcg_out_ext32u(TCGContext *s, TCGReg ret, TCGReg arg);
static void tcg_out_exts_i32_i64(TCGContext *s, TCGReg ret, TCGReg arg);
static void tcg_out_extu_i32_i64(TCGContext *s, TCGReg ret, TCGReg arg);
static void tcg_out_extrl_i64_i32(TCGContext *s, TCGReg ret, TCGReg arg);
static void tcg_out_addi_ptr(TCGContext *s, TCGReg, TCGReg, tcg_target_long);
static bool tcg_out_xchg(TCGContext *s, TCGType type, TCGReg r1, TCGReg r2);
static void tcg_out_exit_tb(TCGContext *s, uintptr_t arg);
static void tcg_out_goto_tb(TCGContext *s, int which);
static void tcg_out_goto_ptr(TCGContext *s, TCGReg dest);
static void tcg_out_mb(TCGContext *s, unsigned bar);
static void tcg_out_br(TCGContext *s, TCGLabel *l);
static void tcg_out_set_carry(TCGContext *s);
static void tcg_out_set_borrow(TCGContext *s);
#if TCG_TARGET_MAYBE_vec
static bool tcg_out_dup_vec(TCGContext *s, TCGType type, unsigned vece,
                            TCGReg dst, TCGReg src);
static bool tcg_out_dupm_vec(TCGContext *s, TCGType type, unsigned vece,
                             TCGReg dst, TCGReg base, intptr_t offset);
static void tcg_out_dupi_vec(TCGContext *s, TCGType type, unsigned vece,
                             TCGReg dst, int64_t arg);
static void tcg_out_vec_op(TCGContext *s, TCGOpcode opc,
                           unsigned vecl, unsigned vece,
                           const TCGArg args[TCG_MAX_OP_ARGS],
                           const int const_args[TCG_MAX_OP_ARGS]);
#else
static inline bool tcg_out_dup_vec(TCGContext *s, TCGType type, unsigned vece,
                                   TCGReg dst, TCGReg src)
{
    g_assert_not_reached();
}
static inline bool tcg_out_dupm_vec(TCGContext *s, TCGType type, unsigned vece,
                                    TCGReg dst, TCGReg base, intptr_t offset)
{
    g_assert_not_reached();
}
static inline void tcg_out_dupi_vec(TCGContext *s, TCGType type, unsigned vece,
                                    TCGReg dst, int64_t arg)
{
    g_assert_not_reached();
}
static inline void tcg_out_vec_op(TCGContext *s, TCGOpcode opc,
                                  unsigned vecl, unsigned vece,
                                  const TCGArg args[TCG_MAX_OP_ARGS],
                                  const int const_args[TCG_MAX_OP_ARGS])
{
    g_assert_not_reached();
}
int tcg_can_emit_vec_op(TCGOpcode o, TCGType t, unsigned ve)
{
    return 0;
}
#endif
static void tcg_out_st(TCGContext *s, TCGType type, TCGReg arg, TCGReg arg1,
                       intptr_t arg2);
static bool tcg_out_sti(TCGContext *s, TCGType type, TCGArg val,
                        TCGReg base, intptr_t ofs);
static void tcg_out_call(TCGContext *s, const tcg_insn_unit *target,
                         const TCGHelperInfo *info);
static TCGReg tcg_target_call_oarg_reg(TCGCallReturnKind kind, int slot);
static bool tcg_target_const_match(int64_t val, int ct,
                                   TCGType type, TCGCond cond, int vece);

#ifndef CONFIG_USER_ONLY
#define guest_base  ({ qemu_build_not_reached(); (uintptr_t)0; })
#endif

typedef struct TCGLdstHelperParam {
    TCGReg (*ra_gen)(TCGContext *s, const TCGLabelQemuLdst *l, int arg_reg);
    unsigned ntmp;
    int tmp[3];
} TCGLdstHelperParam;

static void tcg_out_ld_helper_args(TCGContext *s, const TCGLabelQemuLdst *l,
                                   const TCGLdstHelperParam *p)
    __attribute__((unused));
static void tcg_out_ld_helper_ret(TCGContext *s, const TCGLabelQemuLdst *l,
                                  bool load_sign, const TCGLdstHelperParam *p)
    __attribute__((unused));
static const void *tcg_out_atomic_helper_args(TCGContext *s,
                                              const TCGLabelQemuLdst *l,
                                              const TCGLdstHelperParam *p)
    __attribute__((unused));
static void tcg_out_st_helper_args(TCGContext *s, const TCGLabelQemuLdst *l,
                                   const TCGLdstHelperParam *p)
    __attribute__((unused));

static void * const qemu_ld_helpers[MO_SSIZE + 1] __attribute__((unused)) = {
    [MO_UB] = helper_ldub_mmu,
    [MO_SB] = helper_ldsb_mmu,
    [MO_UW] = helper_lduw_mmu,
    [MO_SW] = helper_ldsw_mmu,
    [MO_UL] = helper_ldul_mmu,
    [MO_UQ] = helper_ldq_mmu,
    [MO_SL] = helper_ldsl_mmu,
    [MO_128] = helper_ld16_mmu,
};

static void * const qemu_st_helpers[MO_SIZE + 1] __attribute__((unused)) = {
    [MO_8]  = helper_stb_mmu,
    [MO_16] = helper_stw_mmu,
    [MO_32] = helper_stl_mmu,
    [MO_64] = helper_stq_mmu,
    [MO_128] = helper_st16_mmu,
};

typedef struct {
    MemOp atom;   /* lg2 bits of atomicity required */
    MemOp align;  /* lg2 bits of alignment to use */
} TCGAtomAlign;

static TCGAtomAlign atom_and_align_for_opc(TCGContext *s, MemOp opc,
                                           MemOp host_atom, bool allow_two_ops)
    __attribute__((unused));

TCGContext tcg_init_ctx;
bool tcg_fpcheck_runtime;
bool tcg_iopl_runtime;

TCGTsoMode tcg_tso_mode;
bool tcg_reserial;
bool tcg_tso_stack;
bool tcg_ldapur = true;
bool tcg_tso_wc;
bool tcg_copyloop;
int tcg_tso_volmeta;
bool (*tcg_store_unordered)(vaddr pc);
bool (*tcg_nop_barrier)(vaddr pc);
bool tcg_tso_chain;
bool tcg_tso_vec_group;
bool tcg_tso_vec_none;
bool tcg_tso_vec_atomic;

/*
 * A guest insn is promoted (see tcg_tso_cross_count) once its MO_ACQ_REL
 * accesses have crossed a 16-byte boundary this many times.
 */
#define TSO_PROMOTE_THRESHOLD 1

/* Crossings seen per guest insn pc (all vCPUs). */
static QemuMutex tso_cross_lock;
static GHashTable *tso_cross_counts;

bool tcg_tso_cross_count(uint64_t pc)
{
    gpointer key = &pc, orig, val;
    unsigned n;

    qemu_mutex_lock(&tso_cross_lock);
    if (g_hash_table_lookup_extended(tso_cross_counts, key, &orig, &val)) {
        n = GPOINTER_TO_UINT(val) + 1;
        if (n <= TSO_PROMOTE_THRESHOLD) {
            g_hash_table_insert(tso_cross_counts, orig, GUINT_TO_POINTER(n));
        }
    } else {
        n = 1;
        g_hash_table_insert(tso_cross_counts, g_memdup2(&pc, sizeof(pc)),
                            GUINT_TO_POINTER(n));
    }
    qemu_mutex_unlock(&tso_cross_lock);
    return n >= TSO_PROMOTE_THRESHOLD;
}

bool tcg_tso_cross_faults;

bool tcg_tso_cross_promoted(uint64_t pc)
{
    unsigned n;

    qemu_mutex_lock(&tso_cross_lock);
    n = GPOINTER_TO_UINT(g_hash_table_lookup(tso_cross_counts, &pc));
    qemu_mutex_unlock(&tso_cross_lock);
    return n && n >= TSO_PROMOTE_THRESHOLD;
}

bool tcg_can_ldst_acqrel(void)
{
    return TCG_TARGET_HAS_qemu_ldst_acqrel;
}

/*
 * Whether an op after @mark is a sync point, where the globals' values must
 * be in memory for something outside the op stream to see: a call, an op
 * with side effects (a guest memory access may fault, and the fault sees
 * the guest's registers), a branch, label or exit.  Ops that read a global
 * explicitly are not sync points.
 */
bool tcg_sync_point_since(TCGOp *mark)
{
    for (TCGOp *op = QTAILQ_NEXT(mark, link); op; op = QTAILQ_NEXT(op, link)) {
        if (tcg_op_defs[op->opc].flags &
            (TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | TCG_OPF_BB_END)) {
            return true;
        }
    }
    return false;
}

bool tcg_can_tso_chain(void)
{
    return tcg_op_supported(INDEX_op_addr_dep, TCG_TYPE_REG, 0);
}

bool tcg_ldapur_auto(void)
{
#ifdef TCG_TARGET_LDAPUR_AUTO
    return TCG_TARGET_LDAPUR_AUTO;
#else
    return true;
#endif
}

bool tcg_tso_chain_auto(void)
{
#ifdef TCG_TARGET_TSO_CHAIN_AUTO
    return tcg_can_tso_chain() && TCG_TARGET_TSO_CHAIN_AUTO;
#else
    return false;
#endif
}

bool tcg_vecld;
bool tcg_vecmem;
bool tcg_vperm;
bool tcg_vpermvar;
bool tcg_vint;
bool tcg_gather;
bool tcg_ssefp_vec;
bool tcg_ssefp_native;
bool tcg_dse;
bool tcg_ldstkeep;
bool tcg_lazysync;
bool tcg_vecglobal;
bool tcg_ymmglobal;
bool tcg_vregs_all;
bool tcg_region;
bool tcg_backedge;
bool tcg_slotplace;
unsigned tcg_superblock;
unsigned tcg_units;
bool tcg_region_entry;
bool tcg_tbpack;
bool tcg_tblayout;
bool tcg_slowthunk;
bool tcg_bti = true;
bool tcg_retstack;
intptr_t tcg_retsp_off;
int tcg_retstack_reg = -1;
bool tcg_retstack_addr64;
bool tcg_sysret;
bool tcg_retstack_env;
intptr_t tcg_retep_off;
bool tcg_retalign;
bool tcg_ecinline;
bool tcg_ecfast;
uint8_t tcg_ncfpcr;
bool tcg_direct;
int tcg_direct_cache = TCG_DIRECT_CACHE_ON;
bool tcg_direct_stay;
bool tcg_direct_prefault;
int tcg_direct_image;
bool tcg_direct_resident_entry;
int tcg_direct_checked;
bool (*tcg_direct_ok)(void);
void (*tcg_direct_invalidate)(vaddr start, vaddr last);
TCGEcCallout (*tcg_ec_callout_fn)(uintptr_t sp, void *env);
const void *tcg_ec_leave_fn;
const void *tcg_ec_callout_entry;
const void *tcg_ec_resume_entry;
const void *tcg_ec_resume_fast_entry;
const void *tcg_ec_callout_fast_fn;
bool tcg_tb_flags_canon;
bool tcg_addr32;
bool tcg_tsc_counter;
bool tcg_pause_hint;
TCGCR3Flush tcg_cr3_flush;
bool tcg_tlb_nglist;
bool tcg_tlb_dirtyfilter;
bool tcg_pcid;

bool tcg_lean;
bool tcg_alignfold;
bool tcg_tlbpin;
bool tcg_atomic;
TCGJumpCacheLayout tcg_jc_layout;
const void *tcg_xpage_stub;
bool tcg_repstr;
bool tcg_hyperv;
bool tcg_hvtimers;
bool tcg_vexzero;
bool tcg_crypto;
bool tcg_sha_chain;
TCGZext32Mode tcg_zext32;
bool tcg_zext32_poison;
bool tcg_zext32_nofix;
bool tcg_zext32_report;
bool tcg_guest_addr32;
bool tcg_zext32_active;
__thread TCGContext *tcg_ctx;

TCGContext **tcg_ctxs;
unsigned int tcg_cur_ctxs;
unsigned int tcg_max_ctxs;
TCGv_env tcg_env;
const void *tcg_code_gen_epilogue;
ptrdiff_t tcg_splitwx_diff;

#ifndef CONFIG_TCG_INTERPRETER
tcg_prologue_fn *tcg_qemu_tb_exec;
#endif

static TCGRegSet tcg_target_available_regs[TCG_TYPE_COUNT];
static TCGRegSet tcg_target_call_clobber_regs;
/*
 * The registers a guest memory access's slow path clobbers, if the
 * backend's slow path saves the rest of the call-clobbered registers that
 * hold values (TCGLabelQemuLdst.save_regs); by default, all of them.
 */
static TCGRegSet tcg_target_ldst_clobber_regs;
/*
 * The backend's guest access slow paths store the dirty globals listed in
 * TCGLabelQemuLdst.wb before their call, and save every call-clobbered
 * register in save_regs except the access's outputs (tcg_lazysync).
 */
static bool tcg_target_ldst_writeback;

#if TCG_TARGET_INSN_UNIT_SIZE == 1
static __attribute__((unused)) inline void tcg_out8(TCGContext *s, uint8_t v)
{
    *s->code_ptr++ = v;
}

static __attribute__((unused)) inline void tcg_patch8(tcg_insn_unit *p,
                                                      uint8_t v)
{
    *p = v;
}
#endif

#if TCG_TARGET_INSN_UNIT_SIZE <= 2
static __attribute__((unused)) inline void tcg_out16(TCGContext *s, uint16_t v)
{
    if (TCG_TARGET_INSN_UNIT_SIZE == 2) {
        *s->code_ptr++ = v;
    } else {
        tcg_insn_unit *p = s->code_ptr;
        memcpy(p, &v, sizeof(v));
        s->code_ptr = p + (2 / TCG_TARGET_INSN_UNIT_SIZE);
    }
}

static __attribute__((unused)) inline void tcg_patch16(tcg_insn_unit *p,
                                                       uint16_t v)
{
    if (TCG_TARGET_INSN_UNIT_SIZE == 2) {
        *p = v;
    } else {
        memcpy(p, &v, sizeof(v));
    }
}
#endif

#if TCG_TARGET_INSN_UNIT_SIZE <= 4
static __attribute__((unused)) inline void tcg_out32(TCGContext *s, uint32_t v)
{
    if (TCG_TARGET_INSN_UNIT_SIZE == 4) {
        *s->code_ptr++ = v;
    } else {
        tcg_insn_unit *p = s->code_ptr;
        memcpy(p, &v, sizeof(v));
        s->code_ptr = p + (4 / TCG_TARGET_INSN_UNIT_SIZE);
    }
}

static __attribute__((unused)) inline void tcg_patch32(tcg_insn_unit *p,
                                                       uint32_t v)
{
    if (TCG_TARGET_INSN_UNIT_SIZE == 4) {
        *p = v;
    } else {
        memcpy(p, &v, sizeof(v));
    }
}
#endif

#if TCG_TARGET_INSN_UNIT_SIZE <= 8
static __attribute__((unused)) inline void tcg_out64(TCGContext *s, uint64_t v)
{
    if (TCG_TARGET_INSN_UNIT_SIZE == 8) {
        *s->code_ptr++ = v;
    } else {
        tcg_insn_unit *p = s->code_ptr;
        memcpy(p, &v, sizeof(v));
        s->code_ptr = p + (8 / TCG_TARGET_INSN_UNIT_SIZE);
    }
}

static __attribute__((unused)) inline void tcg_patch64(tcg_insn_unit *p,
                                                       uint64_t v)
{
    if (TCG_TARGET_INSN_UNIT_SIZE == 8) {
        *p = v;
    } else {
        memcpy(p, &v, sizeof(v));
    }
}
#endif

/* label relocation processing */

static void tcg_out_reloc(TCGContext *s, tcg_insn_unit *code_ptr, int type,
                          TCGLabel *l, intptr_t addend)
{
    TCGRelocation *r = tcg_malloc(sizeof(TCGRelocation));

    r->type = type;
    r->ptr = code_ptr;
    r->addend = addend;
    QSIMPLEQ_INSERT_TAIL(&l->relocs, r, next);
}

static void tcg_out_label(TCGContext *s, TCGLabel *l)
{
    tcg_debug_assert(!l->has_value);
    l->has_value = 1;
    l->u.value_ptr = tcg_splitwx_to_rx(s->code_ptr);
}

TCGLabel *gen_new_label(void)
{
    TCGContext *s = tcg_ctx;
    TCGLabel *l = tcg_malloc(sizeof(TCGLabel));

    memset(l, 0, sizeof(TCGLabel));
    l->id = s->nb_labels++;
    QSIMPLEQ_INIT(&l->branches);
    QSIMPLEQ_INIT(&l->relocs);

    QSIMPLEQ_INSERT_TAIL(&s->labels, l, next);

    return l;
}

static bool tcg_resolve_relocs(TCGContext *s)
{
    TCGLabel *l;

    QSIMPLEQ_FOREACH(l, &s->labels, next) {
        TCGRelocation *r;
        uintptr_t value = l->u.value;

        QSIMPLEQ_FOREACH(r, &l->relocs, next) {
            if (!patch_reloc(r->ptr, r->type, value, r->addend)) {
                return false;
            }
        }
    }
    return true;
}

static void set_jmp_reset_offset(TCGContext *s, int which)
{
    /*
     * We will check for overflow at the end of the opcode loop in
     * tcg_gen_code, where we bound tcg_current_code_size to UINT16_MAX.
     */
    s->gen_tb->jmp[which].reset_offset = tcg_current_code_size(s);
}

static void G_GNUC_UNUSED set_jmp_insn_offset(TCGContext *s, int which)
{
    /*
     * We will check for overflow at the end of the opcode loop in
     * tcg_gen_code, where we bound tcg_current_code_size to UINT16_MAX.
     */
    s->gen_tb->jmp[which].insn_offset = tcg_current_code_size(s);
}

static uintptr_t G_GNUC_UNUSED get_jmp_target_addr(TCGContext *s, int which)
{
    /*
     * Return the read-execute version of the pointer, for the benefit
     * of any pc-relative addressing mode.
     */
    return (uintptr_t)tcg_splitwx_to_rx(&s->gen_tb->jmp[which].target_addr);
}

static int __attribute__((unused))
tlb_mask_table_ofs(TCGContext *s, int which)
{
    int fi = mmuidx_to_fast_index(which);
    return (offsetof(CPUNegativeOffsetState, tlb.f[fi]) -
            sizeof(CPUNegativeOffsetState));
}

/* Signal overflow, starting over with fewer guest insns. */
static G_NORETURN
void tcg_raise_tb_overflow(TCGContext *s)
{
    siglongjmp(s->jmp_trans, -2);
}

/*
 * Used by tcg_out_movext{1,2} to hold the arguments for tcg_out_movext.
 * By the time we arrive at tcg_out_movext1, @dst is always a TCGReg.
 *
 * However, tcg_out_helper_load_slots reuses this field to hold an
 * argument slot number (which may designate a argument register or an
 * argument stack slot), converting to TCGReg once all arguments that
 * are destined for the stack are processed.
 */
typedef struct TCGMovExtend {
    unsigned dst;
    TCGReg src;
    TCGType dst_type;
    TCGType src_type;
    MemOp src_ext;
} TCGMovExtend;

/**
 * tcg_out_movext -- move and extend
 * @s: tcg context
 * @dst_type: integral type for destination
 * @dst: destination register
 * @src_type: integral type for source
 * @src_ext: extension to apply to source
 * @src: source register
 *
 * Move or extend @src into @dst, depending on @src_ext and the types.
 */
static void tcg_out_movext(TCGContext *s, TCGType dst_type, TCGReg dst,
                           TCGType src_type, MemOp src_ext, TCGReg src)
{
    switch (src_ext) {
    case MO_UB:
        tcg_out_ext8u(s, dst, src);
        break;
    case MO_SB:
        tcg_out_ext8s(s, dst_type, dst, src);
        break;
    case MO_UW:
        tcg_out_ext16u(s, dst, src);
        break;
    case MO_SW:
        tcg_out_ext16s(s, dst_type, dst, src);
        break;
    case MO_UL:
    case MO_SL:
        if (dst_type == TCG_TYPE_I32) {
            if (src_type == TCG_TYPE_I32) {
                tcg_out_mov(s, TCG_TYPE_I32, dst, src);
            } else {
                tcg_out_extrl_i64_i32(s, dst, src);
            }
        } else if (src_type == TCG_TYPE_I32) {
            if (src_ext & MO_SIGN) {
                tcg_out_exts_i32_i64(s, dst, src);
            } else {
                tcg_out_extu_i32_i64(s, dst, src);
            }
        } else {
            if (src_ext & MO_SIGN) {
                tcg_out_ext32s(s, dst, src);
            } else {
                tcg_out_ext32u(s, dst, src);
            }
        }
        break;
    case MO_UQ:
        if (dst_type == TCG_TYPE_I32) {
            tcg_out_extrl_i64_i32(s, dst, src);
        } else {
            tcg_out_mov(s, TCG_TYPE_I64, dst, src);
        }
        break;
    default:
        g_assert_not_reached();
    }
}

/* Minor variations on a theme, using a structure. */
static void tcg_out_movext1_new_src(TCGContext *s, const TCGMovExtend *i,
                                    TCGReg src)
{
    tcg_out_movext(s, i->dst_type, i->dst, i->src_type, i->src_ext, src);
}

static void tcg_out_movext1(TCGContext *s, const TCGMovExtend *i)
{
    tcg_out_movext1_new_src(s, i, i->src);
}

/**
 * tcg_out_movext2 -- move and extend two pair
 * @s: tcg context
 * @i1: first move description
 * @i2: second move description
 * @scratch: temporary register, or -1 for none
 *
 * As tcg_out_movext, for both @i1 and @i2, caring for overlap
 * between the sources and destinations.
 */

static void tcg_out_movext2(TCGContext *s, const TCGMovExtend *i1,
                            const TCGMovExtend *i2, int scratch)
{
    TCGReg src1 = i1->src;
    TCGReg src2 = i2->src;

    if (i1->dst != src2) {
        tcg_out_movext1(s, i1);
        tcg_out_movext1(s, i2);
        return;
    }
    if (i2->dst == src1) {
        TCGType src1_type = i1->src_type;
        TCGType src2_type = i2->src_type;

        if (tcg_out_xchg(s, MAX(src1_type, src2_type), src1, src2)) {
            /* The data is now in the correct registers, now extend. */
            src1 = i2->src;
            src2 = i1->src;
        } else {
            tcg_debug_assert(scratch >= 0);
            tcg_out_mov(s, src1_type, scratch, src1);
            src1 = scratch;
        }
    }
    tcg_out_movext1_new_src(s, i2, src2);
    tcg_out_movext1_new_src(s, i1, src1);
}

/**
 * tcg_out_movext3 -- move and extend three pair
 * @s: tcg context
 * @i1: first move description
 * @i2: second move description
 * @i3: third move description
 * @scratch: temporary register, or -1 for none
 *
 * As tcg_out_movext, for all of @i1, @i2 and @i3, caring for overlap
 * between the sources and destinations.
 */

static void tcg_out_movext3(TCGContext *s, const TCGMovExtend *i1,
                            const TCGMovExtend *i2, const TCGMovExtend *i3,
                            int scratch)
{
    TCGReg src1 = i1->src;
    TCGReg src2 = i2->src;
    TCGReg src3 = i3->src;

    if (i1->dst != src2 && i1->dst != src3) {
        tcg_out_movext1(s, i1);
        tcg_out_movext2(s, i2, i3, scratch);
        return;
    }
    if (i2->dst != src1 && i2->dst != src3) {
        tcg_out_movext1(s, i2);
        tcg_out_movext2(s, i1, i3, scratch);
        return;
    }
    if (i3->dst != src1 && i3->dst != src2) {
        tcg_out_movext1(s, i3);
        tcg_out_movext2(s, i1, i2, scratch);
        return;
    }

    /*
     * There is a cycle.  Since there are only 3 nodes, the cycle is
     * either "clockwise" or "anti-clockwise", and can be solved with
     * a single scratch or two xchg.
     */
    if (i1->dst == src2 && i2->dst == src3 && i3->dst == src1) {
        /* "Clockwise" */
        if (tcg_out_xchg(s, MAX(i1->src_type, i2->src_type), src1, src2)) {
            tcg_out_xchg(s, MAX(i2->src_type, i3->src_type), src2, src3);
            /* The data is now in the correct registers, now extend. */
            tcg_out_movext1_new_src(s, i1, i1->dst);
            tcg_out_movext1_new_src(s, i2, i2->dst);
            tcg_out_movext1_new_src(s, i3, i3->dst);
        } else {
            tcg_debug_assert(scratch >= 0);
            tcg_out_mov(s, i1->src_type, scratch, src1);
            tcg_out_movext1(s, i3);
            tcg_out_movext1(s, i2);
            tcg_out_movext1_new_src(s, i1, scratch);
        }
    } else if (i1->dst == src3 && i2->dst == src1 && i3->dst == src2) {
        /* "Anti-clockwise" */
        if (tcg_out_xchg(s, MAX(i2->src_type, i3->src_type), src2, src3)) {
            tcg_out_xchg(s, MAX(i1->src_type, i2->src_type), src1, src2);
            /* The data is now in the correct registers, now extend. */
            tcg_out_movext1_new_src(s, i1, i1->dst);
            tcg_out_movext1_new_src(s, i2, i2->dst);
            tcg_out_movext1_new_src(s, i3, i3->dst);
        } else {
            tcg_debug_assert(scratch >= 0);
            tcg_out_mov(s, i1->src_type, scratch, src1);
            tcg_out_movext1(s, i2);
            tcg_out_movext1(s, i3);
            tcg_out_movext1_new_src(s, i1, scratch);
        }
    } else {
        g_assert_not_reached();
    }
}

/*
 * Allocate a new TCGLabelQemuLdst entry.
 */

__attribute__((unused))
static TCGLabelQemuLdst *new_ldst_label(TCGContext *s)
{
    TCGLabelQemuLdst *l = tcg_malloc(sizeof(*l));

    memset(l, 0, sizeof(*l));
    l->save_regs = s->ldst_save_regs;
    l->wb = s->ldst_wb;
    l->nb_wb = s->ldst_nb_wb;
    QSIMPLEQ_INSERT_TAIL(&s->ldst_labels, l, next);

    return l;
}

/*
 * Allocate new constant pool entries.
 */

typedef struct TCGLabelPoolData {
    struct TCGLabelPoolData *next;
    tcg_insn_unit *label;
    intptr_t addend;
    int rtype;
    unsigned nlong;
    /* A captured translation: the provenance of a one-word entry. */
    uint8_t cap_kind;
    tcg_target_ulong data[];
} TCGLabelPoolData;

static TCGLabelPoolData *new_pool_alloc(TCGContext *s, int nlong, int rtype,
                                        tcg_insn_unit *label, intptr_t addend)
{
    TCGLabelPoolData *n = tcg_malloc(sizeof(TCGLabelPoolData)
                                     + sizeof(tcg_target_ulong) * nlong);

    n->label = label;
    n->addend = addend;
    n->rtype = rtype;
    n->nlong = nlong;
    n->cap_kind = s->cap_kind > TCG_CAP_ABS ? s->cap_kind : TCG_CAP_NONE;
    return n;
}

static void new_pool_insert(TCGContext *s, TCGLabelPoolData *n)
{
    TCGLabelPoolData *i, **pp;
    int nlong = n->nlong;

    /* Insertion sort on the pool.  */
    for (pp = &s->pool_labels; (i = *pp) != NULL; pp = &i->next) {
        if (nlong > i->nlong) {
            break;
        }
        if (nlong < i->nlong) {
            continue;
        }
        if (memcmp(n->data, i->data, sizeof(tcg_target_ulong) * nlong) >= 0) {
            break;
        }
    }
    n->next = *pp;
    *pp = n;
}

/* The "usual" for generic integer code.  */
__attribute__((unused))
static void new_pool_label(TCGContext *s, tcg_target_ulong d, int rtype,
                           tcg_insn_unit *label, intptr_t addend)
{
    TCGLabelPoolData *n = new_pool_alloc(s, 1, rtype, label, addend);
    n->data[0] = d;
    new_pool_insert(s, n);
}

/* For v64 or v128, depending on the host.  */
__attribute__((unused))
static void new_pool_l2(TCGContext *s, int rtype, tcg_insn_unit *label,
                        intptr_t addend, tcg_target_ulong d0,
                        tcg_target_ulong d1)
{
    TCGLabelPoolData *n = new_pool_alloc(s, 2, rtype, label, addend);
    n->data[0] = d0;
    n->data[1] = d1;
    new_pool_insert(s, n);
}

/* For v128 or v256, depending on the host.  */
__attribute__((unused))
static void new_pool_l4(TCGContext *s, int rtype, tcg_insn_unit *label,
                        intptr_t addend, tcg_target_ulong d0,
                        tcg_target_ulong d1, tcg_target_ulong d2,
                        tcg_target_ulong d3)
{
    TCGLabelPoolData *n = new_pool_alloc(s, 4, rtype, label, addend);
    n->data[0] = d0;
    n->data[1] = d1;
    n->data[2] = d2;
    n->data[3] = d3;
    new_pool_insert(s, n);
}

/* For v256, for 32-bit host.  */
__attribute__((unused))
static void new_pool_l8(TCGContext *s, int rtype, tcg_insn_unit *label,
                        intptr_t addend, tcg_target_ulong d0,
                        tcg_target_ulong d1, tcg_target_ulong d2,
                        tcg_target_ulong d3, tcg_target_ulong d4,
                        tcg_target_ulong d5, tcg_target_ulong d6,
                        tcg_target_ulong d7)
{
    TCGLabelPoolData *n = new_pool_alloc(s, 8, rtype, label, addend);
    n->data[0] = d0;
    n->data[1] = d1;
    n->data[2] = d2;
    n->data[3] = d3;
    n->data[4] = d4;
    n->data[5] = d5;
    n->data[6] = d6;
    n->data[7] = d7;
    new_pool_insert(s, n);
}

/*
 * Generate TB finalization at the end of block
 */

bool tcg_has_smc_check(void)
{
#ifdef TCG_TARGET_HAS_SMC_STORE_TEST
    return cpuinfo & CPUINFO_CRC32;
#else
    return false;
#endif
}

bool tcg_has_smc_store_test(void)
{
#ifdef TCG_TARGET_HAS_SMC_STORE_TEST
    return true;
#else
    return false;
#endif
}

static int tcg_out_ldst_finalize(TCGContext *s)
{
    TCGLabelQemuLdst *lb;

#ifdef TCG_TARGET_HAS_PINNED_ST_PAIRS
    /*
     * System mode: with two slow paths or more, they store the pinned
     * globals by calling one copy of the stores, here at the start of the
     * TB's slow-path code (the code before it ends in a branch).
     */
    s->pin_st_tail = NULL;
    if (tcg_use_softmmu && s->nb_pinned &&
        !QSIMPLEQ_EMPTY(&s->ldst_labels) &&
        QSIMPLEQ_NEXT(QSIMPLEQ_FIRST(&s->ldst_labels), next)) {
        s->pin_st_tail = tcg_splitwx_to_rx(s->code_ptr);
        tcg_out_pinned_st_tail(s);
    }
#endif
    s->smc_hit_tail = s->smc_hit_call = s->smc_hit_pin = NULL;
    /* qemu_ld/st slow paths */
    QSIMPLEQ_FOREACH(lb, &s->ldst_labels, next) {
#ifdef TCG_TARGET_HAS_SMC_STORE_TEST
        if (lb->smc_hit) {
            if (!tcg_out_smc_hit_path(s, lb)) {
                return -2;
            }
        } else
#endif
#ifdef TCG_TARGET_HAS_QEMU_ATOMIC
        if (lb->atomic) {
            if (!tcg_out_qemu_atomic_slow_path(s, lb)) {
                return -2;
            }
        } else
#endif
        if (lb->is_ld
            ? !tcg_out_qemu_ld_slow_path(s, lb)
            : !tcg_out_qemu_st_slow_path(s, lb)) {
            return -2;
        }

        /*
         * Test for (pending) buffer overflow.  The assumption is that any
         * one operation beginning below the high water mark cannot overrun
         * the buffer completely.  Thus we can test for overflow after
         * generating code without having to check during generation.
         */
        if (unlikely((void *)s->code_ptr > s->code_gen_highwater)) {
            return -1;
        }
    }
    return 0;
}

static int tcg_out_pool_finalize(TCGContext *s)
{
    TCGLabelPoolData *p = s->pool_labels;
    TCGLabelPoolData *l = NULL;
    void *a;

    if (p == NULL) {
        return 0;
    }

    /*
     * ??? Round up to qemu_icache_linesize, but then do not round
     * again when allocating the next TranslationBlock structure.
     */
    a = (void *)ROUND_UP((uintptr_t)s->code_ptr,
                         sizeof(tcg_target_ulong) * p->nlong);
    tcg_out_nop_fill(s->code_ptr, (tcg_insn_unit *)a - s->code_ptr);
    s->data_gen_ptr = a;

    for (; p != NULL; p = p->next) {
        size_t size = sizeof(tcg_target_ulong) * p->nlong;
        uintptr_t value;

        if (!l || l->nlong != p->nlong || memcmp(l->data, p->data, size)) {
            if (unlikely(a > s->code_gen_highwater)) {
                return -1;
            }
            memcpy(a, p->data, size);
            if (p->cap_kind != TCG_CAP_NONE) {
                tcg_cap_rec_k(s, a, TCG_CAPF_POOL64, p->cap_kind, 0,
                              p->data[0]);
            }
            a += size;
            l = p;
        } else if (l->cap_kind != p->cap_kind) {
            /* One word for two meanings: it can't be relocated. */
            tcg_cap_fail(s, TCG_CACHE_X_POOL_MIX);
        }

        value = (uintptr_t)tcg_splitwx_to_rx(a) - size;
        if (!patch_reloc(p->label, p->rtype, value, p->addend)) {
            return -2;
        }
    }

    s->code_ptr = a;
    return 0;
}

#define C_PFX1(P, A)                    P##A
#define C_PFX2(P, A, B)                 P##A##_##B
#define C_PFX3(P, A, B, C)              P##A##_##B##_##C
#define C_PFX4(P, A, B, C, D)           P##A##_##B##_##C##_##D
#define C_PFX5(P, A, B, C, D, E)        P##A##_##B##_##C##_##D##_##E
#define C_PFX6(P, A, B, C, D, E, F)     P##A##_##B##_##C##_##D##_##E##_##F

/* Define an enumeration for the various combinations. */

#define C_O0_I1(I1)                     C_PFX1(c_o0_i1_, I1),
#define C_O0_I2(I1, I2)                 C_PFX2(c_o0_i2_, I1, I2),
#define C_O0_I3(I1, I2, I3)             C_PFX3(c_o0_i3_, I1, I2, I3),
#define C_O0_I4(I1, I2, I3, I4)         C_PFX4(c_o0_i4_, I1, I2, I3, I4),

#define C_O1_I0(O1)                     C_PFX1(c_o1_i0_, O1),
#define C_O1_I1(O1, I1)                 C_PFX2(c_o1_i1_, O1, I1),
#define C_O1_I2(O1, I1, I2)             C_PFX3(c_o1_i2_, O1, I1, I2),
#define C_O1_I3(O1, I1, I2, I3)         C_PFX4(c_o1_i3_, O1, I1, I2, I3),
#define C_O1_I4(O1, I1, I2, I3, I4)     C_PFX5(c_o1_i4_, O1, I1, I2, I3, I4),

#define C_N1_I2(O1, I1, I2)             C_PFX3(c_n1_i2_, O1, I1, I2),
#define C_N1_I3(O1, I1, I2, I3)         C_PFX4(c_n1_i3_, O1, I1, I2, I3),
#define C_N1O1_I1(O1, O2, I1)           C_PFX3(c_n1o1_i1_, O1, O2, I1),
#define C_N2_I1(O1, O2, I1)             C_PFX3(c_n2_i1_, O1, O2, I1),

#define C_O2_I1(O1, O2, I1)             C_PFX3(c_o2_i1_, O1, O2, I1),
#define C_O2_I2(O1, O2, I1, I2)         C_PFX4(c_o2_i2_, O1, O2, I1, I2),
#define C_O2_I3(O1, O2, I1, I2, I3)     C_PFX5(c_o2_i3_, O1, O2, I1, I2, I3),
#define C_O2_I4(O1, O2, I1, I2, I3, I4) C_PFX6(c_o2_i4_, O1, O2, I1, I2, I3, I4),
#define C_N1_O1_I4(O1, O2, I1, I2, I3, I4) C_PFX6(c_n1_o1_i4_, O1, O2, I1, I2, I3, I4),

typedef enum {
    C_Dynamic = -2,
    C_NotImplemented = -1,
#include "tcg-target-con-set.h"
} TCGConstraintSetIndex;

static TCGConstraintSetIndex tcg_target_op_def(TCGOpcode, TCGType, unsigned);

#undef C_O0_I1
#undef C_O0_I2
#undef C_O0_I3
#undef C_O0_I4
#undef C_O1_I0
#undef C_O1_I1
#undef C_O1_I2
#undef C_O1_I3
#undef C_O1_I4
#undef C_N1_I2
#undef C_N1_I3
#undef C_N1O1_I1
#undef C_N2_I1
#undef C_O2_I1
#undef C_O2_I2
#undef C_O2_I3
#undef C_O2_I4
#undef C_N1_O1_I4

/* Put all of the constraint sets into an array, indexed by the enum. */

typedef struct TCGConstraintSet {
    uint8_t nb_oargs, nb_iargs;
    const char *args_ct_str[TCG_MAX_OP_ARGS];
} TCGConstraintSet;

#define C_O0_I1(I1)                     { 0, 1, { #I1 } },
#define C_O0_I2(I1, I2)                 { 0, 2, { #I1, #I2 } },
#define C_O0_I3(I1, I2, I3)             { 0, 3, { #I1, #I2, #I3 } },
#define C_O0_I4(I1, I2, I3, I4)         { 0, 4, { #I1, #I2, #I3, #I4 } },

#define C_O1_I0(O1)                     { 1, 0, { #O1 } },
#define C_O1_I1(O1, I1)                 { 1, 1, { #O1, #I1 } },
#define C_O1_I2(O1, I1, I2)             { 1, 2, { #O1, #I1, #I2 } },
#define C_O1_I3(O1, I1, I2, I3)         { 1, 3, { #O1, #I1, #I2, #I3 } },
#define C_O1_I4(O1, I1, I2, I3, I4)     { 1, 4, { #O1, #I1, #I2, #I3, #I4 } },

#define C_N1_I2(O1, I1, I2)             { 1, 2, { "&" #O1, #I1, #I2 } },
#define C_N1_I3(O1, I1, I2, I3)         { 1, 3, { "&" #O1, #I1, #I2, #I3 } },
#define C_N1O1_I1(O1, O2, I1)           { 2, 1, { "&" #O1, #O2, #I1 } },
#define C_N2_I1(O1, O2, I1)             { 2, 1, { "&" #O1, "&" #O2, #I1 } },

#define C_O2_I1(O1, O2, I1)             { 2, 1, { #O1, #O2, #I1 } },
#define C_O2_I2(O1, O2, I1, I2)         { 2, 2, { #O1, #O2, #I1, #I2 } },
#define C_O2_I3(O1, O2, I1, I2, I3)     { 2, 3, { #O1, #O2, #I1, #I2, #I3 } },
#define C_O2_I4(O1, O2, I1, I2, I3, I4) { 2, 4, { #O1, #O2, #I1, #I2, #I3, #I4 } },
#define C_N1_O1_I4(O1, O2, I1, I2, I3, I4) { 2, 4, { "&" #O1, #O2, #I1, #I2, #I3, #I4 } },

static const TCGConstraintSet constraint_sets[] = {
#include "tcg-target-con-set.h"
};

#undef C_O0_I1
#undef C_O0_I2
#undef C_O0_I3
#undef C_O0_I4
#undef C_O1_I0
#undef C_O1_I1
#undef C_O1_I2
#undef C_O1_I3
#undef C_O1_I4
#undef C_N1_I2
#undef C_N1_I3
#undef C_N1O1_I1
#undef C_N2_I1
#undef C_O2_I1
#undef C_O2_I2
#undef C_O2_I3
#undef C_O2_I4
#undef C_N1_O1_I4

/* Expand the enumerator to be returned from tcg_target_op_def(). */

#define C_O0_I1(I1)                     C_PFX1(c_o0_i1_, I1)
#define C_O0_I2(I1, I2)                 C_PFX2(c_o0_i2_, I1, I2)
#define C_O0_I3(I1, I2, I3)             C_PFX3(c_o0_i3_, I1, I2, I3)
#define C_O0_I4(I1, I2, I3, I4)         C_PFX4(c_o0_i4_, I1, I2, I3, I4)

#define C_O1_I0(O1)                     C_PFX1(c_o1_i0_, O1)
#define C_O1_I1(O1, I1)                 C_PFX2(c_o1_i1_, O1, I1)
#define C_O1_I2(O1, I1, I2)             C_PFX3(c_o1_i2_, O1, I1, I2)
#define C_O1_I3(O1, I1, I2, I3)         C_PFX4(c_o1_i3_, O1, I1, I2, I3)
#define C_O1_I4(O1, I1, I2, I3, I4)     C_PFX5(c_o1_i4_, O1, I1, I2, I3, I4)

#define C_N1_I2(O1, I1, I2)             C_PFX3(c_n1_i2_, O1, I1, I2)
#define C_N1_I3(O1, I1, I2, I3)         C_PFX4(c_n1_i3_, O1, I1, I2, I3)
#define C_N1O1_I1(O1, O2, I1)           C_PFX3(c_n1o1_i1_, O1, O2, I1)
#define C_N2_I1(O1, O2, I1)             C_PFX3(c_n2_i1_, O1, O2, I1)

#define C_O2_I1(O1, O2, I1)             C_PFX3(c_o2_i1_, O1, O2, I1)
#define C_O2_I2(O1, O2, I1, I2)         C_PFX4(c_o2_i2_, O1, O2, I1, I2)
#define C_O2_I3(O1, O2, I1, I2, I3)     C_PFX5(c_o2_i3_, O1, O2, I1, I2, I3)
#define C_O2_I4(O1, O2, I1, I2, I3, I4) C_PFX6(c_o2_i4_, O1, O2, I1, I2, I3, I4)
#define C_N1_O1_I4(O1, O2, I1, I2, I3, I4) C_PFX6(c_n1_o1_i4_, O1, O2, I1, I2, I3, I4)

/*
 * TCGOutOp is the base class for a set of structures that describe how
 * to generate code for a given TCGOpcode.
 *
 * @static_constraint:
 *   C_NotImplemented: The TCGOpcode is not supported by the backend.
 *   C_Dynamic:        Use @dynamic_constraint to select a constraint set
 *                     based on any of @type, @flags, or host isa.
 *   Otherwise:        The register allocation constrains for the TCGOpcode.
 *
 * Subclasses of TCGOutOp will define a set of output routines that may
 * be used.  Such routines will often be selected by the set of registers
 * and constants that come out of register allocation.  The set of
 * routines that are provided will guide the set of constraints that are
 * legal.  In particular, assume that tcg_optimize() has done its job in
 * swapping commutative operands and folding operations for which all
 * operands are constant.
 */
typedef struct TCGOutOp {
    TCGConstraintSetIndex static_constraint;
    TCGConstraintSetIndex (*dynamic_constraint)(TCGType type, unsigned flags);
} TCGOutOp;

typedef struct TCGOutOpAddSubCarry {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type,
                    TCGReg a0, TCGReg a1, TCGReg a2);
    void (*out_rri)(TCGContext *s, TCGType type,
                    TCGReg a0, TCGReg a1, tcg_target_long a2);
    void (*out_rir)(TCGContext *s, TCGType type,
                    TCGReg a0, tcg_target_long a1, TCGReg a2);
    void (*out_rii)(TCGContext *s, TCGType type,
                    TCGReg a0, tcg_target_long a1, tcg_target_long a2);
} TCGOutOpAddSubCarry;

typedef struct TCGOutOpBinary {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type,
                    TCGReg a0, TCGReg a1, TCGReg a2);
    void (*out_rri)(TCGContext *s, TCGType type,
                    TCGReg a0, TCGReg a1, tcg_target_long a2);
} TCGOutOpBinary;

typedef struct TCGOutOpBrcond {
    TCGOutOp base;
    void (*out_rr)(TCGContext *s, TCGType type, TCGCond cond,
                   TCGReg a1, TCGReg a2, TCGLabel *label);
    void (*out_ri)(TCGContext *s, TCGType type, TCGCond cond,
                   TCGReg a1, tcg_target_long a2, TCGLabel *label);
} TCGOutOpBrcond;

typedef struct TCGOutOpBswap {
    TCGOutOp base;
    void (*out_rr)(TCGContext *s, TCGType type,
                   TCGReg a0, TCGReg a1, unsigned flags);
} TCGOutOpBswap;

typedef struct TCGOutOpCrc32c {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                    TCGReg a2, MemOp size);
} TCGOutOpCrc32c;

typedef struct TCGOutOpDeposit {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                    TCGReg a2, unsigned ofs, unsigned len);
    void (*out_rri)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                    tcg_target_long a2, unsigned ofs, unsigned len);
    void (*out_rzr)(TCGContext *s, TCGType type, TCGReg a0,
                    TCGReg a2, unsigned ofs, unsigned len);
} TCGOutOpDeposit;

typedef struct TCGOutOpDivRem {
    TCGOutOp base;
    void (*out_rr01r)(TCGContext *s, TCGType type,
                      TCGReg a0, TCGReg a1, TCGReg a4);
} TCGOutOpDivRem;

typedef struct TCGOutOpExtract {
    TCGOutOp base;
    void (*out_rr)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                   unsigned ofs, unsigned len);
} TCGOutOpExtract;

typedef struct TCGOutOpExtract2 {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                    TCGReg a2, unsigned shr);
} TCGOutOpExtract2;

typedef struct TCGOutOpLoad {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg dest,
                TCGReg base, intptr_t offset);
} TCGOutOpLoad;

typedef struct TCGOutOpMovcond {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGCond cond,
                TCGReg ret, TCGReg c1, TCGArg c2, bool const_c2,
                TCGArg vt, bool const_vt, TCGArg vf, bool consf_vf);
} TCGOutOpMovcond;

typedef struct TCGOutOpMul2 {
    TCGOutOp base;
    void (*out_rrrr)(TCGContext *s, TCGType type,
                     TCGReg a0, TCGReg a1, TCGReg a2, TCGReg a3);
} TCGOutOpMul2;

typedef struct TCGOutOpQemuLdSt {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg dest,
                TCGReg addr, MemOpIdx oi);
} TCGOutOpQemuLdSt;

/*
 * qemu_ld_x, qemu_st_x: the guest address is @base + (@index << shift), or
 * @base + offset with @index the constant 0 (tcg_ldst_x_arg).
 */
typedef struct TCGOutOpQemuLdStX {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg data, TCGReg base,
                TCGReg index, bool index_zero, TCGArg arg);
} TCGOutOpQemuLdStX;

/*
 * qemu_atomic: @ret = the old value at @addr, updated with @val by @aop
 * (TCGAtomicOp); for TCG_ATOMIC_CMPXCHG, only if it equals @cmp.
 */
typedef struct TCGOutOpQemuAtomic {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg ret, TCGReg val,
                TCGReg cmp, TCGReg addr, MemOpIdx oi, TCGAtomicOp aop);
} TCGOutOpQemuAtomic;

typedef struct TCGOutOpQemuLdSt2 {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg dlo, TCGReg dhi,
                TCGReg addr, MemOpIdx oi);
} TCGOutOpQemuLdSt2;

typedef struct TCGOutOpHostCounter {
    TCGOutOp base;
    void (*out_r)(TCGContext *s, TCGReg a0, bool ordered);
} TCGOutOpHostCounter;

typedef struct TCGOutOpUnary {
    TCGOutOp base;
    void (*out_rr)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1);
} TCGOutOpUnary;

typedef struct TCGOutOpSetcond {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type, TCGCond cond,
                    TCGReg ret, TCGReg a1, TCGReg a2);
    void (*out_rri)(TCGContext *s, TCGType type, TCGCond cond,
                    TCGReg ret, TCGReg a1, tcg_target_long a2);
} TCGOutOpSetcond;

typedef struct TCGOutOpStore {
    TCGOutOp base;
    void (*out_r)(TCGContext *s, TCGType type, TCGReg data,
                  TCGReg base, intptr_t offset);
    void (*out_i)(TCGContext *s, TCGType type, tcg_target_long data,
                  TCGReg base, intptr_t offset);
} TCGOutOpStore;

typedef struct TCGOutOpNzcvBinary {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                    TCGReg a2, unsigned flags);
    void (*out_rri)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                    tcg_target_long a2, unsigned flags);
} TCGOutOpNzcvBinary;

typedef struct TCGOutOpNzcvSetcond {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg ret, int acond, bool neg);
} TCGOutOpNzcvSetcond;

typedef struct TCGOutOpNzcvMovcond {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg ret, int acond,
                TCGReg vt, TCGReg vf);
} TCGOutOpNzcvMovcond;

typedef struct TCGOutOpSubtract {
    TCGOutOp base;
    void (*out_rrr)(TCGContext *s, TCGType type,
                    TCGReg a0, TCGReg a1, TCGReg a2);
    void (*out_rir)(TCGContext *s, TCGType type,
                    TCGReg a0, tcg_target_long a1, TCGReg a2);
} TCGOutOpSubtract;

typedef struct TCGOutOpLea {
    TCGOutOp base;
    void (*out)(TCGContext *s, TCGType type, TCGReg a0, TCGReg a1,
                TCGReg a2, unsigned sh, tcg_target_long imm);
} TCGOutOpLea;

static void tcg_out_pinned_st(TCGContext *s);
static void tcg_out_pinned_ld(TCGContext *s);
static void tcg_out_pinned_clobbered(TCGContext *s, bool store,
                                     unsigned flags);
static void tcg_out_boundary_ldst(TCGContext *s, bool load);

#include "tcg-target.c.inc"

#ifndef TCG_TARGET_HAS_NZCV
static const TCGOutOpNzcvBinary outop_nzcv_add = {
    .base.static_constraint = C_NotImplemented,
};
static const TCGOutOpNzcvBinary outop_nzcv_sub = {
    .base.static_constraint = C_NotImplemented,
};
static const TCGOutOpNzcvBinary outop_nzcv_and = {
    .base.static_constraint = C_NotImplemented,
};
static const TCGOutOpNzcvSetcond outop_nzcv_setcond = {
    .base.static_constraint = C_NotImplemented,
};
static const TCGOutOpNzcvMovcond outop_nzcv_movcond = {
    .base.static_constraint = C_NotImplemented,
};

static void tcg_out_nzcv_brcond(TCGContext *s, int acond, TCGLabel *l)
{
    g_assert_not_reached();
}

static bool tcg_target_insn_sets_nzcv(const void *insn)
{
    return true;
}
#endif

bool tcg_insn_is_acqrel_ldst(uintptr_t pc)
{
#ifdef TCG_TARGET_ACQREL_LDST_INSN
    return tcg_target_insn_is_acqrel_ldst(*(const uint32_t *)pc);
#else
    return false;
#endif
}

bool tcg_tso_fault;

bool tcg_tso_fault_supported(void)
{
#ifdef TCG_TARGET_HAS_TSO_FAULT_PATH
    static int probed;

    if (!probed) {
        probed = tcg_target_tso_fault_probe() ? 1 : -1;
    }
    return probed > 0;
#else
    return false;
#endif
}

bool tcg_tso_fault_resume(void *puc)
{
#ifdef TCG_TARGET_HAS_TSO_FAULT_PATH
    uintptr_t pc, path;

    if (!tcg_tso_fault) {
        return false;
    }
    pc = tcg_target_signal_pc(puc);
    if (!in_code_gen_buffer((void *)(pc - tcg_splitwx_diff - 8)) ||
        !in_code_gen_buffer((void *)(pc - tcg_splitwx_diff)) ||
        !tcg_insn_is_acqrel_ldst(pc)) {
        return false;
    }
    path = tcg_target_tso_fault_path(pc);
    if (!path) {
        return false;
    }
    tcg_target_set_signal_pc(puc, path);
    return true;
#else
    return false;
#endif
}

#ifndef TCG_TARGET_NB_PIN_REGS
#define TCG_TARGET_NB_PIN_REGS 0
static const TCGReg tcg_target_pin_regs[1];
#endif
#ifndef TCG_TARGET_NB_PIN_VREGS
#define TCG_TARGET_NB_PIN_VREGS 0
static const TCGReg tcg_target_pin_vregs[1];
#endif
#ifndef TCG_TARGET_NB_PIN_REGS_SYSTEM
#define TCG_TARGET_NB_PIN_REGS_SYSTEM 0
#endif

#ifndef TCG_TARGET_NB_BOUNDARY_REGS
#define TCG_TARGET_NB_BOUNDARY_REGS 0
static const TCGReg tcg_target_boundary_regs[1];
#endif

/*
 * Make @ts a boundary global: at every TB boundary it is in its host
 * register, not in memory (TCGContext.boundary).  Only with tcg_pin_user,
 * whose prologue and epilogue load and store it, and whose fault handling
 * finds dirty globals in registers (tcg_lazysync).  False if the backend
 * has no register for it.
 */
bool tcg_boundary_global_add(TCGTemp *ts)
{
    TCGContext *s = tcg_ctx;

    if (tcg_use_softmmu || !tcg_pin_user || !tcg_lazysync_user ||
        s->nb_boundary >= MIN(TCG_TARGET_NB_BOUNDARY_REGS,
                              ARRAY_SIZE(s->boundary))) {
        return false;
    }
    tcg_debug_assert(ts->kind == TEMP_GLOBAL && !ts->indirect_reg &&
                     !ts->pinned && ts->mem_base->kind == TEMP_FIXED &&
                     (ts->base_type == TCG_TYPE_I32 ||
                      ts->base_type == TCG_TYPE_I64));
    tcg_debug_assert(!tcg_regset_test_reg(s->reserved_regs,
                     tcg_target_boundary_regs[s->nb_boundary]));
    s->boundary[s->nb_boundary++] = ts;
    ts->boundary = s->nb_boundary;
    return true;
}

static TCGReg temp_boundary_reg(const TCGTemp *ts)
{
    return tcg_target_boundary_regs[ts->boundary - 1];
}

/* The prologue loads the boundary globals (@load), the epilogue stores. */
static void G_GNUC_UNUSED tcg_out_boundary_ldst(TCGContext *s, bool load)
{
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];

        if (load) {
            tcg_out_ld(s, ts->type, temp_boundary_reg(ts), ts->mem_base->reg,
                       ts->mem_offset);
        } else {
            tcg_out_st(s, ts->type, temp_boundary_reg(ts), ts->mem_base->reg,
                       ts->mem_offset);
        }
    }
}

bool tcg_pin_system_ok(void)
{
    return TCG_TARGET_NB_PIN_REGS_SYSTEM > 0;
}

bool tcg_temp_pin(TCGTemp *ts)
{
    TCGContext *s = tcg_ctx;
    bool vec = ts->base_type >= TCG_TYPE_V64;
    int nb_int = s->nb_pinned - s->nb_pinned_vec;
    TCGReg reg;

    QEMU_BUILD_BUG_ON(ARRAY_SIZE(s->pinned) > 64);
    if (!tcg_pin_user || s->nb_pinned >= ARRAY_SIZE(s->pinned)) {
        return false;
    }
    /* System mode: callee-saved registers only (calls keep them), no vectors. */
    if (tcg_use_softmmu &&
        (vec || nb_int >= TCG_TARGET_NB_PIN_REGS_SYSTEM)) {
        return false;
    }
    tcg_debug_assert(ts->kind == TEMP_GLOBAL && !ts->indirect_reg &&
                     ts->mem_base->kind == TEMP_FIXED);
    if (vec) {
        if (ts->base_type != TCG_TYPE_V128 ||
            s->nb_pinned_vec >= TCG_TARGET_NB_PIN_VREGS) {
            return false;
        }
        tcg_debug_assert(ts->env_alias);
        if (!s->nb_pinned_vec) {
            s->pinned_vec_lo = ts->mem_offset;
            s->pinned_vec_hi = ts->mem_offset + 16;
        }
        s->pinned_vec_lo = MIN(s->pinned_vec_lo, ts->mem_offset);
        s->pinned_vec_hi = MAX(s->pinned_vec_hi, ts->mem_offset + 16);
        reg = tcg_target_pin_vregs[s->nb_pinned_vec++];
    } else {
        if (nb_int >= TCG_TARGET_NB_PIN_REGS) {
            return false;
        }
        reg = tcg_target_pin_regs[nb_int];
    }
    ts->kind = TEMP_FIXED;
    ts->pinned = 1;
    ts->pinned_idx = s->nb_pinned;
    ts->reg = reg;
    ts->val_type = TEMP_VAL_REG;
    tcg_regset_set_reg(s->reserved_regs, ts->reg);
    s->pinned[s->nb_pinned++] = ts;
    return true;
}

/*
 * The host register that holds the global at env offset @offset across
 * TBs (tcg_temp_pin), or -1 if it isn't pinned.
 */
int tcg_pinned_reg(intptr_t offset)
{
    const TCGContext *s = &tcg_init_ctx;

    for (int i = 0; i < s->nb_pinned; i++) {
        const TCGTemp *ts = s->pinned[i];

        if (ts->mem_base->reg == TCG_AREG0 && ts->mem_offset == offset) {
            return ts->reg;
        }
    }
    return -1;
}

/* Store every pinned global to its env slot. */
static void tcg_out_pinned_st(TCGContext *s)
{
#ifdef TCG_TARGET_HAS_PINNED_ST_PAIRS
    if (tcg_use_softmmu) {
        tcg_out_pinned_st_pairs(s);
        return;
    }
#endif
    for (int i = 0; i < s->nb_pinned; i++) {
        TCGTemp *ts = s->pinned[i];

        tcg_out_st(s, ts->type, ts->reg, ts->mem_base->reg, ts->mem_offset);
    }
}

/* Load every pinned global from its env slot. */
static void tcg_out_pinned_ld(TCGContext *s)
{
    for (int i = 0; i < s->nb_pinned; i++) {
        TCGTemp *ts = s->pinned[i];

        tcg_out_ld(s, ts->type, ts->reg, ts->mem_base->reg, ts->mem_offset);
    }
}

/*
 * Store (@store) or load the pinned globals in registers that a call
 * clobbers, to or from their env slots: around calls out of generated
 * code that don't otherwise store or load them.  Calling conventions
 * preserve at most part of a vector register (AArch64: the low 64 bits
 * of v8-v15), so every call clobbers the pinned vector globals, unless
 * its @flags include TCG_CALL_NO_VREG.
 */
static void tcg_out_pinned_clobbered(TCGContext *s, bool store,
                                     unsigned flags)
{
    for (int i = 0; i < s->nb_pinned; i++) {
        TCGTemp *ts = s->pinned[i];

        if (ts->type == TCG_TYPE_V128 ? flags & TCG_CALL_NO_VREG
            : !tcg_regset_test_reg(tcg_target_call_clobber_regs, ts->reg)) {
            continue;
        }
        if (store) {
            tcg_out_st(s, ts->type, ts->reg, ts->mem_base->reg,
                       ts->mem_offset);
        } else {
            tcg_out_ld(s, ts->type, ts->reg, ts->mem_base->reg,
                       ts->mem_offset);
        }
    }
}

void tcg_pinned_unwind(const uint64_t (*regs)[2], int nregs)
{
    TCGContext *s = tcg_ctx;

    for (int i = 0; i < s->nb_pinned; i++) {
        TCGTemp *ts = s->pinned[i];
        TCGReg base = ts->mem_base->reg;
        void *dst;

        if (ts->reg >= nregs || base >= nregs) {
            continue;
        }
        dst = (void *)(uintptr_t)(regs[base][0] + ts->mem_offset);
        if (ts->type == TCG_TYPE_V128) {
            memcpy(dst, regs[ts->reg], 16);
        } else if (ts->type == TCG_TYPE_I32) {
            *(uint32_t *)dst = regs[ts->reg][0];
        } else {
            *(uint64_t *)dst = regs[ts->reg][0];
        }
    }
}

#ifndef TCG_TARGET_HAS_host_counter
static const TCGOutOpHostCounter outop_host_counter = {
    .base.static_constraint = C_NotImplemented,
};
#endif

#ifndef TCG_TARGET_HAS_SPIN_HINT
static void tcg_out_spin_hint(TCGContext *s)
{
}
#endif

#ifndef TCG_TARGET_HAS_NEW_JMP_RESET
void tb_target_reset_new_jmp(const TranslationBlock *tb, int n,
                             uintptr_t jmp_rx, uintptr_t jmp_rw)
{
    tb_target_set_jmp_target(tb, n, jmp_rx, jmp_rw);
}
#endif

#ifndef TCG_TARGET_HAS_RETSTACK
static void tcg_out_ret_cancel(TCGContext *s)
{
    g_assert_not_reached();
}
#endif

#ifndef TCG_TARGET_HAS_QEMU_ATOMIC
static const TCGOutOpQemuAtomic outop_qemu_atomic = {
    .base.static_constraint = C_NotImplemented,
};
#endif

#ifndef TCG_TARGET_HAS_LDST_X
static const TCGOutOpQemuLdStX outop_qemu_ld_x = {
    .base.static_constraint = C_NotImplemented,
};
static const TCGOutOpQemuLdStX outop_qemu_st_x = {
    .base.static_constraint = C_NotImplemented,
};
#endif

#ifndef CONFIG_TCG_INTERPRETER
/* Validate CPUTLBDescFast placement. */
QEMU_BUILD_BUG_ON((int)(offsetof(CPUNegativeOffsetState, tlb.f[0]) -
                        sizeof(CPUNegativeOffsetState))
                  < MIN_TLB_MASK_TABLE_OFS);
#endif

/*
 * We require these functions for slow-path function calls.
 * Adapt them generically for opcode output.
 */

static void tgen_exts_i32_i64(TCGContext *s, TCGType t, TCGReg a0, TCGReg a1)
{
    tcg_out_exts_i32_i64(s, a0, a1);
}

static const TCGOutOpUnary outop_exts_i32_i64 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_exts_i32_i64,
};

static void tgen_extu_i32_i64(TCGContext *s, TCGType t, TCGReg a0, TCGReg a1)
{
    tcg_out_extu_i32_i64(s, a0, a1);
}

static const TCGOutOpUnary outop_extu_i32_i64 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = tgen_extu_i32_i64,
};

static void tgen_extrl_i64_i32(TCGContext *s, TCGType t, TCGReg a0, TCGReg a1)
{
    tcg_out_extrl_i64_i32(s, a0, a1);
}

static const TCGOutOpUnary outop_extrl_i64_i32 = {
    .base.static_constraint = C_O1_I1(r, r),
    .out_rr = TCG_TARGET_HAS_extr_i64_i32 ? tgen_extrl_i64_i32 : NULL,
};

static const TCGOutOp outop_goto_ptr = {
    .static_constraint = C_O0_I1(r),
};

#ifdef TCG_TARGET_HAS_RETSTACK
static const TCGOutOp outop_retstack = {
    .static_constraint = C_O0_I1(r),
};
#endif

bool tcg_sysret_supported(void)
{
#ifdef TCG_TARGET_HAS_RETSTACK_ENV
    return true;
#else
    return false;
#endif
}

#ifndef TCG_TARGET_HAS_RETSTACK
static const TCGOutOp outop_retstack = {
    .static_constraint = C_NotImplemented,
};

bool tcg_retstack_access(uintptr_t pc)
{
    return false;
}
#endif

static const TCGOutOpLoad outop_ld = {
    .base.static_constraint = C_O1_I1(r, r),
    .out = tcg_out_ld,
};

/*
 * Register V as the TCGOutOp for O.
 * This verifies that V is of type T, otherwise give a nice compiler error.
 * This prevents trivial mistakes within each arch/tcg-target.c.inc.
 */
#define OUTOP(O, T, V)  [O] = _Generic(V, T: &V.base)

/* Register allocation descriptions for every TCGOpcode. */
static const TCGOutOp * const all_outop[NB_OPS] = {
    OUTOP(INDEX_op_add, TCGOutOpBinary, outop_add),
    OUTOP(INDEX_op_addr_dep, TCGOutOpBinary, outop_addr_dep),
    /* addc1o is implemented with set_carry + addcio */
    OUTOP(INDEX_op_addc1o, TCGOutOpBinary, outop_addcio),
    OUTOP(INDEX_op_addci, TCGOutOpAddSubCarry, outop_addci),
    OUTOP(INDEX_op_addcio, TCGOutOpBinary, outop_addcio),
    OUTOP(INDEX_op_addco, TCGOutOpBinary, outop_addco),
    OUTOP(INDEX_op_and, TCGOutOpBinary, outop_and),
    OUTOP(INDEX_op_andc, TCGOutOpBinary, outop_andc),
    OUTOP(INDEX_op_brcond, TCGOutOpBrcond, outop_brcond),
    OUTOP(INDEX_op_bswap16, TCGOutOpBswap, outop_bswap16),
    OUTOP(INDEX_op_bswap32, TCGOutOpBswap, outop_bswap32),
    OUTOP(INDEX_op_bswap64, TCGOutOpUnary, outop_bswap64),
    OUTOP(INDEX_op_clz, TCGOutOpBinary, outop_clz),
    OUTOP(INDEX_op_crc32c, TCGOutOpCrc32c, outop_crc32c),
    OUTOP(INDEX_op_ctpop, TCGOutOpUnary, outop_ctpop),
    OUTOP(INDEX_op_host_counter, TCGOutOpHostCounter, outop_host_counter),
    OUTOP(INDEX_op_ctz, TCGOutOpBinary, outop_ctz),
    OUTOP(INDEX_op_deposit, TCGOutOpDeposit, outop_deposit),
    OUTOP(INDEX_op_divs, TCGOutOpBinary, outop_divs),
    OUTOP(INDEX_op_divs2, TCGOutOpDivRem, outop_divs2),
    OUTOP(INDEX_op_divu, TCGOutOpBinary, outop_divu),
    OUTOP(INDEX_op_divu2, TCGOutOpDivRem, outop_divu2),
    OUTOP(INDEX_op_eqv, TCGOutOpBinary, outop_eqv),
    OUTOP(INDEX_op_extract, TCGOutOpExtract, outop_extract),
    OUTOP(INDEX_op_extract2, TCGOutOpExtract2, outop_extract2),
    OUTOP(INDEX_op_ext_i32_i64, TCGOutOpUnary, outop_exts_i32_i64),
    OUTOP(INDEX_op_extrh_i64_i32, TCGOutOpUnary, outop_extrh_i64_i32),
    OUTOP(INDEX_op_extrl_i64_i32, TCGOutOpUnary, outop_extrl_i64_i32),
    OUTOP(INDEX_op_extu_i32_i64, TCGOutOpUnary, outop_extu_i32_i64),
    OUTOP(INDEX_op_ld, TCGOutOpLoad, outop_ld),
    OUTOP(INDEX_op_ld8s, TCGOutOpLoad, outop_ld8s),
    OUTOP(INDEX_op_ld8u, TCGOutOpLoad, outop_ld8u),
    OUTOP(INDEX_op_ld16s, TCGOutOpLoad, outop_ld16s),
    OUTOP(INDEX_op_ld16u, TCGOutOpLoad, outop_ld16u),
    OUTOP(INDEX_op_ld32s, TCGOutOpLoad, outop_ld32s),
    OUTOP(INDEX_op_ld32u, TCGOutOpLoad, outop_ld32u),
    OUTOP(INDEX_op_lea, TCGOutOpLea, outop_lea),
    OUTOP(INDEX_op_movcond, TCGOutOpMovcond, outop_movcond),
    OUTOP(INDEX_op_mul, TCGOutOpBinary, outop_mul),
    OUTOP(INDEX_op_muls2, TCGOutOpMul2, outop_muls2),
    OUTOP(INDEX_op_mulsh, TCGOutOpBinary, outop_mulsh),
    OUTOP(INDEX_op_mulu2, TCGOutOpMul2, outop_mulu2),
    OUTOP(INDEX_op_muluh, TCGOutOpBinary, outop_muluh),
    OUTOP(INDEX_op_nand, TCGOutOpBinary, outop_nand),
    OUTOP(INDEX_op_neg, TCGOutOpUnary, outop_neg),
    OUTOP(INDEX_op_negsetcond, TCGOutOpSetcond, outop_negsetcond),
    OUTOP(INDEX_op_nor, TCGOutOpBinary, outop_nor),
    OUTOP(INDEX_op_not, TCGOutOpUnary, outop_not),
    OUTOP(INDEX_op_or, TCGOutOpBinary, outop_or),
    OUTOP(INDEX_op_orc, TCGOutOpBinary, outop_orc),
    OUTOP(INDEX_op_qemu_ld, TCGOutOpQemuLdSt, outop_qemu_ld),
    OUTOP(INDEX_op_qemu_ld2, TCGOutOpQemuLdSt2, outop_qemu_ld2),
    OUTOP(INDEX_op_qemu_st, TCGOutOpQemuLdSt, outop_qemu_st),
    OUTOP(INDEX_op_qemu_ld_x, TCGOutOpQemuLdStX, outop_qemu_ld_x),
    OUTOP(INDEX_op_qemu_st_x, TCGOutOpQemuLdStX, outop_qemu_st_x),
    OUTOP(INDEX_op_qemu_atomic, TCGOutOpQemuAtomic, outop_qemu_atomic),
    OUTOP(INDEX_op_qemu_st2, TCGOutOpQemuLdSt2, outop_qemu_st2),
    OUTOP(INDEX_op_rems, TCGOutOpBinary, outop_rems),
    OUTOP(INDEX_op_remu, TCGOutOpBinary, outop_remu),
    OUTOP(INDEX_op_revbit8, TCGOutOpUnary, outop_revbit8),
    OUTOP(INDEX_op_revbit32, TCGOutOpBswap, outop_revbit32),
    OUTOP(INDEX_op_revbit64, TCGOutOpUnary, outop_revbit64),
    OUTOP(INDEX_op_rotl, TCGOutOpBinary, outop_rotl),
    OUTOP(INDEX_op_rotr, TCGOutOpBinary, outop_rotr),
    OUTOP(INDEX_op_sar, TCGOutOpBinary, outop_sar),
    OUTOP(INDEX_op_setcond, TCGOutOpSetcond, outop_setcond),
    OUTOP(INDEX_op_sextract, TCGOutOpExtract, outop_sextract),
    OUTOP(INDEX_op_shl, TCGOutOpBinary, outop_shl),
    OUTOP(INDEX_op_shr, TCGOutOpBinary, outop_shr),
    OUTOP(INDEX_op_smax, TCGOutOpBinary, outop_smax),
    OUTOP(INDEX_op_smin, TCGOutOpBinary, outop_smin),
    OUTOP(INDEX_op_st, TCGOutOpStore, outop_st),
    OUTOP(INDEX_op_st8, TCGOutOpStore, outop_st8),
    OUTOP(INDEX_op_st16, TCGOutOpStore, outop_st16),
    OUTOP(INDEX_op_st32, TCGOutOpStore, outop_st),
    OUTOP(INDEX_op_sub, TCGOutOpSubtract, outop_sub),
    /* subb1o is implemented with set_borrow + subbio */
    OUTOP(INDEX_op_subb1o, TCGOutOpAddSubCarry, outop_subbio),
    OUTOP(INDEX_op_subbi, TCGOutOpAddSubCarry, outop_subbi),
    OUTOP(INDEX_op_subbio, TCGOutOpAddSubCarry, outop_subbio),
    OUTOP(INDEX_op_nzcv_add, TCGOutOpNzcvBinary, outop_nzcv_add),
    OUTOP(INDEX_op_nzcv_sub, TCGOutOpNzcvBinary, outop_nzcv_sub),
    OUTOP(INDEX_op_nzcv_and, TCGOutOpNzcvBinary, outop_nzcv_and),
    OUTOP(INDEX_op_nzcv_setcond, TCGOutOpNzcvSetcond, outop_nzcv_setcond),
    OUTOP(INDEX_op_nzcv_movcond, TCGOutOpNzcvMovcond, outop_nzcv_movcond),
    OUTOP(INDEX_op_subbo, TCGOutOpAddSubCarry, outop_subbo),
    OUTOP(INDEX_op_umax, TCGOutOpBinary, outop_umax),
    OUTOP(INDEX_op_umin, TCGOutOpBinary, outop_umin),
    OUTOP(INDEX_op_xor, TCGOutOpBinary, outop_xor),

    [INDEX_op_goto_ptr] = &outop_goto_ptr,
    [INDEX_op_push_ret] = &outop_retstack,
    [INDEX_op_call_ptr] = &outop_retstack,
    [INDEX_op_ret_tb] = &outop_retstack,
};

#undef OUTOP

/*
 * All TCG threads except the parent (i.e. the one that called tcg_context_init
 * and registered the target's TCG globals) must register with this function
 * before initiating translation.
 *
 * In user-mode we just point tcg_ctx to tcg_init_ctx. See the documentation
 * of tcg_region_init() for the reasoning behind this.
 *
 * In system-mode each caller registers its context in tcg_ctxs[]. Note that in
 * system-mode tcg_ctxs[] does not track tcg_ctx_init, since the initial context
 * is not used anymore for translation once this function is called.
 *
 * Not tracking tcg_init_ctx in tcg_ctxs[] in system-mode keeps code that
 * iterates over the array (e.g. tcg_code_size() the same for both system/user
 * modes.
 */
#ifdef CONFIG_USER_ONLY
void tcg_register_thread(void)
{
    tcg_ctx = &tcg_init_ctx;
}

/*
 * x-partrans: with more than one translation context, threads translate
 * in parallel, each with a context borrowed for one translation
 * (tcg_ctx_borrow).  The contexts are copies of tcg_init_ctx made at the
 * first borrow, each with its own code region; tcg_ctxs[] lists them.
 * The first takes over tcg_init_ctx's region, after the prologue, and
 * tcg_init_ctx generates no code after that: outside a borrow, tcg_ctx
 * points at it for the read-only uses run time makes of it.
 */
unsigned tcg_partrans;
static uint64_t ctx_free;           /* bit i: tcg_ctxs[i] is free */
static bool ctx_ready;
static QemuMutex ctx_init_lock;
static QemuEvent ctx_returned;
static unsigned ctx_waiters;
static __thread int ctx_last = -1;

/* A pointer into tcg_init_ctx.temps[], as the same temp of @s. */
static TCGTemp *ctx_relink(TCGContext *s, TCGTemp *ts)
{
    ptrdiff_t t;

    if (!ts) {
        return NULL;
    }
    t = ts - tcg_init_ctx.temps;
    tcg_debug_assert(t >= 0 && t < tcg_init_ctx.nb_globals);
    return &s->temps[t];
}

static TCGContext *ctx_clone(void)
{
    TCGContext *s = g_malloc(sizeof(*s));
    unsigned i;

    *s = tcg_init_ctx;
    for (i = 0; i < tcg_init_ctx.nb_globals; ++i) {
        s->temps[i].mem_base = ctx_relink(s, tcg_init_ctx.temps[i].mem_base);
    }
    for (i = 0; i < s->nb_pinned; ++i) {
        s->pinned[i] = ctx_relink(s, tcg_init_ctx.pinned[i]);
    }
    for (i = 0; i < s->nb_boundary; ++i) {
        s->boundary[i] = ctx_relink(s, tcg_init_ctx.boundary[i]);
    }
    for (i = 0; i < s->nb_chain_dead; ++i) {
        s->chain_dead[i] = ctx_relink(s, tcg_init_ctx.chain_dead[i]);
    }
    s->alias_base = ctx_relink(s, tcg_init_ctx.alias_base);
    s->frame_temp = ctx_relink(s, tcg_init_ctx.frame_temp);

    /* Memory a context allocates as it first needs it: its own. */
    s->pool_first = s->pool_current = s->pool_first_large = NULL;
    s->pool_cur = s->pool_end = 0;
    for (i = 0; i < TCG_TYPE_COUNT; ++i) {
        s->const_table[i] = NULL;
    }
    s->smc_buf = s->smc_have = NULL;
    s->smc_buf_size = 0;
    s->cap_bytes = NULL;
    s->cap_span = 0;
    s->cap_ext = NULL;
    s->cap_acq = NULL;
    s->cap_nacq = s->cap_maxacq = 0;
    s->cap_guard = NULL;
    s->cap_nguard = s->cap_maxguard = 0;
    s->cap_rec = NULL;
    s->cap_nrec = s->cap_maxrec = 0;
#ifdef CONFIG_PLUGIN
    s->plugin_tb = NULL;
#endif
    s->gen_tb = NULL;
    s->cache_stats = g_new0(TCGCacheStats, 1);
    memset(s->cache_buf, 0, sizeof(s->cache_buf));
    memset(s->cache_buf_size, 0, sizeof(s->cache_buf_size));
    s->cache_sbuf = NULL;
    return s;
}

static void ctx_pool_init(void)
{
    qemu_mutex_lock(&ctx_init_lock);
    if (!qatomic_read(&ctx_ready)) {
        for (unsigned i = 0; i < tcg_max_ctxs; i++) {
            TCGContext *s = ctx_clone();

            qatomic_set(&tcg_ctxs[i], s);
            qatomic_inc(&tcg_cur_ctxs);
            if (i > 0) {
                tcg_region_thread_initial_alloc(s);
            }
        }
        qatomic_set(&ctx_free, MAKE_64BIT_MASK(0, tcg_max_ctxs));
        qatomic_store_release(&ctx_ready, true);
    }
    qemu_mutex_unlock(&ctx_init_lock);
}

TCGContext *tcg_ctx_borrow(void)
{
    if (tcg_max_ctxs == 1) {
        return tcg_ctx = &tcg_init_ctx;
    }
    if (unlikely(!qatomic_load_acquire(&ctx_ready))) {
        ctx_pool_init();
    }
    for (;;) {
        uint64_t m = qatomic_read(&ctx_free);

        while (m) {
            int i = ctx_last >= 0 && (m & BIT_ULL(ctx_last)) ? ctx_last
                                                              : ctz64(m);
            uint64_t old = qatomic_cmpxchg(&ctx_free, m, m & ~BIT_ULL(i));

            if (old == m) {
                ctx_last = i;
                return tcg_ctx = qatomic_read(&tcg_ctxs[i]);
            }
            m = old;
        }
        qatomic_inc(&ctx_waiters);
        qemu_event_reset(&ctx_returned);
        /* Pairs with tcg_ctx_return's: a return sees us, or we see it. */
        smp_mb();
        if (!qatomic_read(&ctx_free)) {
            qemu_event_wait(&ctx_returned);
        }
        qatomic_dec(&ctx_waiters);
    }
}

void tcg_ctx_return(TCGContext *s)
{
    tcg_ctx = &tcg_init_ctx;
    if (s == &tcg_init_ctx) {
        return;
    }
    tcg_debug_assert(!s->gen_tb);
    qatomic_or(&ctx_free, BIT_ULL(ctx_last));
    tcg_debug_assert(qatomic_read(&tcg_ctxs[ctx_last]) == s);
    /* Pairs with tcg_ctx_borrow's: a waiter sees the context, or we it. */
    smp_mb();
    if (qatomic_read(&ctx_waiters)) {
        qemu_event_set(&ctx_returned);
    }
}
#else
void tcg_register_thread(void)
{
    TCGContext *s = g_malloc(sizeof(*s));
    unsigned int i, n;

    *s = tcg_init_ctx;

    /* Relink mem_base.  */
    for (i = 0, n = tcg_init_ctx.nb_globals; i < n; ++i) {
        if (tcg_init_ctx.temps[i].mem_base) {
            ptrdiff_t b = tcg_init_ctx.temps[i].mem_base - tcg_init_ctx.temps;
            tcg_debug_assert(b >= 0 && b < n);
            s->temps[i].mem_base = &s->temps[b];
        }
    }

    /* The pinned globals are this context's own temps. */
    for (i = 0; i < s->nb_pinned; ++i) {
        ptrdiff_t t = tcg_init_ctx.pinned[i] - tcg_init_ctx.temps;

        tcg_debug_assert(t >= 0 && t < tcg_init_ctx.nb_globals);
        s->pinned[i] = &s->temps[t];
    }

    /* Claim an entry in tcg_ctxs */
    n = qatomic_fetch_inc(&tcg_cur_ctxs);
    g_assert(n < tcg_max_ctxs);
    qatomic_set(&tcg_ctxs[n], s);

    if (n > 0) {
        tcg_region_thread_initial_alloc(s);
    }

    tcg_ctx = s;
}
#endif /* !CONFIG_USER_ONLY */

/* pool based memory allocation */
void *tcg_malloc_internal(TCGContext *s, int size)
{
    TCGPool *p;
    int pool_size;

    if (size > TCG_POOL_CHUNK_SIZE) {
        /* big malloc: insert a new pool (XXX: could optimize) */
        p = g_malloc(sizeof(TCGPool) + size);
        p->size = size;
        p->next = s->pool_first_large;
        s->pool_first_large = p;
        return p->data;
    } else {
        p = s->pool_current;
        if (!p) {
            p = s->pool_first;
            if (!p) {
                goto new_pool;
            }
        } else {
            if (!p->next) {
            new_pool:
                pool_size = TCG_POOL_CHUNK_SIZE;
                p = g_malloc(sizeof(TCGPool) + pool_size);
                p->size = pool_size;
                p->next = NULL;
                if (s->pool_current) {
                    s->pool_current->next = p;
                } else {
                    s->pool_first = p;
                }
            } else {
                p = p->next;
            }
        }
    }
    s->pool_current = p;
    s->pool_cur = (uintptr_t)p->data + size;
    s->pool_end = (uintptr_t)p->data + p->size;
    return p->data;
}

void tcg_pool_reset(TCGContext *s)
{
    TCGPool *p, *t;
    for (p = s->pool_first_large; p; p = t) {
        t = p->next;
        g_free(p);
    }
    s->pool_first_large = NULL;
    s->pool_cur = s->pool_end = 0;
    s->pool_current = NULL;
}

/*
 * Create TCGHelperInfo structures for "tcg/tcg-ldst.h" functions,
 * akin to what "exec/helper-tcg.h" does with DEF_HELPER_FLAGS_N.
 * We only use these for layout in tcg_out_ld_helper_ret and
 * tcg_out_st_helper_args, and share them between several of
 * the helpers, with the end result that it's easier to build manually.
 */

#define dh_typecode_ttl  dh_typecode_i64

static TCGHelperInfo info_helper_ld32_mmu = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(ttl, 0)  /* return tcg_target_ulong */
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* uint64_t addr */
              | dh_typemask(i32, 3)  /* unsigned oi */
              | dh_typemask(ptr, 4)  /* uintptr_t ra */
};

static TCGHelperInfo info_helper_ld64_mmu = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(i64, 0)  /* return uint64_t */
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* uint64_t addr */
              | dh_typemask(i32, 3)  /* unsigned oi */
              | dh_typemask(ptr, 4)  /* uintptr_t ra */
};

static TCGHelperInfo info_helper_ld128_mmu = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(i128, 0) /* return Int128 */
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* uint64_t addr */
              | dh_typemask(i32, 3)  /* unsigned oi */
              | dh_typemask(ptr, 4)  /* uintptr_t ra */
};

static TCGHelperInfo info_helper_st32_mmu = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(void, 0)
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* uint64_t addr */
              | dh_typemask(i32, 3)  /* uint32_t data */
              | dh_typemask(i32, 4)  /* unsigned oi */
              | dh_typemask(ptr, 5)  /* uintptr_t ra */
};

static TCGHelperInfo info_helper_st64_mmu = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(void, 0)
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* uint64_t addr */
              | dh_typemask(i64, 3)  /* uint64_t data */
              | dh_typemask(i32, 4)  /* unsigned oi */
              | dh_typemask(ptr, 5)  /* uintptr_t ra */
};

/* The C functions an atomic access's slow path calls (cpu_atomic_*_mmu). */
static TCGHelperInfo info_atomic_op32 = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(i32, 0)
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* vaddr addr */
              | dh_typemask(i32, 3)  /* uint32_t val */
              | dh_typemask(i32, 4)  /* MemOpIdx oi */
              | dh_typemask(ptr, 5)  /* uintptr_t ra */
};

static TCGHelperInfo info_atomic_op64 = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(i64, 0)
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* vaddr addr */
              | dh_typemask(i64, 3)  /* uint64_t val */
              | dh_typemask(i32, 4)  /* MemOpIdx oi */
              | dh_typemask(ptr, 5)  /* uintptr_t ra */
};

static TCGHelperInfo info_atomic_cx32 = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(i32, 0)
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* vaddr addr */
              | dh_typemask(i32, 3)  /* uint32_t cmpv */
              | dh_typemask(i32, 4)  /* uint32_t newv */
              | dh_typemask(i32, 5)  /* MemOpIdx oi */
              | dh_typemask(ptr, 6)  /* uintptr_t ra */
};

static TCGHelperInfo info_atomic_cx64 = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(i64, 0)
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* vaddr addr */
              | dh_typemask(i64, 3)  /* uint64_t cmpv */
              | dh_typemask(i64, 4)  /* uint64_t newv */
              | dh_typemask(i32, 5)  /* MemOpIdx oi */
              | dh_typemask(ptr, 6)  /* uintptr_t ra */
};

/* Indexed by TCGAtomicOp and MO_SIZE; little-endian guest data. */
static const void * const atomic_helpers[TCG_ATOMIC_NB_OPS][4] = {
    [TCG_ATOMIC_XCHG] = {
        cpu_atomic_xchgb_mmu, cpu_atomic_xchgw_le_mmu,
        cpu_atomic_xchgl_le_mmu, cpu_atomic_xchgq_le_mmu,
    },
    [TCG_ATOMIC_ADD] = {
        cpu_atomic_fetch_addb_mmu, cpu_atomic_fetch_addw_le_mmu,
        cpu_atomic_fetch_addl_le_mmu, cpu_atomic_fetch_addq_le_mmu,
    },
    [TCG_ATOMIC_AND] = {
        cpu_atomic_fetch_andb_mmu, cpu_atomic_fetch_andw_le_mmu,
        cpu_atomic_fetch_andl_le_mmu, cpu_atomic_fetch_andq_le_mmu,
    },
    [TCG_ATOMIC_OR] = {
        cpu_atomic_fetch_orb_mmu, cpu_atomic_fetch_orw_le_mmu,
        cpu_atomic_fetch_orl_le_mmu, cpu_atomic_fetch_orq_le_mmu,
    },
    [TCG_ATOMIC_XOR] = {
        cpu_atomic_fetch_xorb_mmu, cpu_atomic_fetch_xorw_le_mmu,
        cpu_atomic_fetch_xorl_le_mmu, cpu_atomic_fetch_xorq_le_mmu,
    },
    [TCG_ATOMIC_CMPXCHG] = {
        cpu_atomic_cmpxchgb_mmu, cpu_atomic_cmpxchgw_le_mmu,
        cpu_atomic_cmpxchgl_le_mmu, cpu_atomic_cmpxchgq_le_mmu,
    },
};

static TCGHelperInfo info_helper_st128_mmu = {
    .flags = TCG_CALL_NO_WG,
    .typemask = dh_typemask(void, 0)
              | dh_typemask(env, 1)
              | dh_typemask(i64, 2)  /* uint64_t addr */
              | dh_typemask(i128, 3) /* Int128 data */
              | dh_typemask(i32, 4)  /* unsigned oi */
              | dh_typemask(ptr, 5)  /* uintptr_t ra */
};

#ifdef CONFIG_TCG_INTERPRETER
static ffi_type *typecode_to_ffi(int argmask)
{
    /*
     * libffi does not support __int128_t, so we have forced Int128
     * to use the structure definition instead of the builtin type.
     */
    static ffi_type *ffi_type_i128_elements[3] = {
        &ffi_type_uint64,
        &ffi_type_uint64,
        NULL
    };
    static ffi_type ffi_type_i128 = {
        .size = 16,
        .alignment = __alignof__(Int128),
        .type = FFI_TYPE_STRUCT,
        .elements = ffi_type_i128_elements,
    };

    switch (argmask) {
    case dh_typecode_void:
        return &ffi_type_void;
    case dh_typecode_i32:
        return &ffi_type_uint32;
    case dh_typecode_s32:
        return &ffi_type_sint32;
    case dh_typecode_i64:
        return &ffi_type_uint64;
    case dh_typecode_s64:
        return &ffi_type_sint64;
    case dh_typecode_ptr:
        return &ffi_type_pointer;
    case dh_typecode_i128:
        return &ffi_type_i128;
    }
    g_assert_not_reached();
}

static ffi_cif *init_ffi_layout(TCGHelperInfo *info)
{
    unsigned typemask = info->typemask;
    struct {
        ffi_cif cif;
        ffi_type *args[];
    } *ca;
    ffi_status status;
    int nargs;

    /* Ignoring the return type, find the last non-zero field. */
    nargs = 32 - clz32(typemask >> 3);
    nargs = DIV_ROUND_UP(nargs, 3);
    assert(nargs <= MAX_CALL_IARGS);

    ca = g_malloc0(sizeof(*ca) + nargs * sizeof(ffi_type *));
    ca->cif.rtype = typecode_to_ffi(typemask & 7);
    ca->cif.nargs = nargs;

    if (nargs != 0) {
        ca->cif.arg_types = ca->args;
        for (int j = 0; j < nargs; ++j) {
            int typecode = extract32(typemask, (j + 1) * 3, 3);
            ca->args[j] = typecode_to_ffi(typecode);
        }
    }

    status = ffi_prep_cif(&ca->cif, FFI_DEFAULT_ABI, nargs,
                          ca->cif.rtype, ca->cif.arg_types);
    assert(status == FFI_OK);

    return &ca->cif;
}

#define HELPER_INFO_INIT(I)      (&(I)->cif)
#define HELPER_INFO_INIT_VAL(I)  init_ffi_layout(I)
#else
#define HELPER_INFO_INIT(I)      (&(I)->init)
#define HELPER_INFO_INIT_VAL(I)  1
#endif /* CONFIG_TCG_INTERPRETER */

static inline bool arg_slot_reg_p(unsigned arg_slot)
{
    /*
     * Split the sizeof away from the comparison to avoid Werror from
     * "unsigned < 0 is always false", when iarg_regs is empty.
     */
    unsigned nreg = ARRAY_SIZE(tcg_target_call_iarg_regs);
    return arg_slot < nreg;
}

static inline int arg_slot_stk_ofs(unsigned arg_slot)
{
    unsigned max = TCG_STATIC_CALL_ARGS_SIZE / sizeof(tcg_target_long);
    unsigned stk_slot = arg_slot - ARRAY_SIZE(tcg_target_call_iarg_regs);

    tcg_debug_assert(stk_slot < max);
    return TCG_TARGET_CALL_STACK_OFFSET + stk_slot * sizeof(tcg_target_long);
}

typedef struct TCGCumulativeArgs {
    int arg_idx;                /* tcg_gen_callN args[] */
    int info_in_idx;            /* TCGHelperInfo in[] */
    int arg_slot;               /* regs+stack slot */
    int ref_slot;               /* stack slots for references */
} TCGCumulativeArgs;

static void layout_arg_even(TCGCumulativeArgs *cum)
{
    cum->arg_slot += cum->arg_slot & 1;
}

static void layout_arg_1(TCGCumulativeArgs *cum, TCGHelperInfo *info,
                         TCGCallArgumentKind kind)
{
    TCGCallArgumentLoc *loc = &info->in[cum->info_in_idx];

    *loc = (TCGCallArgumentLoc){
        .kind = kind,
        .arg_idx = cum->arg_idx,
        .arg_slot = cum->arg_slot,
    };
    cum->info_in_idx++;
    cum->arg_slot++;
}

static void layout_arg_normal_n(TCGCumulativeArgs *cum,
                                TCGHelperInfo *info, int n)
{
    TCGCallArgumentLoc *loc = &info->in[cum->info_in_idx];

    for (int i = 0; i < n; ++i) {
        /* Layout all using the same arg_idx, adjusting the subindex. */
        loc[i] = (TCGCallArgumentLoc){
            .kind = TCG_CALL_ARG_NORMAL,
            .arg_idx = cum->arg_idx,
            .tmp_subindex = i,
            .arg_slot = cum->arg_slot + i,
        };
    }
    cum->info_in_idx += n;
    cum->arg_slot += n;
}

static void layout_arg_by_ref(TCGCumulativeArgs *cum, TCGHelperInfo *info)
{
    TCGCallArgumentLoc *loc = &info->in[cum->info_in_idx];
    int n = 128 / TCG_TARGET_REG_BITS;

    /* The first subindex carries the pointer. */
    layout_arg_1(cum, info, TCG_CALL_ARG_BY_REF);

    /*
     * The callee is allowed to clobber memory associated with
     * structure pass by-reference.  Therefore we must make copies.
     * Allocate space from "ref_slot", which will be adjusted to
     * follow the parameters on the stack.
     */
    loc[0].ref_slot = cum->ref_slot;

    /*
     * Subsequent words also go into the reference slot, but
     * do not accumulate into the regular arguments.
     */
    for (int i = 1; i < n; ++i) {
        loc[i] = (TCGCallArgumentLoc){
            .kind = TCG_CALL_ARG_BY_REF_N,
            .arg_idx = cum->arg_idx,
            .tmp_subindex = i,
            .ref_slot = cum->ref_slot + i,
        };
    }
    cum->info_in_idx += n - 1;  /* i=0 accounted for in layout_arg_1 */
    cum->ref_slot += n;
}

static void init_call_layout(TCGHelperInfo *info)
{
    int max_reg_slots = ARRAY_SIZE(tcg_target_call_iarg_regs);
    int max_stk_slots = TCG_STATIC_CALL_ARGS_SIZE / sizeof(tcg_target_long);
    unsigned typemask = info->typemask;
    unsigned typecode;
    TCGCumulativeArgs cum = { };

    /*
     * Parse and place any function return value.
     */
    typecode = typemask & 7;
    switch (typecode) {
    case dh_typecode_void:
        info->nr_out = 0;
        break;
    case dh_typecode_i32:
    case dh_typecode_s32:
    case dh_typecode_i64:
    case dh_typecode_s64:
    case dh_typecode_ptr:
        info->nr_out = 1;
        info->out_kind = TCG_CALL_RET_NORMAL;
        break;
    case dh_typecode_i128:
        info->nr_out = 128 / TCG_TARGET_REG_BITS;
        info->out_kind = TCG_TARGET_CALL_RET_I128;
        switch (TCG_TARGET_CALL_RET_I128) {
        case TCG_CALL_RET_NORMAL:
            /* Query the last register now to trigger any assert early. */
            tcg_target_call_oarg_reg(info->out_kind, info->nr_out - 1);
            break;
        case TCG_CALL_RET_BY_VEC:
            /* Query the single register now to trigger any assert early. */
            tcg_target_call_oarg_reg(TCG_CALL_RET_BY_VEC, 0);
            break;
        case TCG_CALL_RET_BY_REF:
            /*
             * Allocate the first argument to the output.
             * We don't need to store this anywhere, just make it
             * unavailable for use in the input loop below.
             */
            cum.arg_slot = 1;
            break;
        default:
            qemu_build_not_reached();
        }
        break;
    default:
        g_assert_not_reached();
    }

    /*
     * Parse and place function arguments.
     */
    for (typemask >>= 3; typemask; typemask >>= 3, cum.arg_idx++) {
        TCGCallArgumentKind kind;
        TCGType type;

        typecode = typemask & 7;
        switch (typecode) {
        case dh_typecode_i32:
        case dh_typecode_s32:
            type = TCG_TYPE_I32;
            break;
        case dh_typecode_i64:
        case dh_typecode_s64:
            type = TCG_TYPE_I64;
            break;
        case dh_typecode_ptr:
            type = TCG_TYPE_PTR;
            break;
        case dh_typecode_i128:
            type = TCG_TYPE_I128;
            break;
        default:
            g_assert_not_reached();
        }

        switch (type) {
        case TCG_TYPE_I32:
            switch (TCG_TARGET_CALL_ARG_I32) {
            case TCG_CALL_ARG_EVEN:
                layout_arg_even(&cum);
                /* fall through */
            case TCG_CALL_ARG_NORMAL:
                layout_arg_1(&cum, info, TCG_CALL_ARG_NORMAL);
                break;
            case TCG_CALL_ARG_EXTEND:
                kind = TCG_CALL_ARG_EXTEND_U + (typecode & 1);
                layout_arg_1(&cum, info, kind);
                break;
            default:
                qemu_build_not_reached();
            }
            break;

        case TCG_TYPE_I64:
            switch (TCG_TARGET_CALL_ARG_I64) {
            case TCG_CALL_ARG_EVEN:
                layout_arg_even(&cum);
                /* fall through */
            case TCG_CALL_ARG_NORMAL:
                layout_arg_1(&cum, info, TCG_CALL_ARG_NORMAL);
                break;
            default:
                qemu_build_not_reached();
            }
            break;

        case TCG_TYPE_I128:
            switch (TCG_TARGET_CALL_ARG_I128) {
            case TCG_CALL_ARG_EVEN:
                layout_arg_even(&cum);
                /* fall through */
            case TCG_CALL_ARG_NORMAL:
                layout_arg_normal_n(&cum, info, 128 / TCG_TARGET_REG_BITS);
                break;
            case TCG_CALL_ARG_BY_REF:
                layout_arg_by_ref(&cum, info);
                break;
            default:
                qemu_build_not_reached();
            }
            break;

        default:
            g_assert_not_reached();
        }
    }
    info->nr_in = cum.info_in_idx;

    /* Validate that we didn't overrun the input array. */
    assert(cum.info_in_idx <= ARRAY_SIZE(info->in));
    /* Validate the backend has enough argument space. */
    assert(cum.arg_slot <= max_reg_slots + max_stk_slots);

    /*
     * Relocate the "ref_slot" area to the end of the parameters.
     * Minimizing this stack offset helps code size for x86,
     * which has a signed 8-bit offset encoding.
     */
    if (cum.ref_slot != 0) {
        int ref_base = 0;

        if (cum.arg_slot > max_reg_slots) {
            int align = __alignof(Int128) / sizeof(tcg_target_long);

            ref_base = cum.arg_slot - max_reg_slots;
            if (align > 1) {
                ref_base = ROUND_UP(ref_base, align);
            }
        }
        assert(ref_base + cum.ref_slot <= max_stk_slots);
        ref_base += max_reg_slots;

        if (ref_base != 0) {
            for (int i = cum.info_in_idx - 1; i >= 0; --i) {
                TCGCallArgumentLoc *loc = &info->in[i];
                switch (loc->kind) {
                case TCG_CALL_ARG_BY_REF:
                case TCG_CALL_ARG_BY_REF_N:
                    loc->ref_slot += ref_base;
                    break;
                default:
                    break;
                }
            }
        }
    }
}

static int indirect_reg_alloc_order[ARRAY_SIZE(tcg_target_reg_alloc_order)];
static void process_constraint_sets(void);
static TCGTemp *tcg_global_reg_new_internal(TCGContext *s, TCGType type,
                                            TCGReg reg, const char *name);

static void tcg_op_class_init(void);

static void tcg_context_init(unsigned max_threads)
{
    TCGContext *s = &tcg_init_ctx;
    int n, i;
    TCGTemp *ts;

    memset(s, 0, sizeof(*s));
    s->nb_globals = 0;
    tcg_op_class_init();

    qemu_mutex_init(&tso_cross_lock);
    tso_cross_counts = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                             g_free, NULL);

    init_call_layout(&info_helper_ld32_mmu);
    init_call_layout(&info_helper_ld64_mmu);
    init_call_layout(&info_helper_ld128_mmu);
    init_call_layout(&info_helper_st32_mmu);
    init_call_layout(&info_helper_st64_mmu);
    init_call_layout(&info_helper_st128_mmu);
    init_call_layout(&info_atomic_op32);
    init_call_layout(&info_atomic_op64);
    init_call_layout(&info_atomic_cx32);
    init_call_layout(&info_atomic_cx64);

    tcg_target_init(s);
    if (!tcg_target_ldst_clobber_regs) {
        tcg_target_ldst_clobber_regs = tcg_target_call_clobber_regs;
    }
    process_constraint_sets();

    /* Reverse the order of the saved registers, assuming they're all at
       the start of tcg_target_reg_alloc_order.  */
    for (n = 0; n < ARRAY_SIZE(tcg_target_reg_alloc_order); ++n) {
        int r = tcg_target_reg_alloc_order[n];
        if (tcg_regset_test_reg(tcg_target_call_clobber_regs, r)) {
            break;
        }
    }
    for (i = 0; i < n; ++i) {
        indirect_reg_alloc_order[i] = tcg_target_reg_alloc_order[n - 1 - i];
    }
    for (; i < ARRAY_SIZE(tcg_target_reg_alloc_order); ++i) {
        indirect_reg_alloc_order[i] = tcg_target_reg_alloc_order[i];
    }

    tcg_ctx = s;
    /*
     * In user-mode we simply share the init context among threads, since we
     * use a single region. See the documentation tcg_region_init() for the
     * reasoning behind this.
     * In system-mode we will have at most max_threads TCG threads.
     */
#ifdef CONFIG_USER_ONLY
    if (max_threads > 1) {
        /* x-partrans: tcg_ctx_borrow fills them in. */
        assert(max_threads <= 64);
        tcg_max_ctxs = max_threads;
        tcg_ctxs = g_new0(TCGContext *, max_threads);
        qemu_mutex_init(&ctx_init_lock);
        qemu_event_init(&ctx_returned, false);
    } else {
        tcg_ctxs = &tcg_ctx;
        tcg_cur_ctxs = 1;
        tcg_max_ctxs = 1;
    }
#else
    tcg_max_ctxs = max_threads;
    tcg_ctxs = g_new0(TCGContext *, max_threads);
#endif

    tcg_debug_assert(!tcg_regset_test_reg(s->reserved_regs, TCG_AREG0));
    ts = tcg_global_reg_new_internal(s, TCG_TYPE_PTR, TCG_AREG0, "env");
    tcg_env = temp_tcgv_ptr(ts);
}

void tcg_init(size_t tb_size, int splitwx, unsigned max_threads)
{
    tcg_cache_init();
    /* Development: translation artifacts under split W^X (qemu-user). */
    if (getenv("XTCG_CACHE_SPLITWX")) {
        splitwx = 1;
    }
    tcg_context_init(max_threads);
    tcg_region_init(tb_size, splitwx, max_threads);
}

/*
 * tcg_tblayout: a region is used in chunks of up to TBLAYOUT_CHUNK bytes,
 * hot code first, TB structs and cold code in the rest, so every branch
 * between them stays in range.  A chunk ends when either part has less
 * than TBLAYOUT_RESERVE left, more than one TB's worth.  The hot part's
 * share, in 64ths, follows the share the hot code took of the chunks
 * before (s->lay_hot64), starting from TBLAYOUT_HOT64, so that neither
 * part is left with much unused when the other fills.
 */
#define TBLAYOUT_CHUNK          (16 * MiB)
#define TBLAYOUT_HOT64          24
#define TBLAYOUT_RESERVE        (64 * KiB)

bool tcg_can_tblayout(void)
{
#ifdef TCG_TARGET_HAS_TBLAYOUT
    return true;
#else
    return false;
#endif
}

bool tcg_can_cache(void)
{
#if defined(CONFIG_USER_ONLY) && defined(TCG_TARGET_HAS_CACHE)
    return true;
#else
    return false;
#endif
}

/*
 * Keep code_gen_ptr in the hot part of the current chunk with room for a
 * TB in both parts, else start the next chunk; s->lay_on says whether
 * this TB gets the layout (not in a region too small for a chunk).  While
 * it does, the hot part's end is the code's high water mark: a TB that
 * doesn't fit fails (-1), which uses the chunk up, and tb_gen_code
 * allocates it again in the next one.
 */
static void tb_layout_chunk(TCGContext *s)
{
    uint8_t *p = s->code_gen_ptr, *base = s->lay_chunk;
    uint8_t *end = (uint8_t *)s->code_gen_buffer + s->code_gen_buffer_size;
    size_t size;

    s->lay_on = false;
    s->lay_retry = false;
    if (!tcg_tblayout || !p) {
        return;
    }
    s->code_gen_highwater = end - TCG_HIGHWATER;
    if (base && p >= base && p + TBLAYOUT_RESERVE <= (uint8_t *)s->lay_hot_end
        && (uint8_t *)s->lay_cold + TBLAYOUT_RESERVE
           <= (uint8_t *)s->lay_cold_end) {
        s->code_gen_highwater = (uint8_t *)s->lay_hot_end - TCG_HIGHWATER;
        s->lay_on = true;
        return;
    }
    if (base && p >= base && p < (uint8_t *)s->lay_cold_end) {
        /* Not after a failed TB used the chunk up (lay_hot_end reset). */
        if (s->lay_hot_end != base) {
            uint64_t hot = p - base;
            uint64_t cold = (uint8_t *)s->lay_cold - (uint8_t *)s->lay_hot_end;
            unsigned last = s->lay_hot64 ? s->lay_hot64 : TBLAYOUT_HOT64;
            unsigned h = (hot * 64 + (hot + cold) / 2) / (hot + cold);

            /* Averaged with the chunks before. */
            s->lay_hot64 = MIN(MAX((last + h + 1) / 2, 8), 56);
        }
        p = s->lay_cold_end;
    }
    p = (uint8_t *)ROUND_UP((uintptr_t)p, 16);
    size = MIN(TBLAYOUT_CHUNK, end > p ? end - p : 0);
    if (size < 8 * TBLAYOUT_RESERVE) {
        /* The rest of the region, after the last chunk, packed. */
        qatomic_set(&s->code_gen_ptr, MIN(p, end));
        s->lay_chunk = NULL;
        s->lay_thunk = NULL;
        return;
    }
    s->lay_chunk = p;
    s->lay_hot_end = p + ROUND_DOWN(size / 64 *
                                    (s->lay_hot64 ? s->lay_hot64
                                                  : TBLAYOUT_HOT64), 16);
    s->lay_cold = s->lay_hot_end;
    s->lay_cold_end = p + size;
    s->lay_thunk = NULL;
#ifdef TCG_TARGET_HAS_SLOW_THUNK
    if (tcg_slowthunk) {
        tcg_insn_unit *code_ptr = s->code_ptr;
        bool cold_now = s->lay_cold_now;

        /* The thunk first in the cold part, built in place. */
        s->code_ptr = s->lay_cold;
        s->lay_cold_now = true;
        tcg_out_slow_thunk(s);
        flush_idcache_range((uintptr_t)tcg_splitwx_to_rx(s->lay_cold),
                            (uintptr_t)s->lay_cold,
                            tcg_ptr_byte_diff(s->code_ptr, s->lay_cold));
        s->lay_thunk = tcg_splitwx_to_rx(s->lay_cold);
        s->lay_cold = (void *)ROUND_UP((uintptr_t)s->code_ptr, 16);
        s->code_ptr = code_ptr;
        s->lay_cold_now = cold_now;
    }
#endif
    qatomic_set(&s->code_gen_ptr, p);
    s->code_gen_highwater = (uint8_t *)s->lay_hot_end - TCG_HIGHWATER;
    s->lay_on = true;
}

/*
 * tcg_tblayout: the high water mark of TB data written at s->lay_cold,
 * in the current chunk's cold part.
 */
void *tcg_tb_data_highwater(TCGContext *s)
{
    return (uint8_t *)s->lay_cold_end - TCG_HIGHWATER;
}

/* tcg_tbpack: the alignment of a packed TB struct and of its code. */
#define TCG_TBPACK_ALIGN 16

/*
 * Allocate TBs right before their corresponding translated code.  By
 * default TBs and code are on different cache lines; tcg_tbpack packs
 * them.
 */
TranslationBlock *tcg_tb_alloc(TCGContext *s)
{
    uintptr_t align = tcg_tbpack ? TCG_TBPACK_ALIGN : qemu_icache_linesize;
    unsigned nb_slots = TB_JMP_SLOTS;
    size_t size = tb_struct_size(nb_slots);
    TranslationBlock *tb;
    void *next;

    QEMU_BUILD_BUG_ON(TCG_TBPACK_ALIGN < __alignof__(TranslationBlock));
#ifdef CONFIG_USER_ONLY
    /* x-partrans: the borrowed contexts translate, tcg_init_ctx never. */
    tcg_debug_assert(tcg_max_ctxs == 1 || s != &tcg_init_ctx);
#endif
    while (1) {
        tb_layout_chunk(s);
        if (s->lay_on) {
            /* The struct in the chunk's cold part; the code where it was. */
            tb = (void *)ROUND_UP((uintptr_t)s->lay_cold, TCG_TBPACK_ALIGN);
            s->lay_cold = (void *)ROUND_UP((uintptr_t)tb + size,
                                           TCG_TBPACK_ALIGN);
            tb->nb_slots = nb_slots;
            return tb;
        }
        tb = (void *)ROUND_UP((uintptr_t)s->code_gen_ptr, align);

        /*
         * Note that code_gen_ptr can be NULL after vCPU hotplug.
         * See tcg_region_thread_initial_alloc.
         */
        if (tb) {
            next = (void *)ROUND_UP((uintptr_t)tb + size, align);
            if (next <= s->code_gen_highwater) {
                qatomic_set(&s->code_gen_ptr, next);
                tb->nb_slots = nb_slots;
                return tb;
            }
        }
        if (!tcg_region_alloc(s)) {
            return NULL;
        }
    }
}

void tcg_prologue_init(void)
{
    TCGContext *s = tcg_ctx;
    size_t prologue_size;

    s->code_ptr = s->code_gen_ptr;
    s->code_buf = s->code_gen_ptr;
    s->data_gen_ptr = NULL;

#ifndef CONFIG_TCG_INTERPRETER
    tcg_qemu_tb_exec = (tcg_prologue_fn *)tcg_splitwx_to_rx(s->code_ptr);
#endif

    s->pool_labels = NULL;

#ifdef CONFIG_USER_ONLY
    tcg_zext32_active = tcg_zext32 != TCG_ZEXT32_OFF && tcg_guest_addr32 &&
                        !guest_base;
#endif
    if (tcg_zext32 == TCG_ZEXT32_CHECK) {
        if (tcg_zext32_report || tcg_zext32_poison || tcg_zext32_nofix) {
            /* Development only: say whether the checks will be there. */
            info_report("x-zext32=check: %s",
                        tcg_zext32_active ? "active" :
                        tcg_guest_addr32 ? "inactive (a guest base)" :
                        "inactive (not a 32-bit guest)");
        }
    } else if (tcg_zext32_poison || tcg_zext32_nofix || tcg_zext32_report) {
        warn_report("x-zext32: poison, nofix and report need check: ignored");
        tcg_zext32_poison = tcg_zext32_nofix = tcg_zext32_report = false;
    }

    qemu_thread_jit_write();
    /* Generate the prologue.  */
    tcg_target_qemu_prologue(s);

    /*
     * tcg_retalign keeps its account in the register that holds the return
     * stack's top, which the prologue has now chosen or not.
     */
    if (tcg_retalign && tcg_retstack_reg < 0) {
        error_report("x-tblookup: the x64 module needs the return stack's "
                     "top in a host register (a 64-bit guest, no guest "
                     "base, an AArch64 host)");
        exit(EXIT_FAILURE);
    }

    /* Allow the prologue to put e.g. guest_base into a pool entry.  */
    {
        int result = tcg_out_pool_finalize(s);
        tcg_debug_assert(result == 0);
    }

    prologue_size = tcg_current_code_size(s);
    perf_report_prologue(s->code_gen_ptr, prologue_size);

#ifndef CONFIG_TCG_INTERPRETER
    flush_idcache_range((uintptr_t)tcg_splitwx_to_rx(s->code_buf),
                        (uintptr_t)s->code_buf, prologue_size);
#endif

    if (qemu_loglevel_mask(CPU_LOG_TB_OUT_ASM)) {
        FILE *logfile = qemu_log_trylock();
        if (logfile) {
            fprintf(logfile, "PROLOGUE: [size=%zu]\n", prologue_size);
            if (s->data_gen_ptr) {
                size_t code_size = s->data_gen_ptr - s->code_gen_ptr;
                size_t data_size = prologue_size - code_size;
                size_t i;

                disas(logfile, s->code_gen_ptr, code_size);

                for (i = 0; i < data_size; i += sizeof(tcg_target_ulong)) {
                    if (sizeof(tcg_target_ulong) == 8) {
                        fprintf(logfile,
                                "0x%08" PRIxPTR ":  .quad  0x%016" PRIx64 "\n",
                                (uintptr_t)s->data_gen_ptr + i,
                                *(uint64_t *)(s->data_gen_ptr + i));
                    } else {
                        fprintf(logfile,
                                "0x%08" PRIxPTR ":  .long  0x%08x\n",
                                (uintptr_t)s->data_gen_ptr + i,
                                *(uint32_t *)(s->data_gen_ptr + i));
                    }
                }
            } else {
                disas(logfile, s->code_gen_ptr, prologue_size);
            }
            fprintf(logfile, "\n");
            qemu_log_unlock(logfile);
        }
    }

#ifndef CONFIG_TCG_INTERPRETER
    /*
     * Assert that goto_ptr is implemented completely, setting an epilogue.
     * For tci, we use NULL as the signal to return from the interpreter,
     * so skip this check.
     */
    tcg_debug_assert(tcg_code_gen_epilogue != NULL);
#endif

    tcg_region_prologue_set(s);
}

void tcg_func_start(TCGContext *s)
{
    memset(s->slot_key, 0, sizeof(s->slot_key));
    /* A captured translation: this translation attempt's front-end state. */
    s->cap_excl = 0;
    s->cap_next = 0;
    s->cap_nacq = 0;
    s->cap_nguard = 0;
    s->align_access = false;
    s->tso_run_ld = false;
    s->tso_run_st = false;
    s->tso_run_emit = false;
    s->tso_dep = NULL;
    s->chain_dead_used = false;
    s->smc_fault_base = NULL;
    s->smc_fault_label = NULL;
    s->fault_exact = false;
    tcg_pool_reset(s);
    s->boundary_in = false;
    s->boundary_undef = 0;
#ifdef CONFIG_DEBUG_TCG
    /*
     * A TB overflow longjmps out of the translator, perhaps from inside a
     * gvec expansion that has set its list of vector opcodes.
     */
    s->vecop_list = NULL;
#endif
    s->nb_temps = s->nb_globals;

    /* No temps have been previously allocated for size or locality.  */
    tcg_temp_ebb_reset_freed(s);

    /* No constant temps have been previously allocated. */
    for (int i = 0; i < TCG_TYPE_COUNT; ++i) {
        if (s->const_table[i]) {
            g_hash_table_remove_all(s->const_table[i]);
        }
    }

    s->nb_ops = 0;
    s->nb_labels = 0;
    s->call_ret = s->call_land = NULL;
    s->call_ret_set = false;
    s->current_frame_offset = s->frame_start;

    s->goto_tb_slots = 0;
#ifdef CONFIG_DEBUG_TCG
    s->goto_tb_issue_mask = 0;
#endif

    QTAILQ_INIT(&s->ops);
    QTAILQ_INIT(&s->free_ops);
    s->emit_before_op = NULL;
    QSIMPLEQ_INIT(&s->labels);

    tcg_debug_assert(s->addr_type <= TCG_TYPE_REG);
}

static TCGTemp *tcg_temp_alloc(TCGContext *s)
{
    int n = s->nb_temps++;

    if (n >= TCG_MAX_TEMPS) {
        tcg_raise_tb_overflow(s);
    }
    return memset(&s->temps[n], 0, sizeof(TCGTemp));
}

static TCGTemp *tcg_global_alloc(TCGContext *s)
{
    TCGTemp *ts;

    tcg_debug_assert(s->nb_globals == s->nb_temps);
    tcg_debug_assert(s->nb_globals < TCG_MAX_TEMPS);
    s->nb_globals++;
    ts = tcg_temp_alloc(s);
    ts->kind = TEMP_GLOBAL;

    return ts;
}

static TCGTemp *tcg_global_reg_new_internal(TCGContext *s, TCGType type,
                                            TCGReg reg, const char *name)
{
    TCGTemp *ts = tcg_global_alloc(s);

    ts->base_type = type;
    ts->type = type;
    ts->kind = TEMP_FIXED;
    ts->reg = reg;
    ts->name = name;
    tcg_regset_set_reg(s->reserved_regs, reg);

    return ts;
}

void tcg_set_frame(TCGContext *s, TCGReg reg, intptr_t start, intptr_t size)
{
    s->frame_start = start;
    s->frame_end = start + size;
    s->frame_temp
        = tcg_global_reg_new_internal(s, TCG_TYPE_PTR, reg, "_frame");
}

static TCGTemp *tcg_global_mem_new_internal(TCGv_ptr base, intptr_t offset,
                                            const char *name, TCGType type)
{
    TCGContext *s = tcg_ctx;
    TCGTemp *base_ts = tcgv_ptr_temp(base);
    TCGTemp *ts = tcg_global_alloc(s);
    int indirect_reg = 0;

    switch (base_ts->kind) {
    case TEMP_FIXED:
        break;
    case TEMP_GLOBAL:
        /* We do not support double-indirect registers.  */
        tcg_debug_assert(!base_ts->indirect_reg);
        base_ts->indirect_base = 1;
        s->nb_indirects += 1;
        indirect_reg = 1;
        break;
    default:
        g_assert_not_reached();
    }

    ts->base_type = type;
    ts->type = type;
    ts->indirect_reg = indirect_reg;
    ts->mem_allocated = 1;
    ts->mem_base = base_ts;
    ts->mem_offset = offset;
    ts->name = name;
    return ts;
}

TCGv_i32 tcg_global_mem_new_i32(TCGv_ptr reg, intptr_t off, const char *name)
{
    TCGTemp *ts = tcg_global_mem_new_internal(reg, off, name, TCG_TYPE_I32);
    return temp_tcgv_i32(ts);
}

TCGv_i64 tcg_global_mem_new_i64(TCGv_ptr reg, intptr_t off, const char *name)
{
    TCGTemp *ts = tcg_global_mem_new_internal(reg, off, name, TCG_TYPE_I64);
    return temp_tcgv_i64(ts);
}

TCGv_ptr tcg_global_mem_new_ptr(TCGv_ptr reg, intptr_t off, const char *name)
{
    TCGTemp *ts = tcg_global_mem_new_internal(reg, off, name, TCG_TYPE_PTR);
    return temp_tcgv_ptr(ts);
}

/*
 * A vector global for state that the code also accesses through memory:
 * whole-vector loads and stores of exactly [off, off + size) become moves
 * of the global (tcg_gen_ld_vec, tcg_gen_st_vec); any other access to
 * those bytes, and every helper call, sees memory, so liveness stores the
 * global before them and reloads it after anything that may write it.
 * NULL if the host has no vectors of @type.
 */
TCGv_vec tcg_global_mem_new_vec(TCGv_ptr reg, intptr_t off, TCGType type,
                                const char *name)
{
    TCGContext *s = tcg_ctx;
    TCGTemp *ts;

    if (!tcg_op_supported(INDEX_op_mov_vec, type, 0)) {
        return NULL;
    }
    tcg_debug_assert(tcgv_ptr_temp(reg)->kind == TEMP_FIXED);
    tcg_debug_assert(s->nb_alias < TCG_MAX_ALIAS);
    ts = tcg_global_mem_new_internal(reg, off, name, type);
    ts->env_alias = 1;
    if (!s->nb_alias) {
        s->alias_base = ts->mem_base;
        s->alias_lo = off;
        s->alias_hi = off + tcg_type_size(type);
    }
    tcg_debug_assert(s->alias_base == ts->mem_base);
    s->alias_lo = MIN(s->alias_lo, off);
    s->alias_hi = MAX(s->alias_hi, off + (intptr_t)tcg_type_size(type));
    s->alias_temp[s->nb_alias++] = temp_idx(ts);
    return temp_tcgv_vec(ts);
}

/* The env_alias global stored at exactly @base + @off, of type @type. */
TCGTemp *tcg_alias_global(TCGContext *s, TCGTemp *base, intptr_t off,
                          TCGType type)
{
    for (int i = 0; i < s->nb_alias; i++) {
        TCGTemp *ts = &s->temps[s->alias_temp[i]];

        if (ts->mem_base == base && ts->mem_offset == off
            && ts->base_type == type) {
            return ts;
        }
    }
    return NULL;
}

/*
 * The env_alias global whose memory holds element *@idx, of size @size, at
 * @base + @off; NULL if none does.
 */
TCGTemp *tcg_alias_element(TCGContext *s, TCGTemp *base, intptr_t off,
                           MemOp size, unsigned *idx)
{
    for (int i = 0; i < s->nb_alias; i++) {
        TCGTemp *ts = &s->temps[s->alias_temp[i]];
        intptr_t rel = off - ts->mem_offset;

        if (ts->mem_base == base && rel >= 0
            && rel + (1 << size) <= tcg_type_size(ts->base_type)
            && !(rel & ((1 << size) - 1))) {
            *idx = rel >> size;
            return ts;
        }
    }
    return NULL;
}

TCGTemp *tcg_temp_new_internal(TCGType type, TCGTempKind kind)
{
    TCGContext *s = tcg_ctx;
    TCGTemp *ts;
    int n;

    if (kind == TEMP_EBB) {
        int idx = find_first_bit(s->free_temps[type].l, TCG_MAX_TEMPS);

        if (idx < TCG_MAX_TEMPS) {
            /* There is already an available temp with the right type.  */
            clear_bit(idx, s->free_temps[type].l);

            ts = &s->temps[idx];
            ts->temp_allocated = 1;
            tcg_debug_assert(ts->base_type == type);
            tcg_debug_assert(ts->kind == kind);
            return ts;
        }
    } else {
        tcg_debug_assert(kind == TEMP_TB);
    }

    switch (type) {
    case TCG_TYPE_I32:
    case TCG_TYPE_I64:
    case TCG_TYPE_V64:
    case TCG_TYPE_V128:
    case TCG_TYPE_V256:
        n = 1;
        break;
    case TCG_TYPE_I128:
        n = 128 / TCG_TARGET_REG_BITS;
        break;
    default:
        g_assert_not_reached();
    }

    ts = tcg_temp_alloc(s);
    ts->base_type = type;
    ts->temp_allocated = 1;
    ts->kind = kind;

    if (n == 1) {
        ts->type = type;
    } else {
        ts->type = TCG_TYPE_REG;

        for (int i = 1; i < n; ++i) {
            TCGTemp *ts2 = tcg_temp_alloc(s);

            tcg_debug_assert(ts2 == ts + i);
            ts2->base_type = type;
            ts2->type = TCG_TYPE_REG;
            ts2->temp_allocated = 1;
            ts2->temp_subindex = i;
            ts2->kind = kind;
        }
    }
    return ts;
}

TCGv_i32 tcg_temp_new_i32(void)
{
    return temp_tcgv_i32(tcg_temp_new_internal(TCG_TYPE_I32, TEMP_TB));
}

TCGv_i32 tcg_temp_ebb_new_i32(void)
{
    return temp_tcgv_i32(tcg_temp_new_internal(TCG_TYPE_I32, TEMP_EBB));
}

TCGv_i64 tcg_temp_new_i64(void)
{
    return temp_tcgv_i64(tcg_temp_new_internal(TCG_TYPE_I64, TEMP_TB));
}

TCGv_i64 tcg_temp_ebb_new_i64(void)
{
    return temp_tcgv_i64(tcg_temp_new_internal(TCG_TYPE_I64, TEMP_EBB));
}

TCGv_ptr tcg_temp_new_ptr(void)
{
    return temp_tcgv_ptr(tcg_temp_new_internal(TCG_TYPE_PTR, TEMP_TB));
}

TCGv_ptr tcg_temp_ebb_new_ptr(void)
{
    return temp_tcgv_ptr(tcg_temp_new_internal(TCG_TYPE_PTR, TEMP_EBB));
}

TCGv_i128 tcg_temp_new_i128(void)
{
    return temp_tcgv_i128(tcg_temp_new_internal(TCG_TYPE_I128, TEMP_TB));
}

TCGv_i128 tcg_temp_ebb_new_i128(void)
{
    return temp_tcgv_i128(tcg_temp_new_internal(TCG_TYPE_I128, TEMP_EBB));
}

TCGv_vec tcg_temp_new_vec(TCGType type)
{
    TCGTemp *t;

#ifdef CONFIG_DEBUG_TCG
    switch (type) {
    case TCG_TYPE_V64:
        assert(TCG_TARGET_HAS_v64);
        break;
    case TCG_TYPE_V128:
        assert(TCG_TARGET_HAS_v128);
        break;
    case TCG_TYPE_V256:
        assert(TCG_TARGET_HAS_v256);
        break;
    default:
        g_assert_not_reached();
    }
#endif

    t = tcg_temp_new_internal(type, TEMP_EBB);
    return temp_tcgv_vec(t);
}

/* Create a new temp of the same type as an existing temp.  */
TCGv_vec tcg_temp_new_vec_matching(TCGv_vec match)
{
    TCGTemp *t = tcgv_vec_temp(match);

    tcg_debug_assert(t->temp_allocated != 0);

    t = tcg_temp_new_internal(t->base_type, TEMP_EBB);
    return temp_tcgv_vec(t);
}

void tcg_temp_free_internal(TCGTemp *ts)
{
    TCGContext *s = tcg_ctx;

    if (ts == NULL) {
        return;
    }

    switch (ts->kind) {
    case TEMP_CONST:
    case TEMP_TB:
        /* Silently ignore free. */
        break;
    case TEMP_EBB:
        tcg_debug_assert(ts->temp_allocated != 0);
        ts->temp_allocated = 0;
        set_bit(temp_idx(ts), s->free_temps[ts->base_type].l);
        break;
    default:
        /* It never made sense to free TEMP_FIXED or TEMP_GLOBAL. */
        g_assert_not_reached();
    }
}

void tcg_temp_free_i32(TCGv_i32 arg)
{
    tcg_temp_free_internal(tcgv_i32_temp(arg));
}

void tcg_temp_free_i64(TCGv_i64 arg)
{
    tcg_temp_free_internal(tcgv_i64_temp(arg));
}

void tcg_temp_free_i128(TCGv_i128 arg)
{
    tcg_temp_free_internal(tcgv_i128_temp(arg));
}

void tcg_temp_free_ptr(TCGv_ptr arg)
{
    tcg_temp_free_internal(tcgv_ptr_temp(arg));
}

void tcg_temp_free_vec(TCGv_vec arg)
{
    tcg_temp_free_internal(tcgv_vec_temp(arg));
}

TCGTemp *tcg_constant_internal(TCGType type, int64_t val)
{
    TCGContext *s = tcg_ctx;
    GHashTable *h = s->const_table[type];
    TCGTemp *ts;

    if (h == NULL) {
        h = g_hash_table_new(g_int64_hash, g_int64_equal);
        s->const_table[type] = h;
    }

    if (type == TCG_TYPE_I32) {
        val = (int32_t)val;
    }

    ts = g_hash_table_lookup(h, &val);
    if (ts == NULL) {
        ts = tcg_temp_alloc(s);
        ts->base_type = type;
        ts->type = type;
        ts->kind = TEMP_CONST;
        ts->temp_allocated = 1;
        ts->val = val;
        g_hash_table_insert(h, &ts->val, ts);
    }

    return ts;
}

TCGv_i32 tcg_constant_i32(int32_t val)
{
    return temp_tcgv_i32(tcg_constant_internal(TCG_TYPE_I32, val));
}

TCGv_i64 tcg_constant_i64(int64_t val)
{
    return temp_tcgv_i64(tcg_constant_internal(TCG_TYPE_I64, val));
}

TCGv_vaddr tcg_constant_vaddr(uintptr_t val)
{
    return temp_tcgv_vaddr(tcg_constant_internal(TCG_TYPE_PTR, val));
}

TCGv_ptr tcg_constant_ptr_int(intptr_t val)
{
    return temp_tcgv_ptr(tcg_constant_internal(TCG_TYPE_PTR, val));
}

TCGv_vec tcg_constant_vec(TCGType type, unsigned vece, int64_t val)
{
    val = dup_const(vece, val);
    return temp_tcgv_vec(tcg_constant_internal(type, val));
}

TCGv_vec tcg_constant_vec_matching(TCGv_vec match, unsigned vece, int64_t val)
{
    TCGTemp *t = tcgv_vec_temp(match);

    tcg_debug_assert(t->temp_allocated != 0);
    return tcg_constant_vec(t->base_type, vece, val);
}

#ifdef CONFIG_DEBUG_TCG
size_t temp_idx(TCGTemp *ts)
{
    ptrdiff_t n = ts - tcg_ctx->temps;
    assert(n >= 0 && n < tcg_ctx->nb_temps);
    return n;
}

TCGTemp *tcgv_i32_temp(TCGv_i32 v)
{
    uintptr_t o = (uintptr_t)v - offsetof(TCGContext, temps);

    assert(o < sizeof(TCGTemp) * tcg_ctx->nb_temps);
    assert(o % sizeof(TCGTemp) == 0);

    return (void *)tcg_ctx + (uintptr_t)v;
}
#endif /* CONFIG_DEBUG_TCG */

/*
 * Return true if OP may appear in the opcode stream with TYPE.
 * Test the runtime variable that controls each opcode.
 */
bool tcg_flags_dead;
bool tcg_lazy_incdec;
bool tcg_ccentry;
bool tcg_lazy_rot;
bool tcg_faultflags;

void tcg_global_fault_optional(TCGTemp *ts)
{
    TCGContext *s = tcg_ctx;
    unsigned n = 0;

    tcg_debug_assert(ts->kind == TEMP_GLOBAL);
    ts->fault_optional = 1;

    /* Bit n: the n-th fault-optional global by index, as flags_use's. */
    s->fault_all = 0;
    for (int i = 0; i < s->nb_globals; i++) {
        TCGTemp *t = &s->temps[i];

        t->fault_bit = t->fault_optional ? 1u << n++ : 0;
        s->fault_all |= t->fault_bit;
    }
    assert(n <= 8);
}

bool tcg_op_supported(TCGOpcode op, TCGType type, unsigned flags)
{
    bool has_type;

    switch (type) {
    case TCG_TYPE_I32:
    case TCG_TYPE_I64:
        has_type = true;
        break;
    case TCG_TYPE_V64:
        has_type = TCG_TARGET_HAS_v64;
        break;
    case TCG_TYPE_V128:
        has_type = TCG_TARGET_HAS_v128;
        break;
    case TCG_TYPE_V256:
        has_type = TCG_TARGET_HAS_v256;
        break;
    default:
        has_type = false;
        break;
    }

    switch (op) {
    case INDEX_op_nzcv_brcond:
        return tcg_nzcv_host();
    case INDEX_op_discard:
    case INDEX_op_flags_use:
    case INDEX_op_smc_check:
    case INDEX_op_set_label:
    case INDEX_op_call:
    case INDEX_op_br:
    case INDEX_op_mb:
    case INDEX_op_spin_hint:
    case INDEX_op_insn_start:
    case INDEX_op_exit_tb:
    case INDEX_op_goto_tb:
    case INDEX_op_goto_ptr:
        return true;

    case INDEX_op_goto_tb_cold:
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
        return true;
#else
        return false;
#endif
    case INDEX_op_call_tb:
    case INDEX_op_ret_cancel:
#ifdef TCG_TARGET_HAS_RETSTACK
        return true;
#else
        return false;
#endif
    case INDEX_op_push_ret:
    case INDEX_op_call_ptr:
    case INDEX_op_ret_tb:
        goto do_lookup;

    case INDEX_op_qemu_ld:
    case INDEX_op_qemu_st:
        tcg_debug_assert(type <= TCG_TYPE_REG);
        return true;

    case INDEX_op_qemu_ld2:
    case INDEX_op_qemu_st2:
        tcg_debug_assert(type == TCG_TYPE_I128);
        goto do_lookup;

    case INDEX_op_qemu_ld_x:
    case INDEX_op_qemu_st_x:
    case INDEX_op_qemu_atomic:
        tcg_debug_assert(type <= TCG_TYPE_REG);
        goto do_lookup;

    case INDEX_op_add:
    case INDEX_op_and:
    case INDEX_op_brcond:
    case INDEX_op_deposit:
    case INDEX_op_extract:
    case INDEX_op_ld8u:
    case INDEX_op_ld8s:
    case INDEX_op_ld16u:
    case INDEX_op_ld16s:
    case INDEX_op_ld:
    case INDEX_op_mov:
    case INDEX_op_movcond:
    case INDEX_op_negsetcond:
    case INDEX_op_or:
    case INDEX_op_setcond:
    case INDEX_op_sextract:
    case INDEX_op_st8:
    case INDEX_op_st16:
    case INDEX_op_st:
    case INDEX_op_xor:
        return has_type;

    case INDEX_op_ld32u:
    case INDEX_op_ld32s:
    case INDEX_op_st32:
    case INDEX_op_ext_i32_i64:
    case INDEX_op_extu_i32_i64:
    case INDEX_op_extrl_i64_i32:
    case INDEX_op_extrh_i64_i32:
        return true;

    case INDEX_op_mov_vec:
    case INDEX_op_dup_vec:
    case INDEX_op_dupm_vec:
    case INDEX_op_ld_vec:
    case INDEX_op_st_vec:
    case INDEX_op_add_vec:
    case INDEX_op_sub_vec:
    case INDEX_op_and_vec:
    case INDEX_op_or_vec:
    case INDEX_op_xor_vec:
    case INDEX_op_cmp_vec:
        return has_type;
    case INDEX_op_not_vec:
        return has_type && TCG_TARGET_HAS_not_vec;
    case INDEX_op_neg_vec:
        return has_type && TCG_TARGET_HAS_neg_vec;
    case INDEX_op_abs_vec:
        return has_type && TCG_TARGET_HAS_abs_vec;
    case INDEX_op_andc_vec:
        return has_type && TCG_TARGET_HAS_andc_vec;
    case INDEX_op_orc_vec:
        return has_type && TCG_TARGET_HAS_orc_vec;
    case INDEX_op_nand_vec:
        return has_type && TCG_TARGET_HAS_nand_vec;
    case INDEX_op_nor_vec:
        return has_type && TCG_TARGET_HAS_nor_vec;
    case INDEX_op_eqv_vec:
        return has_type && TCG_TARGET_HAS_eqv_vec;
    case INDEX_op_mul_vec:
        return has_type && TCG_TARGET_HAS_mul_vec;
    case INDEX_op_shli_vec:
    case INDEX_op_shri_vec:
    case INDEX_op_sari_vec:
        return has_type && TCG_TARGET_HAS_shi_vec;
    case INDEX_op_shls_vec:
    case INDEX_op_shrs_vec:
    case INDEX_op_sars_vec:
        return has_type && TCG_TARGET_HAS_shs_vec;
    case INDEX_op_shlv_vec:
    case INDEX_op_shrv_vec:
    case INDEX_op_sarv_vec:
        return has_type && TCG_TARGET_HAS_shv_vec;
    case INDEX_op_rotli_vec:
        return has_type && TCG_TARGET_HAS_roti_vec;
    case INDEX_op_rotls_vec:
        return has_type && TCG_TARGET_HAS_rots_vec;
    case INDEX_op_rotlv_vec:
    case INDEX_op_rotrv_vec:
        return has_type && TCG_TARGET_HAS_rotv_vec;
    case INDEX_op_ssadd_vec:
    case INDEX_op_usadd_vec:
    case INDEX_op_sssub_vec:
    case INDEX_op_ussub_vec:
        return has_type && TCG_TARGET_HAS_sat_vec;
    case INDEX_op_smin_vec:
    case INDEX_op_umin_vec:
    case INDEX_op_smax_vec:
    case INDEX_op_umax_vec:
        return has_type && TCG_TARGET_HAS_minmax_vec;
    case INDEX_op_bitsel_vec:
        return has_type && TCG_TARGET_HAS_bitsel_vec;
    case INDEX_op_cmpsel_vec:
        return has_type && TCG_TARGET_HAS_cmpsel_vec;
    case INDEX_op_concat_i64_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_concat_vec;
    case INDEX_op_tbl_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_tbl_vec;
    case INDEX_op_zip_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_zip_vec;
    case INDEX_op_ext_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_ext_vec;
    case INDEX_op_widen_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_widen_vec;
    case INDEX_op_mulw_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_mulw_vec;
    case INDEX_op_addp_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_addp_vec;
    case INDEX_op_sdot4_vec:
    case INDEX_op_udot4_vec:
    case INDEX_op_usdot4_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_dot4_vec;
    case INDEX_op_sha1c_vec:
    case INDEX_op_sha1p_vec:
    case INDEX_op_sha1m_vec:
    case INDEX_op_sha1h_vec:
    case INDEX_op_sha1su1_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_sha1_vec;
    case INDEX_op_aese_vec:
    case INDEX_op_aesd_vec:
    case INDEX_op_aesmc_vec:
    case INDEX_op_aesimc_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_aes_vec;
    case INDEX_op_sha256h_vec:
    case INDEX_op_sha256h2_vec:
    case INDEX_op_sha256su0_vec:
    case INDEX_op_sha256su1_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_sha256_vec;
    case INDEX_op_clmul64_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_clmul64_vec;
    case INDEX_op_narrow_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_narrow_vec;
    case INDEX_op_abd_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_abd_vec;
    case INDEX_op_addlp_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_addlp_vec;
    case INDEX_op_avgr_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_avgr_vec;
    case INDEX_op_qemu_ld_vec:
    case INDEX_op_qemu_st_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_qemu_ldst_vec;
    case INDEX_op_qemu_ld_vec_x:
    case INDEX_op_qemu_st_vec_x:
#ifdef TCG_TARGET_HAS_LDST_X
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_qemu_ldst_vec;
#else
        return false;
#endif
    case INDEX_op_perm_vec:
        return type == TCG_TYPE_V128 && TCG_TARGET_HAS_perm_vec;
    case INDEX_op_extract_vec:
        return has_type && TCG_TARGET_HAS_extract_vec;
    case INDEX_op_insert_vec:
        return has_type && TCG_TARGET_HAS_insert_vec;
    case INDEX_op_fadd_vec:
    case INDEX_op_fsub_vec:
    case INDEX_op_fmul_vec:
    case INDEX_op_fdiv_vec:
    case INDEX_op_fmin_vec:
    case INDEX_op_fmax_vec:
    case INDEX_op_fsqrt_vec:
    case INDEX_op_fneg_vec:
    case INDEX_op_fmla_vec:
    case INDEX_op_fmls_vec:
    case INDEX_op_fcmp_vec:
    case INDEX_op_scvtf_vec:
    case INDEX_op_fcvtzs_vec:
    case INDEX_op_frintx_vec:
    case INDEX_op_frint_vec:
    case INDEX_op_frint32_vec:
    case INDEX_op_fcvtl_vec:
    case INDEX_op_fcvtn_vec:
    case INDEX_op_fcvtn2_vec:
    case INDEX_op_fadds_vec:
    case INDEX_op_fsubs_vec:
    case INDEX_op_fmuls_vec:
    case INDEX_op_fdivs_vec:
    case INDEX_op_fmins_vec:
    case INDEX_op_fmaxs_vec:
    case INDEX_op_fsqrts_vec:
    case INDEX_op_frintxs_vec:
    case INDEX_op_frints_vec:
    case INDEX_op_fmadds_vec:
    case INDEX_op_fmsubs_vec:
    case INDEX_op_fnmadds_vec:
    case INDEX_op_fnmsubs_vec:
    case INDEX_op_fcmps_vec:
    case INDEX_op_fcvts_vec:
    case INDEX_op_movs_vec:
    case INDEX_op_fcmp3_vec:
    case INDEX_op_scvtfs_vec:
    case INDEX_op_fcvtzsi_vec:
    case INDEX_op_frecpe_vec:
    case INDEX_op_frsqrte_vec:
    case INDEX_op_frecpes_vec:
    case INDEX_op_frsqrtes_vec:
        return has_type && TCG_TARGET_HAS_fp_vec;
    case INDEX_op_movz_vec:
        return has_type && TCG_TARGET_HAS_movz_vec;

    default:
        if (op < INDEX_op_last_generic) {
            const TCGOutOp *outop;
            TCGConstraintSetIndex con_set;

            if (!has_type) {
                return false;
            }

    do_lookup:
            outop = all_outop[op];
            tcg_debug_assert(outop != NULL);

            con_set = outop->static_constraint;
            if (con_set == C_Dynamic) {
                con_set = outop->dynamic_constraint(type, flags);
            }
            if (con_set >= 0) {
                return true;
            }
            tcg_debug_assert(con_set == C_NotImplemented);
            return false;
        }
        tcg_debug_assert(op < NB_OPS);
        return true;

    case INDEX_op_last_generic:
        g_assert_not_reached();
    }
}

bool tcg_op_deposit_valid(TCGType type, unsigned ofs, unsigned len)
{
    unsigned width;

    tcg_debug_assert(type == TCG_TYPE_I32 || type == TCG_TYPE_I64);
    width = (type == TCG_TYPE_I32 ? 32 : 64);

    tcg_debug_assert(ofs < width);
    tcg_debug_assert(len > 0);
    tcg_debug_assert(len <= width - ofs);

    return TCG_TARGET_deposit_valid(type, ofs, len);
}

static TCGOp *tcg_op_alloc(TCGOpcode opc, unsigned nargs);

static void tcg_gen_callN(void *func, TCGHelperInfo *info,
                          TCGTemp *ret, TCGTemp **args)
{
    TCGv_i64 extend_free[MAX_CALL_IARGS];
    int n_extend = 0;
    TCGOp *op;
    int i, n, pi = 0, total_args;

    if (unlikely(g_once_init_enter(HELPER_INFO_INIT(info)))) {
        init_call_layout(info);
        g_once_init_leave(HELPER_INFO_INIT(info), HELPER_INFO_INIT_VAL(info));
    }

    /*
     * A helper may access guest memory: a run of grouped guest accesses
     * ends before it, as before the ops tcg_emit_op checks.  A helper
     * without side effects doesn't (a guest access may fault).
     */
    if (unlikely(tcg_ctx->tso_run_ld || tcg_ctx->tso_run_st) &&
        !tcg_ctx->tso_run_emit && !tcg_ctx->ldst_unordered &&
        !tcg_ctx->emit_before_op &&
        !(info->flags & TCG_CALL_NO_SIDE_EFFECTS)) {
        tcg_tso_run_end();
    }

    total_args = info->nr_out + info->nr_in + 2;
    op = tcg_op_alloc(INDEX_op_call, total_args);

#ifdef CONFIG_PLUGIN
    /* Flag helpers that may affect guest state */
    if (tcg_ctx->plugin_insn && !(info->flags & TCG_CALL_NO_SIDE_EFFECTS)) {
        tcg_ctx->plugin_insn->calls_helpers = true;
    }
#endif

    TCGOP_CALLO(op) = n = info->nr_out;
    switch (n) {
    case 0:
        tcg_debug_assert(ret == NULL);
        break;
    case 1:
        tcg_debug_assert(ret != NULL);
        op->args[pi++] = temp_arg(ret);
        break;
    case 2:
    case 4:
        tcg_debug_assert(ret != NULL);
        tcg_debug_assert(ret->base_type == ret->type + ctz32(n));
        tcg_debug_assert(ret->temp_subindex == 0);
        for (i = 0; i < n; ++i) {
            op->args[pi++] = temp_arg(ret + i);
        }
        break;
    default:
        g_assert_not_reached();
    }

    TCGOP_CALLI(op) = n = info->nr_in;
    for (i = 0; i < n; i++) {
        const TCGCallArgumentLoc *loc = &info->in[i];
        TCGTemp *ts = args[loc->arg_idx] + loc->tmp_subindex;

        switch (loc->kind) {
        case TCG_CALL_ARG_NORMAL:
        case TCG_CALL_ARG_BY_REF:
        case TCG_CALL_ARG_BY_REF_N:
            op->args[pi++] = temp_arg(ts);
            break;

        case TCG_CALL_ARG_EXTEND_U:
        case TCG_CALL_ARG_EXTEND_S:
            {
                TCGv_i64 temp = tcg_temp_ebb_new_i64();
                TCGv_i32 orig = temp_tcgv_i32(ts);

                if (loc->kind == TCG_CALL_ARG_EXTEND_S) {
                    tcg_gen_ext_i32_i64(temp, orig);
                } else {
                    tcg_gen_extu_i32_i64(temp, orig);
                }
                op->args[pi++] = tcgv_i64_arg(temp);
                extend_free[n_extend++] = temp;
            }
            break;

        default:
            g_assert_not_reached();
        }
    }
    op->args[pi++] = (uintptr_t)func;
    op->args[pi++] = (uintptr_t)info;
    tcg_debug_assert(pi == total_args);

    if (tcg_ctx->emit_before_op) {
        QTAILQ_INSERT_BEFORE(tcg_ctx->emit_before_op, op, link);
    } else {
        QTAILQ_INSERT_TAIL(&tcg_ctx->ops, op, link);
    }

    tcg_debug_assert(n_extend < ARRAY_SIZE(extend_free));
    for (i = 0; i < n_extend; ++i) {
        tcg_temp_free_i64(extend_free[i]);
    }
}

void tcg_gen_call0(void *func, TCGHelperInfo *info, TCGTemp *ret)
{
    tcg_gen_callN(func, info, ret, NULL);
}

void tcg_gen_call1(void *func, TCGHelperInfo *info, TCGTemp *ret, TCGTemp *t1)
{
    tcg_gen_callN(func, info, ret, &t1);
}

void tcg_gen_call2(void *func, TCGHelperInfo *info, TCGTemp *ret,
                   TCGTemp *t1, TCGTemp *t2)
{
    TCGTemp *args[2] = { t1, t2 };
    tcg_gen_callN(func, info, ret, args);
}

void tcg_gen_call3(void *func, TCGHelperInfo *info, TCGTemp *ret,
                   TCGTemp *t1, TCGTemp *t2, TCGTemp *t3)
{
    TCGTemp *args[3] = { t1, t2, t3 };
    tcg_gen_callN(func, info, ret, args);
}

void tcg_gen_call4(void *func, TCGHelperInfo *info, TCGTemp *ret,
                   TCGTemp *t1, TCGTemp *t2, TCGTemp *t3, TCGTemp *t4)
{
    TCGTemp *args[4] = { t1, t2, t3, t4 };
    tcg_gen_callN(func, info, ret, args);
}

void tcg_gen_call5(void *func, TCGHelperInfo *info, TCGTemp *ret, TCGTemp *t1,
                   TCGTemp *t2, TCGTemp *t3, TCGTemp *t4, TCGTemp *t5)
{
    TCGTemp *args[5] = { t1, t2, t3, t4, t5 };
    tcg_gen_callN(func, info, ret, args);
}

void tcg_gen_call6(void *func, TCGHelperInfo *info, TCGTemp *ret,
                   TCGTemp *t1, TCGTemp *t2, TCGTemp *t3,
                   TCGTemp *t4, TCGTemp *t5, TCGTemp *t6)
{
    TCGTemp *args[6] = { t1, t2, t3, t4, t5, t6 };
    tcg_gen_callN(func, info, ret, args);
}

void tcg_gen_call7(void *func, TCGHelperInfo *info, TCGTemp *ret, TCGTemp *t1,
                   TCGTemp *t2, TCGTemp *t3, TCGTemp *t4,
                   TCGTemp *t5, TCGTemp *t6, TCGTemp *t7)
{
    TCGTemp *args[7] = { t1, t2, t3, t4, t5, t6, t7 };
    tcg_gen_callN(func, info, ret, args);
}

static void tcg_reg_alloc_start(TCGContext *s)
{
    int i, n;

    for (i = 0, n = s->nb_temps; i < n; i++) {
        TCGTemp *ts = &s->temps[i];
        TCGTempVal val = TEMP_VAL_MEM;

        switch (ts->kind) {
        case TEMP_CONST:
            val = TEMP_VAL_CONST;
            break;
        case TEMP_FIXED:
            val = TEMP_VAL_REG;
            break;
        case TEMP_GLOBAL:
            break;
        case TEMP_EBB:
            val = TEMP_VAL_DEAD;
            /* fall through */
        case TEMP_TB:
            ts->mem_allocated = 0;
            break;
        default:
            g_assert_not_reached();
        }
        ts->val_type = val;
        ts->desc = 0;
    }

    memset(s->reg_to_temp, 0, sizeof(s->reg_to_temp));
    s->mapped_regs = 0;

    /* The globals' coherence is the last TB's: all may be away from rest. */
    memset(&s->xblk_named, 0, sizeof(s->xblk_named));
    bitmap_copy(s->xblk_named.l, s->la_named, s->nb_globals);
    bitmap_set(s->xblk_named.l, s->nb_globals, s->nb_temps - s->nb_globals);
    s->xblk_active = s->xblk_named;
}

static char *tcg_get_arg_str_ptr(TCGContext *s, char *buf, int buf_size,
                                 TCGTemp *ts)
{
    int idx = temp_idx(ts);

    switch (ts->kind) {
    case TEMP_FIXED:
    case TEMP_GLOBAL:
        pstrcpy(buf, buf_size, ts->name);
        break;
    case TEMP_TB:
        snprintf(buf, buf_size, "loc%d", idx - s->nb_globals);
        break;
    case TEMP_EBB:
        snprintf(buf, buf_size, "tmp%d", idx - s->nb_globals);
        break;
    case TEMP_CONST:
        switch (ts->type) {
        case TCG_TYPE_I32:
            snprintf(buf, buf_size, "$0x%x", (int32_t)ts->val);
            break;
        case TCG_TYPE_I64:
            snprintf(buf, buf_size, "$0x%" PRIx64, ts->val);
            break;
        case TCG_TYPE_V64:
        case TCG_TYPE_V128:
        case TCG_TYPE_V256:
            snprintf(buf, buf_size, "v%d$0x%" PRIx64,
                     64 << (ts->type - TCG_TYPE_V64), ts->val);
            break;
        default:
            g_assert_not_reached();
        }
        break;
    }
    return buf;
}

static char *tcg_get_arg_str(TCGContext *s, char *buf,
                             int buf_size, TCGArg arg)
{
    return tcg_get_arg_str_ptr(s, buf, buf_size, arg_temp(arg));
}

static const char * const cond_name[] =
{
    [TCG_COND_NEVER] = "never",
    [TCG_COND_ALWAYS] = "always",
    [TCG_COND_EQ] = "eq",
    [TCG_COND_NE] = "ne",
    [TCG_COND_LT] = "lt",
    [TCG_COND_GE] = "ge",
    [TCG_COND_LE] = "le",
    [TCG_COND_GT] = "gt",
    [TCG_COND_LTU] = "ltu",
    [TCG_COND_GEU] = "geu",
    [TCG_COND_LEU] = "leu",
    [TCG_COND_GTU] = "gtu",
    [TCG_COND_TSTEQ] = "tsteq",
    [TCG_COND_TSTNE] = "tstne",
};

static const char * const ldst_name[(MO_BSWAP | MO_SSIZE) + 1] =
{
    [MO_UB]   = "ub",
    [MO_SB]   = "sb",
    [MO_LEUW] = "leuw",
    [MO_LESW] = "lesw",
    [MO_LEUL] = "leul",
    [MO_LESL] = "lesl",
    [MO_LEUQ] = "leq",
    [MO_BEUW] = "beuw",
    [MO_BESW] = "besw",
    [MO_BEUL] = "beul",
    [MO_BESL] = "besl",
    [MO_BEUQ] = "beq",
    [MO_128 + MO_BE] = "beo",
    [MO_128 + MO_LE] = "leo",
};

static const char * const alignment_name[(MO_AMASK >> MO_ASHIFT) + 1] = {
    [MO_UNALN >> MO_ASHIFT]    = "un+",
    [MO_ALIGN >> MO_ASHIFT]    = "al+",
    [MO_ALIGN_2 >> MO_ASHIFT]  = "al2+",
    [MO_ALIGN_4 >> MO_ASHIFT]  = "al4+",
    [MO_ALIGN_8 >> MO_ASHIFT]  = "al8+",
    [MO_ALIGN_16 >> MO_ASHIFT] = "al16+",
    [MO_ALIGN_32 >> MO_ASHIFT] = "al32+",
    [MO_ALIGN_64 >> MO_ASHIFT] = "al64+",
};

static const char * const atom_name[(MO_ATOM_MASK >> MO_ATOM_SHIFT) + 1] = {
    [MO_ATOM_IFALIGN >> MO_ATOM_SHIFT] = "",
    [MO_ATOM_IFALIGN_PAIR >> MO_ATOM_SHIFT] = "pair+",
    [MO_ATOM_WITHIN16 >> MO_ATOM_SHIFT] = "w16+",
    [MO_ATOM_WITHIN16_PAIR >> MO_ATOM_SHIFT] = "w16p+",
    [MO_ATOM_SUBALIGN >> MO_ATOM_SHIFT] = "sub+",
    [MO_ATOM_NONE >> MO_ATOM_SHIFT] = "noat+",
};

static const char bswap_flag_name[][6] = {
    [TCG_BSWAP_IZ] = "iz",
    [TCG_BSWAP_OZ] = "oz",
    [TCG_BSWAP_OS] = "os",
    [TCG_BSWAP_IZ | TCG_BSWAP_OZ] = "iz,oz",
    [TCG_BSWAP_IZ | TCG_BSWAP_OS] = "iz,os",
};

#ifdef CONFIG_PLUGIN
static const char * const plugin_from_name[] = {
    "from-tb",
    "from-insn",
    "after-insn",
    "after-tb",
};
#endif

static inline bool tcg_regset_single(TCGRegSet d)
{
    return (d & (d - 1)) == 0;
}

static inline TCGReg tcg_regset_first(TCGRegSet d)
{
    if (TCG_TARGET_NB_REGS <= 32) {
        return ctz32(d);
    } else {
        return ctz64(d);
    }
}

/* Return only the number of characters output -- no error return. */
#define ne_fprintf(...) \
    ({ int ret_ = fprintf(__VA_ARGS__); ret_ >= 0 ? ret_ : 0; })

void tcg_dump_ops(TCGContext *s, FILE *f, bool have_prefs)
{
    char buf[128];
    TCGOp *op;

    QTAILQ_FOREACH(op, &s->ops, link) {
        int i, k, nb_oargs, nb_iargs, nb_cargs;
        const TCGOpDef *def;
        TCGOpcode c;
        int col = 0;

        c = op->opc;
        def = &tcg_op_defs[c];

        if (c == INDEX_op_insn_start) {
            nb_oargs = 0;
            col += ne_fprintf(f, "\n ----");

            for (i = 0, k = INSN_START_WORDS; i < k; ++i) {
                col += ne_fprintf(f, " %016" PRIx64,
                                  tcg_get_insn_start_param(op, i));
            }
        } else if (c == INDEX_op_call) {
            const TCGHelperInfo *info = tcg_call_info(op);
            void *func = tcg_call_func(op);

            /* variable number of arguments */
            nb_oargs = TCGOP_CALLO(op);
            nb_iargs = TCGOP_CALLI(op);
            nb_cargs = def->nb_cargs;

            col += ne_fprintf(f, " %s ", def->name);

            /*
             * Print the function name from TCGHelperInfo, if available.
             * Note that plugins have a template function for the info,
             * but the actual function pointer comes from the plugin.
             */
            if (func == info->func) {
                col += ne_fprintf(f, "%s", info->name);
            } else {
                col += ne_fprintf(f, "plugin(%p)", func);
            }

            col += ne_fprintf(f, ",$0x%x,$%d", info->flags, nb_oargs);
            for (i = 0; i < nb_oargs; i++) {
                col += ne_fprintf(f, ",%s", tcg_get_arg_str(s, buf, sizeof(buf),
                                                            op->args[i]));
            }
            for (i = 0; i < nb_iargs; i++) {
                TCGArg arg = op->args[nb_oargs + i];
                const char *t = tcg_get_arg_str(s, buf, sizeof(buf), arg);
                col += ne_fprintf(f, ",%s", t);
            }
        } else {
            if (def->flags & TCG_OPF_INT) {
                col += ne_fprintf(f, " %s_i%d ",
                                  def->name,
                                  tcg_type_bits(TCGOP_TYPE(op)));
            } else if (def->flags & TCG_OPF_VECTOR) {
                col += ne_fprintf(f, "%s v%d,e%d,",
                                  def->name,
                                  tcg_type_bits(TCGOP_TYPE(op)),
                                  8 << TCGOP_VECE(op));
            } else {
                col += ne_fprintf(f, " %s ", def->name);
            }

            nb_oargs = def->nb_oargs;
            nb_iargs = def->nb_iargs;
            nb_cargs = def->nb_cargs;

            k = 0;
            for (i = 0; i < nb_oargs; i++) {
                const char *sep =  k ? "," : "";
                col += ne_fprintf(f, "%s%s", sep,
                                  tcg_get_arg_str(s, buf, sizeof(buf),
                                                  op->args[k++]));
            }
            for (i = 0; i < nb_iargs; i++) {
                const char *sep =  k ? "," : "";
                col += ne_fprintf(f, "%s%s", sep,
                                  tcg_get_arg_str(s, buf, sizeof(buf),
                                                  op->args[k++]));
            }
            switch (c) {
            case INDEX_op_brcond:
            case INDEX_op_setcond:
            case INDEX_op_negsetcond:
            case INDEX_op_movcond:
            case INDEX_op_cmp_vec:
            case INDEX_op_cmpsel_vec:
            case INDEX_op_fcmp_vec:
            case INDEX_op_fcmps_vec:
                if (op->args[k] < ARRAY_SIZE(cond_name)
                    && cond_name[op->args[k]]) {
                    col += ne_fprintf(f, ",%s", cond_name[op->args[k++]]);
                } else {
                    col += ne_fprintf(f, ",$0x%" TCG_PRIlx, op->args[k++]);
                }
                i = 1;
                break;
            case INDEX_op_qemu_ld:
            case INDEX_op_qemu_st:
            case INDEX_op_qemu_ld2:
            case INDEX_op_qemu_st2:
            case INDEX_op_qemu_ld_vec:
            case INDEX_op_qemu_st_vec:
            case INDEX_op_qemu_ld_x:
            case INDEX_op_qemu_st_x:
            case INDEX_op_qemu_ld_vec_x:
            case INDEX_op_qemu_st_vec_x:
            case INDEX_op_qemu_atomic:
                {
                    const char *s_al, *s_tlb, *s_op, *s_at;
                    TCGArg xarg = op->args[k];
                    MemOpIdx oi = (MemOpIdx)op->args[k++];
                    MemOp mop = get_memop(oi);
                    unsigned ix = get_mmuidx(oi);

                    s_tlb = mop & MO_ALIGN_TLB_ONLY ? "tlb+" : "";
                    s_al = alignment_name[(mop & MO_AMASK) >> MO_ASHIFT];
                    s_op = ldst_name[mop & (MO_BSWAP | MO_SSIZE)];
                    s_at = atom_name[(mop & MO_ATOM_MASK) >> MO_ATOM_SHIFT];
                    mop &= ~(MO_AMASK | MO_BSWAP | MO_SSIZE |
                             MO_ATOM_MASK | MO_ALIGN_TLB_ONLY);

                    /* If all fields are accounted for, print symbolically. */
                    if (!mop && s_al && s_op && s_at) {
                        col += ne_fprintf(f, ",%s%s%s%s,%u",
                                          s_at, s_al, s_tlb, s_op, ix);
                    } else {
                        mop = get_memop(oi);
                        col += ne_fprintf(f, ",$0x%x,%u", mop, ix);
                    }
                    if (c == INDEX_op_qemu_ld_x || c == INDEX_op_qemu_st_x ||
                        c == INDEX_op_qemu_ld_vec_x ||
                        c == INDEX_op_qemu_st_vec_x) {
                        unsigned xs = tcg_ldst_x_shift(xarg);

                        if (xs == TCG_LDST_X_SCALED) {
                            col += ne_fprintf(f, ",ofs %d*size",
                                              tcg_ldst_x_ofs(xarg));
                        } else {
                            col += ne_fprintf(f, ",lsl %u,ofs %d", xs,
                                              tcg_ldst_x_ofs(xarg));
                        }
                    }
                    i = 1;
                }
                break;
            case INDEX_op_bswap16:
            case INDEX_op_bswap32:
            case INDEX_op_bswap64:
            case INDEX_op_revbit32:
                {
                    TCGArg flags = op->args[k];
                    const char *name = NULL;

                    if (flags < ARRAY_SIZE(bswap_flag_name)) {
                        name = bswap_flag_name[flags];
                    }
                    if (name && name[0]) {
                        col += ne_fprintf(f, ",%s", name);
                    } else {
                        col += ne_fprintf(f, ",$0x%" TCG_PRIlx, flags);
                    }
                    i = k = 1;
                }
                break;
#ifdef CONFIG_PLUGIN
            case INDEX_op_plugin_cb:
                {
                    TCGArg from = op->args[k++];
                    const char *name = NULL;

                    if (from < ARRAY_SIZE(plugin_from_name)) {
                        name = plugin_from_name[from];
                    }
                    if (name) {
                        col += ne_fprintf(f, "%s", name);
                    } else {
                        col += ne_fprintf(f, "$0x%" TCG_PRIlx, from);
                    }
                    i = 1;
                }
                break;
#endif
            default:
                i = 0;
                break;
            }
            switch (c) {
            case INDEX_op_set_label:
            case INDEX_op_br:
            case INDEX_op_brcond:
                col += ne_fprintf(f, "%s$L%d", k ? "," : "",
                                  arg_label(op->args[k])->id);
                i++, k++;
                break;
            case INDEX_op_mb:
                {
                    TCGBar membar = op->args[k];
                    const char *b_op, *m_op;

                    switch (membar & TCG_BAR_SC) {
                    case 0:
                        b_op = "none";
                        break;
                    case TCG_BAR_LDAQ:
                        b_op = "acq";
                        break;
                    case TCG_BAR_STRL:
                        b_op = "rel";
                        break;
                    case TCG_BAR_SC:
                        b_op = "seq";
                        break;
                    default:
                        g_assert_not_reached();
                    }

                    switch (membar & TCG_MO_ALL) {
                    case 0:
                        m_op = "none";
                        break;
                    case TCG_MO_LD_LD:
                        m_op = "rr";
                        break;
                    case TCG_MO_LD_ST:
                        m_op = "rw";
                        break;
                    case TCG_MO_ST_LD:
                        m_op = "wr";
                        break;
                    case TCG_MO_ST_ST:
                        m_op = "ww";
                        break;
                    case TCG_MO_LD_LD | TCG_MO_LD_ST:
                        m_op = "rr+rw";
                        break;
                    case TCG_MO_LD_LD | TCG_MO_ST_LD:
                        m_op = "rr+wr";
                        break;
                    case TCG_MO_LD_LD | TCG_MO_ST_ST:
                        m_op = "rr+ww";
                        break;
                    case TCG_MO_LD_ST | TCG_MO_ST_LD:
                        m_op = "rw+wr";
                        break;
                    case TCG_MO_LD_ST | TCG_MO_ST_ST:
                        m_op = "rw+ww";
                        break;
                    case TCG_MO_ST_LD | TCG_MO_ST_ST:
                        m_op = "wr+ww";
                        break;
                    case TCG_MO_LD_LD | TCG_MO_LD_ST | TCG_MO_ST_LD:
                        m_op = "rr+rw+wr";
                        break;
                    case TCG_MO_LD_LD | TCG_MO_LD_ST | TCG_MO_ST_ST:
                        m_op = "rr+rw+ww";
                        break;
                    case TCG_MO_LD_LD | TCG_MO_ST_LD | TCG_MO_ST_ST:
                        m_op = "rr+wr+ww";
                        break;
                    case TCG_MO_LD_ST | TCG_MO_ST_LD | TCG_MO_ST_ST:
                        m_op = "rw+wr+ww";
                        break;
                    case TCG_MO_ALL:
                        m_op = "all";
                        break;
                    default:
                        g_assert_not_reached();
                    }

                    col += ne_fprintf(f, "%s%s:%s", (k ? "," : ""), b_op, m_op);
                    i++, k++;
                }
                break;
            default:
                break;
            }
            for (; i < nb_cargs; i++, k++) {
                col += ne_fprintf(f, "%s$0x%" TCG_PRIlx, k ? "," : "",
                                  op->args[k]);
            }
        }

        if (have_prefs || op->life) {
            for (; col < 40; ++col) {
                putc(' ', f);
            }
        }

        if (op->life) {
            unsigned life = op->life;

            if (c == INDEX_op_mov && (life & DESC_MOV)) {
                ne_fprintf(f, "  desc");
                life &= ~DESC_MOV;
            }
            if (life & (SYNC_ARG * 3)) {
                ne_fprintf(f, "  sync:");
                for (i = 0; i < 2; ++i) {
                    if (life & (SYNC_ARG << i)) {
                        ne_fprintf(f, " %d", i);
                    }
                }
            }
            life /= DEAD_ARG;
            if (life) {
                ne_fprintf(f, "  dead:");
                for (i = 0; life; ++i, life >>= 1) {
                    if (life & 1) {
                        ne_fprintf(f, " %d", i);
                    }
                }
            }
        }

        if (have_prefs) {
            for (i = 0; i < nb_oargs; ++i) {
                TCGRegSet set = output_pref(op, i);

                if (i == 0) {
                    ne_fprintf(f, "  pref=");
                } else {
                    ne_fprintf(f, ",");
                }
                if (set == 0) {
                    ne_fprintf(f, "none");
                } else if (set == MAKE_64BIT_MASK(0, TCG_TARGET_NB_REGS)) {
                    ne_fprintf(f, "all");
#ifdef CONFIG_DEBUG_TCG
                } else if (tcg_regset_single(set)) {
                    TCGReg reg = tcg_regset_first(set);
                    ne_fprintf(f, "%s", tcg_target_reg_names[reg]);
#endif
                } else if (TCG_TARGET_NB_REGS <= 32) {
                    ne_fprintf(f, "0x%x", (uint32_t)set);
                } else {
                    ne_fprintf(f, "0x%" PRIx64, (uint64_t)set);
                }
            }
        }

        putc('\n', f);
    }
}

/* we give more priority to constraints with less registers */
static int get_constraint_priority(const TCGArgConstraint *arg_ct, int k)
{
    int n;

    arg_ct += k;
    n = ctpop64(arg_ct->regs);

    /*
     * Sort constraints of a single register first, which includes output
     * aliases (which must exactly match the input already allocated).
     */
    if (n == 1 || arg_ct->oalias) {
        return INT_MAX;
    }

    /*
     * Sort register pairs next, first then second immediately after.
     * Arbitrarily sort multiple pairs by the index of the first reg;
     * there shouldn't be many pairs.
     */
    switch (arg_ct->pair) {
    case 1:
    case 3:
        return (k + 1) * 2;
    case 2:
        return (arg_ct->pair_index + 1) * 2 - 1;
    }

    /* Finally, sort by decreasing register count. */
    assert(n > 1);
    return -n;
}

/* sort from highest priority to lowest */
static void sort_constraints(TCGArgConstraint *a, int start, int n)
{
    int i, j;

    for (i = 0; i < n; i++) {
        a[start + i].sort_index = start + i;
    }
    if (n <= 1) {
        return;
    }
    for (i = 0; i < n - 1; i++) {
        for (j = i + 1; j < n; j++) {
            int p1 = get_constraint_priority(a, a[start + i].sort_index);
            int p2 = get_constraint_priority(a, a[start + j].sort_index);
            if (p1 < p2) {
                int tmp = a[start + i].sort_index;
                a[start + i].sort_index = a[start + j].sort_index;
                a[start + j].sort_index = tmp;
            }
        }
    }
}

static const TCGArgConstraint empty_cts[TCG_MAX_OP_ARGS];
static TCGArgConstraint all_cts[ARRAY_SIZE(constraint_sets)][TCG_MAX_OP_ARGS];

static void process_constraint_sets(void)
{
    for (size_t c = 0; c < ARRAY_SIZE(constraint_sets); ++c) {
        const TCGConstraintSet *tdefs = &constraint_sets[c];
        TCGArgConstraint *args_ct = all_cts[c];
        int nb_oargs = tdefs->nb_oargs;
        int nb_iargs = tdefs->nb_iargs;
        int nb_args = nb_oargs + nb_iargs;
        bool saw_alias_pair = false;

        for (int i = 0; i < nb_args; i++) {
            const char *ct_str = tdefs->args_ct_str[i];
            bool input_p = i >= nb_oargs;
            int o;

            switch (*ct_str) {
            case '0' ... '9':
                o = *ct_str - '0';
                tcg_debug_assert(input_p);
                tcg_debug_assert(o < nb_oargs);
                tcg_debug_assert(args_ct[o].regs != 0);
                tcg_debug_assert(!args_ct[o].oalias);
                args_ct[i] = args_ct[o];
                /* The output sets oalias.  */
                args_ct[o].oalias = 1;
                args_ct[o].alias_index = i;
                /* The input sets ialias. */
                args_ct[i].ialias = 1;
                args_ct[i].alias_index = o;
                if (args_ct[i].pair) {
                    saw_alias_pair = true;
                }
                tcg_debug_assert(ct_str[1] == '\0');
                continue;

            case '&':
                tcg_debug_assert(!input_p);
                args_ct[i].newreg = true;
                ct_str++;
                break;

            case 'p': /* plus */
                /* Allocate to the register after the previous. */
                tcg_debug_assert(i > (input_p ? nb_oargs : 0));
                o = i - 1;
                tcg_debug_assert(!args_ct[o].pair);
                tcg_debug_assert(!args_ct[o].ct);
                args_ct[i] = (TCGArgConstraint){
                    .pair = 2,
                    .pair_index = o,
                    .regs = args_ct[o].regs << 1,
                    .newreg = args_ct[o].newreg,
                };
                args_ct[o].pair = 1;
                args_ct[o].pair_index = i;
                tcg_debug_assert(ct_str[1] == '\0');
                continue;

            case 'm': /* minus */
                /* Allocate to the register before the previous. */
                tcg_debug_assert(i > (input_p ? nb_oargs : 0));
                o = i - 1;
                tcg_debug_assert(!args_ct[o].pair);
                tcg_debug_assert(!args_ct[o].ct);
                args_ct[i] = (TCGArgConstraint){
                    .pair = 1,
                    .pair_index = o,
                    .regs = args_ct[o].regs >> 1,
                    .newreg = args_ct[o].newreg,
                };
                args_ct[o].pair = 2;
                args_ct[o].pair_index = i;
                tcg_debug_assert(ct_str[1] == '\0');
                continue;
            }

            do {
                switch (*ct_str) {
                case 'i':
                    args_ct[i].ct |= TCG_CT_CONST;
                    break;
#ifdef TCG_REG_ZERO
                case 'z':
                    args_ct[i].ct |= TCG_CT_REG_ZERO;
                    break;
#endif

                /* Include all of the target-specific constraints. */

#undef CONST
#define CONST(CASE, MASK) \
    case CASE: args_ct[i].ct |= MASK; break;
#define REGS(CASE, MASK) \
    case CASE: args_ct[i].regs |= MASK; break;

#include "tcg-target-con-str.h"

#undef REGS
#undef CONST
                default:
                case '0' ... '9':
                case '&':
                case 'p':
                case 'm':
                    /* Typo in TCGConstraintSet constraint. */
                    g_assert_not_reached();
                }
            } while (*++ct_str != '\0');
        }

        /*
         * Fix up output pairs that are aliased with inputs.
         * When we created the alias, we copied pair from the output.
         * There are three cases:
         *    (1a) Pairs of inputs alias pairs of outputs.
         *    (1b) One input aliases the first of a pair of outputs.
         *    (2)  One input aliases the second of a pair of outputs.
         *
         * Case 1a is handled by making sure that the pair_index'es are
         * properly updated so that they appear the same as a pair of inputs.
         *
         * Case 1b is handled by setting the pair_index of the input to
         * itself, simply so it doesn't point to an unrelated argument.
         * Since we don't encounter the "second" during the input allocation
         * phase, nothing happens with the second half of the input pair.
         *
         * Case 2 is handled by setting the second input to pair=3, the
         * first output to pair=3, and the pair_index'es to match.
         */
        if (saw_alias_pair) {
            for (int i = nb_oargs; i < nb_args; i++) {
                int o, o2, i2;

                /*
                 * Since [0-9pm] must be alone in the constraint string,
                 * the only way they can both be set is if the pair comes
                 * from the output alias.
                 */
                if (!args_ct[i].ialias) {
                    continue;
                }
                switch (args_ct[i].pair) {
                case 0:
                    break;
                case 1:
                    o = args_ct[i].alias_index;
                    o2 = args_ct[o].pair_index;
                    tcg_debug_assert(args_ct[o].pair == 1);
                    tcg_debug_assert(args_ct[o2].pair == 2);
                    if (args_ct[o2].oalias) {
                        /* Case 1a */
                        i2 = args_ct[o2].alias_index;
                        tcg_debug_assert(args_ct[i2].pair == 2);
                        args_ct[i2].pair_index = i;
                        args_ct[i].pair_index = i2;
                    } else {
                        /* Case 1b */
                        args_ct[i].pair_index = i;
                    }
                    break;
                case 2:
                    o = args_ct[i].alias_index;
                    o2 = args_ct[o].pair_index;
                    tcg_debug_assert(args_ct[o].pair == 2);
                    tcg_debug_assert(args_ct[o2].pair == 1);
                    if (args_ct[o2].oalias) {
                        /* Case 1a */
                        i2 = args_ct[o2].alias_index;
                        tcg_debug_assert(args_ct[i2].pair == 1);
                        args_ct[i2].pair_index = i;
                        args_ct[i].pair_index = i2;
                    } else {
                        /* Case 2 */
                        args_ct[i].pair = 3;
                        args_ct[o2].pair = 3;
                        args_ct[i].pair_index = o2;
                        args_ct[o2].pair_index = i;
                    }
                    break;
                default:
                    g_assert_not_reached();
                }
            }
        }

        /* sort the constraints (XXX: this is just an heuristic) */
        sort_constraints(args_ct, 0, nb_oargs);
        sort_constraints(args_ct, nb_oargs, nb_iargs);
    }
}

static const TCGArgConstraint *op_args_ct(TCGOpcode opc, TCGType type,
                                          unsigned flags)
{
    const TCGOpDef *def = &tcg_op_defs[opc];
    const TCGOutOp *outop = all_outop[opc];
    TCGConstraintSetIndex con_set;

    if (def->flags & TCG_OPF_NOT_PRESENT) {
        return empty_cts;
    }

    if (outop) {
        con_set = outop->static_constraint;
        if (con_set == C_Dynamic) {
            con_set = outop->dynamic_constraint(type, flags);
        }
    } else {
        con_set = tcg_target_op_def(opc, type, flags);
    }
    tcg_debug_assert(con_set >= 0);
    tcg_debug_assert(con_set < ARRAY_SIZE(constraint_sets));

    /* The constraint arguments must match TCGOpcode arguments. */
    tcg_debug_assert(constraint_sets[con_set].nb_oargs == def->nb_oargs);
    tcg_debug_assert(constraint_sets[con_set].nb_iargs == def->nb_iargs);

    return all_cts[con_set];
}

static const TCGArgConstraint *opcode_args_ct(const TCGOp *op)
{
    return op_args_ct(op->opc, TCGOP_TYPE(op),
                      TCGOP_FLAGS(op) & ~TCGOP_LDST_EXACT);
}

bool tcg_op_imm_match(TCGOpcode opc, TCGType type, tcg_target_ulong imm)
{
    const TCGArgConstraint *args_ct = op_args_ct(opc, type, 0);
    const TCGOpDef *def = &tcg_op_defs[opc];

    tcg_debug_assert(def->nb_oargs == 1);
    tcg_debug_assert(def->nb_iargs == 2);
    return tcg_target_const_match(imm, args_ct[2].ct, type, 0, 0);
}

static void remove_label_use(TCGOp *op, int idx)
{
    TCGLabel *label = arg_label(op->args[idx]);
    TCGLabelUse *use;

    QSIMPLEQ_FOREACH(use, &label->branches, next) {
        if (use->op == op) {
            QSIMPLEQ_REMOVE(&label->branches, use, TCGLabelUse, next);
            return;
        }
    }
    g_assert_not_reached();
}

void tcg_op_remove(TCGContext *s, TCGOp *op)
{
    switch (op->opc) {
    case INDEX_op_br:
        remove_label_use(op, 0);
        break;
    case INDEX_op_brcond:
        remove_label_use(op, 3);
        break;
    case INDEX_op_nzcv_brcond:
        remove_label_use(op, 1);
        break;
    case INDEX_op_push_ret:
    case INDEX_op_call_tb:
    case INDEX_op_goto_tb_cold:
        remove_label_use(op, 1);
        break;
    default:
        break;
    }

    QTAILQ_REMOVE(&s->ops, op, link);
    QTAILQ_INSERT_TAIL(&s->free_ops, op, link);
    s->nb_ops--;
}

void tcg_remove_ops_after(TCGOp *op)
{
    TCGContext *s = tcg_ctx;

    while (true) {
        TCGOp *last = tcg_last_op();
        if (last == op) {
            return;
        }
        tcg_op_remove(s, last);
    }
}

static TCGOp *tcg_op_alloc(TCGOpcode opc, unsigned nargs)
{
    TCGContext *s = tcg_ctx;
    TCGOp *op = NULL;

    if (unlikely(!QTAILQ_EMPTY(&s->free_ops))) {
        QTAILQ_FOREACH(op, &s->free_ops, link) {
            if (nargs <= op->nargs) {
                QTAILQ_REMOVE(&s->free_ops, op, link);
                nargs = op->nargs;
                goto found;
            }
        }
    }

    /* Most opcodes have 3 or 4 operands: reduce fragmentation. */
    nargs = MAX(4, nargs);
    op = tcg_malloc(sizeof(TCGOp) + sizeof(TCGArg) * nargs);

 found:
    memset(op, 0, offsetof(TCGOp, link));
    op->opc = opc;
    op->nargs = nargs;

    /* Check for bitfield overflow. */
    tcg_debug_assert(op->nargs == nargs);

    s->nb_ops++;
    return op;
}

TCGOp *tcg_emit_op(TCGOpcode opc, unsigned nargs)
{
    TCGOp *op;

    /*
     * A run of grouped guest accesses ends before any op that may access
     * guest memory otherwise, call out or leave the straight-line code.
     */
    if (unlikely(tcg_ctx->tso_run_ld || tcg_ctx->tso_run_st) &&
        !tcg_ctx->tso_run_emit && !tcg_ctx->ldst_unordered &&
        !tcg_ctx->emit_before_op &&
        opc != INDEX_op_mb &&
        (tcg_op_defs[opc].flags &
         (TCG_OPF_BB_END | TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS))) {
        tcg_tso_run_end();
    }
    op = tcg_op_alloc(opc, nargs);

    if (tcg_ctx->emit_before_op) {
        QTAILQ_INSERT_BEFORE(tcg_ctx->emit_before_op, op, link);
    } else {
        QTAILQ_INSERT_TAIL(&tcg_ctx->ops, op, link);
    }
    return op;
}

TCGOp *tcg_op_insert_before(TCGContext *s, TCGOp *old_op,
                            TCGOpcode opc, TCGType type, unsigned nargs)
{
    TCGOp *new_op = tcg_op_alloc(opc, nargs);

    TCGOP_TYPE(new_op) = type;
    QTAILQ_INSERT_BEFORE(old_op, new_op, link);
    return new_op;
}

TCGOp *tcg_op_insert_after(TCGContext *s, TCGOp *old_op,
                           TCGOpcode opc, TCGType type, unsigned nargs)
{
    TCGOp *new_op = tcg_op_alloc(opc, nargs);

    TCGOP_TYPE(new_op) = type;
    QTAILQ_INSERT_AFTER(&s->ops, old_op, new_op, link);
    return new_op;
}

static void move_label_uses(TCGLabel *to, TCGLabel *from)
{
    TCGLabelUse *u;

    QSIMPLEQ_FOREACH(u, &from->branches, next) {
        TCGOp *op = u->op;
        switch (op->opc) {
        case INDEX_op_br:
            op->args[0] = label_arg(to);
            break;
        case INDEX_op_brcond:
            op->args[3] = label_arg(to);
            break;
        case INDEX_op_nzcv_brcond:
            op->args[1] = label_arg(to);
            break;
        case INDEX_op_push_ret:
        case INDEX_op_call_tb:
        case INDEX_op_goto_tb_cold:
            op->args[1] = label_arg(to);
            break;
        default:
            g_assert_not_reached();
        }
    }

    QSIMPLEQ_CONCAT(&to->branches, &from->branches);
}

/*
 * Dead stores to CPUArchState (tcg_dse).  Walking each extended basic block
 * backward, keep the byte ranges of env that are certainly stored again
 * before anything reads them; a store entirely within those is removed.
 * The ranges are forgotten at anything that could read env or observe
 * it: a helper call, a guest memory access (which may fault), a branch,
 * label or exit, a plugin callback, and a host load or store not based on
 * env (which may alias it).  Stores overlapping a global's memory are
 * kept, because the register allocator reads globals implicitly.
 *
 * The front end's scratch area (tcg_set_env_scratch) holds values only
 * within one guest instruction: a fault or an exit doesn't observe it, so
 * it stays dead across guest memory accesses, and it is dead at exits and
 * at the start of the next instruction.
 */
#define DSE_RANGES 32

/* Front-end scratch in env: never read across instructions. */
static intptr_t dse_scratch_lo, dse_scratch_hi;

void tcg_set_env_scratch(intptr_t ofs, intptr_t size)
{
    dse_scratch_lo = ofs;
    dse_scratch_hi = ofs + size;
}

typedef struct DseRange {
    intptr_t lo, hi;            /* [lo, hi) */
} DseRange;

typedef struct DseSet {
    DseRange r[DSE_RANGES];
    int n;
} DseSet;

static bool dse_covered(const DseSet *d, intptr_t lo, intptr_t hi)
{
    for (int i = 0; i < d->n; i++) {
        if (d->r[i].lo <= lo && hi <= d->r[i].hi) {
            return true;
        }
    }
    return false;
}

/* Remove [lo, hi) from the set (a read of those bytes). */
static void dse_read(DseSet *d, intptr_t lo, intptr_t hi)
{
    for (int i = 0; i < d->n; i++) {
        DseRange r = d->r[i];

        if (r.hi <= lo || hi <= r.lo) {
            continue;
        }
        if (r.lo < lo && hi < r.hi && d->n < DSE_RANGES) {
            d->r[d->n++] = (DseRange){ hi, r.hi };
            d->r[i].hi = lo;
        } else if (r.lo < lo) {
            d->r[i].hi = lo;
        } else if (hi < r.hi) {
            d->r[i].lo = hi;
        } else {
            d->r[i--] = d->r[--d->n];
        }
    }
}

/* Keep only the parts of the set within [lo, hi). */
static void dse_keep_only(DseSet *d, intptr_t lo, intptr_t hi)
{
    for (int i = 0; i < d->n; i++) {
        d->r[i].lo = MAX(d->r[i].lo, lo);
        d->r[i].hi = MIN(d->r[i].hi, hi);
        if (d->r[i].lo >= d->r[i].hi) {
            d->r[i--] = d->r[--d->n];
        }
    }
}

/* Add [lo, hi) to the set (a store of those bytes). */
static void dse_write(DseSet *d, intptr_t lo, intptr_t hi)
{
    for (int i = 0; i < d->n; i++) {
        if (d->r[i].lo <= hi && lo <= d->r[i].hi) {
            lo = MIN(lo, d->r[i].lo);
            hi = MAX(hi, d->r[i].hi);
            d->r[i--] = d->r[--d->n];
        }
    }
    if (d->n < DSE_RANGES) {
        d->r[d->n++] = (DseRange){ lo, hi };
    }
}

/*
 * The bytes each op accesses at args[1] + args[2], by opcode: 0 for an op
 * that is no load or store, or a mark for a size the op itself gives.
 */
#define DSE_BY_TYPE 0xff
#define DSE_BY_VECE 0xfe

static const uint8_t dse_sizes[NB_OPS] = {
    [INDEX_op_ld8u] = 1, [INDEX_op_ld8s] = 1, [INDEX_op_st8] = 1,
    [INDEX_op_ld16u] = 2, [INDEX_op_ld16s] = 2, [INDEX_op_st16] = 2,
    [INDEX_op_ld32u] = 4, [INDEX_op_ld32s] = 4, [INDEX_op_st32] = 4,
    [INDEX_op_ld] = DSE_BY_TYPE, [INDEX_op_st] = DSE_BY_TYPE,
    [INDEX_op_ld_vec] = DSE_BY_TYPE, [INDEX_op_st_vec] = DSE_BY_TYPE,
    [INDEX_op_dupm_vec] = DSE_BY_VECE,
};

static inline int dse_access_size(const TCGOp *op)
{
    unsigned k = dse_sizes[op->opc];

    if (likely(k < DSE_BY_VECE)) {
        return k;
    }
    return k == DSE_BY_TYPE ? tcg_type_size(TCGOP_TYPE(op))
                            : 1 << TCGOP_VECE(op);
}

uint8_t tcg_op_class[NB_OPS];

static void tcg_op_class_init(void)
{
    for (int i = 0; i < NB_OPS; i++) {
        const TCGOpDef *def = &tcg_op_defs[i];

        if (dse_sizes[i]) {
            tcg_op_class[i] = TCG_OPC_ACCESS |
                              (def->nb_oargs ? 0 : TCG_OPC_STORE);
        } else if (i != INDEX_op_call &&
                   !(def->flags & TCG_OPF_SIDE_EFFECTS)) {
            tcg_op_class[i] = TCG_OPC_PURE;
        }
    }
    tcg_op_class[INDEX_op_extract] |= TCG_OPC_N32;
    tcg_op_class[INDEX_op_sextract] |= TCG_OPC_N32;
    tcg_op_class[INDEX_op_brcond] |= TCG_OPC_N32;
    tcg_op_class[INDEX_op_shl] |= TCG_OPC_SHL;
}

/*
 * tcg_note_op_facts: whether @op, an access through @env, stores env
 * itself (a later load of that slot may become a copy of env) or may
 * touch a pinned vector global's bytes.
 */
bool tcg_op_pinned_access(TCGContext *s, const TCGOp *op, const TCGTemp *env)
{
    intptr_t lo = op->args[2], hi = lo + dse_access_size(op);

    if (!tcg_op_defs[op->opc].nb_oargs &&
        op->args[0] == temp_arg((TCGTemp *)env)) {
        return true;
    }
    if (lo >= s->pinned_vec_hi || hi <= s->pinned_vec_lo) {
        return false;
    }
    for (int i = 0; i < s->nb_pinned; i++) {
        const TCGTemp *p = s->pinned[i];

        if (p->type == TCG_TYPE_V128 &&
            lo < p->mem_offset + 16 && hi > p->mem_offset) {
            return true;
        }
    }
    return false;
}

#ifdef CONFIG_DEBUG_TCG
/* The facts in @which that the ops hold are recorded. */
static void tcg_check_op_facts(TCGContext *s, unsigned which)
{
    TCGTemp *env = tcgv_ptr_temp(tcg_env);
    uint8_t recorded = s->op_facts;
    TCGOp *op;

    s->op_facts = 0;
    QTAILQ_FOREACH(op, &s->ops, link) {
        tcg_note_op_facts(s, op, env);
    }
    tcg_debug_assert(!(s->op_facts & which & ~recorded));
    s->op_facts = recorded;
}
#else
static inline void tcg_check_op_facts(TCGContext *s, unsigned which)
{
}
#endif

static void __attribute__((noinline))
dead_env_store_pass(TCGContext *s)
{
    TCGTemp *env = tcgv_ptr_temp(tcg_env);
    DseSet dead = { .n = 0 };
    TCGOp *op, *prev;

    QTAILQ_FOREACH_REVERSE_SAFE(op, &s->ops, link, prev) {
        int size = dse_access_size(op);
        bool store;
        intptr_t lo;

        if (size) {
            store = tcg_op_defs[op->opc].nb_oargs == 0;
            if (arg_temp(op->args[1]) != env) {
                dead.n = 0;
                continue;
            }
            lo = op->args[2];
            if (!store) {
                dse_read(&dead, lo, lo + size);
            } else if (dse_covered(&dead, lo, lo + size)) {
                bool global = false;

                for (int i = 0; i < s->nb_globals && !global; i++) {
                    TCGTemp *ts = &s->temps[i];

                    global = ts->mem_base == env && ts->mem_offset < lo + size
                             && lo < ts->mem_offset
                                     + tcg_type_size(ts->base_type);
                }
                if (!global) {
                    tcg_op_remove(s, op);
                }
            } else {
                dse_write(&dead, lo, lo + size);
            }
            continue;
        }
        switch (op->opc) {
        case INDEX_op_insn_start:
            if (dse_scratch_lo < dse_scratch_hi) {
                dse_write(&dead, dse_scratch_lo, dse_scratch_hi);
            }
            break;
        case INDEX_op_discard:
        case INDEX_op_mb:
            break;
        case INDEX_op_qemu_ld:
        case INDEX_op_qemu_st:
        case INDEX_op_qemu_ld2:
        case INDEX_op_qemu_st2:
        case INDEX_op_qemu_ld_vec:
        case INDEX_op_qemu_st_vec:
        case INDEX_op_qemu_ld_x:
        case INDEX_op_qemu_st_x:
        case INDEX_op_qemu_ld_vec_x:
        case INDEX_op_qemu_st_vec_x:
        case INDEX_op_qemu_atomic:
            dse_keep_only(&dead, dse_scratch_lo, dse_scratch_hi);
            break;
        case INDEX_op_exit_tb:
        case INDEX_op_goto_tb:
        case INDEX_op_goto_tb_cold:
        case INDEX_op_goto_ptr:
            dead.n = 0;
            if (dse_scratch_lo < dse_scratch_hi) {
                dse_write(&dead, dse_scratch_lo, dse_scratch_hi);
            }
            break;
        case INDEX_op_call:
        case INDEX_op_set_label:
        case INDEX_op_plugin_cb:
        case INDEX_op_plugin_mem_cb:
            dead.n = 0;
            break;
        default:
            if (tcg_op_defs[op->opc].flags
                & (TCG_OPF_BB_END | TCG_OPF_CALL_CLOBBER
                   | TCG_OPF_SIDE_EFFECTS)) {
                dead.n = 0;
            }
            break;
        }
    }
}

/*
 * tcg_goto_tb_cold: move each goto_tb's unlinked path (the ops after it up
 * to its exit_tb) to the end of the TB, behind a label the slot branches
 * to while unlinked; the goto_tb becomes goto_tb_cold.
 */
bool tcg_goto_tb_cold;

static void goto_tb_cold_pass(TCGContext *s)
{
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
    TCGOp *op, *next, *last = QTAILQ_LAST(&s->ops);
    bool done = false;

    for (op = QTAILQ_FIRST(&s->ops); op && !done; op = next) {
        TCGOp *p, *end = NULL, *cold, *after;
        TCGLabel *l;

        next = QTAILQ_NEXT(op, link);
        done = op == last;
        if (op->opc != INDEX_op_goto_tb) {
            continue;
        }
        for (p = next; p; p = QTAILQ_NEXT(p, link)) {
            const TCGOpDef *def = &tcg_op_defs[p->opc];

            if (p->opc == INDEX_op_exit_tb) {
                end = p;
                break;
            }
            if (p->opc == INDEX_op_set_label ||
                p->opc == INDEX_op_insn_start || p->opc == INDEX_op_call ||
                (def->flags & (TCG_OPF_BB_END | TCG_OPF_BB_EXIT |
                               TCG_OPF_COND_BRANCH))) {
                break;
            }
            if (p == last) {
                break;
            }
        }
        if (!end) {
            continue;
        }
        l = gen_new_label();
        cold = tcg_op_insert_before(s, op, INDEX_op_goto_tb_cold, 0, 2);
        cold->args[0] = op->args[0];
        cold->args[1] = label_arg(l);
        {
            TCGLabelUse *u = tcg_malloc(sizeof(TCGLabelUse));

            u->op = cold;
            QSIMPLEQ_INSERT_TAIL(&l->branches, u, next);
        }
        after = QTAILQ_NEXT(end, link);
        done = done || end == last;
        /* The label, then the unlinked path, at the end. */
        gen_set_label(l);
        l->cold = true;
        for (p = next;; p = cold) {
            bool was_end = p == end;

            cold = QTAILQ_NEXT(p, link);
            QTAILQ_REMOVE(&s->ops, p, link);
            QTAILQ_INSERT_TAIL(&s->ops, p, link);
            if (was_end) {
                break;
            }
        }
        tcg_op_remove(s, op);
        next = done ? NULL : after;
    }
#endif
}

/*
 * tcg_alignfold: alignment checks implied by an earlier one.  A guest
 * access whose address is the sum of the same globals, unchanged, as an
 * earlier access checked for at least the same alignment, plus a constant
 * that differs from that access's by a multiple of the alignment, can't be
 * misaligned if the earlier one wasn't; if it was, the earlier access
 * faulted.  The later access's check is dropped (MO_AMASK cleared).  The
 * facts hold from an access to the next label, or to a call that may write
 * globals: between labels, ops run in order.
 */
typedef struct AlignForm {
    TCGTemp *g[2];          /* globals (fixed ones too) summed, g[0] < g[1] */
    unsigned ver[2];
    int64_t c;
    bool known;
} AlignForm;

typedef struct AlignFact {
    TCGTemp *g[2];
    unsigned ver[2];
    int64_t c;
    unsigned bits;
} AlignFact;

#define ALIGN_FACTS 16

static bool align_form_add(AlignForm *r, const AlignForm *a,
                           const AlignForm *b)
{
    TCGTemp *g[4];
    unsigned v[4], n = 0;

    if (!a->known || !b->known) {
        return false;
    }
    for (int k = 0; k < 2; k++) {
        if (a->g[k]) {
            g[n] = a->g[k];
            v[n++] = a->ver[k];
        }
    }
    for (int k = 0; k < 2; k++) {
        if (b->g[k]) {
            g[n] = b->g[k];
            v[n++] = b->ver[k];
        }
    }
    if (n > 2) {
        return false;
    }
    memset(r, 0, sizeof(*r));
    r->known = true;
    r->c = a->c + b->c;
    if (n == 2 && g[1] < g[0]) {
        r->g[0] = g[1];
        r->ver[0] = v[1];
        r->g[1] = g[0];
        r->ver[1] = v[0];
    } else {
        for (unsigned k = 0; k < n; k++) {
            r->g[k] = g[k];
            r->ver[k] = v[k];
        }
    }
    return true;
}

static void align_form_of(AlignForm *d, const AlignForm *form,
                          const unsigned *ver, TCGTemp *src)
{
    memset(d, 0, sizeof(*d));
    if (src->kind == TEMP_GLOBAL || src->kind == TEMP_FIXED) {
        d->known = true;
        d->g[0] = src;
        d->ver[0] = ver[temp_idx(src)];
    } else if (src->kind == TEMP_CONST) {
        d->known = true;
        d->c = src->val;
    } else {
        *d = form[temp_idx(src)];
    }
}

static void __attribute__((noinline))
align_fold_pass(TCGContext *s)
{
    AlignForm *form;
    unsigned *ver;
    AlignFact fact[ALIGN_FACTS];
    unsigned nfact = 0, next = 0;
    TCGOp *op;

    /* Nothing to fold without an access that checks its alignment. */
    if (!s->align_access) {
        return;
    }
    /* The forms of globals are never read; the others' start unknown. */
    form = tcg_malloc(s->nb_temps * sizeof(AlignForm));
    memset(form + s->nb_globals, 0,
           (s->nb_temps - s->nb_globals) * sizeof(AlignForm));
    ver = tcg_malloc(s->nb_globals * sizeof(unsigned));
    memset(ver, 0, s->nb_globals * sizeof(unsigned));

    QTAILQ_FOREACH(op, &s->ops, link) {
        TCGOpcode opc = op->opc;
        const TCGOpDef *def = &tcg_op_defs[opc];
        int nb_o = def->nb_oargs, nb_i = def->nb_iargs;

        if (opc == INDEX_op_set_label) {
            nfact = 0;
            continue;
        }
        if (opc == INDEX_op_call) {
            nb_o = TCGOP_CALLO(op);
            nb_i = TCGOP_CALLI(op);
            if (!(tcg_call_flags(op) & TCG_CALL_NO_WRITE_GLOBALS)) {
                for (int k = 0; k < s->nb_globals; k++) {
                    ver[k]++;
                }
                nfact = 0;
            }
        }
        switch (opc) {
        case INDEX_op_qemu_ld:
        case INDEX_op_qemu_st:
        case INDEX_op_qemu_ld2:
        case INDEX_op_qemu_st2:
        case INDEX_op_qemu_ld_vec:
        case INDEX_op_qemu_st_vec: {
            TCGTemp *at = arg_temp(op->args[nb_o + nb_i - 1]);
            MemOpIdx oi = op->args[nb_o + nb_i];
            MemOp mop = get_memop(oi);
            unsigned bits = memop_alignment_bits(mop);
            AlignForm f;
            bool done = false;

            align_form_of(&f, form, ver, at);
            if (!bits || !f.known) {
                break;
            }
            for (unsigned k = 0; k < nfact; k++) {
                const AlignFact *a = &fact[k];

                if (a->bits >= bits && a->g[0] == f.g[0] &&
                    a->g[1] == f.g[1] &&
                    (!f.g[0] || a->ver[0] == f.ver[0]) &&
                    (!f.g[1] || a->ver[1] == f.ver[1]) &&
                    !((f.c - a->c) & ((1ull << bits) - 1))) {
                    op->args[nb_o + nb_i] =
                        make_memop_idx(mop & ~MO_AMASK, get_mmuidx(oi));
                    done = true;
                    break;
                }
            }
            if (!done) {
                AlignFact *a;

                if (nfact < ALIGN_FACTS) {
                    a = &fact[nfact++];
                } else {
                    a = &fact[next++ % ALIGN_FACTS];
                }
                a->g[0] = f.g[0];
                a->g[1] = f.g[1];
                a->ver[0] = f.ver[0];
                a->ver[1] = f.ver[1];
                a->c = f.c;
                a->bits = bits;
            }
            break;
        }
        default:
            break;
        }

        /* The forms of this op's outputs; writes to globals. */
        for (int k = 0; k < nb_o; k++) {
            TCGTemp *ts = arg_temp(op->args[k]);
            AlignForm t = { .known = false };

            if (nb_o == 1 && TCGOP_TYPE(op) == TCG_TYPE_I64) {
                if (opc == INDEX_op_mov) {
                    align_form_of(&t, form, ver, arg_temp(op->args[1]));
                } else if (opc == INDEX_op_add) {
                    AlignForm a, b;

                    align_form_of(&a, form, ver, arg_temp(op->args[1]));
                    align_form_of(&b, form, ver, arg_temp(op->args[2]));
                    align_form_add(&t, &a, &b);
                }
            }
            if (ts->kind == TEMP_GLOBAL || ts->kind == TEMP_FIXED) {
                ver[temp_idx(ts)]++;
            } else {
                form[temp_idx(ts)] = t;
            }
        }
        if (opc == INDEX_op_discard) {
            TCGTemp *ts = arg_temp(op->args[0]);

            if (ts->kind == TEMP_GLOBAL || ts->kind == TEMP_FIXED) {
                ver[temp_idx(ts)]++;
            }
        }
    }
}

#ifdef TCG_TARGET_HAS_TLB_PIN
/*
 * tcg_tlbpin (system mode): the mmu index most of the TB's guest accesses
 * use, whose CPUTLBDescFast the backend keeps in registers.
 */
static void tlb_pin_pass(TCGContext *s)
{
    unsigned counts[NB_MMU_MODES] = { };
    TCGOp *op;
    int best = -1;

    QTAILQ_FOREACH(op, &s->ops, link) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];

        switch (op->opc) {
        case INDEX_op_qemu_ld:
        case INDEX_op_qemu_st:
        case INDEX_op_qemu_ld2:
        case INDEX_op_qemu_st2:
        case INDEX_op_qemu_ld_vec:
        case INDEX_op_qemu_st_vec:
        case INDEX_op_qemu_atomic:
            counts[get_mmuidx(op->args[def->nb_oargs + def->nb_iargs])]++;
            break;
        default:
            break;
        }
    }
    for (int i = 0; i < NB_MMU_MODES; i++) {
        if (counts[i] && (best < 0 || counts[i] > counts[best])) {
            best = i;
        }
    }
    if (best >= 0) {
        s->tlb_pin_idx = best;
        s->tlb_pin_ofs = tlb_mask_table_ofs(s, best);
    }
}
#endif

/*
 * A TB struct is allocated with all TB_JMP_SLOTS goto_tb slots
 * (tcg_tb_alloc); once the front end has translated the block, before any
 * host code, it keeps those up to the highest slot issued (goto_tb,
 * goto_tb_dead, call_tb: goto_tb_slots), none if none was.  The struct lies
 * at the cold cursor with tcg_tblayout, else right before the code: the
 * cursor or the code start moves.  A translation retried for the backend
 * gets all the slots back first.
 */
static uintptr_t tb_struct_end(TCGContext *s, TranslationBlock *tb,
                               unsigned nb_slots)
{
    uintptr_t align = s->lay_on || tcg_tbpack ? TCG_TBPACK_ALIGN
                                              : qemu_icache_linesize;

    return ROUND_UP((uintptr_t)tb + tb_struct_size(nb_slots), align);
}

static void tb_struct_resize(TCGContext *s, TranslationBlock *tb,
                             unsigned nb_slots)
{
    uintptr_t from = tb_struct_end(s, tb, tb->nb_slots);
    uintptr_t to = tb_struct_end(s, tb, nb_slots);

    if (s->lay_on) {
        tcg_debug_assert((uintptr_t)s->lay_cold == from);
        s->lay_cold = (void *)to;
    } else {
        tcg_debug_assert((uintptr_t)s->code_gen_ptr == from);
        tcg_debug_assert((uintptr_t)tcg_splitwx_to_rw(tb->tc.ptr) == from);
        qatomic_set(&s->code_gen_ptr, (void *)to);
        tb->tc.ptr = tcg_splitwx_to_rx((void *)to);
    }
    tb->nb_slots = nb_slots;
}

void tcg_tb_trim_slots(TCGContext *s, TranslationBlock *tb)
{
    unsigned nb_slots = 32 - clz32(s->goto_tb_slots);

    if (nb_slots < tb->nb_slots) {
        tb_struct_resize(s, tb, nb_slots);
    }
}

void tcg_tb_reserve_slots(TCGContext *s, TranslationBlock *tb)
{
    if (tb->nb_slots < TB_JMP_SLOTS) {
        tb_struct_resize(s, tb, TB_JMP_SLOTS);
    }
}

bool tcg_atomic_supported(void)
{
    return tcg_op_supported(INDEX_op_qemu_atomic, TCG_TYPE_I64, 0);
}

bool tcg_tlbpin_supported(void)
{
#ifdef TCG_TARGET_HAS_TLB_PIN
    return true;
#else
    return false;
#endif
}


/* Reachable analysis : remove unreachable code.  */
static void __attribute__((noinline))
reachable_code_pass(TCGContext *s)
{
    TCGOp *op, *op_next, *op_prev;
    bool dead = false;

    QTAILQ_FOREACH_SAFE(op, &s->ops, link, op_next) {
        bool remove = dead;
        TCGLabel *label;

        switch (op->opc) {
        case INDEX_op_set_label:
            label = arg_label(op->args[0]);

            /* A label may be the TB's first op. */
            op_prev = QTAILQ_PREV(op, link);

            /*
             * If we find two sequential labels, move all branches to
             * reference the second label and remove the first label.
             * Do this before branch to next optimization, so that the
             * middle label is out of the way.
             */
            if (op_prev && op_prev->opc == INDEX_op_set_label) {
                move_label_uses(label, arg_label(op_prev->args[0]));
                tcg_op_remove(s, op_prev);
                op_prev = QTAILQ_PREV(op, link);
            }

            /*
             * Optimization can fold conditional branches to unconditional.
             * If we find a label which is preceded by an unconditional
             * branch to next, remove the branch.  We couldn't do this when
             * processing the branch because any dead code between the branch
             * and label had not yet been removed.
             */
            if (op_prev && op_prev->opc == INDEX_op_br &&
                label == arg_label(op_prev->args[0]) && !label->cold) {
                tcg_op_remove(s, op_prev);
                /* Fall through means insns become live again.  */
                dead = false;
            }

            if (QSIMPLEQ_EMPTY(&label->branches)) {
                /*
                 * While there is an occasional backward branch, virtually
                 * all branches generated by the translators are forward.
                 * Which means that generally we will have already removed
                 * all references to the label that will be, and there is
                 * little to be gained by iterating.
                 */
                remove = true;
            } else {
                /* Once we see a label, insns become live again.  */
                dead = false;
                remove = false;
            }
            break;

        case INDEX_op_br:
        case INDEX_op_exit_tb:
        case INDEX_op_goto_ptr:
        case INDEX_op_goto_tb_cold:
            /*
             * Unconditional branches; everything following is dead.
             * goto_tb_cold branches to its target or, unlinked, to its
             * label: unlike goto_tb, it never falls through.
             */
            dead = true;
            break;

        case INDEX_op_call:
            /* Notice noreturn helper calls, raising exceptions.  */
            if (tcg_call_flags(op) & TCG_CALL_NO_RETURN) {
                dead = true;
            }
            break;

        case INDEX_op_insn_start:
            /* Never remove -- we need to keep these for unwind.  */
            remove = false;
            break;

        default:
            break;
        }

        if (remove) {
            tcg_op_remove(s, op);
        }
    }
}

#define TS_DEAD  1
#define TS_MEM   2

#define IS_DEAD_ARG(n)   (arg_life & (DEAD_ARG << (n)))
#define NEED_SYNC_ARG(n) (arg_life & (SYNC_ARG << (n)))

/* For liveness_pass_1, the register preferences for a given temp.  */
static inline TCGRegSet *la_temp_pref(TCGTemp *ts)
{
    return ts->state_ptr;
}

/* For liveness_pass_1, reset the preferences for a given temp to the
 * maximal regset for its type.
 */
static inline void la_reset_pref(TCGTemp *ts)
{
    *la_temp_pref(ts)
        = (ts->state == TS_DEAD ? 0 : tcg_target_available_regs[ts->type]);
}

/*
 * The temps that the TB names: the globals some op names (s->la_globals),
 * then the TB's own temps.  The other globals stay in memory throughout:
 * at a label, a call or a guest access there is nothing to do for them.
 */
static inline int named_temps(TCGContext *s)
{
    return s->nb_la_globals + s->nb_temps - s->nb_globals;
}

static inline int named_temp(TCGContext *s, int k)
{
    return k < s->nb_la_globals ? s->la_globals[k]
                                : s->nb_globals + k - s->nb_la_globals;
}

/* liveness analysis: end of function: all temps are dead, and globals
   should be in memory. */
/*
 * Liveness walks only the globals that some op of the TB names
 * (s->la_globals): the others stay in memory throughout, so their state
 * never matters.
 */
static void la_func_end(TCGContext *s, int ng, int nt)
{
    int i;

    for (i = 0; i < s->nb_la_globals; ++i) {
        TCGTemp *ts = &s->temps[s->la_globals[i]];

        ts->state = TS_DEAD | TS_MEM;
        la_reset_pref(ts);
    }
    for (i = ng; i < nt; ++i) {
        s->temps[i].state = TS_DEAD;
        la_reset_pref(&s->temps[i]);
    }
}

/*
 * liveness analysis: at a TB boundary, or a label with the classic
 * contract, the boundary globals are live in their registers.  @mem has
 * bit i set for those that the ops after a conditional branch, on its
 * fall-through, still need in memory (a helper that reads globals): they
 * are live in their registers and in memory.
 */
static void la_boundary_live(TCGContext *s, unsigned mem)
{
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];

        ts->state = mem & (1u << i) ? TS_MEM : 0;
        *la_temp_pref(ts) = (TCGRegSet)1 << temp_boundary_reg(ts);
    }
}

/* The boundary globals the ops after this point need in memory. */
static unsigned la_boundary_mem(TCGContext *s)
{
    unsigned mem = 0;

    for (int i = 0; i < s->nb_boundary; i++) {
        if (s->boundary[i]->state & TS_MEM) {
            mem |= 1u << i;
        }
    }
    return mem;
}

/* liveness analysis: end of basic block: all temps are dead, globals
   and local temps should be in memory. */
static void la_bb_end(TCGContext *s, int ng, int nt)
{
    int i;

    for (i = 0; i < s->nb_la_globals; ++i) {
        TCGTemp *ts = &s->temps[s->la_globals[i]];

        ts->state = TS_DEAD | TS_MEM;
        la_reset_pref(ts);
    }
    for (i = ng; i < nt; ++i) {
        TCGTemp *ts = &s->temps[i];
        int state;

        switch (ts->kind) {
        case TEMP_FIXED:
        case TEMP_GLOBAL:
        case TEMP_TB:
            state = TS_DEAD | TS_MEM;
            break;
        case TEMP_EBB:
        case TEMP_CONST:
            state = TS_DEAD;
            break;
        default:
            g_assert_not_reached();
        }
        ts->state = state;
        la_reset_pref(ts);
    }
}

/* liveness analysis: sync globals back to memory.  */
void tcg_chain_dead_add(TCGTemp *ts)
{
    tcg_debug_assert(tcg_ctx->nb_chain_dead < ARRAY_SIZE(tcg_ctx->chain_dead));
    tcg_ctx->chain_dead[tcg_ctx->nb_chain_dead++] = ts;
    ts->chain_dead = tcg_ctx->nb_chain_dead;
}

static int temp_chain_dead_index(TCGContext *s, TCGTemp *ts)
{
    return (int)ts->chain_dead - 1;
}

bool tcg_chain_dead_read_since(TCGOp *after)
{
    TCGContext *s = tcg_ctx;
    TCGOp *op = after ? QTAILQ_NEXT(after, link) : QTAILQ_FIRST(&s->ops);
    unsigned written = 0;

    for (; op; op = QTAILQ_NEXT(op, link)) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        int nb_o, nb_i, k;

        /*
         * A label only joins paths: every path from the TB's start to
         * here falls through the ops before it.
         */
        if (op->opc == INDEX_op_insn_start || op->opc == INDEX_op_set_label) {
            continue;
        }
        if (op->opc == INDEX_op_discard) {
            k = temp_chain_dead_index(s, arg_temp(op->args[0]));
            written |= k >= 0 ? 1u << k : 0;
            continue;
        }
        if (def->flags & (TCG_OPF_BB_END | TCG_OPF_BB_EXIT)) {
            return true;
        }
        /*
         * An op that may fault (a guest access) or raise an exception (a
         * helper with side effects) counts as a read: the state it
         * leaves for the fault must hold the chain-dead globals.
         */
        if (op->opc == INDEX_op_call) {
            unsigned flags = tcg_call_flags(op);

            if (!(flags & TCG_CALL_NO_READ_GLOBALS) ||
                !(flags & TCG_CALL_NO_SIDE_EFFECTS)) {
                return true;
            }
            nb_o = TCGOP_CALLO(op);
            nb_i = TCGOP_CALLI(op);
        } else if (def->flags & TCG_OPF_CALL_CLOBBER) {
            return true;
        } else {
            nb_o = def->nb_oargs;
            nb_i = def->nb_iargs;
        }
        for (int i = nb_o; i < nb_o + nb_i; i++) {
            TCGTemp *ts = arg_temp(op->args[i]);

            k = ts ? temp_chain_dead_index(s, ts) : -1;
            if (k >= 0 && !(written & (1u << k))) {
                return true;
            }
        }
        for (int i = 0; i < nb_o; i++) {
            k = temp_chain_dead_index(s, arg_temp(op->args[i]));
            written |= k >= 0 ? 1u << k : 0;
        }
    }
    return false;
}

/*
 * liveness analysis: goto_tb_dead.  It may leave the TB: the other
 * globals are synced as at a conditional branch; the chain-dead ones
 * need not be in memory here, and their values stay live for the exit
 * after it, which stores them (tcg_reg_alloc_chain_store).
 */
static void la_chain_dead(TCGContext *s, int ng)
{
    for (int k = 0; k < s->nb_la_globals; k++) {
        TCGTemp *ts = &s->temps[s->la_globals[k]];
        int state = ts->state;

        if (temp_chain_dead_index(s, ts) >= 0) {
            ts->state = 0;
        } else {
            ts->state = state | TS_MEM;
            if (state == TS_DEAD) {
                la_reset_pref(ts);
            }
        }
    }
}

static bool op_is_guest_access(TCGOpcode opc);

/*
 * tcg_faultflags: whether guest access @op keeps the fault-optional
 * globals.  Atomic accesses do (an EXCP_ATOMIC retry runs the insn again
 * from its start), and so do the accesses of an insn that reads them
 * (la_fault_readers): QEMU may restart an insn at its own access.
 */
static bool la_access_drops(const TCGOp *op)
{
    return tcg_fault_loose() && op->opc != INDEX_op_qemu_atomic &&
           op->opc != INDEX_op_smc_check &&
           !(TCGOP_FLAGS(op) & TCGOP_LDST_EXACT);
}

/*
 * la_fault_readers: if @reads, mark exact the accesses of the insn whose
 * insn_start is @first (NULL: the ops before the first one), which ends
 * before @end: the @nb_acc in @acc, or with @overflow every one.
 */
static void la_fault_insn(TCGContext *s, TCGOp **acc, int nb_acc,
                          bool overflow, bool reads, TCGOp *first, TCGOp *end)
{
    if (!reads) {
        return;
    }
    if (overflow) {
        TCGOp *a = first ? QTAILQ_NEXT(first, link) : QTAILQ_FIRST(&s->ops);

        for (; a != end; a = QTAILQ_NEXT(a, link)) {
            if (op_is_guest_access(a->opc)) {
                TCGOP_FLAGS(a) |= TCGOP_LDST_EXACT;
            }
        }
        return;
    }
    while (nb_acc) {
        TCGOP_FLAGS(acc[--nb_acc]) |= TCGOP_LDST_EXACT;
    }
}

/*
 * x-smc-store=test in the backend: a store that finds its TB's code changed
 * leaves it, and what runs then need not write what the old code wrote.
 */
static bool la_store_tested(TCGContext *s, const TCGOp *op, bool last_insn)
{
    if (!s->smc_st_len || last_insn) {
        return false;
    }
    switch (op->opc) {
    case INDEX_op_qemu_ld:
    case INDEX_op_qemu_ld2:
    case INDEX_op_qemu_ld_vec:
    case INDEX_op_qemu_ld_x:
        return false;
    default:
        return true;
    }
}

/*
 * tcg_faultflags: mark exact the guest accesses whose fault-optional
 * globals a later insn may need from env: those of an insn that reads one
 * before writing it, or holds a flags_use (QEMU may restart an insn at its
 * own access), and those followed by a flags_use, a label or a branch
 * before the globals it names are written again (a restart at the access
 * runs that reader, which then reads them from env); and the stores that
 * may leave for changed code (la_store_tested).  Liveness
 * keeps everything at an exact access; at the others it keeps only what a
 * later op reads in TCG.
 *
 * One backward walk.  Within an insn, @live holds the fault-optional
 * globals live at the current op counting only the insn's own ops: at the
 * insn's start, those it reads before writing.  @need holds those a later
 * reader needs, across insns.  An insn's accesses are remembered until its
 * insn_start (or the list's head, for the ops before the first one).
 */
static void la_fault_readers(TCGContext *s)
{
    /* What is needed after each label, once seen; else every global. */
    uint16_t *at_label = tcg_malloc(s->nb_labels * sizeof(uint16_t));
    TCGOp *acc[16];
    TCGOp *op, *grp_end = NULL;
    unsigned all = s->fault_all, need = 0, live = 0;
    int nb_acc = 0;
    bool reads = false, overflow = false;

    memset(at_label, 0xff, s->nb_labels * sizeof(uint16_t));

    QTAILQ_FOREACH_REVERSE(op, &s->ops, link) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        int nb_o, nb_i;

        if (op->opc == INDEX_op_insn_start) {
            la_fault_insn(s, acc, nb_acc, overflow, reads || live, op,
                          grp_end);
            grp_end = op;
            nb_acc = 0;
            overflow = false;
            reads = false;
            live = 0;
            continue;
        }
        if (op->opc == INDEX_op_flags_use) {
            need |= op->args[0] & all;
            reads = true;
            continue;
        }
        if (op_is_guest_access(op->opc)) {
            if (need || la_store_tested(s, op, !grp_end)) {
                TCGOP_FLAGS(op) |= TCGOP_LDST_EXACT;
            } else {
                TCGOP_FLAGS(op) &= ~TCGOP_LDST_EXACT;
            }
            if (nb_acc < ARRAY_SIZE(acc)) {
                acc[nb_acc++] = op;
            } else {
                overflow = true;
            }
        }

        /* The insn's own reads: inputs before outputs, as executed. */
        if (op->opc == INDEX_op_call) {
            nb_o = TCGOP_CALLO(op);
            nb_i = TCGOP_CALLI(op);
        } else {
            nb_o = def->nb_oargs;
            nb_i = def->nb_iargs;
        }
        for (int i = 0; i < nb_o; i++) {
            live &= ~arg_temp(op->args[i])->fault_bit;
        }
        for (int i = nb_o; i < nb_o + nb_i; i++) {
            TCGTemp *ts = arg_temp(op->args[i]);

            if (ts) {
                live |= ts->fault_bit;
            }
        }

        switch (op->opc) {
        case INDEX_op_set_label:
            at_label[arg_label(op->args[0])->id] = need;
            continue;
        case INDEX_op_br:
            need = at_label[arg_label(op->args[0])->id] & all;
            continue;
        case INDEX_op_brcond:
        case INDEX_op_nzcv_brcond:
            need |= at_label[arg_label(op->args[def->nb_iargs +
                                               def->nb_cargs - 1])->id] & all;
            continue;
        case INDEX_op_ret_tb:
        case INDEX_op_goto_tb_dead:
            /*
             * Taken, they leave the TB: liveness keeps what a successor
             * reads (and after goto_tb_dead, it writes the flags first).
             */
            continue;
        default:
            break;
        }
        if (def->flags & TCG_OPF_BB_EXIT) {
            need = 0;
            continue;
        }
        if (def->flags & (TCG_OPF_BB_END | TCG_OPF_COND_BRANCH)) {
            need = all;
            continue;
        }
        for (int i = 0; i < nb_o; i++) {
            need &= ~arg_temp(op->args[i])->fault_bit;
        }
    }
    la_fault_insn(s, acc, nb_acc, overflow, reads || live, NULL, grp_end);
}

/*
 * liveness analysis: a guest access that drops the fault-optional globals
 * no later op reads; the others must be in memory, as for la_global_sync.
 */
static void la_global_sync_access(TCGContext *s)
{
    for (int k = 0; k < s->nb_la_globals; ++k) {
        int i = s->la_globals[k];
        int state = s->temps[i].state;

        if (s->temps[i].fault_optional && (state & TS_DEAD)) {
            continue;
        }
        s->temps[i].state = state | TS_MEM;
        if (state == TS_DEAD) {
            la_reset_pref(&s->temps[i]);
        }
    }
}

static void la_global_sync(TCGContext *s, int ng)
{
    for (int k = 0; k < s->nb_la_globals; ++k) {
        int i = s->la_globals[k];
        int state = s->temps[i].state;
        s->temps[i].state = state | TS_MEM;
        if (state == TS_DEAD) {
            /* If the global was previously dead, reset prefs.  */
            la_reset_pref(&s->temps[i]);
        }
    }
}

/* tcg_flagdesc: the pinned globals @op writes, by index in pinned[]. */
static uint64_t la_pinned_outputs(TCGContext *s, TCGOp *op, int nb_oargs)
{
    uint64_t mask = 0;

    for (int o = 0; o < nb_oargs; o++) {
        TCGTemp *ts = arg_temp(op->args[o]);

        if (ts->pinned) {
            tcg_debug_assert(ts->pinned_idx < s->nb_pinned &&
                             s->pinned[ts->pinned_idx] == ts);
            mask |= 1ull << ts->pinned_idx;
        }
    }
    return mask;
}

/*
 * tcg_flagdesc: a guest load whose result the next op moves to a pinned
 * global: pinned_fold_pass may make the load write that global, so it
 * counts among the load's possible outputs (a description from it would be
 * lost).  Conservative: the fold has more conditions; a fold it doesn't
 * foresee reaches desc_materialize_from instead.
 */
static uint64_t la_pinned_fold_maybe(TCGContext *s, TCGOp *op)
{
    TCGOp *next = QTAILQ_NEXT(op, link);

    if ((op->opc != INDEX_op_qemu_ld && op->opc != INDEX_op_qemu_ld_vec) ||
        !next || next->opc != INDEX_op_mov ||
        arg_temp(next->args[1]) != arg_temp(op->args[0])) {
        return 0;
    }
    return la_pinned_outputs(s, next, 1);
}

/* tcg_flagdesc: @ts's value is not live only for a fault's recovery. */
static void la_rec_kill(TCGContext *s, TCGTemp *ts)
{
    if (s->la_rec && temp_idx(ts) < s->nb_globals) {
        s->la_rec[temp_idx(ts)] = 0;
    }
}

/* tcg_flagdesc: liveness has no recovery-only globals after this op. */
static void la_rec_clear(TCGContext *s)
{
    if (s->la_rec) {
        memset(s->la_rec, 0, s->nb_globals);
    }
}

static void la_ld_dead(TCGContext *s, TCGLazyDead *ld, int ng, int i)
{
    if (!ld->dead) {
        size_t size = BITS_TO_LONGS(ng) * sizeof(unsigned long);

        ld->dead = tcg_malloc(size);
        memset(ld->dead, 0, size);
    }
    set_bit(i, ld->dead);
}

/*
 * liveness analysis: a guest memory access with tcg_lazysync: its slow path
 * reads every global, but none needs to be in memory before it.  Record
 * the globals whose values die here (other than the op's outputs).
 * With tcg_flagdesc, those values are live only for the fault's recovery
 * until something else needs them; a pinned global's dies here too.
 */
static void la_global_live(TCGContext *s, int ng, TCGOp *op, int nb_oargs)
{
    TCGLazyDead *ld = &s->lazy_dead[s->nb_lazy_dead++];
    uint64_t outputs = s->la_rec ? la_pinned_outputs(s, op, nb_oargs)
                                   | la_pinned_fold_maybe(s, op) : 0;
    bool drops = la_access_drops(op);

    ld->op = op;
    ld->dead = NULL;
    for (int k = 0; k < s->nb_la_globals; ++k) {
        int i = s->la_globals[k];
        TCGTemp *ts = &s->temps[i];
        bool output = false;

        if (!(ts->state & TS_DEAD) || (ts->fault_optional && drops)) {
            continue;
        }
        for (int o = 0; o < nb_oargs; o++) {
            output |= arg_temp(op->args[o]) == ts;
        }
        if (ts->kind == TEMP_FIXED) {
            /* A fault shows a pinned global: it must be current here. */
            if (ts->pinned) {
                ts->state &= ~TS_DEAD;
                if (s->la_rec && !output && !ts->state) {
                    la_ld_dead(s, ld, ng, i);
                    s->la_rec[i] = 1;
                    s->la_rec_clobbers[i] = outputs;
                }
            }
            continue;
        }
        if (!output) {
            la_ld_dead(s, ld, ng, i);
        }
        ts->state &= ~TS_DEAD;
        la_reset_pref(ts);
        if (s->la_rec && !output && !ts->state) {
            s->la_rec[i] = 1;
            s->la_rec_clobbers[i] = outputs;
        }
    }
}

/*
 * tcg_flagdesc: whether mov @op (whose output is live only for a fault's
 * recovery) can leave its value to the writeback lists: from a constant
 * into a pinned global (other globals hold constants without code), or
 * from a pinned global that nothing writes before those faults.
 */
static bool la_mov_describable(TCGContext *s, TCGOp *op)
{
    TCGTemp *g = arg_temp(op->args[0]), *src = arg_temp(op->args[1]);
    int gi = temp_idx(g);

    if (gi >= s->nb_globals || g->state || !s->la_rec[gi] ||
        g->base_type > TCG_TYPE_I64 || g->type != src->type ||
        g->indirect_reg || g->env_alias || g->mem_base->kind != TEMP_FIXED ||
        (g->kind != TEMP_GLOBAL && !g->pinned)) {
        return false;
    }
    if (src->kind == TEMP_CONST) {
        return g->pinned;
    }
    if (src->kind != TEMP_FIXED || !src->pinned) {
        return false;
    }
    tcg_debug_assert(s->pinned[src->pinned_idx] == src);
    return !(s->la_rec_clobbers[gi] & (1ull << src->pinned_idx));
}

/*
 * liveness analysis: conditional branch: all temps are dead unless
 * explicitly live-across-conditional-branch, globals and local temps
 * should be synced.
 */
static void la_bb_sync(TCGContext *s, int ng, int nt)
{
    la_global_sync(s, ng);

    for (int i = ng; i < nt; ++i) {
        TCGTemp *ts = &s->temps[i];
        int state;

        switch (ts->kind) {
        case TEMP_TB:
            state = ts->state;
            ts->state = state | TS_MEM;
            if (state != TS_DEAD) {
                continue;
            }
            break;
        case TEMP_EBB:
        case TEMP_CONST:
            continue;
        default:
            g_assert_not_reached();
        }
        la_reset_pref(&s->temps[i]);
    }
}

/*
 * liveness analysis: an env_alias global before an op that may write its
 * memory: in memory, and not needed in a register (it is reloaded).
 */
static void la_alias_kill(TCGTemp *ts)
{
    ts->state = TS_DEAD | TS_MEM;
    la_reset_pref(ts);
}

/* ... before an op that may read its memory: in memory as well. */
static void la_alias_sync(TCGTemp *ts)
{
    if (ts->state == TS_DEAD) {
        la_reset_pref(ts);
    }
    ts->state |= TS_MEM;
}

/*
 * liveness analysis: a helper call may read and write any env memory.
 * A pinned global is in a fixed register, synced by pinned_alias_pass and
 * around calls instead.
 */
static void la_alias_call(TCGContext *s)
{
    for (int i = 0; i < s->nb_alias; i++) {
        TCGTemp *ts = &s->temps[s->alias_temp[i]];

        if (!ts->pinned) {
            la_alias_kill(ts);
        }
    }
}

/* liveness analysis: a load or store of memory an env_alias global holds. */
static void la_alias_access(TCGContext *s, TCGOp *op)
{
    int size = dse_access_size(op);
    bool store = tcg_op_defs[op->opc].nb_oargs == 0;
    TCGTemp *base;
    intptr_t lo;

    if (!size) {
        return;
    }
    base = arg_temp(op->args[1]);
    lo = op->args[2];
    if (base == s->alias_base
        && (lo >= s->alias_hi || lo + size <= s->alias_lo)) {
        return;
    }
    for (int i = 0; i < s->nb_alias; i++) {
        TCGTemp *ts = &s->temps[s->alias_temp[i]];

        if (ts->pinned) {
            continue;
        }
        /* Through another pointer, any byte may be the global's. */
        if (base == ts->mem_base
            && (lo >= ts->mem_offset + tcg_type_size(ts->base_type)
                || lo + size <= ts->mem_offset)) {
            continue;
        }
        if (store) {
            la_alias_kill(ts);
        } else {
            la_alias_sync(ts);
        }
    }
}

/* liveness analysis: sync globals back to memory and kill.  */
static void la_global_kill(TCGContext *s, int ng)
{
    for (int k = 0; k < s->nb_la_globals; k++) {
        int i = s->la_globals[k];

        s->temps[i].state = TS_DEAD | TS_MEM;
        la_reset_pref(&s->temps[i]);
    }
}

/*
 * Cross-block register allocation (tcg_region).  TCG's base model keeps
 * every global in memory at every label.  With tcg_region, two kinds of
 * label keep values in registers instead:
 * - XLBL_INHERIT: reached only by one earlier branch and not by
 *   fall-through, and one side of that branch goes on to a loop's back
 *   edge, or the TB has goto_tb_dead exits.  The label inherits the
 *   allocator's state at its branch; each side of the branch stores, at
 *   its own start, the globals it needs in memory, so the side that loops
 *   keeps its registers, and a side that leaves through goto_tb_dead
 *   stores the chain-dead globals only after it.  (Otherwise, when both
 *   sides leave the TB, storing once before the branch is cheaper.)
 * - XLBL_LOOP: a loop header (TCGLabel.loop, set by the translator)
 *   reached by one later br.  The globals live into the loop are loaded
 *   into registers before the label and kept there across the back edge;
 *   the exits store the ones the loop writes.
 * - XLBL_REGION: a block of a multi-block region (TCGLabel.region, set by
 *   the translator), reached by any number of branches and by
 *   fall-through.  Every region label has the same entry state: the
 *   region's homes (the globals the TB reads most) each in its own
 *   register, perhaps newer than memory, every other global in memory.
 *   Branches into the region put the homes the label needs in place and
 *   store nothing else; the code after the label stores the homes it needs
 *   in memory (as after an XLBL_INHERIT label).  Liveness sees that fixed
 *   state at every such branch, so no fixpoint is needed.  In a TB with
 *   region labels, any label reached only by one earlier branch is
 *   XLBL_INHERIT (side exits store only on their own path).
 * Other labels keep the base model.
 */
enum { XLBL_CLASSIC, XLBL_INHERIT, XLBL_LOOP, XLBL_REGION };

typedef struct XblkLoopReg {
    TCGTemp *ts;
    TCGReg reg;
    bool written;               /* by some op of the loop */
} XblkLoopReg;

static TCGLabel *op_branch_label(const TCGOp *op)
{
    switch (op->opc) {
    case INDEX_op_br:
        return arg_label(op->args[0]);
    case INDEX_op_brcond:
        return arg_label(op->args[3]);
    case INDEX_op_nzcv_brcond:
        return arg_label(op->args[1]);
    default:
        return NULL;
    }
}

static bool op_falls_through(const TCGOp *op)
{
    switch (op->opc) {
    case INDEX_op_br:
    case INDEX_op_exit_tb:
    case INDEX_op_goto_ptr:
    case INDEX_op_goto_tb_cold:
        return false;
    default:
        return true;
    }
}

/*
 * Units (tcg_units): a conditional jump between two blocks of a unit is a
 * brcond to a label holding a br to the taken block's region label, then
 * a br to the other block's.  Move each such two-op stub, reached only by
 * branches, to the end of the TB: the br before it then reaches its label
 * by falling through, so the not-taken side runs no branch, and the taken
 * side runs the stub as it would in place (the allocator puts the
 * region's homes in place in the stub, on that side alone).
 */
static void region_stub_pass(TCGContext *s)
{
    TCGOp *last = QTAILQ_LAST(&s->ops);
    TCGOp *op, *next;

    QTAILQ_FOREACH_SAFE(op, &s->ops, link, next) {
        bool end = op == last;

        if (op->opc == INDEX_op_set_label) {
            TCGOp *prev = QTAILQ_PREV(op, link);
            TCGLabel *l = arg_label(op->args[0]);
            TCGOp *br = QTAILQ_NEXT(op, link);

            if (!l->region && !l->loop && prev && !op_falls_through(prev)
                && br && br->opc == INDEX_op_br && br != last
                && arg_label(br->args[0])->region) {
                next = QTAILQ_NEXT(br, link);
                QTAILQ_REMOVE(&s->ops, op, link);
                QTAILQ_REMOVE(&s->ops, br, link);
                QTAILQ_INSERT_TAIL(&s->ops, op, link);
                QTAILQ_INSERT_TAIL(&s->ops, br, link);
            }
        }
        if (end) {
            break;
        }
    }
}

/*
 * Whether the code after @op, followed through fall-through, reaches a
 * back edge to an XLBL_LOOP label before leaving the TB.
 */
static bool xblk_reaches_loop(const TCGOp *op)
{
    for (op = QTAILQ_NEXT(op, link); op; op = QTAILQ_NEXT(op, link)) {
        switch (op->opc) {
        case INDEX_op_br:
            return arg_label(op->args[0])->xkind == XLBL_LOOP;
        case INDEX_op_exit_tb:
        case INDEX_op_goto_tb:
        case INDEX_op_goto_tb_cold:
        case INDEX_op_goto_ptr:
            return false;
        default:
            break;
        }
    }
    return false;
}

/* Classify the labels; false if none leaves the base model. */
static bool xblk_classify(TCGContext *s)
{
    TCGLabel *l;
    TCGOp *op, *prev = NULL;
    bool any = false;

    QSIMPLEQ_FOREACH(l, &s->labels, next) {
        TCGLabelUse *u = QSIMPLEQ_FIRST(&l->branches);

        l->xkind = XLBL_CLASSIC;
        l->live_in = l->ft_state = NULL;
        l->snap = l->loopregs = NULL;
        l->xset = NULL;
        l->nb_loopregs = 0;
        l->xseen = l->xfwd = l->xfalls = false;
        /* Only a label with exactly one branch to it. */
        l->xbranch = u && !QSIMPLEQ_NEXT(u, next) ? u->op : NULL;
    }
    QTAILQ_FOREACH(op, &s->ops, link) {
        if (op->opc == INDEX_op_set_label) {
            l = arg_label(op->args[0]);
            l->xseen = true;
            l->xset = op;
            l->xfalls = !prev || op_falls_through(prev);
        } else {
            l = op_branch_label(op);
            if (l && op == l->xbranch) {
                l->xfwd = !l->xseen;
            }
        }
        prev = op;
    }
    s->xblk_region = false;
    QSIMPLEQ_FOREACH(l, &s->labels, next) {
        if (l->region && l->xseen) {
            l->xkind = XLBL_REGION;
            s->xblk_region = any = true;
        } else if (l->xbranch && l->xseen && l->loop && !l->xfwd
                   && l->xbranch->opc == INDEX_op_br) {
            l->xkind = XLBL_LOOP;
            any = true;
        }
    }
    /* goto_tb_dead: each side of a branch stores what it exits with. */
    any |= s->chain_dead_used || s->boundary_in;
    if (!any) {
        return false;
    }
    QSIMPLEQ_FOREACH(l, &s->labels, next) {
        if (l->xkind == XLBL_REGION) {
            continue;
        }
        if (l->xbranch && l->xseen && !l->loop && l->xfwd && !l->xfalls
            && (s->xblk_region || s->chain_dead_used || s->boundary_in
                || xblk_reaches_loop(l->xset)
                || (op_falls_through(l->xbranch)
                    && xblk_reaches_loop(l->xbranch)))) {
            l->xkind = XLBL_INHERIT;
        }
    }
    return true;
}

/* liveness analysis: the state at an XLBL_INHERIT or XLBL_LOOP label. */
static void la_record(TCGContext *s, TCGLabel *l, int nt)
{
    l->live_in = tcg_malloc(nt);
    memset(l->live_in, TS_DEAD | TS_MEM, nt);
    for (int k = 0; k < named_temps(s); k++) {
        int i = named_temp(s, k);

        l->live_in[i] = s->temps[i].state;
    }
}

/*
 * liveness analysis: a branch to an XLBL_INHERIT label.  A value is live
 * if either side needs it in a register or in memory: each side stores
 * the ones it needs in memory at its own start (xblk_obligations).
 */
static void la_branch_inherit(TCGContext *s, TCGLabel *l, int nt, bool cond)
{
    if (cond) {
        l->ft_state = tcg_malloc(nt);
        memset(l->ft_state, TS_DEAD | TS_MEM, nt);
    }
    for (int k = 0; k < named_temps(s); k++) {
        int i = named_temp(s, k);
        TCGTemp *ts = &s->temps[i];
        int tk = l->live_in[i];
        int ft = ts->state;
        bool live;

        if (cond) {
            l->ft_state[i] = ft;
        }
        switch (ts->kind) {
        case TEMP_FIXED:
            /* A pinned global flows into the label in its register. */
            if (!ts->pinned) {
                continue;
            }
            break;
        case TEMP_GLOBAL:
        case TEMP_TB:
            break;
        case TEMP_EBB:
        case TEMP_CONST:
            if (!cond) {
                ts->state = TS_DEAD;
                la_reset_pref(ts);
            }
            continue;
        default:
            continue;
        }
        if (cond) {
            live = !(ft & TS_DEAD) || (ft & TS_MEM);
        } else {
            live = false;
        }
        live |= !(tk & TS_DEAD) || (tk & TS_MEM);
        if (s->xblk_region) {
            /* A value live from here on may go in any register. */
            ts->state = live ? 0 : TS_DEAD;
            if (live && (ft & TS_DEAD)) {
                la_reset_pref(ts);
            }
            continue;
        }
        if (live && (ft & TS_DEAD)) {
            la_reset_pref(ts);
        }
        ts->state = live ? 0 : TS_DEAD;
    }
}

/* liveness analysis: the back edge to an XLBL_LOOP label. */
static void la_loopback(TCGContext *s, TCGLabel *l, int nt)
{
    XblkLoopReg *lr = l->loopregs;

    for (int k = 0; k < named_temps(s); k++) {
        TCGTemp *ts = &s->temps[named_temp(s, k)];

        switch (ts->kind) {
        case TEMP_FIXED:
            /* A pinned global is current across the back edge. */
            if (!ts->pinned) {
                continue;
            }
            /* fall through */
        case TEMP_GLOBAL:
        case TEMP_TB:
            ts->state = TS_DEAD | TS_MEM;
            break;
        case TEMP_EBB:
        case TEMP_CONST:
            ts->state = TS_DEAD;
            break;
        default:
            continue;
        }
        la_reset_pref(ts);
    }
    /*
     * Live in a register across the back edge; also in memory where the
     * loop needs it there before writing it (a guest access may fault).
     */
    for (int i = 0; i < l->nb_loopregs; i++) {
        lr[i].ts->state = l->live_in[temp_idx(lr[i].ts)] & TS_MEM;
        *la_temp_pref(lr[i].ts) = (TCGRegSet)1 << lr[i].reg;
    }
}

/*
 * liveness analysis: the state at an XLBL_REGION label, or at a branch to
 * one (@cond: a conditional branch, whose fall-through needs ts->state).
 * Homes are live in their registers, every other global in memory, temps
 * dead.  The code after the label stores the homes it needs in memory
 * (xblk_obligations with the label's live_in), so a branch into the
 * region stores nothing.
 */
static void la_region_state(TCGContext *s, int nt, bool cond)
{
    for (int k = 0; k < named_temps(s); k++) {
        int i = named_temp(s, k);
        TCGTemp *ts = &s->temps[i];
        int ft = ts->state, tk, st;
        bool home;

        switch (ts->kind) {
        case TEMP_FIXED:
            /* A pinned global flows into the label in its register. */
            if (!ts->pinned) {
                continue;
            }
            break;
        case TEMP_GLOBAL:
        case TEMP_TB:
            break;
        case TEMP_EBB:
        case TEMP_CONST:
            if (!cond) {
                ts->state = TS_DEAD;
                la_reset_pref(ts);
            }
            continue;
        default:
            continue;
        }
        home = ts->kind == TEMP_GLOBAL && s->xblk_home[i] >= 0;
        /* A TB temp holds nothing across blocks, as across TBs. */
        tk = home ? 0 : ts->kind == TEMP_TB ? TS_DEAD : TS_DEAD | TS_MEM;
        if (cond) {
            bool live = !(ft & TS_DEAD) || !(tk & TS_DEAD);

            st = (live ? 0 : TS_DEAD) | ((ft | tk) & TS_MEM);
        } else {
            st = tk;
        }
        ts->state = st;
        if (!(st & TS_DEAD) && (ft & TS_DEAD)) {
            la_reset_pref(ts);
        }
        if (home) {
            *la_temp_pref(ts) = (TCGRegSet)1 << s->xblk_home[i];
        } else if (st & TS_DEAD) {
            la_reset_pref(ts);
        }
    }
}

/* liveness analysis: at a branch; false to keep the base model. */
static bool la_xblk_branch(TCGContext *s, TCGOp *op, int nt, bool cond)
{
    TCGLabel *l = s->xblk ? op_branch_label(op) : NULL;

    if (l && l->xkind == XLBL_REGION) {
        la_region_state(s, nt, cond);
        return true;
    }
    if (!l || !l->live_in) {
        return false;
    }
    if (l->xkind == XLBL_INHERIT && l->xbranch == op) {
        la_branch_inherit(s, l, nt, cond);
        return true;
    }
    if (!cond && l->xkind == XLBL_LOOP && l->xbranch == op
        && s->xblk_pass == 2 && l->nb_loopregs) {
        la_loopback(s, l, nt);
        if (s->boundary_in) {
            la_boundary_live(s, 0);
        }
        return true;
    }
    return false;
}

/* liveness analysis: at a label; false to keep the base model. */
static bool la_xblk_label(TCGContext *s, TCGOp *op, int nt)
{
    TCGLabel *l = arg_label(op->args[0]);

    if (!s->xblk || l->xkind == XLBL_CLASSIC) {
        return false;
    }
    if (l->xkind == XLBL_REGION) {
        la_record(s, l, nt);
        la_region_state(s, nt, false);
        return true;
    }
    la_record(s, l, nt);
    if (l->xkind == XLBL_LOOP) {
        return false;
    }
    /* XLBL_INHERIT: values flow from the branch; temps end here. */
    for (int i = s->nb_globals; i < nt; i++) {
        TCGTemp *ts = &s->temps[i];

        if (ts->kind == TEMP_EBB || ts->kind == TEMP_CONST) {
            ts->state = TS_DEAD;
            la_reset_pref(ts);
        }
    }
    return true;
}

/* Vector registers a loop leaves free for its temporaries and the back edge. */
#define XBLK_VEC_SPARE 7

/* Integer registers a region keeps for its homes. */
#define XBLK_REGION_INT 8

/*
 * The loop depth of each op, in op order: a region label and the last
 * branch back to it bound a loop.  NULL without backward branches.
 */
static uint8_t *xblk_loop_depth(TCGContext *s, int *nops, int **lstart,
                                int **lend)
{
    int *lpos = tcg_malloc(s->nb_labels * sizeof(*lpos));
    int *last = tcg_malloc(s->nb_labels * sizeof(*last));
    int16_t *diff;
    uint8_t *depth;
    bool any = false;
    int i = 0, d = 0;
    TCGOp *op;

    for (int k = 0; k < s->nb_labels; k++) {
        lpos[k] = last[k] = -1;
    }
    QTAILQ_FOREACH(op, &s->ops, link) {
        TCGLabel *b = op_branch_label(op);

        if (op->opc == INDEX_op_set_label) {
            lpos[arg_label(op->args[0])->id] = i;
        } else if (b && b->region && lpos[b->id] >= 0) {
            last[b->id] = i;
            any = true;
        }
        i++;
    }
    *nops = i;
    *lstart = lpos;
    *lend = last;
    if (!any) {
        return NULL;
    }
    diff = tcg_malloc((i + 1) * sizeof(*diff));
    memset(diff, 0, (i + 1) * sizeof(*diff));
    for (int k = 0; k < s->nb_labels; k++) {
        if (last[k] >= 0) {
            diff[lpos[k]]++;
            diff[last[k] + 1]--;
        }
    }
    depth = tcg_malloc(i);
    for (int k = 0; k < i; k++) {
        d += diff[k];
        depth[k] = MIN(d, 3);
    }
    return depth;
}

/*
 * Before liveness: the region's homes, the globals its ops use most, each
 * given a register of its own for the whole TB.  With units, uses in a
 * loop count 16 times per loop around them, and the globals some loop
 * reads before it writes them, whose values go round it, come first.
 */
static void xblk_region_homes(TCGContext *s)
{
    uint32_t *uses = tcg_malloc(s->nb_globals * sizeof(*uses));
    int *order = tcg_malloc(s->nb_globals * sizeof(*order));
    int *pend = tcg_malloc(s->nb_globals * sizeof(*pend));
    int npend = 0;
    TCGRegSet vregs, taken = s->reserved_regs;
    int vec_budget = -XBLK_VEC_SPARE, nint = 0, nvec = 0, n = 0;
    int int_budget = XBLK_REGION_INT, nops = 0, opi = -1, nord = 0;
    int *lstart = NULL, *lend = NULL;
    uint8_t *depth = NULL;
    bool *carried = NULL;
    TCGOp *op;

    if (tcg_units) {
        /* Homes for the loops: their values gain most from registers. */
        depth = xblk_loop_depth(s, &nops, &lstart, &lend);
        int_budget = 10;
    }
    if (depth) {
        /*
         * The globals some loop reads before it writes them: their values
         * go round the loop, so they gain most from a register.
         */
        uint8_t *seen = tcg_malloc(s->nb_globals);
        TCGLabel *l;

        carried = tcg_malloc(s->nb_globals * sizeof(*carried));
        memset(carried, 0, s->nb_globals * sizeof(*carried));
        QSIMPLEQ_FOREACH(l, &s->labels, next) {
            int i = lstart[l->id];

            if (lend[l->id] < 0) {
                continue;
            }
            memset(seen, 0, s->nb_globals);
            /* From the loop's label to its last back edge. */
            for (op = l->xset; op && i <= lend[l->id];
                 op = QTAILQ_NEXT(op, link), i++) {
                const TCGOpDef *def = &tcg_op_defs[op->opc];
                int no, ni;

                if (op->opc == INDEX_op_discard) {
                    continue;
                }
                if (op->opc == INDEX_op_call) {
                    no = TCGOP_CALLO(op);
                    ni = TCGOP_CALLI(op);
                } else if (op->opc == INDEX_op_set_label
                           || op->opc == INDEX_op_insn_start) {
                    continue;
                } else {
                    no = def->nb_oargs;
                    ni = def->nb_iargs;
                }
                /* Inputs before outputs: an op reads before it writes. */
                for (int j = 0; j < no + ni; j++) {
                    int a = j < ni ? no + j : j - ni;
                    TCGTemp *ts = arg_temp(op->args[a]);
                    size_t idx = ts ? temp_idx(ts) : SIZE_MAX;

                    if (idx < s->nb_globals && !seen[idx]) {
                        seen[idx] = 1;
                        carried[idx] |= a >= no;
                    }
                }
            }
        }
    }

    /*
     * Count reads, and writes that a branch or label follows before any
     * exit: a write on the way out of the TB (rip before an exit) gains
     * nothing in a register; one in a loop body saves a store each time
     * round.  @pend holds the writes not yet known to be either.
     */
    memset(uses, 0, s->nb_globals * sizeof(*uses));
    QTAILQ_FOREACH(op, &s->ops, link) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        uint32_t w = depth ? 1u << (4 * depth[++opi]) : 1;
        int no, ni;

        if (op->opc == INDEX_op_set_label
            || (def->flags & (TCG_OPF_BB_END | TCG_OPF_COND_BRANCH))) {
            bool exits = def->flags & TCG_OPF_BB_EXIT;

            for (int k = 0; k < npend; k++) {
                if (!exits) {
                    uses[pend[k]] = MIN((uint64_t)uses[pend[k]] + w,
                                        UINT32_MAX);
                }
            }
            npend = 0;
        }
        if (op->opc == INDEX_op_discard || op->opc == INDEX_op_insn_start
            || op->opc == INDEX_op_set_label) {
            continue;
        }
        if (op->opc == INDEX_op_call) {
            no = TCGOP_CALLO(op);
            ni = TCGOP_CALLI(op);
        } else {
            no = def->nb_oargs;
            ni = def->nb_iargs;
        }
        for (int k = 0; k < no + ni; k++) {
            TCGTemp *ts = arg_temp(op->args[k]);
            size_t idx = ts ? temp_idx(ts) : SIZE_MAX;

            if (idx >= s->nb_globals) {
                continue;
            }
            if (k >= no) {
                uses[idx] = MIN((uint64_t)uses[idx] + w, UINT32_MAX);
            } else if (npend < s->nb_globals) {
                pend[npend++] = idx;
            }
        }
    }
    for (int i = 0; i < s->nb_globals; i++) {
        int j;

        if (!uses[i]) {
            /* Never a home: left out of the order. */
            continue;
        }
        j = nord++;
        while (j > 0
               && (carried
                   ? (carried[order[j - 1]] < carried[i]
                      || (carried[order[j - 1]] == carried[i]
                          && uses[order[j - 1]] < uses[i]))
                   : uses[order[j - 1]] < uses[i])) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = i;
    }
    vregs = tcg_target_available_regs[TCG_TYPE_V128] & ~s->reserved_regs;
    for (int k = 0; k < ARRAY_SIZE(tcg_target_reg_alloc_order); k++) {
        vec_budget += tcg_regset_test_reg(vregs, tcg_target_reg_alloc_order[k]);
    }
    /* The boundary globals are homes in their own registers. */
    for (int i = 0; s->boundary_in && i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];

        tcg_regset_set_reg(taken, temp_boundary_reg(ts));
        s->xblk_home[temp_idx(ts)] = temp_boundary_reg(ts);
        s->region_home[n++] = ts;
        nint++;
    }
    for (int o = 0; o < nord && n < ARRAY_SIZE(s->region_home); o++) {
        TCGTemp *ts = &s->temps[order[o]];
        TCGRegSet ok;

        if (ts->kind != TEMP_GLOBAL || ts->indirect_reg || ts->boundary) {
            continue;
        }
        switch (ts->type) {
        case TCG_TYPE_I32:
        case TCG_TYPE_I64:
            if (nint >= int_budget) {
                continue;
            }
            break;
        case TCG_TYPE_V64:
        case TCG_TYPE_V128:
            if (nvec >= vec_budget) {
                continue;
            }
            break;
        default:
            continue;
        }
        ok = tcg_target_available_regs[ts->type] & ~taken;
        for (int k = 0; k < ARRAY_SIZE(tcg_target_reg_alloc_order); k++) {
            TCGReg r = tcg_target_reg_alloc_order[k];

            if (tcg_regset_test_reg(ok, r)) {
                tcg_regset_set_reg(taken, r);
                s->xblk_home[temp_idx(ts)] = r;
                s->region_home[n++] = ts;
                if (ts->type == TCG_TYPE_I32 || ts->type == TCG_TYPE_I64) {
                    nint++;
                } else {
                    nvec++;
                }
                break;
            }
        }
    }
    s->nb_region_homes = n;
}

/*
 * After a first liveness pass: the globals live into each loop, which the
 * second pass keeps live across the back edge, within a register budget.
 */
static bool xblk_select_loops(TCGContext *s)
{
    TCGLabel *l;
    bool any = false;

    QSIMPLEQ_FOREACH(l, &s->labels, next) {
        XblkLoopReg *lr;
        uint8_t *used;
        bool *wfirst;
        uint16_t *uses;
        int *order, vec_budget;
        TCGRegSet taken, vregs;
        int nint = 0, nvec = 0, nr;
        bool in_loop = false;
        TCGOp *op;

        if (l->xkind != XLBL_LOOP || !l->live_in) {
            continue;
        }
        /*
         * The globals the loop's ops name, which of them it writes, and how
         * many times each is named.
         */
        used = tcg_malloc(s->nb_globals);
        memset(used, 0, s->nb_globals);
        uses = tcg_malloc(s->nb_globals * sizeof(*uses));
        memset(uses, 0, s->nb_globals * sizeof(*uses));
        wfirst = tcg_malloc(s->nb_globals);
        memset(wfirst, 0, s->nb_globals);
        QTAILQ_FOREACH(op, &s->ops, link) {
            int no, ni;

            if (op->opc == INDEX_op_set_label &&
                arg_label(op->args[0]) == l) {
                in_loop = true;
                continue;
            }
            if (op == l->xbranch) {
                break;
            }
            if (!in_loop || op->opc == INDEX_op_discard) {
                continue;
            }
            if (op->opc == INDEX_op_call) {
                no = TCGOP_CALLO(op);
                ni = TCGOP_CALLI(op);
            } else {
                no = tcg_op_defs[op->opc].nb_oargs;
                ni = tcg_op_defs[op->opc].nb_iargs;
            }
            /* Inputs before outputs: an op reads before it writes. */
            for (int j = 0; j < no + ni; j++) {
                int k = j < ni ? no + j : j - ni;
                TCGTemp *ts = arg_temp(op->args[k]);
                size_t idx = ts ? temp_idx(ts) : SIZE_MAX;

                if (idx < s->nb_globals) {
                    if (!used[idx] && k < no) {
                        wfirst[idx] = true;
                    }
                    used[idx] |= k < no ? 3 : 1;
                    uses[idx] += uses[idx] < UINT16_MAX;
                }
            }
        }
        /*
         * At most what the backend's vector registers allow with some left
         * for temporaries; most used first, since more candidates than
         * registers is common (a ymm loop names up to 32 halves).
         */
        vregs = tcg_target_available_regs[TCG_TYPE_V128] & ~s->reserved_regs;
        vec_budget = -XBLK_VEC_SPARE;
        for (int k = 0; k < ARRAY_SIZE(tcg_target_reg_alloc_order); k++) {
            vec_budget += tcg_regset_test_reg(vregs,
                                              tcg_target_reg_alloc_order[k]);
        }
        order = tcg_malloc(s->nb_globals * sizeof(*order));
        for (int i = 0; i < s->nb_globals; i++) {
            int j = i;

            /*
             * Globals the loop reads before it writes them first: one the
             * loop overwrites first is live at the label only for a fault,
             * and costs a store at the back edge without a register.
             */
            while (j > 0 && (wfirst[order[j - 1]] > wfirst[i]
                             || (wfirst[order[j - 1]] == wfirst[i]
                                 && uses[order[j - 1]] < uses[i]))) {
                order[j] = order[j - 1];
                j--;
            }
            order[j] = i;
        }
        lr = tcg_malloc(sizeof(*lr) * s->nb_globals);
        l->nb_loopregs = 0;
        for (int o = 0; o < s->nb_globals; o++) {
            int i = order[o];
            TCGTemp *ts = &s->temps[i];

            if (ts->kind != TEMP_GLOBAL || ts->indirect_reg || !used[i]
                || (l->live_in[i] & TS_DEAD) || ts->boundary) {
                continue;
            }
            switch (ts->type) {
            case TCG_TYPE_I32:
            case TCG_TYPE_I64:
                /*
                 * With boundary globals, one fewer for each, and a
                 * register left for the moves.
                 */
                if (nint++ >= (s->boundary_in ? 8 - s->nb_boundary - 1
                                              : 10)) {
                    continue;
                }
                break;
            case TCG_TYPE_V64:
            case TCG_TYPE_V128:
                if (nvec++ >= vec_budget) {
                    continue;
                }
                break;
            default:
                continue;
            }
            lr[l->nb_loopregs++] = (XblkLoopReg){
                .ts = ts, .reg = -1, .written = used[i] & 2,
            };
        }
        /*
         * Each gets a register of its own now, the one the allocator would
         * pick at the label (where nothing else is in a register), so that
         * liveness can steer the loop's new values into it.
         */
        taken = s->reserved_regs;
        for (int i = 0; s->boundary_in && i < s->nb_boundary; i++) {
            tcg_regset_set_reg(taken, temp_boundary_reg(s->boundary[i]));
        }
        nr = 0;
        for (int i = 0; i < l->nb_loopregs; i++) {
            TCGRegSet ok = tcg_target_available_regs[lr[i].ts->type] & ~taken;

            /*
             * Leave one register of the type free of homes: the back
             * edge moves a global out of another's home through it.
             */
            if (ctpop64(ok) < 2) {
                continue;
            }
            for (int k = 0; k < ARRAY_SIZE(tcg_target_reg_alloc_order); k++) {
                TCGReg r = tcg_target_reg_alloc_order[k];

                if (tcg_regset_test_reg(ok, r)) {
                    lr[i].reg = r;
                    tcg_regset_set_reg(taken, r);
                    s->xblk_home[temp_idx(lr[i].ts)] = r;
                    lr[nr++] = lr[i];
                    break;
                }
            }
        }
        l->nb_loopregs = nr;
        l->loopregs = lr;
        any |= l->nb_loopregs > 0;
    }
    return any;
}

/* liveness analysis: the list of the globals in @seen, in index order. */
static void la_list_globals(TCGContext *s, const unsigned long *seen)
{
    int ng = s->nb_globals;

    s->la_globals = tcg_malloc(sizeof(uint16_t) * ng);
    s->la_named = seen;
    s->nb_la_globals = 0;
    for (int i = find_first_bit(seen, ng); i < ng;
         i = find_next_bit(seen, ng, i + 1)) {
        s->la_globals[s->nb_la_globals++] = i;
    }
}

/* liveness analysis: list the globals that the ops name. */
static void la_find_globals(TCGContext *s)
{
    int ng = s->nb_globals;
    size_t size = BITS_TO_LONGS(ng) * sizeof(unsigned long);
    unsigned long *seen = tcg_malloc(size);
    TCGOp *op;

    memset(seen, 0, size);

    QTAILQ_FOREACH(op, &s->ops, link) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        int nargs = op->opc == INDEX_op_call
                    ? TCGOP_CALLO(op) + TCGOP_CALLI(op)
                    : def->nb_oargs + def->nb_iargs;

        for (int i = 0; i < nargs; i++) {
            TCGTemp *ts = arg_temp(op->args[i]);
            size_t idx = ts ? temp_idx(ts) : ng;

            if (idx < ng) {
                set_bit(idx, seen);
            }
        }
    }
    la_list_globals(s, seen);
}

static bool op_is_guest_access(TCGOpcode opc)
{
    switch (opc) {
    case INDEX_op_qemu_ld:
    case INDEX_op_qemu_st:
    case INDEX_op_qemu_ld2:
    case INDEX_op_qemu_st2:
    case INDEX_op_qemu_ld_vec:
    case INDEX_op_qemu_st_vec:
    case INDEX_op_qemu_ld_x:
    case INDEX_op_qemu_st_x:
    case INDEX_op_qemu_ld_vec_x:
    case INDEX_op_qemu_st_vec_x:
    case INDEX_op_qemu_atomic:
    case INDEX_op_smc_check:
        return true;
    default:
        return false;
    }
}

/*
 * tcg_lazysync: dirty globals stay in registers across guest memory
 * accesses.  An access's slow path stores them before its call; in user
 * mode, where a fault is a host signal on the fast path, the TB also
 * records them per access (TCGLazyMap) for the signal handler, where the
 * host supports it (tcg_lazysync_user).
 */
bool tcg_lazysync_user;
bool tcg_flagdesc;
bool tcg_pin;
bool tcg_pin_user;
bool tcg_pin_vec;
bool tcg_pin_cc;
bool tcg_pin_pc;
bool tcg_edge_sys;
bool tcg_cc_regs;
bool tcg_cc_op_reg;
bool tcg_nzcv;
unsigned tcg_nzcv_retries;
unsigned tcg_smc_fault_retries;

bool tcg_nzcv_host(void)
{
#ifdef TCG_TARGET_HAS_NZCV
    return true;
#else
    return false;
#endif
}

/*
 * Whether an op's code may change the host's flags: false only for ops
 * whose code never does, and user-mode guest accesses without an
 * alignment check.
 * The code generator checks the rest (tcg_nzcv_check).
 */
bool tcg_op_may_set_nzcv(const TCGOp *op)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];

    switch (op->opc) {
    case INDEX_op_mov:
    case INDEX_op_add:
    case INDEX_op_sub:
    case INDEX_op_neg:
    case INDEX_op_and:
    case INDEX_op_or:
    case INDEX_op_xor:
    case INDEX_op_andc:
    case INDEX_op_orc:
    case INDEX_op_eqv:
    case INDEX_op_nand:
    case INDEX_op_nor:
    case INDEX_op_not:
    case INDEX_op_shl:
    case INDEX_op_shr:
    case INDEX_op_sar:
    case INDEX_op_rotl:
    case INDEX_op_rotr:
    case INDEX_op_mul:
    case INDEX_op_muluh:
    case INDEX_op_mulsh:
    case INDEX_op_lea:
    case INDEX_op_extract:
    case INDEX_op_sextract:
    case INDEX_op_deposit:
    case INDEX_op_extract2:
    case INDEX_op_bswap16:
    case INDEX_op_bswap32:
    case INDEX_op_bswap64:
    case INDEX_op_ext_i32_i64:
    case INDEX_op_extu_i32_i64:
    case INDEX_op_extrl_i64_i32:
    case INDEX_op_extrh_i64_i32:
    case INDEX_op_ld8u:
    case INDEX_op_ld8s:
    case INDEX_op_ld16u:
    case INDEX_op_ld16s:
    case INDEX_op_ld32u:
    case INDEX_op_ld32s:
    case INDEX_op_ld:
    case INDEX_op_st8:
    case INDEX_op_st16:
    case INDEX_op_st32:
    case INDEX_op_st:
    case INDEX_op_insn_start:
    case INDEX_op_discard:
    case INDEX_op_flags_use:
    case INDEX_op_mb:
    case INDEX_op_nzcv_setcond:
    case INDEX_op_nzcv_movcond:
        return false;
    case INDEX_op_qemu_ld:
    case INDEX_op_qemu_st:
    case INDEX_op_qemu_ld2:
    case INDEX_op_qemu_st2:
    case INDEX_op_qemu_ld_x:
    case INDEX_op_qemu_st_x:
        /* The softmmu TLB lookup compares. */
        return tcg_use_softmmu || memop_alignment_bits(get_memop(
                   op->args[def->nb_oargs + def->nb_iargs])) != 0;
    default:
        return true;
    }
}

/* Decode the pending code: whether any of it sets the flags. */
static bool tcg_nzcv_decode(TCGContext *s)
{
    for (int k = 0; k < s->nb_nzcv_pend && s->nzcv_valid; k++) {
        const tcg_insn_unit *p = s->nzcv_pend[k][0], *e = s->nzcv_pend[k][1];

        for (; p < e; p += 4 / sizeof(tcg_insn_unit)) {
            if (tcg_target_insn_sets_nzcv(p)) {
                s->nzcv_valid = false;
                break;
            }
        }
    }
    s->nb_nzcv_pend = 0;
    return s->nzcv_valid;
}

/*
 * After each op's code (start, end): whether the flags a reader takes are
 * still those of the last kept flag-setting op.  The code of the ops in
 * between is decoded only once a reader comes, each op's own range.
 */
static bool tcg_nzcv_check(TCGContext *s, const TCGOp *op,
                           const void *start, const void *end)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];
    const tcg_insn_unit *p = start, *e = end;

    if ((def->flags & TCG_OPF_NZCV_OUT) &&
        !(op->args[3] & TCG_NZCV_NOFLAGS)) {
        s->nzcv_valid = true;
        s->nb_nzcv_pend = 0;
        return true;
    }
    if (!s->nzcv_valid && !(def->flags & TCG_OPF_NZCV_IN)) {
        return true;
    }
    if (e < p || (const uint8_t *)e - (const uint8_t *)p > 4096) {
        s->nzcv_valid = false;      /* code in another part: unknown */
        s->nb_nzcv_pend = 0;
    } else if (p < e) {
        if (s->nb_nzcv_pend == ARRAY_SIZE(s->nzcv_pend)) {
            tcg_nzcv_decode(s);
        }
        s->nzcv_pend[s->nb_nzcv_pend][0] = p;
        s->nzcv_pend[s->nb_nzcv_pend][1] = e;
        s->nb_nzcv_pend++;
    }
    return !(def->flags & TCG_OPF_NZCV_IN) || tcg_nzcv_decode(s);
}

static bool op_lazysync(TCGOpcode opc)
{
    return tcg_lazysync && tcg_target_ldst_writeback
           && (tcg_use_softmmu || tcg_lazysync_user)
           && op_is_guest_access(opc);
}

/* liveness analysis: note live globals crossing calls.  */
/* tcg_ldstkeep, tcg_lazysync: the narrower clobber sets for guest accesses. */
static TCGRegSet op_clobber_regs(TCGOpcode opc)
{
    if (!op_is_guest_access(opc)) {
        return tcg_target_call_clobber_regs;
    }
    if (op_lazysync(opc)) {
        return 0;
    }
    return tcg_ldstkeep ? tcg_target_ldst_clobber_regs
                        : tcg_target_call_clobber_regs;
}

static void la_cross_call(TCGContext *s, int nt, TCGRegSet clobber)
{
    TCGRegSet mask = ~clobber;

    for (int k = 0; k < named_temps(s); k++) {
        TCGTemp *ts = &s->temps[named_temp(s, k)];

        if (!(ts->state & TS_DEAD)) {
            TCGRegSet *pset = la_temp_pref(ts);
            TCGRegSet set = *pset;

            set &= mask;
            /* If the combination is not possible, restart.  */
            if (set == 0) {
                set = tcg_target_available_regs[ts->type] & mask;
            }
            *pset = set;
        }
    }
}

/*
 * Liveness analysis: Verify the lifetime of TEMP_TB, and reduce
 * to TEMP_EBB, if possible.
 */
static void __attribute__((noinline))
liveness_pass_0(TCGContext *s)
{
    void * const multiple_ebb = (void *)(uintptr_t)-1;
    int nb_temps = s->nb_temps, ng = s->nb_globals;
    size_t size = BITS_TO_LONGS(ng) * sizeof(unsigned long);
    unsigned long *seen = tcg_malloc(size);
    TCGOp *op, *ebb;
    /*
     * With x-lean, also the number of the EBB that last wrote each
     * TEMP_TB (wrote), and whether an EBB read one before writing it
     * (read_in).  Control enters an EBB only at its start, so a TEMP_TB
     * that no EBB reads before writing carries no value across a label:
     * it can be a TEMP_EBB too, which liveness need not keep in memory
     * at the end of a basic block.  Front ends reuse a few TB-lifetime
     * scratch temps in every guest instruction this way.
     */
    int *wrote = NULL;
    unsigned long *read_in = NULL;
    int ebb_no = 1;

    memset(seen, 0, size);
    for (int i = s->nb_globals; i < nb_temps; ++i) {
        s->temps[i].state_ptr = NULL;
    }
    if (tcg_lean) {
        wrote = tcg_malloc(nb_temps * sizeof(int));
        read_in = tcg_malloc(BITS_TO_LONGS(nb_temps) * sizeof(unsigned long));
        memset(wrote, 0, nb_temps * sizeof(int));
        memset(read_in, 0, BITS_TO_LONGS(nb_temps) * sizeof(unsigned long));
    }

    /*
     * Represent each EBB by the op at which it begins.  In the case of
     * the first EBB, this is the first op, otherwise it is a label.
     * Collect the uses of each TEMP_TB: NULL for unused, EBB for use
     * within a single EBB, else MULTIPLE_EBB.
     */
    ebb = QTAILQ_FIRST(&s->ops);
    QTAILQ_FOREACH(op, &s->ops, link) {
        const TCGOpDef *def;
        int nb_oargs, nb_iargs;

        switch (op->opc) {
        case INDEX_op_set_label:
            ebb = op;
            ebb_no++;
            continue;
        case INDEX_op_discard:
            if (temp_idx(arg_temp(op->args[0])) < ng) {
                set_bit(temp_idx(arg_temp(op->args[0])), seen);
            }
            continue;
        case INDEX_op_call:
            nb_oargs = TCGOP_CALLO(op);
            nb_iargs = TCGOP_CALLI(op);
            break;
        default:
            def = &tcg_op_defs[op->opc];
            nb_oargs = def->nb_oargs;
            nb_iargs = def->nb_iargs;
            break;
        }

        for (int i = 0; i < nb_oargs + nb_iargs; ++i) {
            TCGTemp *ts = arg_temp(op->args[i]);

            if (ts && temp_idx(ts) < ng) {
                /* The globals the ops name, for liveness_pass_1. */
                set_bit(temp_idx(ts), seen);
                continue;
            }
            if (ts->kind != TEMP_TB) {
                continue;
            }
            if (ts->state_ptr == NULL) {
                ts->state_ptr = ebb;
            } else if (ts->state_ptr != ebb) {
                ts->state_ptr = multiple_ebb;
            }
            if (read_in && i >= nb_oargs && wrote[temp_idx(ts)] != ebb_no) {
                set_bit(temp_idx(ts), read_in);
            }
        }
        for (int i = 0; wrote && i < nb_oargs; ++i) {
            TCGTemp *ts = arg_temp(op->args[i]);

            if (ts->kind == TEMP_TB) {
                wrote[temp_idx(ts)] = ebb_no;
            }
        }
    }

    /*
     * For TEMP_TB that turned out not to be used beyond one EBB,
     * reduce the liveness to TEMP_EBB.
     */
    for (int i = s->nb_globals; i < nb_temps; ++i) {
        TCGTemp *ts = &s->temps[i];
        if (ts->kind == TEMP_TB &&
            (ts->state_ptr != multiple_ebb ||
             (read_in && !test_bit(i, read_in)))) {
            ts->kind = TEMP_EBB;
        }
    }
    la_list_globals(s, seen);
}

static void assert_carry_dead(TCGContext *s)
{
    /*
     * Carry operations can be separated by a few insns like mov,
     * load or store, but they should always be "close", and
     * carry-out operations should always be paired with carry-in.
     * At various boundaries, carry must have been consumed.
     */
    tcg_debug_assert(!s->carry_live);
}

/* Liveness analysis : update the opc_arg_life array to tell if a
   given input arguments is dead. Instructions updating dead
   temporaries are removed. */
static void __attribute__((noinline))
liveness_pass_1(TCGContext *s)
{
    int nb_globals = s->nb_globals;
    int nb_temps = s->nb_temps;
    TCGOp *op, *op_prev;
    TCGRegSet *prefs;

    prefs = tcg_malloc(sizeof(TCGRegSet) * nb_temps);
    for (int i = 0; i < nb_temps; ++i) {
        s->temps[i].state_ptr = prefs + i;
    }

    /* Every global starts out in memory; liveness tracks those named. */
    for (int i = 0; i < nb_globals; ++i) {
        s->temps[i].state = TS_DEAD | TS_MEM;
        la_reset_pref(&s->temps[i]);
    }

    s->lazy_dead = tcg_malloc(sizeof(TCGLazyDead) * s->nb_ops);
    s->la_rec = NULL;
    s->la_rec_clobbers = NULL;
    if (tcg_flagdesc && !tcg_use_softmmu && tcg_lazysync_user &&
        s->nb_pinned) {
        s->la_rec = tcg_malloc(nb_globals);
        memset(s->la_rec, 0, nb_globals);
        s->la_rec_clobbers = tcg_malloc(nb_globals * sizeof(uint64_t));
    }
    s->nb_lazy_dead = 0;
    s->lazy_map = tcg_malloc(sizeof(TCGLazyMap) * s->nb_ops);
    s->nb_lazy_map = 0;

    if (tcg_fault_loose()) {
        la_fault_readers(s);
    }

    /* ??? Should be redundant with the exit_tb that ends the TB.  */
    la_func_end(s, nb_globals, nb_temps);

    s->carry_live = false;
    s->nzcv_live = false;
    QTAILQ_FOREACH_REVERSE_SAFE(op, &s->ops, link, op_prev) {
        int nb_iargs, nb_oargs;
        TCGOpcode opc_new, opc_new2;
        TCGLifeData arg_life = 0;
        TCGTemp *ts;
        TCGOpcode opc = op->opc;
        const TCGOpDef *def;
        const TCGArgConstraint *args_ct;

        switch (opc) {
        case INDEX_op_call:
            assert_carry_dead(s);
            la_rec_clear(s);
            {
                const TCGHelperInfo *info = tcg_call_info(op);
                int call_flags = tcg_call_flags(op);

                nb_oargs = TCGOP_CALLO(op);
                nb_iargs = TCGOP_CALLI(op);

                /* pure functions can be removed if their result is unused */
                if (call_flags & TCG_CALL_NO_SIDE_EFFECTS) {
                    for (int i = 0; i < nb_oargs; i++) {
                        ts = arg_temp(op->args[i]);
                        if (ts->state != TS_DEAD) {
                            goto do_not_remove_call;
                        }
                    }
                    goto do_remove;
                }
            do_not_remove_call:

                /* Output args are dead.  */
                for (int i = 0; i < nb_oargs; i++) {
                    ts = arg_temp(op->args[i]);
                    if (ts->state & TS_DEAD) {
                        arg_life |= DEAD_ARG << i;
                    }
                    if (ts->state & TS_MEM) {
                        arg_life |= SYNC_ARG << i;
                    }
                    ts->state = TS_DEAD;
                    la_reset_pref(ts);
                }

                /* Not used -- it will be tcg_target_call_oarg_reg().  */
                memset(op->output_pref, 0, sizeof(op->output_pref));

                if (!(call_flags & (TCG_CALL_NO_WRITE_GLOBALS |
                                    TCG_CALL_NO_READ_GLOBALS))) {
                    la_global_kill(s, nb_globals);
                } else if (!(call_flags & TCG_CALL_NO_READ_GLOBALS)) {
                    la_global_sync(s, nb_globals);
                }
                la_alias_call(s);

                /* Record arguments that die in this helper.  */
                for (int i = nb_oargs; i < nb_iargs + nb_oargs; i++) {
                    ts = arg_temp(op->args[i]);
                    if (ts->state & TS_DEAD) {
                        arg_life |= DEAD_ARG << i;
                    }
                }

                /* For all live registers, remove call-clobbered prefs.  */
                la_cross_call(s, nb_temps, tcg_target_call_clobber_regs);

                /*
                 * Input arguments are live for preceding opcodes.
                 *
                 * For those arguments that die, and will be allocated in
                 * registers, clear the register set for that arg, to be
                 * filled in below.  For args that will be on the stack,
                 * reset to any available reg.  Process arguments in reverse
                 * order so that if a temp is used more than once, the stack
                 * reset to max happens before the register reset to 0.
                 */
                for (int i = nb_iargs - 1; i >= 0; i--) {
                    const TCGCallArgumentLoc *loc = &info->in[i];
                    ts = arg_temp(op->args[nb_oargs + i]);

                    if (ts->state & TS_DEAD) {
                        switch (loc->kind) {
                        case TCG_CALL_ARG_NORMAL:
                        case TCG_CALL_ARG_EXTEND_U:
                        case TCG_CALL_ARG_EXTEND_S:
                            if (arg_slot_reg_p(loc->arg_slot)) {
                                *la_temp_pref(ts) = 0;
                                break;
                            }
                            /* fall through */
                        default:
                            *la_temp_pref(ts) =
                                tcg_target_available_regs[ts->type];
                            break;
                        }
                        ts->state &= ~TS_DEAD;
                    }
                }

                /*
                 * For each input argument, add its input register to prefs.
                 * If a temp is used once, this produces a single set bit;
                 * if a temp is used multiple times, this produces a set.
                 */
                for (int i = 0; i < nb_iargs; i++) {
                    const TCGCallArgumentLoc *loc = &info->in[i];
                    ts = arg_temp(op->args[nb_oargs + i]);

                    switch (loc->kind) {
                    case TCG_CALL_ARG_NORMAL:
                    case TCG_CALL_ARG_EXTEND_U:
                    case TCG_CALL_ARG_EXTEND_S:
                        if (arg_slot_reg_p(loc->arg_slot)) {
                            tcg_regset_set_reg(*la_temp_pref(ts),
                                tcg_target_call_iarg_regs[loc->arg_slot]);
                        }
                        break;
                    default:
                        break;
                    }
                }
            }
            break;
        case INDEX_op_insn_start:
            assert_carry_dead(s);
            break;
        case INDEX_op_goto_tb_dead:
            assert_carry_dead(s);
            la_rec_clear(s);
            la_chain_dead(s, nb_globals);
            break;
        case INDEX_op_boundary_in:
            /* Defines a boundary global; never removed. */
            ts = arg_temp(op->args[0]);
            la_rec_kill(s, ts);
            if (ts->state & TS_DEAD) {
                arg_life |= DEAD_ARG;
            }
            if (ts->state & TS_MEM) {
                arg_life |= SYNC_ARG;
            }
            ts->state = TS_DEAD;
            la_reset_pref(ts);
            break;
        case INDEX_op_discard:
            /* mark the temporary as dead */
            ts = arg_temp(op->args[0]);
            la_rec_kill(s, ts);
            ts->state = TS_DEAD;
            la_reset_pref(ts);
            break;
        case INDEX_op_flags_use:
            /* la_fault_readers made the accesses before it exact. */
            break;

        case INDEX_op_muls2:
            opc_new = INDEX_op_mul;
            opc_new2 = INDEX_op_mulsh;
            goto do_mul2;
        case INDEX_op_mulu2:
            opc_new = INDEX_op_mul;
            opc_new2 = INDEX_op_muluh;
        do_mul2:
            assert_carry_dead(s);
            if (arg_temp(op->args[1])->state == TS_DEAD) {
                if (arg_temp(op->args[0])->state == TS_DEAD) {
                    /* Both parts of the operation are dead.  */
                    goto do_remove;
                }
                /* The high part of the operation is dead; generate the low. */
                op->opc = opc = opc_new;
                op->args[1] = op->args[2];
                op->args[2] = op->args[3];
            } else if (arg_temp(op->args[0])->state == TS_DEAD &&
                       tcg_op_supported(opc_new2, TCGOP_TYPE(op), 0)) {
                /* The low part of the operation is dead; generate the high. */
                op->opc = opc = opc_new2;
                op->args[0] = op->args[1];
                op->args[1] = op->args[2];
                op->args[2] = op->args[3];
            } else {
                goto do_not_remove;
            }
            /* Mark the single-word operation live.  */
            goto do_not_remove;

        case INDEX_op_nzcv_add:
        case INDEX_op_nzcv_sub:
        case INDEX_op_nzcv_and:
            /* Nothing reads the flags: the operation alone (no S bit). */
            if (s->nzcv_live) {
                goto do_not_remove;
            }
            op->args[3] |= TCG_NZCV_NOFLAGS;
            goto do_default;

        case INDEX_op_addco:
            if (s->carry_live) {
                goto do_not_remove;
            }
            op->opc = opc = INDEX_op_add;
            goto do_default;

        case INDEX_op_addcio:
            if (s->carry_live) {
                goto do_not_remove;
            }
            op->opc = opc = INDEX_op_addci;
            goto do_default;

        case INDEX_op_subbo:
            if (s->carry_live) {
                goto do_not_remove;
            }
            /* Lower to sub, but this may also require canonicalization. */
            op->opc = opc = INDEX_op_sub;
            ts = arg_temp(op->args[2]);
            if (ts->kind == TEMP_CONST) {
                ts = tcg_constant_internal(ts->type, -ts->val);
                if (ts->state_ptr == NULL) {
                    tcg_debug_assert(temp_idx(ts) == nb_temps);
                    nb_temps++;
                    ts->state_ptr = tcg_malloc(sizeof(TCGRegSet));
                    ts->state = TS_DEAD;
                    la_reset_pref(ts);
                }
                op->args[2] = temp_arg(ts);
                op->opc = opc = INDEX_op_add;
            }
            goto do_default;

        case INDEX_op_subbio:
            if (s->carry_live) {
                goto do_not_remove;
            }
            op->opc = opc = INDEX_op_subbi;
            goto do_default;

        case INDEX_op_addc1o:
            if (s->carry_live) {
                goto do_not_remove;
            }
            /* Lower to add, add +1. */
            op_prev = tcg_op_insert_before(s, op, INDEX_op_add,
                                           TCGOP_TYPE(op), 3);
            op_prev->args[0] = op->args[0];
            op_prev->args[1] = op->args[1];
            op_prev->args[2] = op->args[2];
            op->opc = opc = INDEX_op_add;
            op->args[1] = op->args[0];
            ts = arg_temp(op->args[0]);
            ts = tcg_constant_internal(ts->type, 1);
            op->args[2] = temp_arg(ts);
            goto do_default;

        case INDEX_op_subb1o:
            if (s->carry_live) {
                goto do_not_remove;
            }
            /* Lower to sub, add -1. */
            op_prev = tcg_op_insert_before(s, op, INDEX_op_sub,
                                           TCGOP_TYPE(op), 3);
            op_prev->args[0] = op->args[0];
            op_prev->args[1] = op->args[1];
            op_prev->args[2] = op->args[2];
            op->opc = opc = INDEX_op_add;
            op->args[1] = op->args[0];
            ts = arg_temp(op->args[0]);
            ts = tcg_constant_internal(ts->type, -1);
            op->args[2] = temp_arg(ts);
            goto do_default;

        default:
        do_default:
            /*
             * Test if the operation can be removed because all
             * its outputs are dead. We assume that nb_oargs == 0
             * implies side effects.  An operation that may raise
             * floating-point exception flags stays for those.
             */
            def = &tcg_op_defs[opc];
            if (!(def->flags & (TCG_OPF_SIDE_EFFECTS | TCG_OPF_FP_STATUS)) &&
                def->nb_oargs != 0) {
                for (int i = def->nb_oargs - 1; i >= 0; i--) {
                    if (arg_temp(op->args[i])->state != TS_DEAD) {
                        goto do_not_remove;
                    }
                }
                goto do_remove;
            }
            goto do_not_remove;

        do_remove:
            tcg_op_remove(s, op);
            break;

        do_not_remove:
            def = &tcg_op_defs[opc];
            nb_iargs = def->nb_iargs;
            nb_oargs = def->nb_oargs;

            if (s->la_rec && opc == INDEX_op_mov &&
                la_mov_describable(s, op)) {
                arg_life |= DESC_MOV;
            }
            if (s->la_rec) {
                uint64_t w = la_pinned_outputs(s, op, nb_oargs);

                for (int k = 0; w && k < s->nb_la_globals; k++) {
                    if (s->la_rec[s->la_globals[k]]) {
                        s->la_rec_clobbers[s->la_globals[k]] |= w;
                    }
                }
            }
            for (int i = 0; i < nb_oargs; i++) {
                ts = arg_temp(op->args[i]);
                la_rec_kill(s, ts);

                /* Remember the preference of the uses that followed.  */
                if (i < ARRAY_SIZE(op->output_pref)) {
                    op->output_pref[i] = *la_temp_pref(ts);
                }

                /* Output args are dead.  */
                if (ts->state & TS_DEAD) {
                    arg_life |= DEAD_ARG << i;
                }
                if (ts->state & TS_MEM) {
                    arg_life |= SYNC_ARG << i;
                }
                ts->state = TS_DEAD;
                la_reset_pref(ts);
            }

            /* If end of basic block, update.  */
            if (def->flags & (TCG_OPF_BB_EXIT | TCG_OPF_BB_END |
                              TCG_OPF_COND_BRANCH)) {
                la_rec_clear(s);
            }
            if (def->flags & TCG_OPF_BB_EXIT) {
                assert_carry_dead(s);
                la_func_end(s, nb_globals, nb_temps);
                if (s->boundary_in) {
                    la_boundary_live(s, 0);
                }
            } else if (def->flags & TCG_OPF_COND_BRANCH) {
                assert_carry_dead(s);
                if (!la_xblk_branch(s, op, nb_temps, true)) {
                    /* The fall-through's needs, before the branch's own. */
                    unsigned mem = s->boundary_in ? la_boundary_mem(s) : 0;

                    la_bb_sync(s, nb_globals, nb_temps);
                    if (s->boundary_in) {
                        la_boundary_live(s, mem);
                    }
                }
            } else if (def->flags & TCG_OPF_BB_END) {
                assert_carry_dead(s);
                if (opc == INDEX_op_set_label
                    ? !la_xblk_label(s, op, nb_temps)
                    : !la_xblk_branch(s, op, nb_temps, false)) {
                    la_bb_end(s, nb_globals, nb_temps);
                    if (s->boundary_in) {
                        la_boundary_live(s, 0);
                    }
                }
            } else if (def->flags & TCG_OPF_SIDE_EFFECTS) {
                assert_carry_dead(s);
                if (op_lazysync(opc)) {
                    la_global_live(s, nb_globals, op, nb_oargs);
                } else if (op_is_guest_access(opc) && la_access_drops(op)) {
                    la_rec_clear(s);
                    la_global_sync_access(s);
                } else if (s->boundary_in && opc == INDEX_op_push_ret) {
                    /*
                     * A return-stack push shows no guest state; the call
                     * after it leaves with the boundary globals in place.
                     */
                } else {
                    la_rec_clear(s);
                    la_global_sync(s, nb_globals);
                }
                if (def->flags & TCG_OPF_CALL_CLOBBER) {
                    la_cross_call(s, nb_temps, op_clobber_regs(opc));
                }
            }

            if (s->nb_alias) {
                la_alias_access(s, op);
            }

            /* Record arguments that die in this opcode.  */
            for (int i = nb_oargs; i < nb_oargs + nb_iargs; i++) {
                ts = arg_temp(op->args[i]);
                if (ts->state & TS_DEAD) {
                    arg_life |= DEAD_ARG << i;
                }
            }
            if (def->flags & TCG_OPF_CARRY_OUT) {
                s->carry_live = false;
            }
            if (def->flags & TCG_OPF_NZCV_OUT) {
                s->nzcv_live = false;
            }

            /* Input arguments are live for preceding opcodes.  */
            for (int i = nb_oargs; i < nb_oargs + nb_iargs; i++) {
                ts = arg_temp(op->args[i]);
                la_rec_kill(s, ts);
                if (ts->state & TS_DEAD) {
                    /* For operands that were dead, initially allow
                       all regs for the type.  */
                    *la_temp_pref(ts) = tcg_target_available_regs[ts->type];
                    ts->state &= ~TS_DEAD;
                }
            }
            if (def->flags & TCG_OPF_CARRY_IN) {
                s->carry_live = true;
            }
            if (def->flags & TCG_OPF_NZCV_IN) {
                s->nzcv_live = true;
            }

            /* Incorporate constraints for this operand.  */
            switch (opc) {
            case INDEX_op_mov:
                /* Note that these are TCG_OPF_NOT_PRESENT and do not
                   have proper constraints.  That said, special case
                   moves to propagate preferences backward.  */
                if (IS_DEAD_ARG(1)) {
                    TCGTemp *in = arg_temp(op->args[1]);
                    TCGRegSet set = op->output_pref[0]
                                    & tcg_target_available_regs[in->type];

                    if ((s->xblk_pass == 2 || s->xblk_region) && set) {
                        /* In a loop, compute the value where it will go. */
                        *la_temp_pref(in) = set;
                    } else {
                        *la_temp_pref(arg_temp(op->args[0]))
                            = *la_temp_pref(in);
                    }
                }
                break;

            case INDEX_op_mov_vec:
                /*
                 * In a loop, as for mov, compute the value where it goes;
                 * a copy that leaves its input live doesn't constrain it.
                 */
                if (s->xblk_pass == 2 || s->xblk_region) {
                    TCGTemp *in = arg_temp(op->args[1]);
                    TCGRegSet set = op->output_pref[0]
                                    & tcg_target_available_regs[in->type];

                    if (IS_DEAD_ARG(1) && set) {
                        *la_temp_pref(in) = set;
                    }
                    break;
                }
                goto do_constraints;

            default:
            do_constraints:
                args_ct = opcode_args_ct(op);
                for (int i = nb_oargs; i < nb_oargs + nb_iargs; i++) {
                    const TCGArgConstraint *ct = &args_ct[i];
                    TCGRegSet set, *pset;

                    ts = arg_temp(op->args[i]);
                    pset = la_temp_pref(ts);
                    set = *pset;

                    set &= ct->regs;
                    if (ct->ialias) {
                        set &= output_pref(op, ct->alias_index);
                    }
                    /* If the combination is not possible, restart.  */
                    if (set == 0) {
                        set = ct->regs;
                    }
                    *pset = set;
                }
                break;
            }
            break;
        }
        op->life = arg_life;
    }
    assert_carry_dead(s);
}

/* Liveness analysis: Convert indirect regs to direct temporaries.  */
static bool __attribute__((noinline))
liveness_pass_2(TCGContext *s)
{
    int nb_globals = s->nb_globals;
    int nb_temps, i;
    bool changes = false;
    TCGOp *op, *op_next;

    /* Create a temporary for each indirect global.  */
    for (i = 0; i < nb_globals; ++i) {
        TCGTemp *its = &s->temps[i];
        if (its->indirect_reg) {
            TCGTemp *dts = tcg_temp_alloc(s);
            dts->type = its->type;
            dts->base_type = its->base_type;
            dts->temp_subindex = its->temp_subindex;
            dts->kind = TEMP_EBB;
            its->state_ptr = dts;
        } else {
            its->state_ptr = NULL;
        }
        /* All globals begin dead.  */
        its->state = TS_DEAD;
    }
    for (nb_temps = s->nb_temps; i < nb_temps; ++i) {
        TCGTemp *its = &s->temps[i];
        its->state_ptr = NULL;
        its->state = TS_DEAD;
    }

    QTAILQ_FOREACH_SAFE(op, &s->ops, link, op_next) {
        TCGOpcode opc = op->opc;
        const TCGOpDef *def = &tcg_op_defs[opc];
        TCGLifeData arg_life = op->life;
        int nb_iargs, nb_oargs, call_flags;
        TCGTemp *arg_ts, *dir_ts;

        if (opc == INDEX_op_call) {
            nb_oargs = TCGOP_CALLO(op);
            nb_iargs = TCGOP_CALLI(op);
            call_flags = tcg_call_flags(op);
        } else {
            nb_iargs = def->nb_iargs;
            nb_oargs = def->nb_oargs;

            /* Set flags similar to how calls require.  */
            if (def->flags & TCG_OPF_COND_BRANCH) {
                /* Like reading globals: sync_globals */
                call_flags = TCG_CALL_NO_WRITE_GLOBALS;
            } else if (def->flags & TCG_OPF_BB_END) {
                /* Like writing globals: save_globals */
                call_flags = 0;
            } else if (def->flags & TCG_OPF_SIDE_EFFECTS) {
                /* Like reading globals: sync_globals */
                call_flags = TCG_CALL_NO_WRITE_GLOBALS;
            } else {
                /* No effect on globals.  */
                call_flags = (TCG_CALL_NO_READ_GLOBALS |
                              TCG_CALL_NO_WRITE_GLOBALS);
            }
        }

        /* Make sure that input arguments are available.  */
        for (i = nb_oargs; i < nb_iargs + nb_oargs; i++) {
            arg_ts = arg_temp(op->args[i]);
            dir_ts = arg_ts->state_ptr;
            if (dir_ts && arg_ts->state == TS_DEAD) {
                TCGOp *lop = tcg_op_insert_before(s, op, INDEX_op_ld,
                                                  arg_ts->type, 3);

                lop->args[0] = temp_arg(dir_ts);
                lop->args[1] = temp_arg(arg_ts->mem_base);
                lop->args[2] = arg_ts->mem_offset;

                /* Loaded, but synced with memory.  */
                arg_ts->state = TS_MEM;
            }
        }

        /* Perform input replacement, and mark inputs that became dead.
           No action is required except keeping temp_state up to date
           so that we reload when needed.  */
        for (i = nb_oargs; i < nb_iargs + nb_oargs; i++) {
            arg_ts = arg_temp(op->args[i]);
            dir_ts = arg_ts->state_ptr;
            if (dir_ts) {
                op->args[i] = temp_arg(dir_ts);
                changes = true;
                if (IS_DEAD_ARG(i)) {
                    arg_ts->state = TS_DEAD;
                }
            }
        }

        /* Liveness analysis should ensure that the following are
           all correct, for call sites and basic block end points.  */
        if (call_flags & TCG_CALL_NO_READ_GLOBALS) {
            /* Nothing to do */
        } else if (call_flags & TCG_CALL_NO_WRITE_GLOBALS) {
            for (i = 0; i < nb_globals; ++i) {
                /* Liveness should see that globals are synced back,
                   that is, either TS_DEAD or TS_MEM.  */
                arg_ts = &s->temps[i];
                tcg_debug_assert(arg_ts->state_ptr == 0
                                 || arg_ts->state != 0);
            }
        } else {
            for (i = 0; i < nb_globals; ++i) {
                /* Liveness should see that globals are saved back,
                   that is, TS_DEAD, waiting to be reloaded.  */
                arg_ts = &s->temps[i];
                tcg_debug_assert(arg_ts->state_ptr == 0
                                 || arg_ts->state == TS_DEAD);
            }
        }

        /* Outputs become available.  */
        if (opc == INDEX_op_mov) {
            arg_ts = arg_temp(op->args[0]);
            dir_ts = arg_ts->state_ptr;
            if (dir_ts) {
                op->args[0] = temp_arg(dir_ts);
                changes = true;

                /* The output is now live and modified.  */
                arg_ts->state = 0;

                if (NEED_SYNC_ARG(0)) {
                    TCGOp *sop = tcg_op_insert_after(s, op, INDEX_op_st,
                                                     arg_ts->type, 3);
                    TCGTemp *out_ts = dir_ts;

                    if (IS_DEAD_ARG(0)) {
                        out_ts = arg_temp(op->args[1]);
                        arg_ts->state = TS_DEAD;
                        tcg_op_remove(s, op);
                    } else {
                        arg_ts->state = TS_MEM;
                    }

                    sop->args[0] = temp_arg(out_ts);
                    sop->args[1] = temp_arg(arg_ts->mem_base);
                    sop->args[2] = arg_ts->mem_offset;
                } else {
                    tcg_debug_assert(!IS_DEAD_ARG(0));
                }
            }
        } else {
            for (i = 0; i < nb_oargs; i++) {
                arg_ts = arg_temp(op->args[i]);
                dir_ts = arg_ts->state_ptr;
                if (!dir_ts) {
                    continue;
                }
                op->args[i] = temp_arg(dir_ts);
                changes = true;

                /* The output is now live and modified.  */
                arg_ts->state = 0;

                /* Sync outputs upon their last write.  */
                if (NEED_SYNC_ARG(i)) {
                    TCGOp *sop = tcg_op_insert_after(s, op, INDEX_op_st,
                                                     arg_ts->type, 3);

                    sop->args[0] = temp_arg(dir_ts);
                    sop->args[1] = temp_arg(arg_ts->mem_base);
                    sop->args[2] = arg_ts->mem_offset;

                    arg_ts->state = TS_MEM;
                }
                /* Drop outputs that are dead.  */
                if (IS_DEAD_ARG(i)) {
                    arg_ts->state = TS_DEAD;
                }
            }
        }
    }

    return changes;
}

static void temp_allocate_frame(TCGContext *s, TCGTemp *ts)
{
    intptr_t off;
    int size, align;

    /* When allocating an object, look at the full type. */
    size = tcg_type_size(ts->base_type);
    switch (ts->base_type) {
    case TCG_TYPE_I32:
        align = 4;
        break;
    case TCG_TYPE_I64:
    case TCG_TYPE_V64:
        align = 8;
        break;
    case TCG_TYPE_I128:
    case TCG_TYPE_V128:
    case TCG_TYPE_V256:
        /*
         * Note that we do not require aligned storage for V256,
         * and that we provide alignment for I128 to match V128,
         * even if that's above what the host ABI requires.
         */
        align = 16;
        break;
    default:
        g_assert_not_reached();
    }

    /*
     * Assume the stack is sufficiently aligned.
     * This affects e.g. ARM NEON, where we have 8 byte stack alignment
     * and do not require 16 byte vector alignment.  This seems slightly
     * easier than fully parameterizing the above switch statement.
     */
    align = MIN(TCG_TARGET_STACK_ALIGN, align);
    off = ROUND_UP(s->current_frame_offset, align);

    /* If we've exhausted the stack frame, restart with a smaller TB. */
    if (off + size > s->frame_end) {
        tcg_raise_tb_overflow(s);
    }
    s->current_frame_offset = off + size;
#if defined(__sparc__)
    off += TCG_TARGET_STACK_BIAS;
#endif

    /* If the object was subdivided, assign memory to all the parts. */
    if (ts->base_type != ts->type) {
        int part_size = tcg_type_size(ts->type);
        int part_count = size / part_size;

        /*
         * Each part is allocated sequentially in tcg_temp_new_internal.
         * Jump back to the first part by subtracting the current index.
         */
        ts -= ts->temp_subindex;
        for (int i = 0; i < part_count; ++i) {
            ts[i].mem_offset = off + i * part_size;
            ts[i].mem_base = s->frame_temp;
            ts[i].mem_allocated = 1;
        }
    } else {
        ts->mem_offset = off;
        ts->mem_base = s->frame_temp;
        ts->mem_allocated = 1;
    }
}

/* @ts may leave rest (xblk_at_rest). */
static inline void xblk_mark(TCGContext *s, TCGTemp *ts)
{
    set_bit(temp_idx(ts), s->xblk_active.l);
}

/* Assign @reg to @ts, and update reg_to_temp[]. */
static void set_temp_val_reg(TCGContext *s, TCGTemp *ts, TCGReg reg)
{
    xblk_mark(s, ts);
    ts->desc = 0;
    if (ts->val_type == TEMP_VAL_REG) {
        TCGReg old = ts->reg;
        tcg_debug_assert(s->reg_to_temp[old] == ts);
        if (old == reg) {
            return;
        }
        s->reg_to_temp[old] = NULL;
        tcg_regset_reset_reg(s->mapped_regs, old);
    }
    tcg_debug_assert(s->reg_to_temp[reg] == NULL);
    s->reg_to_temp[reg] = ts;
    tcg_regset_set_reg(s->mapped_regs, reg);
    ts->val_type = TEMP_VAL_REG;
    ts->reg = reg;
}

/* Assign a non-register value type to @ts, and update reg_to_temp[]. */
static void set_temp_val_nonreg(TCGContext *s, TCGTemp *ts, TCGTempVal type)
{
    tcg_debug_assert(type != TEMP_VAL_REG);
    /*
     * Mark what this leaves away from rest; a caller that then makes a
     * description or an incoherent memory copy marks it itself.
     */
    switch (ts->kind) {
    case TEMP_EBB:
        if (type != TEMP_VAL_DEAD) {
            xblk_mark(s, ts);
        }
        break;
    case TEMP_TB:
    case TEMP_GLOBAL:
        if (type != TEMP_VAL_MEM || !ts->mem_coherent) {
            xblk_mark(s, ts);
        }
        break;
    default:
        break;
    }
    ts->desc = 0;
    if (ts->val_type == TEMP_VAL_REG) {
        TCGReg reg = ts->reg;
        tcg_debug_assert(s->reg_to_temp[reg] == ts);
        s->reg_to_temp[reg] = NULL;
        tcg_regset_reset_reg(s->mapped_regs, reg);
    }
    ts->val_type = type;
}

static void temp_load(TCGContext *, TCGTemp *, TCGRegSet, TCGRegSet, TCGRegSet);

/* Mark a temporary as free or dead.  If 'free_or_dead' is negative,
   mark it free; otherwise mark it dead.  */
static void temp_free_or_dead(TCGContext *s, TCGTemp *ts, int free_or_dead)
{
    TCGTempVal new_type;

    switch (ts->kind) {
    case TEMP_FIXED:
        return;
    case TEMP_GLOBAL:
    case TEMP_TB:
        new_type = TEMP_VAL_MEM;
        break;
    case TEMP_EBB:
        new_type = free_or_dead < 0 ? TEMP_VAL_MEM : TEMP_VAL_DEAD;
        break;
    case TEMP_CONST:
        new_type = TEMP_VAL_CONST;
        break;
    default:
        g_assert_not_reached();
    }
    set_temp_val_nonreg(s, ts, new_type);
}

/* Mark a temporary as dead.  */
static inline void temp_dead(TCGContext *s, TCGTemp *ts)
{
    temp_free_or_dead(s, ts, 1);
}

/* Sync a temporary to memory. 'allocated_regs' is used in case a temporary
   registers needs to be allocated to store a constant.  If 'free_or_dead'
   is non-zero, subsequently release the temporary; if it is positive, the
   temp is dead; if it is negative, the temp is free.  */
static void temp_sync(TCGContext *s, TCGTemp *ts, TCGRegSet allocated_regs,
                      TCGRegSet preferred_regs, int free_or_dead)
{
    if (!temp_readonly(ts) && !ts->mem_coherent) {
        if (!ts->mem_allocated) {
            temp_allocate_frame(s, ts);
        }
        switch (ts->val_type) {
        case TEMP_VAL_CONST:
            /* If we're going to free the temp immediately, then we won't
               require it later in a register, so attempt to store the
               constant to memory directly.  */
            if (free_or_dead
                && tcg_out_sti(s, ts->type, ts->val,
                               ts->mem_base->reg, ts->mem_offset)) {
                break;
            }
            /*
             * A vector constant (x86's pending upper halves, tcg_vexzero):
             * store it from the register that holds the constant temp of
             * that value, if one does.  Not loaded there for this: nothing
             * would release that register before the next label, whose
             * other predecessors don't hold the constant.
             */
            if (tcg_vexzero && free_or_dead && ts->type >= TCG_TYPE_V64
                && s->const_table[ts->type]) {
                TCGTemp *c = g_hash_table_lookup(s->const_table[ts->type],
                                                 &ts->val);

                if (c && c->val_type == TEMP_VAL_REG) {
                    tcg_out_st(s, ts->type, c->reg,
                               ts->mem_base->reg, ts->mem_offset);
                    break;
                }
            }
            temp_load(s, ts, tcg_target_available_regs[ts->type],
                      allocated_regs, preferred_regs);
            /* fallthrough */

        case TEMP_VAL_REG:
            tcg_out_st(s, ts->type, ts->reg,
                       ts->mem_base->reg, ts->mem_offset);
            break;

        case TEMP_VAL_MEM:
            break;

        case TEMP_VAL_DEAD:
        default:
            g_assert_not_reached();
        }
        ts->mem_coherent = 1;
    }
    if (free_or_dead) {
        temp_free_or_dead(s, ts, free_or_dead);
    }
}

/*
 * At goto_tb_dead (@dead false): store the globals other than the
 * chain-dead ones; at the exits after it (@dead true): the chain-dead ones,
 * and free their registers.  An exit doesn't fall through to the next
 * label, whose code expects every global in memory alone; a goto_tb's
 * unlinked path only stores the next pc and exits.
 */
static void tcg_reg_alloc_chain_store(TCGContext *s, bool dead)
{
    for (int i = 0; i < s->nb_globals; i++) {
        TCGTemp *ts = &s->temps[i];

        if (ts->kind != TEMP_GLOBAL || temp_readonly(ts) ||
            (temp_chain_dead_index(s, ts) >= 0) != dead) {
            continue;
        }
        if (dead) {
            temp_sync(s, ts, s->reserved_regs, 0, -1);
        } else if (!ts->mem_coherent) {
            temp_sync(s, ts, s->reserved_regs, 0, 0);
        }
    }
}

/* free register 'reg' by spilling the corresponding temporary if necessary */
static void tcg_reg_free(TCGContext *s, TCGReg reg, TCGRegSet allocated_regs)
{
    TCGTemp *ts = s->reg_to_temp[reg];
    if (ts != NULL) {
        temp_sync(s, ts, allocated_regs, 0, -1);
    }
}

/*
 * The register to spill in a loop: cheapest first, a value already in
 * memory (dropping it costs nothing now), then one that must be stored,
 * and a loop global in its own register last (the back edge would have
 * to reload it).  -1 if no register of @set is in @order: a preferred set
 * may hold only registers TCG doesn't allocate (on aarch64 a value live
 * across a call is preferred in the callee-saved V8-V15).
 */
static int xblk_victim(TCGContext *s, TCGRegSet set, const int *order,
                       int n)
{
    int best = -1;
    int best_cost = INT_MAX;

    for (int i = 0; i < n; i++) {
        TCGReg reg = order[i];
        TCGTemp *ts = s->reg_to_temp[reg];
        int cost;

        if (!tcg_regset_test_reg(set, reg)) {
            continue;
        }
        cost = temp_readonly(ts) || ts->mem_coherent ? 0 : 1;
        if (ts->kind == TEMP_GLOBAL && s->xblk_home[temp_idx(ts)] == reg) {
            cost += 2;
        }
        if (cost < best_cost) {
            best = reg;
            best_cost = cost;
        }
    }
    return best;
}

/**
 * tcg_reg_alloc:
 * @required_regs: Set of registers in which we must allocate.
 * @allocated_regs: Set of registers which must be avoided.
 * @preferred_regs: Set of registers we should prefer.
 * @rev: True if we search the registers in "indirect" order.
 *
 * The allocated register must be in @required_regs & ~@allocated_regs,
 * but if we can put it in @preferred_regs we may save a move later.
 */
static TCGReg tcg_reg_alloc(TCGContext *s, TCGRegSet required_regs,
                            TCGRegSet allocated_regs,
                            TCGRegSet preferred_regs, bool rev)
{
    int i, j, f, n = ARRAY_SIZE(tcg_target_reg_alloc_order);
    TCGRegSet reg_ct[2];
    const int *order;

    reg_ct[1] = required_regs & ~allocated_regs;
    tcg_debug_assert(reg_ct[1] != 0);
    reg_ct[0] = reg_ct[1] & preferred_regs;

    /* Skip the preferred_regs option if it cannot be satisfied,
       or if the preference made no difference.  */
    f = reg_ct[0] == 0 || reg_ct[0] == reg_ct[1];

    order = rev ? indirect_reg_alloc_order : tcg_target_reg_alloc_order;

    /* Try free registers, preferences first.  */
    for (j = f; j < 2; j++) {
        TCGRegSet set = reg_ct[j];

        if (tcg_regset_single(set)) {
            /* One register in the set.  */
            TCGReg reg = tcg_regset_first(set);
            if (s->reg_to_temp[reg] == NULL) {
                return reg;
            }
        } else {
            for (i = 0; i < n; i++) {
                TCGReg reg = order[i];
                if (s->reg_to_temp[reg] == NULL &&
                    tcg_regset_test_reg(set, reg)) {
                    return reg;
                }
            }
        }
    }

    /* We must spill something.  */
    for (j = f; j < 2; j++) {
        TCGRegSet set = reg_ct[j];

        if (s->xblk_home && !tcg_regset_single(set)) {
            int reg = xblk_victim(s, set, order, n);

            /* None of the set is in the allocation order: try the next. */
            if (reg < 0) {
                continue;
            }
            tcg_reg_free(s, reg, allocated_regs);
            return reg;
        }
        if (tcg_regset_single(set)) {
            /* One register in the set.  */
            TCGReg reg = tcg_regset_first(set);
            tcg_reg_free(s, reg, allocated_regs);
            return reg;
        } else {
            for (i = 0; i < n; i++) {
                TCGReg reg = order[i];
                if (tcg_regset_test_reg(set, reg)) {
                    tcg_reg_free(s, reg, allocated_regs);
                    return reg;
                }
            }
        }
    }

    g_assert_not_reached();
}

static TCGReg tcg_reg_alloc_pair(TCGContext *s, TCGRegSet required_regs,
                                 TCGRegSet allocated_regs,
                                 TCGRegSet preferred_regs, bool rev)
{
    int i, j, k, fmin, n = ARRAY_SIZE(tcg_target_reg_alloc_order);
    TCGRegSet reg_ct[2];
    const int *order;

    /* Ensure that if I is not in allocated_regs, I+1 is not either. */
    reg_ct[1] = required_regs & ~(allocated_regs | (allocated_regs >> 1));
    tcg_debug_assert(reg_ct[1] != 0);
    reg_ct[0] = reg_ct[1] & preferred_regs;

    order = rev ? indirect_reg_alloc_order : tcg_target_reg_alloc_order;

    /*
     * Skip the preferred_regs option if it cannot be satisfied,
     * or if the preference made no difference.
     */
    k = reg_ct[0] == 0 || reg_ct[0] == reg_ct[1];

    /*
     * Minimize the number of flushes by looking for 2 free registers first,
     * then a single flush, then two flushes.
     */
    for (fmin = 2; fmin >= 0; fmin--) {
        for (j = k; j < 2; j++) {
            TCGRegSet set = reg_ct[j];

            for (i = 0; i < n; i++) {
                TCGReg reg = order[i];

                if (tcg_regset_test_reg(set, reg)) {
                    int f = !s->reg_to_temp[reg] + !s->reg_to_temp[reg + 1];
                    if (f >= fmin) {
                        tcg_reg_free(s, reg, allocated_regs);
                        tcg_reg_free(s, reg + 1, allocated_regs);
                        return reg;
                    }
                }
            }
        }
    }
    g_assert_not_reached();
}

/* Make sure the temporary is in a register.  If needed, allocate the register
   from DESIRED while avoiding ALLOCATED.  */
static void temp_load(TCGContext *s, TCGTemp *ts, TCGRegSet desired_regs,
                      TCGRegSet allocated_regs, TCGRegSet preferred_regs)
{
    TCGReg reg;

    switch (ts->val_type) {
    case TEMP_VAL_REG:
        return;
    case TEMP_VAL_CONST:
        reg = tcg_reg_alloc(s, desired_regs, allocated_regs,
                            preferred_regs, ts->indirect_base);
        if (ts->type <= TCG_TYPE_I64) {
            tcg_out_movi(s, ts->type, reg, ts->val);
        } else {
            uint64_t val = ts->val;
            MemOp vece = MO_64;

            /*
             * Find the minimal vector element that matches the constant.
             * The targets will, in general, have to do this search anyway,
             * do this generically.
             */
            if (val == dup_const(MO_8, val)) {
                vece = MO_8;
            } else if (val == dup_const(MO_16, val)) {
                vece = MO_16;
            } else if (val == dup_const(MO_32, val)) {
                vece = MO_32;
            }

            tcg_out_dupi_vec(s, ts->type, vece, reg, ts->val);
        }
        ts->mem_coherent = 0;
        break;
    case TEMP_VAL_MEM:
        if (!ts->mem_allocated) {
            temp_allocate_frame(s, ts);
        }
        reg = tcg_reg_alloc(s, desired_regs, allocated_regs,
                            preferred_regs, ts->indirect_base);
        tcg_out_ld(s, ts->type, reg, ts->mem_base->reg, ts->mem_offset);
        ts->mem_coherent = 1;
        break;
    case TEMP_VAL_DEAD:
    default:
        g_assert_not_reached();
    }
    set_temp_val_reg(s, ts, reg);
}

/* Save a temporary to memory. 'allocated_regs' is used in case a
   temporary registers needs to be allocated to store a constant.  */
static void temp_save(TCGContext *s, TCGTemp *ts, TCGRegSet allocated_regs)
{
    /* The liveness analysis already ensures that globals are back
       in memory. Keep an tcg_debug_assert for safety. */
    tcg_debug_assert(ts->val_type == TEMP_VAL_MEM || temp_readonly(ts) ||
                     (s->boundary_check && ts->boundary));
}

/* save globals to their canonical location and assume they can be
   modified be the following code. 'allocated_regs' is used in case a
   temporary registers needs to be allocated to store a constant. */
static void save_globals(TCGContext *s, TCGRegSet allocated_regs)
{
    int i, n;

    for (i = 0, n = s->nb_globals; i < n; i++) {
        temp_save(s, &s->temps[i], allocated_regs);
    }
}

/* sync globals to their canonical location and assume they can be
   read by the following code. 'allocated_regs' is used in case a
   temporary registers needs to be allocated to store a constant. */
static void sync_globals(TCGContext *s, TCGRegSet allocated_regs)
{
    int i, n;

    for (i = 0, n = s->nb_globals; i < n; i++) {
        TCGTemp *ts = &s->temps[i];
        tcg_debug_assert(ts->val_type != TEMP_VAL_REG
                         || ts->kind == TEMP_FIXED
                         || ts->mem_coherent
                         || (s->boundary_check && ts->boundary));
    }
}

/*
 * tcg_lazysync: list the dirty globals held in registers for the next guest
 * access label to store on its slow path; store the others now.
 */
static void ldst_record_writeback(TCGContext *s, TCGRegSet allocated_regs)
{
    TCGLdstWriteback *wb = NULL;
    unsigned n = 0;

    /* Only a global some op names can be in a register. */
    for (int k = 0; k < s->nb_la_globals; k++) {
        TCGTemp *ts = &s->temps[s->la_globals[k]];

        if (ts->desc) {
            /* tcg_flagdesc: a pinned global's register, or a constant. */
            if (!wb) {
                wb = tcg_malloc(sizeof(*wb) * s->nb_globals);
            }
            wb[n++] = (TCGLdstWriteback){
                .type = ts->type,
                .reg = ts->desc_src ? ts->desc_src->reg
                                    : (TCGReg)TCG_TARGET_NB_REGS,
                .base = ts->mem_base->reg,
                .offset = ts->mem_offset,
                .is_const = !ts->desc_src,
                .val = ts->val,
            };
            continue;
        }
        if (ts->kind == TEMP_FIXED || ts->mem_coherent
            || ts->val_type == TEMP_VAL_MEM || ts->val_type == TEMP_VAL_DEAD) {
            continue;
        }
        if (ts->val_type == TEMP_VAL_CONST
            && (ts->type == TCG_TYPE_I32 || ts->type == TCG_TYPE_I64)
            && ts->mem_base->kind == TEMP_FIXED) {
            /* A constant: the slow path materializes it. */
            if (!wb) {
                wb = tcg_malloc(sizeof(*wb) * s->nb_globals);
            }
            wb[n++] = (TCGLdstWriteback){
                .type = ts->type,
                .reg = (TCGReg)TCG_TARGET_NB_REGS,
                .base = ts->mem_base->reg,
                .offset = ts->mem_offset,
                .is_const = true,
                .val = ts->val,
            };
            continue;
        }
        if (ts->val_type != TEMP_VAL_REG || ts->mem_base->kind != TEMP_FIXED) {
            temp_sync(s, ts, allocated_regs, 0, 0);
            continue;
        }
        if (!wb) {
            wb = tcg_malloc(sizeof(*wb) * s->nb_globals);
        }
        wb[n++] = (TCGLdstWriteback){
            .type = ts->type,
            .reg = ts->reg,
            .base = ts->mem_base->reg,
            .offset = ts->mem_offset,
        };
    }
    s->ldst_wb = wb;
    s->ldst_nb_wb = n;
}

/*
 * The call-clobbered registers still holding values when a guest access
 * is emitted: its slow path saves them around the call (new_ldst_label).
 * Taken after ldst_record_writeback, which may have loaded a constant
 * global into a register to store it, leaving the global there.
 */
static void ldst_note_save_regs(TCGContext *s, TCGRegSet clobber)
{
#ifdef CONFIG_DEBUG_TCG
    for (int i = 0; i < TCG_TARGET_NB_REGS; i++) {
        tcg_debug_assert(!s->reg_to_temp[i] ==
                         !tcg_regset_test_reg(s->mapped_regs, i));
    }
#endif
    s->ldst_save_regs = tcg_target_call_clobber_regs & ~clobber &
                        s->mapped_regs;
}

/*
 * The boundary globals arrive in their registers: at @op, the first of
 * the nb_boundary consecutive INDEX_op_boundary_in that import them, one
 * each (tcg_gen_boundary_in).  Forget where the allocator had them, install
 * them all there, then apply each op's own sync and death.
 */
static void tcg_reg_alloc_boundary_in(TCGContext *s, const TCGOp *op)
{
    const TCGOp *ops[ARRAY_SIZE(s->boundary)];

    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts;

        tcg_debug_assert(op && op->opc == INDEX_op_boundary_in &&
                         arg_temp(op->args[0]) == s->boundary[i]);
        ops[i] = op;
        op = QTAILQ_NEXT(op, link);

        ts = s->boundary[i];
        if (ts->val_type == TEMP_VAL_REG) {
            s->reg_to_temp[ts->reg] = NULL;
            tcg_regset_reset_reg(s->mapped_regs, ts->reg);
        }
        ts->val_type = TEMP_VAL_MEM;
    }
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];
        TCGReg reg = temp_boundary_reg(ts);

        if (s->reg_to_temp[reg]) {
            tcg_reg_free(s, reg, s->reserved_regs);
        }
        set_temp_val_reg(s, ts, reg);
        ts->mem_coherent = 0;
    }
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGLifeData arg_life = ops[i]->life;
        TCGTemp *ts = s->boundary[i];
        unsigned bit = 1u << i;

        s->boundary_undef &= ~bit;
        if (NEED_SYNC_ARG(0)) {
            temp_sync(s, ts, s->reserved_regs, 0, 0);
        }
        if (IS_DEAD_ARG(0)) {
            temp_dead(s, ts);
            s->boundary_undef |= bit;
        }
    }
}

/*
 * Before a TB boundary, or a branch to (or fall-through into) a label with
 * the classic contract: each boundary global in its register, unless the
 * front end discarded it (then any value will do).
 */
static void tcg_reg_alloc_boundary_place(TCGContext *s)
{
    TCGRegSet targets = 0;

    for (int i = 0; i < s->nb_boundary; i++) {
        tcg_regset_set_reg(targets, temp_boundary_reg(s->boundary[i]));
    }
    /* Out of another one's register first. */
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];

        if (ts->val_type == TEMP_VAL_REG && ts->reg != temp_boundary_reg(ts)
            && tcg_regset_test_reg(targets, ts->reg)) {
            TCGReg r = tcg_reg_alloc(s, tcg_target_available_regs[ts->type],
                                     s->reserved_regs | targets, 0, false);

            tcg_out_mov(s, ts->type, r, ts->reg);
            set_temp_val_reg(s, ts, r);
        }
    }
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];
        TCGReg reg = temp_boundary_reg(ts);

        if (ts->val_type == TEMP_VAL_REG && ts->reg == reg) {
            continue;
        }
        if (ts->val_type == TEMP_VAL_MEM && (s->boundary_undef & (1u << i))) {
            continue;
        }
        if (s->reg_to_temp[reg]) {
            tcg_reg_free(s, reg, s->reserved_regs | targets);
        }
        if (ts->val_type == TEMP_VAL_REG) {
            tcg_out_mov(s, ts->type, reg, ts->reg);
            set_temp_val_reg(s, ts, reg);
        } else {
            temp_load(s, ts, (TCGRegSet)1 << reg, s->reserved_regs, 0);
        }
    }
}

/* The boundary globals' registers. */
static TCGRegSet boundary_regs(TCGContext *s)
{
    TCGRegSet regs = 0;

    for (int i = 0; i < s->nb_boundary; i++) {
        tcg_regset_set_reg(regs, temp_boundary_reg(s->boundary[i]));
    }
    return regs;
}

/*
 * tcg_slotplace: whether a conditional branch to @l puts the boundary
 * globals in their registers first.  @l is reached by that branch alone,
 * inherits the allocator's state at it, and opens with a goto_tb slot,
 * before which the exit would otherwise place them; placed at the
 * branch instead, they can leave the slot first at its label, where the
 * branch can be linked straight to the slot's TB (tcg_note_cond_link).
 * The fall-through continues from the same state, whether it leaves the
 * TB or not, so placement there may cost moves that the fall-through
 * didn't need.  Only where such links are made, and not with
 * goto_tb_dead's chain stores, which belong after the branch.  Stores the
 * label still owes (xblk_obligations), a slot laid out cold, or a branch
 * out of the link's range still keep the link from being made.
 */
static bool cond_branch_places_boundary(TCGContext *s, TCGLabel *l)
{
#ifdef TCG_TARGET_HAS_COND_LINK
    const TCGOp *next;

    if (!tcg_slotplace || !tcg_goto_tb_cold || !s->boundary_in ||
        s->chain_dead_used || !s->xblk || l->xkind != XLBL_INHERIT ||
        !l->xset) {
        return false;
    }
    next = QTAILQ_NEXT(l->xset, link);
    return next && (next->opc == INDEX_op_goto_tb
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
                    || next->opc == INDEX_op_goto_tb_cold
#endif
                    );
#else
    return false;
#endif
}

/*
 * A boundary global discarded by the front end is defined again by an
 * op's output, or by a helper or a host store that may write its memory.
 */
static void tcg_boundary_undef_update(TCGContext *s, TCGOp *op)
{
    TCGOpcode opc = op->opc;
    int nb_oargs;

    if (opc == INDEX_op_discard) {
        return;
    }
    if (opc == INDEX_op_call) {
        if (!(tcg_call_flags(op) & TCG_CALL_NO_WRITE_GLOBALS)) {
            s->boundary_undef = 0;
            return;
        }
        nb_oargs = TCGOP_CALLO(op);
    } else {
        if ((tcg_op_defs[opc].flags & TCG_OPF_SIDE_EFFECTS) &&
            !op_is_guest_access(opc)) {
            s->boundary_undef = 0;
            return;
        }
        nb_oargs = tcg_op_defs[opc].nb_oargs;
    }
    for (int i = 0; i < nb_oargs; i++) {
        const TCGTemp *ts = arg_temp(op->args[i]);

        if (ts->boundary) {
            s->boundary_undef &= ~(1u << (ts->boundary - 1));
        }
    }
}

/* At a label with the classic contract: the boundary globals arrive. */
static void tcg_reg_alloc_boundary_home(TCGContext *s)
{
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];

        if (ts->val_type == TEMP_VAL_REG) {
            s->reg_to_temp[ts->reg] = NULL;
            tcg_regset_reset_reg(s->mapped_regs, ts->reg);
        }
        ts->val_type = TEMP_VAL_MEM;
    }
    for (int i = 0; i < s->nb_boundary; i++) {
        TCGTemp *ts = s->boundary[i];
        TCGReg reg = temp_boundary_reg(ts);

        if (s->reg_to_temp[reg]) {
            tcg_reg_free(s, reg, s->reserved_regs);
        }
        set_temp_val_reg(s, ts, reg);
        ts->mem_coherent = 0;
    }
}

/*
 * tcg_flagdesc: every value described as pinned register @reg's goes to its
 * location: a pinned global's own register, another global's slot.  The
 * access about to be emitted writes @reg.  A pinned global so described
 * can't be one of the access's inputs (an input is a read, which ends the
 * recovery-only interval), nor a source of another description.
 */
static void desc_materialize_from(TCGContext *s, TCGReg reg)
{
    for (int k = 0; k < s->nb_la_globals; k++) {
        TCGTemp *ts = &s->temps[s->la_globals[k]];

        if (!ts->desc || !ts->desc_src || ts->desc_src->reg != reg) {
            continue;
        }
        if (ts->pinned) {
            tcg_out_mov(s, ts->type, ts->reg, reg);
        } else {
            tcg_out_st(s, ts->type, reg, ts->mem_base->reg, ts->mem_offset);
        }
        ts->desc = 0;
    }
}

/* tcg_flagdesc: a described value dies at a guest access, within its block. */
static void assert_no_desc(TCGContext *s)
{
#ifdef CONFIG_DEBUG_TCG
    for (int k = 0; k < s->nb_la_globals; k++) {
        tcg_debug_assert(!s->temps[s->la_globals[k]].desc);
    }
#endif
}

/* at the end of a basic block, we assume all temporaries are dead and
   all globals are stored at their canonical location. */
static void tcg_reg_alloc_bb_end(TCGContext *s, TCGRegSet allocated_regs)
{
    assert_carry_dead(s);
    assert_no_desc(s);
    for (int i = s->nb_globals; i < s->nb_temps; i++) {
        TCGTemp *ts = &s->temps[i];

        switch (ts->kind) {
        case TEMP_TB:
            temp_save(s, ts, allocated_regs);
            break;
        case TEMP_EBB:
            /* The liveness analysis already ensures that temps are dead.
               Keep an tcg_debug_assert for safety. */
            tcg_debug_assert(ts->val_type == TEMP_VAL_DEAD);
            break;
        case TEMP_CONST:
            /* Similarly, we should have freed any allocated register. */
            tcg_debug_assert(ts->val_type == TEMP_VAL_CONST);
            break;
        default:
            g_assert_not_reached();
        }
    }

    s->boundary_check = s->boundary_in;
    save_globals(s, allocated_regs);
    s->boundary_check = false;
}

/* The allocator's state, kept at a branch for its label. */
typedef struct XblkSnap {
    TCGTemp *reg_to_temp[TCG_TARGET_NB_REGS];
    TCGRegSet mapped_regs;
    TCGTempSet xblk_active;
    unsigned boundary_undef;
    struct {
        int64_t val;
        TCGTempVal val_type;
        TCGReg reg;
        bool mem_coherent;
    } t[];
} XblkSnap;

static XblkSnap *xblk_snap(TCGContext *s)
{
    XblkSnap *sn = tcg_malloc(sizeof(*sn) + s->nb_temps * sizeof(sn->t[0]));

    memcpy(sn->reg_to_temp, s->reg_to_temp, sizeof(sn->reg_to_temp));
    sn->mapped_regs = s->mapped_regs;
    sn->xblk_active = s->xblk_active;
    sn->boundary_undef = s->boundary_undef;
    for (int k = 0; k < named_temps(s); k++) {
        int i = named_temp(s, k);
        TCGTemp *ts = &s->temps[i];

        sn->t[i].val = ts->val;
        sn->t[i].val_type = ts->val_type;
        sn->t[i].reg = ts->reg;
        sn->t[i].mem_coherent = ts->mem_coherent;
    }
    return sn;
}

static void xblk_restore(TCGContext *s, const XblkSnap *sn)
{
    memcpy(s->reg_to_temp, sn->reg_to_temp, sizeof(sn->reg_to_temp));
    s->mapped_regs = sn->mapped_regs;
    /* What may be away from rest on either path. */
    bitmap_or(s->xblk_active.l, s->xblk_active.l, sn->xblk_active.l,
              s->nb_temps);
    s->boundary_undef = sn->boundary_undef;
    for (int k = 0; k < named_temps(s); k++) {
        int i = named_temp(s, k);
        TCGTemp *ts = &s->temps[i];

        ts->val = sn->t[i].val;
        ts->val_type = sn->t[i].val_type;
        ts->reg = sn->t[i].reg;
        ts->mem_coherent = sn->t[i].mem_coherent;
    }
}

/*
 * A temp at rest: an EBB temp dead, a TB temp or global in memory and
 * coherent, a constant not in a register, without a description.
 * xblk_obligations and xblk_forget change nothing for one.
 */
static bool xblk_at_rest(const TCGTemp *ts)
{
    switch (ts->kind) {
    case TEMP_EBB:
        return ts->val_type == TEMP_VAL_DEAD && !ts->desc;
    case TEMP_TB:
    case TEMP_GLOBAL:
        return ts->val_type == TEMP_VAL_MEM && ts->mem_coherent && !ts->desc;
    case TEMP_CONST:
        return ts->val_type != TEMP_VAL_REG;
    default:
        return true;
    }
}

#ifdef CONFIG_DEBUG_TCG
static void xblk_check_active(TCGContext *s)
{
    for (int k = 0; k < named_temps(s); k++) {
        int i = named_temp(s, k);

        tcg_debug_assert(xblk_at_rest(&s->temps[i]) ||
                         test_bit(i, s->xblk_active.l));
    }
}
#else
static inline void xblk_check_active(TCGContext *s)
{
}
#endif

/*
 * One temp, @i its index: with @state, store what liveness says this side
 * of a branch needs in memory and release what it does not need at all;
 * without, forget it after an unconditional branch.
 */
static void xblk_settle(TCGContext *s, TCGTemp *ts, int i,
                        const uint8_t *state)
{
    if (state) {
        switch (ts->kind) {
        case TEMP_GLOBAL:
        case TEMP_TB:
            if (state[i] & TS_MEM) {
                temp_sync(s, ts, s->reserved_regs, 0, 0);
            }
            if (state[i] & TS_DEAD) {
                temp_dead(s, ts);
            }
            break;
        case TEMP_EBB:
            if (state[i] & TS_DEAD) {
                temp_dead(s, ts);
            }
            break;
        case TEMP_CONST:
            if ((state[i] & TS_DEAD) && ts->val_type == TEMP_VAL_REG) {
                temp_dead(s, ts);
            }
            break;
        default:
            break;
        }
        return;
    }
    switch (ts->kind) {
    case TEMP_GLOBAL:
    case TEMP_TB:
        if (ts->val_type != TEMP_VAL_MEM) {
            set_temp_val_nonreg(s, ts, TEMP_VAL_MEM);
        }
        ts->mem_coherent = 1;
        break;
    case TEMP_EBB:
        if (ts->val_type != TEMP_VAL_DEAD) {
            set_temp_val_nonreg(s, ts, TEMP_VAL_DEAD);
        }
        break;
    case TEMP_CONST:
        if (ts->val_type == TEMP_VAL_REG) {
            set_temp_val_nonreg(s, ts, TEMP_VAL_CONST);
        }
        break;
    default:
        break;
    }
}

/*
 * Settle the named temps away from rest, in index order as named_temp()
 * lists them: for one side of a branch (@state, see xblk_obligations), or
 * after an unconditional branch (NULL).  For a temp at rest neither
 * changes anything; those it leaves at rest leave xblk_active.
 */
static void xblk_walk(TCGContext *s, const uint8_t *state)
{
    xblk_check_active(s);
    for (int j = 0; j < BITS_TO_LONGS(s->nb_temps); j++) {
        unsigned long w;

        s->xblk_active.l[j] &= s->xblk_named.l[j];
        for (w = s->xblk_active.l[j]; w; w &= w - 1) {
            int i = j * BITS_PER_LONG + ctzl(w);
            TCGTemp *ts = &s->temps[i];

            xblk_settle(s, ts, i, state);
            if (xblk_at_rest(ts)) {
                clear_bit(i, s->xblk_active.l);
            }
        }
    }
}

/*
 * At the start of one side of a branch: store what liveness says this side
 * needs in memory, release what it does not need at all.
 */
static void xblk_obligations(TCGContext *s, const uint8_t *state)
{
    xblk_walk(s, state);
}

/* After an unconditional branch: nothing falls through. */
static void xblk_forget(TCGContext *s)
{
    xblk_walk(s, NULL);
}

/* Before an XLBL_LOOP label: load the loop's globals into registers. */
static void xblk_loop_entry(TCGContext *s, TCGLabel *l)
{
    XblkLoopReg *lr = l->loopregs;
    TCGRegSet used = s->reserved_regs;

    for (int i = 0; i < l->nb_loopregs; i++) {
        TCGTemp *ts = lr[i].ts;
        TCGReg reg = lr[i].reg;

        if (s->reg_to_temp[reg]) {
            tcg_reg_free(s, reg, used);
        }
        tcg_out_ld(s, ts->type, reg, ts->mem_base->reg, ts->mem_offset);
        set_temp_val_reg(s, ts, reg);
        /* Coherent if the loop never writes it, or stores it each pass. */
        ts->mem_coherent = !lr[i].written
                           || (l->live_in[temp_idx(ts)] & TS_MEM);
        tcg_regset_set_reg(used, reg);
    }
}

/*
 * The register to prefer for a new value of @ts: a loop global's own
 * register, so that the back edge finds it in place; else @pref.  The
 * allocator falls back to another register if that one is busy.
 */
static TCGRegSet xblk_pref(TCGContext *s, TCGTemp *ts, TCGRegSet pref)
{
    int r = s->xblk_home ? s->xblk_home[temp_idx(ts)] : -1;

    return r < 0 ? pref : (TCGRegSet)1 << r;
}

/* At the back edge: each loop global back in its register. */
static void xblk_loop_back(TCGContext *s, TCGLabel *l)
{
    XblkLoopReg *lr = l->loopregs;
    TCGRegSet targets = 0;

    for (int i = 0; i < l->nb_loopregs; i++) {
        tcg_regset_set_reg(targets, lr[i].reg);
    }
    /*
     * A global sitting in another global's register moves out of the way
     * first, so that the moves below cannot form a cycle.
     */
    for (int i = 0; i < l->nb_loopregs; i++) {
        TCGTemp *ts = lr[i].ts;

        if (ts->val_type == TEMP_VAL_REG && ts->reg != lr[i].reg
            && tcg_regset_test_reg(targets, ts->reg)) {
            TCGReg r = tcg_reg_alloc(s, tcg_target_available_regs[ts->type],
                                     s->reserved_regs | targets, 0, false);

            if (tcg_out_mov(s, ts->type, r, ts->reg)) {
                set_temp_val_reg(s, ts, r);
            } else {
                temp_sync(s, ts, s->reserved_regs, 0, -1);
            }
        }
    }
    for (int i = 0; i < l->nb_loopregs; i++) {
        TCGTemp *ts = lr[i].ts;
        TCGRegSet want = 0;

        if (ts->val_type == TEMP_VAL_REG && ts->reg == lr[i].reg) {
            continue;
        }
        if (s->reg_to_temp[lr[i].reg]) {
            tcg_reg_free(s, lr[i].reg, s->reserved_regs);
        }
        if (ts->val_type == TEMP_VAL_REG
            && tcg_out_mov(s, ts->type, lr[i].reg, ts->reg)) {
            set_temp_val_reg(s, ts, lr[i].reg);
            continue;
        }
        if (ts->val_type == TEMP_VAL_REG) {
            temp_sync(s, ts, s->reserved_regs, 0, -1);
        }
        tcg_regset_set_reg(want, lr[i].reg);
        temp_load(s, ts, want, s->reserved_regs, 0);
    }
}

/* Whether region label @l needs home @ts in its register. */
static bool xblk_region_live(TCGContext *s, TCGLabel *l, TCGTemp *ts)
{
    return !(l->live_in[temp_idx(ts)] & TS_DEAD);
}

/*
 * Before a branch into the region, or at a region label reached by
 * fall-through: each home the label needs in its own register, as
 * xblk_loop_back does for a loop's globals; a home the label needs only in
 * memory is stored.  Liveness has already put every other global in
 * memory.
 */
static void xblk_region_place(TCGContext *s, TCGLabel *l)
{
    TCGRegSet targets = 0;

    for (int i = 0; i < s->nb_region_homes; i++) {
        TCGTemp *ts = s->region_home[i];

        if (!xblk_region_live(s, l, ts)) {
            /* Dead after the label, or only needed in memory. */
            if ((l->live_in[temp_idx(ts)] & TS_MEM)
                && (ts->val_type == TEMP_VAL_REG
                    || ts->val_type == TEMP_VAL_CONST)
                && !ts->mem_coherent) {
                temp_sync(s, ts, s->reserved_regs, 0, -1);
            }
            continue;
        }
        tcg_regset_set_reg(targets, s->xblk_home[temp_idx(ts)]);
    }
    for (int i = 0; i < s->nb_region_homes; i++) {
        TCGTemp *ts = s->region_home[i];
        TCGReg home = s->xblk_home[temp_idx(ts)];

        if (xblk_region_live(s, l, ts)
            && ts->val_type == TEMP_VAL_REG && ts->reg != home
            && tcg_regset_test_reg(targets, ts->reg)) {
            TCGReg r = tcg_reg_alloc(s, tcg_target_available_regs[ts->type],
                                     s->reserved_regs | targets, 0, false);

            if (tcg_out_mov(s, ts->type, r, ts->reg)) {
                set_temp_val_reg(s, ts, r);
            } else {
                temp_sync(s, ts, s->reserved_regs, 0, -1);
            }
        }
    }
    for (int i = 0; i < s->nb_region_homes; i++) {
        TCGTemp *ts = s->region_home[i];
        TCGReg home = s->xblk_home[temp_idx(ts)];
        TCGRegSet want = 0;

        if (!xblk_region_live(s, l, ts)
            || (ts->val_type == TEMP_VAL_REG && ts->reg == home)) {
            continue;
        }
        if (s->reg_to_temp[home]) {
            tcg_reg_free(s, home, s->reserved_regs | targets);
        }
        if (ts->val_type == TEMP_VAL_REG
            && tcg_out_mov(s, ts->type, home, ts->reg)) {
            set_temp_val_reg(s, ts, home);
            continue;
        }
        if (ts->val_type == TEMP_VAL_REG) {
            temp_sync(s, ts, s->reserved_regs, 0, -1);
        }
        tcg_regset_set_reg(want, home);
        temp_load(s, ts, want, s->reserved_regs, 0);
    }
}

/* The registers of the homes region label @l needs. */
static TCGRegSet xblk_region_regs(TCGContext *s, TCGLabel *l)
{
    TCGRegSet set = 0;

    for (int i = 0; i < s->nb_region_homes; i++) {
        TCGTemp *ts = s->region_home[i];

        if (xblk_region_live(s, l, ts)) {
            tcg_regset_set_reg(set, s->xblk_home[temp_idx(ts)]);
        }
    }
    return set;
}

/*
 * After region label @l: the state every branch into the region leaves.
 * The homes the label needs in their registers, perhaps newer than memory;
 * everything else in memory, temps dead.  Then the stores the code after
 * the label needs.
 */
static void xblk_region_canon(TCGContext *s, TCGLabel *l)
{
    xblk_forget(s);
    for (int i = 0; i < s->nb_region_homes; i++) {
        TCGTemp *ts = s->region_home[i];

        if (!xblk_region_live(s, l, ts)) {
            continue;
        }
        set_temp_val_reg(s, ts, s->xblk_home[temp_idx(ts)]);
        ts->mem_coherent = 0;
    }
    xblk_obligations(s, l->live_in);
}

static void tcg_smc_fault_compare(TCGContext *s);

/*
 * At a conditional branch, we assume all temporaries are dead unless
 * explicitly live-across-conditional-branch; all globals and local
 * temps are synced to their location.
 */
static void tcg_reg_alloc_cbranch(TCGContext *s, const TCGOp *op,
                                  TCGRegSet allocated_regs)
{
    TCGLabel *l = s->xblk ? op_branch_label(op) : NULL;
    bool smc = unlikely(s->smc_fault_label) &&
               op_branch_label(op) == s->smc_fault_label;

    assert_carry_dead(s);
    assert_no_desc(s);
    if (l && l->xkind == XLBL_INHERIT && l->xbranch == op && l->ft_state) {
        l->snap = xblk_snap(s);
        if (smc) {
            tcg_smc_fault_compare(s);
        }
        return;
    }
    if (l && l->xkind == XLBL_REGION) {
        /* Homes are in place (tcg_reg_alloc_op); the rest is in memory. */
        if (smc) {
            tcg_smc_fault_compare(s);
        }
        return;
    }
    s->boundary_check = s->boundary_in;
    sync_globals(s, allocated_regs);
    s->boundary_check = false;
    if (smc) {
        tcg_smc_fault_compare(s);
    }

    for (int i = s->nb_globals; i < s->nb_temps; i++) {
        TCGTemp *ts = &s->temps[i];
        /*
         * The liveness analysis already ensures that temps are dead.
         * Keep tcg_debug_asserts for safety.
         */
        switch (ts->kind) {
        case TEMP_TB:
            tcg_debug_assert(ts->val_type != TEMP_VAL_REG || ts->mem_coherent);
            break;
        case TEMP_EBB:
        case TEMP_CONST:
            break;
        default:
            g_assert_not_reached();
        }
    }
}

/*
 * Specialized code generation for INDEX_op_mov_* with a constant.
 */
static void tcg_reg_alloc_do_movi(TCGContext *s, TCGTemp *ots,
                                  tcg_target_ulong val, TCGLifeData arg_life,
                                  TCGRegSet preferred_regs)
{
    /* ENV should not be modified.  */
    tcg_debug_assert(!temp_readonly(ots));

    /* The movi is not explicitly generated here.  */
    set_temp_val_nonreg(s, ots, TEMP_VAL_CONST);
    ots->val = val;
    ots->mem_coherent = 0;
    if (NEED_SYNC_ARG(0)) {
        temp_sync(s, ots, s->reserved_regs, preferred_regs, IS_DEAD_ARG(0));
    } else if (IS_DEAD_ARG(0)) {
        temp_dead(s, ots);
    }
}

/*
 * x-zext32: zero-extend a 32-bit value that @reg received from outside
 * the 32-bit operations, which may leave other bits above it: the low
 * half of a 64-bit register, or a helper's result (the calling
 * convention doesn't define the high half).
 */
static void tcg_zext32_normalize(TCGContext *s, TCGReg reg)
{
#ifdef TCG_TARGET_HAS_ZEXT32
    if (tcg_zext32_poison) {
        tcg_out_zext32_poison(s, reg);
    }
    if (!tcg_zext32_nofix) {
        tcg_out_ext32u(s, reg, reg);
    }
#endif
}

/*
 * Specialized code generation for INDEX_op_mov_*.
 */
static void tcg_reg_alloc_mov(TCGContext *s, const TCGOp *op)
{
    const TCGLifeData arg_life = op->life;
    TCGRegSet allocated_regs, preferred_regs;
    TCGTemp *ts, *ots;
    TCGType otype, itype;
    TCGReg oreg, ireg;

    allocated_regs = s->reserved_regs;
    ots = arg_temp(op->args[0]);
    ts = arg_temp(op->args[1]);
    preferred_regs = xblk_pref(s, ots, output_pref(op, 0));

    /* ENV should not be modified.  */
    tcg_debug_assert(temp_writable(ots));

    if (arg_life & DESC_MOV) {
        /*
         * tcg_flagdesc: only a fault reads the value before it is written
         * again; the writeback lists name the constant or pinned register.
         */
        tcg_debug_assert(!NEED_SYNC_ARG(0) && !IS_DEAD_ARG(0));
        if (!ots->pinned) {
            set_temp_val_nonreg(s, ots, TEMP_VAL_MEM);
        }
        ots->desc = 1;
        xblk_mark(s, ots);
        ots->desc_src = ts->kind == TEMP_CONST ? NULL : ts;
        ots->val = ts->kind == TEMP_CONST ? ts->val : 0;
        if (IS_DEAD_ARG(1)) {
            temp_dead(s, ts);
        }
        return;
    }

    /* Note that otype != itype for no-op truncation.  */
    otype = ots->type;
    itype = ts->type;

    if (ots->pinned) {
        /* Into the pinned global's own register. */
        if (ts->val_type == TEMP_VAL_CONST) {
            if (otype >= TCG_TYPE_V64) {
                tcg_out_dupi_vec(s, otype, MO_64, ots->reg, ts->val);
            } else {
                tcg_out_movi(s, otype, ots->reg, ts->val);
            }
        } else {
            if (ts->val_type == TEMP_VAL_MEM) {
                temp_load(s, ts, tcg_target_available_regs[itype],
                          allocated_regs, 0);
            }
            tcg_out_mov(s, otype, ots->reg, ts->reg);
        }
        if (IS_DEAD_ARG(1)) {
            temp_dead(s, ts);
        }
        return;
    }

    if (ts->val_type == TEMP_VAL_CONST) {
        /* propagate constant or generate sti */
        tcg_target_ulong val = ts->val;
        if (IS_DEAD_ARG(1)) {
            temp_dead(s, ts);
        }
        tcg_reg_alloc_do_movi(s, ots, val, arg_life, preferred_regs);
        return;
    }

    /* If the source value is in memory we're going to be forced
       to have it in a register in order to perform the copy.  Copy
       the SOURCE value into its own register first, that way we
       don't have to reload SOURCE the next time it is used. */
    if (ts->val_type == TEMP_VAL_MEM) {
        temp_load(s, ts, tcg_target_available_regs[itype],
                  allocated_regs, preferred_regs);
    }
    tcg_debug_assert(ts->val_type == TEMP_VAL_REG);
    ireg = ts->reg;

    if (IS_DEAD_ARG(0)) {
        /* mov to a non-saved dead register makes no sense (even with
           liveness analysis disabled). */
        tcg_debug_assert(NEED_SYNC_ARG(0));
        if (!ots->mem_allocated) {
            temp_allocate_frame(s, ots);
        }
        tcg_out_st(s, otype, ireg, ots->mem_base->reg, ots->mem_offset);
        if (IS_DEAD_ARG(1)) {
            temp_dead(s, ts);
        }
        temp_dead(s, ots);
        return;
    }

    if (IS_DEAD_ARG(1) && ts->kind != TEMP_FIXED) {
        /*
         * The mov can be suppressed.  Kill input first, so that it
         * is unlinked from reg_to_temp, then set the output to the
         * reg that we saved from the input.
         */
        temp_dead(s, ts);
        oreg = ireg;
        if (tcg_zext32_active && otype == TCG_TYPE_I32 &&
            itype == TCG_TYPE_I64) {
            /* extrl_i64_i32 taking over the 64-bit value's register. */
            tcg_zext32_normalize(s, oreg);
        }
    } else {
        if (ots->val_type == TEMP_VAL_REG) {
            oreg = ots->reg;
        } else {
            /* Make sure to not spill the input register during allocation. */
            oreg = tcg_reg_alloc(s, tcg_target_available_regs[otype],
                                 allocated_regs | ((TCGRegSet)1 << ireg),
                                 preferred_regs, ots->indirect_base);
        }
        if (!tcg_out_mov(s, otype, oreg, ireg)) {
            /*
             * Cross register class move not supported.
             * Store the source register into the destination slot
             * and leave the destination temp as TEMP_VAL_MEM.
             */
            assert(!temp_readonly(ots));
            if (!ts->mem_allocated) {
                temp_allocate_frame(s, ots);
            }
            tcg_out_st(s, ts->type, ireg, ots->mem_base->reg, ots->mem_offset);
            set_temp_val_nonreg(s, ts, TEMP_VAL_MEM);
            ots->mem_coherent = 1;
            return;
        }
    }
    set_temp_val_reg(s, ots, oreg);
    ots->mem_coherent = 0;

    if (NEED_SYNC_ARG(0)) {
        temp_sync(s, ots, allocated_regs, 0, 0);
    }
}

/*
 * Specialized code generation for INDEX_op_dup_vec.
 */
static void tcg_reg_alloc_dup(TCGContext *s, const TCGOp *op)
{
    const TCGLifeData arg_life = op->life;
    TCGRegSet dup_out_regs, dup_in_regs;
    const TCGArgConstraint *dup_args_ct;
    TCGTemp *its, *ots;
    TCGType itype, vtype;
    unsigned vece;
    int lowpart_ofs;
    bool ok;

    ots = arg_temp(op->args[0]);
    its = arg_temp(op->args[1]);

    /* ENV should not be modified.  */
    tcg_debug_assert(temp_writable(ots));

    itype = its->type;
    vece = TCGOP_VECE(op);
    vtype = TCGOP_TYPE(op);

    if (its->val_type == TEMP_VAL_CONST) {
        /* Propagate constant via movi -> dupi.  */
        tcg_target_ulong val = dup_const(vece, its->val);
        if (IS_DEAD_ARG(1)) {
            temp_dead(s, its);
        }
        if (ots->pinned) {
            /* Into the pinned global's own register. */
            tcg_out_dupi_vec(s, vtype, MO_64, ots->reg, val);
            return;
        }
        tcg_reg_alloc_do_movi(s, ots, val, arg_life,
                              xblk_pref(s, ots, output_pref(op, 0)));
        return;
    }

    dup_args_ct = opcode_args_ct(op);
    dup_out_regs = dup_args_ct[0].regs;
    dup_in_regs = dup_args_ct[1].regs;

    /* Allocate the output register now.  */
    if (ots->val_type != TEMP_VAL_REG) {
        TCGRegSet allocated_regs = s->reserved_regs;
        TCGReg oreg;

        if (!IS_DEAD_ARG(1) && its->val_type == TEMP_VAL_REG) {
            /* Make sure to not spill the input register. */
            tcg_regset_set_reg(allocated_regs, its->reg);
        }
        oreg = tcg_reg_alloc(s, dup_out_regs, allocated_regs,
                             output_pref(op, 0), ots->indirect_base);
        set_temp_val_reg(s, ots, oreg);
    }

    switch (its->val_type) {
    case TEMP_VAL_REG:
        /*
         * The dup constriaints must be broad, covering all possible VECE.
         * However, tcg_op_dup_vec() gets to see the VECE and we allow it
         * to fail, indicating that extra moves are required for that case.
         */
        if (tcg_regset_test_reg(dup_in_regs, its->reg)) {
            if (tcg_out_dup_vec(s, vtype, vece, ots->reg, its->reg)) {
                goto done;
            }
            /* Try again from memory or a vector input register.  */
        }
        if (!its->mem_coherent) {
            /*
             * The input register is not synced, and so an extra store
             * would be required to use memory.  Attempt an integer-vector
             * register move first.  We do not have a TCGRegSet for this.
             */
            if (tcg_out_mov(s, itype, ots->reg, its->reg)) {
                break;
            }
            /* Sync the temp back to its slot and load from there.  */
            temp_sync(s, its, s->reserved_regs, 0, 0);
        }
        /* fall through */

    case TEMP_VAL_MEM:
        lowpart_ofs = 0;
        if (HOST_BIG_ENDIAN) {
            lowpart_ofs = tcg_type_size(itype) - (1 << vece);
        }
        if (tcg_out_dupm_vec(s, vtype, vece, ots->reg, its->mem_base->reg,
                             its->mem_offset + lowpart_ofs)) {
            goto done;
        }
        /* Load the input into the destination vector register. */
        tcg_out_ld(s, itype, ots->reg, its->mem_base->reg, its->mem_offset);
        break;

    default:
        g_assert_not_reached();
    }

    /* We now have a vector input register, so dup must succeed. */
    ok = tcg_out_dup_vec(s, vtype, vece, ots->reg, ots->reg);
    tcg_debug_assert(ok);

 done:
    ots->mem_coherent = 0;
    if (IS_DEAD_ARG(1)) {
        temp_dead(s, its);
    }
    if (NEED_SYNC_ARG(0)) {
        temp_sync(s, ots, s->reserved_regs, 0, 0);
    }
    if (IS_DEAD_ARG(0)) {
        temp_dead(s, ots);
    }
}

/*
 * extract_vec of a 64-bit element of a vector that is only in memory (a
 * global this block has not loaded): load the element itself, instead of
 * the whole vector and then the element.  Returns false to allocate the
 * op as usual.
 */
static bool tcg_reg_alloc_extract_mem(TCGContext *s, const TCGOp *op)
{
    const TCGLifeData arg_life = op->life;
    TCGTemp *ots = arg_temp(op->args[0]);
    TCGTemp *its = arg_temp(op->args[1]);

    if (HOST_BIG_ENDIAN || TCGOP_VECE(op) != MO_64
        || its->val_type != TEMP_VAL_MEM) {
        return false;
    }
    if (ots->val_type != TEMP_VAL_REG) {
        set_temp_val_reg(s, ots,
                         tcg_reg_alloc(s, tcg_target_available_regs[ots->type],
                                       s->reserved_regs, output_pref(op, 0),
                                       ots->indirect_base));
    }
    tcg_out_ld(s, TCG_TYPE_I64, ots->reg, its->mem_base->reg,
               its->mem_offset + op->args[2] * 8);
    ots->mem_coherent = 0;
    if (IS_DEAD_ARG(1)) {
        temp_dead(s, its);
    }
    if (NEED_SYNC_ARG(0)) {
        temp_sync(s, ots, s->reserved_regs, 0, 0);
    }
    if (IS_DEAD_ARG(0)) {
        temp_dead(s, ots);
    }
    return true;
}

/*
 * Whether input @ts, tied to an output by @arg_ct, can be operated on in
 * place although it is a pinned global (readonly to the allocator, its
 * register reserved): a vector op whose only output is that same global,
 * unpaired, that needn't be in a new register and whose constraints
 * accept the global's register.  Vector ops don't fault, so the global
 * can't be seen half-written; an op writing a pinned register directly is
 * what the outputs do already (tcg_reg_alloc_op).  Saves copying the
 * global to a scratch register and the result back.
 */
static bool tied_pinned_in_place(const TCGOp *op,
                                 const TCGArgConstraint *args_ct,
                                 const TCGArgConstraint *arg_ct,
                                 const TCGTemp *ts)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];
    const TCGArgConstraint *o = &args_ct[arg_ct->alias_index];

    return ts->pinned && ts->base_type >= TCG_TYPE_V64 && !ts->desc &&
           ts->val_type == TEMP_VAL_REG &&
           (def->flags & TCG_OPF_VECTOR) && def->nb_oargs == 1 &&
           arg_temp(op->args[arg_ct->alias_index]) == ts &&
           !o->newreg && o->pair == 0 &&
           tcg_regset_test_reg(arg_ct->regs, ts->reg) &&
           tcg_regset_test_reg(o->regs, ts->reg);
}

static void tcg_reg_alloc_op(TCGContext *s, const TCGOp *op)
{
    const TCGLifeData arg_life = op->life;
    const TCGOpDef * const def = &tcg_op_defs[op->opc];
    TCGRegSet i_allocated_regs;
    TCGRegSet o_allocated_regs;
    int i, k, nb_iargs, nb_oargs;
    TCGReg reg;
    TCGArg arg;
    const TCGArgConstraint *args_ct;
    const TCGArgConstraint *arg_ct;
    TCGTemp *ts;
    TCGLazyDead *lazy = NULL;
    size_t lazy_start = 0;
    TCGArg new_args[TCG_MAX_OP_ARGS];
    int const_args[TCG_MAX_OP_ARGS];
    TCGCond op_cond;

    if (def->flags & TCG_OPF_CARRY_IN) {
        tcg_debug_assert(s->carry_live);
    }

    nb_oargs = def->nb_oargs;
    nb_iargs = def->nb_iargs;

    /* copy constants */
    memcpy(new_args + nb_oargs + nb_iargs,
           op->args + nb_oargs + nb_iargs,
           sizeof(TCGArg) * def->nb_cargs);

    i_allocated_regs = s->reserved_regs;
    o_allocated_regs = s->reserved_regs;

    /*
     * A conditional branch into the region: homes in place first, and the
     * branch's inputs kept out of their registers.
     */
    if (s->xblk_region && (def->flags & TCG_OPF_COND_BRANCH)) {
        TCGLabel *l = op_branch_label(op);

        if (l && l->xkind == XLBL_REGION) {
            xblk_region_place(s, l);
            i_allocated_regs |= xblk_region_regs(s, l);
        }
    }
    if (def->flags & TCG_OPF_COND_BRANCH) {
        TCGLabel *l = op_branch_label(op);

        if (l && cond_branch_places_boundary(s, l)) {
            tcg_reg_alloc_boundary_place(s);
            i_allocated_regs |= boundary_regs(s);
        }
    }

    switch (op->opc) {
    case INDEX_op_brcond:
        op_cond = op->args[2];
        break;
    case INDEX_op_setcond:
    case INDEX_op_negsetcond:
    case INDEX_op_cmp_vec:
        op_cond = op->args[3];
        break;
    case INDEX_op_movcond:
    case INDEX_op_cmpsel_vec:
        op_cond = op->args[5];
        break;
    default:
        /* No condition within opcode. */
        op_cond = TCG_COND_ALWAYS;
        break;
    }

    args_ct = opcode_args_ct(op);

    /* satisfy input constraints */
    for (k = 0; k < nb_iargs; k++) {
        TCGRegSet i_preferred_regs, i_required_regs;
        bool allocate_new_reg, copyto_new_reg;
        TCGTemp *ts2;
        int i1, i2;

        i = args_ct[nb_oargs + k].sort_index;
        arg = op->args[i];
        arg_ct = &args_ct[i];
        ts = arg_temp(arg);

        if (ts->val_type == TEMP_VAL_CONST) {
#ifdef TCG_REG_ZERO
            if (ts->val == 0 && (arg_ct->ct & TCG_CT_REG_ZERO)) {
                /* Hardware zero register: indicate register via non-const. */
                const_args[i] = 0;
                new_args[i] = TCG_REG_ZERO;
                continue;
            }
#endif

            if (tcg_target_const_match(ts->val, arg_ct->ct, ts->type,
                                       op_cond, TCGOP_VECE(op))) {
                /* constant is OK for instruction */
                const_args[i] = 1;
                new_args[i] = ts->val;
                continue;
            }
        }

        reg = ts->reg;
        i_preferred_regs = 0;
        i_required_regs = arg_ct->regs;
        allocate_new_reg = false;
        copyto_new_reg = false;

        switch (arg_ct->pair) {
        case 0: /* not paired */
            if (arg_ct->ialias) {
                i_preferred_regs = output_pref(op, arg_ct->alias_index);

                /*
                 * If the input is readonly, then it cannot also be an
                 * output and aliased to itself, except a pinned global
                 * written by the op in place.  If the input is not
                 * dead after the instruction, we must allocate a new
                 * register and move it.
                 */
                if (tied_pinned_in_place(op, args_ct, arg_ct, ts)) {
                    /* In the global's register: temp_load keeps it. */
                } else if (temp_readonly(ts) || !IS_DEAD_ARG(i)
                    || args_ct[arg_ct->alias_index].newreg) {
                    allocate_new_reg = true;
                } else if (ts->val_type == TEMP_VAL_REG) {
                    /*
                     * Check if the current register has already been
                     * allocated for another input.
                     */
                    allocate_new_reg =
                        tcg_regset_test_reg(i_allocated_regs, reg);
                }
            }
            if (!allocate_new_reg) {
                temp_load(s, ts, i_required_regs, i_allocated_regs,
                          i_preferred_regs);
                reg = ts->reg;
                allocate_new_reg = !tcg_regset_test_reg(i_required_regs, reg);
            }
            if (allocate_new_reg) {
                /*
                 * Allocate a new register matching the constraint
                 * and move the temporary register into it.
                 */
                temp_load(s, ts, tcg_target_available_regs[ts->type],
                          i_allocated_regs, 0);
                reg = tcg_reg_alloc(s, i_required_regs, i_allocated_regs,
                                    i_preferred_regs, ts->indirect_base);
                copyto_new_reg = true;
            }
            break;

        case 1:
            /* First of an input pair; if i1 == i2, the second is an output. */
            i1 = i;
            i2 = arg_ct->pair_index;
            ts2 = i1 != i2 ? arg_temp(op->args[i2]) : NULL;

            /*
             * It is easier to default to allocating a new pair
             * and to identify a few cases where it's not required.
             */
            if (arg_ct->ialias) {
                i_preferred_regs = output_pref(op, arg_ct->alias_index);
                if (IS_DEAD_ARG(i1) &&
                    IS_DEAD_ARG(i2) &&
                    !temp_readonly(ts) &&
                    ts->val_type == TEMP_VAL_REG &&
                    ts->reg < TCG_TARGET_NB_REGS - 1 &&
                    tcg_regset_test_reg(i_required_regs, reg) &&
                    !tcg_regset_test_reg(i_allocated_regs, reg) &&
                    !tcg_regset_test_reg(i_allocated_regs, reg + 1) &&
                    (ts2
                     ? ts2->val_type == TEMP_VAL_REG &&
                       ts2->reg == reg + 1 &&
                       !temp_readonly(ts2)
                     : s->reg_to_temp[reg + 1] == NULL)) {
                    break;
                }
            } else {
                /* Without aliasing, the pair must also be an input. */
                tcg_debug_assert(ts2);
                if (ts->val_type == TEMP_VAL_REG &&
                    ts2->val_type == TEMP_VAL_REG &&
                    ts2->reg == reg + 1 &&
                    tcg_regset_test_reg(i_required_regs, reg)) {
                    break;
                }
            }
            reg = tcg_reg_alloc_pair(s, i_required_regs, i_allocated_regs,
                                     0, ts->indirect_base);
            goto do_pair;

        case 2: /* pair second */
            reg = new_args[arg_ct->pair_index] + 1;
            goto do_pair;

        case 3: /* ialias with second output, no first input */
            tcg_debug_assert(arg_ct->ialias);
            i_preferred_regs = output_pref(op, arg_ct->alias_index);

            if (IS_DEAD_ARG(i) &&
                !temp_readonly(ts) &&
                ts->val_type == TEMP_VAL_REG &&
                reg > 0 &&
                s->reg_to_temp[reg - 1] == NULL &&
                tcg_regset_test_reg(i_required_regs, reg) &&
                !tcg_regset_test_reg(i_allocated_regs, reg) &&
                !tcg_regset_test_reg(i_allocated_regs, reg - 1)) {
                tcg_regset_set_reg(i_allocated_regs, reg - 1);
                break;
            }
            reg = tcg_reg_alloc_pair(s, i_required_regs >> 1,
                                     i_allocated_regs, 0,
                                     ts->indirect_base);
            tcg_regset_set_reg(i_allocated_regs, reg);
            reg += 1;
            goto do_pair;

        do_pair:
            /*
             * If an aliased input is not dead after the instruction,
             * we must allocate a new register and move it.
             */
            if (arg_ct->ialias && (!IS_DEAD_ARG(i) || temp_readonly(ts))) {
                TCGRegSet t_allocated_regs = i_allocated_regs;

                /*
                 * Because of the alias, and the continued life, make sure
                 * that the temp is somewhere *other* than the reg pair,
                 * and we get a copy in reg.
                 */
                tcg_regset_set_reg(t_allocated_regs, reg);
                tcg_regset_set_reg(t_allocated_regs, reg + 1);
                if (ts->val_type == TEMP_VAL_REG && ts->reg == reg) {
                    /* If ts was already in reg, copy it somewhere else. */
                    TCGReg nr;
                    bool ok;

                    tcg_debug_assert(ts->kind != TEMP_FIXED);
                    nr = tcg_reg_alloc(s, tcg_target_available_regs[ts->type],
                                       t_allocated_regs, 0, ts->indirect_base);
                    ok = tcg_out_mov(s, ts->type, nr, reg);
                    tcg_debug_assert(ok);

                    set_temp_val_reg(s, ts, nr);
                } else {
                    temp_load(s, ts, tcg_target_available_regs[ts->type],
                              t_allocated_regs, 0);
                    copyto_new_reg = true;
                }
            } else {
                /* Preferably allocate to reg, otherwise copy. */
                i_required_regs = (TCGRegSet)1 << reg;
                temp_load(s, ts, i_required_regs, i_allocated_regs,
                          i_preferred_regs);
                copyto_new_reg = ts->reg != reg;
            }
            break;

        default:
            g_assert_not_reached();
        }

        if (copyto_new_reg) {
            if (!tcg_out_mov(s, ts->type, reg, ts->reg)) {
                /*
                 * Cross register class move not supported.  Sync the
                 * temp back to its slot and load from there.
                 */
                temp_sync(s, ts, i_allocated_regs, 0, 0);
                tcg_out_ld(s, ts->type, reg,
                           ts->mem_base->reg, ts->mem_offset);
            }
        }
        new_args[i] = reg;
        const_args[i] = 0;
        tcg_regset_set_reg(i_allocated_regs, reg);
    }

    /* mark dead temporaries and free the associated registers */
    for (i = nb_oargs; i < nb_oargs + nb_iargs; i++) {
        if (IS_DEAD_ARG(i)) {
            temp_dead(s, arg_temp(op->args[i]));
        }
    }

    if (def->flags & TCG_OPF_COND_BRANCH) {
        tcg_reg_alloc_cbranch(s, op, i_allocated_regs);
    } else if (def->flags & TCG_OPF_BB_END) {
        tcg_reg_alloc_bb_end(s, i_allocated_regs);
    } else {
        if (def->flags & TCG_OPF_CALL_CLOBBER) {
            TCGRegSet clobber = op_clobber_regs(op->opc);

            assert_carry_dead(s);
            for (; clobber; clobber &= clobber - 1) {
                tcg_reg_free(s, ctz64(clobber), i_allocated_regs);
            }
        }
        s->ldst_nb_wb = 0;
        if (op_lazysync(op->opc)) {
            lazy = &s->lazy_dead[--s->nb_lazy_dead];
            tcg_debug_assert(lazy->op == op);
            ldst_record_writeback(s, i_allocated_regs);
        } else if (s->boundary_in && op->opc == INDEX_op_push_ret) {
            /* Liveness leaves the boundary globals in place, unsynced. */
        } else if (def->flags & TCG_OPF_SIDE_EFFECTS) {
            /* sync globals if the op has side effects and might trigger
               an exception. */
            sync_globals(s, i_allocated_regs);
        }
        if (def->flags & TCG_OPF_CALL_CLOBBER) {
            ldst_note_save_regs(s, op_clobber_regs(op->opc));
        }

        /* satisfy the output constraints */
        for (k = 0; k < nb_oargs; k++) {
            i = args_ct[k].sort_index;
            arg = op->args[i];
            arg_ct = &args_ct[i];
            ts = arg_temp(arg);

            /* ENV should not be modified.  */
            tcg_debug_assert(temp_writable(ts));

            if (ts->pinned && arg_ct->pair == 0 && !arg_ct->newreg &&
                !(arg_ct->oalias && !const_args[arg_ct->alias_index]) &&
                tcg_regset_test_reg(arg_ct->regs, ts->reg)) {
                /* Straight into the pinned global's register. */
                tcg_regset_set_reg(o_allocated_regs, ts->reg);
                new_args[i] = ts->reg;
                continue;
            }

            switch (arg_ct->pair) {
            case 0: /* not paired */
                if (arg_ct->oalias && !const_args[arg_ct->alias_index]) {
                    reg = new_args[arg_ct->alias_index];
                } else if (arg_ct->newreg) {
                    reg = tcg_reg_alloc(s, arg_ct->regs,
                                        i_allocated_regs | o_allocated_regs,
                                        xblk_pref(s, ts, output_pref(op, k)),
                                        ts->indirect_base);
                } else {
                    reg = tcg_reg_alloc(s, arg_ct->regs, o_allocated_regs,
                                        xblk_pref(s, ts, output_pref(op, k)),
                                        ts->indirect_base);
                }
                break;

            case 1: /* first of pair */
                if (arg_ct->oalias) {
                    reg = new_args[arg_ct->alias_index];
                } else if (arg_ct->newreg) {
                    reg = tcg_reg_alloc_pair(s, arg_ct->regs,
                                             i_allocated_regs | o_allocated_regs,
                                             output_pref(op, k),
                                             ts->indirect_base);
                } else {
                    reg = tcg_reg_alloc_pair(s, arg_ct->regs, o_allocated_regs,
                                             output_pref(op, k),
                                             ts->indirect_base);
                }
                break;

            case 2: /* second of pair */
                if (arg_ct->oalias) {
                    reg = new_args[arg_ct->alias_index];
                } else {
                    reg = new_args[arg_ct->pair_index] + 1;
                }
                break;

            case 3: /* first of pair, aliasing with a second input */
                tcg_debug_assert(!arg_ct->newreg);
                reg = new_args[arg_ct->pair_index] - 1;
                break;

            default:
                g_assert_not_reached();
            }
            tcg_regset_set_reg(o_allocated_regs, reg);
            if (!ts->pinned) {
                /* A pinned global gets its value after the op. */
                set_temp_val_reg(s, ts, reg);
                ts->mem_coherent = 0;
            }
            new_args[i] = reg;
        }
    }

    if (lazy) {
        /*
         * A global whose register now holds an output was stored when
         * the register was taken: drop it.
         */
        unsigned n = 0;

        for (unsigned w = 0; w < s->ldst_nb_wb; w++) {
            bool out = false;

            for (k = 0; k < nb_oargs; k++) {
                out |= s->ldst_wb[w].reg == new_args[k];
            }
            if (out && !s->ldst_wb[w].is_const &&
                tcg_regset_test_reg(s->reserved_regs, s->ldst_wb[w].reg)) {
                /*
                 * tcg_flagdesc: a pinned global the access writes was
                 * folded into it after liveness: the values it describes
                 * go to their locations now.
                 */
                desc_materialize_from(s, s->ldst_wb[w].reg);
            }
            if (!out) {
                s->ldst_wb[n++] = s->ldst_wb[w];
            }
        }
        s->ldst_nb_wb = n;
        lazy_start = tcg_current_code_size(s);
    }

    /* emit instruction */
    TCGType type = TCGOP_TYPE(op);
    switch (op->opc) {
    case INDEX_op_addc1o:
        tcg_out_set_carry(s);
        /* fall through */
    case INDEX_op_add:
    case INDEX_op_addcio:
    case INDEX_op_addco:
    case INDEX_op_addr_dep:
    case INDEX_op_and:
    case INDEX_op_andc:
    case INDEX_op_clz:
    case INDEX_op_ctz:
    case INDEX_op_divs:
    case INDEX_op_divu:
    case INDEX_op_eqv:
    case INDEX_op_mul:
    case INDEX_op_mulsh:
    case INDEX_op_muluh:
    case INDEX_op_nand:
    case INDEX_op_nor:
    case INDEX_op_or:
    case INDEX_op_orc:
    case INDEX_op_rems:
    case INDEX_op_remu:
    case INDEX_op_rotl:
    case INDEX_op_rotr:
    case INDEX_op_sar:
    case INDEX_op_shl:
    case INDEX_op_shr:
    case INDEX_op_smax:
    case INDEX_op_smin:
    case INDEX_op_umax:
    case INDEX_op_umin:
    case INDEX_op_xor:
        {
            const TCGOutOpBinary *out =
                container_of(all_outop[op->opc], TCGOutOpBinary, base);

            /* Constants should never appear in the first source operand. */
            tcg_debug_assert(!const_args[1]);
            if (const_args[2]) {
                out->out_rri(s, type, new_args[0], new_args[1], new_args[2]);
            } else {
                out->out_rrr(s, type, new_args[0], new_args[1], new_args[2]);
            }
        }
        break;

    case INDEX_op_sub:
        {
            const TCGOutOpSubtract *out = &outop_sub;

            /*
             * Constants should never appear in the second source operand.
             * These are folded to add with negative constant.
             */
            tcg_debug_assert(!const_args[2]);
            if (const_args[1]) {
                out->out_rir(s, type, new_args[0], new_args[1], new_args[2]);
            } else {
                out->out_rrr(s, type, new_args[0], new_args[1], new_args[2]);
            }
        }
        break;

    case INDEX_op_subb1o:
        tcg_out_set_borrow(s);
        /* fall through */
    case INDEX_op_addci:
    case INDEX_op_subbi:
    case INDEX_op_subbio:
    case INDEX_op_subbo:
        {
            const TCGOutOpAddSubCarry *out =
                container_of(all_outop[op->opc], TCGOutOpAddSubCarry, base);

            if (const_args[2]) {
                if (const_args[1]) {
                    out->out_rii(s, type, new_args[0],
                                 new_args[1], new_args[2]);
                } else {
                    out->out_rri(s, type, new_args[0],
                                 new_args[1], new_args[2]);
                }
            } else if (const_args[1]) {
                out->out_rir(s, type, new_args[0], new_args[1], new_args[2]);
            } else {
                out->out_rrr(s, type, new_args[0], new_args[1], new_args[2]);
            }
        }
        break;

    case INDEX_op_host_counter:
        {
            const TCGOutOpHostCounter *out =
                container_of(all_outop[op->opc], TCGOutOpHostCounter, base);

            out->out_r(s, new_args[0], new_args[1]);
        }
        break;

    case INDEX_op_bswap64:
    case INDEX_op_ext_i32_i64:
    case INDEX_op_extu_i32_i64:
    case INDEX_op_extrl_i64_i32:
    case INDEX_op_extrh_i64_i32:
    case INDEX_op_ctpop:
    case INDEX_op_neg:
    case INDEX_op_not:
    case INDEX_op_revbit8:
    case INDEX_op_revbit64:
        {
            const TCGOutOpUnary *out =
                container_of(all_outop[op->opc], TCGOutOpUnary, base);

            /* Constants should have been folded. */
            tcg_debug_assert(!const_args[1]);
            out->out_rr(s, type, new_args[0], new_args[1]);
        }
        break;

    case INDEX_op_bswap16:
    case INDEX_op_bswap32:
    case INDEX_op_revbit32:
        {
            const TCGOutOpBswap *out =
                container_of(all_outop[op->opc], TCGOutOpBswap, base);

            tcg_debug_assert(!const_args[1]);
            out->out_rr(s, type, new_args[0], new_args[1], new_args[2]);
        }
        break;

    case INDEX_op_deposit:
        {
            const TCGOutOpDeposit *out = &outop_deposit;

            if (const_args[2]) {
                tcg_debug_assert(!const_args[1]);
                out->out_rri(s, type, new_args[0], new_args[1],
                             new_args[2], new_args[3], new_args[4]);
            } else if (const_args[1]) {
                tcg_debug_assert(new_args[1] == 0);
                tcg_debug_assert(!const_args[2]);
                out->out_rzr(s, type, new_args[0], new_args[2],
                             new_args[3], new_args[4]);
            } else {
                out->out_rrr(s, type, new_args[0], new_args[1],
                             new_args[2], new_args[3], new_args[4]);
            }
        }
        break;

    case INDEX_op_divs2:
    case INDEX_op_divu2:
        {
            const TCGOutOpDivRem *out =
                container_of(all_outop[op->opc], TCGOutOpDivRem, base);

            /* Only used by x86 and s390x, which use matching constraints. */
            tcg_debug_assert(new_args[0] == new_args[2]);
            tcg_debug_assert(new_args[1] == new_args[3]);
            tcg_debug_assert(!const_args[4]);
            out->out_rr01r(s, type, new_args[0], new_args[1], new_args[4]);
        }
        break;

    case INDEX_op_nzcv_add:
    case INDEX_op_nzcv_sub:
    case INDEX_op_nzcv_and:
        {
            const TCGOutOpNzcvBinary *out =
                container_of(all_outop[op->opc], TCGOutOpNzcvBinary, base);

            tcg_debug_assert(!const_args[1]);
            if (const_args[2]) {
                out->out_rri(s, type, new_args[0], new_args[1],
                             new_args[2], new_args[3]);
            } else {
                out->out_rrr(s, type, new_args[0], new_args[1],
                             new_args[2], new_args[3]);
            }
        }
        break;

    case INDEX_op_nzcv_brcond:
        tcg_out_nzcv_brcond(s, new_args[0], arg_label(new_args[1]));
        break;

    case INDEX_op_nzcv_setcond:
        outop_nzcv_setcond.out(s, type, new_args[0], new_args[1],
                               new_args[2]);
        break;

    case INDEX_op_nzcv_movcond:
        outop_nzcv_movcond.out(s, type, new_args[0], new_args[3],
                               const_args[1] ? TCG_REG_ZERO : new_args[1],
                               const_args[2] ? TCG_REG_ZERO : new_args[2]);
        break;

    case INDEX_op_crc32c:
        {
            const TCGOutOpCrc32c *out = &outop_crc32c;

            tcg_debug_assert(!const_args[1] && !const_args[2]);
            out->out_rrr(s, type, new_args[0], new_args[1],
                         new_args[2], new_args[3]);
        }
        break;

    case INDEX_op_extract:
    case INDEX_op_sextract:
        {
            const TCGOutOpExtract *out =
                container_of(all_outop[op->opc], TCGOutOpExtract, base);

            tcg_debug_assert(!const_args[1]);
            out->out_rr(s, type, new_args[0], new_args[1],
                        new_args[2], new_args[3]);
        }
        break;

    case INDEX_op_extract2:
        {
            const TCGOutOpExtract2 *out = &outop_extract2;

            tcg_debug_assert(!const_args[1]);
            tcg_debug_assert(!const_args[2]);
            out->out_rrr(s, type, new_args[0], new_args[1],
                         new_args[2], new_args[3]);
        }
        break;

    case INDEX_op_ld8u:
    case INDEX_op_ld8s:
    case INDEX_op_ld16u:
    case INDEX_op_ld16s:
    case INDEX_op_ld32u:
    case INDEX_op_ld32s:
    case INDEX_op_ld:
        {
            const TCGOutOpLoad *out =
                container_of(all_outop[op->opc], TCGOutOpLoad, base);

            tcg_debug_assert(!const_args[1]);
            out->out(s, type, new_args[0], new_args[1], new_args[2]);
        }
        break;

    case INDEX_op_muls2:
    case INDEX_op_mulu2:
        {
            const TCGOutOpMul2 *out =
                container_of(all_outop[op->opc], TCGOutOpMul2, base);

            tcg_debug_assert(!const_args[2]);
            tcg_debug_assert(!const_args[3]);
            out->out_rrrr(s, type, new_args[0], new_args[1],
                          new_args[2], new_args[3]);
        }
        break;

    case INDEX_op_st32:
        /* Use tcg_op_st w/ I32. */
        type = TCG_TYPE_I32;
        /* fall through */
    case INDEX_op_st:
    case INDEX_op_st8:
    case INDEX_op_st16:
        {
            const TCGOutOpStore *out =
                container_of(all_outop[op->opc], TCGOutOpStore, base);

            if (const_args[0]) {
                out->out_i(s, type, new_args[0], new_args[1], new_args[2]);
            } else {
                out->out_r(s, type, new_args[0], new_args[1], new_args[2]);
            }
        }
        break;

    case INDEX_op_qemu_ld:
    case INDEX_op_qemu_st:
        {
            const TCGOutOpQemuLdSt *out =
                container_of(all_outop[op->opc], TCGOutOpQemuLdSt, base);

            out->out(s, type, new_args[0], new_args[1], new_args[2]);
        }
        break;

    case INDEX_op_qemu_ld_x:
    case INDEX_op_qemu_st_x:
        {
            const TCGOutOpQemuLdStX *out =
                container_of(all_outop[op->opc], TCGOutOpQemuLdStX, base);
            TCGTemp *its = arg_temp(op->args[2]);
            /* A constant 0 index may be in a register an earlier op set. */
            bool index_zero = const_args[2] ||
                              (its->kind == TEMP_CONST && its->val == 0);

            out->out(s, type, new_args[0], new_args[1], new_args[2],
                     index_zero, new_args[3]);
        }
        break;

    case INDEX_op_qemu_atomic:
        {
            const TCGOutOpQemuAtomic *out = &outop_qemu_atomic;

            out->out(s, type, new_args[0], new_args[1], new_args[2],
                     new_args[3], new_args[4], new_args[5]);
        }
        break;

    case INDEX_op_qemu_ld2:
    case INDEX_op_qemu_st2:
        {
            const TCGOutOpQemuLdSt2 *out =
                container_of(all_outop[op->opc], TCGOutOpQemuLdSt2, base);

            out->out(s, type, new_args[0], new_args[1],
                     new_args[2], new_args[3]);
        }
        break;

    case INDEX_op_brcond:
        {
            const TCGOutOpBrcond *out = &outop_brcond;
            TCGCond cond = new_args[2];
            TCGLabel *label = arg_label(new_args[3]);

            tcg_debug_assert(!const_args[0]);
            if (const_args[1]) {
                out->out_ri(s, type, cond, new_args[0], new_args[1], label);
            } else {
                out->out_rr(s, type, cond, new_args[0], new_args[1], label);
            }
        }
        break;

    case INDEX_op_movcond:
        {
            const TCGOutOpMovcond *out = &outop_movcond;
            TCGCond cond = new_args[5];

            tcg_debug_assert(!const_args[1]);
            out->out(s, type, cond, new_args[0],
                     new_args[1], new_args[2], const_args[2],
                     new_args[3], const_args[3],
                     new_args[4], const_args[4]);
        }
        break;

    case INDEX_op_setcond:
    case INDEX_op_negsetcond:
        {
            const TCGOutOpSetcond *out =
                container_of(all_outop[op->opc], TCGOutOpSetcond, base);
            TCGCond cond = new_args[3];

            tcg_debug_assert(!const_args[1]);
            if (const_args[2]) {
                out->out_rri(s, type, cond,
                             new_args[0], new_args[1], new_args[2]);
            } else {
                out->out_rrr(s, type, cond,
                             new_args[0], new_args[1], new_args[2]);
            }
        }
        break;

    case INDEX_op_lea:
        {
            const TCGOutOpLea *out = &outop_lea;
            int sh = new_args[3];
            tcg_target_long imm = new_args[4];

            tcg_debug_assert(!const_args[1]);
            tcg_debug_assert(!const_args[2]);
            tcg_debug_assert(TCG_TARGET_lea_sh_valid(type, sh));
            tcg_debug_assert(TCG_TARGET_lea_imm_valid(type, imm));

            out->out(s, type, new_args[0], new_args[1], new_args[2], sh, imm);
        }
        break;

    case INDEX_op_goto_ptr:
        tcg_debug_assert(!const_args[0]);
        tcg_out_goto_ptr(s, new_args[0]);
        break;

#ifdef TCG_TARGET_HAS_RETSTACK
    case INDEX_op_push_ret:
        tcg_out_push_ret(s, new_args[0], arg_label(new_args[1]),
                         new_args[2]);
        break;
    case INDEX_op_call_ptr:
        tcg_out_call_ptr(s, new_args[0]);
        break;
    case INDEX_op_ret_tb:
        tcg_out_ret_tb(s, new_args[0], new_args[1]);
        break;
#endif

    default:
        tcg_debug_assert(def->flags & TCG_OPF_VECTOR);
        tcg_out_vec_op(s, op->opc, type - TCG_TYPE_V64,
                       TCGOP_VECE(op), new_args, const_args);
        break;
    }

    if (def->flags & TCG_OPF_CARRY_IN) {
        s->carry_live = false;
    }
    if (def->flags & TCG_OPF_CARRY_OUT) {
        s->carry_live = true;
    }

    if (lazy && !tcg_use_softmmu && s->ldst_nb_wb) {
        s->lazy_map[s->nb_lazy_map++] = (TCGLazyMap){
            .start = lazy_start,
            .end = tcg_current_code_size(s),
            .wb = s->ldst_wb,
            .nb_wb = s->ldst_nb_wb,
        };
    }

    /* move the outputs in the correct register if needed */
    for(i = 0; i < nb_oargs; i++) {
        ts = arg_temp(op->args[i]);

        /* ENV should not be modified.  */
        tcg_debug_assert(temp_writable(ts));

        if (ts->pinned) {
            if (new_args[i] != ts->reg) {
                tcg_out_mov(s, ts->type, ts->reg, new_args[i]);
            }
            continue;
        }
        if (NEED_SYNC_ARG(i)) {
            temp_sync(s, ts, o_allocated_regs, 0, IS_DEAD_ARG(i));
        } else if (IS_DEAD_ARG(i)) {
            temp_dead(s, ts);
        }
    }

    /* Cross-block allocation: what a branch's fall-through needs in memory. */
    if (s->xblk && (def->flags & TCG_OPF_COND_BRANCH)) {
        TCGLabel *l = op_branch_label(op);

        if (l && l->snap && l->xbranch == op && l->ft_state) {
            xblk_obligations(s, l->ft_state);
        }
    }


    /* tcg_lazysync: the globals only the slow path needed. */
    if (lazy && lazy->dead) {
        for (i = find_first_bit(lazy->dead, s->nb_globals); i < s->nb_globals;
             i = find_next_bit(lazy->dead, s->nb_globals, i + 1)) {
            s->temps[i].desc = 0;
            temp_dead(s, &s->temps[i]);
        }
    }
}

#ifdef TCG_TARGET_HAS_SMC_STORE_TEST
/* As a guest access without operands: its way out needs every global. */
static void tcg_reg_alloc_smc_check(TCGContext *s, const TCGOp *op)
{
    TCGLazyDead *lazy = NULL;

    assert_carry_dead(s);
    s->ldst_nb_wb = 0;
    if (op_lazysync(op->opc)) {
        lazy = &s->lazy_dead[--s->nb_lazy_dead];
        tcg_debug_assert(lazy->op == op);
        ldst_record_writeback(s, s->reserved_regs);
    } else {
        sync_globals(s, s->reserved_regs);
    }
    tcg_out_smc_check(s);
    if (lazy && lazy->dead) {
        for (int i = find_first_bit(lazy->dead, s->nb_globals);
             i < s->nb_globals;
             i = find_next_bit(lazy->dead, s->nb_globals, i + 1)) {
            s->temps[i].desc = 0;
            temp_dead(s, &s->temps[i]);
        }
    }
}
#endif

static void load_arg_reg(TCGContext *s, TCGReg reg, TCGTemp *ts,
                         TCGRegSet allocated_regs)
{
    if (ts->val_type == TEMP_VAL_REG) {
        if (ts->reg != reg) {
            tcg_reg_free(s, reg, allocated_regs);
            if (!tcg_out_mov(s, ts->type, reg, ts->reg)) {
                /*
                 * Cross register class move not supported.  Sync the
                 * temp back to its slot and load from there.
                 */
                temp_sync(s, ts, allocated_regs, 0, 0);
                tcg_out_ld(s, ts->type, reg,
                           ts->mem_base->reg, ts->mem_offset);
            }
        }
    } else {
        TCGRegSet arg_set = 0;

        tcg_reg_free(s, reg, allocated_regs);
        tcg_regset_set_reg(arg_set, reg);
        temp_load(s, ts, arg_set, allocated_regs, 0);
    }
}

static void load_arg_stk(TCGContext *s, unsigned arg_slot, TCGTemp *ts,
                         TCGRegSet allocated_regs)
{
    /*
     * When the destination is on the stack, load up the temp and store.
     * If there are many call-saved registers, the temp might live to
     * see another use; otherwise it'll be discarded.
     */
    temp_load(s, ts, tcg_target_available_regs[ts->type], allocated_regs, 0);
    tcg_out_st(s, ts->type, ts->reg, TCG_REG_CALL_STACK,
               arg_slot_stk_ofs(arg_slot));
}

static void load_arg_normal(TCGContext *s, const TCGCallArgumentLoc *l,
                            TCGTemp *ts, TCGRegSet *allocated_regs)
{
    if (arg_slot_reg_p(l->arg_slot)) {
        TCGReg reg = tcg_target_call_iarg_regs[l->arg_slot];
        load_arg_reg(s, reg, ts, *allocated_regs);
        tcg_regset_set_reg(*allocated_regs, reg);
    } else {
        load_arg_stk(s, l->arg_slot, ts, *allocated_regs);
    }
}

static void load_arg_ref(TCGContext *s, unsigned arg_slot, TCGReg ref_base,
                         intptr_t ref_off, TCGRegSet *allocated_regs)
{
    TCGReg reg;

    if (arg_slot_reg_p(arg_slot)) {
        reg = tcg_target_call_iarg_regs[arg_slot];
        tcg_reg_free(s, reg, *allocated_regs);
        tcg_out_addi_ptr(s, reg, ref_base, ref_off);
        tcg_regset_set_reg(*allocated_regs, reg);
    } else {
        reg = tcg_reg_alloc(s, tcg_target_available_regs[TCG_TYPE_PTR],
                            *allocated_regs, 0, false);
        tcg_out_addi_ptr(s, reg, ref_base, ref_off);
        tcg_out_st(s, TCG_TYPE_PTR, reg, TCG_REG_CALL_STACK,
                   arg_slot_stk_ofs(arg_slot));
    }
}

static void tcg_reg_alloc_call(TCGContext *s, TCGOp *op)
{
    const int nb_oargs = TCGOP_CALLO(op);
    const int nb_iargs = TCGOP_CALLI(op);
    const TCGLifeData arg_life = op->life;
    const TCGHelperInfo *info = tcg_call_info(op);
    TCGRegSet allocated_regs = s->reserved_regs;
    int i;

    /*
     * Move inputs into place in reverse order,
     * so that we place stacked arguments first.
     */
    for (i = nb_iargs - 1; i >= 0; --i) {
        const TCGCallArgumentLoc *loc = &info->in[i];
        TCGTemp *ts = arg_temp(op->args[nb_oargs + i]);

        switch (loc->kind) {
        case TCG_CALL_ARG_NORMAL:
        case TCG_CALL_ARG_EXTEND_U:
        case TCG_CALL_ARG_EXTEND_S:
            load_arg_normal(s, loc, ts, &allocated_regs);
            break;
        case TCG_CALL_ARG_BY_REF:
            load_arg_stk(s, loc->ref_slot, ts, allocated_regs);
            load_arg_ref(s, loc->arg_slot, TCG_REG_CALL_STACK,
                         arg_slot_stk_ofs(loc->ref_slot),
                         &allocated_regs);
            break;
        case TCG_CALL_ARG_BY_REF_N:
            load_arg_stk(s, loc->ref_slot, ts, allocated_regs);
            break;
        default:
            g_assert_not_reached();
        }
    }

    /* Mark dead temporaries and free the associated registers.  */
    for (i = nb_oargs; i < nb_iargs + nb_oargs; i++) {
        if (IS_DEAD_ARG(i)) {
            temp_dead(s, arg_temp(op->args[i]));
        }
    }

    /* Clobber call registers.  */
    for (i = 0; i < TCG_TARGET_NB_REGS; i++) {
        if (tcg_regset_test_reg(tcg_target_call_clobber_regs, i)) {
            tcg_reg_free(s, i, allocated_regs);
        }
    }

    /*
     * Save globals if they might be written by the helper,
     * sync them if they might be read.
     */
    if (info->flags & TCG_CALL_NO_READ_GLOBALS) {
        tcg_out_pinned_clobbered(s, true, info->flags);
    } else {
        tcg_out_pinned_st(s);
    }
    if (info->flags & TCG_CALL_NO_READ_GLOBALS) {
        /* Nothing to do */
    } else if (info->flags & TCG_CALL_NO_WRITE_GLOBALS) {
        sync_globals(s, allocated_regs);
    } else {
        save_globals(s, allocated_regs);
    }

    /*
     * If the ABI passes a pointer to the returned struct as the first
     * argument, load that now.  Pass a pointer to the output home slot.
     */
    if (info->out_kind == TCG_CALL_RET_BY_REF) {
        TCGTemp *ts = arg_temp(op->args[0]);

        if (!ts->mem_allocated) {
            temp_allocate_frame(s, ts);
        }
        load_arg_ref(s, 0, ts->mem_base->reg, ts->mem_offset, &allocated_regs);
    }

    tcg_out_call(s, tcg_call_func(op), info);
    if (!(info->flags & (TCG_CALL_NO_READ_GLOBALS |
                         TCG_CALL_NO_WRITE_GLOBALS))) {
        /* The helper may have written them. */
        tcg_out_pinned_ld(s);
    } else {
        tcg_out_pinned_clobbered(s, false, info->flags);
    }

    /* Assign output registers and emit moves if needed.  */
    switch (info->out_kind) {
    case TCG_CALL_RET_NORMAL:
        for (i = 0; i < nb_oargs; i++) {
            TCGTemp *ts = arg_temp(op->args[i]);
            TCGReg reg = tcg_target_call_oarg_reg(TCG_CALL_RET_NORMAL, i);

            /* ENV should not be modified.  */
            tcg_debug_assert(temp_writable(ts));

            if (ts->pinned) {
                tcg_out_mov(s, ts->type, ts->reg, reg);
                continue;
            }
            if (tcg_zext32_active && ts->type == TCG_TYPE_I32 &&
                !IS_DEAD_ARG(i)) {
                tcg_zext32_normalize(s, reg);
            }
            set_temp_val_reg(s, ts, reg);
            ts->mem_coherent = 0;
        }
        break;

    case TCG_CALL_RET_BY_VEC:
        {
            TCGTemp *ts = arg_temp(op->args[0]);

            tcg_debug_assert(ts->base_type == TCG_TYPE_I128);
            tcg_debug_assert(ts->temp_subindex == 0);
            if (!ts->mem_allocated) {
                temp_allocate_frame(s, ts);
            }
            tcg_out_st(s, TCG_TYPE_V128,
                       tcg_target_call_oarg_reg(TCG_CALL_RET_BY_VEC, 0),
                       ts->mem_base->reg, ts->mem_offset);
        }
        /* fall through to mark all parts in memory */

    case TCG_CALL_RET_BY_REF:
        /* The callee has performed a write through the reference. */
        for (i = 0; i < nb_oargs; i++) {
            TCGTemp *ts = arg_temp(op->args[i]);
            ts->val_type = TEMP_VAL_MEM;
            xblk_mark(s, ts);
        }
        break;

    default:
        g_assert_not_reached();
    }

    /* Flush or discard output registers as needed. */
    for (i = 0; i < nb_oargs; i++) {
        TCGTemp *ts = arg_temp(op->args[i]);
        if (ts->pinned) {
            continue;
        }
        if (NEED_SYNC_ARG(i)) {
            temp_sync(s, ts, s->reserved_regs, 0, IS_DEAD_ARG(i));
        } else if (IS_DEAD_ARG(i)) {
            temp_dead(s, ts);
        }
    }
}

/**
 * atom_and_align_for_opc:
 * @s: tcg context
 * @opc: memory operation code
 * @host_atom: MO_ATOM_{IFALIGN,WITHIN16,SUBALIGN} for host operations
 * @allow_two_ops: true if we are prepared to issue two operations
 *
 * Return the alignment and atomicity to use for the inline fast path
 * for the given memory operation.  The alignment may be larger than
 * that specified in @opc, and the correct alignment will be diagnosed
 * by the slow path helper.
 *
 * If @allow_two_ops, the host is prepared to test for 2x alignment,
 * and issue two loads or stores for subalignment.
 */
static TCGAtomAlign atom_and_align_for_opc(TCGContext *s, MemOp opc,
                                           MemOp host_atom, bool allow_two_ops)
{
    MemOp align = memop_alignment_bits(opc);
    MemOp size = opc & MO_SIZE;
    MemOp half = size ? size - 1 : 0;
    MemOp atom = opc & MO_ATOM_MASK;
    MemOp atmax;

    switch (atom) {
    case MO_ATOM_NONE:
        /* The operation requires no specific atomicity. */
        atmax = MO_8;
        break;

    case MO_ATOM_IFALIGN:
        atmax = size;
        break;

    case MO_ATOM_IFALIGN_PAIR:
        atmax = half;
        break;

    case MO_ATOM_WITHIN16:
        atmax = size;
        if (size == MO_128) {
            /* Misalignment implies !within16, and therefore no atomicity. */
        } else if (host_atom != MO_ATOM_WITHIN16) {
            /* The host does not implement within16, so require alignment. */
            align = MAX(align, size);
        }
        break;

    case MO_ATOM_WITHIN16_PAIR:
        atmax = size;
        /*
         * Misalignment implies !within16, and therefore half atomicity.
         * Any host prepared for two operations can implement this with
         * half alignment.
         */
        if (host_atom != MO_ATOM_WITHIN16 && allow_two_ops) {
            align = MAX(align, half);
        }
        break;

    case MO_ATOM_SUBALIGN:
        atmax = size;
        if (host_atom != MO_ATOM_SUBALIGN) {
            /* If unaligned but not odd, there are subobjects up to half. */
            if (allow_two_ops) {
                align = MAX(align, half);
            } else {
                align = MAX(align, size);
            }
        }
        break;

    default:
        g_assert_not_reached();
    }

    return (TCGAtomAlign){ .atom = atmax, .align = align };
}

/*
 * Similarly for qemu_ld/st slow path helpers.
 * We must re-implement tcg_gen_callN and tcg_reg_alloc_call simultaneously,
 * using only the provided backend tcg_out_* functions.
 */

static int tcg_out_helper_stk_ofs(TCGType type, unsigned slot)
{
    int ofs = arg_slot_stk_ofs(slot);

    /*
     * Each stack slot is TCG_TARGET_LONG_BITS.  If the host does not
     * require extension to uint64_t, adjust the address for uint32_t.
     */
    if (HOST_BIG_ENDIAN && type == TCG_TYPE_I32) {
        ofs += 4;
    }
    return ofs;
}

static void tcg_out_helper_load_slots(TCGContext *s,
                                      unsigned nmov, TCGMovExtend *mov,
                                      const TCGLdstHelperParam *parm)
{
    unsigned i;
    TCGReg dst3;

    /*
     * Start from the end, storing to the stack first.
     * This frees those registers, so we need not consider overlap.
     */
    for (i = nmov; i-- > 0; ) {
        unsigned slot = mov[i].dst;

        if (arg_slot_reg_p(slot)) {
            goto found_reg;
        }

        TCGReg src = mov[i].src;
        TCGType dst_type = mov[i].dst_type;
        MemOp dst_mo = dst_type == TCG_TYPE_I32 ? MO_32 : MO_64;

        /* The argument is going onto the stack; extend into scratch. */
        if ((mov[i].src_ext & MO_SIZE) != dst_mo) {
            tcg_debug_assert(parm->ntmp != 0);
            mov[i].dst = src = parm->tmp[0];
            tcg_out_movext1(s, &mov[i]);
        }

        tcg_out_st(s, dst_type, src, TCG_REG_CALL_STACK,
                   tcg_out_helper_stk_ofs(dst_type, slot));
    }
    return;

 found_reg:
    /*
     * The remaining arguments are in registers.
     * Convert slot numbers to argument registers.
     */
    nmov = i + 1;
    for (i = 0; i < nmov; ++i) {
        mov[i].dst = tcg_target_call_iarg_regs[mov[i].dst];
    }

    switch (nmov) {
    case 4:
        /* The backend must have provided enough temps for the worst case. */
        tcg_debug_assert(parm->ntmp >= 2);

        dst3 = mov[3].dst;
        for (unsigned j = 0; j < 3; ++j) {
            if (dst3 == mov[j].src) {
                /*
                 * Conflict. Copy the source to a temporary, perform the
                 * remaining moves, then the extension from our scratch
                 * on the way out.
                 */
                TCGReg scratch = parm->tmp[1];

                tcg_out_mov(s, mov[3].src_type, scratch, mov[3].src);
                tcg_out_movext3(s, mov, mov + 1, mov + 2, parm->tmp[0]);
                tcg_out_movext1_new_src(s, &mov[3], scratch);
                break;
            }
        }

        /* No conflicts: perform this move and continue. */
        tcg_out_movext1(s, &mov[3]);
        /* fall through */

    case 3:
        tcg_out_movext3(s, mov, mov + 1, mov + 2,
                        parm->ntmp ? parm->tmp[0] : -1);
        break;
    case 2:
        tcg_out_movext2(s, mov, mov + 1,
                        parm->ntmp ? parm->tmp[0] : -1);
        break;
    case 1:
        tcg_out_movext1(s, mov);
        break;
    default:
        g_assert_not_reached();
    }
}

static void tcg_out_helper_load_imm(TCGContext *s, unsigned slot,
                                    TCGType type, tcg_target_long imm,
                                    const TCGLdstHelperParam *parm)
{
    if (arg_slot_reg_p(slot)) {
        tcg_out_movi(s, type, tcg_target_call_iarg_regs[slot], imm);
    } else {
        int ofs = tcg_out_helper_stk_ofs(type, slot);
        if (!tcg_out_sti(s, type, imm, TCG_REG_CALL_STACK, ofs)) {
            tcg_debug_assert(parm->ntmp != 0);
            tcg_out_movi(s, type, parm->tmp[0], imm);
            tcg_out_st(s, type, parm->tmp[0], TCG_REG_CALL_STACK, ofs);
        }
    }
}

static void tcg_out_helper_load_common_args(TCGContext *s,
                                            const TCGLabelQemuLdst *ldst,
                                            const TCGLdstHelperParam *parm,
                                            const TCGHelperInfo *info,
                                            unsigned next_arg)
{
    TCGMovExtend ptr_mov = {
        .dst_type = TCG_TYPE_PTR,
        .src_type = TCG_TYPE_PTR,
        .src_ext = sizeof(void *) == 4 ? MO_32 : MO_64
    };
    const TCGCallArgumentLoc *loc = &info->in[0];
    TCGType type;
    unsigned slot;
    tcg_target_ulong imm;

    /*
     * Handle env, which is always first.
     */
    ptr_mov.dst = loc->arg_slot;
    ptr_mov.src = TCG_AREG0;
    tcg_out_helper_load_slots(s, 1, &ptr_mov, parm);

    /*
     * Handle oi.
     */
    imm = ldst->oi;
    loc = &info->in[next_arg];
    type = TCG_TYPE_I32;
    switch (loc->kind) {
    case TCG_CALL_ARG_NORMAL:
        break;
    case TCG_CALL_ARG_EXTEND_U:
    case TCG_CALL_ARG_EXTEND_S:
        /* No extension required for MemOpIdx. */
        tcg_debug_assert(imm <= INT32_MAX);
        type = TCG_TYPE_REG;
        break;
    default:
        g_assert_not_reached();
    }
    tcg_out_helper_load_imm(s, loc->arg_slot, type, imm, parm);
    next_arg++;

    /*
     * Handle ra.
     */
    loc = &info->in[next_arg];
    slot = loc->arg_slot;
    if (parm->ra_gen) {
        int arg_reg = -1;
        TCGReg ra_reg;

        if (arg_slot_reg_p(slot)) {
            arg_reg = tcg_target_call_iarg_regs[slot];
        }
        ra_reg = parm->ra_gen(s, ldst, arg_reg);

        ptr_mov.dst = slot;
        ptr_mov.src = ra_reg;
        tcg_out_helper_load_slots(s, 1, &ptr_mov, parm);
    } else {
        imm = (uintptr_t)ldst->raddr;
        /* A captured translation: a place in the TB's own code. */
        tcg_cap_prov(s, TCG_CAP_HOT);
        tcg_out_helper_load_imm(s, slot, TCG_TYPE_PTR, imm, parm);
        tcg_cap_prov(s, TCG_CAP_NONE);
    }
}

static unsigned tcg_out_helper_add_mov(TCGMovExtend *mov,
                                       const TCGCallArgumentLoc *loc,
                                       TCGType dst_type, TCGType src_type,
                                       TCGReg lo, TCGReg hi)
{
    MemOp reg_mo;

    if (dst_type <= TCG_TYPE_REG) {
        MemOp src_ext;

        switch (loc->kind) {
        case TCG_CALL_ARG_NORMAL:
            src_ext = src_type == TCG_TYPE_I32 ? MO_32 : MO_64;
            break;
        case TCG_CALL_ARG_EXTEND_U:
            dst_type = TCG_TYPE_REG;
            src_ext = MO_UL;
            break;
        case TCG_CALL_ARG_EXTEND_S:
            dst_type = TCG_TYPE_REG;
            src_ext = MO_SL;
            break;
        default:
            g_assert_not_reached();
        }

        mov[0].dst = loc->arg_slot;
        mov[0].dst_type = dst_type;
        mov[0].src = lo;
        mov[0].src_type = src_type;
        mov[0].src_ext = src_ext;
        return 1;
    }

    assert(dst_type == TCG_TYPE_I128);
    reg_mo = MO_64;

    mov[0].dst = loc[HOST_BIG_ENDIAN].arg_slot;
    mov[0].src = lo;
    mov[0].dst_type = TCG_TYPE_REG;
    mov[0].src_type = TCG_TYPE_REG;
    mov[0].src_ext = reg_mo;

    mov[1].dst = loc[!HOST_BIG_ENDIAN].arg_slot;
    mov[1].src = hi;
    mov[1].dst_type = TCG_TYPE_REG;
    mov[1].src_type = TCG_TYPE_REG;
    mov[1].src_ext = reg_mo;

    return 2;
}

static void tcg_out_ld_helper_args(TCGContext *s, const TCGLabelQemuLdst *ldst,
                                   const TCGLdstHelperParam *parm)
{
    const TCGHelperInfo *info;
    const TCGCallArgumentLoc *loc;
    TCGMovExtend mov[2];
    unsigned next_arg, nmov;
    MemOp mop = get_memop(ldst->oi);

    switch (mop & MO_SIZE) {
    case MO_8:
    case MO_16:
    case MO_32:
        info = &info_helper_ld32_mmu;
        break;
    case MO_64:
        info = &info_helper_ld64_mmu;
        break;
    case MO_128:
        info = &info_helper_ld128_mmu;
        break;
    default:
        g_assert_not_reached();
    }

    /* Defer env argument. */
    next_arg = 1;

    loc = &info->in[next_arg];
    nmov = tcg_out_helper_add_mov(mov, loc, TCG_TYPE_I64, s->addr_type,
                                  ldst->addr_reg, -1);
    tcg_out_helper_load_slots(s, nmov, mov, parm);
    next_arg += nmov;

    switch (info->out_kind) {
    case TCG_CALL_RET_NORMAL:
    case TCG_CALL_RET_BY_VEC:
        break;
    case TCG_CALL_RET_BY_REF:
        /*
         * The return reference is in the first argument slot.
         * We need memory in which to return: re-use the top of stack.
         */
        {
            int ofs_slot0 = TCG_TARGET_CALL_STACK_OFFSET;

            if (arg_slot_reg_p(0)) {
                tcg_out_addi_ptr(s, tcg_target_call_iarg_regs[0],
                                 TCG_REG_CALL_STACK, ofs_slot0);
            } else {
                tcg_debug_assert(parm->ntmp != 0);
                tcg_out_addi_ptr(s, parm->tmp[0],
                                 TCG_REG_CALL_STACK, ofs_slot0);
                tcg_out_st(s, TCG_TYPE_PTR, parm->tmp[0],
                           TCG_REG_CALL_STACK, ofs_slot0);
            }
        }
        break;
    default:
        g_assert_not_reached();
    }

    tcg_out_helper_load_common_args(s, ldst, parm, info, next_arg);
}

static void tcg_out_ld_helper_ret(TCGContext *s, const TCGLabelQemuLdst *ldst,
                                  bool load_sign,
                                  const TCGLdstHelperParam *parm)
{
    MemOp mop = get_memop(ldst->oi);
    TCGMovExtend mov[2];
    int ofs_slot0;

    switch (ldst->type) {
    case TCG_TYPE_I32:
    case TCG_TYPE_I64:
        mov[0].dst = ldst->datalo_reg;
        mov[0].src = tcg_target_call_oarg_reg(TCG_CALL_RET_NORMAL, 0);
        mov[0].dst_type = ldst->type;
        mov[0].src_type = TCG_TYPE_REG;

        /*
         * If load_sign, then we allowed the helper to perform the
         * appropriate sign extension to tcg_target_ulong, and all
         * we need now is a plain move.
         *
         * If they do not, then we expect the relevant extension
         * instruction to be no more expensive than a move, and
         * we thus save the icache etc by only using one of two
         * helper functions.
         */
        if (load_sign || !(mop & MO_SIGN)) {
            if (ldst->type == TCG_TYPE_I32) {
                mov[0].src_ext = MO_32;
            } else {
                mov[0].src_ext = MO_64;
            }
        } else {
            mov[0].src_ext = mop & MO_SSIZE;
        }
        tcg_out_movext1(s, mov);
        return;

    case TCG_TYPE_I128:
        ofs_slot0 = TCG_TARGET_CALL_STACK_OFFSET;
        switch (TCG_TARGET_CALL_RET_I128) {
        case TCG_CALL_RET_NORMAL:
            break;
        case TCG_CALL_RET_BY_VEC:
            tcg_out_st(s, TCG_TYPE_V128,
                       tcg_target_call_oarg_reg(TCG_CALL_RET_BY_VEC, 0),
                       TCG_REG_CALL_STACK, ofs_slot0);
            /* fall through */
        case TCG_CALL_RET_BY_REF:
            tcg_out_ld(s, TCG_TYPE_I64, ldst->datalo_reg,
                       TCG_REG_CALL_STACK, ofs_slot0 + 8 * HOST_BIG_ENDIAN);
            tcg_out_ld(s, TCG_TYPE_I64, ldst->datahi_reg,
                       TCG_REG_CALL_STACK, ofs_slot0 + 8 * !HOST_BIG_ENDIAN);
            return;
        default:
            g_assert_not_reached();
        }
        break;

    default:
        g_assert_not_reached();
    }

    mov[0].dst = ldst->datalo_reg;
    mov[0].src =
        tcg_target_call_oarg_reg(TCG_CALL_RET_NORMAL, HOST_BIG_ENDIAN);
    mov[0].dst_type = TCG_TYPE_REG;
    mov[0].src_type = TCG_TYPE_REG;
    mov[0].src_ext = MO_64;

    mov[1].dst = ldst->datahi_reg;
    mov[1].src =
        tcg_target_call_oarg_reg(TCG_CALL_RET_NORMAL, !HOST_BIG_ENDIAN);
    mov[1].dst_type = TCG_TYPE_REG;
    mov[1].src_type = TCG_TYPE_REG;
    mov[1].src_ext = MO_64;

    tcg_out_movext2(s, mov, mov + 1, parm->ntmp ? parm->tmp[0] : -1);
}

static void tcg_out_st_helper_args(TCGContext *s, const TCGLabelQemuLdst *ldst,
                                   const TCGLdstHelperParam *parm)
{
    const TCGHelperInfo *info;
    const TCGCallArgumentLoc *loc;
    TCGMovExtend mov[4];
    TCGType data_type;
    unsigned next_arg, nmov, n;
    MemOp mop = get_memop(ldst->oi);

    switch (mop & MO_SIZE) {
    case MO_8:
    case MO_16:
    case MO_32:
        info = &info_helper_st32_mmu;
        data_type = TCG_TYPE_I32;
        break;
    case MO_64:
        info = &info_helper_st64_mmu;
        data_type = TCG_TYPE_I64;
        break;
    case MO_128:
        info = &info_helper_st128_mmu;
        data_type = TCG_TYPE_I128;
        break;
    default:
        g_assert_not_reached();
    }

    /* Defer env argument. */
    next_arg = 1;
    nmov = 0;

    /* Handle addr argument. */
    loc = &info->in[next_arg];
    tcg_debug_assert(s->addr_type <= TCG_TYPE_REG);
    n = tcg_out_helper_add_mov(mov, loc, TCG_TYPE_I64, s->addr_type,
                               ldst->addr_reg, -1);
    next_arg += n;
    nmov += n;

    /* Handle data argument. */
    loc = &info->in[next_arg];
    switch (loc->kind) {
    case TCG_CALL_ARG_NORMAL:
    case TCG_CALL_ARG_EXTEND_U:
    case TCG_CALL_ARG_EXTEND_S:
        n = tcg_out_helper_add_mov(mov + nmov, loc, data_type, ldst->type,
                                   ldst->datalo_reg, ldst->datahi_reg);
        next_arg += n;
        nmov += n;
        tcg_out_helper_load_slots(s, nmov, mov, parm);
        break;

    case TCG_CALL_ARG_BY_REF:
        tcg_debug_assert(data_type == TCG_TYPE_I128);
        tcg_out_st(s, TCG_TYPE_I64,
                   HOST_BIG_ENDIAN ? ldst->datahi_reg : ldst->datalo_reg,
                   TCG_REG_CALL_STACK, arg_slot_stk_ofs(loc[0].ref_slot));
        tcg_out_st(s, TCG_TYPE_I64,
                   HOST_BIG_ENDIAN ? ldst->datalo_reg : ldst->datahi_reg,
                   TCG_REG_CALL_STACK, arg_slot_stk_ofs(loc[1].ref_slot));

        tcg_out_helper_load_slots(s, nmov, mov, parm);

        if (arg_slot_reg_p(loc->arg_slot)) {
            tcg_out_addi_ptr(s, tcg_target_call_iarg_regs[loc->arg_slot],
                             TCG_REG_CALL_STACK,
                             arg_slot_stk_ofs(loc->ref_slot));
        } else {
            tcg_debug_assert(parm->ntmp != 0);
            tcg_out_addi_ptr(s, parm->tmp[0], TCG_REG_CALL_STACK,
                             arg_slot_stk_ofs(loc->ref_slot));
            tcg_out_st(s, TCG_TYPE_PTR, parm->tmp[0],
                       TCG_REG_CALL_STACK, arg_slot_stk_ofs(loc->arg_slot));
        }
        next_arg += 2;
        break;

    default:
        g_assert_not_reached();
    }

    tcg_out_helper_load_common_args(s, ldst, parm, info, next_arg);
}

/*
 * The arguments of a qemu_atomic slow path's call of cpu_atomic_*_mmu: env,
 * addr, the compare value for cmpxchg, the value (datahi_reg), oi, ra.
 * Returns the function; its result is the old value, zero-extended from
 * the access size to 32 bits (64 for a 64-bit access).
 */
static const void *tcg_out_atomic_helper_args(TCGContext *s,
                                              const TCGLabelQemuLdst *ldst,
                                              const TCGLdstHelperParam *parm)
{
    MemOp size = get_memop(ldst->oi) & MO_SIZE;
    TCGAtomicOp aop = ldst->atomic - 1;
    bool cx = aop == TCG_ATOMIC_CMPXCHG;
    TCGType dtype = size == MO_64 ? TCG_TYPE_I64 : TCG_TYPE_I32;
    const TCGHelperInfo *info;
    TCGMovExtend mov[3];
    unsigned next_arg = 1, nmov = 0;

    tcg_debug_assert(size <= MO_64);
    if (cx) {
        info = size == MO_64 ? &info_atomic_cx64 : &info_atomic_cx32;
    } else {
        info = size == MO_64 ? &info_atomic_op64 : &info_atomic_op32;
    }

    tcg_debug_assert(s->addr_type <= TCG_TYPE_REG);
    nmov += tcg_out_helper_add_mov(mov + nmov, &info->in[next_arg++],
                                   TCG_TYPE_I64, s->addr_type,
                                   ldst->addr_reg, -1);
    if (cx) {
        nmov += tcg_out_helper_add_mov(mov + nmov, &info->in[next_arg++],
                                       dtype, ldst->type, ldst->cmp_reg, -1);
    }
    nmov += tcg_out_helper_add_mov(mov + nmov, &info->in[next_arg++],
                                   dtype, ldst->type, ldst->datahi_reg, -1);
    tcg_out_helper_load_slots(s, nmov, mov, parm);
    tcg_out_helper_load_common_args(s, ldst, parm, info, next_arg);
    return atomic_helpers[aop][size];
}

/*
 * Insert a store of the pinned vector global @p before @op (@st), or a
 * load of it after @op.
 */
static void pinned_alias_sync(TCGContext *s, TCGOp *op, TCGTemp *p, bool st)
{
    TCGOp *x;

    if (st) {
        x = tcg_op_insert_before(s, op, INDEX_op_st_vec, TCG_TYPE_V128, 3);
    } else {
        x = tcg_op_insert_after(s, op, INDEX_op_ld_vec, TCG_TYPE_V128, 3);
    }
    x->args[0] = temp_arg(p);
    x->args[1] = temp_arg(p->mem_base);
    x->args[2] = p->mem_offset;
}

/*
 * Whether @op computes its outputs from a temp that may point into env
 * (@from_env): an op other than a load, a call or one with side effects,
 * with such an input.
 */
static bool pinned_alias_derives(TCGOp *op, const bool *from_env)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];

    if (op->opc == INDEX_op_call || dse_access_size(op) ||
        (def->flags & TCG_OPF_SIDE_EFFECTS)) {
        return false;
    }
    for (int i = 0; i < def->nb_iargs; i++) {
        TCGTemp *a = arg_temp(op->args[def->nb_oargs + i]);

        if (a && from_env[temp_idx(a)]) {
            return true;
        }
    }
    return false;
}

/*
 * Pinned vector globals alias their env memory, but liveness can't sync
 * a fixed register: store the register before an op that reads its
 * memory or writes only part of it, and load it after an op that writes
 * that memory.  Accesses through env plus a constant offset, or through
 * a pointer set to env plus a constant since the last label, are
 * compared with each global's bytes; through any other pointer computed
 * from env, they may be any global's.  A pointer loaded from memory or
 * returned by a helper doesn't point into env (front ends keep no
 * pointers into env there).  Calls store and reload the pinned vector
 * globals themselves (tcg_out_pinned_clobbered).  Runs before liveness;
 * the ops it inserts lie between @op and the next op to visit, so it
 * skips them.
 */
static void pinned_alias_pass(TCGContext *s)
{
    TCGTemp *env = tcgv_ptr_temp(tcg_env);
    intptr_t *env_off = tcg_malloc(sizeof(intptr_t) * s->nb_temps);
    bool *is_env = tcg_malloc(sizeof(bool) * s->nb_temps);
    bool *from_env = tcg_malloc(sizeof(bool) * s->nb_temps);
    bool *tb_from_env = tcg_malloc(sizeof(bool) * s->nb_temps);
    bool changed = true;
    TCGOp *op, *next;

    /*
     * The temps that some op computes from env, in any order: what a TB
     * temp may hold at a label.  Elsewhere, from_env follows the ops in
     * order: the front ends reuse EBB temps for unrelated values.
     */
    memset(tb_from_env, 0, sizeof(bool) * s->nb_temps);
    tb_from_env[temp_idx(env)] = true;
    while (changed) {
        changed = false;
        QTAILQ_FOREACH(op, &s->ops, link) {
            const TCGOpDef *def = &tcg_op_defs[op->opc];

            if (pinned_alias_derives(op, tb_from_env)) {
                for (int i = 0; i < def->nb_oargs; i++) {
                    TCGTemp *o = arg_temp(op->args[i]);

                    changed |= !tb_from_env[temp_idx(o)];
                    tb_from_env[temp_idx(o)] = true;
                }
            }
        }
    }

    memset(is_env, 0, sizeof(bool) * s->nb_temps);
    memcpy(from_env, tb_from_env, sizeof(bool) * s->nb_globals);
    memset(from_env + s->nb_globals, 0,
           sizeof(bool) * (s->nb_temps - s->nb_globals));
    QTAILQ_FOREACH_SAFE(op, &s->ops, link, next) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        int size = dse_access_size(op);
        bool known = true, store, derived;
        intptr_t lo = 0;

        if (op->opc == INDEX_op_set_label) {
            memset(is_env, 0, sizeof(bool) * s->nb_temps);
            for (int i = s->nb_globals; i < s->nb_temps; i++) {
                from_env[i] = s->temps[i].kind == TEMP_TB && tb_from_env[i];
            }
            continue;
        }
        if (op->opc == INDEX_op_call) {
            for (int i = 0; i < TCGOP_CALLO(op); i++) {
                is_env[temp_idx(arg_temp(op->args[i]))] = false;
                from_env[temp_idx(arg_temp(op->args[i]))] = false;
            }
            continue;
        }
        /* The address, before the op's outputs replace what we know. */
        if (size) {
            TCGTemp *base = arg_temp(op->args[1]);

            lo = op->args[2];
            if (base == env) {
                /* As is. */
            } else if (is_env[temp_idx(base)]) {
                lo += env_off[temp_idx(base)];
            } else if (from_env[temp_idx(base)]) {
                known = false;
            } else {
                size = 0;
            }
        }
        derived = pinned_alias_derives(op, from_env);
        for (int i = 0; i < def->nb_oargs; i++) {
            is_env[temp_idx(arg_temp(op->args[i]))] = false;
            from_env[temp_idx(arg_temp(op->args[i]))] = derived;
        }
        if (op->opc == INDEX_op_add && arg_temp(op->args[1]) == env &&
            arg_temp(op->args[2])->kind == TEMP_CONST) {
            TCGTemp *d = arg_temp(op->args[0]);

            is_env[temp_idx(d)] = true;
            env_off[temp_idx(d)] = arg_temp(op->args[2])->val;
        }
        if (!size) {
            continue;
        }
        store = def->nb_oargs == 0;
        for (int i = 0; i < s->nb_pinned; i++) {
            TCGTemp *p = s->pinned[i];
            intptr_t plo = p->mem_offset, phi = plo + 16;

            if (p->type != TCG_TYPE_V128 ||
                (known && (lo >= phi || lo + size <= plo))) {
                continue;
            }
            if (!store || !known || lo > plo || lo + size < phi) {
                pinned_alias_sync(s, op, p, true);
            }
            if (store) {
                pinned_alias_sync(s, op, p, false);
            }
        }
    }
}

/*
 * Compute values straight into the pinned globals they are moved to.
 * Front ends compute into a temp and then move it to the guest register;
 * for a pinned global that move is a host instruction.  When an op's only
 * output is a temp that dies in a move (mov, or mov_vec for a vector
 * global) to a pinned global right after it, the op writes the pinned
 * global instead and the move goes.  Nothing runs
 * between the two, so the global changes at the same point as before; an
 * op that faults leaves its output register unwritten.  Not when the op
 * also stores the temp: a TB temp kept in memory across labels is read
 * from there after it dies in the mov.  Runs after liveness, whose results
 * it keeps up to date.  With tcg_lean, also for
 * globals that aren't pinned (not a guest load), where it saves the
 * register-to-register move.  A vector result often reaches the global
 * through a chain of moves between temps: after a fold into a vector
 * global, the op before is tried again, back to the op that computes
 * the value.
 */
static TCGTemp *pinned_fold(TCGContext *s, TCGOp *op)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];
    TCGOp *next = QTAILQ_NEXT(op, link);
    TCGTemp *t, *g;

    if (!next ||
        (next->opc != INDEX_op_mov && next->opc != INDEX_op_mov_vec) ||
        op->opc == INDEX_op_call || def->nb_oargs != 1 ||
        ((def->flags & TCG_OPF_SIDE_EFFECTS) &&
         op->opc != INDEX_op_qemu_ld && op->opc != INDEX_op_qemu_ld_vec)) {
        return NULL;
    }
    t = arg_temp(op->args[0]);
    g = arg_temp(next->args[0]);
    /* A vector op only into a vector global. */
    if ((def->flags & TCG_OPF_VECTOR) && g->base_type < TCG_TYPE_V64) {
        return NULL;
    }
    /*
     * x-lean: any global, but a guest load only into a pinned one: the
     * register cache keeps other globals' values out of guest accesses.
     * Vector ops only into a pinned global.
     */
    if (!(g->pinned || (tcg_lean && g->kind == TEMP_GLOBAL &&
                        op->opc != INDEX_op_qemu_ld &&
                        !(def->flags & TCG_OPF_VECTOR))) ||
        arg_temp(next->args[1]) != t ||
        (t->kind != TEMP_EBB && t->kind != TEMP_TB) ||
        t->type != g->type || TCGOP_TYPE(next) != g->type ||
        !(next->life & (DEAD_ARG << 1)) || (op->life & SYNC_ARG)) {
        return NULL;
    }
    op->args[0] = next->args[0];
    op->life = (op->life & ~(DEAD_ARG | SYNC_ARG))
               | (next->life & (DEAD_ARG | SYNC_ARG));
    op->output_pref[0] = next->output_pref[0];
    tcg_op_remove(s, next);
    return g;
}

/* Whether @op names @t among its arguments. */
static bool pinned_fold_refs(const TCGOp *op, const TCGTemp *t)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];

    for (int i = 0; i < def->nb_oargs + def->nb_iargs; i++) {
        if (arg_temp(op->args[i]) == t) {
            return true;
        }
    }
    return false;
}

/*
 * A vector result moved to a pinned vector global a few ops later: front
 * ends compute every part of an insn's result before they write any of
 * it (so that a fault leaves the registers unwritten), e.g. both halves
 * of a 256-bit AVX operation.  When the ops between, within the same
 * insn, can't fault, exit or branch and use neither the temp nor the
 * global, the op writes the global instead and the move goes.
 */
static TCGTemp *pinned_fold_far(TCGContext *s, TCGOp *op)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];
    TCGTemp *t, *g;
    TCGOp *mov, *x;
    int n = 0;

    if (op->opc == INDEX_op_call || def->nb_oargs != 1 ||
        (def->flags & TCG_OPF_SIDE_EFFECTS)) {
        return NULL;
    }
    t = arg_temp(op->args[0]);
    if (t->base_type < TCG_TYPE_V64 ||
        (t->kind != TEMP_EBB && t->kind != TEMP_TB) || (op->life & SYNC_ARG)) {
        return NULL;
    }
    for (mov = QTAILQ_NEXT(op, link); mov; mov = QTAILQ_NEXT(mov, link)) {
        const TCGOpDef *md = &tcg_op_defs[mov->opc];

        if (mov->opc == INDEX_op_mov_vec && arg_temp(mov->args[1]) == t) {
            break;
        }
        if (++n > 8 || mov->opc == INDEX_op_call ||
            mov->opc == INDEX_op_insn_start ||
            mov->opc == INDEX_op_set_label ||
            (md->flags & (TCG_OPF_SIDE_EFFECTS | TCG_OPF_BB_END |
                          TCG_OPF_COND_BRANCH | TCG_OPF_CALL_CLOBBER)) ||
            pinned_fold_refs(mov, t)) {
            return NULL;
        }
    }
    if (!mov) {
        return NULL;
    }
    g = arg_temp(mov->args[0]);
    if (!g->pinned || g->base_type < TCG_TYPE_V64 || t->type != g->type ||
        TCGOP_TYPE(mov) != g->type || !(mov->life & (DEAD_ARG << 1))) {
        return NULL;
    }
    for (x = QTAILQ_NEXT(op, link); x != mov; x = QTAILQ_NEXT(x, link)) {
        if (pinned_fold_refs(x, g)) {
            return NULL;
        }
    }
    op->args[0] = mov->args[0];
    op->life = (op->life & ~(DEAD_ARG | SYNC_ARG))
               | (mov->life & (DEAD_ARG | SYNC_ARG));
    op->output_pref[0] = mov->output_pref[0];
    tcg_op_remove(s, mov);
    return g;
}

static void pinned_fold_pass(TCGContext *s)
{
    TCGOp *op, *prev;
    TCGTemp *g;

    for (op = QTAILQ_FIRST(&s->ops); op; op = QTAILQ_NEXT(op, link)) {
        g = pinned_fold(s, op);
        if (!g) {
            g = pinned_fold_far(s, op);
        }
        while (g && g->base_type >= TCG_TYPE_V64 &&
               (prev = QTAILQ_PREV(op, link)) &&
               (g = pinned_fold(s, prev))) {
            op = prev;
        }
    }
}

#if defined(TCG_TARGET_HAS_LDST_X) || defined(TCG_TARGET_SHL_ADD_LEA) || \
    defined(TCG_TARGET_I32_OPS_ZEXT)
/* Whether @op names @t among its arguments (inputs or outputs). */
static bool op_uses_temp(const TCGOp *op, const TCGTemp *t)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];
    int n = def->nb_oargs + def->nb_iargs;

    if (op->opc == INDEX_op_call) {
        return true;
    }
    for (int i = 0; i < n; i++) {
        if (arg_temp(op->args[i]) == t) {
            return true;
        }
    }
    return false;
}

/*
 * The op of kind @opc, at most a few ops before @op, that writes @t.  The
 * ops between must neither use @t nor @a, @b (the values it is computed
 * from, which then reach @op unchanged and unread), nor have side effects.
 */
static TCGOp *ldst_fold_def(TCGContext *s, TCGOp *op, TCGTemp *t,
                            TCGOpcode opc)
{
    TCGOp *prev = op;

    for (int n = 0; n < 4; n++) {
        TCGTemp *a, *b;
        const TCGOpDef *def;

        prev = QTAILQ_PREV(prev, link);
        if (!prev) {
            return NULL;
        }
        if (prev->opc == opc && TCGOP_TYPE(prev) == TCG_TYPE_I64 &&
            arg_temp(prev->args[0]) == t) {
            a = arg_temp(prev->args[1]);
            b = arg_temp(prev->args[2]);
            for (TCGOp *mid = QTAILQ_NEXT(prev, link); mid != op;
                 mid = QTAILQ_NEXT(mid, link)) {
                if (op_uses_temp(mid, a) || op_uses_temp(mid, b)) {
                    return NULL;
                }
            }
            return prev;
        }
        def = &tcg_op_defs[prev->opc];
        if (prev->opc == INDEX_op_insn_start || prev->opc == INDEX_op_call ||
            (def->flags & (TCG_OPF_BB_END | TCG_OPF_SIDE_EFFECTS |
                           TCG_OPF_CALL_CLOBBER)) ||
            op_uses_temp(prev, t)) {
            return NULL;
        }
    }
    return NULL;
}

/* Arg @i of @from was dead there: so it is at arg @j of @to. */
static void ldst_fold_life(TCGOp *to, int j, const TCGOp *from, int i)
{
    if (from->life & (DEAD_ARG << i)) {
        to->life |= DEAD_ARG << j;
    }
}

/*
 * Remove @op, folded into a guest access.  Where its constant arg @ci
 * died, it still dies there: the register allocator may hold it in a
 * register, which it must give up before the next label.
 */
static void ldst_fold_remove(TCGContext *s, TCGOp *op, int ci)
{
    if (arg_temp(op->args[ci])->kind == TEMP_CONST &&
        (op->life & (DEAD_ARG << ci))) {
        TCGOp *d = tcg_op_insert_before(s, op, INDEX_op_discard,
                                        TCGOP_TYPE(op), 1);

        d->args[0] = op->args[ci];
    }
    tcg_op_remove(s, op);
}

#endif

#ifdef TCG_TARGET_HAS_LDST_X
/*
 * x-lean: fold the address computation of a guest access into the access
 * where the host can address base + (index << shift) or base + offset
 * (qemu_ld_x, qemu_st_x; qemu_ld_vec_x, qemu_st_vec_x).  Runs after
 * liveness: the address temp must die at the access, and the ops that
 * compute it come shortly before it, so that their inputs' liveness
 * carries over to the access.  A vector access may have to be aligned:
 * then only with an offset that is a multiple of the alignment, so that
 * the base's alignment is the address's.
 */
static void ldst_fold_pass(TCGContext *s)
{
    TCGOp *op, *next;

    QTAILQ_FOREACH_SAFE(op, &s->ops, link, next) {
        bool is_ld, is_vec;
        const int ai = 1;   /* the address, for loads and stores */
        TCGOp *add, *shl, *lea;
        TCGTemp *t, *base, *index;
        MemOpIdx oi;
        MemOp mop;
        unsigned shift = 0, abits;
        int ofs = 0;

        switch (op->opc) {
        case INDEX_op_qemu_ld:
        case INDEX_op_qemu_st:
            if (TCGOP_TYPE(op) > TCG_TYPE_REG) {
                continue;
            }
            is_vec = false;
            break;
        case INDEX_op_qemu_ld_vec:
        case INDEX_op_qemu_st_vec:
            is_vec = true;
            break;
        default:
            continue;
        }
        is_ld = op->opc == INDEX_op_qemu_ld || op->opc == INDEX_op_qemu_ld_vec;
        oi = op->args[2];
        mop = get_memop(oi);
        abits = memop_alignment_bits(mop);
        t = arg_temp(op->args[ai]);
        if ((abits && !is_vec) ||
            (t->kind != TEMP_EBB && t->kind != TEMP_TB) ||
            !(op->life & (DEAD_ARG << ai))) {
            continue;
        }
        add = ldst_fold_def(s, op, t, INDEX_op_add);
        lea = !add ? ldst_fold_def(s, op, t, INDEX_op_lea) : NULL;
        if (lea) {
            /* lea t, b, i, k, 0: a base plus an index the access scales. */
            add = lea;
        }
        /* A TB temp's address may have to reach memory too (SYNC_ARG). */
        if (!add || (add->life & SYNC_ARG)) {
            continue;
        }
        base = arg_temp(add->args[1]);
        index = arg_temp(add->args[2]);
        shl = NULL;
        if (lea) {
            /*
             * The base may be a constant (the optimizer's copy of a
             * register's known value): the access loads it.
             */
            shift = lea->args[3];
            /* As for a shifted register, below. */
            if ((mop & MO_ACQ_REL && !(mop & MO_ACQ_REL_CROSS)) || abits ||
                lea->args[4] != 0 ||
                (shift != 0 && (shift != (mop & MO_SIZE) || is_vec)) ||
                index->kind == TEMP_CONST || base == t || index == t) {
                continue;
            }
        } else if (index->kind == TEMP_CONST) {
            int64_t v = index->val;

            /* An ordered vector access is aligned: it can't cross. */
            if (base->kind == TEMP_CONST || (v & ((1 << abits) - 1)) ||
                ((mop & MO_ACQ_REL) && !is_vec && !tcg_tso_cross_faults)) {
                continue;
            }
            if (v >= -256 && v <= 255) {
                ofs = v;
            } else if (!(mop & MO_ACQ_REL) && v > 0 &&
                       !(v & ((1 << (mop & MO_SIZE)) - 1)) &&
                       (v >> (mop & MO_SIZE)) <= 0xfff) {
                /* A plain access: LDR/STR's scaled 12-bit offset. */
                ofs = v >> (mop & MO_SIZE);
                shift = TCG_LDST_X_SCALED;
            } else {
                continue;
            }
        } else if ((mop & MO_ACQ_REL && !(mop & MO_ACQ_REL_CROSS)) || abits) {
            /* LDAPR, STLR: no register offset; nor with an alignment test. */
            continue;
        } else {
            if (base == t) {
                /* add t, t, b with t = shl i, k right before. */
                shl = ldst_fold_def(s, add, t, INDEX_op_shl);
                if (!shl || (shl->life & SYNC_ARG) ||
                    arg_temp(shl->args[2])->kind != TEMP_CONST) {
                    continue;
                }
                shift = arg_temp(shl->args[2])->val;
                if (shift != 0 && (shift != (mop & MO_SIZE) || is_vec)) {
                    continue;
                }
                base = index;
                index = arg_temp(shl->args[1]);
            }
            if (base->kind == TEMP_CONST || index->kind == TEMP_CONST ||
                base == t || index == t) {
                continue;
            }
        }

        /*
         * The access becomes qemu_ld_x or qemu_st_x (qemu_ld_vec_x or
         * qemu_st_vec_x) in place, so that anything that holds the op
         * keeps it.  Its inputs' liveness is the address computation's.
         */
        tcg_debug_assert(op->nargs >= 4);
        op->life &= is_ld ? DEAD_ARG | SYNC_ARG : DEAD_ARG;
        op->opc = is_vec ? (is_ld ? INDEX_op_qemu_ld_vec_x
                                  : INDEX_op_qemu_st_vec_x)
                         : (is_ld ? INDEX_op_qemu_ld_x : INDEX_op_qemu_st_x);
        op->args[1] = temp_arg(base);
        op->args[2] = temp_arg(index->kind == TEMP_CONST
                               ? tcg_constant_internal(TCG_TYPE_I64, 0)
                               : index);
        op->args[3] = tcg_ldst_x_arg(oi, shift, ofs);
        if (shl) {
            ldst_fold_life(op, 1, add, 2);
            ldst_fold_life(op, 2, shl, 1);
        } else {
            ldst_fold_life(op, 1, add, 1);
            if (index->kind != TEMP_CONST) {
                ldst_fold_life(op, 2, add, 2);
            }
        }
        ldst_fold_remove(s, add, 2);
        if (shl) {
            ldst_fold_remove(s, shl, 2);
        }
    }
}

#endif

bool tcg_can_zext32(void)
{
#if defined(CONFIG_USER_ONLY) && defined(TCG_TARGET_HAS_ZEXT32)
    return true;
#else
    return false;
#endif
}

int tcg_zext32_trap(uintptr_t pc)
{
#ifdef TCG_TARGET_HAS_ZEXT32
    if (tcg_zext32 == TCG_ZEXT32_CHECK &&
        in_code_gen_buffer((void *)(pc - tcg_splitwx_diff))) {
        return tcg_target_zext32_trap_reg(pc);
    }
#endif
    return -1;
}

bool tcg_lean_narrow32(void)
{
#ifdef TCG_TARGET_I32_OPS_ZEXT
    return tcg_lean;
#else
    return false;
#endif
}

#ifdef TCG_TARGET_I32_OPS_ZEXT
/*
 * x-lean: an operation whose only use is the zero-extension of its low 32
 * bits (extract 0, 32) computes those bits as an I32 operation into the
 * destination of the extension, which on this host zero-extends.  Only
 * operations whose low 32 bits depend on the inputs' low 32 bits alone.
 */
static bool narrow32_op(const TCGOp *op)
{
    switch (op->opc) {
    case INDEX_op_add:
    case INDEX_op_sub:
    case INDEX_op_mul:
    case INDEX_op_and:
    case INDEX_op_or:
    case INDEX_op_xor:
    case INDEX_op_andc:
    case INDEX_op_orc:
    case INDEX_op_eqv:
    case INDEX_op_nand:
    case INDEX_op_nor:
    case INDEX_op_neg:
    case INDEX_op_not:
        return true;
    case INDEX_op_shl:
        return arg_temp(op->args[2])->kind == TEMP_CONST &&
               arg_temp(op->args[2])->val < 32;
    case INDEX_op_lea:
        /* base + (index << sh) + imm, with sh and imm within 32 bits */
        return op->args[3] < 32 && op->args[4] == (int32_t)op->args[4];
    default:
        return false;
    }
}

/*
 * The 32-bit class of a temp's value where it is read: the class of its
 * latest definition (a 32-bit sign or zero extension, or neither), from a
 * forward walk that forgets everything at a label, a call, and an op that
 * leaves the block and may come back (call_tb: the callee writes globals).
 * A global's class is unknown until the TB defines it.
 */
enum { N32_SEXT = 1, N32_ZEXT = 2 };

static bool narrow32_consts(const TCGOp *x);

static int narrow32_def_class(const TCGOp *op, const uint8_t *cls)
{
    TCGTemp *in;

    if (TCGOP_TYPE(op) == TCG_TYPE_I32) {
        switch (op->opc) {
        case INDEX_op_extrl_i64_i32:
        case INDEX_op_extrh_i64_i32:
        case INDEX_op_ext_i32_i64:
        case INDEX_op_extu_i32_i64:
            break;
        default:
            /* An I32 op into an I64 temp (narrow32_pass): zero-extended. */
            return N32_ZEXT;
        }
    }
    switch (op->opc) {
    case INDEX_op_mov:
        in = arg_temp(op->args[1]);
        if (in->kind == TEMP_CONST) {
            return (in->val == (int32_t)in->val ? N32_SEXT : 0) |
                   (in->val == (uint32_t)in->val ? N32_ZEXT : 0);
        }
        return cls[temp_idx(in)];
    case INDEX_op_sextract:
        return op->args[2] == 0 && op->args[3] <= 32 ? N32_SEXT : 0;
    case INDEX_op_extract:
        return op->args[2] + op->args[3] <= 32
               ? N32_ZEXT | (op->args[3] < 32 ? N32_SEXT : 0) : 0;
    case INDEX_op_ld8u:
    case INDEX_op_ld16u:
        return N32_ZEXT | N32_SEXT;
    case INDEX_op_ld32u:
    case INDEX_op_extu_i32_i64:
        return N32_ZEXT;
    case INDEX_op_ld8s:
    case INDEX_op_ld16s:
    case INDEX_op_ld32s:
    case INDEX_op_ext_i32_i64:
        return N32_SEXT;
    default:
        return 0;
    }
}

/* Whether @arg's value is a 32-bit extension of class @c here. */
static bool narrow32_is(const uint8_t *cls, TCGArg arg, int c)
{
    TCGTemp *ts = arg_temp(arg);

    if (ts->kind == TEMP_CONST) {
        return c == N32_SEXT ? ts->val == (int32_t)ts->val
                             : ts->val == (uint32_t)ts->val;
    }
    return cls[temp_idx(ts)] & c;
}

/*
 * A 64-bit brcond of two sign-extended values orders them as their low
 * 32 bits do, signed or unsigned; of two zero-extended values, for
 * equality and unsigned order.  The arguments stay: only the compare's
 * width changes.
 */
static void narrow32_brcond(const uint8_t *cls, TCGOp *op)
{
    TCGCond cond = op->args[2];

    if (TCGOP_TYPE(op) != TCG_TYPE_I64 || !narrow32_consts(op) ||
        !tcg_op_supported(op->opc, TCG_TYPE_I32, 0)) {
        return;
    }
    if ((narrow32_is(cls, op->args[0], N32_SEXT) &&
         narrow32_is(cls, op->args[1], N32_SEXT)) ||
        (narrow32_is(cls, op->args[0], N32_ZEXT) &&
         narrow32_is(cls, op->args[1], N32_ZEXT) && !is_signed_cond(cond))) {
        TCGOP_TYPE(op) = TCG_TYPE_I32;
    }
}

/*
 * The forward walk: narrows brconds, and returns the shifts right by a
 * constant below 32 of a 32-bit extension (sar of a sign extension, shr of
 * a zero extension), whose low 32 bits are those of the 32-bit shift of
 * the low 32 bits.
 */
/*
 * The classes set since the last reset are listed in @set (@n of them,
 * room for nb_temps): a reset clears those, or every class once the list
 * is full.
 */
static void narrow32_reset(TCGContext *s, uint8_t *cls, uint16_t *set,
                           unsigned *n)
{
    if (*n < s->nb_temps) {
        for (unsigned i = 0; i < *n; i++) {
            cls[set[i]] = 0;
        }
    } else {
        memset(cls, 0, s->nb_temps);
    }
    *n = 0;
}

static GHashTable *narrow32_walk(TCGContext *s)
{
    uint8_t *cls = tcg_malloc(s->nb_temps);
    uint16_t *set = tcg_malloc(s->nb_temps * sizeof(uint16_t));
    unsigned nset = 0;
    GHashTable *shifts = NULL;
    TCGOp *op;

    memset(cls, 0, s->nb_temps);
    QTAILQ_FOREACH(op, &s->ops, link) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        int nb_o;

        if (def->flags & TCG_OPF_BB_EXIT) {
            narrow32_reset(s, cls, set, &nset);
            continue;
        }
        switch (op->opc) {
        case INDEX_op_set_label:
        case INDEX_op_call:
            narrow32_reset(s, cls, set, &nset);
            continue;
        case INDEX_op_discard:
            cls[temp_idx(arg_temp(op->args[0]))] = 0;
            continue;
        case INDEX_op_brcond:
            narrow32_brcond(cls, op);
            break;
        case INDEX_op_sar:
        case INDEX_op_shr:
            if (TCGOP_TYPE(op) == TCG_TYPE_I64 &&
                arg_temp(op->args[2])->kind == TEMP_CONST &&
                arg_temp(op->args[2])->val < 32 &&
                narrow32_is(cls, op->args[1],
                            op->opc == INDEX_op_sar ? N32_SEXT : N32_ZEXT)) {
                if (!shifts) {
                    shifts = g_hash_table_new(NULL, NULL);
                }
                g_hash_table_add(shifts, op);
            }
            break;
        default:
            break;
        }
        nb_o = op->opc == INDEX_op_call ? TCGOP_CALLO(op) : def->nb_oargs;
        for (int i = 0; i < nb_o; i++) {
            size_t t = temp_idx(arg_temp(op->args[i]));
            uint8_t c = nb_o == 1 && op->opc != INDEX_op_call
                        ? narrow32_def_class(op, cls) : 0;

            if (c && !cls[t] && nset < s->nb_temps) {
                set[nset++] = t;
            } else if (c && !cls[t]) {
                nset = s->nb_temps;     /* full: the next reset clears all */
            }
            cls[t] = c;
        }
    }
    return shifts;
}

/*
 * A 32-bit extension t = ext(x) whose value dies at a following I32 op,
 * which reads only t's low 32 bits: that op reads x instead, if the ops
 * in between (at most NARROW32_WINDOW; no label, call or branch) touch
 * neither t nor x.  An op in between that reads x may be where x dies
 * (x86 imul r, r: two extensions of the register the product replaces):
 * x read after that would be gone, from a register freed there.
 */
#define NARROW32_WINDOW 4

static bool narrow32_writes(const TCGOp *w, TCGTemp *ts)
{
    for (int i = 0; i < tcg_op_defs[w->opc].nb_oargs; i++) {
        if (arg_temp(w->args[i]) == ts) {
            return true;
        }
    }
    return false;
}

static bool narrow32_reads(const TCGOp *w, TCGTemp *ts)
{
    const TCGOpDef *d = &tcg_op_defs[w->opc];

    for (int i = d->nb_oargs; i < d->nb_oargs + d->nb_iargs; i++) {
        if (arg_temp(w->args[i]) == ts) {
            return true;
        }
    }
    return false;
}

/*
 * Whether an I32 op reads each of its inputs for the low 32 bits only: not
 * a guest access (its address has the guest's address width) nor a host
 * load or store (its base is a host pointer).
 */
static bool narrow32_low_inputs(const TCGOp *u)
{
    if (tcg_op_defs[u->opc].flags & TCG_OPF_SIDE_EFFECTS) {
        return false;
    }
    switch (u->opc) {
    case INDEX_op_ld8u:
    case INDEX_op_ld8s:
    case INDEX_op_ld16u:
    case INDEX_op_ld16s:
    case INDEX_op_ld32u:
    case INDEX_op_ld32s:
    case INDEX_op_ld:
    case INDEX_op_st8:
    case INDEX_op_st16:
    case INDEX_op_st32:
    case INDEX_op_st:
        return false;
    default:
        return true;
    }
}

static void narrow32_bypass(TCGContext *s)
{
    TCGOp *op, *next;

    QTAILQ_FOREACH_SAFE(op, &s->ops, link, next) {
        TCGOp *u = next;
        const TCGOpDef *ud;
        TCGTemp *t, *x;
        int n, uses = 0;
        bool ok = true;

        if ((op->opc != INDEX_op_extract && op->opc != INDEX_op_sextract) ||
            TCGOP_TYPE(op) != TCG_TYPE_I64 || op->args[2] != 0 ||
            op->args[3] != 32) {
            continue;
        }
        t = arg_temp(op->args[0]);
        x = arg_temp(op->args[1]);
        if ((t->kind != TEMP_EBB && t->kind != TEMP_TB) ||
            (op->life & (SYNC_ARG << 0))) {
            continue;
        }
        for (n = 0; u && n < NARROW32_WINDOW; n++, u = QTAILQ_NEXT(u, link)) {
            if (u->opc == INDEX_op_set_label || u->opc == INDEX_op_call ||
                (tcg_op_defs[u->opc].flags &
                 (TCG_OPF_BB_END | TCG_OPF_BB_EXIT)) ||
                narrow32_writes(u, t)) {
                u = NULL;
                break;
            }
            if (narrow32_reads(u, t)) {
                break;
            }
            if (narrow32_writes(u, x) || narrow32_reads(u, x)) {
                u = NULL;
                break;
            }
        }
        if (!u || n == NARROW32_WINDOW || TCGOP_TYPE(u) != TCG_TYPE_I32 ||
            !narrow32_low_inputs(u)) {
            continue;
        }
        switch (u->opc) {
        case INDEX_op_extrh_i64_i32:
        case INDEX_op_ext_i32_i64:
        case INDEX_op_extu_i32_i64:
            continue;
        default:
            break;
        }
        ud = &tcg_op_defs[u->opc];
        for (int i = ud->nb_oargs; i < ud->nb_oargs + ud->nb_iargs; i++) {
            if (arg_temp(u->args[i]) == t) {
                ok &= (u->life & (DEAD_ARG << i)) != 0;
                uses++;
            } else if (arg_temp(u->args[i]) == x) {
                ok = false;     /* keep x's life simple */
            }
        }
        if (!ok || !uses) {
            continue;
        }
        for (int i = ud->nb_oargs; i < ud->nb_oargs + ud->nb_iargs; i++) {
            if (arg_temp(u->args[i]) == t) {
                u->args[i] = temp_arg(x);
                u->life &= ~(DEAD_ARG << i);
                if (op->life & (DEAD_ARG << 1)) {
                    u->life |= DEAD_ARG << i;
                }
            }
        }
        tcg_op_remove(s, op);
    }
}

/*
 * The constants of an I32 op are sign-extended from 32 bits, as the
 * backend matches and encodes them: an I64 constant whose high half
 * isn't the sign of its low half (0x00000000ffffffff) would be encoded
 * as some other value.
 */
static bool narrow32_consts(const TCGOp *x)
{
    const TCGOpDef *def = &tcg_op_defs[x->opc];

    for (int i = def->nb_oargs; i < def->nb_oargs + def->nb_iargs; i++) {
        TCGTemp *ts = arg_temp(x->args[i]);

        if (ts->kind == TEMP_CONST && ts->val != (int32_t)ts->val) {
            return false;
        }
    }
    return true;
}

/*
 * The op before @op that defines @t, if no op between them names @t or
 * @dst, faults, leaves the block or starts another guest insn: the def
 * may then write @dst itself.
 */
static TCGOp *narrow32_def(TCGOp *op, TCGTemp *t, TCGTemp *dst)
{
    TCGOp *prev = op;

    for (int n = 0; n < 16; n++) {
        const TCGOpDef *def;

        prev = QTAILQ_PREV(prev, link);
        if (!prev) {
            return NULL;
        }
        def = &tcg_op_defs[prev->opc];
        if (def->nb_oargs == 1 && arg_temp(prev->args[0]) == t) {
            return prev;
        }
        if (prev->opc == INDEX_op_insn_start || prev->opc == INDEX_op_call ||
            (def->flags & (TCG_OPF_BB_END | TCG_OPF_SIDE_EFFECTS |
                           TCG_OPF_CALL_CLOBBER)) ||
            op_uses_temp(prev, t) || op_uses_temp(prev, dst)) {
            return NULL;
        }
    }
    return NULL;
}

static void narrow32_pass(TCGContext *s)
{
    TCGOp *op, *next;
    GHashTable *shifts = narrow32_walk(s);

    QTAILQ_FOREACH_SAFE(op, &s->ops, link, next) {
        TCGOp *x = QTAILQ_PREV(op, link);
        TCGOp *mov = NULL;
        TCGTemp *t;

        if (op->opc != INDEX_op_extract || TCGOP_TYPE(op) != TCG_TYPE_I64 ||
            op->args[2] != 0 || op->args[3] != 32 || !x ||
            !(op->life & (DEAD_ARG << 1))) {
            continue;
        }
        t = arg_temp(op->args[1]);
        if (t->kind != TEMP_EBB && t->kind != TEMP_TB) {
            continue;
        }
        /*
         * Through a copy whose source dies there: mov t, u.  Neither t nor
         * the copy's result may have to reach memory (SYNC_ARG): a TB temp
         * read in a later block keeps its full value there.
         */
        if (x->opc == INDEX_op_mov && arg_temp(x->args[0]) == t &&
            (x->life & (DEAD_ARG << 1)) && !(x->life & SYNC_ARG)) {
            mov = x;
            t = arg_temp(mov->args[1]);
            x = QTAILQ_PREV(mov, link);
            if (!x || (t->kind != TEMP_EBB && t->kind != TEMP_TB)) {
                continue;
            }
        } else if (arg_temp(x->args[0]) != t) {
            /* Earlier, past ops that don't touch t or the destination. */
            x = narrow32_def(op, t, arg_temp(op->args[0]));
            if (!x) {
                continue;
            }
        }
        if (TCGOP_TYPE(x) != TCG_TYPE_I64 || (x->life & SYNC_ARG) ||
            !(narrow32_op(x) || (shifts && g_hash_table_contains(shifts, x))) ||
            arg_temp(x->args[0]) != t || !narrow32_consts(x) ||
            !tcg_op_supported(x->opc, TCG_TYPE_I32, 0)) {
            continue;
        }
        if (mov) {
            tcg_op_remove(s, mov);
        }
        TCGOP_TYPE(x) = TCG_TYPE_I32;
        x->args[0] = op->args[0];
        x->life = (x->life & ~(DEAD_ARG | SYNC_ARG)) |
                  (op->life & (DEAD_ARG | SYNC_ARG));
        x->output_pref[0] = op->output_pref[0];
        tcg_op_remove(s, op);
    }
    if (shifts) {
        g_hash_table_destroy(shifts);
    }
    narrow32_bypass(s);
}
#endif

#ifdef TCG_TARGET_SHL_ADD_LEA
/*
 * x-lean: shl t, a, $k feeding add r, t, b (or b, t), where t dies, is
 * lea r, b, a, k, 0: the host's add with a shifted operand.  The add may
 * be an I32 op (narrow32_pass): its low 32 bits depend on those of
 * (a << k) alone.
 */
static void shl_add_lea_pass(TCGContext *s)
{
    TCGOp *op, *next;

    QTAILQ_FOREACH_SAFE(op, &s->ops, link, next) {
        TCGOp *x = NULL, *lea;
        TCGTemp *t = NULL, *a, *other;
        TCGType type;
        unsigned k;
        int ti;

        if (op->opc != INDEX_op_add) {
            continue;
        }
        for (ti = 1; ti <= 2; ti++) {
            t = arg_temp(op->args[ti]);
            if ((t->kind == TEMP_EBB || t->kind == TEMP_TB) &&
                (op->life & (DEAD_ARG << ti)) &&
                arg_temp(op->args[3 - ti]) != t) {
                x = ldst_fold_def(s, op, t, INDEX_op_shl);
                if (x) {
                    break;
                }
            }
        }
        /* A TB temp's shifted value may have to reach memory too. */
        if (!x || (x->life & SYNC_ARG) ||
            arg_temp(x->args[2])->kind != TEMP_CONST) {
            continue;
        }
        type = TCGOP_TYPE(op);
        k = arg_temp(x->args[2])->val;
        a = arg_temp(x->args[1]);
        other = arg_temp(op->args[3 - ti]);
        if (k == 0 || k >= (type == TCG_TYPE_I32 ? 32 : 64) ||
            !TCG_TARGET_lea_sh_valid(type, k) ||
            !tcg_op_supported(INDEX_op_lea, type, 0) ||
            a->kind == TEMP_CONST || other->kind == TEMP_CONST || a == t) {
            continue;
        }
        lea = tcg_op_insert_before(s, op, INDEX_op_lea, type, 5);
        lea->args[0] = op->args[0];
        lea->args[1] = temp_arg(other);
        lea->args[2] = temp_arg(a);
        lea->args[3] = k;
        lea->args[4] = 0;
        lea->life = op->life & (DEAD_ARG | SYNC_ARG);
        lea->output_pref[0] = op->output_pref[0];
        if (op->life & (DEAD_ARG << (3 - ti))) {
            lea->life |= DEAD_ARG << 1;
        }
        if ((x->life & (DEAD_ARG << 1)) && a != other) {
            lea->life |= DEAD_ARG << 2;
        }
        tcg_op_remove(s, op);
        ldst_fold_remove(s, x, 2);
    }
}
#endif

/*
 * tcg_tblayout: whether control can continue from @op to the next op (a
 * goto_tb does while unlinked: its reset address is the next insn).
 */
static bool tb_layout_falls_through(const TCGOp *op)
{
    switch (op->opc) {
    case INDEX_op_br:
    case INDEX_op_exit_tb:
    case INDEX_op_goto_ptr:
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
    case INDEX_op_goto_tb_cold:
#endif
        return false;
    default:
        return true;
    }
}

/*
 * tcg_tblayout: move code emission between the hot part (the TB's own
 * buffer) and the chunk's cold part.
 */
static void tb_layout_switch(TCGContext *s, bool cold, tcg_insn_unit **hot,
                             tcg_insn_unit **cold_cur, void **hot_hw)
{
    if (cold) {
        *hot = s->code_ptr;
        *hot_hw = s->code_gen_highwater;
        s->code_ptr = *cold_cur;
        s->code_gen_highwater = (uint8_t *)s->lay_cold_end - TCG_HIGHWATER;
    } else {
        *cold_cur = s->code_ptr;
        s->code_ptr = *hot;
        s->code_gen_highwater = *hot_hw;
    }
    s->lay_cold_now = cold;
}

/*
 * Whether branch @op goes to a label with the classic contract, where the
 * boundary globals must be in their registers: not one that inherits the
 * allocator's state from @op, nor a region's (whose homes include them).
 * A branch out of the TB (ret_tb) counts as one too.
 */
static bool boundary_classic_target(TCGContext *s, const TCGOp *op)
{
    TCGLabel *l = op_branch_label(op);

    if (!l || !s->xblk) {
        return true;
    }
    if (l->xkind == XLBL_REGION) {
        return false;
    }
    if (l->xkind == XLBL_INHERIT && l->xbranch == op) {
        return op->opc == INDEX_op_br ? !l->live_in : !l->ft_state;
    }
    return true;
}

/*
 * tcg_goto_tb_cold: if goto_tb slot @n, just emitted, is the first insn at
 * a label that one conditional branch reaches, note that branch: linking
 * the slot links it too (tb_target_set_jmp_target).
 */
static void tcg_note_cond_link(TCGContext *s, int n)
{
#ifdef TCG_TARGET_HAS_COND_LINK
    TCGLabel *l = s->slot_label;
    TCGRelocation *r;

    if (!tcg_goto_tb_cold || !l || s->lay_cold_now ||
        s->gen_tb->jmp[n].insn_offset != s->slot_label_off) {
        return;
    }
    r = QSIMPLEQ_FIRST(&l->relocs);
    if (!r || QSIMPLEQ_NEXT(r, next) || !tcg_cond_link_reloc(r->type)) {
        return;
    }
    s->gen_tb->jmp[n].cond = tcg_ptr_byte_diff(r->ptr, s->code_buf) + 1;
#endif
}

/*
 * x-smc=check: the allocator's state of each global at the check's first
 * load, against the state that its branch to the stale label hands the
 * label (tcg_reg_alloc_cbranch: after its syncs, or the inherited
 * label's snapshot), where a fault of the check's reads resumes.  The
 * same state, or a register given up whose value memory also has, leaves
 * nothing for the skipped code to have done; anything else (a store, a
 * move, a load of a global) does not.
 */
static void tcg_smc_fault_snap(TCGContext *s)
{
    int n = s->nb_globals;

    s->smc_fault_snap = tcg_malloc(4 * n);
    for (int i = 0; i < n; i++) {
        TCGTemp *ts = &s->temps[i];

        s->smc_fault_snap[4 * i] = ts->val_type;
        s->smc_fault_snap[4 * i + 1] = ts->reg;
        s->smc_fault_snap[4 * i + 2] = ts->mem_coherent;
        s->smc_fault_snap[4 * i + 3] = ts->desc;
    }
    s->smc_fault_seen = 1;
}

static void tcg_smc_fault_compare(TCGContext *s)
{
    if (s->smc_fault_seen != 1) {
        s->smc_fault_unsafe = true;
    }
    for (int i = 0; s->smc_fault_seen == 1 && i < s->nb_globals; i++) {
        TCGTemp *ts = &s->temps[i];
        uint8_t *v = &s->smc_fault_snap[4 * i];

        if (ts->kind == TEMP_FIXED) {
            continue;
        }
        if (ts->desc != v[3]) {
            s->smc_fault_unsafe = true;
        } else if (v[0] == TEMP_VAL_MEM && ts->val_type == TEMP_VAL_MEM) {
            continue;
        } else if (ts->val_type == v[0] && ts->mem_coherent == v[2] &&
                   (ts->val_type != TEMP_VAL_REG || ts->reg == v[1])) {
            continue;
        } else if (!(v[0] == TEMP_VAL_REG && v[2] &&
                     ts->val_type == TEMP_VAL_MEM)) {
            /* Not a register given up whose value memory also has. */
            s->smc_fault_unsafe = true;
        }
    }
    s->smc_fault_seen = 2;
}

int tcg_gen_code(TCGContext *s, TranslationBlock *tb, uint64_t pc_start)
{
    int i, num_insns;
    const void *nzcv_start;
    TCGOp *op;
    /* tcg_tblayout: the cold part's cursor, saved hot state. */
    tcg_insn_unit *cold_start = NULL, *cold_cur = NULL, *hot = NULL;
    void *hot_hw = NULL;
    TCGOp *cold_first = NULL;
    bool cold_seen = false, ft = true;
    TCGTemp *ts;
    /* The last op was a call, whose return lands at the label after it. */
    bool after_call = false;

    /* A captured translation: this emission attempt's records. */
    s->cap_nrec = 0;
    s->cap_fail = 0;
    s->cap_kind = TCG_CAP_NONE;
    s->cap_adrp = 0;
    s->cap_cold = s->cap_cold_end = NULL;

    if (unlikely(qemu_loglevel_mask(CPU_LOG_TB_OP)
                 && qemu_log_in_addr_range(pc_start))) {
        FILE *logfile = qemu_log_trylock();
        if (logfile) {
            fprintf(logfile, "OP:\n");
            tcg_dump_ops(s, logfile, false);
            fprintf(logfile, "\n");
            qemu_log_unlock(logfile);
        }
    }

#ifdef CONFIG_DEBUG_TCG
    /* Ensure all labels referenced have been emitted.  */
    {
        TCGLabel *l;
        bool error = false;

        QSIMPLEQ_FOREACH(l, &s->labels, next) {
            if (unlikely(!l->present) && !QSIMPLEQ_EMPTY(&l->branches)) {
                qemu_log_mask(CPU_LOG_TB_OP,
                              "$L%d referenced but not present.\n", l->id);
                error = true;
            }
        }
        assert(!error);
    }
#endif

    /* Do not reuse any EBB that may be allocated within the TB. */
    tcg_temp_ebb_reset_freed(s);

    tcg_optimize(s);
    if (tcg_alignfold) {
        align_fold_pass(s);
    }
    /* It only removes stores. */
    if (tcg_dse) {
        if (s->op_facts & TCG_FACT_STORE) {
            dead_env_store_pass(s);
        } else {
            tcg_check_op_facts(s, TCG_FACT_STORE);
        }
    }

    s->goto_tb_cold = tcg_goto_tb_cold;
    if (tcg_goto_tb_cold) {
        goto_tb_cold_pass(s);
    }
    if (tcg_units) {
        region_stub_pass(s);
    }
    reachable_code_pass(s);
#ifdef TCG_TARGET_HAS_LDST_X
    /* ldst_fold_pass's zero index: no temp is made after liveness. */
    if (tcg_lean) {
        tcg_constant_internal(TCG_TYPE_I64, 0);
    }
#endif
    liveness_pass_0(s);
    s->xblk_region = false;
    s->nb_region_homes = 0;
    s->xblk = tcg_region && xblk_classify(s);
    s->xblk_pass = 1;
    s->xblk_home = NULL;
    if (s->xblk) {
        s->xblk_home = tcg_malloc(s->nb_temps);
        memset(s->xblk_home, -1, s->nb_temps);
    }
    if (s->xblk_region) {
        xblk_region_homes(s);
    }
    /*
     * Without an op computing from env or an env access over a pinned
     * vector global's bytes, pinned_alias_pass finds nothing to sync.
     */
    if (s->nb_pinned_vec) {
        if (s->op_facts & TCG_FACT_PINNED) {
            pinned_alias_pass(s);
        } else {
            tcg_check_op_facts(s, TCG_FACT_PINNED);
        }
    }
    liveness_pass_1(s);
    if (s->xblk_region) {
        /* One pass: region labels need no fixpoint. */
    } else if (s->xblk && xblk_select_loops(s)) {
        /* The loop's globals stay live across its back edge. */
        s->xblk_pass = 2;
        liveness_pass_1(s);
    } else {
        s->xblk_home = NULL;
    }

    if (s->nb_indirects > 0) {
        if (unlikely(qemu_loglevel_mask(CPU_LOG_TB_OP_IND)
                     && qemu_log_in_addr_range(pc_start))) {
            FILE *logfile = qemu_log_trylock();
            if (logfile) {
                fprintf(logfile, "OP before indirect lowering:\n");
                tcg_dump_ops(s, logfile, false);
                fprintf(logfile, "\n");
                qemu_log_unlock(logfile);
            }
        }

        /* Replace indirect temps with direct temps.  */
        if (liveness_pass_2(s)) {
            /* If changes were made, re-run liveness.  */
            la_find_globals(s);
            liveness_pass_1(s);
        }
    }

    if (s->nb_pinned) {
        pinned_fold_pass(s);
    }

#ifdef TCG_TARGET_HAS_LDST_X
    if (tcg_lean && s->addr_type == TCG_TYPE_I64 && tcg_target_ldst_x_ok()) {
        ldst_fold_pass(s);
    }
#endif
#ifdef TCG_TARGET_I32_OPS_ZEXT
    /* It narrows I64 brconds and extracts, and changes nothing else. */
    if (tcg_lean) {
        if (s->op_facts & TCG_FACT_NARROW32) {
            narrow32_pass(s);
        } else {
            tcg_check_op_facts(s, TCG_FACT_NARROW32);
        }
    }
#endif
#ifdef TCG_TARGET_SHL_ADD_LEA
    /* It acts only at an add fed by a shl by a constant. */
    if (tcg_lean) {
        if (s->op_facts & TCG_FACT_SHL) {
            shl_add_lea_pass(s);
        } else {
            tcg_check_op_facts(s, TCG_FACT_SHL);
        }
    }
#endif
    if (tcg_lean) {
        /* Again, for the ops the passes above made; any global. */
        pinned_fold_pass(s);
    }

    if (unlikely(qemu_loglevel_mask(CPU_LOG_TB_OP_OPT)
                 && qemu_log_in_addr_range(pc_start))) {
        FILE *logfile = qemu_log_trylock();
        if (logfile) {
            fprintf(logfile, "OP after optimization and liveness analysis:\n");
            tcg_dump_ops(s, logfile, true);
            fprintf(logfile, "\n");
            qemu_log_unlock(logfile);
        }
    }

    s->tlb_pin_ofs = 0;
    s->tlb_pin_idx = -1;
#ifdef TCG_TARGET_HAS_TLB_PIN
    if (tcg_use_softmmu && tcg_tlbpin) {
        tlb_pin_pass(s);
    }
#endif

    /* Initialize goto_tb jump offsets. */
    for (int n = 0; n < tb->nb_slots; n++) {
        tb->jmp[n].reset_offset = TB_JMP_OFFSET_INVALID;
        tb->jmp[n].insn_offset = TB_JMP_OFFSET_INVALID;
        tb->jmp[n].cond = 0;
        tb->jmp[n].dead = 0;
        tb->jmp[n].key = n < ARRAY_SIZE(s->slot_key) ? s->slot_key[n] : 0;
    }
    tb->jmp_call = 0;
    tb->jmp_cold = 0;
    tb->jmp_far = 0;
    s->slot_label = NULL;
    memset(s->call_tb_reset, 0, sizeof(s->call_tb_reset));

    /*
     * tcg_tblayout: code from the first cold label after the TB's last
     * guest insn goes to the cold part, a label at a time: a cold label's
     * code there, another label's back in the TB.
     */
    s->lay_cold_now = false;
    if (s->lay_on && !s->lay_retry) {
        cold_start = cold_cur = s->lay_cold;
        QTAILQ_FOREACH_REVERSE(op, &s->ops, link) {
            if (op->opc == INDEX_op_insn_start) {
                break;
            }
            if (op->opc == INDEX_op_set_label &&
                arg_label(op->args[0])->cold) {
                cold_first = op;
            }
        }
#ifdef CONFIG_DEBUG_TCG
        {
            TCGOp *fwd = NULL;

            QTAILQ_FOREACH(op, &s->ops, link) {
                if (op->opc == INDEX_op_insn_start) {
                    fwd = NULL;
                } else if (op->opc == INDEX_op_set_label && !fwd &&
                           arg_label(op->args[0])->cold) {
                    fwd = op;
                }
            }
            tcg_debug_assert(fwd == cold_first);
        }
#endif
    }

    tcg_reg_alloc_start(s);

    /*
     * Reset the buffer pointers when restarting after overflow.
     * TODO: Move this into translate-all.c with the rest of the
     * buffer management.  Having only this done here is confusing.
     */
    s->code_buf = tcg_splitwx_to_rw(tb->tc.ptr);
    s->code_ptr = s->code_buf;
    s->data_gen_ptr = NULL;

    QSIMPLEQ_INIT(&s->ldst_labels);
    s->pool_labels = NULL;

    s->gen_insn_data =
        tcg_malloc(sizeof(uint64_t) * s->gen_tb->icount * INSN_START_WORDS);

    tcg_out_tb_start(s);

    num_insns = -1;
    s->gen_cur_insn = -1;
    s->carry_live = false;
    s->nzcv_valid = false;
    s->nb_nzcv_pend = 0;
    s->xblk_ft = true;          /* the TB's entry falls into its first op */
    s->smc_fault_seen = 0;
    s->smc_fault_unsafe = false;
    QTAILQ_FOREACH(op, &s->ops, link) {
        TCGOpcode opc = op->opc;

        if (unlikely(s->smc_fault_base) && s->smc_fault_seen == 0 &&
            tcg_op_defs[opc].nb_oargs == 1 &&
            tcg_op_defs[opc].nb_iargs == 1 &&
            arg_temp(op->args[1]) == s->smc_fault_base) {
            tcg_smc_fault_snap(s);
        }

        if (op == cold_first) {
            cold_seen = true;
        }
        /* Not at a label that the code before it falls into. */
        if (cold_seen && opc == INDEX_op_set_label && !ft &&
            arg_label(op->args[0])->cold != s->lay_cold_now) {
            tb_layout_switch(s, !s->lay_cold_now, &hot, &cold_cur, &hot_hw);
        }
        ft = tb_layout_falls_through(op);
        nzcv_start = s->code_ptr;

        switch (opc) {
        case INDEX_op_extrl_i64_i32:
            /*
             * If TCG_TYPE_I32 is represented in some canonical form,
             * e.g. zero or sign-extended, then emit as a unary op.
             * Otherwise we can treat this as a plain move.
             * If the output dies, treat this as a plain move, because
             * this will be implemented with a store.
             */
            if (TCG_TARGET_HAS_extr_i64_i32) {
                TCGLifeData arg_life = op->life;
                if (!IS_DEAD_ARG(0)) {
                    goto do_default;
                }
            }
            /* fall through */
        case INDEX_op_mov:
        case INDEX_op_mov_vec:
            tcg_reg_alloc_mov(s, op);
            break;
        case INDEX_op_dup_vec:
            tcg_reg_alloc_dup(s, op);
            break;
        case INDEX_op_extract_vec:
            if (!tcg_reg_alloc_extract_mem(s, op)) {
                goto do_default;
            }
            break;
        case INDEX_op_flags_use:
            break;
        case INDEX_op_insn_start:
            assert_carry_dead(s);
            if (num_insns >= 0) {
                size_t off = tcg_current_code_size(s);
                s->gen_insn_end_off[num_insns] = off;
                /* Assert that we do not overflow our stored offset.  */
                assert(s->gen_insn_end_off[num_insns] == off);
            } else {
                s->insn0_off = tcg_current_code_size(s);
            }
            num_insns++;
            s->gen_cur_insn = num_insns;
            for (i = 0; i < INSN_START_WORDS; ++i) {
                s->gen_insn_data[num_insns * INSN_START_WORDS + i] =
                    tcg_get_insn_start_param(op, i);
            }
            break;
        case INDEX_op_discard:
            ts = arg_temp(op->args[0]);
            if (ts->boundary) {
                /* Not part of the front end's state: any value will do. */
                s->boundary_undef |= 1u << (ts->boundary - 1);
            }
            temp_dead(s, ts);
            break;
        case INDEX_op_set_label:
            {
                TCGLabel *l = arg_label(op->args[0]);
                bool inherit = s->xblk && l->xkind == XLBL_INHERIT && l->snap;
                bool region = s->xblk && l->xkind == XLBL_REGION;

                /*
                 * Fallen into, a classic label takes the boundary globals
                 * in their registers; not after a call, whose return
                 * lands here with them.  Their discard marks come with the
                 * allocator's state of an inherited label.
                 */
                if (s->boundary_in && s->xblk_ft && !after_call &&
                    !inherit && !region) {
                    tcg_reg_alloc_boundary_place(s);
                }
                s->boundary_undef = 0;
                if (inherit) {
                    xblk_restore(s, l->snap);
                    tcg_out_label(s, l);
                    xblk_obligations(s, l->live_in);
                    break;
                }
                if (region) {
                    if (s->xblk_ft) {
                        xblk_region_place(s, l);
                    }
                    tcg_out_label(s, l);
                    xblk_region_canon(s, l);
                    break;
                }
                tcg_reg_alloc_bb_end(s, s->reserved_regs);
                if (s->boundary_in) {
                    tcg_reg_alloc_boundary_home(s);
                }
                if (s->xblk && l->xkind == XLBL_LOOP && l->nb_loopregs) {
                    xblk_loop_entry(s, l);
                }
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
                if (l->cold_slot) {
                    tcg_out_goto_tb_tramp(s, l->cold_slot - 1);
                }
#endif
                tcg_out_label(s, l);
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
                if (l->cold_slot) {
                    tcg_out_goto_tb_land(s);
                }
#endif
            }
            break;
        case INDEX_op_call:
            assert_carry_dead(s);
            tcg_reg_alloc_call(s, op);
            break;
        case INDEX_op_boundary_in:
            /* The first of a group imports them all. */
            if (arg_temp(op->args[0]) == s->boundary[0]) {
                tcg_reg_alloc_boundary_in(s, op);
            }
            break;
        case INDEX_op_exit_tb:
            if (s->chain_dead_used) {
                tcg_reg_alloc_chain_store(s, true);
            }
            if (s->boundary_in) {
                tcg_reg_alloc_boundary_place(s);
            }
            tcg_out_exit_tb(s, op->args[0]);
            break;
        case INDEX_op_goto_tb:
            if (s->chain_dead_used) {
                tcg_reg_alloc_chain_store(s, true);
            }
            if (s->boundary_in) {
                tcg_reg_alloc_boundary_place(s);
            }
            tcg_out_goto_tb(s, op->args[0]);
            break;
        case INDEX_op_goto_tb_dead:
            tcg_reg_alloc_chain_store(s, false);
            s->gen_tb->jmp[op->args[1]].dead = op->args[0] + 1;
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
            if (s->goto_tb_cold) {
                /* One insn, a NOP while unlinked. */
                tcg_out_goto_tb_next(s, op->args[0]);
                break;
            }
#endif
            tcg_out_goto_tb(s, op->args[0]);
            tcg_note_cond_link(s, op->args[0]);
            break;
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
        case INDEX_op_goto_tb_cold:
            if (s->chain_dead_used) {
                tcg_reg_alloc_chain_store(s, true);
            }
            if (s->boundary_in) {
                tcg_reg_alloc_boundary_place(s);
            }
            tcg_debug_assert(op->args[0] < ARRAY_SIZE(s->call_tb_reset));
            s->call_tb_reset[op->args[0]] = arg_label(op->args[1]);
            arg_label(op->args[1])->cold_slot = op->args[0] + 1;
            tcg_out_goto_tb_cold(s, op->args[0]);
            tcg_note_cond_link(s, op->args[0]);
            break;
#endif
#ifdef TCG_TARGET_HAS_RETSTACK
        case INDEX_op_call_tb:
            if (s->boundary_in) {
                tcg_reg_alloc_boundary_place(s);
            }
            tcg_debug_assert(op->args[0] < ARRAY_SIZE(s->call_tb_reset));
            s->call_tb_reset[op->args[0]] = arg_label(op->args[1]);
#ifdef TCG_TARGET_HAS_GOTO_TB_COLD
            /* A trampoline before the reset label, to a TB out of range. */
            arg_label(op->args[1])->cold_slot = op->args[0] + 1;
#endif
            tcg_out_call_tb(s, op->args[0]);
            break;
#endif
        case INDEX_op_br:
            {
                TCGLabel *l = arg_label(op->args[0]);
                bool x = s->xblk && l->xbranch == op;

                if (s->boundary_in && boundary_classic_target(s, op)) {
                    tcg_reg_alloc_boundary_place(s);
                }
                if (s->xblk && l->xkind == XLBL_REGION) {
                    xblk_region_place(s, l);
                } else if (x && l->xkind == XLBL_INHERIT && l->live_in) {
                    l->snap = xblk_snap(s);
                } else if (x && l->xkind == XLBL_LOOP && l->nb_loopregs) {
                    /* The boundary globals' registers stay out of it. */
                    TCGRegSet keep = s->reserved_regs;

                    for (int k = 0; s->boundary_in && k < s->nb_boundary;
                         k++) {
                        tcg_regset_set_reg(s->reserved_regs,
                                           temp_boundary_reg(s->boundary[k]));
                    }
                    xblk_loop_back(s, l);
                    s->reserved_regs = keep;
                }
                tcg_out_br(s, l);
                if (s->xblk) {
                    xblk_forget(s);
                }
            }
            break;
        case INDEX_op_mb:
            tcg_out_mb(s, op->args[0]);
            break;
        case INDEX_op_spin_hint:
            tcg_out_spin_hint(s);
            break;
#ifdef TCG_TARGET_HAS_SMC_STORE_TEST
        case INDEX_op_smc_check:
            tcg_reg_alloc_smc_check(s, op);
            break;
#endif
        case INDEX_op_ret_cancel:
            tcg_out_ret_cancel(s);
            break;
        default:
        do_default:
            /* Sanity check that we've not introduced any unhandled opcodes. */
            tcg_debug_assert(tcg_op_supported(opc, TCGOP_TYPE(op),
                                              TCGOP_FLAGS(op) &
                                              ~TCGOP_LDST_EXACT));
            /* Note: in order to speed up the code, it would be much
               faster to have specialized register allocator functions for
               some common argument patterns */
            if (s->boundary_in &&
                ((tcg_op_defs[opc].flags & TCG_OPF_BB_EXIT) ||
                 ((tcg_op_defs[opc].flags & TCG_OPF_COND_BRANCH) &&
                  boundary_classic_target(s, op)))) {
                /* In their registers, which the op mustn't take. */
                TCGRegSet keep = s->reserved_regs;

                tcg_reg_alloc_boundary_place(s);
                for (int k = 0; k < s->nb_boundary; k++) {
                    tcg_regset_set_reg(s->reserved_regs,
                                       temp_boundary_reg(s->boundary[k]));
                }
                tcg_reg_alloc_op(s, op);
                s->reserved_regs = keep;
                break;
            }
            tcg_reg_alloc_op(s, op);
            break;
        }
        if (tcg_nzcv && !tcg_nzcv_check(s, op, nzcv_start, s->code_ptr)) {
            i = -5;
            goto fail;
        }
        if (unlikely(s->smc_fault_unsafe)) {
            i = -6;
            goto fail;
        }
        if (opc == INDEX_op_set_label && !s->lay_cold_now) {
            TCGLabel *l = arg_label(op->args[0]);

            /* Where the label is: an inherited label's stores may follow. */
            s->slot_label = l;
            s->slot_label_off = tcg_ptr_byte_diff(l->u.value_ptr,
                                    tcg_splitwx_to_rx(s->code_buf));
        }
        s->xblk_ft = op_falls_through(op);
        after_call = opc == INDEX_op_call_tb || opc == INDEX_op_call_ptr;
        if (s->boundary_undef) {
            tcg_boundary_undef_update(s, op);
        }
        /* Test for (pending) buffer overflow.  The assumption is that any
           one operation beginning below the high water mark cannot overrun
           the buffer completely.  Thus we can test for overflow after
           generating code without having to check during generation.  */
        if (unlikely((void *)s->code_ptr > s->code_gen_highwater)) {
            i = -1;
            goto fail;
        }
        /* Test for TB overflow, as seen by gen_insn_end_off.  */
        if (unlikely(!s->lay_cold_now &&
                     tcg_current_code_size(s) > UINT16_MAX)) {
            i = -2;
            goto fail;
        }
    }
    assert_carry_dead(s);
    if (s->lay_cold_now) {
        tb_layout_switch(s, false, &hot, &cold_cur, &hot_hw);
    }
    if (unlikely(s->smc_fault_label && s->smc_fault_seen != 2)) {
        /* The check's ops weren't found as emitted: don't rely on it. */
        i = -6;
        goto fail;
    }

    tcg_debug_assert(num_insns + 1 == s->gen_tb->icount);
    s->gen_insn_end_off[num_insns] = tcg_current_code_size(s);

    /* Generate TB finalization at the end of block */
#ifdef TCG_TARGET_HAS_TBLAYOUT
    if (s->lay_on && !s->lay_retry && !QSIMPLEQ_EMPTY(&s->ldst_labels)) {
        TCGLabelQemuLdst *lb;

        /*
         * tcg_tblayout: the qemu_ld/st slow paths in the cold part, each
         * reached through a branch after the TB's last guest insn.
         */
        QSIMPLEQ_FOREACH(lb, &s->ldst_labels, next) {
            if (!tcg_out_ldst_veneer(s, lb)) {
                i = -2;
                goto fail;
            }
        }
        tb_layout_switch(s, true, &hot, &cold_cur, &hot_hw);
        i = tcg_out_ldst_finalize(s);
        tb_layout_switch(s, false, &hot, &cold_cur, &hot_hw);
    } else
#endif
    {
        i = tcg_out_ldst_finalize(s);
    }
    if (i < 0) {
        goto fail;
    }
    i = tcg_out_pool_finalize(s);
    if (i < 0) {
        goto fail;
    }
    if (!tcg_resolve_relocs(s)) {
        i = -2;
        goto fail;
    }
    if (hot) {
        s->cap_cold = cold_start;
        s->cap_cold_end = cold_cur;
        /* tcg_tblayout: the cold part's new cursor; flushed with the hot. */
        s->lay_cold = (void *)ROUND_UP((uintptr_t)cold_cur, 16);
    }

    /* A call_tb or goto_tb_cold slot, while unlinked, leads to its label. */
    for (int n = 0; n < tb->nb_slots; n++) {
        TCGLabel *l = s->call_tb_reset[n];

        if (l) {
            tcg_debug_assert(l->has_value);
            tb->jmp[n].reset_offset =
                tcg_ptr_byte_diff(l->u.value_ptr,
                                  tcg_splitwx_to_rx(s->code_buf));
        }
    }

#ifndef CONFIG_TCG_INTERPRETER
    /* flush instruction cache: the TB's code, and its cold part if any */
    flush_idcache_range2((uintptr_t)tcg_splitwx_to_rx(s->code_buf),
                         (uintptr_t)s->code_buf,
                         tcg_ptr_byte_diff(s->code_ptr, s->code_buf),
                         (uintptr_t)tcg_splitwx_to_rx(cold_start),
                         (uintptr_t)cold_start,
                         hot ? tcg_ptr_byte_diff(cold_cur, cold_start) : 0);
#endif

    return tcg_current_code_size(s);

 fail:
    if (s->lay_cold_now) {
        tb_layout_switch(s, false, &hot, &cold_cur, &hot_hw);
    }
    if (s->lay_on && i == -1) {
        /* The chunk's hot or cold part is full: the next chunk. */
        s->lay_hot_end = s->lay_chunk;
    }
    if (i == -5) {
        /* A reader's flags changed: the same TB again without them. */
        s->nzcv_retry = true;
        return -5;
    }
    if (i == -6) {
        /* The code check's faults can't resume at its stale label. */
        s->smc_fault_retry = true;
        return -6;
    }
    if (hot && i == -2) {
        /*
         * Code in one part that can't reach the other: the same TB again
         * without cold code (tb_gen_code doesn't halve it for this).
         */
        s->lay_retry = true;
        return -4;
    }
    return i;
}

#ifdef ELF_HOST_MACHINE
/* In order to use this feature, the backend needs to do three things:

   (1) Define ELF_HOST_MACHINE to indicate both what value to
       put into the ELF image and to indicate support for the feature.

   (2) Define tcg_register_jit.  This should create a buffer containing
       the contents of a .debug_frame section that describes the post-
       prologue unwind info for the tcg machine.

   (3) Call tcg_register_jit_int, with the constructed .debug_frame.
*/

/* Begin GDB interface.  THE FOLLOWING MUST MATCH GDB DOCS.  */
typedef enum {
    JIT_NOACTION = 0,
    JIT_REGISTER_FN,
    JIT_UNREGISTER_FN
} jit_actions_t;

struct jit_code_entry {
    struct jit_code_entry *next_entry;
    struct jit_code_entry *prev_entry;
    const void *symfile_addr;
    uint64_t symfile_size;
};

struct jit_descriptor {
    uint32_t version;
    uint32_t action_flag;
    struct jit_code_entry *relevant_entry;
    struct jit_code_entry *first_entry;
};

void __jit_debug_register_code(void) __attribute__((noinline));
void __jit_debug_register_code(void)
{
    asm("");
}

/* Must statically initialize the version, because GDB may check
   the version before we can set it.  */
struct jit_descriptor __jit_debug_descriptor = { 1, 0, 0, 0 };

/* End GDB interface.  */

static int find_string(const char *strtab, const char *str)
{
    const char *p = strtab + 1;

    while (1) {
        if (strcmp(p, str) == 0) {
            return p - strtab;
        }
        p += strlen(p) + 1;
    }
}

static void tcg_register_jit_int(const void *buf_ptr, size_t buf_size,
                                 const void *debug_frame,
                                 size_t debug_frame_size)
{
    struct __attribute__((packed)) DebugInfo {
        uint32_t  len;
        uint16_t  version;
        uint32_t  abbrev;
        uint8_t   ptr_size;
        uint8_t   cu_die;
        uint16_t  cu_lang;
        uintptr_t cu_low_pc;
        uintptr_t cu_high_pc;
        uint8_t   fn_die;
        char      fn_name[16];
        uintptr_t fn_low_pc;
        uintptr_t fn_high_pc;
        uint8_t   cu_eoc;
    };

    struct ElfImage {
        ElfW(Ehdr) ehdr;
        ElfW(Phdr) phdr;
        ElfW(Shdr) shdr[7];
        ElfW(Sym)  sym[2];
        struct DebugInfo di;
        uint8_t    da[24];
        char       str[80];
    };

    struct ElfImage *img;

    static const struct ElfImage img_template = {
        .ehdr = {
            .e_ident[EI_MAG0] = ELFMAG0,
            .e_ident[EI_MAG1] = ELFMAG1,
            .e_ident[EI_MAG2] = ELFMAG2,
            .e_ident[EI_MAG3] = ELFMAG3,
            .e_ident[EI_CLASS] = ELF_CLASS,
            .e_ident[EI_DATA] = ELF_DATA,
            .e_ident[EI_VERSION] = EV_CURRENT,
            .e_type = ET_EXEC,
            .e_machine = ELF_HOST_MACHINE,
            .e_version = EV_CURRENT,
            .e_phoff = offsetof(struct ElfImage, phdr),
            .e_shoff = offsetof(struct ElfImage, shdr),
            .e_ehsize = sizeof(ElfW(Shdr)),
            .e_phentsize = sizeof(ElfW(Phdr)),
            .e_phnum = 1,
            .e_shentsize = sizeof(ElfW(Shdr)),
            .e_shnum = ARRAY_SIZE(img->shdr),
            .e_shstrndx = ARRAY_SIZE(img->shdr) - 1,
#ifdef ELF_HOST_FLAGS
            .e_flags = ELF_HOST_FLAGS,
#endif
#ifdef ELF_OSABI
            .e_ident[EI_OSABI] = ELF_OSABI,
#endif
        },
        .phdr = {
            .p_type = PT_LOAD,
            .p_flags = PF_X,
        },
        .shdr = {
            [0] = { .sh_type = SHT_NULL },
            /* Trick: The contents of code_gen_buffer are not present in
               this fake ELF file; that got allocated elsewhere.  Therefore
               we mark .text as SHT_NOBITS (similar to .bss) so that readers
               will not look for contents.  We can record any address.  */
            [1] = { /* .text */
                .sh_type = SHT_NOBITS,
                .sh_flags = SHF_EXECINSTR | SHF_ALLOC,
            },
            [2] = { /* .debug_info */
                .sh_type = SHT_PROGBITS,
                .sh_offset = offsetof(struct ElfImage, di),
                .sh_size = sizeof(struct DebugInfo),
            },
            [3] = { /* .debug_abbrev */
                .sh_type = SHT_PROGBITS,
                .sh_offset = offsetof(struct ElfImage, da),
                .sh_size = sizeof(img->da),
            },
            [4] = { /* .debug_frame */
                .sh_type = SHT_PROGBITS,
                .sh_offset = sizeof(struct ElfImage),
            },
            [5] = { /* .symtab */
                .sh_type = SHT_SYMTAB,
                .sh_offset = offsetof(struct ElfImage, sym),
                .sh_size = sizeof(img->sym),
                .sh_info = 1,
                .sh_link = ARRAY_SIZE(img->shdr) - 1,
                .sh_entsize = sizeof(ElfW(Sym)),
            },
            [6] = { /* .strtab */
                .sh_type = SHT_STRTAB,
                .sh_offset = offsetof(struct ElfImage, str),
                .sh_size = sizeof(img->str),
            }
        },
        .sym = {
            [1] = { /* code_gen_buffer */
                .st_info = ELF_ST_INFO(STB_GLOBAL, STT_FUNC),
                .st_shndx = 1,
            }
        },
        .di = {
            .len = sizeof(struct DebugInfo) - 4,
            .version = 2,
            .ptr_size = sizeof(void *),
            .cu_die = 1,
            .cu_lang = 0x8001,  /* DW_LANG_Mips_Assembler */
            .fn_die = 2,
            .fn_name = "code_gen_buffer"
        },
        .da = {
            1,          /* abbrev number (the cu) */
            0x11, 1,    /* DW_TAG_compile_unit, has children */
            0x13, 0x5,  /* DW_AT_language, DW_FORM_data2 */
            0x11, 0x1,  /* DW_AT_low_pc, DW_FORM_addr */
            0x12, 0x1,  /* DW_AT_high_pc, DW_FORM_addr */
            0, 0,       /* end of abbrev */
            2,          /* abbrev number (the fn) */
            0x2e, 0,    /* DW_TAG_subprogram, no children */
            0x3, 0x8,   /* DW_AT_name, DW_FORM_string */
            0x11, 0x1,  /* DW_AT_low_pc, DW_FORM_addr */
            0x12, 0x1,  /* DW_AT_high_pc, DW_FORM_addr */
            0, 0,       /* end of abbrev */
            0           /* no more abbrev */
        },
        .str = "\0" ".text\0" ".debug_info\0" ".debug_abbrev\0"
               ".debug_frame\0" ".symtab\0" ".strtab\0" "code_gen_buffer",
    };

    /* We only need a single jit entry; statically allocate it.  */
    static struct jit_code_entry one_entry;

    uintptr_t buf = (uintptr_t)buf_ptr;
    size_t img_size = sizeof(struct ElfImage) + debug_frame_size;
    DebugFrameHeader *dfh;

    img = g_malloc(img_size);
    *img = img_template;

    img->phdr.p_vaddr = buf;
    img->phdr.p_paddr = buf;
    img->phdr.p_memsz = buf_size;

    img->shdr[1].sh_name = find_string(img->str, ".text");
    img->shdr[1].sh_addr = buf;
    img->shdr[1].sh_size = buf_size;

    img->shdr[2].sh_name = find_string(img->str, ".debug_info");
    img->shdr[3].sh_name = find_string(img->str, ".debug_abbrev");

    img->shdr[4].sh_name = find_string(img->str, ".debug_frame");
    img->shdr[4].sh_size = debug_frame_size;

    img->shdr[5].sh_name = find_string(img->str, ".symtab");
    img->shdr[6].sh_name = find_string(img->str, ".strtab");

    img->sym[1].st_name = find_string(img->str, "code_gen_buffer");
    img->sym[1].st_value = buf;
    img->sym[1].st_size = buf_size;

    img->di.cu_low_pc = buf;
    img->di.cu_high_pc = buf + buf_size;
    img->di.fn_low_pc = buf;
    img->di.fn_high_pc = buf + buf_size;

    dfh = (DebugFrameHeader *)(img + 1);
    memcpy(dfh, debug_frame, debug_frame_size);
    dfh->fde.func_start = buf;
    dfh->fde.func_len = buf_size;

#ifdef DEBUG_JIT
    /* Enable this block to be able to debug the ELF image file creation.
       One can use readelf, objdump, or other inspection utilities.  */
    {
        g_autofree char *jit = g_strdup_printf("%s/qemu.jit", g_get_tmp_dir());
        FILE *f = fopen(jit, "w+b");
        if (f) {
            if (fwrite(img, img_size, 1, f) != img_size) {
                /* Avoid stupid unused return value warning for fwrite.  */
            }
            fclose(f);
        }
    }
#endif

    one_entry.symfile_addr = img;
    one_entry.symfile_size = img_size;

    __jit_debug_descriptor.action_flag = JIT_REGISTER_FN;
    __jit_debug_descriptor.relevant_entry = &one_entry;
    __jit_debug_descriptor.first_entry = &one_entry;
    __jit_debug_register_code();
}
#else
/* No support for the feature.  Provide the entry point expected by exec.c,
   and implement the internal function we declared earlier.  */

static void tcg_register_jit_int(const void *buf, size_t size,
                                 const void *debug_frame,
                                 size_t debug_frame_size)
{
}

void tcg_register_jit(const void *buf, size_t buf_size)
{
}
#endif /* ELF_HOST_MACHINE */

#if !TCG_TARGET_MAYBE_vec
void tcg_expand_vec_op(TCGOpcode o, TCGType t, unsigned e, TCGArg a0, ...)
{
    g_assert_not_reached();
}
#endif

#include "tcg-cache.c.inc"
#ifdef CONFIG_USER_ONLY
#include "tcg-cache-pack.c.inc"
#endif
#include "tcg-cache-file.c.inc"
#ifdef CONFIG_USER_ONLY
#include "tcg-cache-images.c.inc"
#endif
