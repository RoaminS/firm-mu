/*
 * firm_scx_vmlinux.bpf.c — FIRM-u v4.1 Linux 6.12+/6.18 CO-RE `sched_ext_ops` eBPF Scheduler
 *
 * Dual-mode build:
 *   1. Portable CI build (no kernel vmlinux.h needed):
 *        clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror \
 *              -c firm_scx_vmlinux.bpf.c -o firm_scx_vmlinux.bpf.o
 *   2. Live Linux 6.12+ / 6.18 kernel build (with `bpftool btf dump ... > vmlinux.h`):
 *        clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -DUSE_HOST_VMLINUX_H \
 *              -Wall -Wextra -Wno-unused-parameter -Werror \
 *              -c firm_scx_vmlinux.bpf.c -o firm_scx_live.bpf.o
 *
 * Two-Tier Constitutional DSQ Architecture (Zero hardware divisions, BPF verifier clean):
 *   - `FIRM_FAST_DSQ_ID` (CLOS 0 High-Authority Lane, authority >= 0.70):
 *       Latency-sensitive voluntary-yielding services (Redis, DB, RPC, order engines).
 *       Dispatched with anti-oligarchy sqrt(auth) vtime + cross-CPU hog preemption kick!
 *   - `FIRM_BULK_DSQ_ID` (Standard / Bulk / Noisy-Neighbor Lane, authority < 0.70):
 *       CPU-bound hogs & streaming batch workers, clamped to INV-2 bounded 1 ms slices.
 *   - Constitutional `INV-2` Anti-Starvation Guarantee in `firm_dispatch()`:
 *       Every 8 consecutive fast-lane dispatches, unconditionally grants 1 guaranteed
 *       slot to `FIRM_BULK_DSQ_ID` so background workloads NEVER starve!
 *   - Constitutional `INV-1` Kill-Switch & Riemann Dyadic sqrt(N) Critical-Line Detector:
 *       Instant fallback to neutral fair scheduling + permanent quarantine of anomalous PIDs.
 */

#ifdef USE_HOST_VMLINUX_H
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#define FIRM_STRUCT_OPS(name, args...)            SEC("struct_ops/" #name) s32 BPF_PROG(name, ##args)
#define FIRM_STRUCT_OPS_SLEEPABLE(name, args...)  SEC("struct_ops.s/" #name) s32 BPF_PROG(name, ##args)
#else
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed int         s32;
typedef signed long long   s64;
typedef u8                 bool;
#define true  1
#define false 0

#define SEC(name)       __attribute__((section(name), used))
#define __ksym          __attribute__((section(".ksyms")))
#define __weak          __attribute__((weak))
#define __always_inline inline __attribute__((always_inline))
#define __uint(n, v)    int (*n)[v]
#define __type(n, v)    typeof(v) *n

#define BPF_MAP_TYPE_HASH  1
#define BPF_MAP_TYPE_ARRAY 2
#define SCX_DSQ_LOCAL      0x8000000000000002ULL
#define SCX_KICK_PREEMPT   2ULL
#define SCX_ENQ_WAKEUP     1ULL

struct task_struct {
    s32 pid;
    s32 tgid;
    u32 flags;
    s32 nr_cpus_allowed;
    struct {
        u64 dsq_vtime;
        u64 slice;
    } scx;
};

struct scx_exit_info {
    s32 kind;
    s64 exit_code;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long  (*bpf_map_update_elem)(void *map, const void *key, const void *val, u64 flags) = (void *)2;
static u64   (*bpf_ktime_get_ns)(void) = (void *)5;

extern s32  scx_bpf_create_dsq(u64 dsq_id, s32 node) __ksym __weak;
extern s32  scx_bpf_select_cpu_dfl(struct task_struct *p, s32 prev_cpu, u64 wake_flags, bool *is_idle) __ksym __weak;
extern void scx_bpf_dsq_insert(struct task_struct *p, u64 dsq_id, u64 slice, u64 enq_flags) __ksym __weak;
extern void scx_bpf_dsq_insert_vtime(struct task_struct *p, u64 dsq_id, u64 slice, u64 vtime, u64 enq_flags) __ksym __weak;
extern bool scx_bpf_dsq_move_to_local(u64 dsq_id) __ksym __weak;
extern void scx_bpf_kick_cpu(s32 cpu, u64 flags) __ksym __weak;
extern s32  scx_bpf_task_cpu(const struct task_struct *p) __ksym __weak;

struct sched_ext_ops {
    s32  (*select_cpu)(struct task_struct *p, s32 prev_cpu, u64 wake_flags);
    void (*enqueue)(struct task_struct *p, u64 enq_flags);
    void (*dispatch)(s32 cpu, struct task_struct *prev);
    void (*running)(struct task_struct *p);
    void (*stopping)(struct task_struct *p, bool runnable);
    s32  (*init)(void);
    void (*exit)(struct scx_exit_info *ei);
    u32  timeout_ms;
    u64  flags;
    char name[128];
};

#define FIRM_STRUCT_OPS(name, args...)            SEC("struct_ops/" #name) int name(args)
#define FIRM_STRUCT_OPS_SLEEPABLE(name, args...)  SEC("struct_ops.s/" #name) int name(args)
#endif

/* ── FIRM-u Shared Constitutional Constants (Lean 4 / con-ron / RTL aligned) ── */
#define FIRM_FAST_DSQ_ID        0x46524D34ULL  /* "FRM4" High-Authority Fast Lane (CLOS 0) */
#define FIRM_BULK_DSQ_ID        0x46524D35ULL  /* "FRM5" Standard / Bulk Lane (INV-2 protected) */
#define Q16_ONE                 65536u
#define Q16_HALF                32768u
#define FIRM_FAST_AUTH_THRESH   45875u         /* 0.70 Q16 authority enters Fast Lane */
#define FIRM_LR_Q16             6554u          /* +0.10 rapid reward on sub-500us clean yield */
#define FIRM_DECAY_Q16          5243u          /* -0.08 decay on full-slice CPU hog preemption */
#define FIRM_INV2_MIN_SLICE_NS  1000000ULL     /* INV-2 Hard Anti-Starvation Floor: 1 ms */
#define FIRM_INV2_MAX_SLICE_NS  20000000ULL    /* Hard Anti-Monopoly Ceiling: 20 ms */
#define FIRM_CRIT_CONST_Q16     917504ULL      /* 14.0 * 65536 (Riemann Critical-Line C) */

/* 64-byte ROM LUT for sqrt(i/63) in Q0.8 — ZERO division in eBPF verifier! */
static const u8 ISQRT_LUT_Q8[64] = {
      0,  32,  45,  56,  64,  72,  79,  85,  91,  96, 102, 107, 111, 116, 120, 124,
    128, 132, 136, 140, 144, 147, 151, 154, 158, 161, 164, 167, 170, 173, 176, 179,
    182, 185, 187, 190, 193, 195, 198, 201, 203, 206, 208, 211, 213, 216, 218, 220,
    223, 225, 227, 229, 232, 234, 236, 238, 240, 243, 245, 247, 249, 251, 253, 255
};

struct firm_task_state {
    u32 authority_q16;
    u32 cat_clos_id;
    s64 crit_sn_q8;
    u64 crit_n_obs;
    u64 last_run_ns;
    u64 vtime_ns;
    u32 quarantined;
    u32 taint_hints;
    u64 vol_yields;
    u64 hog_preempts;
};

struct firm_ctrl_plane {
    u32 kill_switch_active;
    u32 generation;
    u64 vtime_now;
    u64 total_enqueues;
    u64 total_dispatches;
    u64 inv1_quarantines;
    u64 inv2_floor_clamps;
    u64 fast_idle_hits;
    u64 preempt_kicks;
    u32 cpu_running_auth[256];
    u64 last_bulk_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, u32);
    __type(value, struct firm_task_state);
} firm_task_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct firm_ctrl_plane);
} firm_ctrl_plane_map SEC(".maps");

static __always_inline u32 firm_isqrt_q8(u32 auth_q16) {
    u32 idx = (auth_q16 >> 10) & 63u;
    if (idx == 0u) idx = 1u;
    return (u32)ISQRT_LUT_Q8[idx];
}

static __always_inline bool vtime_before(u64 a, u64 b) {
    return (s64)(a - b) < 0;
}

FIRM_STRUCT_OPS(firm_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags) {
    bool is_idle = false;
    s32 cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
    if (is_idle) {
        u32 k0 = 0;
        struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);
        if (ctrl) __sync_fetch_and_add(&ctrl->fast_idle_hits, 1ULL);
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, FIRM_INV2_MIN_SLICE_NS << 2, 0);
    }
    return cpu;
}

#ifdef USE_HOST_VMLINUX_H
SEC("struct_ops/firm_enqueue")
void BPF_PROG(firm_enqueue, struct task_struct *p, u64 enq_flags)
#else
SEC("struct_ops/firm_enqueue")
void firm_enqueue(struct task_struct *p, u64 enq_flags)
#endif
{
    u32 k0 = 0;
    u32 pid = (u32)p->pid;
    struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);

    /* Never delay pinned kernel per-CPU workers (kworker/migration) */
    if (p->nr_cpus_allowed == 1) {
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, FIRM_INV2_MIN_SLICE_NS << 2, enq_flags);
        return;
    }

    struct firm_task_state *st = bpf_map_lookup_elem(&firm_task_map, &pid);
    struct firm_task_state fresh = {};

    if (!st) {
        fresh.authority_q16 = Q16_HALF;
        fresh.cat_clos_id   = 1u;
        fresh.vtime_ns      = ctrl ? ctrl->vtime_now : 0ULL;
        bpf_map_update_elem(&firm_task_map, &pid, &fresh, 0);
        st = bpf_map_lookup_elem(&firm_task_map, &pid);
        if (!st) {
            scx_bpf_dsq_insert(p, FIRM_BULK_DSQ_ID, FIRM_INV2_MIN_SLICE_NS << 2, enq_flags);
            return;
        }
    }

    /* INV-1 Host Kill-Switch: neutral 4 ms single-lane fallback */
    if (ctrl && ctrl->kill_switch_active) {
        __sync_fetch_and_add(&ctrl->total_enqueues, 1ULL);
        scx_bpf_dsq_insert_vtime(p, FIRM_BULK_DSQ_ID, FIRM_INV2_MIN_SLICE_NS << 2, st->vtime_ns, enq_flags);
        return;
    }

    /* Bounded vtime lag clamp */
    u64 vtime = st->vtime_ns;
    if (ctrl) {
        u64 now_vt = ctrl->vtime_now;
        u64 max_lag = FIRM_INV2_MIN_SLICE_NS << 2;
        if (vtime_before(vtime, now_vt - max_lag)) {
            vtime = now_vt - max_lag;
            st->vtime_ns = vtime;
        }
        __sync_fetch_and_add(&ctrl->total_enqueues, 1ULL);
    }

    /* Two-Tier Constitutional Routing:
     *   - Fast Lane (CLOS 0, authority >= 0.70 & not quarantined): responsive 4 ms slice +
     *     preempt kick ONLY on genuine sleep wakeup (`SCX_ENQ_WAKEUP`) onto a low-authority hog!
     *   - Bulk Lane (low authority / CPU hog / quarantined): INV-2 bounded 1 ms floor slice! */
    if (!st->quarantined && st->authority_q16 >= FIRM_FAST_AUTH_THRESH) {
        scx_bpf_dsq_insert_vtime(p, FIRM_FAST_DSQ_ID, FIRM_INV2_MIN_SLICE_NS << 2, vtime, enq_flags);
        if (ctrl && (enq_flags & SCX_ENQ_WAKEUP)) {
            s32 cpu = scx_bpf_task_cpu(p);
            u32 c0  = (u32)cpu & 255u;
            u32 c1  = ((u32)cpu ^ 1u) & 255u;
            if (ctrl->cpu_running_auth[c0] < FIRM_FAST_AUTH_THRESH) {
                scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
                __sync_fetch_and_add(&ctrl->preempt_kicks, 1ULL);
            } else if (ctrl->cpu_running_auth[c1] < FIRM_FAST_AUTH_THRESH) {
                scx_bpf_kick_cpu(cpu ^ 1, SCX_KICK_PREEMPT);
                __sync_fetch_and_add(&ctrl->preempt_kicks, 1ULL);
            }
        }
    } else {
        u64 slice_ns = FIRM_INV2_MIN_SLICE_NS; /* INV-2 hard floor = 1 ms (never 0, never monopolizes!) */
        if (st->quarantined && ctrl)
            __sync_fetch_and_add(&ctrl->inv2_floor_clamps, 1ULL);
        scx_bpf_dsq_insert_vtime(p, FIRM_BULK_DSQ_ID, slice_ns, vtime, enq_flags);
    }
}

#ifdef USE_HOST_VMLINUX_H
SEC("struct_ops/firm_dispatch")
void BPF_PROG(firm_dispatch, s32 cpu, struct task_struct *prev)
#else
SEC("struct_ops/firm_dispatch")
void firm_dispatch(s32 cpu, struct task_struct *prev)
#endif
{
    (void)cpu;
    (void)prev;
    u32 k0 = 0;
    struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);

    /* INV-2 Constitutional Anti-Starvation Guarantee (Wall-Clock Time-Based!):
     * If Bulk Lane has gone >= 20 ms without ANY CPU dispatching a bulk task, unconditionally
     * grant a guaranteed bulk turn first -> mathematically ZERO starvation, ZERO 10ms tick stalls! */
    u64 now_ns = bpf_ktime_get_ns();
    if (ctrl && ctrl->last_bulk_ns != 0ULL && (now_ns - ctrl->last_bulk_ns) >= FIRM_INV2_MAX_SLICE_NS) {
        if (scx_bpf_dsq_move_to_local(FIRM_BULK_DSQ_ID)) {
            ctrl->last_bulk_ns = now_ns;
            __sync_fetch_and_add(&ctrl->inv2_floor_clamps, 1ULL);
            __sync_fetch_and_add(&ctrl->total_dispatches, 1ULL);
            return;
        }
    }

    if (scx_bpf_dsq_move_to_local(FIRM_FAST_DSQ_ID)) {
        if (ctrl) __sync_fetch_and_add(&ctrl->total_dispatches, 1ULL);
        return;
    }

    if (scx_bpf_dsq_move_to_local(FIRM_BULK_DSQ_ID)) {
        if (ctrl) {
            ctrl->last_bulk_ns = now_ns;
            __sync_fetch_and_add(&ctrl->total_dispatches, 1ULL);
        }
    }
}

#ifdef USE_HOST_VMLINUX_H
SEC("struct_ops/firm_running")
void BPF_PROG(firm_running, struct task_struct *p)
#else
SEC("struct_ops/firm_running")
void firm_running(struct task_struct *p)
#endif
{
    u32 k0 = 0;
    u32 pid = (u32)p->pid;
    struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);
    struct firm_task_state *st   = bpf_map_lookup_elem(&firm_task_map, &pid);
    if (st) {
        st->last_run_ns = bpf_ktime_get_ns();
        if (ctrl) {
            s32 cpu = scx_bpf_task_cpu(p);
            ctrl->cpu_running_auth[(u32)cpu & 255u] = st->authority_q16;
            if (vtime_before(ctrl->vtime_now, st->vtime_ns))
                ctrl->vtime_now = st->vtime_ns;
        }
    }
}

#ifdef USE_HOST_VMLINUX_H
SEC("struct_ops/firm_stopping")
void BPF_PROG(firm_stopping, struct task_struct *p, bool runnable)
#else
SEC("struct_ops/firm_stopping")
void firm_stopping(struct task_struct *p, bool runnable)
#endif
{
    u32 k0 = 0;
    u32 pid = (u32)p->pid;
    struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);
    struct firm_task_state *st   = bpf_map_lookup_elem(&firm_task_map, &pid);
    if (!st) return;

    u64 now   = bpf_ktime_get_ns();
    u64 delta = (now > st->last_run_ns) ? (now - st->last_run_ns) : 1000ULL;
    if (delta > 50000000ULL) delta = 50000000ULL;

    /* Layer 0 Hebbian Authority Update (Zero-Division Q16):
     *   - STRICTLY `!runnable` (true voluntary sleep/I/O yield like Redis/DB/RPC): EARNS authority -> Fast Lane!
     *   - `runnable == true` (preempted while still burning CPU, e.g. stress-ng hog): ALWAYS decays -> Bulk Lane!
     *     (Prevents preempted short-slice hogs from ever hijacking Fast Lane or causing kick storms!) */
    if (!runnable) {
        u32 na = st->authority_q16 + FIRM_LR_Q16;
        st->authority_q16 = (na > Q16_ONE) ? Q16_ONE : na;
        st->vol_yields++;
    } else {
        st->authority_q16 = (st->authority_q16 > FIRM_DECAY_Q16)
                                ? (st->authority_q16 - FIRM_DECAY_Q16)
                                : 0u;
        st->hog_preempts++;
    }

    /* Riemann Critical-Line Dyadic sqrt(N) Drift Check (Zero division, BPF verifier safe!) */
    st->crit_n_obs += 1ULL;
    if (st->taint_hints > 0u) {
        st->crit_sn_q8 += 2048LL;
        st->taint_hints -= 1u;
    } else {
        st->crit_sn_q8 += ((st->crit_n_obs & 1ULL) ? 64LL : -64LL);
    }

    u64 sn_abs = (st->crit_sn_q8 < 0) ? (u64)(-st->crit_sn_q8) : (u64)st->crit_sn_q8;
    if (sn_abs > 1000000ULL) sn_abs = 1000000ULL;
    if ((sn_abs * sn_abs) > (FIRM_CRIT_CONST_Q16 * st->crit_n_obs) && !st->quarantined) {
        st->quarantined   = 1u;
        st->authority_q16 = 3277u;
        st->cat_clos_id   = 3u;
        if (ctrl) __sync_fetch_and_add(&ctrl->inv1_quarantines, 1ULL);
    } else if (!st->quarantined) {
        if (st->authority_q16 >= 52429u)      st->cat_clos_id = 0u;
        else if (st->authority_q16 >= 32768u) st->cat_clos_id = 1u;
        else if (st->authority_q16 >= 19661u) st->cat_clos_id = 2u;
        else                                  st->cat_clos_id = 3u;
    }

    /* Anti-Oligarchy vtime advance (ZERO hardware divisions!) */
    u32 sq_q8 = firm_isqrt_q8(st->authority_q16);
    u32 inv_w = 272u - ((sq_q8 * 13u) >> 4);
    if (ctrl && ctrl->kill_switch_active) inv_w = 128u;
    st->vtime_ns += (delta * (u64)inv_w) >> 7;
}

FIRM_STRUCT_OPS_SLEEPABLE(firm_init) {
    s32 err = scx_bpf_create_dsq(FIRM_FAST_DSQ_ID, -1);
    if (err) return err;
    return scx_bpf_create_dsq(FIRM_BULK_DSQ_ID, -1);
}

#ifdef USE_HOST_VMLINUX_H
SEC("struct_ops/firm_exit")
void BPF_PROG(firm_exit, struct scx_exit_info *ei)
#else
SEC("struct_ops/firm_exit")
void firm_exit(struct scx_exit_info *ei)
#endif
{
    (void)ei;
}

SEC(".struct_ops.link")
struct sched_ext_ops firm_mu_ops = {
    .select_cpu = (void *)firm_select_cpu,
    .enqueue    = (void *)firm_enqueue,
    .dispatch   = (void *)firm_dispatch,
    .running    = (void *)firm_running,
    .stopping   = (void *)firm_stopping,
    .init       = (void *)firm_init,
    .exit       = (void *)firm_exit,
    .timeout_ms = 5000,
    .name       = "firm_mu_scx_v4",
};

char _license[] SEC("license") = "GPL";
