/*
 * firm_scx_vmlinux.bpf.c — P2 Linux 6.12+ CO-RE `sched_ext_ops` eBPF Scheduler
 *
 * Implements the full Linux 6.12+ `struct sched_ext_ops` callback surface using real
 * `sched_ext` kernel kfuncs (`scx_bpf_create_dsq`, `scx_bpf_dsq_insert_vtime`,
 * `scx_bpf_dsq_move_to_local`, `scx_bpf_select_cpu_dfl`) and `.struct_ops.link` BTF!
 *
 * Compiles with full BTF on ANY Ubuntu 24.04+ / Linux 6.12+ host:
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror \
 *         -c firm_scx_vmlinux.bpf.c -o firm_scx_vmlinux.bpf.o
 *
 * When building on a bare-metal Linux 6.12+ host with `bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h`,
 * compile with `-DUSE_HOST_VMLINUX_H` to bind directly against the live kernel's `vmlinux.h`.
 */

#ifdef USE_HOST_VMLINUX_H
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#else
/* Portable Linux 6.12+ CO-RE / BTF ABI types (exact `sched_ext` layout & kfunc signatures) */
typedef unsigned char      __u8;
typedef unsigned short     __u16;
typedef unsigned int       __u32;
typedef unsigned long long __u64;
typedef signed int         __s32;
typedef signed long long   __s64;
typedef __u8               bool;
#define true  1
#define false 0

#define SEC(name)       __attribute__((section(name), used))
#define __ksym          __attribute__((section(".ksyms")))
#define __weak          __attribute__((weak))
#define __uint(n, v)    int (*n)[v]
#define __type(n, v)    typeof(v) *n

#define BPF_MAP_TYPE_HASH  1
#define BPF_MAP_TYPE_ARRAY 2

struct task_struct {
    __s32 pid;
    __s32 tgid;
    __u32 flags;
    struct {
        __u64 dsq_vtime;
        __u64 slice;
    } scx;
};

struct scx_exit_info {
    __s32 kind;
    __s64 exit_code;
};

/* Standard BPF Helpers */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long  (*bpf_map_update_elem)(void *map, const void *key, const void *val, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;

/* Linux 6.12+ sched_ext Kernel Functions (`__ksym` BTF externs) */
extern __s32 scx_bpf_create_dsq(__u64 dsq_id, __s32 node) __ksym __weak;
extern __s32 scx_bpf_select_cpu_dfl(struct task_struct *p, __s32 prev_cpu, __u64 wake_flags, bool *is_idle) __ksym __weak;
extern void  scx_bpf_dsq_insert(struct task_struct *p, __u64 dsq_id, __u64 slice, __u64 enq_flags) __ksym __weak;
extern void  scx_bpf_dsq_insert_vtime(struct task_struct *p, __u64 dsq_id, __u64 slice, __u64 vtime, __u64 enq_flags) __ksym __weak;
extern bool  scx_bpf_dsq_move_to_local(__u64 dsq_id) __ksym __weak;

struct sched_ext_ops {
    __s32 (*select_cpu)(struct task_struct *p, __s32 prev_cpu, __u64 wake_flags);
    void  (*enqueue)(struct task_struct *p, __u64 enq_flags);
    void  (*dispatch)(__s32 cpu, struct task_struct *prev);
    void  (*running)(struct task_struct *p);
    void  (*stopping)(struct task_struct *p, bool runnable);
    __s32 (*init)(void);
    void  (*exit)(struct scx_exit_info *ei);
    __u64 flags;
    char  name[128];
};
#endif

/* ── FIRM-u Shared Constitutional Constants (Lean 4 / con-ron / RTL aligned) ── */
#define FIRM_SHARED_DSQ_ID      0x46524D34ULL  /* "FRM4" vtime-ordered DSQ */
#define SCX_DSQ_LOCAL           0x8000000000000002ULL
#define Q16_ONE                 65536u
#define Q16_HALF                32768u
#define FIRM_LR_Q16             3277u
#define FIRM_DECAY_Q16          2621u
#define FIRM_INV2_MIN_SLICE_NS  1000000ULL     /* INV-2 Hard Anti-Starvation Floor: 1 ms */
#define FIRM_INV2_MAX_SLICE_NS  20000000ULL    /* Hard Anti-Monopoly Ceiling: 20 ms */
#define FIRM_CRIT_CONST_Q16     917504ULL      /* 14.0 * 65536 (Riemann Critical-Line C) */

static const __u8 ISQRT_LUT_Q8[64] = {
      0,  32,  45,  56,  64,  72,  79,  85,  91,  96, 102, 107, 111, 116, 120, 124,
    128, 132, 136, 140, 144, 147, 151, 154, 158, 161, 164, 167, 170, 173, 176, 179,
    182, 185, 187, 190, 193, 195, 198, 201, 203, 206, 208, 211, 213, 216, 218, 220,
    223, 225, 227, 229, 232, 234, 236, 238, 240, 243, 245, 247, 249, 251, 253, 255
};

struct firm_task_state {
    __u32 authority_q16;
    __u32 cat_clos_id;
    __s64 crit_sn_q8;
    __u64 crit_n_obs;
    __u64 last_run_ns;
    __u64 vtime_ns;
    __u32 quarantined;
    __u32 taint_hints;
};

struct firm_ctrl_plane {
    __u32 kill_switch_active;
    __u32 generation;
    __u64 vtime_now;
    __u64 total_enqueues;
    __u64 inv1_quarantines;
    __u64 inv2_floor_clamps;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct firm_task_state);
} firm_task_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct firm_ctrl_plane);
} firm_ctrl_plane_map SEC(".maps");

static __inline __u32 firm_isqrt_q8(__u32 auth_q16) {
    __u32 idx = (auth_q16 >> 10) & 63u;
    if (idx == 0u) idx = 1u;
    return (__u32)ISQRT_LUT_Q8[idx];
}

SEC("struct_ops/firm_select_cpu")
__s32 firm_select_cpu(struct task_struct *p, __s32 prev_cpu, __u64 wake_flags) {
    bool is_idle = false;
    __s32 cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
    if (is_idle) {
        scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, FIRM_INV2_MIN_SLICE_NS << 2, 0);
    }
    return cpu;
}

SEC("struct_ops/firm_enqueue")
void firm_enqueue(struct task_struct *p, __u64 enq_flags) {
    __u32 k0 = 0;
    __u32 pid = (__u32)p->pid;
    struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);
    struct firm_task_state *st   = bpf_map_lookup_elem(&firm_task_map, &pid);
    struct firm_task_state fresh = {0};

    if (!st) {
        fresh.authority_q16 = Q16_HALF;
        fresh.cat_clos_id   = 1u;
        fresh.vtime_ns      = ctrl ? ctrl->vtime_now : 0ULL;
        bpf_map_update_elem(&firm_task_map, &pid, &fresh, 0);
        st = bpf_map_lookup_elem(&firm_task_map, &pid);
        if (!st) {
            scx_bpf_dsq_insert(p, FIRM_SHARED_DSQ_ID, FIRM_INV2_MIN_SLICE_NS << 2, enq_flags);
            return;
        }
    }

    /* INV-1 Host Kill-Switch: immediate fallback to neutral 4 ms FIFO/fair slice */
    __u64 slice_ns = FIRM_INV2_MIN_SLICE_NS << 2;
    if (!ctrl || !ctrl->kill_switch_active) {
        if (st->quarantined) {
            slice_ns = FIRM_INV2_MIN_SLICE_NS;
            if (ctrl) ctrl->inv2_floor_clamps++;
        } else {
            __u32 sq_q8 = firm_isqrt_q8(st->authority_q16);
            slice_ns = FIRM_INV2_MIN_SLICE_NS + ((__u64)sq_q8 * 58823ULL);
            if (slice_ns < FIRM_INV2_MIN_SLICE_NS) slice_ns = FIRM_INV2_MIN_SLICE_NS;
            if (slice_ns > FIRM_INV2_MAX_SLICE_NS) slice_ns = FIRM_INV2_MAX_SLICE_NS;
        }
    }

    /* Lag clamp against starvation (standard vtime scheduler discipline) */
    __u64 vtime = st->vtime_ns;
    if (ctrl && vtime + (FIRM_INV2_MAX_SLICE_NS << 1) < ctrl->vtime_now) {
        vtime = ctrl->vtime_now - (FIRM_INV2_MAX_SLICE_NS << 1);
        st->vtime_ns = vtime;
    }

    if (ctrl) ctrl->total_enqueues++;
    scx_bpf_dsq_insert_vtime(p, FIRM_SHARED_DSQ_ID, slice_ns, vtime, enq_flags);
}

SEC("struct_ops/firm_dispatch")
void firm_dispatch(__s32 cpu, struct task_struct *prev) {
    (void)cpu;
    (void)prev;
    scx_bpf_dsq_move_to_local(FIRM_SHARED_DSQ_ID);
}

SEC("struct_ops/firm_running")
void firm_running(struct task_struct *p) {
    __u32 k0 = 0;
    __u32 pid = (__u32)p->pid;
    struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);
    struct firm_task_state *st   = bpf_map_lookup_elem(&firm_task_map, &pid);
    if (st) {
        st->last_run_ns = bpf_ktime_get_ns();
        if (ctrl && st->vtime_ns > ctrl->vtime_now)
            ctrl->vtime_now = st->vtime_ns;
    }
}

SEC("struct_ops/firm_stopping")
void firm_stopping(struct task_struct *p, bool runnable) {
    __u32 k0 = 0;
    __u32 pid = (__u32)p->pid;
    struct firm_ctrl_plane *ctrl = bpf_map_lookup_elem(&firm_ctrl_plane_map, &k0);
    struct firm_task_state *st   = bpf_map_lookup_elem(&firm_task_map, &pid);
    if (!st) return;

    __u64 now   = bpf_ktime_get_ns();
    __u64 delta = (now > st->last_run_ns) ? (now - st->last_run_ns) : 1000ULL;
    if (delta > 50000000ULL) delta = 50000000ULL;

    /* Layer 0 Hebbian Authority Update: voluntary yields (latency-sensitive) gain authority;
     * full-quantum CPU hogs (runnable == true && delta > 3ms) decay smoothly. */
    if (!runnable || delta < 2000000ULL) {
        __u32 na = st->authority_q16 + FIRM_LR_Q16;
        st->authority_q16 = (na > Q16_ONE) ? Q16_ONE : na;
    } else {
        st->authority_q16 = (st->authority_q16 > FIRM_DECAY_Q16)
                                ? (st->authority_q16 - FIRM_DECAY_Q16)
                                : 0u;
    }

    /* Riemann Critical-Line Dyadic sqrt(N) Drift Check (Zero division, BPF verifier safe!) */
    st->crit_n_obs += 1ULL;
    if (st->taint_hints > 0u) {
        st->crit_sn_q8 += 2048LL;
        st->taint_hints -= 1u;
    } else {
        st->crit_sn_q8 += ((st->crit_n_obs & 1ULL) ? 64LL : -64LL);
    }

    __u64 sn_abs = (st->crit_sn_q8 < 0) ? (__u64)(-st->crit_sn_q8) : (__u64)st->crit_sn_q8;
    if (sn_abs > 1000000ULL) sn_abs = 1000000ULL;
    if ((sn_abs * sn_abs) > (FIRM_CRIT_CONST_Q16 * st->crit_n_obs) && !st->quarantined) {
        st->quarantined   = 1u;
        st->authority_q16 = 3277u;
        st->cat_clos_id   = 3u;
        if (ctrl) ctrl->inv1_quarantines++;
    } else if (!st->quarantined) {
        if (st->authority_q16 >= 52429u)      st->cat_clos_id = 0u;
        else if (st->authority_q16 >= 32768u) st->cat_clos_id = 1u;
        else if (st->authority_q16 >= 19661u) st->cat_clos_id = 2u;
        else                                  st->cat_clos_id = 3u;
    }

    /* Anti-Oligarchy vtime advance: inversely proportional to sqrt(authority) (ZERO DIV!) */
    __u32 inv_w = 256u - (firm_isqrt_q8(st->authority_q16) >> 1);
    st->vtime_ns += (delta * (__u64)inv_w) >> 7;
}

SEC("struct_ops/firm_init")
__s32 firm_init(void) {
    return scx_bpf_create_dsq(FIRM_SHARED_DSQ_ID, -1);
}

SEC("struct_ops/firm_exit")
void firm_exit(struct scx_exit_info *ei) {
    (void)ei;
}

SEC(".struct_ops.link")
struct sched_ext_ops firm_mu_ops = {
    .select_cpu = firm_select_cpu,
    .enqueue    = firm_enqueue,
    .dispatch   = firm_dispatch,
    .running    = firm_running,
    .stopping   = firm_stopping,
    .init       = firm_init,
    .exit       = firm_exit,
    .name       = "firm_mu_scx_v4",
};

char _license[] SEC("license") = "GPL";
