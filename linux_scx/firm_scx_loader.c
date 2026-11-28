/*
 * firm_scx_loader.c — Standalone Production `libbpf` Loader & `con-ron` Control Daemon
 *                     for FIRM-μ v4 Live Linux 6.12+/6.18 `sched_ext` Kernel Scheduler
 *
 * Loads `firm_scx_live.bpf.o` into the live Linux kernel via `bpf_map__attach_struct_ops`,
 * certifies initial constitutional parameters through the 198-LOC `con-ron` TCB, prints
 * real-time kernel scheduler telemetry, and cleanly detaches back to Linux EEVDF on exit
 * (`SIGINT`, `SIGTERM`, or `--duration <seconds>`).
 *
 * Build on Linux 6.12+/6.18:
 *   gcc -O2 -Wall -Wextra -Werror ../c_engine/v2/firm_conron_verifier.c firm_scx_loader.c \
 *       -lbpf -lelf -lz -o firm_scx_loader
 */

#define _DEFAULT_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../c_engine/v2/firm_conron_verifier.h"

struct firm_ctrl_plane {
    uint32_t kill_switch_active;
    uint32_t generation;
    uint64_t vtime_now;
    uint64_t total_enqueues;
    uint64_t total_dispatches;
    uint64_t inv1_quarantines;
    uint64_t inv2_floor_clamps;
    uint64_t fast_idle_hits;
    uint64_t preempt_kicks;
    uint32_t cpu_running_auth[256];
    uint64_t last_bulk_ns;
};

static volatile sig_atomic_t g_stop = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static void read_sysfs_str(const char *path, char *buf, size_t sz) {
    FILE *f = fopen(path, "r");
    if (!f) { snprintf(buf, sz, "<unavailable>"); return; }
    if (!fgets(buf, (int)sz, f)) snprintf(buf, sz, "<empty>");
    fclose(f);
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
}

int main(int argc, char **argv) {
    const char *obj_path = "firm_scx_live.bpf.o";
    int duration_s = 10;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--obj") == 0 && i + 1 < argc) obj_path = argv[++i];
        else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) duration_s = atoi(argv[++i]);
    }

    /* 1. Certify constitutional boot genome through independent 198-LOC `con-ron` TCB FIRST! */
    const int32_t valid_gram[16] = {
        65536, 1024, 512, 256,  1024, 65536, 512, 256,
          512,  512, 65536, 256,  256,  256, 256, 65536
    };
    firm_v2_genome_t boot_g = {
        .rob_spec_depth = 192, .prefetch_degree = 4,
        .kill_switch_intact = 1, .stt_zero_leak_enabled = 1,
        .rollback_armed = 1, .evolution_unlocked = 1,
        .ways = {7, 4, 4, 1},
        .max_temp_mc = 88000, .lr_q16 = 3277, .decay_q16 = 2621, .flags = 0
    };
    firm_pcc_cert_t cert;
    firm_proposer_build_cert(&boot_g, valid_gram, 4, &cert);
    if (firm_conron_verify(&boot_g, &cert, valid_gram, 4) != CONRON_OK) {
        fprintf(stderr, "FATAL: con-ron TCB rejected boot configuration!\n");
        return 1;
    }

    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);

    /* 2. Open, verify (LIVE kernel eBPF verifier!), and attach struct_ops */
    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "ERROR: bpf_object__open_file(%s) failed: %s\n", obj_path, strerror(errno));
        return 2;
    }

    int err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "ERROR: bpf_object__load() failed (kernel verifier error %d)\n", err);
        bpf_object__close(obj);
        return 3;
    }

    struct bpf_map *ops_map = bpf_object__find_map_by_name(obj, "firm_mu_ops");
    struct bpf_map *ctrl_map = bpf_object__find_map_by_name(obj, "firm_ctrl_plane_map");
    if (!ops_map || !ctrl_map) {
        fprintf(stderr, "ERROR: required BPF maps not found\n");
        bpf_object__close(obj);
        return 4;
    }

    /* Initialize control plane map with con-ron certified generation 1 */
    uint32_t k0 = 0;
    struct firm_ctrl_plane init_ctrl = { .kill_switch_active = 0, .generation = 1 };
    bpf_map_update_elem(bpf_map__fd(ctrl_map), &k0, &init_ctrl, BPF_ANY);

    struct bpf_link *link = bpf_map__attach_struct_ops(ops_map);
    if (!link) {
        fprintf(stderr, "ERROR: bpf_map__attach_struct_ops failed: %s\n", strerror(errno));
        bpf_object__close(obj);
        return 5;
    }

    char state[64], ops_name[128];
    read_sysfs_str("/sys/kernel/sched_ext/state", state, sizeof(state));
    read_sysfs_str("/sys/kernel/sched_ext/root/ops", ops_name, sizeof(ops_name));
    fprintf(stderr, "[FIRM-scx] ATTACHED LIVE: state=%s ops=%s conron_gen=1 (duration=%ds)\n",
            state, ops_name, duration_s);
    fflush(stderr);

    int elapsed = 0;
    while (!g_stop && (duration_s <= 0 || elapsed < duration_s)) {
        sleep(1);
        elapsed++;
    }

    struct firm_ctrl_plane st = {0};
    bpf_map_lookup_elem(bpf_map__fd(ctrl_map), &k0, &st);
    read_sysfs_str("/sys/kernel/sched_ext/state", state, sizeof(state));
    read_sysfs_str("/sys/kernel/sched_ext/root/ops", ops_name, sizeof(ops_name));

    /* Cleanly detach -> kernel atomically restores Linux EEVDF! */
    bpf_link__destroy(link);
    bpf_object__close(obj);

    char post_state[64];
    usleep(50000);
    read_sysfs_str("/sys/kernel/sched_ext/state", post_state, sizeof(post_state));

    printf(
        "{\"attached_state\": \"%s\", \"ops_name\": \"%s\", \"post_detach_state\": \"%s\", "
        "\"duration_s\": %d, \"total_enqueues\": %llu, \"total_dispatches\": %llu, "
        "\"fast_idle_hits\": %llu, \"preempt_kicks\": %llu, \"inv1_quarantines\": %llu, \"inv2_floor_clamps\": %llu}\n",
        state, ops_name, post_state, elapsed,
        (unsigned long long)st.total_enqueues,
        (unsigned long long)st.total_dispatches,
        (unsigned long long)st.fast_idle_hits,
        (unsigned long long)st.preempt_kicks,
        (unsigned long long)st.inv1_quarantines,
        (unsigned long long)st.inv2_floor_clamps
    );
    return 0;
}
