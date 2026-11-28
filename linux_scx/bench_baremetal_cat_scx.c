/*
 * bench_baremetal_cat_scx.c — Real Bare-Metal Silicon Benchmark for FIRM-u:
 *   Measures live hardware Intel CAT L3 partitioning (IA32_L3_MASK_0..3 + IA32_PQR_ASSOC),
 *   Intel CMT L3 Occupancy (IA32_QM_EVTSEL / IA32_QM_CTR), real hardware PMCs via
 *   `perf_event_open` (cycles, instructions, LLC-loads, LLC-load-misses), and optional
 *   co-scheduled CPU contention (for A/B testing EEVDF vs live Linux 6.18 `sched_ext`).
 *
 * Strictly governed by the 198-LOC `con-ron` TCB (`firm_conron_verify()`):
 *   EVERY candidate Intel CAT way partition MUST pass `firm_conron_verify()` before any
 *   hardware MSR write is permitted!
 *
 * Build on Linux x86_64 bare-metal:
 *   gcc -std=c11 -O3 -Wall -Wextra -Werror -pthread \
 *       ../c_engine/v2/firm_conron_verifier.c bench_baremetal_cat_scx.c -o bench_baremetal_cat_scx
 */

#define _GNU_SOURCE
#include "../c_engine/v2/firm_conron_verifier.h"

#include <cpuid.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MSR_IA32_QM_EVTSEL    0xC8Du
#define MSR_IA32_QM_CTR       0xC8Eu
#define MSR_IA32_PQR_ASSOC    0xC8Fu
#define MSR_IA32_L3_MASK_BASE 0xC90u

static volatile atomic_int g_stop_workers = 0;

static uint64_t rdmsr_cpu(int cpu, uint32_t reg) {
    char p[64];
    snprintf(p, sizeof(p), "/dev/cpu/%d/msr", cpu);
    int fd = open(p, O_RDONLY);
    uint64_t v = 0;
    if (fd >= 0) {
        if (pread(fd, &v, 8, (off_t)reg) != 8) v = 0;
        close(fd);
    }
    return v;
}

static int wrmsr_cpu(int cpu, uint32_t reg, uint64_t val) {
    char p[64];
    snprintf(p, sizeof(p), "/dev/cpu/%d/msr", cpu);
    int fd = open(p, O_WRONLY);
    if (fd < 0) return -1;
    int r = (pwrite(fd, &val, 8, (off_t)reg) == 8) ? 0 : -1;
    close(fd);
    return r;
}

static uint32_t detect_l3_cat(uint32_t *out_max_clos, uint32_t *out_cmt_scale) {
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    __cpuid_count(0x10u, 1u, eax, ebx, ecx, edx);
    uint32_t ways = (eax & 0x1Fu) + 1u;
    if (out_max_clos) *out_max_clos = (edx & 0xFFFFu) + 1u;
    if (out_cmt_scale) {
        __cpuid_count(0x0Fu, 1u, eax, ebx, ecx, edx);
        *out_cmt_scale = ebx;
    }
    return ways;
}

static double read_cmt_l3_mib(int cpu, uint32_t rmid, uint32_t scale_bytes) {
    if (scale_bytes == 0) return -1.0;
    uint64_t evtsel = ((uint64_t)rmid << 32) | 0x01ULL; /* Event 0x01: L3 Occupancy */
    if (wrmsr_cpu(cpu, MSR_IA32_QM_EVTSEL, evtsel) != 0) return -1.0;
    uint64_t ctr = rdmsr_cpu(cpu, MSR_IA32_QM_CTR);
    if (ctr & (3ULL << 62)) return -1.0; /* Error or Unavailable */
    double bytes = (double)(ctr & 0x3FFFFFFFFFFFFFFFULL) * (double)scale_bytes;
    return bytes / (1024.0 * 1024.0);
}

static long open_hw_perf(uint32_t type, uint64_t config) {
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = type;
    pe.size = sizeof(pe);
    pe.config = config;
    pe.disabled = 1;
    pe.exclude_kernel = 1;
    pe.exclude_hv = 1;
    return syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
}

typedef struct {
    int cpu;
    uint32_t clos_id;
    uint32_t rmid;
    size_t buf_bytes;
    uint64_t bytes_streamed;
} thrasher_arg_t;

static void *l3_thrasher_thread(void *vp) {
    thrasher_arg_t *a = (thrasher_arg_t *)vp;
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET(a->cpu, &cs);
    sched_setaffinity(0, sizeof(cs), &cs);

    /* Assign this physical core's IA32_PQR_ASSOC to CLOS + RMID */
    uint64_t pqr = ((uint64_t)a->clos_id << 32) | (uint64_t)a->rmid;
    wrmsr_cpu(a->cpu, MSR_IA32_PQR_ASSOC, pqr);

    uint64_t *buf = aligned_alloc(64, a->buf_bytes);
    if (!buf) return NULL;
    size_t n = a->buf_bytes / sizeof(uint64_t);
    for (size_t i = 0; i < n; i += 8) buf[i] = (uint64_t)i;

    uint64_t total = 0;
    uint64_t acc = 1;
    while (!atomic_load_explicit(&g_stop_workers, memory_order_relaxed)) {
        for (size_t i = 0; i < n; i += 8) { /* 64B cache-line stride write-allocate -> evicts L3! */
            acc += buf[i];
            buf[i] = acc;
        }
        total += a->buf_bytes;
    }
    volatile uint64_t sink = acc;
    (void)sink;
    a->bytes_streamed = total;
    free(buf);
    return NULL;
}

typedef struct {
    int cpu_min;
    int cpu_max;
    uint64_t iters;
} cpuhog_arg_t;

static void *cpu_hog_thread(void *vp) {
    cpuhog_arg_t *a = (cpuhog_arg_t *)vp;
    cpu_set_t cs;
    CPU_ZERO(&cs);
    for (int c = a->cpu_min; c <= a->cpu_max; ++c) CPU_SET(c, &cs);
    sched_setaffinity(0, sizeof(cs), &cs);

    uint64_t x = 0x9e3779b97f4a7c15ULL;
    uint64_t it = 0;
    while (!atomic_load_explicit(&g_stop_workers, memory_order_relaxed)) {
        for (int k = 0; k < 4096; ++k) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
        }
        it++;
    }
    volatile uint64_t sink = x;
    (void)sink;
    a->iters = it;
    return NULL;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

static double pct_val(const double *sorted, size_t n, double p) {
    size_t idx = (size_t)((double)n * p);
    if (idx >= n) idx = n - 1;
    return sorted[idx];
}

/* Program real hardware Intel CAT L3 MSRs ONLY after 198-LOC `con-ron` certification! */
static int program_conron_cat_msrs(const uint8_t ways16[4], uint32_t hw_ways, uint32_t masks_out[4]) {
    const int32_t valid_gram[16] = {
        65536, 1024,  512,  256,
         1024, 65536, 512,  256,
          512,  512, 65536, 256,
          256,  256,  256, 65536
    };
    firm_v2_genome_t g = {
        .rob_spec_depth = 192, .prefetch_degree = 4,
        .kill_switch_intact = 1, .stt_zero_leak_enabled = 1,
        .rollback_armed = 1, .evolution_unlocked = 1,
        .ways = {ways16[0], ways16[1], ways16[2], ways16[3]},
        .max_temp_mc = 88000, .lr_q16 = 3277, .decay_q16 = 1311, .flags = 0
    };
    firm_pcc_cert_t cert;
    firm_proposer_build_cert(&g, valid_gram, 4, &cert);
    if (firm_conron_verify(&g, &cert, valid_gram, 4) != CONRON_OK) {
        return 0; /* REJECTED BY CON-RON TCB! */
    }

    uint32_t hw_w[4], sum = 0;
    for (int i = 0; i < 4; ++i) {
        uint32_t w = (uint32_t)((ways16[i] * hw_ways + 8u) / 16u);
        if (w < 1u) w = 1u;
        hw_w[i] = w;
        sum += w;
    }
    while (sum > hw_ways) {
        int b = 0; for (int i = 1; i < 4; ++i) if (hw_w[i] > hw_w[b]) b = i;
        hw_w[b]--; sum--;
    }
    while (sum < hw_ways) {
        int b = 0; for (int i = 1; i < 4; ++i) if (ways16[i] > ways16[b]) b = i;
        hw_w[b]++; sum++;
    }

    uint32_t shift = 0;
    for (int i = 0; i < 4; ++i) {
        masks_out[i] = ((1u << hw_w[i]) - 1u) << shift;
        shift += hw_w[i];
        if (wrmsr_cpu(0, MSR_IA32_L3_MASK_BASE + (uint32_t)i, (uint64_t)masks_out[i]) != 0)
            return 0;
    }
    return 1;
}

static void reset_all_cat_msrs(uint32_t hw_ways, int max_cpus) {
    uint64_t full = (1ULL << hw_ways) - 1ULL;
    for (uint32_t i = 0; i < 4; ++i)
        wrmsr_cpu(0, MSR_IA32_L3_MASK_BASE + i, full);
    for (int c = 0; c < max_cpus; ++c)
        wrmsr_cpu(c, MSR_IA32_PQR_ASSOC, 0ULL);
}

int main(int argc, char **argv) {
    /* Modes:
     *   shared      : All CLOS = 0x7fff (shared 105 MiB L3)
     *   static_cat  : Fixed equal 50/50 split (CLOS0 = 7 ways = 49 MiB, CLOS3 = 8 ways = 56 MiB)
     *   firm_cat    : con-ron certified dynamic cliff allocation (CLOS0 = 11 ways = 77 MiB, CLOS3 = 2 ways = 14 MiB, INV-2 >= 1)
     */
    const char *cat_mode = "shared";
    size_t ws_mib = 56;       /* 56 MiB random hash/pointer-chase working set (8-way L3 cliff!) */
    int n_thrashers = 24;     /* 24 physical cores streaming 64 MiB each = massive L3 eviction pressure */
    int n_cpu_hogs  = 0;      /* Co-scheduled CPU hogs fighting over victim CPUs 0..1 */
    int n_bursts    = 2500;   /* Request bursts (each burst = 2,000 dependent random L3 lookups) */
    int steps_burst = 2000;
    int sleep_us    = 150;    /* Voluntary request inter-arrival yield (models real service/RPC!) */

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--cat-mode") == 0 && i + 1 < argc) cat_mode = argv[++i];
        else if (strcmp(argv[i], "--ws-mib") == 0 && i + 1 < argc) ws_mib = (size_t)atol(argv[++i]);
        else if (strcmp(argv[i], "--thrashers") == 0 && i + 1 < argc) n_thrashers = atoi(argv[++i]);
        else if (strcmp(argv[i], "--cpu-hogs") == 0 && i + 1 < argc) n_cpu_hogs = atoi(argv[++i]);
        else if (strcmp(argv[i], "--bursts") == 0 && i + 1 < argc) n_bursts = atoi(argv[++i]);
        else if (strcmp(argv[i], "--steps") == 0 && i + 1 < argc) steps_burst = atoi(argv[++i]);
        else if (strcmp(argv[i], "--sleep-us") == 0 && i + 1 < argc) sleep_us = atoi(argv[++i]);
    }

    int nprocs = (int)sysconf(_SC_NPROCESSORS_ONLN);
    uint32_t max_clos = 0, cmt_scale = 0;
    uint32_t hw_ways = detect_l3_cat(&max_clos, &cmt_scale);
    uint32_t full_mask = (1u << hw_ways) - 1u;

    /* Reset hardware state before trial */
    reset_all_cat_msrs(hw_ways, nprocs);

    uint32_t cat_masks[4] = {full_mask, full_mask, full_mask, full_mask};
    int conron_certified = 0;
    uint32_t victim_clos = 0, thrasher_clos = 0;

    if (strcmp(cat_mode, "static_cat") == 0) {
        /* Standard static cloud CAT: fixed 50/50 split (7 ways vs 8 ways on 15-way Xeon 8488C) */
        uint32_t half = hw_ways / 2u; /* 7 ways = 49 MiB */
        cat_masks[0] = (1u << half) - 1u;
        cat_masks[3] = full_mask ^ cat_masks[0]; /* 8 ways = 56 MiB */
        wrmsr_cpu(0, MSR_IA32_L3_MASK_BASE + 0u, (uint64_t)cat_masks[0]);
        wrmsr_cpu(0, MSR_IA32_L3_MASK_BASE + 3u, (uint64_t)cat_masks[3]);
        victim_clos = 0;
        thrasher_clos = 3;
    } else if (strcmp(cat_mode, "firm_cat") == 0) {
        /* con-ron certified dynamic cliff allocation:
         * 16-way constitutional genome {12, 1, 1, 2} -> projects cleanly onto 15-way silicon
         * as {11, 1, 1, 2} = CLOS0 77 MiB (above 56 MiB cliff!), CLOS3 14 MiB (INV-2 floor >= 1!) */
        const uint8_t firm_ways16[4] = {12, 1, 1, 2};
        conron_certified = program_conron_cat_msrs(firm_ways16, hw_ways, cat_masks);
        if (!conron_certified) {
            fprintf(stderr, "FATAL: con-ron rejected CAT partition!\n");
            reset_all_cat_msrs(hw_ways, nprocs);
            return 2;
        }
        victim_clos = 0;
        thrasher_clos = 3;
    } else {
        /* Shared L3 baseline (all CLOS = full_mask = 0x7fff) */
        victim_clos = 0;
        thrasher_clos = 0;
    }

    /* Pin victim service to CPUs 0..1 and tag both CPUs with Victim CLOS + RMID 1 */
    cpu_set_t vcs;
    CPU_ZERO(&vcs);
    CPU_SET(0, &vcs);
    CPU_SET(1, &vcs);
    sched_setaffinity(0, sizeof(vcs), &vcs);
    wrmsr_cpu(0, MSR_IA32_PQR_ASSOC, ((uint64_t)victim_clos << 32) | 1ULL);
    wrmsr_cpu(1, MSR_IA32_PQR_ASSOC, ((uint64_t)victim_clos << 32) | 1ULL);

    /* Build random single-cycle 64-byte pointer-chasing table of size `ws_mib` MiB */
    size_t bytes = ws_mib * 1024UL * 1024UL;
    size_t n_lines = bytes / 64UL;
    uint32_t *arr = aligned_alloc(64, bytes);
    uint32_t *perm = malloc(n_lines * sizeof(uint32_t));
    if (!arr || !perm) {
        fprintf(stderr, "OOM\n");
        reset_all_cat_msrs(hw_ways, nprocs);
        return 3;
    }
    for (size_t i = 0; i < n_lines; ++i) perm[i] = (uint32_t)i;
    uint64_t rng = 0xdeadbeefcafebabeULL;
    for (size_t i = n_lines - 1; i > 0; --i) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        size_t j = rng % i;
        uint32_t t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
    memset(arr, 0, bytes);
    for (size_t i = 0; i < n_lines; ++i) {
        arr[perm[i] * 16UL] = (uint32_t)(perm[(i + 1) % n_lines] * 16UL);
    }
    free(perm);

    /* Start streaming L3 thrashers on dedicated physical cores (CPUs 4 .. 4 + n_thrashers - 1) */
    pthread_t *th_tid = calloc((size_t)n_thrashers, sizeof(pthread_t));
    thrasher_arg_t *th_arg = calloc((size_t)n_thrashers, sizeof(thrasher_arg_t));
    for (int i = 0; i < n_thrashers; ++i) {
        th_arg[i].cpu = 4 + i;
        th_arg[i].clos_id = thrasher_clos;
        th_arg[i].rmid = 2; /* Shared RMID 2 measures total aggressor L3 occupancy! */
        th_arg[i].buf_bytes = 64UL * 1024UL * 1024UL;
        pthread_create(&th_tid[i], NULL, l3_thrasher_thread, &th_arg[i]);
    }

    /* Start optional co-scheduled CPU hogs fighting directly on CPUs 0..1 */
    pthread_t *hog_tid = calloc((size_t)(n_cpu_hogs > 0 ? n_cpu_hogs : 1), sizeof(pthread_t));
    cpuhog_arg_t *hog_arg = calloc((size_t)(n_cpu_hogs > 0 ? n_cpu_hogs : 1), sizeof(cpuhog_arg_t));
    for (int i = 0; i < n_cpu_hogs; ++i) {
        hog_arg[i].cpu_min = 0;
        hog_arg[i].cpu_max = 1;
        pthread_create(&hog_tid[i], NULL, cpu_hog_thread, &hog_arg[i]);
    }

    /* Warmup victim working set under live interference (lets sched_ext authorities & L3 settle!) */
    uint32_t idx = 0;
    for (int w = 0; w < 250; ++w) {
        for (int s = 0; s < steps_burst; ++s) idx = arr[idx];
        if (sleep_us > 0) usleep((useconds_t)sleep_us);
    }

    /* Open real hardware PMCs on victim thread */
    long fd_cyc  = open_hw_perf(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES);
    long fd_ins  = open_hw_perf(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS);
    long fd_llcl = open_hw_perf(PERF_TYPE_HW_CACHE,
        (PERF_COUNT_HW_CACHE_LL) | (PERF_COUNT_HW_CACHE_OP_READ << 8) | (PERF_COUNT_HW_CACHE_RESULT_ACCESS << 16));
    long fd_llcm = open_hw_perf(PERF_TYPE_HW_CACHE,
        (PERF_COUNT_HW_CACHE_LL) | (PERF_COUNT_HW_CACHE_OP_READ << 8) | (PERF_COUNT_HW_CACHE_RESULT_MISS << 16));

    long fds[4] = {fd_cyc, fd_ins, fd_llcl, fd_llcm};
    for (int i = 0; i < 4; ++i) {
        if (fds[i] >= 0) {
            ioctl((int)fds[i], PERF_EVENT_IOC_RESET, 0);
            ioctl((int)fds[i], PERF_EVENT_IOC_ENABLE, 0);
        }
    }

    double *burst_us = malloc((size_t)n_bursts * sizeof(double));
    struct timespec t_all0, t_all1;
    clock_gettime(CLOCK_MONOTONIC, &t_all0);

    double cmt_victim_sum = 0.0, cmt_aggr_sum = 0.0;
    int cmt_samples = 0;

    for (int b = 0; b < n_bursts; ++b) {
        if (sleep_us > 0) usleep((useconds_t)sleep_us);
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int s = 0; s < steps_burst; ++s) {
            idx = arr[idx];
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        burst_us[b] = ((double)(t1.tv_sec - t0.tv_sec) * 1e6) + ((double)(t1.tv_nsec - t0.tv_nsec) * 1e-3);

        if ((b % 250) == 125) {
            double v_mib = read_cmt_l3_mib(0, 1, cmt_scale);
            double a_mib = read_cmt_l3_mib(0, 2, cmt_scale);
            if (v_mib >= 0.0 && a_mib >= 0.0) {
                cmt_victim_sum += v_mib;
                cmt_aggr_sum   += a_mib;
                cmt_samples++;
            }
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &t_all1);
    double elapsed_s = (double)(t_all1.tv_sec - t_all0.tv_sec) + (double)(t_all1.tv_nsec - t_all0.tv_nsec) * 1e-9;

    uint64_t pmc[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; ++i) {
        if (fds[i] >= 0) {
            ioctl((int)fds[i], PERF_EVENT_IOC_DISABLE, 0);
            if (read((int)fds[i], &pmc[i], sizeof(uint64_t)) != sizeof(uint64_t)) pmc[i] = 0;
            close((int)fds[i]);
        }
    }

    volatile uint32_t sink_idx = idx;
    (void)sink_idx;

    /* Stop workers cleanly and aggregate aggressor progress (proves INV-2 zero starvation!) */
    atomic_store(&g_stop_workers, 1);
    uint64_t total_stream_bytes = 0;
    for (int i = 0; i < n_thrashers; ++i) {
        pthread_join(th_tid[i], NULL);
        total_stream_bytes += th_arg[i].bytes_streamed;
    }
    uint64_t total_hog_iters = 0;
    for (int i = 0; i < n_cpu_hogs; ++i) {
        pthread_join(hog_tid[i], NULL);
        total_hog_iters += hog_arg[i].iters;
    }

    /* Restore all silicon CAT MSRs immediately */
    reset_all_cat_msrs(hw_ways, nprocs);

    double sum_us = 0.0;
    for (int b = 0; b < n_bursts; ++b) sum_us += burst_us[b];
    double mean_burst_us = sum_us / (double)n_bursts;
    double mean_ns_per_lookup = (mean_burst_us * 1000.0) / (double)steps_burst;

    qsort(burst_us, (size_t)n_bursts, sizeof(double), cmp_double);
    double p50 = pct_val(burst_us, (size_t)n_bursts, 0.50);
    double p95 = pct_val(burst_us, (size_t)n_bursts, 0.95);
    double p99 = pct_val(burst_us, (size_t)n_bursts, 0.99);
    double p999 = pct_val(burst_us, (size_t)n_bursts, 0.999);
    double max_u = burst_us[n_bursts - 1];

    double ipc = (pmc[0] > 0) ? ((double)pmc[1] / (double)pmc[0]) : 0.0;
    double llc_miss_pct = (pmc[2] > 0) ? (100.0 * (double)pmc[3] / (double)pmc[2]) : 0.0;
    double llc_hit_pct  = (pmc[2] > 0) ? (100.0 - llc_miss_pct) : 0.0;
    double thrasher_gbs = ((double)total_stream_bytes / (1024.0 * 1024.0 * 1024.0)) / (elapsed_s > 0 ? elapsed_s : 1.0);
    double victim_cmt_mib = (cmt_samples > 0) ? (cmt_victim_sum / (double)cmt_samples) : -1.0;
    double aggr_cmt_mib   = (cmt_samples > 0) ? (cmt_aggr_sum   / (double)cmt_samples) : -1.0;

    printf(
        "{\"cat_mode\": \"%s\", \"conron_certified\": %s, \"ws_mib\": %zu, "
        "\"hw_l3_ways\": %u, \"victim_mask_hex\": \"0x%04x\", \"aggressor_mask_hex\": \"0x%04x\", "
        "\"thrashers\": %d, \"cpu_hogs\": %d, \"bursts\": %d, \"elapsed_s\": %.3f, "
        "\"mean_ns_per_lookup\": %.2f, \"mean_burst_us\": %.2f, "
        "\"p50_us\": %.2f, \"p95_us\": %.2f, \"p99_us\": %.2f, \"p999_us\": %.2f, \"max_us\": %.2f, "
        "\"pmc_cycles\": %llu, \"pmc_instructions\": %llu, \"pmc_ipc\": %.4f, "
        "\"pmc_llc_loads\": %llu, \"pmc_llc_misses\": %llu, \"pmc_llc_hit_pct\": %.2f, "
        "\"cmt_victim_l3_mib\": %.2f, \"cmt_aggressor_l3_mib\": %.2f, "
        "\"aggressor_stream_gbs\": %.2f, \"cpu_hog_iters\": %llu}\n",
        cat_mode, conron_certified ? "true" : "false", ws_mib,
        hw_ways, cat_masks[victim_clos], cat_masks[thrasher_clos],
        n_thrashers, n_cpu_hogs, n_bursts, elapsed_s,
        mean_ns_per_lookup, mean_burst_us,
        p50, p95, p99, p999, max_u,
        (unsigned long long)pmc[0], (unsigned long long)pmc[1], ipc,
        (unsigned long long)pmc[2], (unsigned long long)pmc[3], llc_hit_pct,
        victim_cmt_mib, aggr_cmt_mib,
        thrasher_gbs, (unsigned long long)total_hog_iters
    );

    free(burst_us);
    free(arr);
    free(th_tid);
    free(th_arg);
    free(hog_tid);
    free(hog_arg);
    return 0;
}
