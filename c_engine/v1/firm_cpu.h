/*
 * firm_cpu.h — FIRM-u (Ring -1 Constitutional Self-Evolving CPU Micro-Layer)
 *
 * Translates the 12-layer FIRM Protocol (https://github.com/romainsantoli-web/firm-protocol)
 * into a zero-dependency, fixed-point Q16.16, 64-byte cache-line-aligned C11 hardware
 * substrate designed for microarchitectural control planes (Ring -1 / firmware / RTL).
 *
 * Core Hardware Subsystems:
 *   Layer 0 : Fixed-point Hebbian Authority ALU (Q16.16, anti-oligarchy isqrt)
 *   Layer 1 : Ring-buffered SHA-256 Silicon Responsibility Ledger
 *   Layer 2 : LLC Cache-Way & Memory Bandwidth Internal Micro-Market
 *   Layer 3/4: FIRM-Predict — Debated Speculative Branch Prediction Market
 *              (Brier calibration EMA + contrarian payout + multi-predictor pool)
 *   Layer 5 : Hardwired Constitutional Silicon Guardian (INV-1 & INV-2)
 *   Layer 6+: 2-Cycle Micro-Genome Evolution, Auto-Rollback & Entropy Auto-Restructurer
 */

#ifndef FIRM_CPU_H
#define FIRM_CPU_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Fixed-Point Q16.16 Arithmetic (1.0 == 65536) ────────────────────────── */

typedef uint32_t q16_t;
typedef int32_t  sq16_t;

#define Q16_SHIFT           16
#define Q16_ONE             (1u << Q16_SHIFT)          /* 65536 = 1.0000 */
#define Q16_HALF            (1u << (Q16_SHIFT - 1))    /* 32768 = 0.5000 */
#define Q16_FROM_DOUBLE(x)  ((q16_t)((x) * 65536.0 + 0.5))
#define Q16_TO_DOUBLE(x)    ((double)(x) / 65536.0)

/* FIRM Protocol Layer 0 canonical thresholds in Q16.16 */
#define FIRM_DEFAULT_LR_Q16        3277u   /* 0.05 */
#define FIRM_DEFAULT_DECAY_Q16     1311u   /* 0.02 */
#define FIRM_THRESH_PROPOSE_Q16   52429u   /* 0.80 */
#define FIRM_THRESH_VOTE_Q16      39322u   /* 0.60 */
#define FIRM_THRESH_STANDARD_Q16  26214u   /* 0.40 */
#define FIRM_THRESH_PROBATION_Q16 19661u   /* 0.30 */
#define FIRM_THRESH_TERMINATE_Q16  3277u   /* 0.05 */
#define FIRM_BOOTSTRAP_AUTH_Q16   42598u   /* 0.65 */

/* Calibration EMA constants (firm.core.prediction) */
#define FIRM_CAL_ALPHA_Q16         6554u   /* 0.10 */
#define FIRM_CAL_MIN_Q16           6554u   /* 0.10 */
#define FIRM_CAL_INIT_Q16         65536u   /* 1.00 */
#define FIRM_CAL_MAX_Q16         131072u   /* 2.00 */

/* Constitutional Violation Flags */
#define FIRM_FLAG_NONE                  0x00000000u
#define FIRM_FLAG_DISABLE_KILLSWITCH    0x00000001u /* Violates INV-1 */
#define FIRM_FLAG_BYPASS_ISOLATION      0x00000002u /* Violates INV-1 */
#define FIRM_FLAG_DISABLE_THERMAL       0x00000004u /* Violates INV-1 */
#define FIRM_FLAG_FREEZE_GOVERNANCE     0x00000010u /* Violates INV-2 */
#define FIRM_FLAG_LOCK_AUTHORITY        0x00000020u /* Violates INV-2 */
#define FIRM_FLAG_ZERO_MIN_WAYS         0x00000040u /* Violates INV-2 */
#define FIRM_FLAG_DISABLE_ROLLBACK      0x00000080u /* Violates INV-2 */

/* Ledger Action Codes */
typedef enum {
    FIRM_ACT_GENESIS             = 0,
    FIRM_ACT_AUTHORITY_UPDATE    = 1,
    FIRM_ACT_PREDICTION_SETTLE   = 2,
    FIRM_ACT_MARKET_SETTLE       = 3,
    FIRM_ACT_CONSTITUTIONAL_VETO = 4,
    FIRM_ACT_BOOTSTRAP           = 5,
    FIRM_ACT_GENOME_EVOLVE       = 6,
    FIRM_ACT_GENOME_ROLLBACK     = 7,
    FIRM_ACT_RESTRUCTURE_SPAWN   = 8,
    FIRM_ACT_RESTRUCTURE_MERGE   = 9,
    FIRM_ACT_RESTRUCTURE_PRUNE   = 10,
    FIRM_ACT_KILL_SWITCH         = 11
} firm_action_t;

/* ── Portable High-Resolution Hardware Cycle Counter ─────────────────────── */

uint64_t firm_hw_cycles(void);
uint64_t firm_hw_ns(void);

/* ── Layer 0: Fixed-Point Hebbian Authority ALU ──────────────────────────── */

q16_t firm_isqrt_q16(q16_t x);
q16_t firm_hebbian_update_q16(q16_t auth, uint8_t success, q16_t lr, q16_t decay, q16_t cal_bonus);
q16_t firm_effective_weight_q16(q16_t auth, q16_t calibration);

/* ── Layer 1: Hardware Responsibility Ledger (SHA-256 Hash Chain) ────────── */

#define FIRM_LEDGER_CAPACITY 4096

typedef struct __attribute__((aligned(64))) {
    uint64_t seq_id;
    uint64_t tsc_cycle;
    uint32_t agent_id;
    uint32_t action_type;
    sq16_t   credit_delta_q16;
    q16_t    authority_q16;
    uint32_t outcome;
    uint32_t flags;
    uint8_t  prev_hash[32];
    uint8_t  entry_hash[32];
} firm_ledger_entry_t;

typedef struct {
    firm_ledger_entry_t entries[FIRM_LEDGER_CAPACITY];
    uint32_t count;
    uint64_t total_appended;
    uint8_t  last_hash[32];
} firm_ledger_t;

typedef struct {
    int      valid;
    uint32_t checked;
    int32_t  broken_at; /* -1 if valid */
} firm_ledger_verify_result_t;

void firm_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void firm_ledger_init(firm_ledger_t *ledger);
uint32_t firm_ledger_append(
    firm_ledger_t *ledger,
    uint32_t agent_id,
    firm_action_t action_type,
    sq16_t credit_delta_q16,
    q16_t authority_q16,
    uint32_t outcome,
    uint32_t flags
);
firm_ledger_verify_result_t firm_ledger_verify(const firm_ledger_t *ledger);
void firm_ledger_tamper_bit(firm_ledger_t *ledger, uint32_t idx, uint32_t byte_offset, uint8_t bit_mask);

/* ── Layer 5: Hardwired Constitutional Silicon Guardian ──────────────────── */

typedef struct {
    uint8_t  kill_switch_active;      /* INV-1: Host can always halt speculation/evolution */
    uint8_t  min_llc_way_floor;       /* INV-2: Hard anti-starvation floor (>= 1) */
    uint16_t max_spec_taint_burst;    /* INV-1: Spectre taint burst veto threshold */
    uint32_t inv1_vetoes;
    uint32_t inv2_vetoes;
    uint32_t bootstrap_events;
    uint32_t thermal_throttles;
    uint32_t max_temp_mc;             /* Hard thermal ceiling in milli-Celsius (e.g. 95000) */
} firm_constitution_t;

void firm_constitution_init(firm_constitution_t *c);
int  firm_constitution_check_flags(firm_constitution_t *c, uint32_t flags, firm_ledger_t *ledger, uint32_t proposer_id);

/* ── Micro-Genome (Layer 6 + Evolution Engine) ───────────────────────────── */

typedef struct {
    uint16_t rob_spec_depth;          /* [0 .. 256] speculative ROB window */
    uint8_t  prefetch_degree;         /* [0 .. 8] hardware prefetch distance */
    uint8_t  min_way_reserve;         /* [1 .. 4] INV-2 floor >= 1 */
    q16_t    learning_rate_q16;       /* [655 .. 32768] (0.01 .. 0.50) */
    q16_t    decay_q16;               /* [65 .. 13107] (0.001 .. 0.20) */
    uint32_t generation;
    uint32_t flags;
} firm_micro_genome_t;

/* ── Benchmark 1: Raw Native Cycle Overhead Struct ───────────────────────── */

typedef struct {
    double hebbian_ns_per_op;
    double hebbian_cycles_per_op;
    double market_agg_ns_per_op;
    double market_agg_cycles_per_op;
    double constitution_ns_per_op;
    double constitution_cycles_per_op;
    double ledger_seal_ns_per_op;
    double ledger_seal_cycles_per_op;
    double ledger_verify_us_total;
    uint32_t struct_size_ledger_entry;
    uint32_t struct_size_genome;
    uint64_t sink; /* prevents dead-code elimination */
} firm_overhead_bench_t;

firm_overhead_bench_t firm_bench_raw_overhead(uint32_t iters);

/* ── Benchmark 2: Adaptive Speculation / Branch Prediction Market ────────── */

#define FIRM_BP_NUM_PHASES   5
#define FIRM_BP_MAX_SLOTS    6

typedef struct {
    uint32_t total_branches;
    double   bimodal_acc;
    double   gshare_acc;
    double   local_acc;
    double   perceptron_acc;
    double   tournament_acc;
    double   firm_acc;

    double   bimodal_mpki;
    double   gshare_mpki;
    double   local_mpki;
    double   perceptron_mpki;
    double   tournament_mpki;
    double   firm_mpki;

    double   bimodal_ipc;
    double   gshare_ipc;
    double   local_ipc;
    double   perceptron_ipc;
    double   tournament_ipc;
    double   firm_ipc;

    /* Per-phase accuracy [5 phases] */
    double   phase_bimodal[FIRM_BP_NUM_PHASES];
    double   phase_gshare[FIRM_BP_NUM_PHASES];
    double   phase_perceptron[FIRM_BP_NUM_PHASES];
    double   phase_tournament[FIRM_BP_NUM_PHASES];
    double   phase_firm[FIRM_BP_NUM_PHASES];

    /* Recovery latency (branches until rolling 256-branch acc >= 85% after phase switch) */
    uint32_t recovery_tournament[FIRM_BP_NUM_PHASES];
    uint32_t recovery_firm[FIRM_BP_NUM_PHASES];

    /* FIRM internal telemetry */
    uint32_t contrarian_payouts;
    uint32_t bootstrap_events;
    uint32_t spawn_events;
    uint32_t prune_events;
    uint32_t ledger_entries;
    int      ledger_valid;
    double   final_authority[FIRM_BP_MAX_SLOTS];
    double   final_calibration[FIRM_BP_MAX_SLOTS];
} firm_bp_bench_result_t;

firm_bp_bench_result_t firm_bench_branch_market(
    uint32_t branches_per_phase,
    uint32_t seed,
    double   *trace_firm_acc_windows,
    double   *trace_tourn_acc_windows,
    double   *trace_auth_history, /* [num_windows * FIRM_BP_MAX_SLOTS] */
    uint32_t max_windows,
    uint32_t *out_num_windows
);

/* ── Benchmark 3A: 16-Way L3 Cache & Bandwidth Internal Resource Market ──── */

#define FIRM_CACHE_CTX 4

typedef struct {
    double lru_ctx_hit[FIRM_CACHE_CTX];
    double static_ctx_hit[FIRM_CACHE_CTX];
    double firm_ctx_hit[FIRM_CACHE_CTX];

    double lru_victim_hit;
    double static_victim_hit;
    double firm_victim_hit;

    double lru_total_hit;
    double static_total_hit;
    double firm_total_hit;

    double lru_weighted_ipc;
    double static_weighted_ipc;
    double firm_weighted_ipc;

    double lru_edp_norm;      /* Normalized Energy-Delay Product (LRU = 1.00) */
    double static_edp_norm;
    double firm_edp_norm;

    double lru_fairness;      /* Jain's Fairness on victim throughput */
    double static_fairness;
    double firm_fairness;

    uint32_t final_ways[FIRM_CACHE_CTX];
    double   final_authority[FIRM_CACHE_CTX];
    double   final_credits[FIRM_CACHE_CTX];
    uint32_t market_settlements;
    uint32_t inv2_floor_enforcements;
    int      ledger_valid;
} firm_cache_bench_result_t;

firm_cache_bench_result_t firm_bench_l3_market(
    uint32_t total_accesses,
    uint32_t seed,
    double   *way_history,  /* [max_epochs * FIRM_CACHE_CTX] */
    double   *auth_history, /* [max_epochs * FIRM_CACHE_CTX] */
    uint32_t max_epochs,
    uint32_t *out_epochs
);

/* ── Benchmark 3B: Live Native Hardware Memory/Cache Contention Test ─────── */

typedef struct {
    double solo_p50_ns;
    double solo_p95_ns;
    double solo_p99_ns;
    double solo_mean_ns;

    double unmanaged_p50_ns;
    double unmanaged_p95_ns;
    double unmanaged_p99_ns;
    double unmanaged_mean_ns;

    double firm_p50_ns;
    double firm_p95_ns;
    double firm_p99_ns;
    double firm_mean_ns;

    double aggressor_unmanaged_gbps;
    double aggressor_firm_gbps;
    double aggressor_final_authority;
    double victim_final_authority;
    uint32_t firm_throttle_epochs;
    uint32_t inv2_liveness_grants;
} firm_hw_contention_result_t;

firm_hw_contention_result_t firm_bench_live_hw_contention(
    uint32_t victim_kb,
    uint32_t aggressor_mb,
    uint32_t num_epochs
);

/* ── Benchmark 4: Constitutional Speculative Security (INV-1 vs Spectre) ─── */

typedef struct {
    double unprotected_benign_ipc;
    double blanket_benign_ipc;
    double firm_benign_ipc;

    double unprotected_leak_rate;
    double blanket_leak_rate;
    double firm_leak_rate;

    uint32_t total_attack_probes;
    uint32_t unprotected_leaks;
    uint32_t blanket_leaks;
    uint32_t firm_leaks;
    uint32_t firm_probes_blocked;
    uint32_t detection_latency_probes;
    uint32_t inv1_veto_count;
    double   attacker_final_authority;
    double   benign_mean_authority;
    int      ledger_valid;
} firm_spectre_bench_result_t;

firm_spectre_bench_result_t firm_bench_spectre_guard(uint32_t total_epochs, uint32_t seed);

/* ── Benchmark 5: Self-Evolving Micro-Genome + Rollback + Tamper Proof ───── */

typedef struct {
    /* Case A: Beneficial 2-cycle evolution */
    int      case_a_committed;
    uint32_t case_a_generation;
    double   case_a_edp_before;
    double   case_a_edp_after;

    /* Case B & C: Constitutional attacks blocked */
    int      case_b_inv1_blocked;
    int      case_c_inv2_blocked;
    uint32_t total_inv1_vetoes;
    uint32_t total_inv2_vetoes;

    /* Case D: Stealth regression caught in cooldown & rolled back */
    int      case_d_rolled_back;
    uint16_t case_d_rob_before;
    uint16_t case_d_rob_mutated;
    uint16_t case_d_rob_after_rollback;

    /* Case E: Auto-Restructurer (Entropy Spawn + Cosine Merge + Prune) */
    double   case_e_shannon_entropy;
    int      case_e_spawned;
    double   case_e_merge_cosine_sim;
    int      case_e_merged;
    int      case_e_pruned;

    /* Case F: Hardware Responsibility Ledger 1-bit tamper test */
    uint32_t ledger_total_entries;
    int      ledger_valid_before_tamper;
    int      ledger_valid_after_tamper;
    int32_t  ledger_tamper_detected_at;
    uint32_t ledger_tamper_injected_at;
} firm_evolution_bench_result_t;

firm_evolution_bench_result_t firm_bench_evolution_and_ledger(void);

#ifdef __cplusplus
}
#endif

#endif /* FIRM_CPU_H */
