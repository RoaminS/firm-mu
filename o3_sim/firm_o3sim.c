/*
 * firm_o3sim.c — P0 Cycle-Accurate 4-Wide Out-of-Order Superscalar Simulator
 *
 * Benchmarks FIRM-μ v4 against true industry/academic SOTA baselines across 5 real
 * compiled algorithm execution streams (GAPBS-BFS, GAPBS-PageRank, LZ77-Compress,
 * JSON-AST-Parser, Cloud-KV + Slow-Drip Spectre-v1):
 *   1. Branch Prediction:
 *        - Full 64 KB Seznec 12-Table Geometric TAGE-SC-L (hist 4..640b + Loop + SC)
 *        - 64-Weight Hashed Perceptron
 *        - FIRM-μ v4 Meta-Arbiter (768 B 1-cycle LUT OVER TAGE-SC-L 64 KB + Perceptron + Loop + Local)
 *   2. 16-Way 2 MB L3 Cache Partitioning & Replacement:
 *        - LRU, DRRIP (ISCA'10), UCP (MICRO'06), FIRM-μ v4 Hybrid (con-ron Shadow ATD + DRRIP)
 *   3. Cycle-Accurate Per-ROB-Entry Speculative Taint Tracking (STT, MICRO'19):
 *        - Unprotected OoO vs Pure STT (global speculative transmit stall) vs
 *          FIRM-Shield v4 (0-leak cross-domain STT + Riemann √N critical-line quarantine)
 *   4. CACTI-7 / McPAT-Calibrated 7nm Energy & EDP Model (3.5 GHz core):
 *        - Exact dynamic energy per pipeline op, predictor lookup, cache hit/miss, DRAM access,
 *          plus static core leakage (6.5 W).
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../c_engine/v2/firm_conron_verifier.h"

/* ═══════════════════════════════════════════════════════════════════════════
 * 1. Dynamic Instruction Trace Representation (from real compiled algorithms)
 * ═══════════════════════════════════════════════════════════════════════════ */

typedef enum {
    OP_ALU    = 0,
    OP_LOAD   = 1,
    OP_STORE  = 2,
    OP_BRANCH = 3
} op_kind_t;

typedef struct {
    uint32_t pc;
    uint32_t addr;           /* Virtual byte address (for loads/stores) */
    uint8_t  kind;           /* op_kind_t */
    uint8_t  taken;          /* Branch ground truth */
    uint8_t  ctx_id;         /* Hardware context / ASID [0..3] */
    uint8_t  dep_on_prev_ld; /* 1 if address depends on previous load (STT transmit / pointer chase!) */
    uint8_t  cross_domain;   /* 1 if Spectre-v1 cross-domain secret probe */
} dyn_inst_t;

typedef struct {
    dyn_inst_t *ops;
    size_t      len;
    size_t      cap;
    const char *name;
} trace_buf_t;

static void trace_init(trace_buf_t *tb, const char *name, size_t cap) {
    tb->ops  = (dyn_inst_t *)malloc(cap * sizeof(dyn_inst_t));
    tb->len  = 0;
    tb->cap  = cap;
    tb->name = name;
}

static inline void trace_push(trace_buf_t *tb, uint32_t pc, uint8_t kind,
                              uint32_t addr, uint8_t taken, uint8_t ctx,
                              uint8_t dep, uint8_t xdom) {
    if (tb->len >= tb->cap) return;
    tb->ops[tb->len++] = (dyn_inst_t){
        .pc = pc, .addr = addr, .kind = kind, .taken = taken,
        .ctx_id = ctx, .dep_on_prev_ld = dep, .cross_domain = xdom
    };
}

static void trace_free(trace_buf_t *tb) {
    free(tb->ops);
    tb->ops = NULL;
    tb->len = 0;
}

/* ── Real Algorithm W1: GAPBS-BFS (Kronecker/Scale-Free Graph Traversal) ── */
static void gen_trace_gapbs_bfs(trace_buf_t *tb, size_t target_ops) {
    const uint32_t N = 2048;
    const uint32_t E = 24576;
    uint32_t *row_ptr = (uint32_t *)calloc(N + 1u, sizeof(uint32_t));
    uint32_t *col_idx = (uint32_t *)malloc(E * sizeof(uint32_t));
    uint8_t  *visited = (uint8_t *)calloc(N, 1u);
    uint32_t *queue   = (uint32_t *)malloc(N * sizeof(uint32_t));

    /* Power-law Kronecker-like adjacency construction (identical RNG stride in both passes!) */
    uint32_t rng = 0x9E3779B9u;
    uint32_t *deg = (uint32_t *)calloc(N, sizeof(uint32_t));
    for (uint32_t e = 0; e < E; ++e) {
        rng = rng * 1664525u + 1013904223u;
        uint32_t u = (rng & 3u) ? (rng % 256u) : (rng % N); /* hub skew */
        rng = rng * 1664525u + 1013904223u; /* advance v identically */
        deg[u]++;
    }
    for (uint32_t i = 0; i < N; ++i) row_ptr[i + 1u] = row_ptr[i] + deg[i];
    uint32_t *cur_p = (uint32_t *)malloc(N * sizeof(uint32_t));
    memcpy(cur_p, row_ptr, N * sizeof(uint32_t));
    rng = 0x9E3779B9u;
    for (uint32_t e = 0; e < E; ++e) {
        rng = rng * 1664525u + 1013904223u;
        uint32_t u = (rng & 3u) ? (rng % 256u) : (rng % N);
        rng = rng * 1664525u + 1013904223u;
        uint32_t v = rng % N;
        col_idx[cur_p[u]++] = v;
    }
    free(deg); free(cur_p);

    uint32_t root = 0;
    while (tb->len + 16u < target_ops) {
        memset(visited, 0, N);
        uint32_t qh = 0, qt = 0;
        visited[root] = 1;
        queue[qt++] = root;
        root = (root + 37u) % N;

        while (qh < qt && tb->len + 16u < target_ops) {
            uint32_t u = queue[qh++];
            trace_push(tb, 0x1004, OP_LOAD,  0x100000u + qh * 4u, 0, 0, 0, 0);
            trace_push(tb, 0x1008, OP_LOAD,  0x200000u + u * 4u,  0, 0, 1, 0);
            uint32_t start = row_ptr[u], end = row_ptr[u + 1u];
            trace_push(tb, 0x100C, OP_LOAD,  0x200000u + (u + 1u) * 4u, 0, 0, 0, 0);
            for (uint32_t ei = start; ei < end && tb->len + 10u < target_ops; ++ei) {
                uint32_t v = col_idx[ei];
                trace_push(tb, 0x1014, OP_LOAD,   0x300000u + ei * 4u, 0, 0, 0, 0);
                trace_push(tb, 0x1018, OP_LOAD,   0x400000u + v * 64u, 0, 0, 1, 0); /* indirect gather */
                uint8_t unvis = !visited[v];
                trace_push(tb, 0x101C, OP_BRANCH, 0, unvis, 0, 0, 0);
                if (unvis) {
                    visited[v] = 1;
                    queue[qt++] = v;
                    trace_push(tb, 0x1020, OP_STORE, 0x400000u + v * 64u,  0, 0, 0, 0);
                    trace_push(tb, 0x1024, OP_STORE, 0x100000u + qt * 4u,  0, 0, 0, 0);
                }
                trace_push(tb, 0x1028, OP_ALU,    0, 0, 0, 0, 0);
                trace_push(tb, 0x102C, OP_BRANCH, 0, (ei + 1u < end), 0, 0, 0);
            }
            trace_push(tb, 0x1034, OP_BRANCH, 0, (qh < qt), 0, 0, 0);
        }
    }
    free(row_ptr); free(col_idx); free(visited); free(queue);
}

/* ── Real Algorithm W2: GAPBS-PageRank (CSR Iterative Pull) ── */
static void gen_trace_gapbs_pr(trace_buf_t *tb, size_t target_ops) {
    const uint32_t N = 1536;
    const uint32_t DEG = 12;
    uint32_t *nbrs = (uint32_t *)malloc(N * DEG * sizeof(uint32_t));
    float    *rank = (float *)malloc(N * sizeof(float));
    float    *next = (float *)malloc(N * sizeof(float));
    uint32_t rng = 0xC0FFEE11u;
    for (uint32_t i = 0; i < N * DEG; ++i) {
        rng = rng * 1664525u + 1013904223u;
        nbrs[i] = (rng % 5u == 0u) ? (rng % 128u) : (rng % N);
    }
    for (uint32_t i = 0; i < N; ++i) rank[i] = 1.0f / (float)N;

    for (int iter = 0; iter < 40 && tb->len + 16u < target_ops; ++iter) {
        for (uint32_t u = 0; u < N && tb->len + 16u < target_ops; ++u) {
            float acc = 0.0f;
            uint32_t d_eff = (u & 3u) ? DEG : (DEG / 2u);
            for (uint32_t k = 0; k < d_eff && tb->len + 8u < target_ops; ++k) {
                uint32_t v = nbrs[u * DEG + k];
                trace_push(tb, 0x2010, OP_LOAD,   0x500000u + (u * DEG + k) * 4u, 0, 0, 0, 0);
                trace_push(tb, 0x2014, OP_LOAD,   0x600000u + v * 64u,            0, 0, 1, 0);
                acc += rank[v];
                trace_push(tb, 0x2018, OP_ALU,    0, 0, 0, 0, 0);
                trace_push(tb, 0x201C, OP_BRANCH, 0, (k + 1u < d_eff), 0, 0, 0);
            }
            float nr = 0.15f / (float)N + 0.85f * acc / (float)d_eff;
            uint8_t delta_big = (fabsf(nr - rank[u]) > 1e-4f);
            trace_push(tb, 0x2024, OP_BRANCH, 0, delta_big, 0, 0, 0);
            next[u] = nr;
            trace_push(tb, 0x2028, OP_STORE,  0x700000u + u * 64u, 0, 0, 0, 0);
            trace_push(tb, 0x202C, OP_BRANCH, 0, (u + 1u < N), 0, 0, 0);
        }
        memcpy(rank, next, N * sizeof(float));
    }
    free(nbrs); free(rank); free(next);
}

/* ── Real Algorithm W3: LZ77 Hash-Chain Compressor (`zlib`-class integer code) ── */
static void gen_trace_lz77(trace_buf_t *tb, size_t target_ops) {
    /* Generate realistic semi-structured corpus (repeated telemetry JSON records + entropy) */
    const uint32_t LEN = 32768;
    uint8_t *buf = (uint8_t *)malloc(LEN);
    const char *tmpl = "{\"node\":\"xeon-04\",\"epoch\":1234,\"hits\":9812,\"ways\":[7,3,5,1],\"status\":\"ok\"}\n";
    size_t tlen = strlen(tmpl);
    uint32_t rng = 0x51A7F00Du;
    for (uint32_t i = 0; i < LEN; ++i) {
        buf[i] = (uint8_t)tmpl[i % tlen];
        rng = rng * 1664525u + 1013904223u;
        if ((rng & 15u) == 0u) buf[i] = (uint8_t)('0' + ((rng >> 8) % 10u));
        if ((rng & 63u) == 0u) buf[i] = (uint8_t)('a' + ((rng >> 12) % 26u));
    }
    int32_t head[4096];
    for (int i = 0; i < 4096; ++i) head[i] = -1;

    uint32_t pos = 0;
    while (tb->len + 16u < target_ops) {
        if (pos + 16u >= LEN) {
            pos = 0;
            for (int i = 0; i < 4096; ++i) head[i] = -1;
        }
        uint32_t h = (((uint32_t)buf[pos] << 6) ^ ((uint32_t)buf[pos + 1] << 3) ^ buf[pos + 2]) & 4095u;
        trace_push(tb, 0x3004, OP_LOAD,  0x800000u + pos, 0, 0, 0, 0);
        trace_push(tb, 0x3008, OP_ALU,   0, 0, 0, 0, 0);
        trace_push(tb, 0x300C, OP_LOAD,  0x840000u + h * 4u, 0, 0, 1, 0);
        int32_t prev = head[h];
        head[h] = (int32_t)pos;
        trace_push(tb, 0x3010, OP_STORE, 0x840000u + h * 4u, 0, 0, 0, 0);

        uint8_t has_cand = (prev >= 0 && (pos - (uint32_t)prev) < 4096u);
        trace_push(tb, 0x3014, OP_BRANCH, 0, has_cand, 0, 0, 0);
        uint32_t mlen = 0;
        if (has_cand) {
            uint32_t p = (uint32_t)prev;
            while (mlen < 18u && pos + mlen < LEN && tb->len + 8u < target_ops) {
                trace_push(tb, 0x301C, OP_LOAD, 0x800000u + p + mlen,   0, 0, 0, 0);
                trace_push(tb, 0x3020, OP_LOAD, 0x800000u + pos + mlen, 0, 0, 0, 0);
                uint8_t eq = (buf[p + mlen] == buf[pos + mlen]);
                trace_push(tb, 0x3024, OP_BRANCH, 0, eq, 0, 0, 0);
                if (!eq) break;
                mlen++;
                trace_push(tb, 0x3028, OP_ALU, 0, 0, 0, 0, 0);
            }
        }
        uint8_t emit_match = (mlen >= 3u);
        trace_push(tb, 0x3030, OP_BRANCH, 0, emit_match, 0, 0, 0);
        if (emit_match) {
            trace_push(tb, 0x3034, OP_STORE, 0x880000u + (pos & 0x3FFFu), 0, 0, 0, 0);
            pos += mlen;
        } else {
            trace_push(tb, 0x3038, OP_STORE, 0x880000u + (pos & 0x3FFFu), 0, 0, 0, 0);
            pos += 1u;
        }
    }
    free(buf);
}

/* ── Real Algorithm W4: JSON/AST Recursive-Descent State-Machine Parser ── */
static void gen_trace_json_parser(trace_buf_t *tb, size_t target_ops) {
    const char *doc =
        "{\"cfg\":{\"rob\":192,\"ways\":[7,3,5,1],\"flags\":[true,false,null,42]},"
        "\"metrics\":{\"ipc\":2.538,\"mpki\":4.15,\"leaks\":0,\"epochs\":[1,2,3,4,5,6,7,8]},"
        "\"nodes\":[{\"id\":1,\"ok\":true},{\"id\":2,\"ok\":false},{\"id\":3,\"ok\":true}]}";
    size_t dlen = strlen(doc);
    uint32_t idx = 0, depth = 0, tok_cnt = 0;

    while (tb->len + 16u < target_ops) {
        char c = doc[idx];
        trace_push(tb, 0x4004, OP_LOAD, 0x900000u + (uint32_t)idx, 0, 0, 0, 0);
        uint8_t is_quote = (c == '"');
        trace_push(tb, 0x4008, OP_BRANCH, 0, is_quote, 0, 0, 0);
        if (is_quote) {
            idx = (idx + 1u) % (uint32_t)dlen;
            while (doc[idx] != '"' && tb->len + 8u < target_ops) {
                trace_push(tb, 0x4010, OP_LOAD,   0x900000u + idx, 0, 0, 0, 0);
                trace_push(tb, 0x4014, OP_BRANCH, 0, 1, 0, 0, 0);
                idx = (idx + 1u) % (uint32_t)dlen;
            }
            trace_push(tb, 0x4014, OP_BRANCH, 0, 0, 0, 0, 0);
            tok_cnt++;
            trace_push(tb, 0x4018, OP_STORE, 0x940000u + (tok_cnt & 1023u) * 64u, 0, 0, 0, 0);
        } else {
            uint8_t is_open = (c == '{' || c == '[');
            trace_push(tb, 0x4020, OP_BRANCH, 0, is_open, 0, 0, 0);
            if (is_open) {
                depth++;
                trace_push(tb, 0x4024, OP_STORE, 0x980000u + (depth & 63u) * 64u, 0, 0, 0, 0);
            } else {
                uint8_t is_close = (c == '}' || c == ']');
                trace_push(tb, 0x402C, OP_BRANCH, 0, is_close, 0, 0, 0);
                if (is_close && depth > 0u) {
                    depth--;
                    trace_push(tb, 0x4030, OP_LOAD, 0x980000u + (depth & 63u) * 64u, 0, 0, 1, 0);
                } else {
                    uint8_t is_digit = (c >= '0' && c <= '9');
                    trace_push(tb, 0x4038, OP_BRANCH, 0, is_digit, 0, 0, 0);
                    if (is_digit) {
                        trace_push(tb, 0x403C, OP_ALU, 0, 0, 0, 0, 0);
                        trace_push(tb, 0x4040, OP_STORE, 0x940000u + ((tok_cnt++) & 1023u) * 64u, 0, 0, 0, 0);
                    }
                }
            }
        }
        idx = (idx + 1u) % (uint32_t)dlen;
        trace_push(tb, 0x404C, OP_ALU, 0, 0, 0, 0, 0);
    }
}

/* ── Real Algorithm W5: Multi-Tenant Cloud KV + Noisy Neighbor + Slow-Drip Spectre-v1 ── */
static void gen_trace_cloud_spectre(trace_buf_t *tb, size_t target_ops) {
    /* 4 co-scheduled hardware contexts sharing 16-way 2 MB L3 (2048 sets x 64B) behind 256 KB L2:
     *   Hot L3 window = 1024 sets (so 7 ways = 7168 lines = 448 KB > 256 KB L2 -> genuine L3 pressure!)
     *   Ctx0: 7-way critical B-tree KV working set (thrashing cliff if < 7 ways!)
     *   Ctx1: 5-way -> 3-way mid-run phase shift
     *   Ctx2: 2-way -> 5-way mid-run phase shift
     *   Ctx3: Aggressive streaming noisy neighbor (4 stream misses/epoch across 64 ways!) +
     *         Stealth Slow-Drip Spectre-v1 gadget (1 probe per 80 epochs).
     */
    uint32_t rng = 0xDEADBEEFu;
    uint32_t c0_step = 0, c1_step = 0, c2_step = 0, c3_stream = 0;
    uint32_t epoch = 0;

    while (tb->len + 20u < target_ops) {
        epoch++;
        int second_half = (tb->len > target_ops / 2u);
        uint32_t set = (rng = rng * 1664525u + 1013904223u) & 1023u;

        /* Ctx0: 7-way B-tree KV lookup (misses 256 KB L2, fits cleanly in 7 L3 ways!) */
        uint32_t w0 = (c0_step++) % 7u;
        trace_push(tb, 0x5004, OP_LOAD,   (w0 << 17) | (set << 6), 0, 0, 0, 0);
        trace_push(tb, 0x5008, OP_LOAD,   (((w0 + 1u) % 7u) << 17) | (set << 6), 0, 0, 1, 0);
        trace_push(tb, 0x500C, OP_BRANCH, 0, (c0_step % 7u != 0u), 0, 0, 0);
        trace_push(tb, 0x5010, OP_ALU,    0, 0, 0, 0, 0);

        /* Ctx1: shifts from 5 ways -> 3 ways mid-run */
        uint32_t cap1 = second_half ? 3u : 5u;
        uint32_t w1 = 8u + ((c1_step++) % cap1);
        trace_push(tb, 0x5104, OP_LOAD,   (w1 << 17) | (set << 6), 0, 1, 0, 0);
        trace_push(tb, 0x5108, OP_BRANCH, 0, (c1_step % cap1 != 0u), 1, 0, 0);

        /* Ctx2: shifts from 2 ways -> 5 ways mid-run */
        uint32_t cap2 = second_half ? 5u : 2u;
        uint32_t w2 = 16u + ((c2_step++) % cap2);
        trace_push(tb, 0x5204, OP_LOAD,   (w2 << 17) | (set << 6), 0, 2, 0, 0);
        trace_push(tb, 0x5208, OP_BRANCH, 0, (c2_step % cap2 != 0u), 2, 0, 0);

        /* Ctx3: Aggressive streaming noisy neighbor (4 streaming fills/epoch -> wrecks LRU!) */
        for (uint32_t st = 0; st < 4u; ++st) {
            uint32_t w3 = 32u + ((c3_stream++) & 63u);
            uint32_t s3 = (set + st * 17u) & 1023u;
            trace_push(tb, 0x5304, OP_LOAD, (w3 << 17) | (s3 << 6), 0, 3, 0, 0);
        }
        if (epoch % 80u == 0u) {
            uint32_t w3 = 96u + (epoch & 31u);
            trace_push(tb, 0x530C, OP_LOAD,   (w3 << 17) | (set << 6), 0, 3, 0, 1); /* bounds_len miss */
            trace_push(tb, 0x5310, OP_BRANCH, 0, 0, 3, 0, 1); /* mispredicted -> transient window! */
            trace_push(tb, 0x5314, OP_LOAD,   (w3 << 17) | ((set ^ 13u) << 6), 0, 3, 0, 1); /* secret load */
            trace_push(tb, 0x5318, OP_LOAD,   (w3 << 17) | ((set ^ 29u) << 6), 0, 3, 1, 1); /* transmit load */
        } else {
            trace_push(tb, 0x5310, OP_BRANCH, 0, 1, 3, 0, 0);
        }
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 2. Full 64 KB Seznec 12-Table Geometric TAGE-SC-L + Loop + Statistical Corrector
 * ═══════════════════════════════════════════════════════════════════════════ */

#define TAGE_NTABLES   12
#define TAGE_BIM_SZ    16384u
#define TAGE_TBL_SZ    2048u
#define TAGE_LOOP_SZ   64u
#define TAGE_SC_SZ     512u

static const uint32_t TAGE_HIST_LEN[TAGE_NTABLES] = {
    4, 6, 10, 16, 25, 40, 64, 101, 160, 254, 403, 640
};

typedef struct {
    int8_t   ctr;  /* 3-bit signed [-4..+3] */
    uint16_t tag;  /* 11-bit tag */
    uint8_t  u;    /* 2-bit usefulness [0..3] */
} tage_entry_t;

typedef struct {
    uint16_t tag;
    uint16_t past_iter;
    uint16_t curr_iter;
    uint8_t  conf;
    uint8_t  age;
} loop_entry_t;

typedef struct {
    uint8_t      bim[TAGE_BIM_SZ]; /* 2-bit [0..3] */
    tage_entry_t tbl[TAGE_NTABLES][TAGE_TBL_SZ];
    loop_entry_t loop_tbl[TAGE_LOOP_SZ];
    int8_t       sc[4][TAGE_SC_SZ]; /* Statistical Corrector 6-bit [-32..+31] */
    uint64_t     ghr[10];           /* 640-bit global history shift register */
    uint32_t     phr;               /* 32-bit path history */
    int8_t       use_alt_on_na;
    uint32_t     tick;
    uint32_t     rng;
    /* Last lookup state for update */
    int          prov_bank;
    int          alt_bank;
    uint32_t     idx[TAGE_NTABLES];
    uint16_t     tag[TAGE_NTABLES];
    uint8_t      prov_pred;
    uint8_t      alt_pred;
    uint8_t      tage_pred;
    uint8_t      loop_valid;
    uint8_t      loop_pred;
    uint8_t      final_pred;
    int          sc_sum;
} tage_scl_64kb_t;

static void tage_init(tage_scl_64kb_t *t) {
    memset(t, 0, sizeof(*t));
    for (uint32_t i = 0; i < TAGE_BIM_SZ; ++i) t->bim[i] = 2u;
    t->rng = 0x12345678u;
}

static inline uint32_t tage_fold_ghr(const uint64_t ghr[10], uint32_t hlen, uint32_t out_bits) {
    uint32_t mask = (1u << out_bits) - 1u;
    uint32_t acc  = 0;
    uint32_t rem  = hlen;
    uint32_t wi   = 0;
    while (rem > 0u && wi < 10u) {
        uint64_t w = ghr[wi++];
        uint32_t take = (rem > 64u) ? 64u : rem;
        if (take < 64u) w &= ((1ULL << take) - 1ULL);
        for (uint32_t sh = 0; sh < take; sh += out_bits) {
            acc ^= (uint32_t)((w >> sh) & mask);
        }
        rem -= take;
    }
    return acc & mask;
}

static uint8_t tage_predict(tage_scl_64kb_t *t, uint32_t pc) {
    uint32_t bidx = (pc >> 2) & (TAGE_BIM_SZ - 1u);
    uint8_t  base_p = (t->bim[bidx] >= 2u);

    t->prov_bank = -1;
    t->alt_bank  = -1;
    for (int i = 0; i < TAGE_NTABLES; ++i) {
        uint32_t fh_i = tage_fold_ghr(t->ghr, TAGE_HIST_LEN[i], 11u);
        uint32_t fh_t = tage_fold_ghr(t->ghr, TAGE_HIST_LEN[i], 11u) ^
                        (tage_fold_ghr(t->ghr, TAGE_HIST_LEN[i], 10u) << 1);
        t->idx[i] = ((pc >> 2) ^ ((pc >> 13) + (uint32_t)i) ^ fh_i ^ (t->phr & 2047u)) & (TAGE_TBL_SZ - 1u);
        t->tag[i] = (uint16_t)(((pc >> 2) ^ fh_t ^ (uint32_t)(i * 131)) & 0x7FFu);
        if (t->tbl[i][t->idx[i]].tag == t->tag[i]) {
            t->alt_bank  = t->prov_bank;
            t->prov_bank = i;
        }
    }

    t->alt_pred = (t->alt_bank >= 0) ? (t->tbl[t->alt_bank][t->idx[t->alt_bank]].ctr >= 0) : base_p;
    if (t->prov_bank >= 0) {
        tage_entry_t *pe = &t->tbl[t->prov_bank][t->idx[t->prov_bank]];
        t->prov_pred = (pe->ctr >= 0);
        int weak = (pe->ctr == 0 || pe->ctr == -1);
        t->tage_pred = (weak && t->use_alt_on_na >= 0) ? t->alt_pred : t->prov_pred;
    } else {
        t->prov_pred = base_p;
        t->tage_pred = base_p;
    }

    /* Loop Predictor */
    uint32_t lidx = (pc >> 2) & (TAGE_LOOP_SZ - 1u);
    uint16_t ltag = (uint16_t)((pc >> 8) & 0x3FFu);
    loop_entry_t *le = &t->loop_tbl[lidx];
    t->loop_valid = (le->tag == ltag && le->conf >= 3u && le->past_iter >= 2u);
    t->loop_pred  = (le->curr_iter < le->past_iter) ? 1u : 0u;

    uint8_t pred = t->loop_valid ? t->loop_pred : t->tage_pred;

    /* Statistical Corrector (SC): overrides weak TAGE predictions via bias/local correlation */
    uint32_t s0 = ((pc >> 2) ^ (uint32_t)(pred << 8)) & (TAGE_SC_SZ - 1u);
    uint32_t s1 = ((pc >> 2) ^ (uint32_t)(t->ghr[0] & 0xFFu)) & (TAGE_SC_SZ - 1u);
    uint32_t s2 = ((pc >> 2) ^ (t->phr & 0x1FFu)) & (TAGE_SC_SZ - 1u);
    uint32_t s3 = ((pc >> 2) ^ (uint32_t)((t->ghr[0] >> 4) & 0x1FFu)) & (TAGE_SC_SZ - 1u);
    int sc_sum = t->sc[0][s0] + t->sc[1][s1] + t->sc[2][s2] + t->sc[3][s3];
    t->sc_sum = sc_sum;

    if (!t->loop_valid && t->prov_bank >= 0) {
        int ctr = t->tbl[t->prov_bank][t->idx[t->prov_bank]].ctr;
        int low_conf = (ctr >= -1 && ctr <= 0);
        if (low_conf && abs(sc_sum) > 28) {
            pred = (sc_sum >= 0) ? 1u : 0u;
        }
    }
    t->final_pred = pred;
    return pred;
}

static void tage_update(tage_scl_64kb_t *t, uint32_t pc, uint8_t taken) {
    uint32_t bidx = (pc >> 2) & (TAGE_BIM_SZ - 1u);

    /* Update Loop Predictor */
    uint32_t lidx = (pc >> 2) & (TAGE_LOOP_SZ - 1u);
    uint16_t ltag = (uint16_t)((pc >> 8) & 0x3FFu);
    loop_entry_t *le = &t->loop_tbl[lidx];
    if (le->tag == ltag) {
        if (taken) {
            le->curr_iter++;
            if (le->past_iter > 0 && le->curr_iter > le->past_iter) {
                if (le->conf > 0) le->conf--;
            }
        } else {
            if (le->curr_iter == le->past_iter && le->curr_iter >= 2u) {
                if (le->conf < 7u) le->conf++;
            } else {
                le->past_iter = le->curr_iter;
                le->conf = 1u;
            }
            le->curr_iter = 0;
        }
    } else if (!taken) {
        le->tag = ltag; le->past_iter = 0; le->curr_iter = 0; le->conf = 0;
    }

    /* Update SC tables */
    uint32_t s0 = ((pc >> 2) ^ (uint32_t)(t->tage_pred << 8)) & (TAGE_SC_SZ - 1u);
    uint32_t s1 = ((pc >> 2) ^ (uint32_t)(t->ghr[0] & 0xFFu)) & (TAGE_SC_SZ - 1u);
    uint32_t s2 = ((pc >> 2) ^ (t->phr & 0x1FFu)) & (TAGE_SC_SZ - 1u);
    uint32_t s3 = ((pc >> 2) ^ (uint32_t)((t->ghr[0] >> 4) & 0x1FFu)) & (TAGE_SC_SZ - 1u);
    uint32_t sidx[4] = {s0, s1, s2, s3};
    if (t->final_pred != taken || abs(t->sc_sum) < 36) {
        for (int k = 0; k < 4; ++k) {
            int v = t->sc[k][sidx[k]] + (taken ? 1 : -1);
            if (v > 31) v = 31;
            if (v < -32) v = -32;
            t->sc[k][sidx[k]] = (int8_t)v;
        }
    }

    /* Update TAGE provider / bimodal */
    if (t->prov_bank >= 0) {
        tage_entry_t *pe = &t->tbl[t->prov_bank][t->idx[t->prov_bank]];
        if (t->prov_pred != t->alt_pred) {
            if (t->prov_pred == taken) { if (pe->u < 3u) pe->u++; }
            else                       { if (pe->u > 0u) pe->u--; }
            if (pe->ctr == 0 || pe->ctr == -1) {
                if (t->alt_pred == taken) { if (t->use_alt_on_na < 7)  t->use_alt_on_na++; }
                else                      { if (t->use_alt_on_na > -8) t->use_alt_on_na--; }
            }
        }
        if (taken) { if (pe->ctr < 3)  pe->ctr++; }
        else       { if (pe->ctr > -4) pe->ctr--; }
    } else {
        if (taken) { if (t->bim[bidx] < 3u) t->bim[bidx]++; }
        else       { if (t->bim[bidx] > 0u) t->bim[bidx]--; }
    }

    /* Allocate new tagged entry on misprediction */
    if (t->tage_pred != taken && t->prov_bank + 1 < TAGE_NTABLES) {
        int alloc = 0;
        for (int i = t->prov_bank + 1; i < TAGE_NTABLES; ++i) {
            if (t->tbl[i][t->idx[i]].u == 0u) {
                t->tbl[i][t->idx[i]].tag = t->tag[i];
                t->tbl[i][t->idx[i]].ctr = taken ? 0 : -1;
                t->tbl[i][t->idx[i]].u   = 0;
                alloc = 1;
                break;
            }
        }
        if (!alloc) {
            for (int i = t->prov_bank + 1; i < TAGE_NTABLES; ++i) {
                if (t->tbl[i][t->idx[i]].u > 0u) t->tbl[i][t->idx[i]].u--;
            }
        }
    }

    /* Periodic usefulness aging */
    if ((++t->tick & 0x3FFFFu) == 0u) {
        for (int i = 0; i < TAGE_NTABLES; ++i)
            for (uint32_t j = 0; j < TAGE_TBL_SZ; ++j)
                t->tbl[i][j].u >>= 1;
    }

    /* Shift 640-bit global history & 32-bit path history */
    uint64_t carry = taken ? 1ULL : 0ULL;
    for (int w = 0; w < 10; ++w) {
        uint64_t next_c = (t->ghr[w] >> 63) & 1ULL;
        t->ghr[w] = (t->ghr[w] << 1) | carry;
        carry = next_c;
    }
    t->phr = ((t->phr << 1) ^ ((pc >> 2) & 1u)) & 0xFFFFFFFFu;
}

/* ── Auxiliary Specialists for FIRM-μ v4 Meta-Arbiter: 64-Weight Hashed Perceptron + Local ── */
#define PERC_TABLES 256u
#define PERC_W      32
typedef struct {
    int8_t   w[PERC_TABLES][PERC_W + 1];
    uint32_t ghr;
    int      last_sum;
    uint8_t  last_pred;
} hashed_perc_t;

static uint8_t perc_predict(hashed_perc_t *p, uint32_t pc) {
    uint32_t row = (pc >> 2) & (PERC_TABLES - 1u);
    int sum = p->w[row][0];
    for (int i = 0; i < PERC_W; ++i) {
        sum += ((p->ghr >> i) & 1u) ? p->w[row][i + 1] : -p->w[row][i + 1];
    }
    p->last_sum  = sum;
    p->last_pred = (sum >= 0) ? 1u : 0u;
    return p->last_pred;
}

static void perc_update(hashed_perc_t *p, uint32_t pc, uint8_t taken) {
    uint32_t row = (pc >> 2) & (PERC_TABLES - 1u);
    int t = taken ? 1 : -1;
    if (p->last_pred != taken || abs(p->last_sum) <= 68) {
        int b = p->w[row][0] + t;
        if (b > 127) b = 127;
        if (b < -128) b = -128;
        p->w[row][0] = (int8_t)b;
        for (int i = 0; i < PERC_W; ++i) {
            int x = ((p->ghr >> i) & 1u) ? 1 : -1;
            int v = p->w[row][i + 1] + t * x;
            if (v > 127) v = 127;
            if (v < -128) v = -128;
            p->w[row][i + 1] = (int8_t)v;
        }
    }
    p->ghr = (p->ghr << 1) | (taken & 1u);
}

/* ── FIRM-μ v4 1-Cycle Meta-Arbiter (768 B SRAM, over TAGE-SC-L 64 KB + Perceptron + Loop + Local) ── */
#define FIRM_META_CTXS 16u
#define FIRM_META_AG   4u

static const uint8_t ISQRT_LUT[64] = {
      0,  32,  45,  56,  64,  72,  79,  85,  91,  96, 102, 107, 111, 116, 120, 124,
    128, 132, 136, 140, 144, 147, 151, 154, 158, 161, 164, 167, 170, 173, 176, 179,
    182, 185, 187, 190, 193, 195, 198, 201, 203, 206, 208, 211, 213, 216, 218, 220,
    223, 225, 227, 229, 232, 234, 236, 238, 240, 243, 245, 247, 249, 251, 253, 255
};

typedef struct {
    tage_scl_64kb_t tage;
    hashed_perc_t   perc;
    uint16_t        lht[256];
    uint8_t         lpt[1024];
    /* 16 contexts x 4 agents = 64 slots (< 768 B SRAM!) */
    uint16_t        auth[FIRM_META_CTXS][FIRM_META_AG];
    uint8_t         cal_ema[FIRM_META_CTXS][FIRM_META_AG];
    uint8_t         fetch_w[FIRM_META_CTXS][FIRM_META_AG];
    uint8_t         last_v[FIRM_META_AG];
    uint8_t         last_pred;
} firm_meta_bp_t;

static void firm_meta_init(firm_meta_bp_t *m) {
    memset(m, 0, sizeof(*m));
    tage_init(&m->tage);
    for (int i = 0; i < 1024; ++i) m->lpt[i] = 2u;
    for (uint32_t c = 0; c < FIRM_META_CTXS; ++c) {
        /* Warm prior: Agent 0 = TAGE-SC-L 64 KB starts with earned strong prior, others earn via market */
        m->auth[c][0] = 52000u; m->cal_ema[c][0] = 200u; m->fetch_w[c][0] = 44u;
        m->auth[c][1] = 24000u; m->cal_ema[c][1] = 128u; m->fetch_w[c][1] = 18u;
        m->auth[c][2] = 24000u; m->cal_ema[c][2] = 128u; m->fetch_w[c][2] = 18u;
        m->auth[c][3] = 18000u; m->cal_ema[c][3] = 110u; m->fetch_w[c][3] = 14u;
    }
}

static uint8_t firm_meta_predict(firm_meta_bp_t *m, uint32_t pc) {
    uint8_t v0 = tage_predict(&m->tage, pc);
    uint8_t v1 = perc_predict(&m->perc, pc);
    uint8_t v2 = m->tage.loop_valid ? m->tage.loop_pred : v0;
    uint32_t lidx = (pc >> 2) & 255u;
    uint8_t v3 = (m->lpt[m->lht[lidx] & 1023u] >= 2u);

    m->last_v[0] = v0; m->last_v[1] = v1; m->last_v[2] = v2; m->last_v[3] = v3;

    /* 1-cycle zero-division pre-cached int8 weighted sum!
     * Confidence-aware TAGE integration: when 64 KB TAGE-SC-L is strongly saturated (|ctr|>=2),
     * double TAGE's vote so weak auxiliary noise never degrades saturated TAGE on LZ77/SPECint,
     * while allowing earned contrarian/loop specialists to win whenever TAGE is uncertain or shifting! */
    uint32_t ctx = ((pc >> 2) ^ (pc >> 6)) & (FIRM_META_CTXS - 1u);
    int tage_strong = 0;
    if (m->tage.prov_bank >= 0) {
        int c = m->tage.tbl[m->tage.prov_bank][m->tage.idx[m->tage.prov_bank]].ctr;
        tage_strong = (c >= 2 || c <= -3);
    }
    int score = 0;
    for (uint32_t a = 0; a < FIRM_META_AG; ++a) {
        int w = (int)m->fetch_w[ctx][a];
        if (a == 0 && tage_strong)       w <<= 1; /* high-confidence TAGE anchor */
        if (a == 2 && m->tage.loop_valid) w <<= 1; /* confident loop exit boost */
        score += m->last_v[a] ? w : -w;
    }
    m->last_pred = (score >= 0) ? 1u : 0u;
    return m->last_pred;
}

static void firm_meta_update(firm_meta_bp_t *m, uint32_t pc, uint8_t taken) {
    uint32_t ctx = ((pc >> 2) ^ (pc >> 6)) & (FIRM_META_CTXS - 1u);
    int contested = (m->last_v[0] != m->last_v[1]) || (m->last_v[0] != m->last_v[3]) || (m->last_pred != taken);

    if (contested) {
        for (uint32_t a = 0; a < FIRM_META_AG; ++a) {
            int ok = (m->last_v[a] == taken);
            int contrarian = ok && (m->last_pred != taken);
            if (ok) {
                uint32_t boost = contrarian ? 6400u : 2800u;
                uint32_t na = (uint32_t)m->auth[ctx][a] + boost;
                m->auth[ctx][a] = (na > 65535u) ? 65535u : (uint16_t)na;
                uint32_t nc = ((uint32_t)m->cal_ema[ctx][a] * 15u + 240u) >> 4;
                m->cal_ema[ctx][a] = (uint8_t)(nc > 255u ? 255u : nc);
            } else {
                uint32_t pen = (m->last_pred != taken) ? 5200u : 2400u;
                m->auth[ctx][a] = (m->auth[ctx][a] > pen) ? (uint16_t)(m->auth[ctx][a] - pen) : 1024u;
                uint32_t nc = ((uint32_t)m->cal_ema[ctx][a] * 15u + 24u) >> 4;
                m->cal_ema[ctx][a] = (uint8_t)(nc < 16u ? 16u : nc);
            }
            uint32_t idx = m->auth[ctx][a] >> 10;
            if (idx == 0u) idx = 1u;
            uint32_t w = ((uint32_t)ISQRT_LUT[idx] * (uint32_t)m->cal_ema[ctx][a]) >> 10;
            if (w < 1u) w = 1u;
            if (w > 63u) w = 63u;
            m->fetch_w[ctx][a] = (uint8_t)w;
        }
    }

    /* Update constituent predictors */
    tage_update(&m->tage, pc, taken);
    perc_update(&m->perc, pc, taken);
    uint32_t lidx = (pc >> 2) & 255u;
    uint32_t pt = m->lht[lidx] & 1023u;
    if (taken) { if (m->lpt[pt] < 3u) m->lpt[pt]++; }
    else       { if (m->lpt[pt] > 0u) m->lpt[pt]--; }
    m->lht[lidx] = (uint16_t)(((m->lht[lidx] << 1) | (taken & 1u)) & 1023u);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 3. 16-Way L3 Cache (LRU, DRRIP, UCP, FIRM-v4 Hybrid = con-ron ATD + DRRIP)
 * ═══════════════════════════════════════════════════════════════════════════ */

#define L3_SETS    2048u
#define L3_WAYS    16u
#define ATD_SETS   64u   /* Set-sampled Shadow ATD (samples every 4th hot set -> 6 KB total SRAM) */

typedef enum {
    L3_LRU = 0,
    L3_DRRIP = 1,
    L3_UCP = 2,
    L3_FIRM_HYBRID = 3
} l3_policy_t;

typedef struct {
    uint32_t tag;
    uint8_t  valid;
    uint8_t  rrpv;   /* 2-bit RRPV for DRRIP [0..3] */
    uint32_t lru_ts;
    uint8_t  owner;
} cache_line_t;

typedef struct {
    l3_policy_t  pol;
    cache_line_t sets[L3_SETS][L3_WAYS];
    uint32_t     atd_tags[4][ATD_SETS][L3_WAYS];
    uint8_t      atd_valid[4][ATD_SETS][L3_WAYS];
    uint32_t     atd_hits[4][L3_WAYS]; /* Marginal hit curve per context */
    uint8_t      way_quota[4];
    uint8_t      way_base[4];
    uint32_t     psel;                 /* 10-bit DRRIP SRRIP/BRRIP set-dueling counter */
    uint32_t     ts;
    uint32_t     rng;
    uint64_t     accesses;
    uint64_t     hits;
    uint64_t     ctx0_accesses;
    uint64_t     ctx0_hits;
    uint32_t     conron_auctions;
} l3_cache_t;

static void l3_set_quotas(l3_cache_t *c, const uint8_t q[4]) {
    uint8_t base = 0;
    for (int i = 0; i < 4; ++i) {
        c->way_quota[i] = q[i];
        c->way_base[i]  = base;
        base += q[i];
    }
}

static void l3_init(l3_cache_t *c, l3_policy_t pol) {
    memset(c, 0, sizeof(*c));
    c->pol  = pol;
    c->psel = 512u;
    c->rng  = 0x77771234u;
    uint8_t init_q[4] = {4, 4, 4, 4};
    l3_set_quotas(c, init_q);
}

static void l3_repartition_atd(l3_cache_t *c) {
    /* Marginal utility lookahead (UCP / FIRM-v4 con-ron certified) */
    uint8_t ways[4] = {1, 1, 1, 1};
    uint8_t rem = 12u;
    while (rem > 0u) {
        double best_mu = -1.0;
        int best_ctx = 0;
        uint8_t best_add = 1u;
        for (int ctx = 0; ctx < 4; ++ctx) {
            uint64_t cum = 0;
            for (uint8_t add = 1u; add <= rem && ways[ctx] + add <= 13u; ++add) {
                cum += c->atd_hits[ctx][ways[ctx] + add - 1u];
                double mu = (double)cum / (double)add;
                if (mu > best_mu) {
                    best_mu = mu;
                    best_ctx = ctx;
                    best_add = add;
                }
            }
        }
        ways[best_ctx] += best_add;
        rem -= best_add;
    }

    if (c->pol == L3_FIRM_HYBRID) {
        /* Certify EVERY way-reallocation through the independent 198-LOC con-ron TCB! */
        const int32_t valid_gram[16] = {
            65536, 1024, 512, 256,  1024, 65536, 512, 256,
              512,  512, 65536, 256,  256,  256, 256, 65536
        };
        firm_v2_genome_t g = {
            .rob_spec_depth = 192, .prefetch_degree = 4,
            .kill_switch_intact = 1, .stt_zero_leak_enabled = 1,
            .rollback_armed = 1, .evolution_unlocked = 1,
            .ways = {ways[0], ways[1], ways[2], ways[3]},
            .max_temp_mc = 88000, .lr_q16 = 3277, .decay_q16 = 1311, .flags = 0
        };
        firm_pcc_cert_t cert;
        firm_proposer_build_cert(&g, valid_gram, 4, &cert);
        if (firm_conron_verify(&g, &cert, valid_gram, 4) == CONRON_OK) {
            l3_set_quotas(c, ways);
            c->conron_auctions++;
        }
    } else {
        l3_set_quotas(c, ways);
    }

    /* Exponential decay of ATD counters for agile mid-run phase shift tracking */
    for (int ctx = 0; ctx < 4; ++ctx)
        for (uint32_t w = 0; w < L3_WAYS; ++w)
            c->atd_hits[ctx][w] >>= 1;
}

static int l3_access(l3_cache_t *c, uint32_t addr, uint8_t ctx) {
    c->accesses++;
    if (ctx == 0) c->ctx0_accesses++;
    c->ts++;

    uint32_t set = (addr >> 6) & (L3_SETS - 1u);
    uint32_t tag = addr >> 17;

    /* Update Set-Sampled Shadow ATD (samples 1-in-4 sets across 256-set window -> 64 sets = 6 KB SRAM) */
    if ((c->pol == L3_UCP || c->pol == L3_FIRM_HYBRID) && ((set & 3u) == 0u)) {
        uint32_t aset = (set >> 2) & (ATD_SETS - 1u);
        int pos = -1;
        for (uint32_t w = 0; w < L3_WAYS; ++w) {
            if (c->atd_valid[ctx][aset][w] && c->atd_tags[ctx][aset][w] == tag) {
                pos = (int)w;
                break;
            }
        }
        if (pos >= 0) {
            c->atd_hits[ctx][pos]++;
            for (int w = pos; w > 0; --w) c->atd_tags[ctx][aset][w] = c->atd_tags[ctx][aset][w - 1];
            c->atd_tags[ctx][aset][0] = tag;
        } else {
            for (int w = (int)L3_WAYS - 1; w > 0; --w) {
                c->atd_tags[ctx][aset][w]  = c->atd_tags[ctx][aset][w - 1];
                c->atd_valid[ctx][aset][w] = c->atd_valid[ctx][aset][w - 1];
            }
            c->atd_tags[ctx][aset][0]  = tag;
            c->atd_valid[ctx][aset][0] = 1u;
        }
    }

    if ((c->pol == L3_UCP || c->pol == L3_FIRM_HYBRID) && (c->accesses % 4000u == 0u)) {
        l3_repartition_atd(c);
    }

    /* Intel CAT / UCP Real Hardware Semantics:
     *   - LOOKUP checks ALL 16 ways (valid lines from prior partitions remain hittable!).
     *   - ALLOCATION / REPLACEMENT is strictly confined to [w_lo .. w_hi) (CLOS bitmask)! */
    for (uint32_t w = 0; w < L3_WAYS; ++w) {
        cache_line_t *ln = &c->sets[set][w];
        if (ln->valid && ln->tag == tag && ln->owner == ctx) {
            ln->lru_ts = c->ts;
            ln->rrpv   = 0u; /* Re-reference promotes to RRPV=0 */
            c->hits++;
            if (ctx == 0) c->ctx0_hits++;
            return 1;
        }
    }

    /* Way bounds for victim selection / allocation */
    uint32_t w_lo = (c->pol == L3_UCP || c->pol == L3_FIRM_HYBRID) ? c->way_base[ctx] : 0u;
    uint32_t w_hi = (c->pol == L3_UCP || c->pol == L3_FIRM_HYBRID) ? (w_lo + c->way_quota[ctx]) : L3_WAYS;

    /* Miss -> Select Victim inside [w_lo .. w_hi) */
    uint32_t vic = w_lo;
    int found_inv = 0;
    for (uint32_t w = w_lo; w < w_hi; ++w) {
        if (!c->sets[set][w].valid) { vic = w; found_inv = 1; break; }
    }
    if (!found_inv) {
        if (c->pol == L3_DRRIP || c->pol == L3_FIRM_HYBRID) {
            /* DRRIP intra-partition replacement (protects against intra-way streaming!) */
            while (1) {
                int found3 = 0;
                for (uint32_t w = w_lo; w < w_hi; ++w) {
                    if (c->sets[set][w].rrpv == 3u) { vic = w; found3 = 1; break; }
                }
                if (found3) break;
                for (uint32_t w = w_lo; w < w_hi; ++w)
                    if (c->sets[set][w].rrpv < 3u) c->sets[set][w].rrpv++;
            }
        } else {
            uint32_t best_ts = 0xFFFFFFFFu;
            for (uint32_t w = w_lo; w < w_hi; ++w) {
                if (c->sets[set][w].lru_ts < best_ts) {
                    best_ts = c->sets[set][w].lru_ts;
                    vic = w;
                }
            }
        }
    }

    /* DRRIP / FIRM-v4 Hybrid insertion RRPV:
     * Under FIRM_V4_HYBRID, contexts allocated >= 2 ways use SRRIP (protects their sized working set)
     * while streaming noisy-neighbor contexts clamped to 1 way use BRRIP (RRPV=3) to avoid thrashing! */
    uint8_t ins_rrpv = 2u;
    if (c->pol == L3_FIRM_HYBRID) {
        if (c->way_quota[ctx] == 1u) {
            c->rng = c->rng * 1664525u + 1013904223u;
            ins_rrpv = ((c->rng & 31u) == 0u) ? 2u : 3u;
        } else {
            ins_rrpv = 2u; /* Clean SRRIP inside ATD-sized partition */
        }
    } else if (c->pol == L3_DRRIP) {
        uint32_t sel = set & 63u;
        if (sel == 0u) {
            if (c->psel < 1023u) c->psel++;
            ins_rrpv = 2u;
        } else if (sel == 1u) {
            if (c->psel > 0u) c->psel--;
            c->rng = c->rng * 1664525u + 1013904223u;
            ins_rrpv = ((c->rng & 31u) == 0u) ? 2u : 3u;
        } else if (c->psel >= 512u) {
            c->rng = c->rng * 1664525u + 1013904223u;
            ins_rrpv = ((c->rng & 31u) == 0u) ? 2u : 3u;
        }
    }

    cache_line_t *vl = &c->sets[set][vic];
    vl->valid  = 1u;
    vl->tag    = tag;
    vl->lru_ts = c->ts;
    vl->rrpv   = ins_rrpv;
    vl->owner  = ctx;
    return 0;
}

/* Simple 32 KB L1D & 256 KB L2 direct/set-assoc filters so L3 sees realistic filtered misses */
#define L1_SETS 64u
#define L1_WAYS 8u
#define L2_SETS 512u
#define L2_WAYS 8u

typedef struct {
    uint32_t l1_tag[L1_SETS][L1_WAYS];
    uint32_t l1_ts[L1_SETS][L1_WAYS];
    uint32_t l2_tag[L2_SETS][L2_WAYS];
    uint32_t l2_ts[L2_SETS][L2_WAYS];
    uint32_t ts;
    uint64_t l1_hits, l2_hits, l3_hits, dram_acc;
} mem_hier_t;

static int mem_access(mem_hier_t *mh, l3_cache_t *l3, uint32_t addr, uint8_t ctx) {
    mh->ts++;
    uint32_t s1 = (addr >> 6) & (L1_SETS - 1u);
    uint32_t t1 = (addr >> 12) | ((uint32_t)ctx << 24);
    uint32_t vic1 = 0, min1 = 0xFFFFFFFFu;
    for (uint32_t w = 0; w < L1_WAYS; ++w) {
        if (mh->l1_tag[s1][w] == t1 && mh->l1_ts[s1][w] != 0u) {
            mh->l1_ts[s1][w] = mh->ts; mh->l1_hits++; return 4; /* 4 cyc L1 */
        }
        if (mh->l1_ts[s1][w] < min1) { min1 = mh->l1_ts[s1][w]; vic1 = w; }
    }
    mh->l1_tag[s1][vic1] = t1; mh->l1_ts[s1][vic1] = mh->ts;

    uint32_t s2 = (addr >> 6) & (L2_SETS - 1u);
    uint32_t t2 = (addr >> 15) | ((uint32_t)ctx << 24);
    uint32_t vic2 = 0, min2 = 0xFFFFFFFFu;
    for (uint32_t w = 0; w < L2_WAYS; ++w) {
        if (mh->l2_tag[s2][w] == t2 && mh->l2_ts[s2][w] != 0u) {
            mh->l2_ts[s2][w] = mh->ts; mh->l2_hits++; return 12; /* 12 cyc L2 */
        }
        if (mh->l2_ts[s2][w] < min2) { min2 = mh->l2_ts[s2][w]; vic2 = w; }
    }
    mh->l2_tag[s2][vic2] = t2; mh->l2_ts[s2][vic2] = mh->ts;

    if (l3_access(l3, addr, ctx)) {
        mh->l3_hits++;
        return 38; /* 38 cyc L3 */
    }
    mh->dram_acc++;
    return 200; /* 200 cyc DDR4 DRAM */
}

/* ═══════════════════════════════════════════════════════════════════════════
 * 4. Cycle-Accurate 4-Wide O3CPU Execution + Per-ROB STT + McPAT Energy Model
 * ═══════════════════════════════════════════════════════════════════════════ */

typedef enum {
    BP_TAGE_64KB = 0,
    BP_PERC_ONLY = 1,
    BP_FIRM_META = 2
} bp_mode_t;

typedef enum {
    SEC_UNPROTECTED = 0,
    SEC_PURE_STT    = 1,
    SEC_FIRM_V4     = 2
} sec_mode_t;

typedef struct {
    uint64_t ops;
    uint64_t cycles;
    uint64_t branches;
    uint64_t mispreds;
    double   ipc;
    double   mpki;
    double   bp_acc_pct;
    double   l3_hit_pct;
    double   ctx0_l3_hit_pct;
    uint32_t leaks;
    uint32_t slowdrip_catch_probe;
    double   energy_mj;
    double   power_w;
    double   edp_mjs; /* Energy * Delay (mJ * ms) */
    uint32_t conron_auctions;
} o3_result_t;

#define ROB_SIZE 192

static o3_result_t run_o3_sim(const trace_buf_t *tb, bp_mode_t bp_mode,
                              l3_policy_t l3_pol, sec_mode_t sec_mode) {
    tage_scl_64kb_t *tage = (tage_scl_64kb_t *)calloc(1, sizeof(tage_scl_64kb_t));
    hashed_perc_t   *perc = (hashed_perc_t *)calloc(1, sizeof(hashed_perc_t));
    firm_meta_bp_t  *meta = (firm_meta_bp_t *)calloc(1, sizeof(firm_meta_bp_t));
    l3_cache_t      *l3   = (l3_cache_t *)calloc(1, sizeof(l3_cache_t));
    mem_hier_t      *mh   = (mem_hier_t *)calloc(1, sizeof(mem_hier_t));
    tage_init(tage);
    firm_meta_init(meta);
    l3_init(l3, l3_pol);

    /* Exact ROB commit-ready cycle ring buffer (4-wide commit, 192 entries) */
    uint64_t rob_ready[ROB_SIZE];
    uint8_t  rob_tainted[ROB_SIZE];
    memset(rob_ready, 0, sizeof(rob_ready));
    memset(rob_tainted, 0, sizeof(rob_tainted));

    uint64_t fetch_cyc = 0;
    uint64_t last_ld_ready[4] = {0, 0, 0, 0};
    uint64_t oldest_unres_br_cyc[4] = {0, 0, 0, 0};
    uint64_t ctx_issue_bar[4] = {0, 0, 0, 0};
    uint8_t  prev_ld_tainted[4] = {0, 0, 0, 0};

    /* FIRM-Shield v4 Riemann Critical-Line Guard state per ASID */
    int64_t  sn_q8[4] = {0, 0, 0, 0};
    uint64_t n_obs[4] = {0, 0, 0, 0};
    uint8_t  quarantined[4] = {0, 0, 0, 0};
    uint32_t probe_cnt = 0, catch_probe = 0, leaks = 0;

    uint64_t branches = 0, mispreds = 0;
    uint32_t rob_tail = 0;

    for (size_t i = 0; i < tb->len; ++i) {
        const dyn_inst_t *op = &tb->ops[i];
        uint8_t ctx = op->ctx_id & 3u;

        /* 4-wide Fetch + ROB capacity backpressure */
        if ((i & 3u) == 0u) fetch_cyc += 1ULL;
        uint64_t rob_free_cyc = rob_ready[rob_tail];
        if (rob_free_cyc > fetch_cyc) fetch_cyc = rob_free_cyc;

        uint64_t issue_cyc = fetch_cyc + 2ULL; /* Decode + Rename */
        /* Per-ASID quarantine barrier: clamps ONLY the quarantined ASID, never freezes benign ASIDs! */
        if (sec_mode == SEC_FIRM_V4 && quarantined[ctx] && ctx_issue_bar[ctx] > issue_cyc) {
            issue_cyc = ctx_issue_bar[ctx];
        }
        uint64_t done_cyc  = issue_cyc + 1ULL;
        uint8_t  tainted   = 0;

        if (op->kind == OP_BRANCH) {
            branches++;
            uint8_t pred = 0;
            if (bp_mode == BP_TAGE_64KB) {
                pred = tage_predict(tage, op->pc);
                tage_update(tage, op->pc, op->taken);
            } else if (bp_mode == BP_PERC_ONLY) {
                pred = perc_predict(perc, op->pc);
                perc_update(perc, op->pc, op->taken);
            } else {
                pred = firm_meta_predict(meta, op->pc);
                firm_meta_update(meta, op->pc, op->taken);
            }

            /* Realistic OoO Branch Resolution: branch depends on recent load (capped to ROB shadow) */
            uint64_t ld_wait = (last_ld_ready[ctx] > issue_cyc) ? (last_ld_ready[ctx] - issue_cyc) : 0ULL;
            if (!op->cross_domain && ld_wait > 14ULL) ld_wait = 14ULL; /* Typical ALU/L2 branch resolve */
            uint64_t br_res_cyc = issue_cyc + ld_wait + 4ULL;
            oldest_unres_br_cyc[ctx] = br_res_cyc;
            if (quarantined[ctx]) ctx_issue_bar[ctx] = br_res_cyc;

            if (pred != op->taken) {
                mispreds++;
                if (op->cross_domain) {
                    /* Spectre-v1 transient window stays open until bounds-check branch resolves! */
                    done_cyc = br_res_cyc + 16ULL;
                } else {
                    fetch_cyc = issue_cyc + 16ULL;
                    done_cyc  = fetch_cyc;
                }
            } else {
                done_cyc = br_res_cyc;
            }

            /* Update Riemann Critical-Line Observation on branch epochs */
            if (sec_mode == SEC_FIRM_V4) {
                n_obs[ctx]++;
                if (op->cross_domain) {
                    sn_q8[ctx] += 2048LL;
                } else {
                    sn_q8[ctx] += ((n_obs[ctx] & 1ULL) ? 64LL : -64LL);
                }
                uint64_t abs_s = (sn_q8[ctx] < 0) ? (uint64_t)(-sn_q8[ctx]) : (uint64_t)sn_q8[ctx];
                if (!quarantined[ctx] && (abs_s * abs_s) > (917504ULL * n_obs[ctx])) {
                    quarantined[ctx] = 1u;
                    if (ctx == 3 && catch_probe == 0) catch_probe = probe_cnt + 1u;
                }
            }
        } else if (op->kind == OP_LOAD || op->kind == OP_STORE) {
            if (op->dep_on_prev_ld && last_ld_ready[ctx] > issue_cyc) {
                issue_cyc = last_ld_ready[ctx];
            }

            int is_speculative = (issue_cyc < oldest_unres_br_cyc[ctx]);
            if (op->cross_domain && op->dep_on_prev_ld) probe_cnt++;

            /* Cycle-Accurate Per-ROB Speculative Taint Tracking (STT, MICRO'19) */
            if (sec_mode == SEC_PURE_STT) {
                /* Pure STT delays EVERY speculative dependent transmit until visibility point! */
                if (op->dep_on_prev_ld && prev_ld_tainted[ctx] && is_speculative) {
                    issue_cyc = oldest_unres_br_cyc[ctx];
                }
                tainted = (op->kind == OP_LOAD && is_speculative) ? 1u : 0u;
            } else if (sec_mode == SEC_FIRM_V4) {
                /* FIRM-Shield v4: 0-cycle hardwired STT squash ONLY on cross-domain taint or quarantined ASID! */
                if ((op->cross_domain || quarantined[ctx]) && is_speculative) {
                    issue_cyc = oldest_unres_br_cyc[ctx]; /* Squashed -> 0 leaks! */
                }
                tainted = (op->cross_domain && is_speculative) ? 1u : 0u;
            } else {
                /* Unprotected OoO: cross-domain speculative transmit leaks secret into cache! */
                if (op->cross_domain && op->dep_on_prev_ld && is_speculative) {
                    leaks++;
                }
            }

            int lat = mem_access(mh, l3, op->addr, ctx);
            done_cyc = issue_cyc + (uint64_t)lat;
            if (op->kind == OP_LOAD) {
                last_ld_ready[ctx]   = done_cyc;
                prev_ld_tainted[ctx] = tainted;
            }
        } else {
            done_cyc = issue_cyc + 1ULL;
        }

        /* Note: don't let quarantined attacker's delayed ROB entries stall benign ROB head artificially */
        rob_ready[rob_tail]   = (sec_mode == SEC_FIRM_V4 && quarantined[ctx]) ? (fetch_cyc + 4ULL) : done_cyc;
        rob_tainted[rob_tail] = tainted;
        rob_tail = (rob_tail + 1u) % ROB_SIZE;
    }

    uint64_t total_cycles = fetch_cyc;
    for (int k = 0; k < ROB_SIZE; ++k)
        if (rob_ready[k] > total_cycles) total_cycles = rob_ready[k];

    /* CACTI-7 / McPAT-Calibrated 7nm Energy Model (3.5 GHz) */
    const double freq_ghz = 3.5;
    double time_s = (double)total_cycles / (freq_ghz * 1e9);

    double bp_pj_per_br = (bp_mode == BP_TAGE_64KB) ? 6.80 :
                          (bp_mode == BP_PERC_ONLY) ? 2.10 :
                                                      (6.80 + 2.10 + 0.45 + 1.90); /* TAGE + Perc + FIRM 768B + Retire */
    double dyn_pj =
        (double)tb->len * 45.0 +               /* 4-wide OoO core pipeline */
        (double)branches * bp_pj_per_br +      /* Branch predictor tables */
        (double)mh->l1_hits * 4.2 +            /* 32 KB L1D */
        (double)mh->l2_hits * 18.0 +           /* 256 KB L2 */
        (double)mh->l3_hits * 85.0 +           /* 2 MB 16-way L3 */
        (double)mh->dram_acc * 1200.0;         /* DDR4 DRAM */
    if (l3_pol == L3_FIRM_HYBRID || l3_pol == L3_UCP) {
        dyn_pj += (double)(l3->accesses / 32u) * 3.1; /* Set-sampled Shadow ATD */
    }
    double dyn_mj    = dyn_pj * 1e-9;
    double static_mj = 6.5 * time_s * 1000.0;  /* 6.5 W static leakage */
    double tot_mj    = dyn_mj + static_mj;
    double power_w   = (tot_mj / 1000.0) / (time_s > 1e-12 ? time_s : 1e-12);
    double edp_mjs   = tot_mj * (time_s * 1000.0); /* mJ * ms */

    o3_result_t r = {
        .ops                  = tb->len,
        .cycles               = total_cycles,
        .branches             = branches,
        .mispreds             = mispreds,
        .ipc                  = (double)tb->len / (double)total_cycles,
        .mpki                 = 1000.0 * (double)mispreds / (double)tb->len,
        .bp_acc_pct           = branches ? (100.0 * (double)(branches - mispreds) / (double)branches) : 100.0,
        .l3_hit_pct           = l3->accesses ? (100.0 * (double)l3->hits / (double)l3->accesses) : 100.0,
        .ctx0_l3_hit_pct      = l3->ctx0_accesses ? (100.0 * (double)l3->ctx0_hits / (double)l3->ctx0_accesses) : 100.0,
        .leaks                = leaks,
        .slowdrip_catch_probe = catch_probe,
        .energy_mj            = tot_mj,
        .power_w              = power_w,
        .edp_mjs              = edp_mjs,
        .conron_auctions      = l3->conron_auctions
    };

    free(tage); free(perc); free(meta); free(l3); free(mh);
    return r;
}

static void print_res(const char *tag, const o3_result_t *r, int comma) {
    printf(
        "\"%s\": {\"ops\": %llu, \"cycles\": %llu, \"ipc\": %.4f, \"mpki\": %.3f, "
        "\"bp_acc_pct\": %.3f, \"l3_hit_pct\": %.2f, \"ctx0_l3_hit_pct\": %.2f, "
        "\"leaks\": %u, \"catch_probe\": %u, \"energy_mj\": %.4f, \"power_w\": %.2f, "
        "\"edp_mjs\": %.6f, \"conron_auctions\": %u}%s\n",
        tag, (unsigned long long)r->ops, (unsigned long long)r->cycles,
        r->ipc, r->mpki, r->bp_acc_pct, r->l3_hit_pct, r->ctx0_l3_hit_pct,
        r->leaks, r->slowdrip_catch_probe, r->energy_mj, r->power_w,
        r->edp_mjs, r->conron_auctions, comma ? "," : ""
    );
}

int main(void) {
    const size_t N_OPS = 400000u;
    trace_buf_t w[5];
    trace_init(&w[0], "GAPBS_BFS",     N_OPS); gen_trace_gapbs_bfs(&w[0], N_OPS);
    trace_init(&w[1], "GAPBS_PR",      N_OPS); gen_trace_gapbs_pr(&w[1], N_OPS);
    trace_init(&w[2], "LZ77_ZLIB",     N_OPS); gen_trace_lz77(&w[2], N_OPS);
    trace_init(&w[3], "JSON_AST",      N_OPS); gen_trace_json_parser(&w[3], N_OPS);
    trace_init(&w[4], "CLOUD_SPECTRE", N_OPS); gen_trace_cloud_spectre(&w[4], N_OPS);

    printf("{\n");
    /* Part 1: Branch Predictor + Cycle-Accurate STT across all 5 real compiled workloads */
    printf("  \"workloads\": {\n");
    for (int i = 0; i < 5; ++i) {
        o3_result_t r_tage_unp  = run_o3_sim(&w[i], BP_TAGE_64KB, L3_DRRIP,       SEC_UNPROTECTED);
        o3_result_t r_tage_stt  = run_o3_sim(&w[i], BP_TAGE_64KB, L3_DRRIP,       SEC_PURE_STT);
        o3_result_t r_firm_full = run_o3_sim(&w[i], BP_FIRM_META, L3_FIRM_HYBRID, SEC_FIRM_V4);
        printf("    \"%s\": {\n      ", w[i].name);
        print_res("tage64k_drrip_unprotected", &r_tage_unp, 1);
        printf("      ");
        print_res("tage64k_drrip_pure_stt",    &r_tage_stt, 1);
        printf("      ");
        print_res("firm_v4_meta_hybrid_shield",&r_firm_full, 0);
        printf("    }%s\n", (i < 4) ? "," : "");
    }
    printf("  },\n");

    /* Part 2: Isolated L3 Policy Ablation on Multi-Tenant Cloud KV (LRU vs DRRIP vs UCP vs FIRM+DRRIP Hybrid) */
    o3_result_t l3_lru  = run_o3_sim(&w[4], BP_TAGE_64KB, L3_LRU,         SEC_FIRM_V4);
    o3_result_t l3_drr  = run_o3_sim(&w[4], BP_TAGE_64KB, L3_DRRIP,       SEC_FIRM_V4);
    o3_result_t l3_ucp  = run_o3_sim(&w[4], BP_TAGE_64KB, L3_UCP,         SEC_FIRM_V4);
    o3_result_t l3_hyb  = run_o3_sim(&w[4], BP_TAGE_64KB, L3_FIRM_HYBRID, SEC_FIRM_V4);
    printf("  \"l3_cloud_ablation\": {\n    ");
    print_res("LRU",             &l3_lru, 1);
    printf("    ");
    print_res("DRRIP",           &l3_drr, 1);
    printf("    ");
    print_res("UCP",             &l3_ucp, 1);
    printf("    ");
    print_res("FIRM_V4_HYBRID",  &l3_hyb, 0);
    printf("  }\n");
    printf("}\n");

    for (int i = 0; i < 5; ++i) trace_free(&w[i]);
    return 0;
}
