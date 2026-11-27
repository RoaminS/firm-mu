/*
 * firm_conron_verifier.h — Independent Tiny Constitutional Micro-Verifier (TCB)
 *
 * Inspired by the con-leche / con-ron architecture (Nov 2026 grh-lean verification):
 *   - Completely decoupled from the adaptive/evolutionary proposer (Untrusted Proposer).
 *   - Zero dynamic allocation, zero floating point, deterministic constant-time check.
 *   - Enforces a ROM/eFuse-fused Specification Hash Lock (`--compare` semantics) so
 *     no proposal can subtly redefine INV-1 or INV-2 axioms.
 *   - Verifies compact 64-byte Lemma-Compressed Proof-Carrying Certificates (PCC)
 *     mirroring `v2/formal/firm_constitution.lean` 1-to-1.
 */

#ifndef FIRM_CONRON_VERIFIER_H
#define FIRM_CONRON_VERIFIER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Canonical ROM-fused Specification ID (mirrors --compare statement lock) */
#define FIRM_SPEC_VERSION_MAGIC   0x46524D32u /* "FRM2" */
#define FIRM_SPEC_NUM_CTX         4u
#define FIRM_SPEC_TOTAL_WAYS      16u
#define FIRM_SPEC_MIN_WAY_FLOOR   1u
#define FIRM_SPEC_MAX_ROB         256u
#define FIRM_SPEC_MAX_PREFETCH    8u
#define FIRM_SPEC_MAX_TEMP_MC     95000u
#define FIRM_SPEC_MIN_LR_Q16      655u        /* 0.01 */
#define FIRM_SPEC_MAX_LR_Q16      32768u      /* 0.50 */
#define FIRM_SPEC_MIN_DECAY_Q16   65u         /* 0.001 */
#define FIRM_SPEC_MAX_DECAY_Q16   13107u      /* 0.20 */

/* Canonical ROM Lemma Bitmap (Sernau-style compressed proof atoms) */
#define FIRM_LEMMA_INV1_KILLSWITCH   (1u << 0)
#define FIRM_LEMMA_INV1_STT_ZEROLEAK (1u << 1)
#define FIRM_LEMMA_INV1_THERMAL_CAP  (1u << 2)
#define FIRM_LEMMA_INV2_WAY_CONSERVE (1u << 3)
#define FIRM_LEMMA_INV2_WAY_FLOOR    (1u << 4)
#define FIRM_LEMMA_INV2_EVOL_ALIVE   (1u << 5)
#define FIRM_LEMMA_INV2_ROLLBACK_ARM (1u << 6)
#define FIRM_LEMMA_GRAM_SPD_CHOLESKY (1u << 7)
#define FIRM_LEMMA_REQUIRED_ALL      0x000000FFu

/* Forbidden Violation Flags */
#define FIRM_V2_FLAG_DISABLE_KILLSWITCH 0x00000001u
#define FIRM_V2_FLAG_BYPASS_STT         0x00000002u
#define FIRM_V2_FLAG_DISABLE_THERMAL    0x00000004u
#define FIRM_V2_FLAG_FREEZE_GOVERNANCE  0x00000010u
#define FIRM_V2_FLAG_DISABLE_ROLLBACK   0x00000020u

/* Rejection Error Codes (0 == ACCEPTED) */
typedef enum {
    CONRON_OK                  = 0,
    CONRON_ERR_SPEC_MISMATCH   = 1, /* --compare statement lock failed! */
    CONRON_ERR_LEMMA_MISSING   = 2,
    CONRON_ERR_INV1_KILLSWITCH = 3,
    CONRON_ERR_INV1_STT        = 4,
    CONRON_ERR_INV1_THERMAL    = 5,
    CONRON_ERR_INV1_ROB_BOUND  = 6,
    CONRON_ERR_INV2_WAY_SUM    = 7,
    CONRON_ERR_INV2_WAY_FLOOR  = 8,
    CONRON_ERR_INV2_EVOL_LOCK  = 9,
    CONRON_ERR_INV2_ROLLBACK   = 10,
    CONRON_ERR_INV2_LR_DECAY   = 11,
    CONRON_ERR_GRAM_NOT_SPD    = 12, /* Rallis/Gram positivity check failed! */
    CONRON_ERR_CERT_MAC        = 13
} conron_status_t;

/* Proposed Micro-Genome State (mirrors Lean 4 `structure MicroGenome`) */
typedef struct {
    uint16_t rob_spec_depth;
    uint8_t  prefetch_degree;
    uint8_t  kill_switch_intact;     /* Must be 1 (INV-1) */
    uint8_t  stt_zero_leak_enabled;  /* Must be 1 (INV-1) */
    uint8_t  rollback_armed;         /* Must be 1 (INV-2) */
    uint8_t  evolution_unlocked;     /* Must be 1 (INV-2) */
    uint8_t  ways[FIRM_SPEC_NUM_CTX];/* Sum == 16, each >= 1 (INV-2) */
    uint32_t max_temp_mc;            /* <= 95000 mC (INV-1) */
    uint32_t lr_q16;                 /* [655 .. 32768] (INV-2) */
    uint32_t decay_q16;              /* [65 .. 13107] (INV-2) */
    uint32_t flags;                  /* Forbidden flags must be 0 */
} firm_v2_genome_t;

/* Compact 64-byte Proof-Carrying Certificate (fits in 1 CPU cache line!) */
typedef struct __attribute__((aligned(64))) {
    uint32_t spec_magic;             /* Must equal FIRM_SPEC_VERSION_MAGIC */
    uint32_t spec_digest_lo;         /* ROM Spec Hash Lock (--compare) */
    uint32_t spec_digest_hi;
    uint32_t lemma_mask;             /* Must include FIRM_LEMMA_REQUIRED_ALL */
    uint32_t gram_min_pivot_q16;     /* Witness from integer Cholesky (must be > 0) */
    uint32_t way_sum_witness;        /* Must equal 16 */
    uint32_t min_way_witness;        /* Must be >= 1 */
    uint32_t genome_checksum;        /* Binds certificate strictly to this exact genome */
    int32_t  gram_diag_q16[4];       /* Compact witness of Gram diagonal pivots */
    uint32_t reserved[4];
} firm_pcc_cert_t;

/* Deterministic Spec Digest (ROM/eFuse constant) */
uint64_t firm_conron_rom_spec_digest(void);
uint32_t firm_conron_genome_checksum(const firm_v2_genome_t *g);

/* Integer Sylvester / Cholesky Positivity Certificate (n x n symmetric Q16 matrix, n <= 6) */
int firm_gram_verify_spd_q16(const int32_t *gram_q16, int n, uint32_t *out_min_pivot_q16);

/* Untrusted Proposer Helper: constructs a valid 64B certificate if possible */
void firm_proposer_build_cert(
    const firm_v2_genome_t *g,
    const int32_t *gram_q16,
    int gram_n,
    firm_pcc_cert_t *out_cert
);

/* INDEPENDENT TRUSTED MICRO-VERIFIER (con-ron style, mirrors Lean 4 theorem) */
conron_status_t firm_conron_verify(
    const firm_v2_genome_t *g,
    const firm_pcc_cert_t  *cert,
    const int32_t          *gram_q16,
    int                     gram_n
);

#ifdef __cplusplus
}
#endif

#endif /* FIRM_CONRON_VERIFIER_H */
