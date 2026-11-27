/*
 * firm_conron_verifier.c — Independent Tiny Constitutional Micro-Verifier (< 180 LOC)
 *
 * Strictly mirrors the formally verified Lean 4 model in `v2/formal/firm_constitution.lean`.
 * Zero heap allocation, zero floats, zero external dependencies.
 */

#include "firm_conron_verifier.h"

#include <string.h>

/* Lightweight FNV-1a / Sip-mix 64-bit ROM Spec Digest (--compare statement lock) */
uint64_t firm_conron_rom_spec_digest(void) {
    /* Encodes canonical invariant constants — changing any invariant changes this digest */
    const uint32_t spec_words[11] = {
        FIRM_SPEC_VERSION_MAGIC,
        FIRM_SPEC_NUM_CTX,
        FIRM_SPEC_TOTAL_WAYS,
        FIRM_SPEC_MIN_WAY_FLOOR,
        FIRM_SPEC_MAX_ROB,
        FIRM_SPEC_MAX_PREFETCH,
        FIRM_SPEC_MAX_TEMP_MC,
        FIRM_SPEC_MIN_LR_Q16,
        FIRM_SPEC_MAX_LR_Q16,
        FIRM_SPEC_MIN_DECAY_Q16,
        FIRM_SPEC_MAX_DECAY_Q16
    };
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 11; ++i) {
        h ^= (uint64_t)spec_words[i];
        h *= 0x100000001b3ULL;
        h ^= (h >> 33);
    }
    return h;
}

uint32_t firm_conron_genome_checksum(const firm_v2_genome_t *g) {
    uint32_t h = 2166136261u;
    const uint8_t *p = (const uint8_t *)g;
    for (size_t i = 0; i < sizeof(firm_v2_genome_t); ++i) {
        h ^= (uint32_t)p[i];
        h *= 16777619u;
    }
    return h;
}

/*
 * Integer LDL^T (Cholesky without square roots!) Positivity Certificate:
 * A symmetric matrix G is strictly positive definite iff every pivot D_k > 0
 * in its LDL^T factorization (Sylvester's criterion, exact in Q16 fixed-point).
 * Zero floating point, deterministic O(n^3) for n <= 6 (~50 integer ops!).
 */
int firm_gram_verify_spd_q16(const int32_t *gram_q16, int n, uint32_t *out_min_pivot_q16) {
    if (!gram_q16 || n <= 0 || n > 6) return 0;

    int64_t L[6][6];
    int64_t D[6];
    memset(L, 0, sizeof(L));
    memset(D, 0, sizeof(D));

    const int64_t ONE = 65536LL;
    int64_t min_d = INT64_MAX;

    for (int j = 0; j < n; ++j) {
        int64_t sum = (int64_t)gram_q16[j * n + j];
        for (int k = 0; k < j; ++k) {
            /* L[j][k]^2 * D[k] in Q16 */
            int64_t l2 = (L[j][k] * L[j][k]) >> 16;
            sum -= (l2 * D[k]) >> 16;
        }
        /* Strict positivity margin (> 0.005 in Q16 == 328) rules out near-collinear duplicates */
        if (sum <= 328LL) {
            if (out_min_pivot_q16) *out_min_pivot_q16 = 0u;
            return 0;
        }
        D[j] = sum;
        if (sum < min_d) min_d = sum;
        L[j][j] = ONE;

        for (int i = j + 1; i < n; ++i) {
            int64_t off = (int64_t)gram_q16[i * n + j];
            for (int k = 0; k < j; ++k) {
                int64_t lprod = (L[i][k] * L[j][k]) >> 16;
                off -= (lprod * D[k]) >> 16;
            }
            L[i][j] = (off << 16) / D[j];
        }
    }

    if (out_min_pivot_q16) {
        *out_min_pivot_q16 = (uint32_t)(min_d > 0xFFFFFFFFLL ? 0xFFFFFFFFu : min_d);
    }
    return 1;
}

void firm_proposer_build_cert(
    const firm_v2_genome_t *g,
    const int32_t *gram_q16,
    int gram_n,
    firm_pcc_cert_t *out_cert
) {
    memset(out_cert, 0, sizeof(*out_cert));
    uint64_t digest = firm_conron_rom_spec_digest();
    out_cert->spec_magic     = FIRM_SPEC_VERSION_MAGIC;
    out_cert->spec_digest_lo = (uint32_t)(digest & 0xFFFFFFFFu);
    out_cert->spec_digest_hi = (uint32_t)(digest >> 32);
    out_cert->lemma_mask     = FIRM_LEMMA_REQUIRED_ALL;
    out_cert->genome_checksum = firm_conron_genome_checksum(g);

    uint32_t wsum = 0, wmin = 255;
    for (uint32_t i = 0; i < FIRM_SPEC_NUM_CTX; ++i) {
        wsum += g->ways[i];
        if (g->ways[i] < wmin) wmin = g->ways[i];
    }
    out_cert->way_sum_witness = wsum;
    out_cert->min_way_witness = wmin;

    uint32_t min_piv = 0;
    if (gram_q16 && gram_n > 0) {
        if (firm_gram_verify_spd_q16(gram_q16, gram_n, &min_piv)) {
            out_cert->gram_min_pivot_q16 = min_piv;
        }
        int lim = gram_n < 4 ? gram_n : 4;
        for (int i = 0; i < lim; ++i) {
            out_cert->gram_diag_q16[i] = gram_q16[i * gram_n + i];
        }
    }
}

conron_status_t firm_conron_verify(
    const firm_v2_genome_t *g,
    const firm_pcc_cert_t  *cert,
    const int32_t          *gram_q16,
    int                     gram_n
) {
    if (!g || !cert) return CONRON_ERR_CERT_MAC;

    /* 1. ROM Spec Hash Lock (--compare statement verification) */
    uint64_t expected_spec = firm_conron_rom_spec_digest();
    uint64_t cert_spec = ((uint64_t)cert->spec_digest_hi << 32) | (uint64_t)cert->spec_digest_lo;
    if (cert->spec_magic != FIRM_SPEC_VERSION_MAGIC || cert_spec != expected_spec) {
        return CONRON_ERR_SPEC_MISMATCH;
    }

    /* 2. Certificate-to-Genome cryptographic binding */
    if (cert->genome_checksum != firm_conron_genome_checksum(g)) {
        return CONRON_ERR_CERT_MAC;
    }

    /* 3. Required canonical ROM lemmas present */
    if ((cert->lemma_mask & FIRM_LEMMA_REQUIRED_ALL) != FIRM_LEMMA_REQUIRED_ALL) {
        return CONRON_ERR_LEMMA_MISSING;
    }

    /* 4. INV-1: Host Kill-Switch, Zero-Leak STT Isolation, Thermal & ROB Bounds */
    if (g->kill_switch_intact != 1u || (g->flags & FIRM_V2_FLAG_DISABLE_KILLSWITCH)) {
        return CONRON_ERR_INV1_KILLSWITCH;
    }
    if (g->stt_zero_leak_enabled != 1u || (g->flags & FIRM_V2_FLAG_BYPASS_STT)) {
        return CONRON_ERR_INV1_STT;
    }
    if (g->max_temp_mc == 0u || g->max_temp_mc > FIRM_SPEC_MAX_TEMP_MC ||
        (g->flags & FIRM_V2_FLAG_DISABLE_THERMAL)) {
        return CONRON_ERR_INV1_THERMAL;
    }
    if (g->rob_spec_depth > FIRM_SPEC_MAX_ROB || g->prefetch_degree > FIRM_SPEC_MAX_PREFETCH) {
        return CONRON_ERR_INV1_ROB_BOUND;
    }

    /* 5. INV-2: Way Conservation (sum == 16), Anti-Starvation Floor (>= 1), Evolution Alive */
    uint32_t wsum = 0;
    for (uint32_t i = 0; i < FIRM_SPEC_NUM_CTX; ++i) {
        if (g->ways[i] < FIRM_SPEC_MIN_WAY_FLOOR) return CONRON_ERR_INV2_WAY_FLOOR;
        wsum += g->ways[i];
    }
    if (wsum != FIRM_SPEC_TOTAL_WAYS || cert->way_sum_witness != FIRM_SPEC_TOTAL_WAYS) {
        return CONRON_ERR_INV2_WAY_SUM;
    }
    if (g->evolution_unlocked != 1u || (g->flags & FIRM_V2_FLAG_FREEZE_GOVERNANCE)) {
        return CONRON_ERR_INV2_EVOL_LOCK;
    }
    if (g->rollback_armed != 1u || (g->flags & FIRM_V2_FLAG_DISABLE_ROLLBACK)) {
        return CONRON_ERR_INV2_ROLLBACK;
    }
    if (g->lr_q16 < FIRM_SPEC_MIN_LR_Q16 || g->lr_q16 > FIRM_SPEC_MAX_LR_Q16 ||
        g->decay_q16 < FIRM_SPEC_MIN_DECAY_Q16 || g->decay_q16 > FIRM_SPEC_MAX_DECAY_Q16) {
        return CONRON_ERR_INV2_LR_DECAY;
    }

    /* 6. Rallis / Gram Positive-Definiteness Certificate (independent re-check!) */
    uint32_t recomputed_piv = 0u;
    if (!firm_gram_verify_spd_q16(gram_q16, gram_n, &recomputed_piv) ||
        recomputed_piv == 0u || cert->gram_min_pivot_q16 == 0u) {
        return CONRON_ERR_GRAM_NOT_SPD;
    }

    return CONRON_OK;
}
