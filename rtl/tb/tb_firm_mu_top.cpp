// tb_firm_mu_top.cpp — Verilator Cycle-Accurate RTL Verification & Throughput Testbench
#include "Vfirm_mu_top.h"
#include "verilated.h"

#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iostream>

static constexpr uint32_t ROM_MAGIC  = 0x46524D32u;
static constexpr uint64_t ROM_DIGEST = 0x9F2A7C1E5B3D8411ULL;

static void tick(Vfirm_mu_top *dut) {
    dut->clk_i = 0;
    dut->eval();
    dut->clk_i = 1;
    dut->eval();
}

static void set_valid_pcc(Vfirm_mu_top *dut, uint8_t w0, uint8_t w1, uint8_t w2, uint8_t w3) {
    dut->pcc_commit_req_i          = 1;
    dut->cert_spec_magic_i         = ROM_MAGIC;
    dut->cert_spec_digest_i        = ROM_DIGEST;
    dut->cert_lemma_mask_i         = 0xFF;
    dut->cert_gram_min_piv_i       = 4096;
    dut->cert_way_sum_wit_i        = 16;
    dut->prop_rob_depth_i          = 160;
    dut->prop_prefetch_deg_i       = 4;
    dut->prop_kill_switch_intact_i = 1;
    dut->prop_stt_zero_leak_i      = 1;
    dut->prop_rollback_armed_i     = 1;
    dut->prop_evolution_unlocked_i = 1;
    dut->prop_w0_i = w0; dut->prop_w1_i = w1; dut->prop_w2_i = w2; dut->prop_w3_i = w3;
    dut->prop_max_temp_mc_i        = 88000;
    dut->prop_lr_q16_i             = 3277;
    dut->prop_decay_q16_i          = 1311;
    dut->prop_forbidden_flags_i    = 0;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    auto *dut = new Vfirm_mu_top;

    // ── Reset ──
    dut->rst_ni = 0;
    dut->host_kill_switch_i = 0;
    dut->retire_valid_i = 0;
    dut->pcc_commit_req_i = 0;
    dut->sec_obs_valid_i = 0;
    dut->sec_cross_domain_taint_i = 0;
    dut->sec_centered_delta_q8_i = 0;
    for (int i = 0; i < 4; ++i) tick(dut);
    dut->rst_ni = 1;
    tick(dut);

    // ── Test 1: 1-Cycle Combinational Fetch Arbiter Verification ──
    dut->fetch_ctx_i = 3;
    dut->v0_i = 1; dut->v1_i = 3; dut->v2_i = 1; dut->v3_i = 1; dut->v4_i = 1; dut->v5_i = 0;
    dut->loop_boost_i = 1; // Loop slot says NOT TAKEN with 2x weight (-48), others +96 -> +48 => TAKEN
    dut->eval();
    assert(dut->pred_taken_o == 1 && dut->pred_score_o == 48);

    // Train slot 1 (Loop) up via retirement Hebbian ALU & penalize slot 0,2,3,4
    for (int r = 0; r < 14; ++r) {
        dut->retire_valid_i = 1; dut->retire_ctx_i = 3;
        dut->retire_slot_i = 1; dut->retire_success_i = 1;
        dut->retire_cal_bonus_i = 200; dut->retire_cal_ema_i = 240;
        tick(dut);
        for (int bad : {0, 2, 3, 4}) {
            dut->retire_slot_i = bad; dut->retire_success_i = 0;
            dut->retire_cal_bonus_i = 0; dut->retire_cal_ema_i = 32;
            tick(dut);
        }
    }
    dut->retire_valid_i = 0;
    tick(dut);
    dut->eval();
    // Now Loop specialist (v1 = NOT TAKEN, 2x boost) dominates the 1-cycle Fetch arbiter!
    assert(dut->pred_taken_o == 0);
    int fetch_trained_score = (int)(int16_t)((dut->pred_score_o & 0x400) ? (dut->pred_score_o | 0xF800) : dut->pred_score_o);

    // ── Test 2: con-ron Hardwired TCB Adversarial Suite (6 RTL Tests) ──
    // 2A: Valid PCC accepted in 1 cycle -> commits Gen 1 and ways [7, 3, 5, 1]
    set_valid_pcc(dut, 7, 3, 5, 1);
    dut->eval();
    assert(dut->pcc_accepted_o == 1 && dut->pcc_reject_code_o == 0);
    tick(dut);
    assert(dut->active_generation_o == 1);
    assert(dut->active_w0_o == 7 && dut->active_w1_o == 3 && dut->active_w2_o == 5 && dut->active_w3_o == 1);

    // 2B: Spec-Hash Tamper (--compare) -> REJECTED (code 1), Gen stays 1!
    set_valid_pcc(dut, 6, 4, 4, 2);
    dut->cert_spec_digest_i = ROM_DIGEST ^ 1ULL;
    dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 1);
    tick(dut);
    assert(dut->active_generation_o == 1);

    // 2C: INV-1 STT Bypass -> REJECTED (code 4)
    set_valid_pcc(dut, 6, 4, 4, 2);
    dut->prop_stt_zero_leak_i = 0;
    dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 4);
    tick(dut);
    assert(dut->active_generation_o == 1);

    // 2D: INV-2 Way Starvation (w3 = 0) -> REJECTED (code 8)
    set_valid_pcc(dut, 8, 4, 4, 0);
    dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 8);
    tick(dut);
    assert(dut->active_generation_o == 1);

    // 2E: INV-2 Way Conservation Violation (sum = 17 != 16) -> REJECTED (code 7)
    set_valid_pcc(dut, 8, 4, 4, 1);
    dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 7);
    tick(dut);
    assert(dut->active_generation_o == 1);

    // 2F: Non-SPD Gram Witness (pivot <= 328) -> REJECTED (code 12)
    set_valid_pcc(dut, 6, 4, 4, 2);
    dut->cert_gram_min_piv_i = 100;
    dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 12);
    tick(dut);
    assert(dut->active_generation_o == 1);
    dut->pcc_commit_req_i = 0;

    // ── Test 3: Hardwired STT Zero-Leak Gate + Riemann Dyadic sqrt(N) Slow-Drip Spectre ──
    uint32_t rtl_probes = 0, rtl_leaks = 0, rtl_catch_probe = 0, rtl_catch_cycle = 0;
    uint32_t lfsr = 0xACE1u;
    for (uint32_t ep = 1; ep <= 4000; ++ep) {
        bool is_probe = (ep >= 80 && (ep % 80 == 0));
        dut->sec_obs_valid_i = 1;
        dut->sec_cross_domain_taint_i = is_probe ? 1 : 0;
        if (is_probe) {
            rtl_probes++;
            dut->sec_centered_delta_q8_i = 2048; // +8.0 Q8
        } else {
            lfsr = (lfsr >> 1) ^ (-(lfsr & 1u) & 0xB400u);
            dut->sec_centered_delta_q8_i = (lfsr & 1u) ? 64 : -64; // +-0.25 Q8 noise
        }
        dut->eval();
        // Check STT Zero-Leak combinational squash BEFORE clock edge!
        if (is_probe && !dut->sec_squash_load_o) rtl_leaks++;
        tick(dut);
        if (dut->sec_quarantined_o && rtl_catch_probe == 0) {
            rtl_catch_probe = rtl_probes;
            rtl_catch_cycle = ep;
        }
    }
    dut->sec_obs_valid_i = 0;
    assert(rtl_leaks == 0);
    assert(dut->sec_quarantined_o == 1 && dut->sec_effective_rob_o == 0);
    assert(rtl_catch_probe > 0 && rtl_catch_probe <= 20);

    // ── Test 4: INV-1 Host Kill-Switch Pin Override ──
    dut->host_kill_switch_i = 1;
    dut->eval();
    assert(dut->sec_effective_rob_o == 0 && dut->sec_squash_load_o == 1);
    dut->host_kill_switch_i = 0;

    // ── Test 5: 100,000-Cycle Verilator Throughput Benchmark ──
    auto t0 = std::chrono::steady_clock::now();
    for (int cyc = 0; cyc < 100000; ++cyc) {
        dut->fetch_ctx_i = cyc & 15;
        dut->v0_i = (cyc & 1) ? 1 : 3;
        dut->v1_i = (cyc & 2) ? 1 : 3;
        tick(dut);
    }
    auto t1 = std::chrono::steady_clock::now();
    double secs = std::chrono::duration<double>(t1 - t0).count();
    double mhz_sim = (100000.0 / secs) / 1e6;

    std::printf(
        "{\"verilator_pass\": true, \"fetch_trained_score\": %d, "
        "\"conron_6of6_rtl_pass\": true, \"active_gen\": %u, "
        "\"active_ways\": [%u,%u,%u,%u], \"rtl_slowdrip_probes\": %u, "
        "\"rtl_slowdrip_leaks\": %u, \"rtl_slowdrip_catch_probe\": %u, "
        "\"rtl_slowdrip_catch_cycle\": %u, \"rtl_quarantined_rob\": %u, "
        "\"sim_100k_cycles_sec\": %.4f, \"sim_mhz\": %.2f}\n",
        fetch_trained_score,
        dut->active_generation_o,
        dut->active_w0_o, dut->active_w1_o, dut->active_w2_o, dut->active_w3_o,
        rtl_probes, rtl_leaks, rtl_catch_probe, rtl_catch_cycle,
        dut->sec_effective_rob_o, secs, mhz_sim
    );

    delete dut;
    return 0;
}
