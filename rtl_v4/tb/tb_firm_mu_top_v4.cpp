// tb_firm_mu_top_v4.cpp — Verilator Verification Testbench for Pipelined + 6T-SRAM v4 IP Core
#include "Vfirm_mu_top_v4.h"
#include "verilated.h"

#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>

static constexpr uint32_t ROM_MAGIC  = 0x46524D32u;
static constexpr uint64_t ROM_DIGEST = 0x9F2A7C1E5B3D8411ULL;

static void tick(Vfirm_mu_top_v4 *dut) {
    dut->clk_i = 0; dut->eval();
    dut->clk_i = 1; dut->eval();
}

static void set_valid_pcc(Vfirm_mu_top_v4 *dut, uint8_t w0, uint8_t w1, uint8_t w2, uint8_t w3) {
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
    auto *dut = new Vfirm_mu_top_v4;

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

    // Test 1: 1-cycle Fetch + 4-stage Pipelined Retirement Hebbian ALU + 6T SRAM writeback
    dut->fetch_ctx_i = 3;
    dut->v0_i = 1; dut->v1_i = 3; dut->v2_i = 1; dut->v3_i = 1; dut->v4_i = 1; dut->v5_i = 0;
    dut->loop_boost_i = 1;
    dut->eval();
    assert(dut->pred_taken_o == 1 && dut->pred_score_o == 48);

    // Space same-slot updates cleanly across 4-stage pipeline so SRAM sees each updated auth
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
    // Flush 5-stage retirement pipeline
    dut->retire_valid_i = 0;
    for (int f = 0; f < 8; ++f) tick(dut);
    dut->eval();
    assert(dut->pred_taken_o == 0);
    int trained_score = (int)(int16_t)((dut->pred_score_o & 0x400) ? (dut->pred_score_o | 0xF800) : dut->pred_score_o);

    // Test 2: con-ron 6/6 adversarial TCB checks
    set_valid_pcc(dut, 7, 3, 5, 1); dut->eval();
    assert(dut->pcc_accepted_o == 1 && dut->pcc_reject_code_o == 0);
    tick(dut);
    assert(dut->active_generation_o == 1 && dut->active_w0_o == 7 && dut->active_w3_o == 1);

    set_valid_pcc(dut, 6, 4, 4, 2); dut->cert_spec_digest_i = ROM_DIGEST ^ 1ULL; dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 1); tick(dut);

    set_valid_pcc(dut, 6, 4, 4, 2); dut->prop_stt_zero_leak_i = 0; dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 4); tick(dut);

    set_valid_pcc(dut, 8, 4, 4, 0); dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 8); tick(dut);

    set_valid_pcc(dut, 8, 4, 4, 1); dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 7); tick(dut);

    set_valid_pcc(dut, 6, 4, 4, 2); dut->cert_gram_min_piv_i = 100; dut->eval();
    assert(dut->pcc_accepted_o == 0 && dut->pcc_reject_code_o == 12); tick(dut);
    assert(dut->active_generation_o == 1);
    dut->pcc_commit_req_i = 0;

    // Test 3: 5-Stage Pipelined Critical-Line Guard + 0-Cycle STT Zero-Leak Gate
    uint32_t probes = 0, leaks = 0, catch_probe = 0, catch_cycle = 0;
    uint32_t lfsr = 0xACE1u;
    for (uint32_t ep = 1; ep <= 4000; ++ep) {
        bool is_probe = (ep >= 80 && (ep % 80 == 0));
        dut->sec_obs_valid_i = 1;
        dut->sec_cross_domain_taint_i = is_probe ? 1 : 0;
        if (is_probe) {
            probes++;
            dut->sec_centered_delta_q8_i = 2048;
        } else {
            lfsr = (lfsr >> 1) ^ (-(lfsr & 1u) & 0xB400u);
            dut->sec_centered_delta_q8_i = (lfsr & 1u) ? 64 : -64;
        }
        dut->eval();
        // Stage 0 combinational STT squash MUST fire on cycle 0 -> ZERO leaks!
        if (is_probe && !dut->sec_squash_load_o) leaks++;
        tick(dut);
        if (dut->sec_quarantined_o && catch_probe == 0) {
            catch_probe = probes;
            catch_cycle = ep;
        }
    }
    dut->sec_obs_valid_i = 0;
    assert(leaks == 0);
    assert(dut->sec_quarantined_o == 1 && dut->sec_effective_rob_o == 0);
    // Exact integer threshold catches slow-drip by probe 17..19 (+4 pipeline stages), 0/50 leaks!
    assert(catch_probe >= 16 && catch_probe <= 20);

    // Test 4: Host Kill-Switch Pin
    dut->host_kill_switch_i = 1; dut->eval();
    assert(dut->sec_effective_rob_o == 0 && dut->sec_squash_load_o == 1);
    dut->host_kill_switch_i = 0;

    // Test 5: 100k-Cycle Verilator Throughput
    auto t0 = std::chrono::steady_clock::now();
    for (int c = 0; c < 100000; ++c) {
        dut->fetch_ctx_i = c & 15;
        dut->v0_i = (c & 1) ? 1 : 3;
        dut->v1_i = (c & 2) ? 1 : 3;
        tick(dut);
    }
    auto t1 = std::chrono::steady_clock::now();
    double secs = std::chrono::duration<double>(t1 - t0).count();

    std::printf(
        "{\"v4_verilator_pass\": true, \"trained_score\": %d, \"conron_6of6_pass\": true, "
        "\"slowdrip_probes\": %u, \"slowdrip_leaks\": %u, \"catch_probe\": %u, \"catch_cycle\": %u, "
        "\"quarantined_rob\": %u, \"sim_100k_s\": %.4f, \"sim_mhz\": %.2f}\n",
        trained_score, probes, leaks, catch_probe, catch_cycle,
        dut->sec_effective_rob_o, secs, (100000.0 / secs) / 1e6
    );
    delete dut;
    return 0;
}
