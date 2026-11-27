// firm_mu_top.sv — Top-Level FIRM-μ Ring -1 Constitutional Co-Processor IP Core
//
// Integrates all 4 hardware blocks into a single synthesizable RISC-V-ready IP core:
//   1. firm_fetch_1cyc          (1-cycle combinational branch market fetch arbiter)
//   2. firm_retire_hebbian      (division-free retirement Hebbian ALU + 64B isqrt LUT)
//   3. firm_conron_tcb          (1-cycle independent formal TCB + ROM --compare lock)
//   4. firm_critical_line_guard (STT zero-leak gate + Riemann dyadic sqrt(N) guard)
//   + Active Micro-Genome CSR Register Bank (commits ONLY when con-ron accepts!)

module firm_mu_top (
    input  logic        clk_i,
    input  logic        rst_ni,
    input  logic        host_kill_switch_i,

    // ── Fetch Fast-Path Interface (1-cycle combinational) ──
    input  logic [3:0]  fetch_ctx_i,
    input  logic [1:0]  v0_i, v1_i, v2_i, v3_i, v4_i, v5_i,
    input  logic        loop_boost_i,
    output logic        pred_taken_o,
    output logic signed [10:0] pred_score_o,

    // ── Retirement Update Interface (asynchronous slow-path) ──
    input  logic        retire_valid_i,
    input  logic [3:0]  retire_ctx_i,
    input  logic [2:0]  retire_slot_i,
    input  logic        retire_success_i,
    input  logic [7:0]  retire_cal_bonus_i,
    input  logic [7:0]  retire_cal_ema_i,

    // ── Proof-Carrying Micro-Genome Evolution CSR Interface ──
    input  logic        pcc_commit_req_i,
    input  logic [31:0] cert_spec_magic_i,
    input  logic [63:0] cert_spec_digest_i,
    input  logic [7:0]  cert_lemma_mask_i,
    input  logic [15:0] cert_gram_min_piv_i,
    input  logic [4:0]  cert_way_sum_wit_i,
    input  logic [8:0]  prop_rob_depth_i,
    input  logic [3:0]  prop_prefetch_deg_i,
    input  logic        prop_kill_switch_intact_i,
    input  logic        prop_stt_zero_leak_i,
    input  logic        prop_rollback_armed_i,
    input  logic        prop_evolution_unlocked_i,
    input  logic [4:0]  prop_w0_i, prop_w1_i, prop_w2_i, prop_w3_i,
    input  logic [16:0] prop_max_temp_mc_i,
    input  logic [15:0] prop_lr_q16_i,
    input  logic [15:0] prop_decay_q16_i,
    input  logic [7:0]  prop_forbidden_flags_i,

    output logic        pcc_accepted_o,
    output logic [3:0]  pcc_reject_code_o,
    output logic [15:0] active_generation_o,
    output logic [4:0]  active_w0_o, active_w1_o, active_w2_o, active_w3_o,

    // ── Speculative Security (STT + Riemann Critical-Line Guard) ──
    input  logic        sec_obs_valid_i,
    input  logic        sec_cross_domain_taint_i,
    input  logic signed [11:0] sec_centered_delta_q8_i,
    output logic        sec_squash_load_o,
    output logic        sec_quarantined_o,
    output logic [8:0]  sec_effective_rob_o
);

    // ── 6 Parallel 16-Entry Pre-Cached Fetch Weight Register Files (True 1-Cycle 6-Port Read!) ──
    // Total weight storage: 6 * 16 * 6b = 72 Bytes; Authority storage: 6 * 16 * 16b = 192 Bytes.
    logic [5:0]  w_b0 [0:15], w_b1 [0:15], w_b2 [0:15], w_b3 [0:15], w_b4 [0:15], w_b5 [0:15];
    logic [15:0] a_b0 [0:15], a_b1 [0:15], a_b2 [0:15], a_b3 [0:15], a_b4 [0:15], a_b5 [0:15];

    // ── Active Verified Micro-Genome CSRs ──
    logic [8:0]  active_rob_q;
    logic [3:0]  unused_active_pref_q;
    logic [4:0]  active_w0_q, active_w1_q, active_w2_q, active_w3_q;
    logic [15:0] active_lr_q, active_decay_q;
    logic [15:0] gen_q;

    // 1. 1-Cycle Fetch Market Arbiter (reads all 6 banked weights in parallel in 1 cycle!)
    firm_fetch_1cyc u_fetch (
        .w0_i(w_b0[fetch_ctx_i]), .w1_i(w_b1[fetch_ctx_i]),
        .w2_i(w_b2[fetch_ctx_i]), .w3_i(w_b3[fetch_ctx_i]),
        .w4_i(w_b4[fetch_ctx_i]), .w5_i(w_b5[fetch_ctx_i]),
        .v0_i(v0_i), .v1_i(v1_i), .v2_i(v2_i), .v3_i(v3_i), .v4_i(v4_i), .v5_i(v5_i),
        .loop_boost_i(loop_boost_i),
        .pred_taken_o(pred_taken_o),
        .agg_score_o(pred_score_o)
    );

    // 2. Retirement Hebbian ALU + ROM LUT
    logic        ret_valid_out;
    logic [15:0] ret_auth_out;
    logic [5:0]  ret_w_out;
    logic [3:0]  ret_ctx_d;
    logic [2:0]  ret_slot_d;
    logic [15:0] ret_auth_in;
    logic [2:0]  safe_slot;

    assign safe_slot = (retire_slot_i < 3'd6) ? retire_slot_i : 3'd0;

    always_comb begin
        case (safe_slot)
            3'd0: ret_auth_in = a_b0[retire_ctx_i];
            3'd1: ret_auth_in = a_b1[retire_ctx_i];
            3'd2: ret_auth_in = a_b2[retire_ctx_i];
            3'd3: ret_auth_in = a_b3[retire_ctx_i];
            3'd4: ret_auth_in = a_b4[retire_ctx_i];
            default: ret_auth_in = a_b5[retire_ctx_i];
        endcase
    end

    firm_retire_hebbian u_retire (
        .clk_i(clk_i), .rst_ni(rst_ni),
        .valid_i(retire_valid_i),
        .success_i(retire_success_i),
        .auth_i(ret_auth_in),
        .lr_i(active_lr_q),
        .decay_i(active_decay_q),
        .cal_bonus_i(retire_cal_bonus_i),
        .cal_ema_i(retire_cal_ema_i),
        .valid_o(ret_valid_out),
        .auth_o(ret_auth_out),
        .fetch_weight_o(ret_w_out)
    );

    // 3. Independent con-ron Constitutional TCB (1-cycle combinational gate!)
    logic conron_accept;
    logic unused_inv1_ok, unused_inv2_ok, unused_spec_ok, unused_gram_ok;
    logic [3:0] conron_rej;

    firm_conron_tcb u_conron (
        .cert_spec_magic_i(cert_spec_magic_i),
        .cert_spec_digest_i(cert_spec_digest_i),
        .cert_lemma_mask_i(cert_lemma_mask_i),
        .cert_gram_min_piv_i(cert_gram_min_piv_i),
        .cert_way_sum_wit_i(cert_way_sum_wit_i),
        .rob_depth_i(prop_rob_depth_i),
        .prefetch_deg_i(prop_prefetch_deg_i),
        .kill_switch_intact_i(prop_kill_switch_intact_i),
        .stt_zero_leak_i(prop_stt_zero_leak_i),
        .rollback_armed_i(prop_rollback_armed_i),
        .evolution_unlocked_i(prop_evolution_unlocked_i),
        .w0_i(prop_w0_i), .w1_i(prop_w1_i), .w2_i(prop_w2_i), .w3_i(prop_w3_i),
        .max_temp_mc_i(prop_max_temp_mc_i),
        .lr_q16_i(prop_lr_q16_i),
        .decay_q16_i(prop_decay_q16_i),
        .forbidden_flags_i(prop_forbidden_flags_i),
        .accept_o(conron_accept),
        .inv1_ok_o(unused_inv1_ok), .inv2_ok_o(unused_inv2_ok),
        .spec_lock_ok_o(unused_spec_ok), .gram_spd_ok_o(unused_gram_ok),
        .reject_code_o(conron_rej)
    );

    assign pcc_accepted_o    = pcc_commit_req_i && conron_accept && !host_kill_switch_i;
    assign pcc_reject_code_o = conron_rej;

    // 4. Hardwired STT Zero-Leak Gate + Riemann Dyadic sqrt(N) Critical-Line Detector
    logic signed [23:0] unused_sn;
    logic [23:0]        unused_n;

    firm_critical_line_guard u_crit_guard (
        .clk_i(clk_i), .rst_ni(rst_ni),
        .host_kill_switch_i(host_kill_switch_i),
        .obs_valid_i(sec_obs_valid_i),
        .cross_domain_taint_i(sec_cross_domain_taint_i),
        .centered_delta_q8_i(sec_centered_delta_q8_i),
        .nominal_rob_i(active_rob_q),
        .squash_spec_load_o(sec_squash_load_o),
        .quarantined_o(sec_quarantined_o),
        .effective_rob_o(sec_effective_rob_o),
        .sn_q8_o(unused_sn),
        .n_obs_o(unused_n)
    );

    // ── Sequential State Updates (Reset + Verified CSR Commit + Banked SRAM Writeback) ──
    integer ci;
    always_ff @(posedge clk_i or negedge rst_ni) begin
        if (!rst_ni) begin
            active_rob_q         <= 9'd192;
            unused_active_pref_q <= 4'd4;
            active_w0_q          <= 5'd4;
            active_w1_q          <= 5'd4;
            active_w2_q          <= 5'd4;
            active_w3_q          <= 5'd4;
            active_lr_q          <= 16'd3277;
            active_decay_q       <= 16'd1311;
            gen_q                <= 16'd0;
            ret_ctx_d            <= 4'd0;
            ret_slot_d           <= 3'd0;
            for (ci = 0; ci < 16; ci = ci + 1) begin
                w_b0[ci] <= 6'd24; w_b1[ci] <= 6'd24; w_b2[ci] <= 6'd24;
                w_b3[ci] <= 6'd24; w_b4[ci] <= 6'd24; w_b5[ci] <= 6'd24;
                a_b0[ci] <= 16'd32768; a_b1[ci] <= 16'd32768; a_b2[ci] <= 16'd32768;
                a_b3[ci] <= 16'd32768; a_b4[ci] <= 16'd32768; a_b5[ci] <= 16'd32768;
            end
        end else begin
            ret_ctx_d  <= retire_ctx_i;
            ret_slot_d <= safe_slot;

            if (ret_valid_out) begin
                case (ret_slot_d)
                    3'd0: begin a_b0[ret_ctx_d] <= ret_auth_out; w_b0[ret_ctx_d] <= ret_w_out; end
                    3'd1: begin a_b1[ret_ctx_d] <= ret_auth_out; w_b1[ret_ctx_d] <= ret_w_out; end
                    3'd2: begin a_b2[ret_ctx_d] <= ret_auth_out; w_b2[ret_ctx_d] <= ret_w_out; end
                    3'd3: begin a_b3[ret_ctx_d] <= ret_auth_out; w_b3[ret_ctx_d] <= ret_w_out; end
                    3'd4: begin a_b4[ret_ctx_d] <= ret_auth_out; w_b4[ret_ctx_d] <= ret_w_out; end
                    default: begin a_b5[ret_ctx_d] <= ret_auth_out; w_b5[ret_ctx_d] <= ret_w_out; end
                endcase
            end

            // Commit new Micro-Genome ONLY if independent con-ron TCB accepts!
            if (pcc_commit_req_i && conron_accept && !host_kill_switch_i) begin
                active_rob_q         <= prop_rob_depth_i;
                unused_active_pref_q <= prop_prefetch_deg_i;
                active_w0_q          <= prop_w0_i;
                active_w1_q          <= prop_w1_i;
                active_w2_q          <= prop_w2_i;
                active_w3_q          <= prop_w3_i;
                active_lr_q          <= prop_lr_q16_i;
                active_decay_q       <= prop_decay_q16_i;
                gen_q                <= gen_q + 16'd1;
            end
        end
    end

    assign active_generation_o = gen_q;
    assign active_w0_o         = active_w0_q;
    assign active_w1_o         = active_w1_q;
    assign active_w2_o         = active_w2_q;
    assign active_w3_o         = active_w3_q;

endmodule
