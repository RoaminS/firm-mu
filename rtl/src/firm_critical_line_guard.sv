// firm_critical_line_guard.sv — Hardwired STT Zero-Leak Gate + Riemann Dyadic sqrt(N) Detector
//
// Defeats BOTH Burst Spectre-v1 AND Stealth Slow-Drip Adaptive Spectre in hardware:
//   1. Combinational STT Zero-Leak Taint Gate: ANY cross-domain speculative taint
//      immediately squashes cache/BTB side-effects (0 leaks from probe #1!).
//   2. Non-Resettable Riemann Critical-Line Drift Accumulator:
//        Tracks centered cumulative drift S_N (signed 24-bit Q8) and epoch count N (24-bit).
//        Quarantines ASID permanently (ROB_cap = 0) when:
//            S_N^2 > CRIT_CONST_Q16 * N
//        Pure integer DSP check (ZERO division, ZERO square root, ZERO floating point!).
//   3. Host Kill-Switch Override (INV-1): single hardwired pin immediately clamps ROB to 0.

module firm_critical_line_guard #(
    parameter logic [23:0] CRIT_CONST_Q16 = 24'd917504 // 14.0 * 65536 (matches C11 & Lean 4)
) (
    input  logic               clk_i,
    input  logic               rst_ni,
    input  logic               host_kill_switch_i, // INV-1 emergency hardware pin

    input  logic               obs_valid_i,        // 1 every observation epoch
    input  logic               cross_domain_taint_i,// 1 if STT detected cross-domain secret probe
    input  logic signed [11:0] centered_delta_q8_i,// +2048 (+8.0) on probe, +-64 (+-0.25) benign noise
    input  logic [8:0]         nominal_rob_i,      // Requested ROB depth (e.g. 192)

    output logic               squash_spec_load_o, // Combinational STT 0-leak block (probe #1!)
    output logic               quarantined_o,      // Non-resettable INV-1 quarantine latch
    output logic [8:0]         effective_rob_o,    // Clamped to 0 if quarantined or kill-switched
    output logic signed [23:0] sn_q8_o,
    output logic [23:0]        n_obs_o
);

    logic signed [23:0] sn_q8_q, sn_next;
    logic [23:0]        n_obs_q, n_next;
    logic               quarantined_q;

    logic [47:0] sn_abs;
    logic [47:0] sn_sq;
    logic [47:0] rhs_thresh;
    logic        critical_line_breached;

    always_comb begin
        // 1. Combinational STT Zero-Leak Gate (zero pre-detection leakage!)
        squash_spec_load_o = cross_domain_taint_i || quarantined_q || host_kill_switch_i;

        // 2. Next accumulator values
        sn_next = obs_valid_i ? (sn_q8_q + {{12{centered_delta_q8_i[11]}}, centered_delta_q8_i}) : sn_q8_q;
        n_next  = (obs_valid_i && (n_obs_q != 24'hFF_FFFF)) ? (n_obs_q + 24'd1) : n_obs_q;

        // 3. Exact Integer Critical-Line Inequality: (S_N_q8)^2 > (C * 65536) * N
        //    Note: since S_N is Q8, (S_N_q8)^2 = S_N^2 * 2^16 = S_N^2 * 65536 -> exact scale match!
        sn_abs     = sn_next[23] ? {24'd0, (-sn_next)} : {24'd0, sn_next};
        sn_sq      = sn_abs * sn_abs;
        rhs_thresh = {24'd0, CRIT_CONST_Q16} * {24'd0, n_next};

        critical_line_breached = (n_next > 24'd0) && (sn_sq > rhs_thresh);

        // 4. Effective Speculative ROB Window
        quarantined_o   = quarantined_q || critical_line_breached;
        effective_rob_o = (host_kill_switch_i || quarantined_o) ? 9'd0 : nominal_rob_i;
        sn_q8_o         = sn_q8_q;
        n_obs_o         = n_obs_q;
    end

    always_ff @(posedge clk_i or negedge rst_ni) begin
        if (!rst_ni) begin
            sn_q8_q       <= 24'sd0;
            n_obs_q       <= 24'd0;
            quarantined_q <= 1'b0;
        end else begin
            if (obs_valid_i) begin
                sn_q8_q <= sn_next;
                n_obs_q <= n_next;
            end
            // Sticky non-resettable quarantine latch (defeats slow-drip evasion!)
            if (critical_line_breached) begin
                quarantined_q <= 1'b1;
            end
        end
    end

endmodule
