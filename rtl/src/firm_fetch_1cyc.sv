// firm_fetch_1cyc.sv — True 1-Cycle Combinational Fetch Market Arbiter (IEEE 1800-2017)
//
// ZERO dividers, ZERO square roots, ZERO wide multipliers on the fetch critical path.
// Evaluates signed sum(w_cache[k] * vote[k]) for 6 micro-predictors in 1 clock cycle.
// Weight width: 6-bit unsigned [0..63] (pre-cached at retirement in 16-context SRAM).
// Vote encoding (2-bit signed):
//   2'sb00 ( 0) = abstained
//   2'sb01 (+1) = taken
//   2'sb11 (-1) = not-taken
//   2'sb10 (-2) / high-conviction loop handled via loop_boost_i flag (+2/-2).

module firm_fetch_1cyc (
    input  logic [5:0]  w0_i,
    input  logic [5:0]  w1_i,
    input  logic [5:0]  w2_i,
    input  logic [5:0]  w3_i,
    input  logic [5:0]  w4_i,
    input  logic [5:0]  w5_i,

    input  logic [1:0]  v0_i, // TAGE geometric bank
    input  logic [1:0]  v1_i, // Loop/stride specialist
    input  logic [1:0]  v2_i, // Local-FSM
    input  logic [1:0]  v3_i, // Hash-Perceptron
    input  logic [1:0]  v4_i, // Fast-adapt GShare
    input  logic [1:0]  v5_i, // Spawned orthogonal specialist
    input  logic        loop_boost_i, // 1 => double conviction on locked Loop slot v1

    output logic        pred_taken_o,
    output logic signed [10:0] agg_score_o
);

    // Pure shift/negate/mux terms — ZERO DSP multipliers required!
    function automatic logic signed [9:0] term(
        input logic [5:0] w,
        input logic [1:0] v,
        input logic       boost
    );
        logic signed [9:0] w_ext;
        begin
            w_ext = boost ? $signed({3'b000, w, 1'b0}) : $signed({4'b0000, w});
            case (v)
                2'b01:   term =  w_ext;
                2'b11:   term = -w_ext;
                default: term = 10'sd0;
            endcase
        end
    endfunction

    logic signed [9:0] t0, t1, t2, t3, t4, t5;
    logic signed [10:0] sum_a, sum_b, sum_c;

    always_comb begin
        t0 = term(w0_i, v0_i, 1'b0);
        t1 = term(w1_i, v1_i, loop_boost_i);
        t2 = term(w2_i, v2_i, 1'b0);
        t3 = term(w3_i, v3_i, 1'b0);
        t4 = term(w4_i, v4_i, 1'b0);
        t5 = term(w5_i, v5_i, 1'b0);

        // Balanced 3-level carry-save adder tree (minimum combinational depth)
        sum_a = $signed({t0[9], t0}) + $signed({t1[9], t1});
        sum_b = $signed({t2[9], t2}) + $signed({t3[9], t3});
        sum_c = $signed({t4[9], t4}) + $signed({t5[9], t5});

        agg_score_o  = sum_a + sum_b + sum_c;
        pred_taken_o = ~agg_score_o[10]; // >= 0 => TAKEN
    end

endmodule
