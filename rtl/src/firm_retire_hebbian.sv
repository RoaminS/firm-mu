// firm_retire_hebbian.sv — Division-Free Retirement Hebbian ALU + 64B ROM isqrt LUT
//
// Updates Q0.16 Hebbian authority off the fetch critical path (at branch retirement)
// and computes the updated 6-bit pre-cached Fetch weight using a 64-entry ROM LUT.
// Zero hardware dividers! Pure shift-add + small 8x8 multiplier.

module firm_retire_hebbian (
    input  logic        clk_i,
    input  logic        rst_ni,
    input  logic        valid_i,
    input  logic        success_i,
    input  logic [15:0] auth_i,       // Q0.16 [0..65535]
    input  logic [15:0] lr_i,         // Q0.16 (e.g. 5243 = 0.08)
    input  logic [15:0] decay_i,      // Q0.16 (e.g. 9830 = 0.15)
    input  logic [7:0]  cal_bonus_i,  // Q0.8 contrarian bonus [0..255]
    input  logic [7:0]  cal_ema_i,    // Q1.7 calibration EMA [13..255] (1.0 == 128)

    output logic        valid_o,
    output logic [15:0] auth_o,
    output logic [5:0]  fetch_weight_o
);

    // 64-entry ROM LUT for floor(sqrt(i/63) * 255) — 64 bytes total!
    function automatic logic [7:0] isqrt_lut(input logic [5:0] idx);
        case (idx)
            6'd0:  isqrt_lut = 8'd0;   6'd1:  isqrt_lut = 8'd32;
            6'd2:  isqrt_lut = 8'd45;  6'd3:  isqrt_lut = 8'd56;
            6'd4:  isqrt_lut = 8'd64;  6'd5:  isqrt_lut = 8'd72;
            6'd6:  isqrt_lut = 8'd79;  6'd7:  isqrt_lut = 8'd85;
            6'd8:  isqrt_lut = 8'd91;  6'd9:  isqrt_lut = 8'd96;
            6'd10: isqrt_lut = 8'd102; 6'd11: isqrt_lut = 8'd107;
            6'd12: isqrt_lut = 8'd111; 6'd13: isqrt_lut = 8'd116;
            6'd14: isqrt_lut = 8'd120; 6'd15: isqrt_lut = 8'd124;
            6'd16: isqrt_lut = 8'd128; 6'd17: isqrt_lut = 8'd132;
            6'd18: isqrt_lut = 8'd136; 6'd19: isqrt_lut = 8'd140;
            6'd20: isqrt_lut = 8'd144; 6'd21: isqrt_lut = 8'd147;
            6'd22: isqrt_lut = 8'd151; 6'd23: isqrt_lut = 8'd154;
            6'd24: isqrt_lut = 8'd158; 6'd25: isqrt_lut = 8'd161;
            6'd26: isqrt_lut = 8'd164; 6'd27: isqrt_lut = 8'd167;
            6'd28: isqrt_lut = 8'd170; 6'd29: isqrt_lut = 8'd173;
            6'd30: isqrt_lut = 8'd176; 6'd31: isqrt_lut = 8'd179;
            6'd32: isqrt_lut = 8'd182; 6'd33: isqrt_lut = 8'd185;
            6'd34: isqrt_lut = 8'd187; 6'd35: isqrt_lut = 8'd190;
            6'd36: isqrt_lut = 8'd193; 6'd37: isqrt_lut = 8'd195;
            6'd38: isqrt_lut = 8'd198; 6'd39: isqrt_lut = 8'd201;
            6'd40: isqrt_lut = 8'd203; 6'd41: isqrt_lut = 8'd206;
            6'd42: isqrt_lut = 8'd208; 6'd43: isqrt_lut = 8'd211;
            6'd44: isqrt_lut = 8'd213; 6'd45: isqrt_lut = 8'd216;
            6'd46: isqrt_lut = 8'd218; 6'd47: isqrt_lut = 8'd220;
            6'd48: isqrt_lut = 8'd223; 6'd49: isqrt_lut = 8'd225;
            6'd50: isqrt_lut = 8'd227; 6'd51: isqrt_lut = 8'd229;
            6'd52: isqrt_lut = 8'd232; 6'd53: isqrt_lut = 8'd234;
            6'd54: isqrt_lut = 8'd236; 6'd55: isqrt_lut = 8'd238;
            6'd56: isqrt_lut = 8'd240; 6'd57: isqrt_lut = 8'd243;
            6'd58: isqrt_lut = 8'd245; 6'd59: isqrt_lut = 8'd247;
            6'd60: isqrt_lut = 8'd249; 6'd61: isqrt_lut = 8'd251;
            6'd62: isqrt_lut = 8'd253; default: isqrt_lut = 8'd255;
        endcase
    endfunction

    logic [24:0] boost_prod;
    logic [16:0] boost_shifted;
    logic [16:0] auth_plus;
    logic [15:0] next_auth;
    logic [7:0]  sq_q8;
    logic [15:0] w_raw;
    logic [5:0]  next_w;
    logic        unused_low_bits;

    always_comb begin
        // boost = lr * (256 + cal_bonus) >> 8
        boost_prod    = {9'd0, lr_i} * {16'd0, (9'd256 + {1'b0, cal_bonus_i})};
        boost_shifted = boost_prod[24:8];
        auth_plus     = {1'b0, auth_i} + boost_shifted;

        if (success_i) begin
            next_auth = (auth_plus > 17'd65535) ? 16'd65535 : auth_plus[15:0];
        end else begin
            next_auth = (auth_i > decay_i) ? (auth_i - decay_i) : 16'd0;
        end

        // Floor index >= 1 (0.015) for anti-oligarchy non-zero recovery
        sq_q8 = isqrt_lut((next_auth[15:10] == 6'd0) ? 6'd1 : next_auth[15:10]);
        // fetch_weight = clamp((sqrt(auth) * cal_ema) >> 10, 1, 63)
        w_raw = {8'd0, sq_q8} * {8'd0, cal_ema_i};
        if (w_raw[15:10] == 6'd0)
            next_w = 6'd1;
        else
            next_w = w_raw[15:10];

        unused_low_bits = (|boost_prod[7:0]) ^ (|w_raw[9:0]) ^ (|next_auth[9:0]);
    end

    always_ff @(posedge clk_i or negedge rst_ni) begin
        if (!rst_ni) begin
            valid_o        <= 1'b0;
            auth_o         <= 16'd32768;
            fetch_weight_o <= 6'd24;
        end else begin
            valid_o <= valid_i;
            if (valid_i) begin
                auth_o         <= next_auth;
                fetch_weight_o <= next_w;
            end
        end
    end

endmodule
