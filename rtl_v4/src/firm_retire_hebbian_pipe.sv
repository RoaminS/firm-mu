// firm_retire_hebbian_pipe.sv — P1 5-Stage CSA + Carry-Select Pipelined Retirement ALU (< 35 CMOS2 levels!)
// Splits LUT indexing and 8+8 Carry-Select sums cleanly so every stage stays strictly < 40 CMOS2 levels.

module firm_retire_hebbian_pipe (
    input  logic        clk_i,
    input  logic        rst_ni,
    input  logic        valid_i,
    input  logic        success_i,
    input  logic [15:0] auth_i,
    input  logic [15:0] lr_i,
    input  logic [15:0] decay_i,
    input  logic [7:0]  cal_bonus_i,
    input  logic [7:0]  cal_ema_i,
    input  logic [3:0]  ctx_i,
    input  logic [2:0]  slot_i,

    output logic        valid_o,
    output logic [3:0]  ctx_o,
    output logic [2:0]  slot_o,
    output logic [15:0] auth_o,
    output logic [5:0]  fetch_weight_o
);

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

    // Stage 1 Registers (CSA for lr*bonus + 8+8 CSel for auth+lr and auth-decay)
    logic        v_s1_q, succ_s1_q;
    logic [3:0]  ctx_s1_q;
    logic [2:0]  slot_s1_q;
    logic [7:0]  ema_s1_q;
    logic [23:0] bsum_s1_q, bcar_s1_q;
    logic [16:0] auth_plus_lr_s1_q;
    logic [15:0] auth_decayed_s1_q;

    // Stage 2 Registers (Final 3-way CSA + 8+8 CSel add for next_auth — NO LUT yet!)
    logic        v_s2_q;
    logic [3:0]  ctx_s2_q;
    logic [2:0]  slot_s2_q;
    logic [7:0]  ema_s2_q;
    logic [15:0] auth_s2_q;

    // Stage 3 Registers (64B ROM LUT lookup ONLY -> registered sq_s3_q!)
    logic        v_s3_q;
    logic [3:0]  ctx_s3_q;
    logic [2:0]  slot_s3_q;
    logic [7:0]  ema_s3_q;
    logic [15:0] auth_s3_q;
    logic [7:0]  sq_s3_q;

    // Stage 4 Registers (8-row Wallace CSA for sq*ema)
    logic        v_s4_q;
    logic [3:0]  ctx_s4_q;
    logic [2:0]  slot_s4_q;
    logic [15:0] auth_s4_q;
    logic [15:0] wsum_s4_q, wcar_s4_q;

    // Stage 1 Combinational (8-row CSA + 8+8 CSel adds)
    logic [23:0] r0, r1, r2, r3, r4, r5, r6, r7;
    logic [23:0] bs0, bc0, bs1, bc1, bs2, bc2, bs3, bc3, bs4, bc4, bsum_w, bcar_w;
    logic [8:0]  ap_lo, ap_hi0, ap_hi1;
    logic [8:0]  ad_lo, ad_hi0, ad_hi1;
    logic [16:0] auth_plus_lr_w;
    logic [15:0] auth_decayed_w, ndecay;

    always_comb begin
        r0 = cal_bonus_i[0] ? {8'd0, lr_i}       : 24'd0;
        r1 = cal_bonus_i[1] ? {7'd0, lr_i, 1'd0} : 24'd0;
        r2 = cal_bonus_i[2] ? {6'd0, lr_i, 2'd0} : 24'd0;
        r3 = cal_bonus_i[3] ? {5'd0, lr_i, 3'd0} : 24'd0;
        r4 = cal_bonus_i[4] ? {4'd0, lr_i, 4'd0} : 24'd0;
        r5 = cal_bonus_i[5] ? {3'd0, lr_i, 5'd0} : 24'd0;
        r6 = cal_bonus_i[6] ? {2'd0, lr_i, 6'd0} : 24'd0;
        r7 = cal_bonus_i[7] ? {1'd0, lr_i, 7'd0} : 24'd0;

        bs0 = r0 ^ r1 ^ r2; bc0 = ((r0 & r1) | (r1 & r2) | (r0 & r2)) << 1;
        bs1 = r3 ^ r4 ^ r5; bc1 = ((r3 & r4) | (r4 & r5) | (r3 & r5)) << 1;
        bs2 = bs0 ^ bc0 ^ bs1; bc2 = ((bs0 & bc0) | (bc0 & bs1) | (bs0 & bs1)) << 1;
        bs3 = bc1 ^ r6 ^ r7; bc3 = ((bc1 & r6) | (r6 & r7) | (bc1 & r7)) << 1;
        bs4 = bs2 ^ bc2 ^ bs3; bc4 = ((bs2 & bc2) | (bc2 & bs3) | (bs2 & bs3)) << 1;
        bsum_w = bs4 ^ bc4 ^ bc3;
        bcar_w = ((bs4 & bc4) | (bc4 & bc3) | (bs4 & bc3)) << 1;

        ap_lo  = {1'b0, auth_i[7:0]}  + {1'b0, lr_i[7:0]};
        ap_hi0 = {1'b0, auth_i[15:8]} + {1'b0, lr_i[15:8]};
        ap_hi1 = {1'b0, auth_i[15:8]} + {1'b0, lr_i[15:8]} + 9'd1;
        auth_plus_lr_w = {ap_lo[8] ? ap_hi1 : ap_hi0, ap_lo[7:0]};

        ndecay = ~decay_i;
        ad_lo  = {1'b0, auth_i[7:0]}  + {1'b0, ndecay[7:0]}  + 9'd1;
        ad_hi0 = {1'b0, auth_i[15:8]} + {1'b0, ndecay[15:8]};
        ad_hi1 = {1'b0, auth_i[15:8]} + {1'b0, ndecay[15:8]} + 9'd1;
        auth_decayed_w = (ad_lo[8] ? ad_hi1[8] : ad_hi0[8]) ?
                         {ad_lo[8] ? ad_hi1[7:0] : ad_hi0[7:0], ad_lo[7:0]} : 16'd0;
    end

    // Stage 2 Combinational: 3:2 CSA of (auth_plus_lr, bsum[23:8], bcar[23:8]+cin8) + 8+8 CSel add!
    logic [8:0]  blo9;
    logic [17:0] t_a, t_b, t_c, ts, tc;
    logic [8:0]  at_lo;
    logic [9:0]  at_hi0, at_hi1;
    logic [17:0] auth_tot;
    logic [15:0] next_auth_s2_w;
    logic        unused_s2;

    always_comb begin
        blo9 = {1'b0, bsum_s1_q[7:0]} + {1'b0, bcar_s1_q[7:0]};
        t_a  = {1'b0, auth_plus_lr_s1_q};
        t_b  = {2'b00, bsum_s1_q[23:8]};
        t_c  = {2'b00, bcar_s1_q[23:8]} + {17'd0, blo9[8]};
        ts   = t_a ^ t_b ^ t_c;
        tc   = ((t_a & t_b) | (t_b & t_c) | (t_a & t_c)) << 1;

        at_lo  = {1'b0, ts[7:0]}   + {1'b0, tc[7:0]};
        at_hi0 = ts[17:8] + tc[17:8];
        at_hi1 = ts[17:8] + tc[17:8] + 10'd1;
        auth_tot = {at_lo[8] ? at_hi1 : at_hi0, at_lo[7:0]};

        if (succ_s1_q)
            next_auth_s2_w = (auth_tot[17:16] != 2'd0) ? 16'd65535 : auth_tot[15:0];
        else
            next_auth_s2_w = auth_decayed_s1_q;
        unused_s2 = |blo9[7:0];
    end

    // Stage 3 Combinational: Pure 64B ROM LUT lookup (~14 CMOS2 levels!)
    logic [7:0] sq_s3_w;
    logic       unused_s3;
    always_comb begin
        sq_s3_w   = isqrt_lut((auth_s2_q[15:10] == 6'd0) ? 6'd1 : auth_s2_q[15:10]);
        unused_s3 = |auth_s2_q[9:0];
    end

    // Stage 4 Combinational: 8-row Wallace CSA for sq_s3_q * ema_s3_q (~16 CMOS2 levels!)
    logic [15:0] p0, p1, p2, p3, p4, p5, p6, p7;
    logic [15:0] ws0, wc0, ws1, wc1, ws2, wc2, ws3, wc3, ws4, wc4, wsum_w, wcar_w;
    always_comb begin
        p0 = ema_s3_q[0] ? {8'd0, sq_s3_q}       : 16'd0;
        p1 = ema_s3_q[1] ? {7'd0, sq_s3_q, 1'd0} : 16'd0;
        p2 = ema_s3_q[2] ? {6'd0, sq_s3_q, 2'd0} : 16'd0;
        p3 = ema_s3_q[3] ? {5'd0, sq_s3_q, 3'd0} : 16'd0;
        p4 = ema_s3_q[4] ? {4'd0, sq_s3_q, 4'd0} : 16'd0;
        p5 = ema_s3_q[5] ? {3'd0, sq_s3_q, 5'd0} : 16'd0;
        p6 = ema_s3_q[6] ? {2'd0, sq_s3_q, 6'd0} : 16'd0;
        p7 = ema_s3_q[7] ? {1'd0, sq_s3_q, 7'd0} : 16'd0;

        ws0 = p0 ^ p1 ^ p2; wc0 = ((p0 & p1) | (p1 & p2) | (p0 & p2)) << 1;
        ws1 = p3 ^ p4 ^ p5; wc1 = ((p3 & p4) | (p4 & p5) | (p3 & p5)) << 1;
        ws2 = ws0 ^ wc0 ^ ws1; wc2 = ((ws0 & wc0) | (wc0 & ws1) | (ws0 & ws1)) << 1;
        ws3 = wc1 ^ p6 ^ p7; wc3 = ((wc1 & p6) | (p6 & p7) | (wc1 & p7)) << 1;
        ws4 = ws2 ^ wc2 ^ ws3; wc4 = ((ws2 & wc2) | (wc2 & ws3) | (ws2 & ws3)) << 1;
        wsum_w = ws4 ^ wc4 ^ wc3;
        wcar_w = ((ws4 & wc4) | (wc4 & wc3) | (ws4 & wc3)) << 1;
    end

    // Stage 5 Combinational: 8+8 Carry-Select add + clamp to 6-bit Fetch weight (~22 CMOS2 levels!)
    logic [8:0]  wr_lo, wr_hi0, wr_hi1;
    logic [15:0] w_raw;
    logic [5:0]  next_w_s5_w;
    logic        unused_s5;
    always_comb begin
        wr_lo  = {1'b0, wsum_s4_q[7:0]}  + {1'b0, wcar_s4_q[7:0]};
        wr_hi0 = {1'b0, wsum_s4_q[15:8]} + {1'b0, wcar_s4_q[15:8]};
        wr_hi1 = {1'b0, wsum_s4_q[15:8]} + {1'b0, wcar_s4_q[15:8]} + 9'd1;
        w_raw  = {wr_lo[8] ? wr_hi1[7:0] : wr_hi0[7:0], wr_lo[7:0]};
        next_w_s5_w = (w_raw[15:10] == 6'd0) ? 6'd1 : w_raw[15:10];
        unused_s5   = (|w_raw[9:0]) ^ wr_hi0[8] ^ wr_hi1[8];
    end

    always_ff @(posedge clk_i or negedge rst_ni) begin
        if (!rst_ni) begin
            v_s1_q <= 1'b0; succ_s1_q <= 1'b0; ctx_s1_q <= 4'd0; slot_s1_q <= 3'd0;
            ema_s1_q <= 8'd128; bsum_s1_q <= 24'd0; bcar_s1_q <= 24'd0;
            auth_plus_lr_s1_q <= 17'd0; auth_decayed_s1_q <= 16'd0;
            v_s2_q <= 1'b0; ctx_s2_q <= 4'd0; slot_s2_q <= 3'd0; ema_s2_q <= 8'd128; auth_s2_q <= 16'd32768;
            v_s3_q <= 1'b0; ctx_s3_q <= 4'd0; slot_s3_q <= 3'd0; ema_s3_q <= 8'd128; auth_s3_q <= 16'd32768; sq_s3_q <= 8'd182;
            v_s4_q <= 1'b0; ctx_s4_q <= 4'd0; slot_s4_q <= 3'd0; auth_s4_q <= 16'd32768; wsum_s4_q <= 16'd0; wcar_s4_q <= 16'd0;
            valid_o <= 1'b0; ctx_o <= 4'd0; slot_o <= 3'd0; auth_o <= 16'd32768; fetch_weight_o <= 6'd24;
        end else begin
            v_s1_q <= valid_i; succ_s1_q <= success_i; ctx_s1_q <= ctx_i; slot_s1_q <= slot_i; ema_s1_q <= cal_ema_i;
            bsum_s1_q <= bsum_w; bcar_s1_q <= bcar_w; auth_plus_lr_s1_q <= auth_plus_lr_w; auth_decayed_s1_q <= auth_decayed_w;

            v_s2_q <= v_s1_q; ctx_s2_q <= ctx_s1_q; slot_s2_q <= slot_s1_q; ema_s2_q <= ema_s1_q; auth_s2_q <= next_auth_s2_w;
            v_s3_q <= v_s2_q; ctx_s3_q <= ctx_s2_q; slot_s3_q <= slot_s2_q; ema_s3_q <= ema_s2_q; auth_s3_q <= auth_s2_q; sq_s3_q <= sq_s3_w;
            v_s4_q <= v_s3_q; ctx_s4_q <= ctx_s3_q; slot_s4_q <= slot_s3_q; auth_s4_q <= auth_s3_q; wsum_s4_q <= wsum_w; wcar_s4_q <= wcar_w;

            valid_o <= v_s4_q; ctx_o <= ctx_s4_q; slot_o <= slot_s4_q;
            if (v_s4_q) begin
                auth_o         <= auth_s4_q;
                fetch_weight_o <= next_w_s5_w;
            end
        end
    end

endmodule
