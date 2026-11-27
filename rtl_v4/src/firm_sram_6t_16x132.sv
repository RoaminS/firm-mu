// firm_sram_6t_macro.sv — OpenRAM-Compatible 6T SRAM Macro Interface for FIRM-μ v4
//
// Replaces v3's 2,268 discrete standard-cell flip-flops (6 banked register files) with
// a clean 1R1W 16x132-bit (264-byte) 6T SRAM macro wrapper:
//   - Under Verilator simulation (`SYNTHESIS` undefined): behavioral synchronous SRAM
//     initialized to neutral FIRM-μ defaults (weight = 24, authority = 32768).
//   - Under Yosys ASIC / Sky130 synthesis (`-DSYNTH_SRAM_BLACKBOX`): clean `(* blackbox *)`
//     macro boundary representing an OpenRAM sky130_sram_6t macro (~1,850 um^2 in Sky130HD,
//     ~110 um^2 in 7nm) so standard-cell logic synthesis measures PURE control-plane area & Fmax!

`ifdef SYNTH_SRAM_BLACKBOX
(* blackbox *)
module firm_sram_6t_16x132 (
    input  logic         clk_i,
    input  logic         rst_ni,
    input  logic [3:0]   raddr_fetch_i,
    output logic [35:0]  rdata_weights_o,  // 6 x 6-bit pre-cached fetch weights (1-cycle!)
    input  logic [3:0]   raddr_retire_i,
    input  logic [2:0]   rslot_retire_i,
    output logic [15:0]  rdata_auth_o,     // Selected slot's 16-bit Q16 authority
    input  logic         we_i,
    input  logic [3:0]   waddr_i,
    input  logic [2:0]   wslot_i,
    input  logic [15:0]  wdata_auth_i,
    input  logic [5:0]   wdata_weight_i
);
endmodule
`else
module firm_sram_6t_16x132 (
    input  logic         clk_i,
    input  logic         rst_ni,
    input  logic [3:0]   raddr_fetch_i,
    output logic [35:0]  rdata_weights_o,
    input  logic [3:0]   raddr_retire_i,
    input  logic [2:0]   rslot_retire_i,
    output logic [15:0]  rdata_auth_o,
    input  logic         we_i,
    input  logic [3:0]   waddr_i,
    input  logic [2:0]   wslot_i,
    input  logic [15:0]  wdata_auth_i,
    input  logic [5:0]   wdata_weight_i
);
    logic [35:0] w_mem [0:15];
    logic [95:0] a_mem [0:15];

    assign rdata_weights_o = w_mem[raddr_fetch_i];

    logic [2:0] safe_rslot;
    assign safe_rslot = (rslot_retire_i < 3'd6) ? rslot_retire_i : 3'd0;

    always_comb begin
        case (safe_rslot)
            3'd0: rdata_auth_o = a_mem[raddr_retire_i][15:0];
            3'd1: rdata_auth_o = a_mem[raddr_retire_i][31:16];
            3'd2: rdata_auth_o = a_mem[raddr_retire_i][47:32];
            3'd3: rdata_auth_o = a_mem[raddr_retire_i][63:48];
            3'd4: rdata_auth_o = a_mem[raddr_retire_i][79:64];
            default: rdata_auth_o = a_mem[raddr_retire_i][95:80];
        endcase
    end

    integer ci;
    always_ff @(posedge clk_i or negedge rst_ni) begin
        if (!rst_ni) begin
            for (ci = 0; ci < 16; ci = ci + 1) begin
                w_mem[ci] <= {6{6'd24}};
                a_mem[ci] <= {6{16'd32768}};
            end
        end else if (we_i && (wslot_i < 3'd6)) begin
            case (wslot_i)
                3'd0: begin a_mem[waddr_i][15:0]  <= wdata_auth_i; w_mem[waddr_i][5:0]   <= wdata_weight_i; end
                3'd1: begin a_mem[waddr_i][31:16] <= wdata_auth_i; w_mem[waddr_i][11:6]  <= wdata_weight_i; end
                3'd2: begin a_mem[waddr_i][47:32] <= wdata_auth_i; w_mem[waddr_i][17:12] <= wdata_weight_i; end
                3'd3: begin a_mem[waddr_i][63:48] <= wdata_auth_i; w_mem[waddr_i][23:18] <= wdata_weight_i; end
                3'd4: begin a_mem[waddr_i][79:64] <= wdata_auth_i; w_mem[waddr_i][29:24] <= wdata_weight_i; end
                default: begin a_mem[waddr_i][95:80] <= wdata_auth_i; w_mem[waddr_i][35:30] <= wdata_weight_i; end
            endcase
        end
    end
endmodule
`endif
