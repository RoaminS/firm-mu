CC        ?= cc
CXX       ?= c++
CLANG     ?= clang
VERILATOR ?= verilator
YOSYS     ?= yosys
LEAN      ?= lean
BUILD     := build

CFLAGS_COMMON := -std=c11 -O3 -Wall -Wextra -Werror
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  SHLIB_EXT := dylib
  SHLIB_FLAG := -dynamiclib
else
  SHLIB_EXT := so
  SHLIB_FLAG := -shared -fPIC
endif

RTL_SRCS := \
	rtl/src/firm_fetch_1cyc.sv \
	rtl/src/firm_retire_hebbian.sv \
	rtl/src/firm_conron_tcb.sv \
	rtl/src/firm_critical_line_guard.sv \
	rtl/src/firm_mu_top.sv

RTL_V4_SRCS := \
	rtl/src/firm_fetch_1cyc.sv \
	rtl_v4/src/firm_retire_hebbian_pipe.sv \
	rtl/src/firm_conron_tcb.sv \
	rtl_v4/src/firm_critical_line_guard_pipe.sv \
	rtl_v4/src/firm_sram_6t_16x132.sv \
	rtl_v4/src/firm_mu_top_v4.sv

.PHONY: all v1 v2 daemon o3sim test-c verilator verilator-v4 yosys yosys-v4 sat equiv-p3 bpf bpf-v4 lean clean

all: v1 v2 daemon o3sim

$(BUILD):
	mkdir -p $(BUILD)

v1: $(BUILD)
	$(CC) $(CFLAGS_COMMON) $(SHLIB_FLAG) c_engine/v1/firm_cpu.c -lm -o $(BUILD)/libfirm_cpu.$(SHLIB_EXT)

v2: $(BUILD)
	$(CC) $(CFLAGS_COMMON) $(SHLIB_FLAG) c_engine/v2/firm_conron_verifier.c c_engine/v2/firm_cpu_v2.c -lm -o $(BUILD)/libfirm_cpu_v2.$(SHLIB_EXT)

daemon: $(BUILD)
	$(CC) $(CFLAGS_COMMON) c_engine/v2/firm_conron_verifier.c linux_scx/firm_rdt_daemon.c -o $(BUILD)/firm_rdt_daemon

o3sim: $(BUILD)
	$(CC) $(CFLAGS_COMMON) c_engine/v2/firm_conron_verifier.c o3_sim/firm_o3sim.c -lm -o $(BUILD)/firm_o3sim
	$(CC) $(CFLAGS_COMMON) -pthread c_engine/v2/firm_conron_verifier.c linux_scx/bench_live_tail_latency.c -lm -o $(BUILD)/bench_live_tail_latency

test-c: v1 v2 daemon o3sim
	./$(BUILD)/firm_rdt_daemon
	./$(BUILD)/firm_o3sim > $(BUILD)/o3sim_out.json

lean:
	$(LEAN) formal/firm_constitution.lean
	$(LEAN) formal/lean_rtl_equiv.lean

verilator: $(BUILD)
	$(VERILATOR) --cc --exe --build -j 0 -Wall --assert \
		--Mdir $(BUILD)/obj_dir \
		--top-module firm_mu_top \
		$(RTL_SRCS) $(CURDIR)/rtl/tb/tb_firm_mu_top.cpp
	./$(BUILD)/obj_dir/Vfirm_mu_top

verilator-v4: $(BUILD)
	$(VERILATOR) --cc --exe --build -j 0 -Wall --assert \
		--Mdir $(BUILD)/obj_dir_v4 \
		--top-module firm_mu_top_v4 \
		$(RTL_V4_SRCS) $(CURDIR)/rtl_v4/tb/tb_firm_mu_top_v4.cpp
	./$(BUILD)/obj_dir_v4/Vfirm_mu_top_v4

yosys: $(BUILD)
	$(YOSYS) -p "read_verilog -sv $(RTL_SRCS); synth -top firm_mu_top; abc -g cmos2; tee -o $(BUILD)/firm_mu_top_cmos2.json stat -json"
	$(YOSYS) -p "read_verilog -sv rtl/src/firm_conron_tcb.sv; synth -top firm_conron_tcb; abc -g cmos2; tee -o $(BUILD)/firm_conron_tcb_cmos2.json stat -json"
	$(YOSYS) -p "read_verilog -sv $(RTL_SRCS); synth_xilinx -family xc7 -top firm_mu_top; tee -o $(BUILD)/firm_mu_top_xc7.json stat -json"

yosys-v4: $(BUILD)
	$(YOSYS) -p "read_verilog -sv -DSYNTH_SRAM_BLACKBOX $(RTL_V4_SRCS); synth -top firm_mu_top_v4; abc -g cmos2; flatten; tee -o $(BUILD)/firm_mu_top_v4_cmos2.json stat -json; ltp -noff"

sat:
	@for prop in prop_inv1_sound_o prop_inv2_conserve_o prop_anti_monopoly_o prop_spec_lock_o prop_gram_spd_o; do \
		echo "=== SAT Proving $$prop ==="; \
		$(YOSYS) -p "read_verilog -sv rtl/src/firm_conron_tcb.sv rtl/src/firm_conron_formal.sv; hierarchy -check -top firm_conron_formal; flatten; proc; opt; techmap; opt; sat -verify -prove $$prop 1 firm_conron_formal" || exit 1; \
	done

bpf: $(BUILD)
	$(CLANG) -O2 -g -target bpf -Wall -Wextra -Werror -c linux_scx/firm_scx.bpf.c -o $(BUILD)/firm_scx.bpf.o
	@if llvm-objdump -d $(BUILD)/firm_scx.bpf.o | grep -E '\s(div|sdiv|mod|smod)\s'; then \
		echo "ERROR: division instruction found in eBPF bytecode"; exit 1; \
	else \
		echo "PASS: 0 division instructions in firm_scx.bpf.o"; \
	fi

bpf-v4: $(BUILD)
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -c linux_scx/firm_scx_vmlinux.bpf.c -o $(BUILD)/firm_scx_vmlinux.bpf.o
	@if llvm-objdump -dr $(BUILD)/firm_scx_vmlinux.bpf.o | grep -E '\s(div|sdiv|mod|smod)\s'; then \
		echo "ERROR: division instruction found in v4 eBPF bytecode"; exit 1; \
	else \
		echo "PASS: 0 division instructions in firm_scx_vmlinux.bpf.o"; \
	fi
	@readelf -SW $(BUILD)/firm_scx_vmlinux.bpf.o | grep -q '\.BTF'
	@readelf -SW $(BUILD)/firm_scx_vmlinux.bpf.o | grep -q '\.struct_ops\.link'
	@readelf -sW $(BUILD)/firm_scx_vmlinux.bpf.o | grep -q 'scx_bpf_dsq_insert_vtime'
	@echo "PASS: .BTF, .struct_ops.link & scx_bpf_dsq_insert_vtime verified!"

clean:
	rm -rf $(BUILD) obj_dir
