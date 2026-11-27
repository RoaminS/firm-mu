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

.PHONY: all v1 v2 daemon test-c verilator yosys sat bpf lean clean

all: v1 v2 daemon

$(BUILD):
	mkdir -p $(BUILD)

v1: $(BUILD)
	$(CC) $(CFLAGS_COMMON) $(SHLIB_FLAG) c_engine/v1/firm_cpu.c -lm -o $(BUILD)/libfirm_cpu.$(SHLIB_EXT)

v2: $(BUILD)
	$(CC) $(CFLAGS_COMMON) $(SHLIB_FLAG) c_engine/v2/firm_conron_verifier.c c_engine/v2/firm_cpu_v2.c -lm -o $(BUILD)/libfirm_cpu_v2.$(SHLIB_EXT)

daemon: $(BUILD)
	$(CC) $(CFLAGS_COMMON) c_engine/v2/firm_conron_verifier.c linux_scx/firm_rdt_daemon.c -o $(BUILD)/firm_rdt_daemon

test-c: v1 v2 daemon
	./$(BUILD)/firm_rdt_daemon

lean:
	$(LEAN) formal/firm_constitution.lean

verilator: $(BUILD)
	$(VERILATOR) --cc --exe --build -j 0 -Wall --assert \
		--Mdir $(BUILD)/obj_dir \
		--top-module firm_mu_top \
		$(RTL_SRCS) $(CURDIR)/rtl/tb/tb_firm_mu_top.cpp
	./$(BUILD)/obj_dir/Vfirm_mu_top

yosys: $(BUILD)
	$(YOSYS) -p "read_verilog -sv $(RTL_SRCS); synth -top firm_mu_top; abc -g cmos2; tee -o $(BUILD)/firm_mu_top_cmos2.json stat -json"
	$(YOSYS) -p "read_verilog -sv rtl/src/firm_conron_tcb.sv; synth -top firm_conron_tcb; abc -g cmos2; tee -o $(BUILD)/firm_conron_tcb_cmos2.json stat -json"
	$(YOSYS) -p "read_verilog -sv $(RTL_SRCS); synth_xilinx -family xc7 -top firm_mu_top; tee -o $(BUILD)/firm_mu_top_xc7.json stat -json"

sat:
	@for prop in prop_inv1_sound_o prop_inv2_conserve_o prop_anti_monopoly_o prop_spec_lock_o prop_gram_spd_o; do \
		echo "=== SAT Proving $$prop ==="; \
		$(YOSYS) -p "read_verilog -sv rtl/src/firm_conron_tcb.sv rtl/src/firm_conron_formal.sv; hierarchy -check -top firm_conron_formal; flatten; proc; opt; techmap; opt; sat -verify -prove $$prop 1 firm_conron_formal" || exit 1; \
	done

bpf: $(BUILD)
	$(CLANG) -O2 -g -target bpf -Wall -Wextra -Werror -c linux_scx/firm_scx.bpf.c -o $(BUILD)/firm_scx.bpf.o
	@echo "Checking BPF ELF for zero hardware division instructions:"
	@if llvm-objdump -d $(BUILD)/firm_scx.bpf.o | grep -E '\s(div|sdiv|mod|smod)\s'; then \
		echo "ERROR: division instruction found in eBPF bytecode"; exit 1; \
	else \
		echo "PASS: 0 division instructions in firm_scx.bpf.o"; \
	fi

clean:
	rm -rf $(BUILD) obj_dir
