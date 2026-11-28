# FIRM-μ (`Ring -1`): Formally Verified Self-Evolving CPU Micro-Layer

[![CI Verification](https://github.com/RoaminS/firm-mu/actions/workflows/ci.yml/badge.svg)](https://github.com/RoaminS/firm-mu/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Lean 4.14.0](https://img.shields.io/badge/Lean_4.14.0-0_sorry-brightgreen.svg)](formal/firm_constitution.lean)
[![Yosys SAT](https://img.shields.io/badge/Yosys_SAT-5%2F5_UNSAT_Gate--Level-brightgreen.svg)](rtl/src/firm_conron_formal.sv)

[![Open v1 Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/RoaminS/firm-mu/blob/main/notebooks/FIRM_uLayer_CPU_Disruptive_Test.ipynb) **v1 (C11 Baseline)** &nbsp;|&nbsp;
[![Open v2 Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/RoaminS/firm-mu/blob/main/notebooks/FIRM_uLayer_v2_SOTA_Riemann_Test.ipynb) **v2 (SOTA + Lean 4)** &nbsp;|&nbsp;
[![Open v3 Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/RoaminS/firm-mu/blob/main/notebooks/FIRM_uLayer_v3_RTL_Silicon_and_Linux_SCX.ipynb) **v3 (RTL + SAT + eBPF)** &nbsp;|&nbsp;
[![Open v4 Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/RoaminS/firm-mu/blob/main/notebooks/FIRM_uLayer_v4_P0_P3_SOTA_Closure.ipynb) **v4 (P0–P3 SOTA Closure)**

**FIRM-μ** translates the 12-layer economic/constitutional architecture of [`firm-protocol`](https://github.com/romainsantoli-web/firm-protocol) into a **Ring -1 CPU micro-architectural control plane** — coupled with formal verification patterns adapted from the 2026 Lean 4 `grh-lean` / `con-leche` proof-checking workflow (tiny independent trusted verifier + `--compare` ROM statement lock + dyadic $\sqrt{N}$ critical-line drift detection + positive-definite Gram orthogonality).

Instead of trusting opaque adaptive microcode or heuristic OS governors, FIRM-μ enforces a **machine-checked constitutional chain from theorem to synthesized silicon gates**:

```text
Lean 4 Kernel (0 sorry)
   └──► 198-LOC Independent C11 TCB (`firm_conron_verifier.c`, 64-byte PCC cert)
           ├──► Synthesizable SystemVerilog RTL (`486.5 GE` TCB, 5/5 Yosys Gate-Level SAT UNSAT)
           └──► Linux Control Plane (`firm_scx.bpf.c` eBPF sched_ext + Intel RDT/CAT `resctrl` daemon)
```

> **Read the candid baseline comparison & SOTA verdict:** [`EVALUATION_REPORT.md`](EVALUATION_REPORT.md) explicitly separates what is formally proved and synthesized today from what still requires `gem5` SPEC CPU2017 binary traces, RTL pipelining, and bare-metal Linux 6.12+ testing.

---

## End-to-End Verified Results

All numbers below were executed live on Google Colab (`x86_64` Xeon + Lean 4.14.0 + Verilator 5.020 + Yosys 0.33 + Clang 18 BPF) and are archived in [`results/scorecards/`](results/scorecards/).

### 1. Formal Verification & Synthesized Silicon (`v3.0`)

| Artifact / Module | Verification / Target | Key Measured Result |
|---|---|---|
| [`formal/firm_constitution.lean`](formal/firm_constitution.lean) | Lean 4.14.0 kernel | **6 theorems, 0 `sorry`** (`critical_line_catches_slow_drip` uses **0 axioms**) |
| [`rtl/src/firm_conron_tcb.sv`](rtl/src/firm_conron_tcb.sv) | Yosys CMOS2 ASIC (`abc -g cmos2`) | **`486.5 GE`** (`0` FF, `25` logic levels = **`0.0195%`** of RISC-V BOOM) |
| [`rtl/src/firm_conron_formal.sv`](rtl/src/firm_conron_formal.sv) | Yosys Gate-Level `sat -verify -prove` | **5/5 PROVED UNSAT** across all $2^{256}$ inputs (`0.93–1.39 s` each) |
| [`rtl/src/firm_fetch_1cyc.sv`](rtl/src/firm_fetch_1cyc.sv) | Yosys CMOS2 / Artix-7 FPGA | **`762.5 GE`** (`34` levels, `0` FF) / `179 LUT6` (zero-div 1-cycle Fetch) |
| [`rtl/src/firm_mu_top.sv`](rtl/src/firm_mu_top.sv) | Yosys CMOS2 / Artix-7 FPGA | **`34,552.5 GE`** (`2,268` FF = **`1.38%`** BOOM) / **`1,409 LUT6, 5 DSP48`** (`6.8%` XC7A35T) |
| [`rtl/tb/tb_firm_mu_top.cpp`](rtl/tb/tb_firm_mu_top.cpp) | Verilator 5.020 (`-Wall --assert`) | **0 warnings**, 100k cycles in `0.072 s` (`1.39 MHz`), 6/6 TCB tests, **0/50** Slow-Drip leaks |
| [`linux_scx/firm_scx.bpf.c`](linux_scx/firm_scx.bpf.c) | `clang -O2 -target bpf -Werror` | `16,824 B` ELF, `186` BPF instructions, **0 hardware divisions** |
| [`linux_scx/firm_rdt_daemon.c`](linux_scx/firm_rdt_daemon.c) | `con-ron` → Intel CAT `resctrl` | **4/4** valid phases certified, **1/1** starvation rejected, disjoint masks `0x003f\|0x07c0\|0x7800\|0x8000` |

![Yosys ASIC CMOS2 & FPGA Artix-7 Synthesis and Gate-Level SAT Proofs](docs/figures/fig_v3_yosys_silicon.png)

### 2. Microarchitectural Engine Benchmarks (`v1.0` → `v2.0`)

| Subsystem | SOTA / Baseline | `FIRM-μ v2.0` Result | Delta & Important Caveat |
|---|---|---|---|
| **Fetch Hot-Path Latency** | `FIRM-μ v0.1` (`divq`): `165.57 ns` | **`3.01 ns`** (`6.63` Xeon cycles) | **`55.0×` faster** via pre-cached `int8` LUT weights |
| **Branch Prediction** *(300k, 6-regime workload)* | 4-table `TAGE-SC-L`: `91.72%` (`MPKI 13.81`, `IPC 1.795`) | **`97.51%`** (`MPKI 4.15`, `IPC 2.426`) | **`-70.0%` MPKI / `+35.2%` IPC** *(synthetic 6-regime trace; full 64 KB CBP-5/SPEC2017 still TODO)* |
| **L3 Thrashing Cliff** *(500k, 7-way cliff + phase shift)* | `LRU`: `20.42%` (`EDP 1.000×`)<br>`DRRIP`: `86.18%` (`0.319×`)<br>`UCP`: `98.71%` (`0.189×`) | **`98.19%`** (`EDP 0.191×`, `6 KB` Shadow ATD + `200/200` `con-ron` auctions) | Matches UCP ceiling (`-0.52%`) while enforcing formal anti-starvation & anti-monopoly proofs |
| **Speculative Security** *(Burst + Stealth Slow-Drip)* | `v0.1`: `2` Burst + `74` Slow-Drip leaks<br>`Pure STT`: `0` leaks, `IPC 2.302` | **`0` Burst + `0` Slow-Drip leaks**, **`IPC 2.538`** (caught at probe `#12`) | **`+10.29%` benign IPC over Pure STT** at zero leaks *(modeled OoO IPC; `gem5` validation TODO)* |
| **Live Xeon Cache Contention** *(v0.1 Colab host)* | Unmanaged noisy neighbor: `p50 107.37 ns`, `p99 125.52 ns` | **`p50 102.80 ns`**, **`p99 123.18 ns`** | **`-4.3%` p50 / `-1.9%` p99** on real cloud Xeon silicon |
| **Persistent Audit Ledger** | v0.1 circular ring (history lost on wrap) | **Epoch Merkle Tree** (`10,240` entries / `20` wraps) | 1-bit historical tamper caught at exact **Epoch `#7`** |

| Branch Market vs TAGE-SC-L | L3 Shadow ATD vs DRRIP & UCP | STT + Riemann $\sqrt{N}$ Security Pareto |
| :---: | :---: | :---: |
| ![Branch vs TAGE](docs/figures/fig_v2_test2_tage.png) | ![L3 ATD vs UCP](docs/figures/fig_v2_test3_l3_atd.png) | ![STT vs Critical Line](docs/figures/fig_v2_test4_security_riemann.png) |

### 3. `v4.0` P0–P3 SOTA Closure Results (Lean 4 ↔ Z3 Equiv, Pipelined PDK Signoff, 4-Wide O3CPU + 64 KB TAGE-SC-L, Linux 6.12+ CO-RE BTF)

| Pillar | Verification / Target | Measured Colab Result |
|---|---|---|
| **P3 — Mechanical Lean 4 ↔ CMOS2 RTL Equivalence** | [`formal/lean_rtl_equiv.lean`](formal/lean_rtl_equiv.lean) → Yosys SAT Miter & Independent Z3 | **0 `sorry`** (`conronVerifyBV_eq_nat` & `conronAST_sound`), **Yosys SAT Miter `UNSAT`** (`1.30 s`), **Independent Z3 SMT-LIB2 `UNSAT`** (`0.155 s`) — **0 manual translation gap** across all $2^{256}$ inputs |
| **P1 — Pipelined RTL (`< 45` Levels) + 6T SRAM** | [`rtl_v4/src/firm_mu_top_v4.sv`](rtl_v4/src/firm_mu_top_v4.sv) (`ltp -noff`, Verilator 5.020) | Critical-Line Guard: `141 → 42` CMOS2 levels (`5,090 GE`); Retire ALU: `108 → 39`; Full `firm_mu_top_v4` + 6T SRAM: **`43` levels**, **`11,103.5 GE`** (`581` FF = **`0.444%` BOOM**); Verilator 0 warnings, **0/50** Slow-Drip leaks (caught probe `#17`, cycle `#1364`) |
| **P1 — Real PDK Signoff (`Sky130HD` & `Nangate45`)** | Official OpenROAD Liberty `.lib` + ABC `stime` | **Sky130HD (130nm):** `40,286 um²` (`0.040 mm²`), **`213.2 MHz`**, `7.04 mW` (`conron_tcb`: `1,499 um²`, `569 MHz`)<br>**Nangate45 (45nm):** `8,027 um²` (`0.008 mm²`), **`1.095 GHz`**, `4.71 mW` (`conron_tcb`: `281 um²`, **`2.65 GHz`**) |
| **P0 — Cycle-Accurate 4-Wide O3CPU + McPAT 7nm** | [`o3_sim/firm_o3sim.c`](o3_sim/firm_o3sim.c) on 5 real algorithms (2M ops) | **Multi-Tenant Cloud + Slow-Drip:** `FIRM-v4` achieves **`IPC 0.8844`** (**`+9.6%`** vs `TAGE-64K + DRRIP + Pure STT` `0.8070`, **`-15.5%` EDP**), `Ctx0 L3 Hit 88.32%` (beating `LRU` `42.9%`, `DRRIP` `84.9%`, and `UCP` `88.1%`), `-82.5%` MPKI, **`0` leaks** (`61/61` `con-ron` certs).<br>**Honest single-thread note:** matches 64 KB `TAGE-SC-L` on `GAPBS_PR`/`JSON_AST`/`GAPBS_BFS` and trails by `-0.8%` IPC (`+1.7%` EDP) on saturated `LZ77_ZLIB`. |
| **P2 — Live Linux 6.18 `sched_ext` + Bare-Metal Intel CAT L3 Silicon (`c7i.metal-24xl`)** | [`linux_scx/firm_scx_vmlinux.bpf.c`](linux_scx/firm_scx_vmlinux.bpf.c), [`firm_rdt_daemon.c`](linux_scx/firm_rdt_daemon.c) & [`bench_baremetal_cat_scx.c`](linux_scx/bench_baremetal_cat_scx.c) | **LIVE ON BARE-METAL AWS `c7i.metal-24xl` (Intel Xeon Platinum 8488C Sapphire Rapids, 48C/96T, 105 MiB L3 = 15 HW CAT ways, Linux `6.18.62`):** `10/10` clean `sched_ext` cycles (`0` errors, `0` divisions) + real silicon `IA32_L3_MASK_0..3` & `IA32_PQR_ASSOC` MSRs (`hw_readback_exact: true`, `4/4` `con-ron` accepted, `1/1` starvation rejected).<br>• **56 MiB Silicon Co-Location (24-core L3 thrashers + 4 CPU hogs):** latency **`424.6 → 80.7 ns/op` (`5.26×` faster vs EEVDF, `2.15×` vs Static CAT)**, real `perf` L3 Hit **`0.03% → 90.32%`** (`-90.3%` L3 misses, `5.15×` silicon IPC), Intel CMT Victim L3 **`0.04 → 60.32 MiB`**, while thrashers run **`+5.6%` faster** (`95.4 → 100.8 GB/s`, `INV-2` zero starvation)!<br>• **Unmodified `redis6-server` (300k keys / ~55 MiB, 1.44M live reqs under 4× `stress-ng` + 24-core L3 thrashing):**<br>&nbsp;&nbsp;– **`GET`:** **`+189.2%` req/s** (`58.5k → 169.2k`, **`2.89×`**), **`p99` `-98.1%`** (`4.98 → 0.095 ms`, **`52.4×` lower**)<br>&nbsp;&nbsp;– **`SET`:** **`+202.7%` req/s** (`52.4k → 158.5k`, **`3.03×`**), **`p99` `-98.6%`** (`8.06 → 0.114 ms`, **`70.7×` lower**)<br>&nbsp;&nbsp;– **Real Redis `perf` L3 Hit:** **`16.04% → 89.20%`** (`-70.5%` hardware L3 misses); `stress-ng` retains `74.2%` progress.<br>*(Also validated standalone `sched_ext` on virtualized AWS `c6i.large`: GET `+48.3%` / `-68.8%` p99, SET `+24.2%` / `-54.9%` p99, `98.2%` aggressor progress.)* |

![P1 Pipelined RTL, Sky130HD/Nangate45 Fmax & P3 Lean4-CMOS2 Equivalence](docs/figures/fig_v4_p1_p3_silicon_and_formal.png)
![P0 4-Wide O3CPU + 64KB TAGE-SC-L & P2 Live Xeon Tail Latency](docs/figures/fig_v4_p0_p2_o3cpu_and_linux.png)
![Bare-Metal Intel Xeon Platinum 8488C Live Linux 6.18 sched_ext + Hardware Intel CAT L3](docs/figures/fig_v4_baremetal_xeon8488c_cat_scx.png)

---

## Repository Layout

```text
firm-mu/
├── formal/
│   └── firm_constitution.lean          # Lean 4.14.0 proofs (INV-1, INV-2, Spec Lock, √N Slow-Drip)
├── c_engine/
│   ├── v1/                             # Initial C11 Q16.16 engine + live Xeon contention bench
│   └── v2/                             # 198-LOC `con-ron` TCB + SOTA engine (ATD, STT, Gram SPD, Merkle)
├── rtl/
│   ├── src/                            # Synthesizable SystemVerilog IP (Fetch, Retire, TCB, Guard, Top, Formal)
│   └── tb/tb_firm_mu_top.cpp           # Verilator 100k-cycle + 6/6 adversarial + Slow-Drip testbench
├── linux_scx/
│   ├── firm_scx.bpf.c                  # Zero-division Linux eBPF sched_ext scheduler
│   └── firm_rdt_daemon.c               # `con-ron`-gated Intel RDT/CAT (`resctrl`) + `prctl` daemon
├── notebooks/                          # Executed Google Colab notebooks (v1, v2, v3) with full outputs
├── results/scorecards/                 # Raw JSON benchmark & synthesis scorecards
├── docs/figures/                       # Generated benchmark & silicon charts
├── EVALUATION_REPORT.md                # Candid advantages, disadvantages, baseline gaps & SOTA verdict
├── Makefile                            # Reproducible local & CI targets
└── .github/workflows/ci.yml            # Full CI: GCC + Clang BPF + Verilator + Yosys + SAT + Lean 4
```

---

## Quick Start

### 1. Build C11 Engines & Run the `con-ron` Intel CAT Daemon (macOS / Linux)
```bash
make test-c
```

### 2. Verify SystemVerilog RTL, Synthesis & Gate-Level SAT Proofs (Linux / Ubuntu 24.04)
```bash
sudo apt-get install -y verilator yosys g++
make verilator
make yosys
make sat
```

### 3. Compile Zero-Division Linux `sched_ext` eBPF Bytecode
```bash
sudo apt-get install -y clang llvm
make bpf
```

### 4. Re-check Lean 4 Constitutional Proofs (Zero `sorry`)
```bash
make lean
```

---

## Scientific Honesty Charter

FIRM-μ explicitly distinguishes **mathematically proved / synthesized facts** from **modeled simulations** and **non-transferred theory**:

- **What IS formally proved or synthesized today:** Lean 4 kernel theorems (`0 sorry`), Yosys gate-level SAT proofs (`5/5 UNSAT` over $2^{256}$ inputs on the `486.5 GE` synthesized CMOS2 netlist), Verilator cycle-accurate simulation (`0` warnings), and zero-division eBPF ELF bytecode.
- **What does NOT transfer from analytic number theory:** Deep arithmetic geometry (Weil cohomology, automorphic forms, $L$-functions) does **not** run on a CPU. Only engineering-sound structural principles were transferred: trusted-core minimization (`con-ron`), statement hashing (`--compare`), dyadic $\sqrt{N}$ drift scaling (`S² > C·N`), and Gram positive-definiteness (`LDLᵀ` pivot bound).
- **What still needs industry-standard validation:** Full 64 KB Seznec `TAGE-SC-L` comparison on CBP-5 / SPEC CPU2017 binary traces in `gem5`, 2-stage pipelining of `firm_critical_line_guard` (`327` CMOS2 levels unpipelined) + OpenLane PDK post-P&R signoff, and live bare-metal Linux 6.12+ `sched_ext` + `/sys/fs/resctrl` benchmarking. See [`EVALUATION_REPORT.md`](EVALUATION_REPORT.md) for the complete breakdown.

---

## License

Licensed under the [Apache License 2.0](LICENSE) (note: [`linux_scx/firm_scx.bpf.c`](linux_scx/firm_scx.bpf.c) carries the `SEC("license") = "GPL"` declaration required by the Linux kernel eBPF `struct_ops` verifier).
