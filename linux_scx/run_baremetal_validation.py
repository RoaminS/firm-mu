#!/usr/bin/env python3
"""
run_baremetal_validation.py — Full Physical Bare-Metal Validation Suite on AWS c7i.metal-24xl
  (Intel Xeon Platinum 8488C Sapphire Rapids, 48C/96T, 105 MiB L3 = 15 hardware Intel CAT ways,
   Linux 6.18.62 with live `sched_ext` + direct bare-metal Intel CAT/CMT MSRs + hardware PMCs)

Runs 3 interleaved A/B/C/D rounds across:
  1. `firm_rdt_daemon --live-msr` (proves 198-LOC `con-ron` TCB rejects INV-2 starvation BEFORE
     writing real `IA32_L3_MASK_0..3` silicon registers, with hardware read-back verification)
  2. Real Silicon Co-Location Suite (`bench_baremetal_cat_scx`, 56 MiB working set + 24-core L3
     streaming thrashers + 4 co-scheduled CPU hogs on victim cores 0..1) comparing 4 modes:
       (A) EEVDF + Shared 105 MiB L3 (Linux default)
       (B) EEVDF + Static Equal Intel CAT (7 ways = 49 MiB vs 8 ways = 56 MiB)
       (C) FIRM-u `sched_ext` ONLY + Shared L3 (`firm_mu_scx_v4` live)
       (D) FIRM-u FULL (`firm_mu_scx_v4` + `con-ron` Dynamic Intel CAT 11w/2w)
  3. Real Unmodified `redis6-server` (~55 MiB hot dataset, 300k keys x 128B) under simultaneous
     CPU contention + 24-core L3 cache thrashing: EEVDF+Shared vs FIRM-u FULL (`sched_ext`+CAT)
     measuring Redis throughput, avg/p50/p95/p99 latency, and real hardware `perf` LLC misses!
"""

import json, os, re, signal, statistics, subprocess, time
from pathlib import Path

ROUNDS = 3


def start_firm_scx(duration_s=120):
    proc = subprocess.Popen(
        ["sudo", "./firm_scx_loader", "--obj", "firm_scx_live.bpf.o", "--duration", str(duration_s)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    for _ in range(60):
        if Path("/sys/kernel/sched_ext/state").read_text().strip() == "enabled":
            break
        time.sleep(0.05)
    assert Path("/sys/kernel/sched_ext/state").read_text().strip() == "enabled", "sched_ext attach failed!"
    return proc


def stop_firm_scx(proc):
    subprocess.run(["sudo", "kill", "-TERM", str(proc.pid)], check=False)
    out, err = proc.communicate(timeout=15)
    time.sleep(0.2)
    assert Path("/sys/kernel/sched_ext/state").read_text().strip() == "disabled", "sched_ext detach failed!"
    for ln in out.splitlines():
        if ln.strip().startswith("{"):
            return json.loads(ln.strip())
    return None


def run_silicon_mode(cat_mode, use_scx):
    scx_proc = start_firm_scx(90) if use_scx else None
    try:
        cmd = [
            "sudo", "./bench_baremetal_cat_scx",
            "--cat-mode", cat_mode,
            "--ws-mib", "56",
            "--thrashers", "24",
            "--cpu-hogs", "4",
            "--bursts", "2500",
            "--steps", "2000",
            "--sleep-us", "150",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=90)
        data = json.loads(res.stdout.strip().splitlines()[-1])
    finally:
        scx_telem = stop_firm_scx(scx_proc) if scx_proc else None
    data["scheduler"] = "firm_mu_scx_v4" if use_scx else "linux_eevdf"
    if scx_telem:
        data["scx_telemetry"] = scx_telem
    return data


def avg_dict(rows, keys):
    out = {}
    for k in keys:
        vals = [r[k] for r in rows if k in r and isinstance(r[k], (int, float))]
        if vals:
            out[k] = round(statistics.mean(vals), 3)
    return out


def parse_redis_bench_block(text, op_label):
    # Matches official redis6-benchmark output block for GET or SET
    m = re.search(rf"====== {op_label} ======.*?(?======= |\Z)", text, re.S)
    if not m:
        return None
    blk = m.group(0)
    rps_m = re.search(r"throughput summary:\s*([0-9.]+)\s*requests per second", blk)
    lat_m = re.search(
        r"avg\s+min\s+p50\s+p95\s+p99\s+max\s*\n\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)",
        blk,
    )
    if not (rps_m and lat_m):
        return None
    return {
        "rps": float(rps_m.group(1)),
        "avg_ms": float(lat_m.group(1)),
        "min_ms": float(lat_m.group(2)),
        "p50_ms": float(lat_m.group(3)),
        "p95_ms": float(lat_m.group(4)),
        "p99_ms": float(lat_m.group(5)),
        "max_ms": float(lat_m.group(6)),
    }


def write_msr(cpu, reg, val):
    fd = os.open(f"/dev/cpu/{cpu}/msr", os.O_WRONLY)
    os.pwrite(fd, int(val).to_bytes(8, "little"), reg)
    os.close(fd)


def run_redis_metal_trial(use_firm_full, nprocs):
    # Configure Intel CAT MSRs via Python helper (after con-ron daemon verified masks!)
    # Victim (redis6-server + benchmark client) pinned to CPUs 0..1;
    # 24 L3 thrashers on CPUs 4..27; 4 CPU hogs (`stress-ng`) on CPUs 0..1!
    full_mask = 0x7FFF
    if use_firm_full:
        # con-ron certified 15-way projection: CLOS0 = 11 ways (0x07ff = 77 MiB), CLOS3 = 2 ways (0x6000 = 14 MiB)
        write_msr(0, 0xC90, 0x07FF)
        write_msr(0, 0xC93, 0x6000)
        for c in (0, 1):
            write_msr(c, 0xC8F, (0 << 32) | 1)
        for c in range(4, 28):
            write_msr(c, 0xC8F, (3 << 32) | 2)
    else:
        for i in range(4):
            write_msr(0, 0xC90 + i, full_mask)
        for c in range(min(nprocs, 32)):
            write_msr(c, 0xC8F, 0)

    scx_proc = start_firm_scx(90) if use_firm_full else None
    # Start 24 L3 streaming thrashers on CPUs 4..27 + 4 CPU hogs on CPUs 0..1
    thrash = subprocess.Popen(
        ["taskset", "-c", "4-27", "stress-ng", "--stream", "24", "--stream-l3-size", "128M", "--timeout", "40s"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    hogs = subprocess.Popen(
        ["taskset", "-c", "0-1", "stress-ng", "--cpu", "4", "--cpu-method", "matrixprod", "--timeout", "40s", "--metrics-brief"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    time.sleep(0.8)

    try:
        # Measure real hardware LLC misses on redis6-server PID during the live benchmark!
        rpid = subprocess.check_output(["pgrep", "-n", "redis6-server"], text=True).strip()
        perf_p = subprocess.Popen(
            ["sudo", "perf", "stat", "-p", rpid, "-e", "cycles,instructions,LLC-loads,LLC-load-misses", "-x", ","],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        bench_out = subprocess.check_output(
            ["taskset", "-c", "0-1", "redis6-benchmark", "-p", "6379", "-c", "16",
             "-n", "120000", "-r", "300000", "-d", "160", "-t", "get,set"],
            text=True, stderr=subprocess.STDOUT, timeout=60
        )
        perf_p.send_signal(signal.SIGINT)
        _, perf_err = perf_p.communicate(timeout=10)
    finally:
        thrash.terminate()
        hogs.send_signal(signal.SIGTERM)
        h_out, h_err = hogs.communicate(timeout=10)
        thrash.wait(timeout=10)
        scx_telem = stop_firm_scx(scx_proc) if scx_proc else None
        for i in range(4):
            write_msr(0, 0xC90 + i, full_mask)
        for c in range(min(nprocs, 32)):
            write_msr(c, 0xC8F, 0)

    pmc = {}
    for ln in perf_err.splitlines():
        parts = ln.split(",")
        if len(parts) >= 3 and parts[0].isdigit():
            pmc[parts[2].strip()] = int(parts[0])
    bogo = 0.0
    m = re.search(r"cpu\s+\d+\s+[0-9.]+\s+[0-9.]+\s+[0-9.]+\s+([0-9.]+)", h_out + "\n" + h_err)
    if m:
        bogo = float(m.group(1))

    llc_loads = pmc.get("LLC-loads", 0)
    llc_misses = pmc.get("LLC-load-misses", 0)
    return {
        "mode": "firm_full_scx_cat" if use_firm_full else "eevdf_shared_l3",
        "GET": parse_redis_bench_block(bench_out, "GET"),
        "SET": parse_redis_bench_block(bench_out, "SET"),
        "redis_pmc_cycles": pmc.get("cycles", 0),
        "redis_pmc_instructions": pmc.get("instructions", 0),
        "redis_pmc_llc_loads": llc_loads,
        "redis_pmc_llc_misses": llc_misses,
        "redis_pmc_llc_hit_pct": round(100.0 * (1.0 - llc_misses / max(llc_loads, 1)), 2),
        "cpu_hog_bogo_ops_s": round(bogo, 1),
        "scx_telemetry": scx_telem,
    }


def main():
    nprocs = os.cpu_count() or 96
    kernel = subprocess.check_output(["uname", "-sr"], text=True).strip()
    cpu_model = next(
        (l.split(":", 1)[1].strip() for l in subprocess.check_output(["lscpu"], text=True).splitlines() if "Model name:" in l),
        "unknown"
    )

    # 1. Run `firm_rdt_daemon --live-msr` (con-ron TCB + real MSR hardware readback verification)
    daemon_out = subprocess.check_output(["sudo", "./firm_rdt_daemon", "--live-msr"], text=True)
    daemon_json = json.loads(daemon_out.strip().splitlines()[-1])

    # 2. Run 3 interleaved rounds of the 4-way Bare-Metal Silicon Co-Location Matrix
    modes = [
        ("eevdf_shared_l3", "shared", False),
        ("eevdf_static_cat", "static_cat", False),
        ("firm_scx_only", "shared", True),
        ("firm_full_scx_cat", "firm_cat", True),
    ]
    silicon_trials = {name: [] for name, _, _ in modes}
    for r in range(ROUNDS):
        for name, cat_mode, use_scx in modes:
            res = run_silicon_mode(cat_mode, use_scx)
            res["round"] = r + 1
            silicon_trials[name].append(res)
            time.sleep(0.3)

    metric_keys = [
        "mean_ns_per_lookup", "mean_burst_us", "p50_us", "p95_us", "p99_us", "p999_us", "max_us",
        "pmc_ipc", "pmc_llc_hit_pct", "pmc_llc_misses", "cmt_victim_l3_mib", "cmt_aggressor_l3_mib",
        "aggressor_stream_gbs", "cpu_hog_iters"
    ]
    silicon_summary = {name: avg_dict(rows, metric_keys) for name, rows in silicon_trials.items()}

    # 3. Real Unmodified `redis6-server` (~55 MiB hot dataset) under CPU + L3 thrashing
    subprocess.run(["pkill", "-9", "redis6-server"], stderr=subprocess.DEVNULL)
    redis_srv = subprocess.Popen(
        ["taskset", "-c", "0-1", "redis6-server", "--port", "6379", "--save", "", "--appendonly", "no", "--loglevel", "warning"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(0.6)
    try:
        # Seed 300,000 keys x 160B (~55-65 MiB live Redis RAM / L3-resident working set!)
        subprocess.run(
            ["redis6-benchmark", "-p", "6379", "-c", "32", "-n", "300000", "-r", "300000", "-d", "160", "-t", "set", "-q"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=60
        )
        redis_eevdf, redis_firm = [], []
        for r in range(ROUNDS):
            redis_eevdf.append(run_redis_metal_trial(False, nprocs))
            time.sleep(0.4)
            redis_firm.append(run_redis_metal_trial(True, nprocs))
            time.sleep(0.4)
    finally:
        redis_srv.terminate()
        redis_srv.wait(timeout=5)

    def avg_redis(trials):
        out = {}
        for op in ("GET", "SET"):
            out[op] = avg_dict([t[op] for t in trials if t[op]], ["rps", "avg_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms"])
        out["redis_pmc_llc_hit_pct"] = round(statistics.mean(t["redis_pmc_llc_hit_pct"] for t in trials), 2)
        out["redis_pmc_llc_misses"] = int(statistics.mean(t["redis_pmc_llc_misses"] for t in trials))
        out["cpu_hog_bogo_ops_s"] = round(statistics.mean(t["cpu_hog_bogo_ops_s"] for t in trials), 1)
        return out

    report = {
        "hardware": {
            "instance_type": "aws_c7i_metal_24xl",
            "cpu_model": cpu_model,
            "vcpus": nprocs,
            "l3_cache_mib": 105,
            "hw_cat_ways": daemon_json["hw_cat_ways"],
            "kernel": kernel,
        },
        "rdt_daemon_live_msr": daemon_json,
        "silicon_colocation_56mib": {
            "rounds": ROUNDS,
            "summary": silicon_summary,
            "trials": silicon_trials,
        },
        "redis_metal_55mib_colocation": {
            "rounds": ROUNDS,
            "eevdf_shared_l3_avg": avg_redis(redis_eevdf),
            "firm_full_scx_cat_avg": avg_redis(redis_firm),
            "eevdf_trials": redis_eevdf,
            "firm_trials": redis_firm,
        },
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
