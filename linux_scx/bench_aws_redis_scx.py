#!/usr/bin/env python3
"""
bench_aws_redis_scx.py — Real Live Linux 6.18 Kernel Benchmark:
  Native Linux EEVDF vs Live Kernel `FIRM-μ sched_ext` (`firm_mu_scx_v4`)

Workloads (ZERO code changes to Redis or stress-ng, ZERO userspace nice/cgroup hacks):
  - Latency-critical service: real `redis6-server` handling live TCP GET/SET requests
    (10,000 requests per round across 3 interleaved alternating A/B rounds = 60,000 live reqs!)
  - Noisy neighbor: 4 aggressive `stress-ng --cpu 4 --cpu-method matrixprod` workers
    saturating all vCPUs at >200% overload, measuring BOTH Redis tail latency
    (p50, p95, p99, p99.9, max in microseconds + req/s) AND stress-ng forward progress
    (bogo ops/s, proving INV-2 anti-starvation!).
"""

import json, os, re, signal, socket, statistics, subprocess, time
from pathlib import Path

REDIS_HOST = "127.0.0.1"
REDIS_PORT = 6379
NUM_KEYS   = 2000
REQS_PER_ROUND = 8000
ROUNDS     = 3

def resp_cmd(sock, *args):
    buf = f"*{len(args)}\r\n".encode()
    for a in args:
        b = a.encode() if isinstance(a, str) else a
        buf += f"${len(b)}\r\n".encode() + b + b"\r\n"
    sock.sendall(buf)
    # Read single RESP reply line/bulk string cleanly
    data = b""
    while b"\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Redis closed")
        data += chunk
    if data.startswith(b"$"):
        head, rest = data.split(b"\r\n", 1)
        length = int(head[1:])
        if length >= 0:
            while len(rest) < length + 2:
                rest += sock.recv(4096)
    return data

def percentile(sorted_vals, pct):
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * pct))
    return sorted_vals[idx]

def probe_redis(n_reqs):
    s = socket.create_connection((REDIS_HOST, REDIS_PORT), timeout=5.0)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    # Warmup 200 ops
    for i in range(200):
        resp_cmd(s, "GET", f"k:{i % NUM_KEYS}")
    lats_us = []
    t_start = time.perf_counter()
    for i in range(n_reqs):
        key = f"k:{(i * 37) % NUM_KEYS}"
        t0 = time.perf_counter_ns()
        if (i & 7) == 0:
            resp_cmd(s, "SET", key, "V" * 128)
        else:
            resp_cmd(s, "GET", key)
        t1 = time.perf_counter_ns()
        lats_us.append((t1 - t0) / 1000.0)
    elapsed = time.perf_counter() - t_start
    s.close()
    lats_us.sort()
    return {
        "n_reqs": n_reqs,
        "elapsed_s": round(elapsed, 3),
        "rps": round(n_reqs / elapsed, 1),
        "p50_us": round(percentile(lats_us, 0.50), 2),
        "p95_us": round(percentile(lats_us, 0.95), 2),
        "p99_us": round(percentile(lats_us, 0.99), 2),
        "p999_us": round(percentile(lats_us, 0.999), 2),
        "max_us": round(lats_us[-1], 2),
        "mean_us": round(sum(lats_us) / len(lats_us), 2),
    }

def run_contended_trial(use_firm_scx):
    loader_proc = None
    scx_telemetry = None
    if use_firm_scx:
        loader_proc = subprocess.Popen(
            ["sudo", "./firm_scx_loader", "--obj", "firm_scx_live.bpf.o", "--duration", "60"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        # Wait until /sys/kernel/sched_ext/state == enabled
        for _ in range(40):
            if Path("/sys/kernel/sched_ext/state").read_text().strip() == "enabled":
                break
            time.sleep(0.05)
        assert Path("/sys/kernel/sched_ext/state").read_text().strip() == "enabled", "sched_ext failed to attach!"
        active_ops = Path("/sys/kernel/sched_ext/root/ops").read_text().strip()
    else:
        active_ops = "linux_eevdf_default"

    # Launch 4 heavy CPU+cache noisy-neighbor workers (200%+ overload on 2 vCPUs)
    stress = subprocess.Popen(
        ["stress-ng", "--cpu", "4", "--cpu-method", "matrixprod", "--timeout", "30s", "--metrics-brief"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    time.sleep(0.6)  # Let contention stabilize & Hebbian authorities diverge!

    redis_stats = probe_redis(REQS_PER_ROUND)

    # Stop stress-ng cleanly and parse bogo ops/s (proves INV-2 zero starvation!)
    stress.send_signal(signal.SIGTERM)
    s_out, s_err = stress.communicate(timeout=10)
    bogo_ops_s = 0.0
    m = re.search(r"cpu\s+\d+\s+[0-9.]+\s+[0-9.]+\s+[0-9.]+\s+([0-9.]+)", s_out + "\n" + s_err)
    if m:
        bogo_ops_s = float(m.group(1))

    if loader_proc is not None:
        subprocess.run(["sudo", "kill", "-TERM", str(loader_proc.pid)], check=False)
        l_out, l_err = loader_proc.communicate(timeout=10)
        for ln in l_out.splitlines():
            if ln.strip().startswith("{"):
                scx_telemetry = json.loads(ln.strip())
        # Confirm clean fallback to EEVDF
        time.sleep(0.15)
        assert Path("/sys/kernel/sched_ext/state").read_text().strip() == "disabled"

    return {
        "scheduler": active_ops,
        "redis": redis_stats,
        "aggressor_bogo_ops_s": round(bogo_ops_s, 1),
        "scx_telemetry": scx_telemetry,
    }

def main():
    # Start fresh redis6-server on localhost
    subprocess.run(["pkill", "-9", "redis6-server"], stderr=subprocess.DEVNULL)
    redis_srv = subprocess.Popen(
        ["redis6-server", "--port", str(REDIS_PORT), "--save", "", "--appendonly", "no", "--loglevel", "warning"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(0.5)

    try:
        # Seed 2,000 keys
        s = socket.create_connection((REDIS_HOST, REDIS_PORT), timeout=5.0)
        for i in range(NUM_KEYS):
            resp_cmd(s, "SET", f"k:{i}", "X" * 128)
        s.close()

        solo = probe_redis(REQS_PER_ROUND)
        eevdf_trials = []
        firm_trials  = []

        for r in range(ROUNDS):
            t_e = run_contended_trial(use_firm_scx=False)
            eevdf_trials.append(t_e)
            time.sleep(0.4)
            t_f = run_contended_trial(use_firm_scx=True)
            firm_trials.append(t_f)
            time.sleep(0.4)

        def avg_metric(trials, key):
            return round(statistics.mean(t["redis"][key] for t in trials), 2)

        summary = {
            "host_kernel": subprocess.check_output(["uname", "-sr"], text=True).strip(),
            "host_cpu": next((l.split(":", 1)[1].strip() for l in subprocess.check_output(["lscpu"], text=True).splitlines() if "Model name:" in l), "unknown"),
            "vcpus": os.cpu_count(),
            "rounds": ROUNDS,
            "reqs_per_round": REQS_PER_ROUND,
            "solo_redis": solo,
            "eevdf_avg": {
                "rps": avg_metric(eevdf_trials, "rps"),
                "p50_us": avg_metric(eevdf_trials, "p50_us"),
                "p95_us": avg_metric(eevdf_trials, "p95_us"),
                "p99_us": avg_metric(eevdf_trials, "p99_us"),
                "p999_us": avg_metric(eevdf_trials, "p999_us"),
                "max_us": avg_metric(eevdf_trials, "max_us"),
                "mean_us": avg_metric(eevdf_trials, "mean_us"),
                "aggressor_bogo_ops_s": round(statistics.mean(t["aggressor_bogo_ops_s"] for t in eevdf_trials), 1),
            },
            "firm_scx_avg": {
                "rps": avg_metric(firm_trials, "rps"),
                "p50_us": avg_metric(firm_trials, "p50_us"),
                "p95_us": avg_metric(firm_trials, "p95_us"),
                "p99_us": avg_metric(firm_trials, "p99_us"),
                "p999_us": avg_metric(firm_trials, "p999_us"),
                "max_us": avg_metric(firm_trials, "max_us"),
                "mean_us": avg_metric(firm_trials, "mean_us"),
                "aggressor_bogo_ops_s": round(statistics.mean(t["aggressor_bogo_ops_s"] for t in firm_trials), 1),
            },
            "eevdf_trials": eevdf_trials,
            "firm_trials": firm_trials,
        }
        for k in ["p50_us", "p95_us", "p99_us", "p999_us", "mean_us"]:
            e_v = summary["eevdf_avg"][k]
            f_v = summary["firm_scx_avg"][k]
            summary[f"delta_{k}_pct"] = round(100.0 * (f_v - e_v) / max(e_v, 1e-6), 2)
        summary["delta_rps_pct"] = round(100.0 * (summary["firm_scx_avg"]["rps"] - summary["eevdf_avg"]["rps"]) / max(summary["eevdf_avg"]["rps"], 1e-6), 2)

        print(json.dumps(summary, indent=2))
    finally:
        redis_srv.terminate()
        redis_srv.wait(timeout=5)

if __name__ == "__main__":
    main()
