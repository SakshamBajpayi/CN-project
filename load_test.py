"""
load_test.py — Scalability & Performance Evaluation
====================================================
Simulates M nodes sending metric packets to the server at configurable rates.
Measures throughput, latency, packet loss, and alert generation rate.

Usage:
    python load_test.py --nodes 50 --duration 30 --interval 0.5
    python load_test.py --nodes 200 --duration 60 --scenario stress
"""

import socket
import threading
import time
import argparse
import random
import statistics
import json
from dataclasses import dataclass, field
from datetime import datetime

from config import SERVER_HOST, SERVER_PORT, encode_packet

# ──────────────────────────────────────────────────────────────────────────────
# Metric scenarios
# ──────────────────────────────────────────────────────────────────────────────

def _metrics_normal() -> dict:
    """Healthy node — all metrics below warn thresholds."""
    return {
        "cpu_percent":    random.uniform(5.0,  55.0),
        "memory_percent": random.uniform(20.0, 65.0),
        "disk_percent":   random.uniform(10.0, 70.0),
        "net_sent_mbps":  random.uniform(0.0,  30.0),
        "net_recv_mbps":  random.uniform(0.0,  30.0),
        "load_avg_1m":    random.uniform(0.1,  1.5),
        "uptime_hours":   random.uniform(1.0, 2000.0),
    }

def _metrics_degraded() -> dict:
    """Partially degraded — some warn-level readings."""
    return {
        "cpu_percent":    random.uniform(60.0, 85.0),
        "memory_percent": random.uniform(70.0, 88.0),
        "disk_percent":   random.uniform(50.0, 82.0),
        "net_sent_mbps":  random.uniform(20.0, 70.0),
        "net_recv_mbps":  random.uniform(20.0, 70.0),
        "load_avg_1m":    random.uniform(1.5,  3.0),
        "uptime_hours":   random.uniform(1.0,  500.0),
    }

def _metrics_critical() -> dict:
    """Critical — all metrics above crit thresholds to trigger max alerts."""
    return {
        "cpu_percent":    random.uniform(91.0, 99.9),
        "memory_percent": random.uniform(91.0, 99.0),
        "disk_percent":   random.uniform(96.0, 99.5),
        "net_sent_mbps":  random.uniform(95.0, 110.0),
        "net_recv_mbps":  random.uniform(95.0, 110.0),
        "load_avg_1m":    random.uniform(4.5,  8.0),
        "temperature_c":  random.uniform(91.0, 105.0),
        "uptime_hours":   random.uniform(0.1,  10.0),
    }

def _metrics_flapping() -> dict:
    """Randomly alternates between normal and critical — stresses alert cooldown."""
    if random.random() < 0.5:
        return _metrics_normal()
    return _metrics_critical()

SCENARIOS = {
    "normal":    _metrics_normal,
    "degraded":  _metrics_degraded,
    "stress":    _metrics_critical,
    "flapping":  _metrics_flapping,
}

# ──────────────────────────────────────────────────────────────────────────────
# Per-node worker
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class NodeStats:
    sent:       int = 0
    errors:     int = 0
    latencies:  list = field(default_factory=list)  # RTT approximations (μs)

def node_worker(
    node_id:    str,
    server:     tuple,
    interval:   float,
    duration:   float,
    scenario_fn,
    stats:      NodeStats,
    stop_event: threading.Event,
):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.1)
    seq = 0
    deadline = time.monotonic() + duration

    while not stop_event.is_set() and time.monotonic() < deadline:
        seq += 1
        payload = {
            "node_id": node_id,
            "ts":      time.time(),
            "seq":     seq,
            "metrics": scenario_fn(),
            "meta":    {"simulated": True},
        }
        t0 = time.perf_counter_ns()
        try:
            sock.sendto(encode_packet(payload), server)
            stats.sent += 1
            # UDP is fire-and-forget; we record send latency as proxy
            stats.latencies.append((time.perf_counter_ns() - t0) // 1000)  # → μs
        except OSError as e:
            stats.errors += 1

        # jitter ±10 % to avoid thundering herd
        jitter = interval * random.uniform(-0.1, 0.1)
        stop_event.wait(timeout=max(0.0, interval + jitter))

    sock.close()


# ──────────────────────────────────────────────────────────────────────────────
# Load test orchestrator
# ──────────────────────────────────────────────────────────────────────────────

def run_load_test(
    num_nodes: int,
    duration:  float,
    interval:  float,
    scenario:  str,
    host:      str,
    port:      int,
    ramp_secs: float = 2.0,
) -> dict:

    server       = (host, port)
    scenario_fn  = SCENARIOS.get(scenario, _metrics_normal)
    stop_event   = threading.Event()
    node_stats   = {f"node-{i:04d}": NodeStats() for i in range(num_nodes)}
    threads      = []

    print(f"\n{'─'*60}")
    print(f"  UDP Load Test")
    print(f"  nodes={num_nodes}  duration={duration}s  interval={interval}s")
    print(f"  scenario={scenario}  server={host}:{port}")
    print(f"{'─'*60}")
    print(f"  Ramping up {num_nodes} node(s) over {ramp_secs:.1f}s…\n")

    t_start = time.monotonic()

    for i, (nid, stats) in enumerate(node_stats.items()):
        t = threading.Thread(
            target=node_worker,
            args=(nid, server, interval, duration, scenario_fn, stats, stop_event),
            daemon=True,
        )
        threads.append(t)
        t.start()
        # stagger launches to avoid a burst spike at t=0
        if i < num_nodes - 1:
            time.sleep(ramp_secs / num_nodes)

    # progress ticker
    while True:
        elapsed = time.monotonic() - t_start
        alive   = sum(1 for th in threads if th.is_alive())
        total_sent = sum(s.sent for s in node_stats.values())
        print(
            f"\r  t={elapsed:5.1f}s  active={alive:4d}  "
            f"packets_sent={total_sent:6d}  "
            f"rate={total_sent/max(elapsed,0.1):6.1f} pkt/s",
            end="", flush=True,
        )
        if alive == 0 or elapsed >= duration + ramp_secs + 1:
            break
        time.sleep(0.5)

    stop_event.set()
    for t in threads:
        t.join(timeout=3.0)

    print()  # newline after progress

    # ── aggregate results ────────────────────────────────────────────────────
    t_total   = time.monotonic() - t_start
    all_lats  = []
    total_sent  = 0
    total_err   = 0
    for s in node_stats.values():
        total_sent  += s.sent
        total_err   += s.errors
        all_lats.extend(s.latencies)

    result = {
        "num_nodes":         num_nodes,
        "scenario":          scenario,
        "duration_sec":      round(t_total, 2),
        "total_packets_sent": total_sent,
        "total_errors":      total_err,
        "throughput_pps":    round(total_sent / t_total, 2),
        "send_latency_us": {
            "min":    min(all_lats) if all_lats else 0,
            "max":    max(all_lats) if all_lats else 0,
            "mean":   round(statistics.mean(all_lats), 1)   if all_lats else 0,
            "p50":    round(statistics.median(all_lats), 1) if all_lats else 0,
            "p95":    round(sorted(all_lats)[int(len(all_lats)*0.95)] if all_lats else 0, 1),
            "p99":    round(sorted(all_lats)[int(len(all_lats)*0.99)] if all_lats else 0, 1),
        },
    }
    return result


def print_report(result: dict):
    print(f"\n{'═'*60}")
    print(f"  Load Test Report  —  {datetime.now():%Y-%m-%d %H:%M:%S}")
    print(f"{'═'*60}")
    print(f"  Nodes              : {result['num_nodes']}")
    print(f"  Scenario           : {result['scenario']}")
    print(f"  Duration           : {result['duration_sec']} s")
    print(f"  Packets sent       : {result['total_packets_sent']}")
    print(f"  Send errors        : {result['total_errors']}")
    print(f"  Throughput         : {result['throughput_pps']} pkt/s")
    lat = result["send_latency_us"]
    print(f"  Send latency (µs)  :")
    print(f"    min={lat['min']}  mean={lat['mean']}  p50={lat['p50']}  p95={lat['p95']}  p99={lat['p99']}  max={lat['max']}")
    print(f"{'═'*60}\n")


def main():
    ap = argparse.ArgumentParser(description="UDP Health Monitor — Load Tester")
    ap.add_argument("--nodes",    type=int,   default=10)
    ap.add_argument("--duration", type=float, default=20.0,  help="Test duration (sec)")
    ap.add_argument("--interval", type=float, default=1.0,   help="Send interval per node (sec)")
    ap.add_argument("--scenario", default="normal",
                    choices=list(SCENARIOS), help="Metric scenario")
    ap.add_argument("--host",     default=SERVER_HOST)
    ap.add_argument("--port",     type=int,   default=SERVER_PORT)
    ap.add_argument("--ramp",     type=float, default=2.0,   help="Ramp-up period (sec)")
    ap.add_argument("--sweep",    action="store_true",
                    help="Run a sweep: 10→50→100→200→500 nodes, print CSV summary")
    args = ap.parse_args()

    if args.sweep:
        print("node_count,throughput_pps,p95_lat_us,errors")
        for n in [10, 50, 100, 200, 500]:
            r = run_load_test(n, 15.0, args.interval, args.scenario,
                              args.host, args.port, ramp_secs=2.0)
            print(f"{n},{r['throughput_pps']},{r['send_latency_us']['p95']},{r['total_errors']}")
        return

    result = run_load_test(
        args.nodes, args.duration, args.interval,
        args.scenario, args.host, args.port, ramp_secs=args.ramp,
    )
    print_report(result)


if __name__ == "__main__":
    main()
