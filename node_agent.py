"""
node_agent.py — Remote Node Metric Collector
============================================
Collects real system metrics via psutil and ships them to the central server
over UDP on a fixed interval.

Usage:
    python node_agent.py [--id web-01] [--host 127.0.0.1] [--port 9999]
                         [--interval 3] [--cpu-spike] [--mem-spike]
"""

import socket
import time
import platform
import argparse
import logging
import random
import os
import sys
import threading

try:
    import psutil
except ImportError:
    sys.exit("psutil is required:  pip install psutil")

from config import (
    SERVER_HOST, SERVER_PORT,
    COLLECTION_INTERVAL_SEC,
    NETWORK_PROBE_INTERVAL_SEC,
    PROBE_TARGET, PROBE_DNS_SERVER, PROBE_DNS_QUERY, PROBE_TCP_PORT,
    encode_packet,
)
from network_probe import ProbeConfig, run_all_probes

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("node")

# ──────────────────────────────────────────────────────────────────────────────
# Metric collector
# ──────────────────────────────────────────────────────────────────────────────

class MetricCollector:
    """Wraps psutil calls and smooths network throughput across samples."""

    def __init__(self):
        self._prev_net  = psutil.net_io_counters()
        self._prev_ts   = time.monotonic()
        self._boot_time = psutil.boot_time()

    def collect(self) -> dict:
        metrics = {}

        # CPU
        metrics["cpu_percent"] = psutil.cpu_percent(interval=None)

        # Memory
        mem = psutil.virtual_memory()
        metrics["memory_percent"] = mem.percent
        metrics["memory_used_mb"]  = mem.used / 1024**2
        metrics["memory_total_mb"] = mem.total / 1024**2

        # Disk (root mount)
        try:
            disk = psutil.disk_usage("/")
            metrics["disk_percent"]  = disk.percent
            metrics["disk_used_gb"]  = disk.used  / 1024**3
            metrics["disk_total_gb"] = disk.total / 1024**3
        except Exception:
            pass

        # Network throughput (MB/s since last sample)
        now = time.monotonic()
        elapsed = now - self._prev_ts or 1e-6
        cur_net  = psutil.net_io_counters()
        metrics["net_sent_mbps"] = (
            (cur_net.bytes_sent - self._prev_net.bytes_sent) / elapsed / 1024**2
        )
        metrics["net_recv_mbps"] = (
            (cur_net.bytes_recv - self._prev_net.bytes_recv) / elapsed / 1024**2
        )
        self._prev_net = cur_net
        self._prev_ts  = now

        # Load average (Unix only)
        try:
            la = os.getloadavg()
            metrics["load_avg_1m"]  = la[0]
            metrics["load_avg_5m"]  = la[1]
            metrics["load_avg_15m"] = la[2]
        except (AttributeError, OSError):
            metrics["load_avg_1m"] = metrics["cpu_percent"] / 100.0 * psutil.cpu_count()

        # Uptime
        metrics["uptime_hours"] = (time.time() - self._boot_time) / 3600.0

        # Temperature (if available)
        try:
            temps = psutil.sensors_temperatures()
            for sensor_list in temps.values():
                if sensor_list:
                    metrics["temperature_c"] = sensor_list[0].current
                    break
        except (AttributeError, Exception):
            pass

        return metrics


# ──────────────────────────────────────────────────────────────────────────────
# Spike simulators (for demo / testing purposes)
# ──────────────────────────────────────────────────────────────────────────────

def _cpu_spike_worker(stop_event: threading.Event):
    """Burns CPU on a background thread to simulate load."""
    log.warning("CPU spike simulation started — will auto-stop in 15 s")
    deadline = time.monotonic() + 15
    while not stop_event.is_set() and time.monotonic() < deadline:
        _ = sum(i * i for i in range(50_000))
    log.info("CPU spike simulation ended")

def _mem_spike_worker(stop_event: threading.Event):
    """Allocates memory to simulate memory pressure."""
    log.warning("Memory spike simulation started — allocating 256 MB")
    try:
        blob = bytearray(256 * 1024 * 1024)
        for _ in range(10):
            if stop_event.is_set():
                break
            time.sleep(1)
    finally:
        del blob
        log.info("Memory spike simulation ended")


# ──────────────────────────────────────────────────────────────────────────────
# Node agent
# ──────────────────────────────────────────────────────────────────────────────

class NodeAgent:
    def __init__(self, node_id: str, server_host: str, server_port: int, interval: float):
        self.node_id     = node_id
        self.server_addr = (server_host, server_port)
        self.interval    = interval
        self.collector   = MetricCollector()
        self.sock        = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.seq         = 0
        self._stop       = threading.Event()
        self._meta       = {
            "hostname":  platform.node(),
            "os":        platform.system(),
            "arch":      platform.machine(),
            "cpu_count": psutil.cpu_count(),
        }
        # network probe state
        self._probe_cfg     = ProbeConfig(
            target      = PROBE_TARGET,
            dns_server  = PROBE_DNS_SERVER,
            dns_query   = PROBE_DNS_QUERY,
            tcp_port    = PROBE_TCP_PORT,
            server_addr = (server_host, server_port),
        )
        self._net_metrics   = {}   # latest probe results, merged into each payload
        self._probe_lock    = threading.Lock()

    def _build_payload(self, metrics: dict) -> dict:
        self.seq += 1
        with self._probe_lock:
            net = dict(self._net_metrics)
        return {
            "node_id":      self.node_id,
            "ts":           time.time(),
            "seq":          self.seq,
            "metrics":      metrics,
            "net_metrics":  net,
            "meta":         self._meta,
        }

    def _probe_loop(self):
        """Runs network probes on a slower cadence and caches results."""
        while not self._stop.is_set():
            try:
                results = run_all_probes(self._probe_cfg)
                with self._probe_lock:
                    self._net_metrics = results
                log.info(
                    f"[probe] ping={results.get('ping_latency_ms')}ms  "
                    f"loss={results.get('ping_loss_pct')}%  "
                    f"dns={results.get('dns_latency_ms')}ms  "
                    f"hops={results.get('tracert_hops')}  "
                    f"tcp={results.get('tcp_handshake_ms')}ms  "
                    f"arp_up={results.get('arp_hosts_up')}  "
                    f"bw={results.get('bw_send_mbps')}MB/s"
                )
            except Exception as exc:
                log.error(f"Probe error: {exc}")
            self._stop.wait(timeout=NETWORK_PROBE_INTERVAL_SEC)

    def _send(self, payload: dict):
        packet = encode_packet(payload)
        self.sock.sendto(packet, self.server_addr)

    def run(self):
        log.info(f"Node '{self.node_id}' started → {self.server_addr}  interval={self.interval}s")
        # start network probe background thread
        probe_thread = threading.Thread(target=self._probe_loop, daemon=True)
        probe_thread.start()

        while not self._stop.is_set():
            start = time.monotonic()
            try:
                metrics = self.collector.collect()
                payload = self._build_payload(metrics)
                self._send(payload)

                # pretty-print one line for local visibility
                cpu  = metrics.get("cpu_percent", 0)
                mem  = metrics.get("memory_percent", 0)
                disk = metrics.get("disk_percent", 0)
                log.info(f"[seq={self.seq:04d}] cpu={cpu:5.1f}%  mem={mem:5.1f}%  disk={disk:5.1f}%")
            except Exception as exc:
                log.error(f"Collection/send error: {exc}")

            elapsed = time.monotonic() - start
            sleep_t = max(0.0, self.interval - elapsed)
            self._stop.wait(timeout=sleep_t)

        self.sock.close()
        log.info(f"Node '{self.node_id}' stopped")

    def stop(self):
        self._stop.set()


# ──────────────────────────────────────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="UDP Health Monitor — Node Agent")
    ap.add_argument("--id",       default=platform.node(), help="Node identifier")
    ap.add_argument("--host",     default=SERVER_HOST)
    ap.add_argument("--port",     type=int, default=SERVER_PORT)
    ap.add_argument("--interval", type=float, default=COLLECTION_INTERVAL_SEC)
    ap.add_argument("--cpu-spike",  action="store_true", help="Trigger CPU spike demo")
    ap.add_argument("--mem-spike",  action="store_true", help="Trigger memory spike demo")
    args = ap.parse_args()

    agent    = NodeAgent(args.id, args.host, args.port, args.interval)
    stop_evt = threading.Event()

    if args.cpu_spike:
        t = threading.Thread(target=_cpu_spike_worker, args=(stop_evt,), daemon=True)
        t.start()

    if args.mem_spike:
        t = threading.Thread(target=_mem_spike_worker, args=(stop_evt,), daemon=True)
        t.start()

    try:
        agent.run()
    except KeyboardInterrupt:
        pass
    finally:
        stop_evt.set()
        agent.stop()


if __name__ == "__main__":
    main()
