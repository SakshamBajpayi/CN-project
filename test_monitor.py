"""
test_monitor.py — Integration & Unit Tests
==========================================
Validates the full pipeline end-to-end without requiring external processes.
Covers: packet encoding/decoding, threshold classification, node ingestion,
alert deduplication, and a live in-process server+client round-trip.

Run:
    python test_monitor.py [-v]
"""

import socket
import threading
import time
import unittest
import random

from config import (
    encode_packet, decode_packet, classify,
    SEVERITY_NORMAL, SEVERITY_WARN, SEVERITY_CRIT,
    THRESHOLDS, SERVER_PORT,
)
from server import NodeStore, AlertDispatcher


# ──────────────────────────────────────────────────────────────────────────────
# 1. Protocol unit tests
# ──────────────────────────────────────────────────────────────────────────────

class TestProtocol(unittest.TestCase):

    def _sample_payload(self, node="test-node"):
        return {
            "node_id": node,
            "ts": time.time(),
            "seq": 1,
            "metrics": {
                "cpu_percent":    42.5,
                "memory_percent": 60.0,
                "disk_percent":   55.0,
            },
            "meta": {"hostname": "localhost"},
        }

    def test_encode_decode_roundtrip(self):
        p = self._sample_payload()
        raw = encode_packet(p)
        out = decode_packet(raw)
        self.assertIsNotNone(out)
        self.assertEqual(out["node_id"], p["node_id"])
        self.assertAlmostEqual(out["metrics"]["cpu_percent"], 42.5)

    def test_corrupt_magic(self):
        raw = encode_packet(self._sample_payload())
        corrupted = b"XXXX" + raw[4:]
        self.assertIsNone(decode_packet(corrupted))

    def test_truncated_packet(self):
        raw = encode_packet(self._sample_payload())
        self.assertIsNone(decode_packet(raw[:5]))

    def test_tampered_body(self):
        raw = bytearray(encode_packet(self._sample_payload()))
        raw[-5] ^= 0xFF   # flip a byte in the body
        self.assertIsNone(decode_packet(bytes(raw)))

    def test_empty_metrics(self):
        p = self._sample_payload()
        p["metrics"] = {}
        raw = encode_packet(p)
        out = decode_packet(raw)
        self.assertEqual(out["metrics"], {})

    def test_packet_size(self):
        """Ensure a typical packet fits comfortably in 4096 bytes."""
        p = self._sample_payload()
        p["metrics"] = {k: random.uniform(0, 100) for k in THRESHOLDS}
        self.assertLess(len(encode_packet(p)), 4096)


# ──────────────────────────────────────────────────────────────────────────────
# 2. Threshold classification tests
# ──────────────────────────────────────────────────────────────────────────────

class TestClassify(unittest.TestCase):

    def test_normal(self):
        self.assertEqual(classify("cpu_percent", 10.0), SEVERITY_NORMAL)

    def test_warn(self):
        self.assertEqual(classify("cpu_percent", 80.0), SEVERITY_WARN)

    def test_critical(self):
        self.assertEqual(classify("cpu_percent", 95.0), SEVERITY_CRIT)

    def test_boundary_warn(self):
        warn = THRESHOLDS["memory_percent"]["warn"]
        self.assertEqual(classify("memory_percent", warn), SEVERITY_WARN)

    def test_boundary_crit(self):
        crit = THRESHOLDS["disk_percent"]["crit"]
        self.assertEqual(classify("disk_percent", crit), SEVERITY_CRIT)

    def test_unknown_metric(self):
        self.assertEqual(classify("nonexistent_metric", 9999), SEVERITY_NORMAL)

    def test_all_thresholds_defined(self):
        for metric, thr in THRESHOLDS.items():
            self.assertIn("warn", thr)
            self.assertIn("crit", thr)
            self.assertLess(thr["warn"], thr["crit"])


# ──────────────────────────────────────────────────────────────────────────────
# 3. NodeStore unit tests
# ──────────────────────────────────────────────────────────────────────────────

class TestNodeStore(unittest.TestCase):

    def _make_payload(self, node_id="node-A", cpu=10.0, mem=20.0):
        return {
            "node_id": node_id,
            "ts": time.time(),
            "seq": 1,
            "metrics": {
                "cpu_percent":    cpu,
                "memory_percent": mem,
                "disk_percent":   30.0,
            },
            "meta": {},
        }

    def test_ingest_registers_node(self):
        store = NodeStore()
        store.ingest(self._make_payload("node-X"), ("10.0.0.1", 5000))
        nodes, _, stats = store.snapshot()
        self.assertIn("node-X", nodes)
        self.assertEqual(stats["nodes_seen"], 1)

    def test_multiple_nodes(self):
        store = NodeStore()
        for i in range(5):
            store.ingest(self._make_payload(f"node-{i}"), ("127.0.0.1", 4000 + i))
        nodes, _, stats = store.snapshot()
        self.assertEqual(len(nodes), 5)
        self.assertEqual(stats["nodes_seen"], 5)

    def test_alert_on_critical_cpu(self):
        store = NodeStore()
        alerts = store.ingest(
            self._make_payload(cpu=95.0), ("1.2.3.4", 1000)
        )
        self.assertTrue(any(a["metric"] == "cpu_percent" for a in alerts))
        self.assertTrue(any(a["severity"] == SEVERITY_CRIT  for a in alerts))

    def test_no_alert_on_normal_metrics(self):
        store = NodeStore()
        alerts = store.ingest(self._make_payload(cpu=20.0, mem=30.0), ("1.2.3.4", 1000))
        self.assertEqual(alerts, [])

    def test_alert_cooldown(self):
        """Two rapid critical packets should only generate one alert."""
        store = NodeStore()
        a1 = store.ingest(self._make_payload(cpu=99.0), ("1.2.3.4", 1000))
        a2 = store.ingest(self._make_payload(cpu=99.0), ("1.2.3.4", 1000))
        # First triggers; second is within cooldown
        self.assertGreater(len(a1), 0)
        cpu_alerts_second = [a for a in a2 if a["metric"] == "cpu_percent"]
        self.assertEqual(cpu_alerts_second, [])

    def test_history_depth(self):
        """History ring buffer must not exceed HISTORY_DEPTH."""
        from server import HISTORY_DEPTH
        store = NodeStore()
        for _ in range(HISTORY_DEPTH + 10):
            store.ingest(self._make_payload(), ("1.2.3.4", 1000))
        with store._lock:
            self.assertLessEqual(len(store.history["node-A"]), HISTORY_DEPTH)

    def test_mark_corrupt(self):
        store = NodeStore()
        store.mark_corrupt()
        store.mark_corrupt()
        _, _, stats = store.snapshot()
        self.assertEqual(stats["packets_corrupt"], 2)

    def test_snapshot_is_copy(self):
        """Snapshot must not return live references to internal state."""
        store = NodeStore()
        store.ingest(self._make_payload("node-A"), ("1.2.3.4", 1000))
        nodes1, _, _ = store.snapshot()
        store.ingest(self._make_payload("node-B"), ("1.2.3.4", 1001))
        nodes2, _, _ = store.snapshot()
        self.assertNotIn("node-B", nodes1)
        self.assertIn("node-B", nodes2)


# ──────────────────────────────────────────────────────────────────────────────
# 4. End-to-end UDP round-trip test
# ──────────────────────────────────────────────────────────────────────────────

class TestEndToEnd(unittest.TestCase):
    """
    Spins up a real UDP server socket and sends packets from a simulated
    client — no subprocesses, fully in-process.
    """

    TEST_PORT = SERVER_PORT + 100   # avoid colliding with a running server

    def setUp(self):
        from server import recv_loop
        self.store      = NodeStore()
        self.dispatcher = AlertDispatcher(log_path=None)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.TEST_PORT))
        self.thread = threading.Thread(
            target=recv_loop,
            args=(self.sock, self.store, self.dispatcher),
            daemon=True,
        )
        self.thread.start()
        time.sleep(0.05)   # let thread start

    def tearDown(self):
        self.sock.close()
        time.sleep(0.05)

    def _send(self, payload: dict):
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.sendto(encode_packet(payload), ("127.0.0.1", self.TEST_PORT))
        client.close()

    def _payload(self, node="e2e-node", cpu=30.0):
        return {
            "node_id": node,
            "ts": time.time(),
            "seq": 1,
            "metrics": {"cpu_percent": cpu, "memory_percent": 40.0},
            "meta": {},
        }

    def test_packet_received_and_stored(self):
        self._send(self._payload("e2e-1", cpu=30.0))
        time.sleep(0.1)
        nodes, _, stats = self.store.snapshot()
        self.assertIn("e2e-1", nodes)
        self.assertEqual(stats["packets_received"], 1)

    def test_critical_packet_generates_alert(self):
        self._send(self._payload("e2e-2", cpu=99.9))
        time.sleep(0.1)
        _, alerts, stats = self.store.snapshot()
        self.assertGreater(stats["alerts_fired"], 0)
        self.assertTrue(any(a["node_id"] == "e2e-2" for a in alerts))

    def test_corrupt_packet_counted(self):
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.sendto(b"GARBAGE_DATA_XXXXX", ("127.0.0.1", self.TEST_PORT))
        client.close()
        time.sleep(0.1)
        _, _, stats = self.store.snapshot()
        self.assertEqual(stats["packets_corrupt"], 1)

    def test_multi_node_concurrent(self):
        """Fire 20 nodes simultaneously and verify all land."""
        def fire(nid):
            self._send(self._payload(nid))

        threads = [threading.Thread(target=fire, args=(f"conc-{i}",)) for i in range(20)]
        for t in threads: t.start()
        for t in threads: t.join()
        time.sleep(0.2)

        nodes, _, stats = self.store.snapshot()
        self.assertEqual(stats["packets_received"], 20)
        self.assertEqual(len(nodes), 20)

    def test_throughput_100_packets(self):
        """Send 100 packets quickly; verify near-zero loss."""
        for i in range(100):
            p = self._payload(f"thr-{i % 10}", cpu=float(i % 100))
            self._send(p)
        time.sleep(0.3)
        _, _, stats = self.store.snapshot()
        # Allow up to 2 % loss on localhost loopback
        self.assertGreaterEqual(stats["packets_received"], 98)


# ──────────────────────────────────────────────────────────────────────────────
# 5. Alert dispatcher test
# ──────────────────────────────────────────────────────────────────────────────

class TestAlertDispatcher(unittest.TestCase):

    def _alert(self, metric="cpu_percent", value=95.0, severity=SEVERITY_CRIT):
        return {
            "ts": time.time(),
            "node_id": "test-node",
            "metric": metric,
            "value": value,
            "severity": severity,
            "threshold": THRESHOLDS.get(metric, {"warn": 70, "crit": 90}),
        }

    def test_fire_to_log_file(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile(mode="r", suffix=".log", delete=False) as f:
            path = f.name
        try:
            d = AlertDispatcher(log_path=path)
            d.fire(self._alert())
            d.close()
            with open(path) as f:
                content = f.read()
            self.assertIn("CRITICAL", content)
            self.assertIn("cpu_percent", content)
        finally:
            os.unlink(path)

    def test_fire_no_crash_without_log(self):
        d = AlertDispatcher(log_path=None)
        d.fire(self._alert(severity=SEVERITY_WARN))   # should not raise
        d.close()


# ──────────────────────────────────────────────────────────────────────────────
# Runner
# ──────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    unittest.main(verbosity=2)
