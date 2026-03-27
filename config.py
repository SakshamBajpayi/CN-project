"""
config.py — Shared configuration for the UDP Health Monitoring System.
Defines server settings, alert thresholds, metric schema, and protocol constants.
"""

import json
import struct
import hashlib
import time

# ─── Network ──────────────────────────────────────────────────────────────────
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9999
BUFFER_SIZE  = 4096          # max UDP datagram we accept
PROTOCOL_VER = 1             # bumped on breaking schema changes

# ─── Collection intervals ─────────────────────────────────────────────────────
COLLECTION_INTERVAL_SEC  = 3   # how often each node samples metrics
ALERT_COOLDOWN_SEC        = 10  # min seconds between repeat alerts for same node+metric
NETWORK_PROBE_INTERVAL_SEC = 15 # network probes are slower; run less frequently

# ─── Network probe targets ────────────────────────────────────────────────────
PROBE_TARGET     = "8.8.8.8"    # ICMP / TCP / traceroute target
PROBE_DNS_SERVER = "8.8.8.8"
PROBE_DNS_QUERY  = "google.com"
PROBE_TCP_PORT   = 80            # port used for TCP handshake timing

# ─── Alert thresholds (% or absolute) ─────────────────────────────────────────
THRESHOLDS = {
    # system metrics
    "cpu_percent":       {"warn": 70.0,  "crit": 90.0},
    "memory_percent":    {"warn": 75.0,  "crit": 90.0},
    "disk_percent":      {"warn": 80.0,  "crit": 95.0},
    "net_sent_mbps":     {"warn": 80.0,  "crit": 100.0},
    "net_recv_mbps":     {"warn": 80.0,  "crit": 100.0},
    "load_avg_1m":       {"warn": 2.0,   "crit": 4.0},
    "temperature_c":     {"warn": 75.0,  "crit": 90.0},
    # network probe metrics
    "ping_latency_ms":   {"warn": 100.0, "crit": 300.0},
    "ping_loss_pct":     {"warn": 5.0,   "crit": 20.0},
    "dns_latency_ms":    {"warn": 200.0, "crit": 500.0},
    "tcp_handshake_ms":  {"warn": 150.0, "crit": 400.0},
    "tracert_hops":      {"warn": 20,    "crit": 30},
}

SEVERITY_NORMAL = "NORMAL"
SEVERITY_WARN   = "WARN"
SEVERITY_CRIT   = "CRITICAL"

# ─── Packet helpers ───────────────────────────────────────────────────────────
MAGIC = b"HM01"   # 4-byte header magic

def encode_packet(payload: dict) -> bytes:
    """Serialize payload → length-prefixed JSON with magic header + checksum."""
    body = json.dumps(payload, separators=(",", ":")).encode()
    chk  = hashlib.md5(body).digest()[:4]          # 4-byte integrity tag
    # Layout: MAGIC(4) | VER(1) | CHECKSUM(4) | LEN(4) | BODY
    hdr  = MAGIC + struct.pack("!BII", PROTOCOL_VER, len(body), int.from_bytes(chk, "big"))
    return hdr + body

def decode_packet(data: bytes) -> dict | None:
    """Deserialize raw UDP bytes back into a dict; returns None on corruption."""
    if len(data) < 13 or data[:4] != MAGIC:
        return None
    ver, body_len, chk_int = struct.unpack("!BII", data[4:13])
    body = data[13:13 + body_len]
    if len(body) != body_len:
        return None
    expected_chk = int.from_bytes(hashlib.md5(body).digest()[:4], "big")
    if chk_int != expected_chk:
        return None
    return json.loads(body)

def classify(metric: str, value: float) -> str:
    """Return severity label for a given metric value."""
    t = THRESHOLDS.get(metric)
    if t is None:
        return SEVERITY_NORMAL
    if value >= t["crit"]:
        return SEVERITY_CRIT
    if value >= t["warn"]:
        return SEVERITY_WARN
    return SEVERITY_NORMAL
