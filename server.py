"""
server.py — Central UDP Aggregation Server
==========================================
Receives metric packets from N remote nodes, stores a rolling history,
evaluates thresholds, fires alerts, and prints a live terminal dashboard.

Usage:
    python server.py [--host 0.0.0.0] [--port 9999] [--log alerts.log]
"""

import socket
import threading
import time
import argparse
import logging
import os
import sys
from collections import defaultdict, deque
from datetime import datetime

from config import (
    SERVER_HOST, SERVER_PORT, BUFFER_SIZE,
    THRESHOLDS, ALERT_COOLDOWN_SEC,
    SEVERITY_NORMAL, SEVERITY_WARN, SEVERITY_CRIT,
    PROBE_TARGET, NETWORK_PROBE_INTERVAL_SEC,
    decode_packet, classify,
)

# ──────────────────────────────────────────────────────────────────────────────
# Logging setup
# ──────────────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("server")

# ──────────────────────────────────────────────────────────────────────────────
# In-memory store
# ──────────────────────────────────────────────────────────────────────────────
HISTORY_DEPTH = 20   # keep last N samples per node

class NodeStore:
    """Thread-safe store for all node states."""

    def __init__(self):
        self._lock    = threading.Lock()
        self.nodes    = {}          # node_id → latest snapshot dict
        self.history  = defaultdict(lambda: deque(maxlen=HISTORY_DEPTH))
        self.alerts   = deque(maxlen=200)   # ring buffer of alert records
        self._alert_ts = defaultdict(dict)  # node_id → metric → last_alert_ts
        self.stats    = {
            "packets_received": 0,
            "packets_corrupt":  0,
            "alerts_fired":     0,
            "nodes_seen":       0,
        }

    def ingest(self, payload: dict, src_addr: tuple) -> list[dict]:
        """
        Record a snapshot and return a (possibly empty) list of new alerts.
        All mutations happen inside the lock.
        """
        new_alerts = []
        with self._lock:
            self.stats["packets_received"] += 1
            node_id  = payload.get("node_id", src_addr[0])
            snapshot = {
                "node_id":    node_id,
                "ts":         payload.get("ts", time.time()),
                "received":   time.time(),
                "src":        f"{src_addr[0]}:{src_addr[1]}",
                "metrics":    payload.get("metrics", {}),
                "net_metrics": payload.get("net_metrics", {}),
                "meta":       payload.get("meta", {}),
            }

            if node_id not in self.nodes:
                self.stats["nodes_seen"] += 1

            self.nodes[node_id]  = snapshot
            self.history[node_id].append(snapshot)

            # ── threshold evaluation — system metrics ─────────────────────────
            for metric, value in snapshot["metrics"].items():
                if not isinstance(value, (int, float)):
                    continue
                severity = classify(metric, value)
                if severity == SEVERITY_NORMAL:
                    continue

                # cooldown: avoid alert spam
                last = self._alert_ts[node_id].get(metric, 0)
                if time.time() - last < ALERT_COOLDOWN_SEC:
                    continue

                self._alert_ts[node_id][metric] = time.time()
                alert = {
                    "ts":       time.time(),
                    "node_id":  node_id,
                    "metric":   metric,
                    "value":    value,
                    "severity": severity,
                    "threshold": THRESHOLDS[metric],
                }
                self.alerts.appendleft(alert)
                new_alerts.append(alert)
                self.stats["alerts_fired"] += 1

            # ── threshold evaluation — network probe metrics ───────────────────
            for metric, value in snapshot["net_metrics"].items():
                if not isinstance(value, (int, float)):
                    continue
                severity = classify(metric, value)
                if severity == SEVERITY_NORMAL:
                    continue

                last = self._alert_ts[node_id].get(metric, 0)
                if time.time() - last < ALERT_COOLDOWN_SEC:
                    continue

                self._alert_ts[node_id][metric] = time.time()
                thr = THRESHOLDS.get(metric, {"warn": "—", "crit": "—"})
                alert = {
                    "ts":       time.time(),
                    "node_id":  node_id,
                    "metric":   metric,
                    "value":    value,
                    "severity": severity,
                    "threshold": thr,
                }
                self.alerts.appendleft(alert)
                new_alerts.append(alert)
                self.stats["alerts_fired"] += 1

        return new_alerts

    def snapshot(self):
        """Return a consistent read of nodes + recent alerts + stats."""
        with self._lock:
            return (
                dict(self.nodes),
                list(self.alerts)[:10],
                dict(self.stats),
            )

    def mark_corrupt(self):
        with self._lock:
            self.stats["packets_corrupt"] += 1


# ──────────────────────────────────────────────────────────────────────────────
# Alert dispatcher
# ──────────────────────────────────────────────────────────────────────────────
class AlertDispatcher:
    """Writes structured alert lines to a log file (and stderr)."""

    def __init__(self, log_path: str | None = None):
        self._fh = None
        if log_path:
            self._fh = open(log_path, "a", buffering=1)

    def fire(self, alert: dict):
        ts   = datetime.fromtimestamp(alert["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        line = (
            f"[{ts}] {alert['severity']:8s} | node={alert['node_id']:20s} | "
            f"metric={alert['metric']:18s} | value={alert['value']:>8.2f} | "
            f"threshold(warn={alert['threshold']['warn']}, crit={alert['threshold']['crit']})"
        )
        log.warning(line)
        if self._fh:
            self._fh.write(line + "\n")

    def close(self):
        if self._fh:
            self._fh.close()


# ──────────────────────────────────────────────────────────────────────────────
# Terminal dashboard (printed to stdout)
# ──────────────────────────────────────────────────────────────────────────────
# ── ANSI palette ──────────────────────────────────────────────────────────────
R        = "\033[0m"
BOLD     = "\033[1m"
DIM      = "\033[2m"
FG_WHITE   = "\033[97m"
FG_CYAN    = "\033[96m"
FG_GREEN   = "\033[92m"
FG_YELLOW  = "\033[93m"
FG_RED     = "\033[91m"
FG_BLUE    = "\033[94m"
FG_GRAY    = "\033[90m"
BG_BLUE    = "\033[44m"

SEV_FG = {SEVERITY_NORMAL: FG_GREEN, SEVERITY_WARN: FG_YELLOW, SEVERITY_CRIT: FG_RED}
SEV_ICON = {SEVERITY_NORMAL: "●", SEVERITY_WARN: "▲", SEVERITY_CRIT: "✖"}

# Box-drawing chars
TL, TR, BL, BR = "╔", "╗", "╚", "╝"
H, V           = "═", "║"
ML, MR         = "╠", "╣"
SH             = "─"

import re as _re

def _strip(s: str) -> str:
    return _re.sub(r"\033\[[0-9;]*m", "", s)

def _bar(val: float, cap: float, width: int = 10) -> str:
    pct    = min(val / cap, 1.0)
    filled = int(pct * width)
    sev    = SEVERITY_CRIT if pct >= 0.9 else (SEVERITY_WARN if pct >= 0.7 else SEVERITY_NORMAL)
    return SEV_FG[sev] + "█" * filled + R + FG_GRAY + "░" * (width - filled) + R

def _sev_color(metric: str, val) -> str:
    if val is None: return FG_GRAY
    return SEV_FG[classify(metric, val)]

def _fmt_val(val, unit="", width=6) -> str:
    if val is None: return f"{FG_GRAY}{'—':>{width}}{R}"
    return f"{val:>{width}.1f}{unit}"

def _worst_sev(snap: dict) -> str:
    SYS_KEYS = ["cpu_percent","memory_percent","disk_percent","load_avg_1m","net_sent_mbps","net_recv_mbps"]
    NET_KEYS  = ["ping_latency_ms","ping_loss_pct","dns_latency_ms","tcp_handshake_ms","tracert_hops"]
    w = SEVERITY_NORMAL
    for key in SYS_KEYS:
        s = classify(key, snap["metrics"].get(key, 0))
        if s == SEVERITY_CRIT: return SEVERITY_CRIT
        if s == SEVERITY_WARN: w = SEVERITY_WARN
    for key in NET_KEYS:
        v = snap.get("net_metrics", {}).get(key)
        if v is None: continue
        s = classify(key, v)
        if s == SEVERITY_CRIT: return SEVERITY_CRIT
        if s == SEVERITY_WARN: w = SEVERITY_WARN
    return w

# ── card layout constants ──────────────────────────────────────────────────────
SYS_ROWS = [
    # (metric_key,       label,      unit,  bar_cap)
    ("cpu_percent",    "CPU",      "%",    100),
    ("memory_percent", "MEM",      "%",    100),
    ("disk_percent",   "DISK",     "%",    100),
    ("load_avg_1m",    "LOAD",     "",     8  ),
    ("net_sent_mbps",  "UP",       "MB/s", 100),
    ("net_recv_mbps",  "DOWN",     "MB/s", 100),
]
NET_ROWS = [
    ("ping_latency_ms",  "PING",   "ms",   300),
    ("ping_loss_pct",    "LOSS",   "%",    100),
    ("dns_latency_ms",   "DNS",    "ms",   500),
    ("tcp_handshake_ms", "TCP",    "ms",   400),
    ("arp_hosts_up",     "ARP",    "",     50 ),
    ("bw_send_mbps",     "BW",     "MB/s", 100),
]

def _render_card(nid: str, snap: dict, W: int) -> list[str]:
    """Render one full-width node card with system | network columns."""
    m   = snap["metrics"]
    nm  = snap.get("net_metrics", {})
    sev = _worst_sev(snap)
    dot = SEV_FG[sev] + SEV_ICON[sev] + R
    age = time.time() - snap["received"]
    age_c = FG_GREEN if age < 10 else (FG_YELLOW if age < 30 else FG_RED)
    age_s = f"{age_c}{'live' if age < 10 else f'{age:.0f}s'}{R}"

    lines = []
    # ── card top border + title ────────────────────────────────────────────────
    title_inner = f" {dot} {BOLD}{FG_WHITE}{nid}{R}  {FG_GRAY}{snap['meta'].get('hostname','')}{R}  {age_s} "
    pad = max(0, W - 2 - len(_strip(title_inner)))
    lines.append(f"{FG_BLUE}{TL}{H}{R}{title_inner}{FG_BLUE}{H*pad}{TR}{R}")

    # ── section headers ────────────────────────────────────────────────────────
    half     = (W - 3) // 2
    sys_hdr  = f" {BOLD}{FG_CYAN}SYSTEM{R}"
    net_hdr  = f" {BOLD}{FG_CYAN}NETWORK{R}  {FG_GRAY}→ {PROBE_TARGET}{R}"
    sys_pad  = half - len(_strip(sys_hdr))
    net_pad  = (W - 3 - half) - len(_strip(net_hdr))
    lines.append(
        f"{FG_BLUE}{V}{R}{sys_hdr}{' '*max(0,sys_pad)}"
        f"{FG_BLUE}{V}{R}{net_hdr}{' '*max(0,net_pad)}"
        f"{FG_BLUE}{V}{R}"
    )
    lines.append(f"{FG_BLUE}{ML}{SH*half}{V}{SH*(W-3-half)}{MR}{R}")

    # ── metric rows side by side ───────────────────────────────────────────────
    for (sk, sl, su, sc), (nk, nl, nu, nc) in zip(SYS_ROWS, NET_ROWS):
        sv   = m.get(sk)
        nv   = nm.get(nk)

        # system side
        if sv is not None:
            sc_  = _sev_color(sk, sv)
            sbar = _bar(sv, sc)
            sval = f"{sc_}{sv:5.1f}{su}{R}"
        else:
            sbar = FG_GRAY + "░" * 10 + R
            sval = f"{FG_GRAY}  —  {R}"
        sys_content = f"  {FG_GRAY}{sl:<5}{R} {sbar} {sval}"
        sys_pad2    = half - len(_strip(sys_content))

        # network side
        if nv is not None:
            nc_  = _sev_color(nk, nv)
            nbar = _bar(nv, nc)
            nval = f"{nc_}{nv:5.1f}{nu}{R}"
        else:
            nbar = FG_GRAY + "░" * 10 + R
            nval = f"{FG_GRAY}  —  {R}"
        net_content = f"  {FG_GRAY}{nl:<5}{R} {nbar} {nval}"
        net_pad2    = (W - 3 - half) - len(_strip(net_content))

        lines.append(
            f"{FG_BLUE}{V}{R}{sys_content}{' '*max(0,sys_pad2)}"
            f"{FG_BLUE}{V}{R}{net_content}{' '*max(0,net_pad2)}"
            f"{FG_BLUE}{V}{R}"
        )

    # uptime footer
    uptime = m.get("uptime_hours")
    tcp_open = nm.get("tcp_port_open")
    left_foot  = f"  {FG_GRAY}uptime {FG_WHITE}{uptime:.0f}h{R}" if uptime else ""
    right_foot = (
        f"  {FG_GRAY}port {PROBE_TARGET}:80 "
        + (f"{FG_GREEN}open{R}" if tcp_open is True else f"{FG_RED}closed{R}" if tcp_open is False else f"{FG_GRAY}—{R}")
    )
    lf_pad = half - len(_strip(left_foot))
    rf_pad = (W - 3 - half) - len(_strip(right_foot))
    lines.append(
        f"{FG_BLUE}{V}{R}{left_foot}{' '*max(0,lf_pad)}"
        f"{FG_BLUE}{V}{R}{right_foot}{' '*max(0,rf_pad)}"
        f"{FG_BLUE}{V}{R}"
    )
    lines.append(f"{FG_BLUE}{BL}{H*(W-2)}{BR}{R}")
    return lines


def render_dashboard(store: NodeStore, refresh_sec: float = 2.0):
    """Blocking loop — minimal two-section card dashboard."""
    while True:
        nodes, recent_alerts, _ = store.snapshot()
        try:
            W = min(os.get_terminal_size().columns, 120)
        except OSError:
            W = 100
        W = max(W, 80)
        out = []

        # ── title bar ─────────────────────────────────────────────────────────
        ts_str = datetime.now().strftime("%H:%M:%S")
        n_crit = sum(1 for s in nodes.values() if _worst_sev(s) == SEVERITY_CRIT)
        n_warn = sum(1 for s in nodes.values() if _worst_sev(s) == SEVERITY_WARN)
        n_ok   = len(nodes) - n_crit - n_warn
        status = (
            f"{FG_RED}✖ {n_crit} crit  {R}" if n_crit else ""
        ) + (
            f"{FG_YELLOW}▲ {n_warn} warn  {R}" if n_warn else ""
        ) + (
            f"{FG_GREEN}● {n_ok} ok{R}" if n_ok else ""
        )
        left  = f"  {BOLD}{FG_WHITE}sysmon{R}  {status}"
        right = f"{FG_GRAY}{ts_str}  {R}"
        gap   = max(0, W - len(_strip(left)) - len(_strip(right)))
        out.append(left + " " * gap + right)
        out.append(f"{FG_BLUE}{SH * W}{R}")
        out.append("")

        # ── node cards ────────────────────────────────────────────────────────
        if not nodes:
            out.append(f"  {DIM}waiting for nodes…{R}")
        else:
            for nid, snap in sorted(nodes.items()):
                out.extend(_render_card(nid, snap, W))
                out.append("")

        # ── alerts strip ──────────────────────────────────────────────────────
        out.append(f"{FG_BLUE}{SH * W}{R}")
        if not recent_alerts:
            out.append(f"  {FG_GREEN}●{R} {DIM}all clear{R}")
        else:
            for a in recent_alerts[:4]:
                ts  = datetime.fromtimestamp(a["ts"]).strftime("%H:%M:%S")
                sev = a["severity"]
                c   = SEV_FG.get(sev, "")
                ico = SEV_ICON.get(sev, " ")
                out.append(
                    f"  {FG_GRAY}{ts}{R}  {c}{ico} {sev:<8}{R}"
                    f"  {FG_WHITE}{a['node_id']:<18}{R}"
                    f"  {FG_CYAN}{a['metric']:<20}{R}"
                    f"  {c}{a['value']:.1f}{R}"
                )
        out.append(f"{FG_GRAY}  Ctrl-C to quit  ·  {refresh_sec:.0f}s refresh{R}")

        if sys.stdout.isatty():
            print("\033[H\033[J", end="")
        print("\n".join(out), flush=True)
        time.sleep(refresh_sec)


# ──────────────────────────────────────────────────────────────────────────────
# UDP receive loop
# ──────────────────────────────────────────────────────────────────────────────
def recv_loop(sock: socket.socket, store: NodeStore, dispatcher: AlertDispatcher):
    """Runs in its own thread; blocks on recvfrom."""
    while True:
        try:
            data, addr = sock.recvfrom(BUFFER_SIZE)
        except OSError:
            break   # socket closed → exit

        payload = decode_packet(data)
        if payload is None:
            store.mark_corrupt()
            continue

        alerts = store.ingest(payload, addr)
        for a in alerts:
            dispatcher.fire(a)


# ──────────────────────────────────────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description="UDP Health Monitor — Central Server")
    ap.add_argument("--host",     default=SERVER_HOST)
    ap.add_argument("--port",     type=int, default=SERVER_PORT)
    ap.add_argument("--log",      default="alerts.log", help="Alert log file path")
    ap.add_argument("--refresh",  type=float, default=2.0, help="Dashboard refresh (sec)")
    ap.add_argument("--no-dash",  action="store_true", help="Disable terminal dashboard")
    ap.add_argument("--web-port", type=int, default=5000, help="Web dashboard port")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    log.info(f"Server listening on {args.host}:{args.port}")

    store      = NodeStore()
    dispatcher = AlertDispatcher(log_path=args.log)

    recv_thread = threading.Thread(
        target=recv_loop, args=(sock, store, dispatcher), daemon=True
    )
    recv_thread.start()
    log.info("Receive loop started")

    # start web dashboard
    import web_server
    web_server.start(store, host="0.0.0.0", port=args.web_port)
    log.info(f"Web dashboard → http://0.0.0.0:{args.web_port}")

    try:
        if args.no_dash:
            recv_thread.join()
        else:
            render_dashboard(store, refresh_sec=args.refresh)
    except KeyboardInterrupt:
        log.info("Shutting down…")
    finally:
        sock.close()
        dispatcher.close()


if __name__ == "__main__":
    main()
