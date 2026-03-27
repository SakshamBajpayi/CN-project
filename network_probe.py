"""
network_probe.py — Scapy-based Network Health Prober
=====================================================
Provides six probes that run on each node agent:

  1. ICMP ping          — RTT latency + packet loss %
  2. DNS resolution     — query latency in ms
  3. Traceroute         — hop count + per-hop latency to target
  4. TCP handshake      — SYN/SYN-ACK RTT to a target port
  5. ARP scan           — live host count on local /24 subnet
  6. Bandwidth estimate — UDP burst throughput to server (MB/s)

All probes degrade gracefully: if scapy is unavailable or the OS
lacks raw-socket privileges, each probe returns None values so the
agent keeps running without crashing.

Requires:  pip install scapy
Root/admin privileges are needed for ICMP and raw TCP probes.
"""

import time
import socket
import logging
import threading
from typing import Optional

log = logging.getLogger("probe")

try:
    from scapy.all import (
        IP, ICMP, TCP, UDP, ARP, Ether,
        sr1, srp, send,
        conf as scapy_conf,
    )
    from scapy.layers.dns import DNS, DNSQR
    scapy_conf.verb = 0          # silence scapy output
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False
    log.warning("scapy not found — network probes disabled. pip install scapy")


# ─── defaults (overridden by NodeAgent via ProbeConfig) ───────────────────────
DEFAULT_TARGET      = "8.8.8.8"       # ICMP / TCP / bandwidth target
DEFAULT_DNS_SERVER  = "8.8.8.8"
DEFAULT_DNS_QUERY   = "google.com"
DEFAULT_TCP_PORT    = 80
DEFAULT_PING_COUNT  = 4
DEFAULT_TRACERT_MAX = 15              # max TTL hops
DEFAULT_ARP_SUBNET  = None            # auto-detect from default gateway iface
DEFAULT_BW_PACKETS  = 50             # UDP burst size for BW estimate
DEFAULT_BW_PKT_SIZE = 1400           # bytes per burst packet
DEFAULT_TIMEOUT     = 2.0            # seconds per probe packet


class ProbeConfig:
    def __init__(
        self,
        target:      str   = DEFAULT_TARGET,
        dns_server:  str   = DEFAULT_DNS_SERVER,
        dns_query:   str   = DEFAULT_DNS_QUERY,
        tcp_port:    int   = DEFAULT_TCP_PORT,
        ping_count:  int   = DEFAULT_PING_COUNT,
        tracert_max: int   = DEFAULT_TRACERT_MAX,
        arp_subnet:  Optional[str] = DEFAULT_ARP_SUBNET,
        bw_packets:  int   = DEFAULT_BW_PACKETS,
        timeout:     float = DEFAULT_TIMEOUT,
        server_addr: tuple = ("127.0.0.1", 9999),
    ):
        self.target      = target
        self.dns_server  = dns_server
        self.dns_query   = dns_query
        self.tcp_port    = tcp_port
        self.ping_count  = ping_count
        self.tracert_max = tracert_max
        self.arp_subnet  = arp_subnet
        self.bw_packets  = bw_packets
        self.bw_pkt_size = DEFAULT_BW_PKT_SIZE
        self.timeout     = timeout
        self.server_addr = server_addr


# ─── 1. ICMP Ping ─────────────────────────────────────────────────────────────

def probe_ping(cfg: ProbeConfig) -> dict:
    """
    Returns:
        ping_latency_ms  — average RTT of successful replies (float | None)
        ping_loss_pct    — packet loss percentage (float)
    """
    result = {"ping_latency_ms": None, "ping_loss_pct": 100.0}
    if not SCAPY_OK:
        return result

    rtts = []
    for seq in range(cfg.ping_count):
        pkt = IP(dst=cfg.target) / ICMP(seq=seq)
        try:
            t0   = time.perf_counter()
            resp = sr1(pkt, timeout=cfg.timeout, verbose=0)
            if resp and resp.haslayer(ICMP):
                rtts.append((time.perf_counter() - t0) * 1000)
        except Exception as e:
            log.debug(f"ping error: {e}")

    if rtts:
        result["ping_latency_ms"] = round(sum(rtts) / len(rtts), 2)
        result["ping_loss_pct"]   = round((1 - len(rtts) / cfg.ping_count) * 100, 1)
    return result


# ─── 2. DNS Resolution ────────────────────────────────────────────────────────

def probe_dns(cfg: ProbeConfig) -> dict:
    """
    Returns:
        dns_latency_ms — time to get a DNS answer (float | None)
    """
    result = {"dns_latency_ms": None}
    if not SCAPY_OK:
        return result

    try:
        pkt = (
            IP(dst=cfg.dns_server)
            / UDP(dport=53)
            / DNS(rd=1, qd=DNSQR(qname=cfg.dns_query))
        )
        t0   = time.perf_counter()
        resp = sr1(pkt, timeout=cfg.timeout, verbose=0)
        if resp and resp.haslayer(DNS) and resp[DNS].ancount > 0:
            result["dns_latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    except Exception as e:
        log.debug(f"dns probe error: {e}")

    return result


# ─── 3. Traceroute ────────────────────────────────────────────────────────────

def probe_traceroute(cfg: ProbeConfig) -> dict:
    """
    Returns:
        tracert_hops        — number of hops to reach target (int | None)
        tracert_avg_rtt_ms  — mean per-hop RTT across all responding hops (float | None)
        tracert_hops_detail — list of {ttl, ip, rtt_ms} for each hop
    """
    result = {
        "tracert_hops":       None,
        "tracert_avg_rtt_ms": None,
        "tracert_hops_detail": [],
    }
    if not SCAPY_OK:
        return result

    hops   = []
    rtts   = []
    try:
        for ttl in range(1, cfg.tracert_max + 1):
            pkt  = IP(dst=cfg.target, ttl=ttl) / ICMP()
            t0   = time.perf_counter()
            resp = sr1(pkt, timeout=cfg.timeout, verbose=0)
            rtt  = round((time.perf_counter() - t0) * 1000, 2)

            if resp is None:
                hops.append({"ttl": ttl, "ip": "*", "rtt_ms": None})
                continue

            hop_ip = resp.src
            hops.append({"ttl": ttl, "ip": hop_ip, "rtt_ms": rtt})
            rtts.append(rtt)

            # reached destination
            if hop_ip == cfg.target:
                break
    except Exception as e:
        log.debug(f"traceroute error: {e}")

    if hops:
        result["tracert_hops"]        = len(hops)
        result["tracert_hops_detail"] = hops
        if rtts:
            result["tracert_avg_rtt_ms"] = round(sum(rtts) / len(rtts), 2)

    return result


# ─── 4. TCP Handshake Timing ──────────────────────────────────────────────────

def probe_tcp_handshake(cfg: ProbeConfig) -> dict:
    """
    Sends a SYN and measures time until SYN-ACK (or RST).
    Returns:
        tcp_handshake_ms — RTT of SYN → SYN-ACK/RST (float | None)
        tcp_port_open    — True if SYN-ACK received, False if RST, None if no reply
    """
    result = {"tcp_handshake_ms": None, "tcp_port_open": None}
    if not SCAPY_OK:
        return result

    try:
        sport = 40000 + (int(time.time() * 1000) % 10000)
        pkt   = IP(dst=cfg.target) / TCP(sport=sport, dport=cfg.tcp_port, flags="S")
        t0    = time.perf_counter()
        resp  = sr1(pkt, timeout=cfg.timeout, verbose=0)
        if resp and resp.haslayer(TCP):
            rtt = round((time.perf_counter() - t0) * 1000, 2)
            result["tcp_handshake_ms"] = rtt
            flags = resp[TCP].flags
            result["tcp_port_open"] = bool(flags & 0x12)  # SYN-ACK = 0x12
            # send RST to cleanly close
            rst = IP(dst=cfg.target) / TCP(sport=sport, dport=cfg.tcp_port, flags="R")
            send(rst, verbose=0)
    except Exception as e:
        log.debug(f"tcp handshake error: {e}")

    return result


# ─── 5. ARP Scan ──────────────────────────────────────────────────────────────

def _local_subnet() -> Optional[str]:
    """Best-effort: derive local /24 subnet from default-route interface."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.rsplit(".", 1)
        return f"{parts[0]}.0/24"
    except Exception:
        return None


def probe_arp_scan(cfg: ProbeConfig) -> dict:
    """
    ARP-pings the local /24 subnet.
    Returns:
        arp_hosts_up    — number of live hosts found (int)
        arp_hosts_list  — list of IP strings that responded
    """
    result = {"arp_hosts_up": 0, "arp_hosts_list": []}
    if not SCAPY_OK:
        return result

    subnet = cfg.arp_subnet or _local_subnet()
    if not subnet:
        return result

    try:
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
            timeout=cfg.timeout,
            verbose=0,
        )
        hosts = [rcv.psrc for _, rcv in ans]
        result["arp_hosts_up"]   = len(hosts)
        result["arp_hosts_list"] = hosts
    except Exception as e:
        log.debug(f"arp scan error: {e}")

    return result


# ─── 6. Bandwidth Estimate ────────────────────────────────────────────────────

def probe_bandwidth(cfg: ProbeConfig) -> dict:
    """
    Fires a burst of UDP packets at the monitoring server and measures
    achieved send throughput (MB/s). This is a send-side estimate only —
    no echo server needed.
    Returns:
        bw_send_mbps — estimated outbound bandwidth (float | None)
    """
    result = {"bw_send_mbps": None}
    try:
        sock    = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        payload = b"X" * cfg.bw_pkt_size
        total   = cfg.bw_packets * cfg.bw_pkt_size

        t0 = time.perf_counter()
        for _ in range(cfg.bw_packets):
            sock.sendto(payload, cfg.server_addr)
        elapsed = time.perf_counter() - t0 or 1e-9

        sock.close()
        result["bw_send_mbps"] = round((total / elapsed) / 1024**2, 3)
    except Exception as e:
        log.debug(f"bandwidth probe error: {e}")

    return result


# ─── Composite runner ─────────────────────────────────────────────────────────

def run_all_probes(cfg: ProbeConfig) -> dict:
    """
    Runs all six probes concurrently and merges results into one flat dict.
    Designed to be called from NodeAgent on each collection cycle.
    """
    probe_fns = [
        probe_ping,
        probe_dns,
        probe_traceroute,
        probe_tcp_handshake,
        probe_arp_scan,
        probe_bandwidth,
    ]

    results  = {}
    lock     = threading.Lock()
    threads  = []

    def _run(fn):
        r = fn(cfg)
        with lock:
            results.update(r)

    for fn in probe_fns:
        t = threading.Thread(target=_run, args=(fn,), daemon=True)
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=cfg.timeout * cfg.ping_count + 5)

    return results
