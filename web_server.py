"""
web_server.py — Flask Web Dashboard
=====================================
Serves a live browser dashboard of all node metrics.
Runs as a background thread alongside the UDP server.

Visit:  http://<your-ip>:5000
"""

import time
from datetime import datetime
from flask import Flask, jsonify, render_template_string

app = Flask(__name__)
_store = None  # injected by server.py


def init(store):
    global _store
    _store = store


# ── API endpoint ──────────────────────────────────────────────────────────────

@app.route("/api/data")
def api_data():
    if _store is None:
        return jsonify({})
    nodes, alerts, stats = _store.snapshot()

    out_nodes = {}
    for nid, snap in nodes.items():
        age = time.time() - snap["received"]
        out_nodes[nid] = {
            "meta":        snap.get("meta", {}),
            "metrics":     snap.get("metrics", {}),
            "net_metrics": snap.get("net_metrics", {}),
            "age":         round(age, 1),
        }

    out_alerts = []
    for a in alerts[:6]:
        out_alerts.append({
            "ts":       datetime.fromtimestamp(a["ts"]).strftime("%H:%M:%S"),
            "severity": a["severity"],
            "node_id":  a["node_id"],
            "metric":   a["metric"],
            "value":    round(a["value"], 2),
        })

    return jsonify({"nodes": out_nodes, "alerts": out_alerts, "stats": stats})


# ── HTML dashboard ────────────────────────────────────────────────────────────

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>sysmon</title>
<style>
  :root {
    --bg:      #0d0d0d;
    --card:    #141414;
    --border:  #1e1e1e;
    --text:    #e0e0e0;
    --dim:     #555;
    --cyan:    #00bcd4;
    --green:   #4caf50;
    --yellow:  #ffb300;
    --red:     #f44336;
    --blue:    #1565c0;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'JetBrains Mono', 'Fira Code', monospace;
    font-size: 13px;
    padding: 16px;
  }

  /* ── header ── */
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 16px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }
  header h1 { font-size: 16px; color: var(--cyan); letter-spacing: 2px; }
  #status-pills { display: flex; gap: 12px; font-size: 12px; }
  .pill-ok     { color: var(--green);  }
  .pill-warn   { color: var(--yellow); }
  .pill-crit   { color: var(--red);    }
  #clock       { color: var(--dim); font-size: 12px; }

  /* ── node grid ── */
  #nodes { display: flex; flex-direction: column; gap: 12px; }

  .node-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
  }
  .node-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 8px 14px;
    border-bottom: 1px solid var(--border);
    background: #181818;
  }
  .node-title { font-size: 14px; font-weight: bold; }
  .node-meta  { color: var(--dim); font-size: 11px; }
  .age-live   { color: var(--green);  }
  .age-warn   { color: var(--yellow); }
  .age-stale  { color: var(--red);    }

  /* ── two-column metric sections ── */
  .node-body {
    display: grid;
    grid-template-columns: 1fr 1fr;
  }
  .section {
    padding: 10px 14px;
  }
  .section:first-child {
    border-right: 1px solid var(--border);
  }
  .section-title {
    font-size: 10px;
    letter-spacing: 2px;
    color: var(--cyan);
    margin-bottom: 8px;
    text-transform: uppercase;
  }

  /* ── metric row ── */
  .metric-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 6px;
  }
  .metric-label {
    width: 42px;
    color: var(--dim);
    font-size: 11px;
    flex-shrink: 0;
  }
  .bar-track {
    flex: 1;
    height: 6px;
    background: #222;
    border-radius: 3px;
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    border-radius: 3px;
    transition: width 0.6s ease;
  }
  .bar-ok   { background: var(--green);  }
  .bar-warn { background: var(--yellow); }
  .bar-crit { background: var(--red);    }
  .metric-val {
    width: 72px;
    text-align: right;
    font-size: 11px;
    flex-shrink: 0;
  }
  .val-ok   { color: var(--green);  }
  .val-warn { color: var(--yellow); }
  .val-crit { color: var(--red);    }
  .val-none { color: var(--dim);    }

  /* ── node footer ── */
  .node-footer {
    display: flex;
    justify-content: space-between;
    padding: 6px 14px;
    border-top: 1px solid var(--border);
    color: var(--dim);
    font-size: 11px;
  }
  .port-open   { color: var(--green); }
  .port-closed { color: var(--red);   }

  /* ── alerts ── */
  #alerts-section {
    margin-top: 16px;
    border-top: 1px solid var(--border);
    padding-top: 10px;
  }
  #alerts-title {
    font-size: 11px;
    letter-spacing: 2px;
    color: var(--cyan);
    text-transform: uppercase;
    margin-bottom: 8px;
  }
  .alert-row {
    display: flex;
    gap: 14px;
    padding: 4px 0;
    border-bottom: 1px solid var(--border);
    font-size: 11px;
  }
  .alert-ts   { color: var(--dim); width: 56px; flex-shrink: 0; }
  .alert-sev  { width: 70px; flex-shrink: 0; }
  .sev-WARN     { color: var(--yellow); }
  .sev-CRITICAL { color: var(--red);    }
  .alert-node { color: var(--text); flex: 1; }
  .alert-metric { color: var(--cyan); flex: 1; }
  .alert-val  { color: var(--dim); }
  .all-clear  { color: var(--green); font-size: 12px; }

  /* ── waiting state ── */
  #waiting { color: var(--dim); padding: 24px 0; text-align: center; }

  @media (max-width: 600px) {
    .node-body { grid-template-columns: 1fr; }
    .section:first-child { border-right: none; border-bottom: 1px solid var(--border); }
  }
</style>
</head>
<body>

<header>
  <h1>sysmon</h1>
  <div id="status-pills">
    <span class="pill-ok"  id="p-ok"></span>
    <span class="pill-warn" id="p-warn"></span>
    <span class="pill-crit" id="p-crit"></span>
  </div>
  <span id="clock"></span>
</header>

<div id="nodes"><div id="waiting">waiting for nodes…</div></div>

<div id="alerts-section">
  <div id="alerts-title">alerts</div>
  <div id="alerts-list"><div class="all-clear">● all clear</div></div>
</div>

<script>
const THRESHOLDS = {
  cpu_percent:      {warn:70,  crit:90},
  memory_percent:   {warn:75,  crit:90},
  disk_percent:     {warn:80,  crit:95},
  net_sent_mbps:    {warn:80,  crit:100},
  net_recv_mbps:    {warn:80,  crit:100},
  load_avg_1m:      {warn:2,   crit:4},
  ping_latency_ms:  {warn:100, crit:300},
  ping_loss_pct:    {warn:5,   crit:20},
  dns_latency_ms:   {warn:200, crit:500},
  tcp_handshake_ms: {warn:150, crit:400},
  tracert_hops:     {warn:20,  crit:30},
};

const CAPS = {
  cpu_percent:100, memory_percent:100, disk_percent:100,
  load_avg_1m:8, net_sent_mbps:100, net_recv_mbps:100,
  ping_latency_ms:300, ping_loss_pct:100, dns_latency_ms:500,
  tcp_handshake_ms:400, tracert_hops:30, arp_hosts_up:50, bw_send_mbps:100,
};

const SYS_ROWS = [
  {key:"cpu_percent",    label:"CPU",  unit:"%"},
  {key:"memory_percent", label:"MEM",  unit:"%"},
  {key:"disk_percent",   label:"DISK", unit:"%"},
  {key:"load_avg_1m",    label:"LOAD", unit:""},
  {key:"net_sent_mbps",  label:"UP",   unit:" MB/s"},
  {key:"net_recv_mbps",  label:"DOWN", unit:" MB/s"},
];
const NET_ROWS = [
  {key:"ping_latency_ms",  label:"PING", unit:" ms"},
  {key:"ping_loss_pct",    label:"LOSS", unit:"%"},
  {key:"dns_latency_ms",   label:"DNS",  unit:" ms"},
  {key:"tcp_handshake_ms", label:"TCP",  unit:" ms"},
  {key:"arp_hosts_up",     label:"ARP",  unit:""},
  {key:"bw_send_mbps",     label:"BW",   unit:" MB/s"},
];

function sev(key, val) {
  const t = THRESHOLDS[key];
  if (!t || val === null || val === undefined) return "none";
  if (val >= t.crit) return "crit";
  if (val >= t.warn) return "warn";
  return "ok";
}

function metricRow(key, label, unit, val) {
  const s    = sev(key, val);
  const cap  = CAPS[key] || 100;
  const pct  = val !== null && val !== undefined ? Math.min(val / cap * 100, 100) : 0;
  const valStr = val !== null && val !== undefined ? val.toFixed(1) + unit : "—";
  return `<div class="metric-row">
    <span class="metric-label">${label}</span>
    <div class="bar-track"><div class="bar-fill bar-${s}" style="width:${pct}%"></div></div>
    <span class="metric-val val-${s}">${valStr}</span>
  </div>`;
}

function nodeCard(nid, data) {
  const m  = data.metrics;
  const nm = data.net_metrics;
  const age = data.age;
  const ageClass = age < 10 ? "age-live" : age < 30 ? "age-warn" : "age-stale";
  const ageStr  = age < 10 ? "live" : `${age}s`;
  const host = data.meta.hostname || nid;

  // overall severity dot
  const allKeys = [...SYS_ROWS.map(r=>r.key), ...NET_ROWS.map(r=>r.key)];
  const allVals = allKeys.map(k => ({k, v: m[k] ?? nm[k]}));
  let dot = "●", dotClass = "pill-ok";
  for (const {k,v} of allVals) {
    const s = sev(k, v);
    if (s === "crit") { dot = "✖"; dotClass = "pill-crit"; break; }
    if (s === "warn") { dot = "▲"; dotClass = "pill-warn"; }
  }

  const sysRows = SYS_ROWS.map(r => metricRow(r.key, r.label, r.unit, m[r.key] ?? null)).join("");
  const netRows = NET_ROWS.map(r => metricRow(r.key, r.label, r.unit, nm[r.key] ?? null)).join("");

  const uptime   = m.uptime_hours !== undefined ? `uptime ${m.uptime_hours.toFixed(0)}h` : "";
  const tcpOpen  = nm.tcp_port_open;
  const portStr  = tcpOpen === true
    ? `<span class="port-open">port open</span>`
    : tcpOpen === false
    ? `<span class="port-closed">port closed</span>`
    : `<span style="color:var(--dim)">port —</span>`;

  return `<div class="node-card">
    <div class="node-header">
      <span class="node-title"><span class="${dotClass}">${dot}</span> ${nid}</span>
      <span class="node-meta">${host}</span>
      <span class="${ageClass}">${ageStr}</span>
    </div>
    <div class="node-body">
      <div class="section">
        <div class="section-title">system</div>
        ${sysRows}
      </div>
      <div class="section">
        <div class="section-title">network</div>
        ${netRows}
      </div>
    </div>
    <div class="node-footer">
      <span>${uptime}</span>${portStr}
    </div>
  </div>`;
}

function tick() {
  fetch("/api/data")
    .then(r => r.json())
    .then(data => {
      // clock
      document.getElementById("clock").textContent = new Date().toLocaleTimeString();

      const nodes = data.nodes || {};
      const keys  = Object.keys(nodes);

      // status pills
      let nOk=0, nWarn=0, nCrit=0;
      for (const [nid, nd] of Object.entries(nodes)) {
        const allKeys = [...SYS_ROWS.map(r=>r.key), ...NET_ROWS.map(r=>r.key)];
        let worst = "ok";
        for (const k of allKeys) {
          const v = nd.metrics[k] ?? nd.net_metrics[k];
          const s = sev(k, v);
          if (s === "crit") { worst = "crit"; break; }
          if (s === "warn") worst = "warn";
        }
        if (worst === "crit") nCrit++;
        else if (worst === "warn") nWarn++;
        else nOk++;
      }
      document.getElementById("p-ok").textContent   = nOk   ? `● ${nOk} ok`   : "";
      document.getElementById("p-warn").textContent = nWarn ? `▲ ${nWarn} warn` : "";
      document.getElementById("p-crit").textContent = nCrit ? `✖ ${nCrit} crit` : "";

      // nodes
      const container = document.getElementById("nodes");
      if (keys.length === 0) {
        container.innerHTML = '<div id="waiting">waiting for nodes…</div>';
      } else {
        container.innerHTML = keys.sort()
          .map(nid => nodeCard(nid, nodes[nid]))
          .join("");
      }

      // alerts
      const alertsEl = document.getElementById("alerts-list");
      const alerts = data.alerts || [];
      if (alerts.length === 0) {
        alertsEl.innerHTML = '<div class="all-clear">● all clear</div>';
      } else {
        alertsEl.innerHTML = alerts.map(a => `
          <div class="alert-row">
            <span class="alert-ts">${a.ts}</span>
            <span class="alert-sev sev-${a.severity}">${a.severity}</span>
            <span class="alert-node">${a.node_id}</span>
            <span class="alert-metric">${a.metric}</span>
            <span class="alert-val">${a.value}</span>
          </div>`).join("");
      }
    })
    .catch(() => {});
}

tick();
setInterval(tick, 2000);
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


def start(store, host="0.0.0.0", port=5000):
    """Start Flask in a daemon thread. Call from server.py main()."""
    import threading
    init(store)
    t = threading.Thread(
        target=lambda: app.run(host=host, port=port, debug=False, use_reloader=False),
        daemon=True,
    )
    t.start()
    return t
