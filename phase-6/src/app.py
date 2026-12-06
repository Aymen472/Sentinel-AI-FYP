"""Sentinel-AI Phase 6 Live Unified SOC & Executive Web Dashboard (Port 8080)."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aggregator import PHASE6_ROOT, collect_unified_snapshot, save_triage_entry  # noqa: E402
from analyst_auth import TOKEN_HEADER, active_analysts, audit_attempt, authenticate  # noqa: E402
from report_generator import generate_all_reports  # noqa: E402
from snapshot_refresher import SnapshotRefresher  # noqa: E402

REPORTS_DIR = Path(os.environ.get("PHASE6_REPORTS_OUT", str(PHASE6_ROOT / "reports")))
# How long a caller asking for fresh data (?refresh=1, POST /api/report/generate, triage) waits for
# the background refresh before it gets the cached snapshot back with refreshing=true instead.
REFRESH_WAIT_SECONDS = float(os.environ.get("SNAPSHOT_REFRESH_WAIT_SECONDS", "75"))
DEGRADED_RETRY_SECONDS = 60.0


def _build_snapshot() -> Dict[str, Any]:
    """Query live ES/reports across Phases 1-5 and regenerate report artifacts (runs in the worker thread)."""
    snap = collect_unified_snapshot()
    generate_all_reports(snap, REPORTS_DIR)
    return snap


# Single-flight background refresher: /health and cached reads never wait for ES collection or PDF generation.
_REFRESHER = SnapshotRefresher(lambda: _build_snapshot())


def refresh_and_generate() -> Dict[str, Any]:
    """Request a refresh and wait (bounded) for it; returns the newest snapshot available."""
    snap, _fresh = _REFRESHER.request(wait=True, timeout=REFRESH_WAIT_SECONDS)
    return snap if snap is not None else {}


def _maybe_retry_degraded(snap: Optional[Dict[str, Any]]) -> None:
    """A snapshot taken while Elasticsearch was unreachable (e.g. at container boot) is rebuilt in the
    background once it is older than DEGRADED_RETRY_SECONDS, so a cold-start view never sticks."""
    if (
        snap is not None
        and not snap.get("platform_health", {}).get("es_reachable")
        and not _REFRESHER.refreshing
        and (time.monotonic() - _REFRESHER.last_refresh_mono) > DEGRADED_RETRY_SECONDS
    ):
        _REFRESHER.request(wait=False)


def get_snapshot(force_refresh: bool = False) -> Tuple[Dict[str, Any], bool]:
    """Return (snapshot, fresh). Cached reads never block on a running refresh."""
    snap = _REFRESHER.current()
    if force_refresh or snap is None:
        snap, fresh = _REFRESHER.request(wait=True, timeout=REFRESH_WAIT_SECONDS)
        return (snap or {}), fresh
    _maybe_retry_degraded(snap)
    return snap, False


DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel-AI Unified SOC & Executive Dashboard (Phase 6)</title>
<style>
  :root {
    --bg: #070d19;
    --panel: #0f172a;
    --panel2: #111c33;
    --border: #1e293b;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --green: #22c55e;
    --amber: #f59e0b;
    --red: #ef4444;
    --purple: #a855f7;
  }
  * { box-sizing: border-box; }
  body { margin:0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); }
  .topbar { background:#0b1324; border-bottom:1px solid var(--border); padding:14px 24px; display:flex; flex-wrap:wrap; gap:12px; justify-content:space-between; align-items:center; }
  .brand h1 { margin:0; font-size:20px; letter-spacing:0.2px; }
  .brand .sub { font-size:12px; color:var(--muted); margin-top:2px; }
  .actions { display:flex; flex-wrap:wrap; gap:8px; }
  .btn { background:#1e293b; color:var(--text); border:1px solid #334155; padding:8px 12px; border-radius:7px; cursor:pointer; font-size:12.5px; font-weight:600; text-decoration:none; display:inline-flex; align-items:center; gap:6px; }
  .btn:hover { background:#334155; }
  .btn-primary { background:#0284c7; border-color:#0369a1; color:#fff; }
  .btn-primary:hover { background:#0369a1; }
  .status-strip { background:#09101f; border-bottom:1px solid var(--border); padding:8px 24px; display:flex; flex-wrap:wrap; gap:14px; font-size:12px; align-items:center; color:var(--muted); }
  .pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:999px; background:#111827; border:1px solid #1f2937; color:var(--text); font-weight:500; }
  .dot { width:8px; height:8px; border-radius:50%; background:var(--muted); }
  .dot.ok { background:var(--green); box-shadow:0 0 6px var(--green); }
  .dot.warn { background:var(--amber); }
  .dot.off { background:#64748b; }
  .container { max-width:1400px; margin:0 auto; padding:14px 22px 36px; }
  .hero-whole { display:grid; grid-template-columns:250px 1fr; gap:14px; background:linear-gradient(135deg,#0f172a 0%,#111f38 100%); border:1px solid #1d4ed855; border-radius:10px; padding:12px 16px; margin-bottom:12px; align-items:center; }
  .hero-score-box { text-align:center; border-right:1px solid var(--border); padding-right:14px; }
  .hero-num { font-size:38px; font-weight:800; color:#38bdf8; line-height:1.05; }
  .hero-grade { display:inline-block; margin-top:4px; padding:2px 10px; border-radius:999px; background:#0284c7; color:#fff; font-weight:700; font-size:12px; }
  .pillars-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:10px; }
  .pillar-card { background:#0b1324; border:1px solid var(--border); border-radius:8px; padding:8px 10px; }
  .kpis { display:grid; grid-template-columns:repeat(4, minmax(180px, 1fr)); gap:10px; margin-bottom:14px; }
  .kpi { background:var(--panel); border:1px solid var(--border); border-radius:9px; padding:10px 14px; }
  .kpi .label { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.5px; }
  .kpi .val { font-size:22px; font-weight:700; color:var(--accent); margin:3px 0 2px; }
  .kpi .meta { font-size:11.5px; color:var(--muted); }
  .soc-grid { display:grid; grid-template-columns:1.15fr 1fr; gap:14px; margin-bottom:16px; align-items:stretch; }
  .donuts-row { display:grid; grid-template-columns:repeat(3, 1fr); gap:10px; margin-bottom:12px; }
  .donut-card { background:#0b1324; border:1px solid var(--border); border-radius:8px; padding:10px; text-align:center; }
  .donut-title { font-size:11.5px; font-weight:700; color:#cbd5e1; margin-bottom:6px; }
  .donut-legend { font-size:11px; color:#94a3b8; margin-top:6px; text-align:left; line-height:1.45; }
  .legend-dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:5px; }
  .alert-filters { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }
  .flt-btn { background:#111c33; color:#cbd5e1; border:1px solid #334155; padding:4px 10px; border-radius:999px; font-size:11.5px; font-weight:600; cursor:pointer; }
  .flt-btn.active { background:#0284c7; border-color:#0284c7; color:#fff; }
  .feed-scroll { max-height:475px; overflow-y:auto; padding-right:4px; }
  .alert-item { background:#0b1324; border:1px solid var(--border); border-left:3px solid #38bdf8; border-radius:7px; padding:9px 11px; margin-bottom:8px; }
  .alert-item.sev-border-high, .alert-item.sev-border-critical { border-left-color:#ef4444; }
  .alert-item.sev-border-medium { border-left-color:#f59e0b; }
  .alert-item.sev-border-low { border-left-color:#38bdf8; }
  .alert-item.sev-border-info { border-left-color:#64748b; }
  @media (max-width:1080px) { .soc-grid { grid-template-columns:1fr; } .kpis { grid-template-columns:repeat(2,1fr); } .hero-whole { grid-template-columns:1fr; } .hero-score-box { border-right:none; border-bottom:1px solid var(--border); padding-bottom:10px; } }
  .tabs { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px; border-bottom:1px solid var(--border); padding-bottom:9px; }
  .tab { background:transparent; color:var(--muted); border:1px solid transparent; padding:7px 13px; border-radius:7px; cursor:pointer; font-size:12.5px; font-weight:600; }
  .tab.active { background:var(--panel2); color:var(--accent); border-color:#2563eb55; }
  .panel-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(420px, 1fr)); gap:16px; margin-bottom:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:15px 16px; margin-bottom:14px; }
  .card h2 { margin:0 0 10px; font-size:15px; color:#f8fafc; display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .prov-tag { font-size:10.5px; padding:2px 8px; border-radius:999px; background:#1e293b; color:#93c5fd; font-weight:600; }
  .notice { background:#2b1a10; border:1px solid #9a3412; color:#fed7aa; border-radius:9px; padding:10px 14px; margin-bottom:14px; font-size:12.5px; line-height:1.45; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th, td { border-bottom:1px solid var(--border); padding:7px 9px; text-align:left; vertical-align:top; }
  th { color:#93c5fd; font-weight:600; }
  .bar-row { margin-bottom:9px; }
  .bar-head { display:flex; justify-content:space-between; font-size:12px; margin-bottom:3px; }
  .bar-track { height:9px; background:#1e293b; border-radius:999px; overflow:hidden; }
  .bar-fill { height:100%; border-radius:999px; background:var(--accent); }
  .sev { padding:2px 7px; border-radius:6px; font-size:10.5px; font-weight:700; text-transform:uppercase; }
  .sev-high, .sev-critical, .sev-fail { background:#7f1d1d; color:#fecaca; }
  .sev-medium, .sev-warn { background:#78350f; color:#fde68a; }
  .sev-low { background:#0c4a6e; color:#bae6fd; }
  .sev-info { background:#1e293b; color:#93c5fd; }
  .sev-none, .sev-pass { background:#14532d; color:#bbf7d0; }
  .tr-badge { padding:2px 7px; border-radius:6px; font-size:10px; font-weight:700; text-transform:uppercase; }
  .tr-open { background:#1e293b; color:#cbd5e1; }
  .tr-investigating { background:#78350f; color:#fde68a; }
  .tr-resolved { background:#14532d; color:#bbf7d0; }
  .tr-false_positive { background:#312e81; color:#c7d2fe; }
  .tr-actions { display:flex; flex-wrap:wrap; gap:5px; margin-top:6px; }
  .tr-btn { background:#1e293b; color:#cbd5e1; border:1px solid #334155; padding:2px 7px; border-radius:5px; font-size:10.5px; cursor:pointer; }
  .tr-btn:hover { background:#334155; color:#fff; }
  .chart-img { width:100%; border-radius:8px; border:1px solid var(--border); background:#0f172a; }
  .hidden { display:none; }
  code { background:#1e293b; padding:1px 5px; border-radius:4px; font-size:11.5px; color:#bae6fd; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand">
      <h1>Sentinel-AI Unified SOC & Executive Command Center</h1>
      <div class="sub">All 7 Phases in One Screen — Live Telemetry, Graphs, Alerts, Compliance & Verification</div>
    </div>
    <div class="actions">
      <button class="btn btn-primary" id="btnRefresh" onclick="refreshAll()">↻ Refresh Live Data</button>
      <a class="btn" href="/report/pdf" target="_blank">⬇ Executive PDF</a>
      <a class="btn" href="/report/html" target="_blank">📄 Standalone HTML</a>
      <a class="btn" href="https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1" target="_blank">📊 Kibana</a>
      <a class="btn" href="http://127.0.0.1:8002/report" target="_blank">🛡 Phase 5</a>
    </div>
  </div>

  <div class="status-strip" id="statusStrip">Loading live telemetry status...</div>

  <div class="container">
    <div class="hero-whole" id="heroWhole">Loading Sentinel-AI Overall Posture...</div>
    <div class="kpis" id="kpiGrid"></div>

    <!-- IMMEDIATELY VISIBLE ABOVE THE FOLD: GRAPHS + FILTERABLE LIVE ALERTS -->
    <div class="soc-grid">
      <div class="card" style="margin-bottom:0;">
        <h2>Live Visual Analytics & Distribution Graphs <span class="prov-tag">SVG DONUTS + CHARTS</span></h2>
        <div class="donuts-row" id="svgDonuts">Loading live graphs...</div>
        <img id="chartImg" class="chart-img" src="/report/chart.png" alt="Executive Overview Charts" />
      </div>
      <div class="card" style="margin-bottom:0;">
        <h2>Live Unified Alerts Stream <span class="prov-tag" id="feedBadge">ALL SOURCES</span></h2>
        <div class="alert-filters" id="alertFilters">
          <button class="flt-btn active" onclick="setAlertFilter('ALL', this)">All</button>
          <button class="flt-btn" onclick="setAlertFilter('OPEN_ONLY', this)">Open Only</button>
          <button class="flt-btn" onclick="setAlertFilter('HIGH_CRIT', this)">Critical / High</button>
          <button class="flt-btn" onclick="setAlertFilter('NETWORK AI', this)">Network AI</button>
          <button class="flt-btn" onclick="setAlertFilter('INSIDER UEBA', this)">Insider UEBA</button>
          <button class="flt-btn" onclick="setAlertFilter('COMPLIANCE', this)">Compliance</button>
          <button class="flt-btn" onclick="setAlertFilter('CNI HOST', this)">CNI Host</button>
        </div>
        <div class="feed-scroll" id="alertsStream">Loading live alerts...</div>
      </div>
    </div>

    <div class="tabs">
      <button class="tab active" onclick="showTab('overview', this)">Overview & CNI Nodes</button>
      <button class="tab" onclick="showTab('phase3', this)">Phase 3: Network AI</button>
      <button class="tab" onclick="showTab('phase4', this)">Phase 4: Insider UEBA</button>
      <button class="tab" onclick="showTab('phase5', this)">Phase 5: Compliance</button>
      <button class="tab" onclick="showTab('platform', this)">Phases 1–2: Platform & ML</button>
      <button class="tab" onclick="showTab('phase7', this)">Phase 7: Verification</button>
      <button class="tab" onclick="showTab('attack', this)">MITRE ATT&amp;CK</button>
    </div>

    <div id="tab-overview" class="tab-pane">
      <div class="notice" id="provenanceNotice">
        <strong>Data Provenance & Prototype Notice:</strong> Loading disclaimer...
      </div>
      <div class="panel-grid">
        <div class="card">
          <h2>Monitored CNI Nodes (Live Winlogbeat) <span class="prov-tag">sentinel-windows-*</span></h2>
          <table id="cniNodesTable"></table>
        </div>
        <div class="card">
          <h2>Priority Cross-Module Recommendations <span class="prov-tag">ACTIONABLE GAPS</span></h2>
          <div id="recList"></div>
        </div>
      </div>
      <div class="card">
        <h2>Module Health & Provenance Matrix <span class="prov-tag">LIVE ES + ARTIFACTS</span></h2>
        <table id="moduleTable"></table>
      </div>
    </div>

    <div id="tab-phase3" class="tab-pane hidden">
      <div class="panel-grid">
        <div class="card">
          <h2>Network Prediction & Replay Split <span class="prov-tag">LIVE_ELK + REPLAY_TEST</span></h2>
          <div id="p3Bars"></div>
        </div>
        <div class="card">
          <h2>Top Threat Types / Family Hypotheses <span class="prov-tag">sentinel-ml-alerts</span></h2>
          <div id="p3Threats"></div>
        </div>
      </div>
      <div class="card">
        <h2>Recent Network Attack Alerts <span class="prov-tag">LATEST 15</span></h2>
        <table id="p3AlertsTable"></table>
      </div>
    </div>

    <div id="tab-phase4" class="tab-pane hidden">
      <div class="panel-grid">
        <div class="card">
          <h2>Top Risky Users (Role & Baseline UEBA) <span class="prov-tag">sentinel-insider-alerts</span></h2>
          <table id="p4UsersTable"></table>
        </div>
        <div class="card">
          <h2>Verified Model Benchmarks (SPEDIA Real + V3) <span class="prov-tag">CHRONOLOGICAL TEST</span></h2>
          <div id="p4Benchmarks"></div>
        </div>
      </div>
      <div class="card">
        <h2>Top Active Insider Alerts (With Trigger Reasons) <span class="prov-tag">LATEST / HIGHEST RISK</span></h2>
        <table id="p4AlertsTable"></table>
      </div>
    </div>

    <div id="tab-phase5" class="tab-pane hidden">
      <div class="panel-grid">
        <div class="card">
          <h2>Framework Posture (Assessed vs Conservative) <span class="prov-tag">NIST CSF 2.0 & ISO 27001</span></h2>
          <div id="p5Frameworks"></div>
        </div>
        <div class="card">
          <h2>5-Status Distribution (30 Controls) <span class="prov-tag">HONEST SCORING</span></h2>
          <div id="p5Statuses"></div>
        </div>
      </div>
      <div class="card">
        <h2>Prioritized Compliance Gaps <span class="prov-tag">TOP 12 GAPS</span></h2>
        <table id="p5GapsTable"></table>
      </div>
    </div>

    <div id="tab-platform" class="tab-pane hidden">
      <div class="card">
        <h2>Monitored CNI Nodes (Live Winlogbeat Telemetry) <span class="prov-tag">HOST BREAKDOWN</span></h2>
        <table id="cniNodesTable2"></table>
      </div>
      <div class="panel-grid">
        <div class="card">
          <h2>Phase 1 Elasticsearch Index Telemetry <span class="prov-tag">HTTPS VERIFIED</span></h2>
          <table id="p1IndicesTable"></table>
        </div>
        <div class="card">
          <h2>Phase 2 Hybrid ML Governance & Limitations <span class="prov-tag">CICIDS 79 FEATURES</span></h2>
          <div id="p2Gov"></div>
        </div>
      </div>
    </div>

    <div id="tab-attack" class="tab-pane hidden">
      <div class="card">
        <h2>MITRE ATT&amp;CK Technique Coverage <span class="prov-tag">sentinel-ml-alerts + sentinel-insider-alerts</span></h2>
        <div id="attackSummary" style="font-size:12px;color:#94a3b8;margin-bottom:8px;"></div>
        <table id="attackTable"></table>
      </div>
    </div>

    <div id="tab-phase7" class="tab-pane hidden">
      <div class="card">
        <h2>Phase 7 Complete End-to-End Verification Matrix <span class="prov-tag" id="p7VerdictBadge">LOADING</span></h2>
        <div id="p7Summary" style="margin-bottom:12px;font-size:13px;color:#cbd5e1;"></div>
        <table id="p7ChecksTable"></table>
      </div>
    </div>
  </div>

<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = n => (n === null || n === undefined) ? 'N/A' : Number(n).toLocaleString();

let _ALERT_FEED = [];
let _ALERT_FILTER = 'ALL';

function setAlertFilter(flt, btn) {
  _ALERT_FILTER = flt;
  document.querySelectorAll('#alertFilters .flt-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderAlertsStream();
}

function triageLabel(st) {
  const m = {open:'OPEN', investigating:'INVESTIGATING', resolved:'RESOLVED', false_positive:'FALSE POSITIVE'};
  return m[st] || 'OPEN';
}

// Per-analyst token: asked once per browser tab, kept in sessionStorage only (never localStorage/cookies).
// The analyst name recorded for a change comes from the token on the server, not from this page.
function getAnalystToken(forcePrompt) {
  let t = forcePrompt ? '' : (sessionStorage.getItem('sentinelAnalystToken') || '');
  if (!t) {
    t = (window.prompt('Analyst token (from scripts/create_analyst_token.py). Kept for this tab only:', '') || '').trim();
    if (t) sessionStorage.setItem('sentinelAnalystToken', t); else sessionStorage.removeItem('sentinelAnalystToken');
  }
  return t;
}

async function triageAlert(alertId, newStatus) {
  const payload = {alert_id: alertId, status: newStatus};
  if (newStatus === 'resolved' || newStatus === 'false_positive') {
    const note = window.prompt('Justification (min 10 characters) - why is this ' + (newStatus === 'resolved' ? 'resolved' : 'a false positive') + '?', '');
    if (!note || note.trim().length < 10) { window.alert('Not saved: a justification of at least 10 characters is required.'); return; }
    payload.note = note.trim();
  }
  let tok = getAnalystToken(false);
  if (!tok) return;
  const send = t => fetch('/api/alerts/triage', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Sentinel-Token': t}, body: JSON.stringify(payload)});
  let res = await send(tok);
  if (res.status === 401) {
    tok = getAnalystToken(true);
    if (!tok) return;
    res = await send(tok);
    if (res.status === 401) sessionStorage.removeItem('sentinelAnalystToken');
  }
  if (!res.ok) {
    let msg = 'Triage update rejected.';
    try { msg = (await res.json()).error || msg; } catch (e) {}
    window.alert(msg);
    return;
  }
  if (res.ok) {
    await loadSnapshot(false);
    document.getElementById('chartImg').src = '/report/chart.png?t=' + Date.now();
  }
}

function renderAlertsStream() {
  const box = document.getElementById('alertsStream');
  const badge = document.getElementById('feedBadge');
  let items = _ALERT_FEED || [];
  if (_ALERT_FILTER === 'OPEN_ONLY') {
    items = items.filter(x => (x.triage_status || 'open') === 'open' || x.triage_status === 'investigating');
  } else if (_ALERT_FILTER === 'HIGH_CRIT') {
    items = items.filter(x => x.severity === 'high' || x.severity === 'critical');
  } else if (_ALERT_FILTER !== 'ALL') {
    items = items.filter(x => x.source === _ALERT_FILTER);
  }
  badge.textContent = `${_ALERT_FILTER} (${items.length})`;
  if (!items.length) {
    box.innerHTML = '<div style="color:#94a3b8;padding:12px;">No matching alerts for this filter.</div>';
    return;
  }
  box.innerHTML = items.map(f => {
    const st = f.triage_status || 'open';
    const aid = esc(f.alert_id || '');
    return `
    <div class="alert-item sev-border-${esc(f.severity)}" style="${(st==='resolved'||st==='false_positive')?'opacity:0.72;':''}">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:4px;">
        <div><span class="prov-tag">${esc(f.source)}</span> <code>${esc(f.entity)}</code></div>
        <div style="display:flex;gap:5px;align-items:center;">
          <span class="tr-badge tr-${esc(st)}">${esc(triageLabel(st))}</span>
          ${sevBadge(f.severity)}
        </div>
      </div>
      <div style="font-size:12.5px;color:#e2e8f0;margin-bottom:4px;">${esc(f.summary)}</div>
      ${(f.mitre && f.mitre.length) ? `<div style="font-size:11px;margin-bottom:4px;">ATT&amp;CK: ${f.mitre.map(t => `<a href="https://attack.mitre.org/techniques/${esc(t).replace('.', '/')}/" target="_blank" rel="noopener" class="prov-tag" style="text-decoration:none;">${esc(t)}</a>`).join(' ')}</div>` : ''}
      ${(st==='resolved'||st==='false_positive') ? `<div style="font-size:11px;color:${f.triage_justified ? '#86efac' : '#fca5a5'};margin-bottom:4px;">${f.triage_justified ? `Closed by ${esc(f.triage_analyst)}: ${esc(f.triage_note)}` : 'Closed WITHOUT analyst justification - still counted as open in posture score'}</div>` : ''}
      <div style="font-size:11px;color:#94a3b8;display:flex;justify-content:space-between;">
        <span>Source: <code>${esc(f.provenance)}</code></span>
        <span>${esc(f.timestamp)}</span>
      </div>
      <div class="tr-actions">
        <button class="tr-btn" onclick="triageAlert('${aid}', 'investigating')">Ack</button>
        <button class="tr-btn" onclick="triageAlert('${aid}', 'resolved')">Resolve</button>
        <button class="tr-btn" onclick="triageAlert('${aid}', 'false_positive')">FP</button>
        <button class="tr-btn" onclick="triageAlert('${aid}', 'open')">Reopen</button>
      </div>
    </div>`;
  }).join('');
}

function makeSvgDonut(title, entries) {
  const total = entries.reduce((acc, e) => acc + (Number(e.value) || 0), 0);
  const r = 34, cx = 46, cy = 46, circ = 2 * Math.PI * r;
  let offset = 0;
  const arcs = total > 0 ? entries.filter(e => e.value > 0).map(e => {
    const frac = e.value / total;
    const len = frac * circ;
    const seg = `<circle r="${r}" cx="${cx}" cy="${cy}" fill="transparent" stroke="${e.color}" stroke-width="12" stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})" />`;
    offset += len;
    return seg;
  }).join('') : `<circle r="${r}" cx="${cx}" cy="${cy}" fill="transparent" stroke="#334155" stroke-width="12" />`;

  const legend = entries.map(e => `<div><span class="legend-dot" style="background:${e.color};"></span>${esc(e.label)}: <strong>${fmt(e.value)}</strong></div>`).join('');
  return `<div class="donut-card">
    <div class="donut-title">${esc(title)}</div>
    <svg width="92" height="92" viewBox="0 0 92 92">
      <circle r="${r}" cx="${cx}" cy="${cy}" fill="transparent" stroke="#1e293b" stroke-width="12" />
      ${arcs}
      <text x="${cx}" y="${cy + 4}" text-anchor="middle" fill="#f8fafc" font-size="13" font-weight="700">${fmt(total)}</text>
    </svg>
    <div class="donut-legend">${legend}</div>
  </div>`;
}

function showTab(name, btn) {
  document.querySelectorAll('.tab-pane').forEach(el => el.classList.add('hidden'));
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  document.getElementById('tab-' + name).classList.remove('hidden');
  btn.classList.add('active');
}

function sevBadge(sev) {
  const s = String(sev || 'none').toLowerCase();
  return `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
}

function barRows(obj, maxVal, colorFn) {
  const entries = Object.entries(obj || {});
  if (!entries.length) return '<div style="color:#94a3b8;">No records yet.</div>';
  const mx = maxVal || Math.max(...entries.map(e => Number(e[1]) || 0), 1);
  return entries.map(([k, v]) => {
    const pct = Math.min(100, Math.round((Number(v) / mx) * 100));
    const col = colorFn ? colorFn(k) : '#38bdf8';
    return `<div class="bar-row"><div class="bar-head"><span>${esc(k)}</span><strong>${fmt(v)}</strong></div><div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col};"></div></div></div>`;
  }).join('');
}

function render(data) {
  const ph = data.platform_health || {};
  const nd = data.network_detection || {};
  const iu = data.insider_ueba || {};
  const cp = data.compliance_posture || {};
  const ex = data.executive_summary || {};
  const ov = cp.overall || {};
  const probes = ph.service_probes || {};

  // Status strip
  const pill = (label, ok, sub) => `<span class="pill"><span class="dot ${ok ? 'ok' : 'off'}"></span>${esc(label)}: ${esc(sub)}</span>`;
  const cniHosts = ph.monitored_cni_hosts || [];
  const localNode = cniHosts.find(h => h.is_local_node);
  document.getElementById('statusStrip').innerHTML = [
    pill('Elasticsearch', ph.es_reachable, ph.es_reachable ? `ES ${ph.es_version} (TLS OK)` : 'Offline'),
    pill('Kibana', ph.kibana_reachable, ph.kibana_reachable ? (ph.kibana_status || 'Online') : 'Offline'),
    pill('Winlogbeat CNI Node', Boolean(localNode), localNode ? `${localNode.host} LIVE (${fmt(localNode.events)})` : `${ph.local_cni_host || 'Local'} Pending`),
    pill('Phase 3 API (8000)', probes.phase3_inference_api?.reachable, probes.phase3_inference_api?.reachable ? 'Ready' : 'On-Demand / Stopped'),
    pill('Phase 5 API (8002)', probes.phase5_compliance_api?.reachable, probes.phase5_compliance_api?.reachable ? 'Ready' : 'Offline'),
    `<span style="margin-left:auto;">Last Updated UTC: <code>${esc(data.metadata?.generated_utc)}</code></span>`
  ].join('');

  // As-a-Whole Hero Posture Panel
  const up = ex.unified_posture || {};
  const riskLvl = String(up.active_threat_risk_level || 'MODERATE').toUpperCase();
  const riskClass = riskLvl === 'HIGH' ? 'sev-high' : (riskLvl === 'MODERATE' ? 'sev-medium' : 'sev-none');
  const tc = up.triage_counts || {};
  const penaltiesHtml = (up.penalties && up.penalties.length)
    ? `<div style="font-size:11px;color:#fca5a5;margin-top:6px;">Penalties (-${esc(up.total_penalty_points)}): ${up.penalties.map(pn => `${esc(pn.reason)} (-${esc(pn.points)})`).join(' | ')}</div>`
    : `<div style="font-size:11px;color:#86efac;margin-top:6px;">No active posture penalties.</div>`;
  const pillarsHtml = (up.pillar_scores || []).map(p => {
    const pct = Math.min(100, Math.round(Number(p.score) || 0));
    const col = pct >= 85 ? '#22c55e' : (pct >= 70 ? '#38bdf8' : '#f59e0b');
    return `<div class="pillar-card">
      <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px;"><strong>${esc(p.name)}</strong><span>${esc(p.score)}/100 <span style="color:#94a3b8;">(${Math.round((p.weight||0)*100)}%)</span></span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col};"></div></div>
      <div style="font-size:11px;color:#94a3b8;margin-top:4px;">${esc(p.detail)}</div>
    </div>`;
  }).join('');
  document.getElementById('heroWhole').innerHTML = `
    <div class="hero-score-box">
      <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:#93c5fd;">Security Posture Score</div>
      <div class="hero-num">${esc(up.overall_score ?? 'N/A')}</div>
      <div class="hero-grade">Grade ${esc(up.grade || '?')} · ${esc(up.status_label || '')}</div>
      <div style="margin-top:7px;display:flex;justify-content:center;gap:6px;flex-wrap:wrap;">
        <span class="sev ${riskClass}">Risk: ${esc(riskLvl)}</span>
        <span class="pill" style="font-size:10.5px;padding:2px 8px;">Ops Health: <strong>${esc(up.operational_health_score ?? 'N/A')}/100</strong></span>
      </div>
      <div style="font-size:11px;color:#94a3b8;margin-top:6px;">Triage: Open ${fmt(tc.open||0)} · Ack ${fmt(tc.investigating||0)} · Resolved ${fmt((tc.resolved||0)+(tc.false_positive||0))}</div>
    </div>
    <div>
      <div class="pillars-grid">${pillarsHtml}</div>
      ${penaltiesHtml}
      <div style="font-size:11px;color:#64748b;margin-top:4px;">Formula: <code>${esc(up.formula)}</code></div>
      ${(up.pillars_excluded_unknown && up.pillars_excluded_unknown.length) ? `<div style="font-size:11px;color:#fbbf24;margin-top:4px;">Partial score (${esc(up.score_completeness_pct)}% of weight available): ${esc(up.pillars_excluded_unknown.join(', '))} unknown.</div>` : ''}
      ${up.sensitivity ? `<div style="font-size:11px;color:#94a3b8;margin-top:4px;">Sensitivity (each constant ±${esc(up.sensitivity.delta_pct)}%): score ${esc(up.sensitivity.min_score)}–${esc(up.sensitivity.max_score)}, grades ${esc((up.sensitivity.grades_observed||[]).join('/'))}${up.sensitivity.grade_stable ? ' (stable)' : ''}. Most influential: ${esc((up.sensitivity.most_influential||[]).slice(0,3).map(r => r.parameter).join(', '))}.</div>` : ''}
      ${up.triage_integrity ? `<div style="font-size:11px;color:#94a3b8;margin-top:4px;">Triage integrity: ${esc(up.triage_integrity.closures_counted)} justified closure(s) counted, ${esc(up.triage_integrity.closures_ignored_unjustified)} unjustified ignored.</div>` : ''}
    </div>`;

  // MITRE ATT&CK coverage tab
  const ac = data.attack_coverage || {};
  document.getElementById('attackSummary').innerHTML = `${esc(ac.note || '')}<br>Techniques observed: <strong>${fmt(ac.techniques_observed || 0)}</strong> · Tactics: ${esc((ac.tactics_observed || []).join(', ') || 'none')} · Network alert docs tagged: ${fmt(ac.network_alert_docs_tagged || 0)} (includes replay tests) · Insider alerts tagged: ${fmt(ac.insider_alerts_tagged || 0)}/${fmt(ac.insider_alerts_total || 0)}`;
  document.getElementById('attackTable').innerHTML = '<tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Network alerts</th><th>Insider alerts</th><th>Confidence</th><th>ICS analogue (CNI context)</th></tr>' +
    ((ac.techniques || []).map(t => `<tr><td><a href="https://attack.mitre.org/techniques/${esc(t.id).replace('.', '/')}/" target="_blank" rel="noopener"><code>${esc(t.id)}</code></a></td><td>${esc(t.name)}</td><td>${esc(t.tactic)}</td><td>${fmt(t.network_alerts)}</td><td>${fmt(t.insider_alerts)}</td><td>${esc(t.confidence)}</td><td>${esc(t.ics_analogue || '')}</td></tr>`).join('') || '<tr><td colspan="7" style="color:#94a3b8;">No tagged alerts yet.</td></tr>');

  // KPI cards
  const atk = nd.prediction_counts?.ATTACK || 0;
  const rpl = nd.test_run_counts?.true || 0;
  document.getElementById('kpiGrid').innerHTML = `
    <div class="kpi"><div class="label">Phase 1 Telemetry</div><div class="val">${fmt(ph.total_telemetry_events)}</div><div class="meta">Windows + Auth + AI Alerts in ELK</div></div>
    <div class="kpi"><div class="label">Phase 3 Network Attacks</div><div class="val" style="color:#f87171;">${fmt(atk)}</div><div class="meta">Of ${fmt(nd.total_docs)} ML flows (${fmt(rpl)} tagged test_run)</div></div>
    <div class="kpi"><div class="label">Phase 4 Insider Alerts</div><div class="val" style="color:#fbbf24;">${fmt(iu.active_alerts_count)}</div><div class="meta">Of ${fmt(iu.total_docs)} scored UEBA sessions</div></div>
    <div class="kpi"><div class="label">Phase 5 Compliance Posture</div><div class="val" style="color:#34d399;">${esc(ov.assessed_compliance_pct)}%</div><div class="meta">Conservative: ${esc(ov.conservative_readiness_pct)}% | Coverage: ${esc(ov.evidence_coverage_pct)}%</div></div>
  `;

  document.getElementById('provenanceNotice').innerHTML = `<strong>Prototype & Data Provenance Notice:</strong> ${esc(cp.disclaimer)} <br/><span style="color:#fde68a;">Replay flows (<code>test_run=true</code>), synthetic UEBA batches, and <code>Insufficient evidence</code> manual controls are separated from live telemetry.</span>`;

  // Live SVG Donut Graphs + Filterable Alerts Stream (Above the Fold)
  const pred = nd.prediction_counts || {};
  const inSev = iu.severity_counts || {};
  const compSt = cp.status_counts || {};
  document.getElementById('svgDonuts').innerHTML = [
    makeSvgDonut('Phase 3: Network AI', [
      { label: 'ATTACK', value: pred.ATTACK || 0, color: '#ef4444' },
      { label: 'BENIGN', value: pred.BENIGN || 0, color: '#22c55e' },
    ]),
    makeSvgDonut('Phase 4: Insider UEBA', [
      { label: 'High', value: inSev.high || 0, color: '#ef4444' },
      { label: 'Medium', value: inSev.medium || 0, color: '#f59e0b' },
      { label: 'Low', value: inSev.low || 0, color: '#38bdf8' },
      { label: 'None', value: inSev.none || 0, color: '#22c55e' },
    ]),
    makeSvgDonut('Phase 5: Compliance', [
      { label: 'Compliant', value: compSt['Compliant'] || 0, color: '#22c55e' },
      { label: 'Partial', value: compSt['Partially compliant'] || 0, color: '#f59e0b' },
      { label: 'Non-Comp', value: compSt['Non-compliant'] || 0, color: '#ef4444' },
      { label: 'N/A', value: compSt['Not applicable'] || 0, color: '#64748b' },
    ]),
  ].join('');

  _ALERT_FEED = ex.unified_threat_feed || [];
  renderAlertsStream();

  document.getElementById('moduleTable').innerHTML =
    '<thead><tr><th>Module</th><th>Status</th><th>Observed Metrics</th><th>Data Provenance</th></tr></thead><tbody>' +
    (ex.module_statuses || []).map(m => `<tr><td><strong>${esc(m.phase)}</strong></td><td><span class="prov-tag">${esc(m.status)}</span></td><td>${esc(m.metric)}</td><td><code>${esc(m.provenance)}</code></td></tr>`).join('') +
    '</tbody>';

  const cniTableHtml =
    '<thead><tr><th>CNI Hostname</th><th>Node Role</th><th>Windows Events</th><th>Active Channels</th><th>Latest Event (UTC)</th></tr></thead><tbody>' +
    (cniHosts.length ? cniHosts.map(h => `<tr><td><strong><code>${esc(h.host)}</code></strong></td><td><span class="sev ${h.is_local_node ? 'sev-none' : 'sev-low'}">${h.is_local_node ? 'LIVE THIS PC' : 'HISTORICAL NODE'}</span></td><td><strong>${fmt(h.events)}</strong></td><td>${esc((h.channels||[]).join(', '))}</td><td>${esc(h.latest_timestamp)}</td></tr>`).join('') : '<tr><td colspan="5">No Winlogbeat hosts indexed yet.</td></tr>') +
    '</tbody>';
  document.getElementById('cniNodesTable').innerHTML = cniTableHtml;
  document.getElementById('cniNodesTable2').innerHTML = cniTableHtml;

  document.getElementById('recList').innerHTML = (ex.recommendations || []).map(r => `
    <div style="border-left:3px solid ${r.priority==='HIGH'?'#ef4444':'#f59e0b'};padding:8px 12px;margin-bottom:10px;background:#111c33;border-radius:0 6px 6px 0;">
      <div style="font-size:12px;font-weight:700;color:${r.priority==='HIGH'?'#fca5a5':'#fde68a'};">[${esc(r.priority)}] ${esc(r.area)}</div>
      <div style="font-size:13px;margin-top:3px;">${esc(r.action)}</div>
    </div>`).join('');

  // Phase 3
  document.getElementById('p3Bars').innerHTML =
    '<div style="margin-bottom:12px;font-size:12px;color:#94a3b8;">Prediction Counts</div>' +
    barRows(nd.prediction_counts, nd.total_docs, k => k === 'ATTACK' ? '#ef4444' : '#22c55e') +
    '<div style="margin:14px 0 8px;font-size:12px;color:#94a3b8;">Replay Tag Separation (test_run)</div>' +
    barRows(nd.test_run_counts, nd.total_docs, k => k === 'true' ? '#38bdf8' : '#64748b');

  document.getElementById('p3Threats').innerHTML = barRows(nd.threat_type_counts, null, k => k.toUpperCase() === 'BENIGN' ? '#22c55e' : '#f97316');

  document.getElementById('p3AlertsTable').innerHTML =
    '<thead><tr><th>Timestamp</th><th>Flow ID</th><th>Prediction</th><th>Threat / Family</th><th>Severity</th><th>Risk</th><th>Replay?</th></tr></thead><tbody>' +
    (nd.recent_attacks || []).map(a => `<tr><td>${esc(a.timestamp)}</td><td><code>${esc(a.flow_id)}</code></td><td>${esc(a.prediction)}</td><td>${esc(a.threat_type)}</td><td>${sevBadge(a.severity)}</td><td>${esc(a.risk_score)}</td><td>${a.test_run ? '<code>test_run</code>' : 'capture'}</td></tr>`).join('') +
    '</tbody>';

  // Phase 4
  document.getElementById('p4UsersTable').innerHTML =
    '<thead><tr><th>User</th><th>Sessions</th><th>Alerts</th><th>Max Risk</th><th>Avg Risk</th></tr></thead><tbody>' +
    (iu.top_risky_users || []).map(u => `<tr><td><code>${esc(u.user)}</code></td><td>${fmt(u.sessions)}</td><td><strong>${fmt(u.alerts)}</strong></td><td>${esc(u.max_risk)}</td><td>${esc(u.avg_risk)}</td></tr>`).join('') +
    '</tbody>';

  const sp = iu.benchmarks?.track_a_spedia_real || {};
  const v3 = iu.benchmarks?.track_b_sentinel_v3_synthetic || {};
  document.getElementById('p4Benchmarks').innerHTML = `
    <div style="margin-bottom:12px;"><strong>Track A — Real Public SPEDIA 2025 (Zenodo 15495572)</strong><br/>
      Acc: <code>${((sp.accuracy||0)*100).toFixed(2)}%</code> | Prec: <code>${((sp.precision||0)*100).toFixed(2)}%</code> | Rec: <code>${((sp.recall||0)*100).toFixed(2)}%</code> | F1: <code>${sp.f1 ?? 'N/A'}</code> | FPR: <code>${((sp.fpr||0)*100).toFixed(2)}%</code> | ROC-AUC: <code>${sp.roc_auc ?? 'N/A'}</code>
    </div>
    <div style="margin-bottom:12px;"><strong>Track B — Sentinel-AI V3 (10-Feature Dual Baselines)</strong><br/>
      Acc: <code>${((v3.accuracy||0)*100).toFixed(2)}%</code> | Prec: <code>${((v3.precision||0)*100).toFixed(2)}%</code> | Rec: <code>${((v3.recall||0)*100).toFixed(2)}%</code> | F1: <code>${v3.f1 ?? 'N/A'}</code> | FPR: <code>${((v3.fpr||0)*100).toFixed(2)}%</code> | ROC-AUC: <code>${v3.roc_auc ?? 'N/A'}</code>
    </div>
    <ul style="margin:6px 0 0 18px;font-size:12px;color:#cbd5e1;">${(iu.limitations||[]).map(l=>`<li>${esc(l)}</li>`).join('')}</ul>`;

  document.getElementById('p4AlertsTable').innerHTML =
    '<thead><tr><th>User</th><th>Role</th><th>Risk Score</th><th>Severity</th><th>Trigger Reasons</th><th>Dataset</th></tr></thead><tbody>' +
    (iu.recent_alerts || []).map(a => `<tr><td><code>${esc(a.user)}</code></td><td>${esc(a.role)}</td><td><strong>${esc(a.risk_score)}</strong></td><td>${sevBadge(a.severity)}</td><td>${esc((a.reasons||[]).join('; '))}</td><td><code>${esc(a.dataset)}</code></td></tr>`).join('') +
    '</tbody>';

  // Phase 5
  const fwHtml = Object.entries(cp.framework_scores || {}).map(([fw, s]) => `
    <div style="margin-bottom:14px;">
      <div style="font-weight:700;margin-bottom:4px;">${esc(fw)} <span style="color:#94a3b8;font-weight:400;">(${s.assessed_controls}/${s.applicable_controls} assessed)</span></div>
      ${barRows({'Assessed Compliance %': s.assessed_compliance_pct || 0, 'Conservative Readiness %': s.conservative_readiness_pct || 0}, 100, k => k.startsWith('Assessed') ? '#38bdf8' : '#a855f7')}
    </div>`).join('');
  document.getElementById('p5Frameworks').innerHTML = fwHtml;

  const stColors = {'Compliant':'#22c55e','Partially compliant':'#f59e0b','Non-compliant':'#ef4444','Insufficient evidence':'#64748b','Not applicable':'#94a3b8'};
  document.getElementById('p5Statuses').innerHTML = barRows(cp.status_counts, 30, k => stColors[k] || '#38bdf8');

  document.getElementById('p5GapsTable').innerHTML =
    '<thead><tr><th>ID</th><th>Framework</th><th>Control</th><th>Status</th><th>Severity</th><th>Recommended Action</th></tr></thead><tbody>' +
    (cp.prioritized_gaps || []).map(g => `<tr><td><code>${esc(g.control_id)}</code></td><td>${esc(g.framework)}</td><td>${esc(g.control)}</td><td>${esc(g.status)}</td><td>${sevBadge(g.severity)}</td><td>${esc(g.remediation)}</td></tr>`).join('') +
    '</tbody>';

  // Phase 1 & 2
  document.getElementById('p1IndicesTable').innerHTML =
    '<thead><tr><th>Index Pattern</th><th>Live Document Count</th></tr></thead><tbody>' +
    Object.entries(ph.index_counts || {}).map(([k, v]) => `<tr><td><code>${esc(k)}</code></td><td><strong>${fmt(v)}</strong></td></tr>`).join('') +
    '</tbody>';

  const gov = data.ml_governance || {};
  const dm = gov.dev_test_metrics || {};
  document.getElementById('p2Gov').innerHTML = `
    <div style="font-size:13px;margin-bottom:8px;"><strong>${esc(gov.model_family)}</strong></div>
    <div style="font-size:12.5px;color:#cbd5e1;margin-bottom:10px;">Features: <code>${esc(gov.feature_count)}</code> | Weights: <code>${esc(JSON.stringify(gov.weights))}</code> | Threshold: <code>${esc(Number(gov.threshold||0).toFixed(6))}</code></div>
    <div style="font-size:12.5px;margin-bottom:10px;">Dev Test (${fmt(dm.rows)} rows): Accuracy <code>${((dm.accuracy||0)*100).toFixed(2)}%</code> | Macro-F1 <code>${Number(dm.macro_f1||0).toFixed(4)}</code> | FPR <code>${((dm.false_positive_rate||0)*100).toFixed(2)}%</code></div>
    <ul style="margin:6px 0 0 18px;font-size:12px;color:#fca5a5;">${(gov.known_limitations||[]).map(l=>`<li>${esc(l)}</li>`).join('')}</ul>`;

  // Phase 7 Verification Scorecard
  const v7 = data.verification_scorecard || {};
  const v7c = v7.check_counts || {};
  document.getElementById('p7VerdictBadge').textContent = v7.verdict || 'UNAVAILABLE';
  document.getElementById('p7Summary').innerHTML = v7.available
    ? `Last Run UTC: <code>${esc(v7.generated_utc)}</code> | Runtime: <code>${esc(v7.total_eval_seconds)}s</code> | <strong>PASS=${fmt(v7c.PASS)}</strong> · <strong>WARN=${fmt(v7c.WARN)}</strong> · <strong>FAIL=${fmt(v7c.FAIL)}</strong>`
    : 'Run <code>verify_all_phases.ps1</code> to populate Phase 7 live verification results.';
  document.getElementById('p7ChecksTable').innerHTML =
    '<thead><tr><th>Phase</th><th>Check</th><th>Status</th><th>Latency</th><th>Observed Evidence</th></tr></thead><tbody>' +
    (v7.checks || []).map(c => `<tr><td><strong>${esc(c.phase)}</strong></td><td>${esc(c.check)}</td><td><span class="sev sev-${esc(String(c.status||'').toLowerCase())}">${esc(c.status)}</span></td><td>${c.latency_ms == null ? '—' : esc(c.latency_ms) + ' ms'}</td><td>${esc(c.detail)}</td></tr>`).join('') +
    '</tbody>';
}

async function loadSnapshot(refresh = false) {
  const res = await fetch(refresh ? '/api/snapshot?refresh=1' : '/api/snapshot');
  const data = await res.json();
  render(data);
  if (refresh) {
    document.getElementById('chartImg').src = '/report/chart.png?t=' + Date.now();
  }
}

async function refreshAll() {
  const btn = document.getElementById('btnRefresh');
  btn.disabled = true;
  btn.textContent = 'Refreshing...';
  try {
    await fetch('/api/report/generate', { method: 'POST' });
    await loadSnapshot(true);
  } finally {
    btn.disabled = false;
    btn.textContent = '↻ Refresh Live Data';
  }
}

loadSnapshot(false);
</script>
</body>
</html>"""


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, obj: Any) -> None:
        self._send_bytes(status, "application/json; charset=utf-8", json.dumps(obj, indent=2).encode("utf-8"))

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self._send_bytes(200, "text/html; charset=utf-8", DASHBOARD_HTML.encode("utf-8"))
            return

        if path == "/health":
            # Never blocks on a refresh: reads the cached snapshot pointer only.
            snap = _REFRESHER.current()
            if snap is None:
                self._send_json(503, {"status": "starting", "service": "sentinel-dashboard", "refreshing": _REFRESHER.refreshing})
                return
            _maybe_retry_degraded(snap)
            self._send_json(
                200,
                {
                    "status": "ready",
                    "service": "sentinel-dashboard",
                    "port": int(os.environ.get("PORT", "8080")),
                    "es_reachable": snap.get("platform_health", {}).get("es_reachable"),
                    "kibana_reachable": snap.get("platform_health", {}).get("kibana_reachable"),
                    "last_generated_utc": snap.get("metadata", {}).get("generated_utc"),
                    "refreshing": _REFRESHER.refreshing,
                    "last_refresh_seconds": _REFRESHER.last_duration_s,
                    "last_refresh_error": _REFRESHER.last_error,
                },
            )
            return

        if path == "/api/snapshot":
            qs = parse_qs(parsed.query)
            force = qs.get("refresh", ["0"])[0] in ("1", "true", "yes")
            snap, fresh = get_snapshot(force)
            if force:
                # Fresh data if the refresh finished within the wait budget; otherwise the cached
                # snapshot, flagged so the client knows a refresh is still running.
                snap = dict(snap)
                snap["refresh_status"] = {"fresh": fresh, "refreshing": _REFRESHER.refreshing,
                                          "wait_budget_s": REFRESH_WAIT_SECONDS, "last_error": _REFRESHER.last_error}
                if not fresh:
                    snap["refreshing"] = True
            self._send_json(200, snap)
            return

        file_routes = {
            "/report/html": (REPORTS_DIR / "executive_security_report.html", "text/html; charset=utf-8", None),
            "/report/pdf": (
                REPORTS_DIR / "executive_security_report.pdf",
                "application/pdf",
                {"Content-Disposition": 'inline; filename="sentinel_ai_executive_report.pdf"'},
            ),
            "/report/md": (REPORTS_DIR / "executive_security_report.md", "text/markdown; charset=utf-8", None),
            "/report/chart.png": (REPORTS_DIR / "executive_overview_charts.png", "image/png", None),
        }
        if path in file_routes:
            fpath, ctype, headers = file_routes[path]
            if not fpath.exists():
                refresh_and_generate()
            if not fpath.exists():
                self._send_json(404, {"error": f"Report artifact missing: {fpath.name}"})
                return
            self._send_bytes(200, ctype, fpath.read_bytes(), headers)
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/alerts/triage":
            length = int(self.headers.get("Content-Length", "0") or 0)
            try:
                raw = self.rfile.read(length).decode("utf-8", errors="ignore") if length > 0 else "{}"
                body = json.loads(raw or "{}")
            except json.JSONDecodeError:
                audit_attempt(REPORTS_DIR, result="rejected_bad_json", http_status=400, analyst="",
                              client_ip=str(self.client_address[0] if self.client_address else ""),
                              reason="Invalid JSON body")
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            client_ip = str(self.client_address[0] if self.client_address else "")
            if not isinstance(body, dict):
                body = {}
            req_alert = str(body.get("alert_id") or "")[:64]
            req_status = str(body.get("status") or "")[:32]

            def _reject(code: int, result: str, msg: str, analyst: str = "") -> None:
                audit_attempt(REPORTS_DIR, result=result, http_status=code, analyst=analyst,
                              client_ip=client_ip, alert_id=req_alert, requested_status=req_status, reason=msg)
                self._send_json(code, {"error": msg})

            analysts = active_analysts()
            if not analysts:
                _reject(503, "refused_no_analysts_configured",
                        "Triage writes are disabled: no analyst tokens are configured. "
                        "Create one with: python scripts/create_analyst_token.py --name \"<your name>\"")
                return
            presented = self.headers.get(TOKEN_HEADER, "")
            if not presented:
                _reject(401, "rejected_missing_token", f"Analyst token required ({TOKEN_HEADER} header).")
                return
            analyst_name = authenticate(presented, analysts)
            if not analyst_name:
                _reject(401, "rejected_invalid_token", "Invalid or revoked analyst token.")
                return
            try:
                entry = save_triage_entry(
                    REPORTS_DIR,
                    alert_id=req_alert,
                    status=req_status,
                    note=str(body.get("note") or ""),
                    analyst=analyst_name,  # identity comes from the token, never from request text
                    client=client_ip,
                    audit_extra={"event": "triage_change", "result": "success", "http_status": 200,
                                 "client_ip": client_ip, "auth": "analyst_token"},
                )
            except ValueError as exc:
                _reject(400, "rejected_validation", str(exc), analyst=analyst_name)
                return
            snap = refresh_and_generate()
            self._send_json(
                200,
                {
                    "status": "ok",
                    "alert_id": entry["alert_id"],
                    "triage_status": entry["status"],
                    "analyst": entry["analyst"],
                    "unified_posture": snap["executive_summary"]["unified_posture"],
                },
            )
            return

        if parsed.path == "/api/report/generate":
            snap = refresh_and_generate()
            self._send_json(
                200,
                {
                    "status": "ok",
                    "generated_utc": snap["metadata"]["generated_utc"],
                    "total_telemetry_events": snap["platform_health"]["total_telemetry_events"],
                    "compliance_overall": snap["compliance_posture"]["overall"],
                },
            )
            return
        self._send_json(404, {"error": "Not found"})


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    _REFRESHER.request(wait=True, timeout=None)  # first snapshot before serving
    server = ThreadingHTTPServer(("0.0.0.0", port), DashboardHandler)
    server.daemon_threads = True
    print(f"Sentinel-AI Phase 6 Unified Dashboard listening on http://0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
