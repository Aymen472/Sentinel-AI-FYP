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

from aggregator import PHASE6_ROOT, TriageStateError, collect_unified_snapshot, evidence_for, save_triage_entry  # noqa: E402
from analyst_auth import TOKEN_HEADER, active_analysts, audit_attempt, authenticate  # noqa: E402
from report_generator import generate_all_reports  # noqa: E402
from snapshot_refresher import SnapshotRefresher  # noqa: E402
from aggregator import _es_request, discover_paths, load_elastic_credentials  # noqa: E402
from alert_stream import INGEST_HEADER, AlertWatcher, check_ingest  # noqa: E402
from notifier import Notifier  # noqa: E402
from playbooks import CaseManager, CaseStore, load_playbooks  # noqa: E402
import cni_client  # noqa: E402  (industrial detector on the simulated plant, read-only, never scored)
import db_demo_client  # noqa: E402  (citizen database demo, made-up data, read-only, never scored)
import soc_views  # noqa: E402  (read-only data for Settings, Activity log, Report history, Evidence per computer)

# Professional Cybersecurity Assessment & AI Auditing Report (time-range PDF). Optional: if its PDF library is
# missing the endpoint answers 503 and the rest of the dashboard keeps working.
_ASSESS_IMPORT_ERROR = ""
try:
    from assessment_data import QUICK_RANGES, RangeError  # noqa: E402
    from generate_assessment_report import generate as generate_assessment  # noqa: E402
except Exception as _aexc:  # pragma: no cover
    generate_assessment = None  # type: ignore
    QUICK_RANGES = {}  # type: ignore
    RangeError = ValueError  # type: ignore
    _ASSESS_IMPORT_ERROR = f"{type(_aexc).__name__}: {_aexc}"
try:
    from chatbot import chat as chat_answer  # noqa: E402  (read-only AI security chatbot)
except Exception:  # pragma: no cover
    chat_answer = None  # type: ignore
try:
    from alert_explainer import explain_alert  # noqa: E402  (per-alert AI explainer, read-only)
except Exception:  # pragma: no cover
    explain_alert = None  # type: ignore
try:
    import alert_investigator  # noqa: E402  (read-only investigation agent: Gemini/Claude planner, rule-based fallback)
    import claude_chat  # noqa: E402
    import llm_ollama  # noqa: E402
except Exception:  # pragma: no cover
    alert_investigator = claude_chat = llm_ollama = None  # type: ignore
_ASSESS_LOCK = threading.Lock()  # one report at a time (CPU-heavy); a second request gets 429

REPORTS_DIR = Path(os.environ.get("PHASE6_REPORTS_OUT", str(PHASE6_ROOT / "reports")))
# How long a caller asking for fresh data (?refresh=1, POST /api/report/generate, triage) waits for
# the background refresh before it gets the cached snapshot back with refreshing=true instead.
REFRESH_WAIT_SECONDS = float(os.environ.get("SNAPSHOT_REFRESH_WAIT_SECONDS", "75"))
DEGRADED_RETRY_SECONDS = 60.0
# Auto-refresh (?refresh=async): a background refresh starts only when the cached snapshot is older than this.
AUTO_REFRESH_MIN_AGE_SECONDS = float(os.environ.get("SNAPSHOT_AUTO_REFRESH_SECONDS", "15"))
SSE_KEEPALIVE_SECONDS = float(os.environ.get("SSE_KEEPALIVE_SECONDS", "15"))
_WATCHER: Optional[AlertWatcher] = None
_NOTIFIER: Optional[Notifier] = None
# SOAR-lite (dry-run only): playbooks are read from config (mounted read-only), cases persist in reports/.
PLAYBOOKS_FILE = Path(os.environ.get("SENTINEL_PLAYBOOKS_FILE", str(PHASE6_ROOT / "config" / "playbooks.json")))
_CASES: Optional[CaseStore] = None
_CASE_MANAGER: Optional[CaseManager] = None

# ---------------------------------------------------------------- Policy Compliance Module (separate from Phase 5)
# Code lives in policy-module/src (mounted read-only into the container at /app/policy-module/src).
_POLICY_IMPORT_ERROR = ""
for _cand in (os.environ.get("SENTINEL_POLICY_SRC", ""), str(SRC_DIR.parents[0] / "policy-module" / "src"),
              str(SRC_DIR.parents[1] / "policy-module" / "src")):
    if _cand and Path(_cand).is_dir() and _cand not in sys.path:
        sys.path.insert(0, _cand)
        break
try:
    import evaluator as policy_evaluator  # noqa: E402
    import extractor as policy_extractor  # noqa: E402
    from rules import PolicyStore  # noqa: E402
except Exception as _exc:  # module absent: policy endpoints answer 503, dashboard keeps working
    policy_evaluator = policy_extractor = None  # type: ignore
    PolicyStore = None  # type: ignore
    _POLICY_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"
_POLICY_STORE = PolicyStore() if PolicyStore else None
POLICY_RULE_PATH = "/api/policy/rules/"
# Bundled DEMO policy (fictional "Sentinel Lab"), loaded only when an analyst clicks "Load SAMPLE policy (demo)".
POLICY_SAMPLE_CANDIDATES = [Path(p) for p in (
    os.environ.get("SENTINEL_POLICY_SAMPLE", ""),
    "/app/policy-module/samples/sample_policy_sentinel_lab.docx",
    str(SRC_DIR.parents[1] / "policy-module" / "samples" / "sample_policy_sentinel_lab.docx"),
    str(SRC_DIR.parents[1] / "docs" / "sample_policy_sentinel_lab.docx")) if p]


# Report artifacts (PDF/HTML/MD/PNG) are CPU-heavy. Auto-refresh (every 15 s from open pages) only re-collects the
# live data; reports are regenerated when explicitly asked for (triage, POST /api/report/generate,
# ?refresh=1) or at most every REPORT_REGEN_SECONDS. This keeps the real-time alert watcher responsive.
REPORT_REGEN_SECONDS = float(os.environ.get("REPORT_REGEN_SECONDS", "600"))
_REPORTS_REQUESTED = threading.Event()
_LAST_REPORT_MONO = [0.0]


def _build_snapshot() -> Dict[str, Any]:
    """Query live ES/reports across Phases 1-5 and regenerate report artifacts when due (worker thread)."""
    snap = collect_unified_snapshot()
    if _REPORTS_REQUESTED.is_set() or (time.monotonic() - _LAST_REPORT_MONO[0]) >= REPORT_REGEN_SECONDS:
        _REPORTS_REQUESTED.clear()
        generate_all_reports(snap, REPORTS_DIR)
        _LAST_REPORT_MONO[0] = time.monotonic()
    return snap


# Single-flight background refresher: /health and cached reads never wait for ES collection or PDF generation.
_REFRESHER = SnapshotRefresher(lambda: _build_snapshot())


def refresh_and_generate() -> Dict[str, Any]:
    """Request a refresh and wait (bounded) for it; returns the newest snapshot available."""
    _REPORTS_REQUESTED.set()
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


def request_auto_refresh() -> bool:
    """Non-blocking: start a background refresh if the cached snapshot is stale and none is running."""
    if _REFRESHER.refreshing:
        return False
    if (time.monotonic() - _REFRESHER.last_refresh_mono) < AUTO_REFRESH_MIN_AGE_SECONDS:
        return False
    _REFRESHER.request(wait=False)
    return True


def _es_context() -> Tuple[str, Tuple[str, str], Optional[str]]:
    paths = discover_paths()
    in_docker = Path("/.dockerenv").exists()
    es = os.environ.get("ELASTICSEARCH_URL", "https://elasticsearch:9200" if in_docker else "https://127.0.0.1:9200")
    user, password = load_elastic_credentials(paths["phase1"])  # read-only dashboard account
    return es.rstrip("/"), (user, password), (str(paths["ca_path"]) if paths["ca_path"] else None)


def _console_view(path: str) -> Dict[str, Any]:
    """Data for the console parts of soc_views. Reads only."""
    snap = _REFRESHER.current() or {}
    if path == "/api/endpoint-evidence":
        es, auth, ca = _es_context()
        counts = soc_views.evidence_counts(lambda p, body: _es_request("POST", es, p, auth, ca, payload=body))
        return {**soc_views.endpoint_evidence((snap.get("platform_health") or {}).get("monitored_cni_hosts") or [], counts),
                "coverage": soc_views.coverage(snap.get("compliance_posture") or {})}
    if path == "/api/activity-log":
        policy_dir = os.environ.get("SENTINEL_POLICY_DATA")
        return soc_views.activity(REPORTS_DIR, Path(policy_dir) if policy_dir else None)
    if path == "/api/assessment-reports":
        return soc_views.report_history(ASSESSMENT_DIR)
    return soc_views.settings(NETWORK_RULES_FILE, snap, analysts=len(active_analysts()), notifier=_NOTIFIER.status() if _NOTIFIER else {},
                              playbooks=len(_CASES.playbooks["playbooks"]) if _CASES else 0, ai=claude_chat.cloud_status() if claude_chat else {})


CONSOLE_VIEWS = {"/api/endpoint-evidence", "/api/settings", "/api/activity-log", "/api/assessment-reports"}
ASSESSMENT_DIR = Path(os.environ.get("SENTINEL_ASSESSMENT_DIR", str(PHASE6_ROOT / "reports" / "assessments")))
NETWORK_RULES_FILE = Path(os.environ.get("SENTINEL_NETWORK_RULES", str(SRC_DIR.parents[1] / "phase-3" / "sentinel-ai-inference" / "network_rules.json")))


def _policy_evidence_context() -> Any:
    """Read-only evidence context for the policy evaluator (ES via the read-only dashboard account)."""
    import requests as _rq

    es, auth, ca = _es_context()
    verify: Any = ca if ca else True  # never verify=False

    def es_get(path: str) -> Tuple[int, Any]:
        r = _rq.get(f"{es}/{path}", auth=auth, verify=verify, timeout=20)
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, None

    u = urlparse(es)
    port = u.port or (443 if u.scheme == "https" else 80)
    tls_target = (u.hostname or "127.0.0.1", port, ca) if u.scheme == "https" else None
    return policy_evaluator.EvidenceContext.from_env(es_get=es_get, tls_target=tls_target)


def _digest_counts() -> Dict[str, Any]:
    """Last-24 h alert counts for the daily digest (read-only)."""
    es, auth, ca = _es_context()
    out: Dict[str, Any] = {"total": 0, "by_severity": {}, "by_source": {}, "top_threats": [], "errors": []}
    threats: Dict[str, int] = {}
    for index, source, tfield in (("sentinel-ml-alerts", "NETWORK AI", "sentinel.threat_type.keyword"),
                                  ("sentinel-insider-alerts", "INSIDER UEBA", "user.name.keyword")):
        q = {"size": 0, "query": {"bool": {"filter": [{"term": {"sentinel.alert": True}},
                                                     {"range": {"@timestamp": {"gte": "now-24h"}}}]}},
             "aggs": {"sev": {"terms": {"field": "sentinel.severity.keyword", "size": 10}},
                      "thr": {"terms": {"field": tfield, "size": 5}}}}
        try:
            r = _es_request("POST", es, f"{index}/_search", auth, ca, payload=q) or {}
        except Exception as exc:
            out["errors"].append(f"{source}: {type(exc).__name__}")
            continue
        n = int(((r.get("hits") or {}).get("total") or {}).get("value", 0))
        out["total"] += n
        out["by_source"][source] = n
        for b in (r.get("aggregations") or {}).get("sev", {}).get("buckets", []):
            out["by_severity"][b["key"]] = out["by_severity"].get(b["key"], 0) + int(b["doc_count"])
        for b in (r.get("aggregations") or {}).get("thr", {}).get("buckets", []):
            name = str(b["key"]) if source == "NETWORK AI" else f"insider:{b['key']}"
            threats[name] = threats.get(name, 0) + int(b["doc_count"])
    out["top_threats"] = sorted(threats.items(), key=lambda kv: -kv[1])[:5]
    return out


def _digest_posture() -> Dict[str, Any]:
    snap = _REFRESHER.current() or {}
    up = (snap.get("executive_summary") or {}).get("unified_posture") or {}
    return {"score": up.get("overall_score"), "grade": up.get("grade"),
            "risk_level": up.get("active_threat_risk_level"),
            "operational_health": up.get("operational_health_score")}


def _pipeline_health() -> Tuple[bool, str]:
    """Heartbeat health: ES reachable from the watcher and (optionally) the Phase 3 detection services up."""
    problems = []
    if _WATCHER is None or not _WATCHER.healthy():
        problems.append("elasticsearch/watcher not polling: " + str((_WATCHER.status() if _WATCHER else {})
                                                                   .get("last_error")))
    if os.environ.get("HEARTBEAT_REQUIRE_PHASE3", "1") != "0":
        host = os.environ.get("SERVICE_PROBE_HOST", "127.0.0.1")
        import requests as _rq
        for name, port in (("inference-api", 8000), ("flow-receiver", 8001)):
            try:
                ok = _rq.get(f"http://{host}:{port}/health", timeout=3).ok
            except Exception:
                ok = False
            if not ok:
                problems.append(f"phase3 {name}:{port} down")
    return (not problems), ("ok" if not problems else "; ".join(problems))


def start_realtime() -> None:
    """Start the ES alert watcher (SSE source) and the notifier thread. Failures never stop the dashboard."""
    global _WATCHER, _NOTIFIER
    try:
        es, auth, ca = _es_context()
        _WATCHER = AlertWatcher(es, auth, ca).start()
    except Exception as exc:  # pragma: no cover
        print(f"[realtime] alert watcher not started: {exc}", flush=True)
        return
    global _CASES, _CASE_MANAGER
    try:
        _CASES = CaseStore(REPORTS_DIR, load_playbooks(PLAYBOOKS_FILE))
        _CASE_MANAGER = CaseManager(_CASES, _WATCHER, enrich=_case_enrich).start()
        print(f"[soar-lite] case manager started ({len(_CASES.playbooks['playbooks'])} playbooks, dry-run only)", flush=True)
    except Exception as exc:  # pragma: no cover
        print(f"[soar-lite] case manager not started: {exc}", flush=True)
    if os.environ.get("NOTIFY_ENABLED", "1") != "0":
        try:
            _NOTIFIER = Notifier(REPORTS_DIR, _WATCHER, counts_fn=_digest_counts, posture_fn=_digest_posture,
                                 health_fn=_pipeline_health)
            if _CASES is not None:
                _NOTIFIER.case_lookup = _CASES.case_for_alert
            _NOTIFIER.start()
            print(f"[realtime] notifier started in {_NOTIFIER.mode} mode", flush=True)
        except Exception as exc:  # pragma: no cover
            print(f"[realtime] notifier not started: {exc}", flush=True)


def _case_enrich(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only enrichment for a new case: related alerts for the same source IP / user in the last
    60 minutes (read-only dashboard account), plus SHAP why, ATT&CK technique and tactic from the alert."""
    import requests as _rq

    es, auth, ca = _es_context()
    minutes = int((_CASES.playbooks if _CASES else {}).get("related_window_minutes", 60))
    if ev.get("source") == "INSIDER UEBA":
        index, field, value = "sentinel-insider-alerts", "user.name.keyword", ev.get("user") or ev.get("entity")
        agg_field = "sentinel.severity.keyword"
    else:
        index, field, value = "sentinel-ml-alerts", "sentinel.source_ip.keyword", ev.get("src_ip") or ev.get("entity")
        agg_field = "sentinel.threat_type.keyword"
    body = {"size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [{"term": {"sentinel.alert": True}}, {"term": {field: value}},
                                          {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}}]}},
            "aggs": {"by": {"terms": {"field": agg_field, "size": 10}},
                     "dst": {"terms": {"field": "sentinel.destination_ip.keyword", "size": 5}}}}
    r = _rq.post(f"{es}/{index}/_search", json=body, auth=auth, verify=(ca or True), timeout=10)
    r.raise_for_status()
    data = r.json()
    total = (data.get("hits", {}).get("total") or {}).get("value")
    aggs = data.get("aggregations") or {}
    return {
        "related_window_minutes": minutes,
        "related_alerts_same_entity": total,
        "related_by": {b["key"]: b["doc_count"] for b in (aggs.get("by") or {}).get("buckets", [])},
        "related_destinations": [b["key"] for b in (aggs.get("dst") or {}).get("buckets", [])],
        "shap_top": ev.get("why") or [],
        "attack_technique": ev.get("attack") or "",
        "mitre_tactic": ev.get("tactic") or "",
        "risk_score": ev.get("risk_score"),
        "query": f"{index}: {field} = {value}, last {minutes} min (read-only)",
    }


def realtime_status() -> Dict[str, Any]:
    return {"watcher": _WATCHER.status() if _WATCHER else {"running": False},
            "notifier": _NOTIFIER.status() if _NOTIFIER else {"running": False},
            "cases": _CASE_MANAGER.status() if _CASE_MANAGER else {"running": False}}


def get_snapshot(force_refresh: bool = False) -> Tuple[Dict[str, Any], bool]:
    """Return (snapshot, fresh). Cached reads never block on a running refresh."""
    snap = _REFRESHER.current()
    if force_refresh or snap is None:
        _REPORTS_REQUESTED.set()
        snap, fresh = _REFRESHER.request(wait=True, timeout=REFRESH_WAIT_SECONDS)
        return (snap or {}), fresh
    _maybe_retry_degraded(snap)
    return snap, False


# The page at "/" is static/dashboard.html with its own CSS and JavaScript. Only these files are served from that folder.
STATIC_DIR = SRC_DIR / "static"
PAGE_FILES = {
    "/": ("dashboard.html", "text/html; charset=utf-8"),
    "/static/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/static/dashboard.js": ("dashboard.js", "application/javascript; charset=utf-8"),
    "/static/console.js": ("console.js", "application/javascript; charset=utf-8"),
}

# The earlier single page, kept at /classic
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
  .report-box { display:inline-flex; align-items:center; gap:6px; background:#0b1a33; border:1px solid #1e3a5f; border-radius:8px; padding:4px 6px; }
  .report-box select, .report-box input { background:#0f172a; color:var(--text); border:1px solid #334155; border-radius:6px; padding:6px 6px; font-size:12px; }
  .report-box .rb-label { font-size:11.5px; color:var(--muted); font-weight:600; padding:0 2px; }
  #rbCustom { display:none; align-items:center; gap:4px; }
  #rbStatus { font-size:11px; color:var(--muted); max-width:220px; }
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
  .ai-exp { margin-top:6px; padding:8px 10px; border:1px solid #334155; border-left:3px solid #818cf8; border-radius:6px; background:#0b1220; font-size:11.5px; color:#cbd5e1; line-height:1.45; }
  .ai-exp b { color:#e2e8f0; } .ai-exp ul { margin:2px 0 4px 16px; padding:0; } .ai-exp .ai-note { color:#94a3b8; font-size:10.5px; }
  .ai-exp .ai-flag { color:#fca5a5; }
  .tr-btn:hover { background:#334155; color:#fff; }
  .chart-img { width:100%; border-radius:8px; border:1px solid var(--border); background:#0f172a; }
  .hidden { display:none; }
  code { background:#1e293b; padding:1px 5px; border-radius:4px; font-size:11.5px; color:#bae6fd; }
  .live-pill { font-size: 11px; padding: 4px 9px; border-radius: 999px; border: 1px solid #334155; color: #94a3b8; }
  .live-pill.on { color: #4ade80; border-color: #166534; }
  .live-pill.off { color: #f87171; border-color: #7f1d1d; }
  #toastWrap { position: fixed; top: 14px; left: 50%; transform: translateX(-50%); z-index: 9999;
               display: flex; flex-direction: column; gap: 8px; width: min(720px, 94vw); }
  .toast { background: #450a0a; border: 1px solid #ef4444; color: #fee2e2; border-radius: 10px; padding: 10px 14px;
           box-shadow: 0 10px 30px rgba(0,0,0,.45); font-size: 13px; cursor: pointer; }
  .toast.insider { background: #3b0764; border-color: #a855f7; color: #f3e8ff; }
  .toast .t-why { font-size: 11.5px; color: #fecaca; margin-top: 4px; }
  #liveList { list-style: none; margin: 0; padding: 0; font-size: 12.5px; max-height: 220px; overflow-y: auto; }
  #liveList li { padding: 6px 4px; border-bottom: 1px solid #1e293b; }
  #liveList li .why { color: #94a3b8; font-size: 11.5px; }
  #liveList { max-height: 380px; }
  #liveList li.alert-card { border: 1px solid #1e293b; border-radius: 8px; margin-bottom: 6px; padding: 8px 10px; transition: background 1s; }
  #liveList li .headline { font-size: 15px; font-weight: 600; color: #f8fafc; }
  #liveList li .meta { font-size: 12px; color: #94a3b8; margin-top: 3px; }
  .badge-test { background: #78350f; color: #fde68a; border-radius: 4px; padding: 1px 6px; font-size: 11px; font-weight: 600; }
  .badge-attack { background: #1e3a8a; color: #bfdbfe; border-radius: 4px; padding: 1px 6px; font-size: 11px; }
  @keyframes newpulse { 0%,100% { background: rgba(250,204,21,.28); } 50% { background: rgba(250,204,21,.08); } }
  #liveList li.is-new { animation: newpulse 1.2s ease-in-out 8; border-color: #facc15; }
  #liveList li.focus { outline: 2px solid #facc15; }
  .new-count { background: #dc2626; color: #fff; border-radius: 999px; padding: 3px 10px; font-size: 12px; font-weight: 700; cursor: pointer; }
  #chatFab { position:fixed; right:18px; bottom:18px; z-index:60; background:#4f46e5; color:#fff; border:none; border-radius:24px; padding:10px 16px; font-size:13px; cursor:pointer; box-shadow:0 4px 14px #0008; }
  #chatPanel { position:fixed; right:18px; bottom:66px; z-index:60; width:400px; max-width:calc(100vw - 36px); height:520px; max-height:calc(100vh - 100px); display:none; flex-direction:column; background:#0f172a; border:1px solid #334155; border-radius:10px; box-shadow:0 8px 28px #000a; }
  #chatPanel .ch-head { padding:9px 12px; border-bottom:1px solid #334155; font-size:13px; color:#e2e8f0; display:flex; justify-content:space-between; align-items:center; }
  #chatLog { flex:1; overflow-y:auto; padding:10px; font-size:12px; color:#cbd5e1; }
  .ch-q { background:#1e293b; border-radius:8px; padding:6px 9px; margin:6px 0 6px 40px; color:#e2e8f0; }
  .ch-a { background:#0b1220; border:1px solid #1e293b; border-left:3px solid #818cf8; border-radius:8px; padding:7px 9px; margin:6px 40px 6px 0; line-height:1.45; }
  .ch-a ul { margin:3px 0 3px 15px; padding:0; } .ch-meta { color:#94a3b8; font-size:10.5px; } .ch-flag { color:#fca5a5; }
  #chatPanel form { display:flex; gap:6px; padding:8px; border-top:1px solid #334155; }
  #chatQ { flex:1; background:#1e293b; color:#e2e8f0; border:1px solid #334155; border-radius:6px; padding:6px 8px; font-size:12.5px; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand">
      <h1>Sentinel-AI Unified SOC & Executive Command Center</h1>
      <div class="sub">All 7 Phases in One Screen — Live Telemetry, Graphs, Alerts, Compliance & Verification</div>
    </div>
    <div class="actions">
      <span class="new-count hidden" id="newCount" onclick="seenAll()" title="Click to jump to the newest alert and mark all as seen">0 new alerts</span>
      <span class="live-pill" id="livePill" title="Real-time alert stream (Server-Sent Events)">● connecting…</span>
      <button class="btn" id="btnAlerts" onclick="enableAlerts()" title="Allow desktop pop-ups and sound for new High/Critical alerts">🔔 Enable alerts</button>
      <span class="report-box" title="Professional Cybersecurity Assessment &amp; AI Auditing Report for the chosen time range">
        <span class="rb-label">🕒 Report range</span>
        <select id="rbRange" onchange="rbRangeChanged()">
          <option value="15m">Last 15 minutes</option>
          <option value="1h">Last 1 hour</option>
          <option value="24h" selected>Last 24 hours</option>
          <option value="7d">Last 7 days</option>
          <option value="30d">Last 30 days</option>
          <option value="90d">Last 90 days</option>
          <option value="custom">Custom (absolute)…</option>
        </select>
        <span id="rbCustom"><input type="datetime-local" id="rbStart" /> → <input type="datetime-local" id="rbEnd" /></span>
        <label title="Local LLM (Ollama) explanations for the top incidents. Adds about 1-2 minutes on this CPU-only host."><input type="checkbox" id="rbAi" checked /> AI</label>
        <button class="btn btn-primary" id="rbBtn" onclick="downloadAssessment()">⬇ Download Report</button>
        <span id="rbStatus"></span>
      </span>
      <a class="btn" href="/report/pdf" target="_blank">⬇ Executive PDF</a>
      <a class="btn" href="/report/html" target="_blank">📄 Standalone HTML</a>
      <a class="btn" href="https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1" target="_blank">📊 Kibana</a>
      <a class="btn" href="http://127.0.0.1:8002/report" target="_blank">🛡 Phase 5</a>
    </div>
  </div>

  <div id="toastWrap"></div>
  <div class="status-strip" id="statusStrip">Loading live telemetry status...</div>
  <div class="container" style="padding-bottom:0;">
    <div class="card" style="margin-bottom:0;" id="liveCard">
      <div style="font-size:12px;color:#cbd5e1;background:#0f172a;border:1px dashed #334155;border-radius:6px;padding:6px 10px;margin-bottom:8px;">
        <b>How to read this:</b> each card is one High/Critical alert, newest on top (new ones flash yellow).
        Line 1 says <i>what</i> happened and <i>between which machines</i>. Then: time, risk score (0-100),
        MITRE ATT&amp;CK technique, and <b>Why</b> = the 3 traffic features that pushed the AI model most towards "attack"
        (computed a few seconds after the alert). <span class="badge-test">TEST DATA</span> = replayed test traffic, not a real attack.
      </div>
      <h2 style="margin-top:0;">⚡ Live Alert Stream <span style="font-size:12px;color:#94a3b8;font-weight:normal;">High/Critical, pushed within seconds of indexing · data auto-refreshes every 15 s · <span id="lastAuto">—</span></span></h2>
      <ul id="liveList"><li style="color:#94a3b8;">Waiting for new High/Critical alerts…</li></ul>
    </div>
  </div>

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
      <button class="tab" onclick="showTab('cni', this); loadCni();">Industrial (CNI)</button>
      <button class="tab" onclick="showTab('dbdemo', this); loadDbDemo();">Citizen Database (demo)</button>
      <button class="tab" onclick="showTab('phase4', this)">Phase 4: Insider UEBA</button>
      <button class="tab" onclick="showTab('phase5', this)">Phase 5: Compliance</button>
      <button class="tab" onclick="showTab('platform', this)">Phases 1–2: Platform & ML</button>
      <button class="tab" onclick="showTab('phase7', this)">Phase 7: Verification</button>
      <button class="tab" onclick="showTab('attack', this)">MITRE ATT&amp;CK</button>
      <button class="tab" onclick="showTab('policy', this); loadPolicy();">Organisation Policy</button>
      <button class="tab" onclick="showTab('cases', this); loadCases();">Cases (SOAR-lite) <span id="caseCountTab" class="new-count hidden" style="padding:1px 7px;font-size:11px;">0</span></button>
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
          <div id="p3V11" style="margin-top:14px;font-size:12px;color:#94a3b8;"></div>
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

    <div id="tab-cni" class="tab-pane hidden">
      <div class="card">
        <h2>Industrial Modbus Detector <span class="prov-tag">v3.6 · SIMULATED WATER PLANT</span> <span class="prov-tag">not in the posture score</span></h2>
        <div style="font-size:12px;color:#94a3b8;margin-bottom:10px;">
          The detector runs live on real Modbus/TCP packets of a <b>simulated</b> plant in a sealed container. It does not watch this PC's network or a real site.
          Attacks shown here are test scenarios started on the plant screen. They show that the detector works live; they do not measure its accuracy.
          <a href="http://127.0.0.1:8095" target="_blank" rel="noopener" style="color:#38bdf8;">Open the plant screen</a> (only on this PC).
        </div>
        <div id="cniState" style="font-size:13px;margin-bottom:10px;">Loading…</div>
        <table id="cniAlerts"></table>
      </div>
    </div>

    <div id="tab-dbdemo" class="tab-pane hidden">
      <div class="card">
        <h2>Citizen Database Access Monitoring <span class="prov-tag">DEMO · MADE-UP DATA</span> <span class="prov-tag">not in the posture score</span></h2>
        <div style="font-size:12px;color:#94a3b8;margin-bottom:10px;">
          A test PostgreSQL database on this PC with 5,000 <b>made-up</b> people. It is not NADRA and holds no real person's data.
          The alerts come from demo activity that we start ourselves. They show that the 7 rules work, not that anybody was attacked.
        </div>
        <div id="dbDemoState" style="font-size:13px;margin-bottom:10px;">Loading…</div>
        <table id="dbDemoAlerts"></table>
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

    <div id="tab-cases" class="tab-pane hidden">
      <div class="card">
        <h2>Incident Cases <span class="prov-tag">SOAR-lite · DRY-RUN ONLY</span> <span class="prov-tag" id="caseCounts">—</span></h2>
        <div style="font-size:12px;color:#94a3b8;margin-bottom:10px;">
          High/Critical alerts open a case automatically (one case per attacker IP or user + threat type within 30 min; later alerts are added to it).
          Each case is enriched read-only (related alerts in the last 60 min, SHAP why, ATT&amp;CK) and gets a playbook's <b>recommended response as text</b>.
          <b>Sentinel-AI never runs these commands</b>: approving containment only records your decision. Steps: open → investigating → containment approved (dry-run) → closed.
          Changes need your analyst token and are audited. Evidence for NIST CSF RS.MA-01/02, RS.AN-03, RS.MI-01/02, RS.CO-02 · ISO 27001 A.5.24–A.5.26 (not part of the Phase 5 score).
        </div>
        <div id="caseList">Loading cases…</div>
      </div>
    </div>

    <div id="tab-policy" class="tab-pane hidden">
      <div class="card">
        <h2>Organisation Policy Compliance <span class="prov-tag">separate from the Phase 5 NIST CSF 2.0 / ISO 27001 score</span></h2>
        <div style="font-size:12px;color:#94a3b8;margin-bottom:10px;">
          Upload your organisation's own security policy (PDF or DOCX, max 10 MB). Rules are extracted with an explainable
          pattern library (no AI guessing) and stay <b>proposed</b> until an analyst confirms, edits or rejects each one.
          Only confirmed rules are checked against real, read-only evidence; anything without a source is <b>Not evidenced</b>.
          Changes need your analyst token and are audited.
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;">
          <input type="file" id="policyFile" accept=".pdf,.docx" style="color:#cbd5e1;">
          <button class="btn" onclick="uploadPolicy()">Upload &amp; extract</button>
          <button class="btn" onclick="evaluatePolicy()">Evaluate confirmed rules</button>
          <button class="btn" onclick="loadSamplePolicy()" title="Loads the bundled policy of an invented organisation, for demonstration only">Load SAMPLE policy (demo)</button>
          <span id="policyMsg" style="font-size:12px;color:#94a3b8;"></span>
        </div>
        <div id="policyDoc" style="font-size:12px;color:#cbd5e1;margin-bottom:8px;"></div>
        <h3 style="font-size:14px;margin:10px 0 6px;">Extracted rules</h3>
        <table id="policyRules"></table>
      </div>
      <div class="card">
        <h2>Evaluation results <span class="prov-tag" id="policyCounts">not evaluated</span></h2>
        <div id="policySummary" style="font-size:12px;color:#94a3b8;margin-bottom:8px;"></div>
        <table id="policyResults"></table>
      </div>
    </div>
  </div>

<script>
// ---------------- Expired MFA login: behind https://soc.sentinel.lab the proxy answers API calls with a redirect to the
// login page once the Authelia session ends. fetch() cannot follow that cross-origin redirect and reports only
// "Failed to fetch", so it is detected here and shown as a clear "log in again" message.
const LOGIN_EXPIRED = 'Your login has expired. Click "Log in again" at the top of the page, then retry.';
function showLoginExpired(on) {
  let b = document.getElementById('loginExpired');
  if (!on) { if (b) b.remove(); return; }
  if (b) return;
  b = document.createElement('div');
  b.id = 'loginExpired'; b.setAttribute('role', 'alert');
  b.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:9999;background:#b45309;color:#fff;padding:10px;text-align:center;font-weight:600;';
  b.append('Login expired: live data is paused and AI Explain will not work. ');
  const btn = document.createElement('button');
  btn.textContent = 'Log in again'; btn.style.cssText = 'margin-left:8px;padding:4px 12px;cursor:pointer;';
  btn.onclick = () => location.reload();
  b.append(btn); document.body.append(b);
}
const _rawFetch = window.fetch.bind(window);
window.fetch = async (url, opts) => {
  const r = await _rawFetch(url, Object.assign({}, opts, {redirect: 'manual'}));  // no dashboard API redirects by itself
  const expired = r.type === 'opaqueredirect';
  showLoginExpired(expired);
  if (expired) throw new Error(LOGIN_EXPIRED);
  return r;
};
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

let _TRIAGE_BUSY = false;
async function triageAlert(alertId, newStatus) {
  if (_TRIAGE_BUSY) return;  // one change at a time: the page needs a few seconds to refresh after a click
  _TRIAGE_BUSY = true;
  document.body.style.cursor = 'progress';
  try { await saveTriage(alertId, newStatus); } finally { _TRIAGE_BUSY = false; document.body.style.cursor = ''; }
}

async function saveTriage(alertId, newStatus) {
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
  for (const f of _ALERT_FEED) {  // an insider alert keeps its id when it is re-scored: drop AI texts about the older evidence
    const ev = JSON.stringify([f.summary, f.evidence || null]);
    if (f.alert_id in _EVID && _EVID[f.alert_id] !== ev) { delete _INV[f.alert_id]; delete _AIEXP[f.alert_id]; }
    _EVID[f.alert_id] = ev;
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
      ${(f.why && f.why.length) ? `<div style="font-size:11px;margin-bottom:4px;color:#cbd5e1;" title="Shapley contribution to the hybrid attack score vs a benign-median reference (${esc(f.why_method || '')}); explains the model, not ground truth">Why (SHAP): ${f.why.map(w => `<code>${esc(w.feature)}</code> ${(Number(w.contribution) >= 0 ? '+' : '')}${Number(w.contribution).toFixed(3)}`).join(' · ')}</div>` : ''}
      ${f.source === 'NETWORK AI' ? `<div style="font-size:11px;margin-bottom:4px;">${deciderBadge(f)}${f.v11 && f.decided_by !== 'v11j' ? ' ' + v11Badge(f.v11) : ''}</div>` : ''}
      ${(st==='resolved'||st==='false_positive') ? `<div style="font-size:11px;color:${f.triage_justified ? '#86efac' : '#fca5a5'};margin-bottom:4px;">${f.triage_justified ? `Closed by ${esc(f.triage_analyst)}: ${esc(f.triage_note)}` : 'Closed WITHOUT analyst justification - still counted as open in posture score'}</div>` : ''}
      ${f.triage_reopened ? `<div style="font-size:11px;color:#fbbf24;margin-bottom:4px;">${esc(f.triage_reopened)}. Earlier closure by ${esc(f.triage_analyst)}: ${esc(f.triage_note)}</div>` : ''}
      <div style="font-size:11px;color:#94a3b8;display:flex;justify-content:space-between;">
        <span>Source: <code>${esc(f.provenance)}</code></span>
        <span>${esc(f.timestamp)}</span>
      </div>
      <div class="tr-actions">
        <button class="tr-btn" onclick="triageAlert('${aid}', 'investigating')">Ack</button>
        <button class="tr-btn" onclick="triageAlert('${aid}', 'resolved')">Resolve</button>
        <button class="tr-btn" onclick="triageAlert('${aid}', 'false_positive')">FP</button>
        <button class="tr-btn" onclick="triageAlert('${aid}', 'open')">Reopen</button>
        <button class="tr-btn" onclick="explainAlert('${aid}')" title="Plain-language explanation, impact and suggested fix from the local AI (Ollama). Facts come from the alert; the AI only explains." onmouseenter="warmAI()">🤖 Explain</button>
        <button class="tr-btn" onclick="investigateAlert('${aid}')" title="Read-only agent: checks logons, addresses, hosts, related alerts and cases around this alert, then reports what supports it and what speaks against it.">🔎 Investigate</button>
      </div>
      <div id="inv-${aid}" class="ai-exp" style="display:${_INV[f.alert_id] ? 'block' : 'none'};">${_INV[f.alert_id] || ''}</div>
      <div id="aiexp-${aid}" class="ai-exp" data-done="${_AIEXP[f.alert_id] ? '1' : '0'}" style="display:${_AIEXP[f.alert_id] ? 'block' : 'none'};">${_AIEXP[f.alert_id] || ''}</div>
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

function v11Badge(v) {  // v11j score of the flow (decided 2026-12-23 to 2026-12-26; second opinion since the v11m combo)
  if (!v) return '<span style="color:#64748b;">-</span>';
  return `<span class="prov-tag" title="v11j java5 (second opinion since 2026-12-26; decided 2026-12-23 to 2026-12-26)">v11j: ${v.alert ? 'alert' : 'no alert'} (${Number(v.score || 0).toFixed(3)})</span>`;
}

function deciderBadge(a) {  // who made the alert decision for this flow, and the other model's view
  if (!a || !a.decided_by) return '';
  const d = a.decided_by;
  const v4 = a && a.v4 ? ` · v4 second opinion: ${a.v4.alert ? 'alert' : 'no alert'} (${Number(a.v4.score || 0).toFixed(3)})` : '';
  const label = d === 'v11m_combo' ? ('Decision: v11m combo (v11j, v4 = second opinion)' + (a.escalated ? ' · escalated host' : ''))
    : (d === 'v11j' ? 'decided by v11j' : (d === 'v11j_fallback' ? 'decided by v11j (fallback: no combo score)'
    : (d === 'v4_fallback' ? 'decided by v4 (fallback: no v11 score)'
    : (d === 'v4_replay' ? 'decided by v4 (replay/test row)' : 'decided by v4'))));
  return `<span class="prov-tag" title="SENTINEL_NETWORK_DECIDER; rollback = v11j or v4">${label}${v4}</span>`;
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

  const v11 = nd.v11_shadow_24h;
  const dec = nd.decided_by_24h || {};
  document.getElementById('p3V11').innerHTML = (!v11 ? '' :
    '<strong>Decision: v11m combo (v11j, v4 = second opinion)</strong> - v11m flow model OR beacon v2 OR host escalation, since 2026-12-26 (owner decision); v11j decided 2026-12-23 to 2026-12-26. ' +
    `Last 24 h decisions: v11m combo ${fmt(dec.v11m_combo || 0)} · v11j ${fmt(dec.v11j || 0)} · v11j fallback (no combo score) ${fmt(dec.v11j_fallback || 0)} · v4 fallback (no v11 score) ${fmt(dec.v4_fallback || 0)} · v4 replay/test rows ${fmt(dec.v4_replay || 0)} · v4 (older docs) ${fmt(dec.v4 || 0)}. ` +
    (v11.scored ?
      `${fmt(v11.v11_alerts)} of ${fmt(v11.scored)} v11j-scored flows flagged by v11j (${fmt(v11.scored_live)} live, ${fmt(v11.scored - v11.scored_live)} replay/test). ` +
      `Both alert: ${fmt(v11.both_alert)} · only v4: ${fmt(v11.only_v4)} · only v11j: ${fmt(v11.only_v11)}` : 'no flows scored by v11j yet'));

  document.getElementById('p3Threats').innerHTML = barRows(nd.threat_type_counts, null, k => k.toUpperCase() === 'BENIGN' ? '#22c55e' : '#f97316');

  document.getElementById('p3AlertsTable').innerHTML =
    '<thead><tr><th>Timestamp</th><th>Flow ID</th><th>Prediction</th><th>Threat / Family</th><th>Severity</th><th>Risk</th><th>Decision</th><th>Replay?</th></tr></thead><tbody>' +
    (nd.recent_attacks || []).map(a => `<tr><td>${esc(a.timestamp)}</td><td><code>${esc(a.flow_id)}</code></td><td>${esc(a.prediction)}</td><td>${esc(a.threat_type)}</td><td>${sevBadge(a.severity)}</td><td>${esc(a.risk_score)}</td><td>${deciderBadge(a)}</td><td>${a.test_run ? '<code>test_run</code>' : 'capture'}</td></tr>`).join('') +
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


// ---------------------------------------------------------------- B1 auto-refresh (never blocks the page)
let lastGenerated = null;
async function autoRefresh() {
  try {
    const res = await fetch('/api/snapshot?refresh=async', {cache: 'no-store'});
    const data = await res.json();
    const gen = (data.metadata || {}).generated_utc;
    if (gen && gen !== lastGenerated) {
      lastGenerated = gen;
      render(data);
      document.getElementById('chartImg').src = '/report/chart.png?t=' + Date.now();
    }
    const rs = data.refresh_status || {};
    document.getElementById('lastAuto').textContent = 'snapshot ' + (gen ? new Date(gen).toLocaleTimeString() : '?') +
      (rs.refreshing ? ' (refreshing…)' : '');
  } catch (e) { /* next tick retries */ }
}
setInterval(autoRefresh, 15000);

// ---------------------------------------------------------------- B2 real-time push (SSE)
let audioCtx = null;
function beep() {
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const o = audioCtx.createOscillator(), g = audioCtx.createGain();
    o.type = 'square'; o.frequency.value = 880; g.gain.value = 0.06;
    o.connect(g); g.connect(audioCtx.destination); o.start();
    o.frequency.setValueAtTime(660, audioCtx.currentTime + 0.15);
    o.stop(audioCtx.currentTime + 0.32);
  } catch (e) {}
}
function rbRangeChanged() {
  const custom = document.getElementById('rbRange').value === 'custom';
  document.getElementById('rbCustom').style.display = custom ? 'inline-flex' : 'none';
  if (custom && !document.getElementById('rbStart').value) {
    const pad = (d) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    const now = new Date();
    document.getElementById('rbEnd').value = pad(now);
    document.getElementById('rbStart').value = pad(new Date(now.getTime() - 24 * 3600 * 1000));
  }
}
async function downloadAssessment() {
  const btn = document.getElementById('rbBtn'), st = document.getElementById('rbStatus');
  const range = document.getElementById('rbRange').value;
  let qs = 'range=' + encodeURIComponent(range);
  if (range === 'custom') {
    const s = document.getElementById('rbStart').value, e = document.getElementById('rbEnd').value;
    if (!s || !e) { st.textContent = 'Pick a start and end time.'; return; }
    const sd = new Date(s), ed = new Date(e);
    if (!(ed > sd)) { st.textContent = 'End must be after start.'; return; }
    qs += '&start=' + encodeURIComponent(sd.toISOString()) + '&end=' + encodeURIComponent(ed.toISOString());
  }
  const ai = document.getElementById('rbAi').checked;
  qs += '&ai=' + (ai ? '1' : '0');
  btn.disabled = true; st.textContent = ai ? 'Generating report with AI… (about 1-2 min)' : 'Generating report… (about 15 s)';
  try {
    const r = await fetch('/api/assessment-report?' + qs, { credentials: 'same-origin' });
    if (!r.ok) {
      let msg = 'HTTP ' + r.status;
      try { msg = (await r.json()).error || msg; } catch (_) {}
      st.textContent = 'Failed: ' + msg; return;
    }
    const blob = await r.blob();
    const cd = r.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = m ? m[1] : 'sentinel_ai_assessment_report.pdf';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    st.textContent = 'Downloaded ' + (m ? m[1] : 'report') + ' (' + (r.headers.get('X-Report-Seconds') || '?') + ' s)';
  } catch (err) {
    st.textContent = 'Failed: ' + err;
  } finally { btn.disabled = false; }
}
function enableAlerts() {
  try { audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)(); audioCtx.resume(); } catch (e) {}
  beep();
  if ('Notification' in window) {
    Notification.requestPermission().then(p => {
      document.getElementById('btnAlerts').textContent = p === 'granted' ? '🔔 Alerts on' : '🔕 Pop-ups blocked';
    });
  }
}
const liveItems = {};
function whyText(why) {
  return (why && why.length) ? 'Why (SHAP): ' + why.map(w => `${esc(w.feature)} ${(Number(w.contribution) >= 0 ? '+' : '')}${Number(w.contribution).toFixed(3)}`).join(' · ') : '';
}
function whyBlock(ev) {
  if (ev.why && ev.why.length) return whyText(ev.why) + '<br><span style="color:#64748b;">These flow features made the model think this traffic is an attack (bigger + number = stronger push).</span>';
  if (ev.source === 'NETWORK AI') return 'Why (SHAP): computing… (appears in a few seconds)';
  return (ev.reasons || []).length ? 'Why: ' + ev.reasons.map(esc).join(' · ') : '';
}
const unseen = new Set();
function updateNewCount() {
  const b = document.getElementById('newCount');
  b.textContent = unseen.size + (unseen.size === 1 ? ' new alert' : ' new alerts');
  b.classList.toggle('hidden', unseen.size === 0);
}
function focusAlert(id) {
  window.focus();
  const li = liveItems[id] || document.querySelector('#liveList li');
  if (!li) return;
  li.scrollIntoView({behavior: 'smooth', block: 'center'});
  document.querySelectorAll('#liveList li.focus').forEach(x => x.classList.remove('focus'));
  li.classList.add('focus', 'is-new');
  setTimeout(() => li.classList.remove('is-new'), 10000);
  unseen.delete(id); updateNewCount();
}
function seenAll() {
  const first = document.querySelector('#liveList li');
  unseen.clear(); updateNewCount();
  if (first) first.scrollIntoView({behavior: 'smooth', block: 'center'});
}
function addLive(ev, isNew) {
  const list = document.getElementById('liveList');
  if (list.dataset.empty !== '0') { list.innerHTML = ''; list.dataset.empty = '0'; }
  const li = document.createElement('li');
  li.className = 'alert-card';
  const t = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '';
  const head = ev.headline || `${String(ev.severity || '').toUpperCase()} - ${ev.title}`;
  li.innerHTML = `<div class="headline"><span class="sev sev-${esc(ev.severity)}">${esc(String(ev.severity || '').toUpperCase())}</span> ${esc(head.replace(/^\w+ - /, ''))}` +
    `${ev.test_run ? ' <span class="badge-test">TEST DATA</span>' : ''}</div>` +
    `<div class="meta">🕒 ${esc(t)} · source <b>${esc(ev.source)}</b> · risk score <code>${esc(ev.risk_score)}</code>/100` +
    `${ev.attack ? ' · <span class="badge-attack">ATT&amp;CK ' + esc(ev.attack) + '</span>' : ''}</div>` +
    `<div class="why" id="why-${esc(ev.id)}">${whyBlock(ev)}</div>`;
  list.prepend(li);
  while (list.children.length > 30) list.removeChild(list.lastChild);
  liveItems[ev.id] = li;
  if (isNew) {
    li.classList.add('is-new');
    setTimeout(() => li.classList.remove('is-new'), 10000);
    unseen.add(ev.id); updateNewCount();
  }
}
function toast(ev) {
  const wrap = document.getElementById('toastWrap');
  const d = document.createElement('div');
  d.className = 'toast' + (ev.source === 'INSIDER UEBA' ? ' insider' : '');
  d.innerHTML = `<strong>🚨 ${esc(ev.headline || ev.title)}</strong> (risk ${esc(ev.risk_score)})` +
    `${ev.test_run ? ' [TEST DATA]' : ''}<div class="t-why" id="twhy-${esc(ev.id)}">${whyText(ev.why)}</div>` +
    `<div style="font-size:11px;opacity:.8;margin-top:3px;">Click to show this alert on the dashboard</div>`;
  d.onclick = () => { d.remove(); focusAlert(ev.id); };
  wrap.prepend(d);
  while (wrap.children.length > 4) wrap.removeChild(wrap.lastChild);
  setTimeout(() => d.remove(), 12000);
}
function desktopPopup(ev) {
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  try {
    const n = new Notification(`Sentinel-AI ${String(ev.severity || '').toUpperCase()}${ev.test_run ? ' [TEST DATA]' : ''}`,
      {body: (ev.headline || ev.title) + (ev.risk_score != null ? ` (risk ${ev.risk_score})` : '') + '\nClick to open it on the dashboard.', tag: ev.id});
    n.onclick = () => { window.focus(); focusAlert(ev.id); n.close(); };
  } catch (e) {}
}
let autoRefreshSoon = null;
function onAlert(ev, replay) {
  addLive(ev, !replay);
  if (replay) return;
  toast(ev); beep(); desktopPopup(ev);
  clearTimeout(autoRefreshSoon);
  autoRefreshSoon = setTimeout(autoRefresh, 3000);  // pull the new alert into the main panels too
}
function connectStream() {
  const pill = document.getElementById('livePill');
  const es = new EventSource('/api/stream');
  es.addEventListener('hello', e => {
    pill.textContent = '● LIVE'; pill.className = 'live-pill on';
    try { (JSON.parse(e.data).recent || []).forEach(ev => onAlert(ev, true)); } catch (x) {}
  });
  es.addEventListener('alert', e => { try { onAlert(JSON.parse(e.data), false); } catch (x) {} });
  es.addEventListener('why', e => {
    try {
      const ev = JSON.parse(e.data);
      const txt = ev.why && ev.why.length ? whyText(ev.why) : 'Why (SHAP): unavailable';
      const a = document.getElementById('why-' + ev.id);
      if (a) a.innerHTML = ev.why && ev.why.length ? whyBlock(ev) : txt;
      const b = document.getElementById('twhy-' + ev.id); if (b) b.innerHTML = txt;
    } catch (x) {}
  });
  es.onerror = () => { pill.textContent = '● reconnecting…'; pill.className = 'live-pill off'; };
}

// ---------------- Per-alert AI explainer (local Ollama; read-only, explains only)
var _EVID = {};  // alert_id -> evidence the cached AI texts are about
var _INV = {};  // alert_id -> rendered investigation, kept across dashboard auto-refreshes
const postJson = (url, body) => fetch(url, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
let _warmAt = 0;
function warmAI() {  // load the local model before it is needed; at most once in 10 minutes
  if (Date.now() - _warmAt < 600000) return;
  _warmAt = Date.now(); postJson('/api/ai/warm', {}).catch(() => {});
}
const VERDICT = {likely_real: ['Likely real', '#ef4444'], needs_review: ['Needs analyst review', '#f59e0b'], likely_benign: ['Likely harmless', '#22c55e'],
                 test_data: ['Test / research data, not a real incident', '#94a3b8'], not_enough_data: ['Not enough data', '#94a3b8']};
const stepText = s => esc(s.tool.replace(/_/g, ' ')) + (Object.values(s.args || {}).some(v => typeof v === 'string') ? ': <code>' + esc(Object.values(s.args).filter(v => typeof v === 'string').join(', ')) + '</code>' : '');
function setInv(aid, html) {
  if (html) _INV[aid] = html; else delete _INV[aid];
  const b = document.getElementById('inv-' + aid);
  if (b) { b.innerHTML = html || ''; b.style.display = html ? 'block' : 'none'; }
}
function renderInv(r) {
  const p = r.report || {}, v = VERDICT[r.verdict] || VERDICT.needs_review;
  const list = (t, xs) => xs && xs.length ? `<div><b>${t}</b><ul>${xs.map(x => '<li>' + esc(x) + '</li>').join('')}</ul></div>` : '';
  let h = `<div style="color:${v[1]};font-weight:600;">${esc(v[0])}${r.report && r.verdict !== 'test_data' ? ` <span class="ai-note">(confidence: ${esc(p.confidence)})</span>` : ''}</div>`;
  if (r.note) h += `<div class="ai-note">${esc(r.note)}</div>`;
  if (r.report) {
    h += `<div>${esc(p.summary)}</div>` + list('Supports a real incident', p.supports) + list('Speaks against it', p.against);
    if (p.timeline && p.timeline.length) h += `<div><b>Timeline (UTC)</b><ul>${p.timeline.map(t => `<li><code>${esc(t.time)}</code> ${esc(t.event)}</li>`).join('')}</ul></div>`;
    h += list('Suggested next steps', p.next_steps) + list('Could not be checked', p.missing);
    if (p.unsupported_details && p.unsupported_details.length) h += `<div class="ai-flag">Check: ${esc(p.unsupported_details.join(', '))} is in the report but in no tool result.</div>`;
  } else h += list('Next steps (fixed rules)', r.fixed_next_steps);
  h += `<details ${r.report ? '' : 'open'}><summary>Checks done (${r.steps.length})</summary><ul>${r.steps.map(s => `<li>${stepText(s)}<div class="ai-note" style="white-space:pre-wrap;">${esc(s.result)}</div></li>`).join('')}</ul></details>`;
  return h + `<div class="ai-note">${r.planner !== 'rules' ? `${esc(r.model)}, ${esc(r.seconds)} s, names and addresses were masked before sending. ` : `Local fixed checks, ${esc(r.seconds)} s. `}Read-only: it changed no alert, case or score.</div>`;
}
async function investigateAlert(aid) {
  if (_INV[aid]) { setInv(aid, ''); return; }
  setInv(aid, '<span class="ai-note">🔎 Starting the investigation…</span>');
  try {
    let r = await postJson('/api/alerts/investigate', {id: aid}), d = await r.json();
    while (r.ok && d.state === 'running') {
      if (!_INV[aid]) return;  // closed by the analyst; the result stays on the server
      setInv(aid, `<div class="ai-note">🔎 Investigating… ${d.steps.length} checks done</div><ul>${d.steps.map(s => '<li>' + stepText(s) + '</li>').join('')}</ul>`);
      await new Promise(ok => setTimeout(ok, 1200));
      r = await fetch('/api/alerts/investigate?id=' + encodeURIComponent(aid), {credentials: 'same-origin'}); d = await r.json();
    }
    setInv(aid, r.ok && d.state === 'done' ? renderInv(d.result) : `<span class="ai-flag">${esc(d.error || 'HTTP ' + r.status)}</span>`);
  } catch (e) { setInv(aid, `<span class="ai-flag">${esc(e.message || String(e))}</span>`); }
}
var _AIEXP = {};  // alert_id -> rendered explanation, kept across dashboard auto-refreshes
async function explainAlert(aid) {
  const box = document.getElementById('aiexp-' + aid);
  if (!box) return;
  if (box.style.display === 'block' && box.dataset.done === '1') { box.style.display = 'none'; delete _AIEXP[aid]; return; }
  box.style.display = 'block'; box.dataset.done = '0';
  box.innerHTML = '<span class="ai-note">🤖 Asking the local AI… (first time can take 1-2 minutes on this CPU; cached after that)</span>';
  const draft = setInterval(async () => {  // show the text while the model is still writing it
    try {
      const p = await (await fetch('/api/alerts/explain/partial?id=' + encodeURIComponent(aid), {credentials: 'same-origin'})).json();
      const b = document.getElementById('aiexp-' + aid);
      if (b && b.dataset.done === '0' && p.explanation) b.innerHTML = '<div class="ai-note">🤖 Writing… (draft, not checked yet)</div>' +
        [['What it means (AI)', p.explanation], ['Possible impact (AI)', p.impact], ['Suggested fix (AI)', p.fix]].filter(x => x[1]).map(x => `<div><b>${x[0]}:</b> ${esc(x[1])}</div>`).join('');
    } catch (e) {}
  }, 1000);
  try {
    const r = await fetch('/api/alerts/explain?id=' + encodeURIComponent(aid), {credentials: 'same-origin'});
    const d = await r.json();
    if (!r.ok) { box.innerHTML = '<span class="ai-flag">' + esc(d.error || ('HTTP ' + r.status)) + '</span>'; return; }
    const f = d.facts || {}, ai = d.ai || {};
    let h = d.caveat ? `<div class="ai-flag" style="font-weight:600;margin-bottom:3px;">⚠ ${esc(d.caveat)}</div>` : '';
    if (ai.status === 'ok') {
      h += `<div><b>What it means (AI):</b> ${esc(ai.explanation)}</div>`;
      h += `<div><b>Possible impact (AI):</b> ${esc(ai.impact)}</div>`;
      h += `<div><b>Suggested fix (AI):</b> ${esc(ai.fix)}</div>`;
      if (ai.unsupported_details && ai.unsupported_details.length)
        h += `<div class="ai-flag">Check: the AI mentioned ${esc(ai.unsupported_details.join(', '))}, which is not in the alert facts.</div>`;
    } else {
      h += `<div class="ai-note">AI text not available: ${esc(ai.message || ai.status || 'disabled')}. Facts and fixed-rule steps below.</div>`;
    }
    h += `<div style="margin-top:4px;"><b>Data origin:</b> ${esc(f.origin || '')}${f.is_test_data ? ' <span class="ai-flag">(test/research data)</span>' : ''}</div>`;
    if (f.mitre && f.mitre.length) h += `<div><b>ATT&amp;CK:</b> ${f.mitre.map(esc).join('; ')}</div>`;
    if (f.next_steps && f.next_steps.length) h += `<div><b>Next steps (fixed rules, no AI):</b><ul>${f.next_steps.map(s => '<li>' + esc(s) + '</li>').join('')}</ul></div>`;
    h += `<div class="ai-note">${ai.status === 'ok' ? `Local model ${esc(ai.model || '')}${ai.cached ? ' (cached)' : ` · ${esc(ai.seconds)} s`}. ` : ''}The AI only explains; it does not change severity, triage or compliance. Treat it as a draft for the analyst.</div>`;
    box.innerHTML = h; box.dataset.done = '1'; _AIEXP[aid] = h;
  } catch (e) { box.innerHTML = '<span class="ai-flag">Request failed: ' + esc(e.message || String(e)) + '</span>'; }
  finally { clearInterval(draft); }
}

// ---------------- Read-only AI security chatbot
function toggleChat() {
  const p = document.getElementById('chatPanel');
  p.style.display = p.style.display === 'flex' ? 'none' : 'flex';
  if (p.style.display !== 'flex') return;
  document.getElementById('chatQ').focus();
  fetch('/api/ai/status', {credentials: 'same-origin'}).then(r => r.json()).then(s => {
    document.getElementById('chatMode').textContent = s.cloud
      ? `${s.cloud_label} (${s.cloud_model}) looks up the data itself, read-only. The question and the results go to ${s.company} with account names, host names and IP addresses masked.`
      : 'No Gemini API key is set: fixed read-only queries answer; the local AI is used only for compliance texts. Nothing leaves this PC.';
    if (!s.cloud) warmAI();
  }).catch(() => {});
}
var _CHAT = [];  // last turns, so follow-up questions work
async function sendChat(ev) {
  ev.preventDefault();
  const qi = document.getElementById('chatQ'), log = document.getElementById('chatLog'), btn = document.getElementById('chatSend');
  const q = qi.value.trim(); if (q.length < 3) return;
  const ai = document.getElementById('chatAi').checked;
  log.insertAdjacentHTML('beforeend', `<div class="ch-q">${esc(q)}</div>`);
  const pend = document.createElement('div'); pend.className = 'ch-a';
  pend.innerHTML = `<span class="ch-meta">${ai ? 'Looking up the data…' : 'Querying data…'}</span>`;
  log.appendChild(pend); log.scrollTop = log.scrollHeight; qi.value = ''; btn.disabled = true;
  try {
    const r = await fetch('/api/chat', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({question: q, ai, history: _CHAT.slice(-4)})});
    const d = await r.json();
    if (!r.ok) { pend.innerHTML = `<span class="ch-flag">${esc(d.error || ('HTTP ' + r.status))}</span>`; return; }
    const a = d.ai || {};
    let h = '';
    if (a.status === 'ok') {
      h += `<div style="white-space:pre-wrap;">${esc(a.answer)}</div>`;
      _CHAT.push({q, a: a.answer});
      if (a.unsupported_details && a.unsupported_details.length) h += `<div class="ch-flag">Check: the AI wrote ${esc(a.unsupported_details.join(', '))}, which is not in the facts below.</div>`;
      if (a.source_support && Object.keys(a.source_support).length) h += `<div class="ch-meta">Word overlap with sources: ${Object.entries(a.source_support).map(([k, v]) => esc(k) + ' ' + Math.round(v * 100) + '%').join(' · ')}</div>`;
    }
    if (a.status === 'plain') { h += `<div>${esc(a.answer)}</div>`; _CHAT.push({q, a: a.answer}); }
    if (d.note) h = `<div class="ch-flag">${esc(d.note)}</div>` + h;
    if (a.provider) h += `<details style="margin-top:4px;"><summary>Data it used (${(d.steps || []).length} lookups)</summary><ul>${(d.facts || []).map(f => '<li>' + esc(f) + '</li>').join('')}</ul></details>`;
    else h += `<div style="margin-top:4px;"><b>Facts</b>${d.source ? ' <span class="ch-meta">(' + esc(d.source) + ', ' + esc(d.window.label) + ')</span>' : ''}:<ul>${(d.facts || []).map(f => '<li>' + esc(f) + '</li>').join('')}</ul></div>`;
    h += `<div class="ch-meta">${a.status === 'ok' ? 'AI: ' + esc(a.model || '') + (a.cached ? ' (cached)' : ' · ' + esc(a.seconds) + ' s') + ' · ' : (a.message ? esc(a.message) + ' · ' : '')}${d.routed_by ? 'routed by ' + esc(d.routed_by) : ''}</div>`;
    pend.innerHTML = h;
  } catch (e) { pend.innerHTML = '<span class="ch-flag">Request failed: ' + esc(String(e)) + '</span>'; }
  finally { btn.disabled = false; log.scrollTop = log.scrollHeight; }
}

// ---------------- Organisation Policy Compliance (separate from Phase 5)
async function policyFetch(url, opts) {
  let tok = getAnalystToken(false);
  if (!tok) return null;
  const go = t => fetch(url, Object.assign({}, opts, {headers: Object.assign({}, opts.headers || {}, {'X-Sentinel-Token': t})}));
  let res = await go(tok);
  if (res.status === 401) {
    tok = getAnalystToken(true); if (!tok) return null;
    res = await go(tok);
    if (res.status === 401) sessionStorage.removeItem('sentinelAnalystToken');
  }
  let body = {};
  try { body = await res.json(); } catch (e) {}
  if (!res.ok) { window.alert(body.error || ('Request failed: HTTP ' + res.status)); return null; }
  return body;
}
const polBadge = s => {
  const c = {Pass: '#22c55e', Fail: '#ef4444', 'Not evidenced': '#f59e0b', Manual: '#94a3b8', proposed: '#f59e0b',
             confirmed: '#22c55e', edited: '#38bdf8', rejected: '#64748b'}[s] || '#94a3b8';
  return `<span style="background:${c}22;color:${c};border:1px solid ${c};border-radius:4px;padding:1px 6px;font-size:11px;white-space:nowrap;">${esc(s)}</span>`;
};
const polReq = r => r.parameter === 'manual' ? '<i>manual review</i>' :
  esc(`${r.operator} ${r.value === true ? 'required' : r.value}${r.unit && r.value !== true ? ' ' + r.unit : ''}${r.scope ? ' (' + r.scope + ')' : ''}`);
const POL_SAMPLE_TAG = '<span style="background:#a855f722;color:#c084fc;border:1px solid #a855f7;border-radius:4px;padding:1px 6px;font-size:11px;font-weight:600;white-space:nowrap;">SAMPLE / DEMO — not your organisation\'s policy</span>';
const POL_SAMPLE_CELL = '<span style="background:#a855f722;color:#c084fc;border:1px solid #a855f7;border-radius:4px;padding:0 4px;font-size:10px;font-weight:600;">SAMPLE</span>';
async function loadPolicy() {
  try {
    const d = await (await fetch('/api/policy/rules')).json();
    const doc = d.document;
    const smp = !!(doc && doc.sample);
    document.getElementById('policyDoc').innerHTML = doc
      ? (smp ? POL_SAMPLE_TAG + '<br>' : '') +
        `Active policy: <b>${esc(doc.filename)}</b> · ${esc(doc.kind)} · sha256 ${esc(doc.sha256.slice(0, 12))}… · uploaded ${esc(doc.uploaded_utc.slice(0, 19))}Z by ${esc(doc.uploaded_by)} · ` +
        `${doc.measurable_rules} measurable + ${doc.manual_rules} manual · review: ${Object.entries(d.counts || {}).map(([k, v]) => k + ' ' + v).join(', ')}`
      : (d.error ? esc(d.error) : '<b>Abhi koi policy upload nahi hui.</b> (No policy uploaded yet.) Upload your organisation\'s policy above; ' +
        'or click <i>Load SAMPLE policy (demo)</i> to see the flow with an invented organisation\'s policy.');
    const rows = (d.rules || []).map(r => `<tr>
      <td style="white-space:nowrap;">${esc(r.id.split('-').pop())}${smp ? '<br>' + POL_SAMPLE_CELL : ''}</td><td>${esc(r.category)}</td>
      <td><code>${esc(r.parameter)}</code><br>${polReq(r)}</td>
      <td style="font-size:11px;color:#cbd5e1;">“${esc(r.source_text)}”<br><span style="color:#64748b;">${esc(r.location)} · conf ${r.confidence} · ${esc((r.mapping.nist_csf || []).concat(r.mapping.iso27001 || []).join(', '))}</span></td>
      <td>${polBadge(r.status)}</td>
      <td style="white-space:nowrap;">
        <button class="btn" style="padding:2px 6px;" onclick="reviewRule('${esc(r.id)}','confirm')">✓</button>
        <button class="btn" style="padding:2px 6px;" onclick="editRule('${esc(r.id)}')">✎</button>
        <button class="btn" style="padding:2px 6px;" onclick="reviewRule('${esc(r.id)}','reject')">✗</button></td></tr>`).join('');
    document.getElementById('policyRules').innerHTML = rows
      ? '<tr><th>#</th><th>Category</th><th>Rule</th><th>Source sentence</th><th>Status</th><th>Review</th></tr>' + rows : '';
    renderPolicyResults(await (await fetch('/api/policy/results')).json());
  } catch (e) { document.getElementById('policyDoc').textContent = 'Policy module unavailable.'; }
}
function renderPolicyResults(r) {
  const c = r.counts || {};
  const smp = !!r.sample;
  document.getElementById('policyCounts').textContent = r.evaluated_utc
    ? `${smp ? 'SAMPLE / DEMO · ' : ''}Pass ${c.Pass || 0} · Fail ${c.Fail || 0} · Not evidenced ${c['Not evidenced'] || 0} · Manual ${c.Manual || 0}` : 'not evaluated';
  document.getElementById('policySummary').innerHTML = r.evaluated_utc
    ? (smp ? POL_SAMPLE_TAG + ' These results check THIS host against an invented organisation\'s demo policy.<br>' : '') +
      `Evaluated ${esc(r.evaluated_utc.slice(0, 19))}Z by ${esc(r.evaluated_by || '')} · ${r.rules_evaluated} confirmed rules · pass rate of evidenced rules ${r.pass_rate_of_evidenced ?? '—'}% · ` +
      `not evaluated: ${esc(JSON.stringify(r.rules_not_evaluated || {}))}. ${esc(r.method || '')}` : 'No evaluation yet: upload a policy, confirm its rules, then click Evaluate.';
  const rows = (r.results || []).map(x => `<tr><td>${esc(x.rule_id.split('-').pop())}${smp ? '<br>' + POL_SAMPLE_CELL : ''}</td><td>${esc(x.category)}<br><code style="font-size:11px;">${esc(x.requirement)}</code></td>
    <td>${polBadge(x.status)}</td><td style="font-size:11px;">${esc(x.evidence)}${(x.notes || []).map(n => '<br><span style="color:#f59e0b;">note: ' + esc(n) + '</span>').join('')}
    <br><span style="color:#64748b;">${esc((x.evidence_refs || []).join(' · '))}</span></td></tr>`).join('');
  document.getElementById('policyResults').innerHTML = rows ? '<tr><th>#</th><th>Rule</th><th>Result</th><th>Evidence</th></tr>' + rows : '';
}
async function uploadPolicy() {
  const f = document.getElementById('policyFile').files[0];
  if (!f) { window.alert('Choose a .pdf or .docx file first.'); return; }
  if (f.size > 10 * 1024 * 1024) { window.alert('File is larger than 10 MB.'); return; }
  document.getElementById('policyMsg').textContent = 'Uploading…';
  const out = await policyFetch('/api/policy/upload', {method: 'POST', headers: {'Content-Type': 'application/octet-stream', 'X-Filename': f.name}, body: f});
  document.getElementById('policyMsg').textContent = out ? `${out.rules_proposed} rules proposed${out.duplicate ? ' (same file as before)' : ''}. Review them below.` : '';
  loadPolicy();
}
async function loadSamplePolicy() {
  if (!window.confirm('Load the SAMPLE / DEMO policy of an invented organisation ("Sentinel Lab")? It will be clearly labelled as a demo and becomes the active policy until you upload your own.')) return;
  document.getElementById('policyMsg').textContent = 'Loading sample…';
  const out = await policyFetch('/api/policy/load-sample', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
  document.getElementById('policyMsg').textContent = out ? `SAMPLE / DEMO policy loaded: ${out.rules_proposed} rules proposed.` : '';
  loadPolicy();
}
async function reviewRule(id, action, changes) {
  const out = await policyFetch('/api/policy/rules/' + encodeURIComponent(id), {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(Object.assign({action: action}, changes || {}))});
  if (out) loadPolicy();
}
function editRule(id) {
  const op = window.prompt('Operator (>=, <=, ==):', '>=');
  if (op === null) return;
  const val = window.prompt('Value (number, or true/false):', '');
  if (val === null) return;
  const note = window.prompt('Reason for the edit (audited):', '') || '';
  reviewRule(id, 'edit', {operator: op.trim(), value: val.trim(), note: note});
}
async function evaluatePolicy() {
  document.getElementById('policyMsg').textContent = 'Evaluating against live evidence…';
  const out = await policyFetch('/api/policy/evaluate', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
  document.getElementById('policyMsg').textContent = out ? 'Evaluation done.' : '';
  if (out) renderPolicyResults(out);
}

// ---------------- SOAR-lite cases (dry-run only)
const caseColor = {open: '#ef4444', investigating: '#f59e0b', containment_approved: '#38bdf8', closed: '#64748b'};
function caseBadge(s) { const c = caseColor[s] || '#94a3b8'; return `<span style="background:${c}22;color:${c};border:1px solid ${c};border-radius:4px;padding:1px 6px;font-size:11px;">${esc(s.replace('_', ' '))}</span>`; }
async function loadCases(fromTimer) {
  try {
    const d = await (await fetch('/api/cases', {cache: 'no-store'})).json();
    const tab = document.getElementById('caseCountTab');
    tab.textContent = d.open_count || 0; tab.classList.toggle('hidden', !(d.open_count > 0));
    if (!document.getElementById('caseList')) return;
    if (fromTimer && document.querySelector('#caseList details[open]')) return;  // don't collapse what the analyst is reading
    document.getElementById('caseCounts').textContent = `open ${d.counts.open} · investigating ${d.counts.investigating} · containment approved ${d.counts.containment_approved} · closed ${d.counts.closed}`;
    const html = (d.cases || []).map(c => {
      const en = c.enrichment || {};
      const why = (en.shap_top || []).map(w => `${esc(w.feature)} ${(Number(w.contribution) >= 0 ? '+' : '')}${Number(w.contribution).toFixed(3)}`).join(' · ');
      const acts = (c.recommended_actions || []).map(a => `<div style="margin:6px 0;padding:6px;border:1px dashed #334155;border-radius:6px;">
          <b>${esc(a.title)}</b> <span class="badge-test">DRY-RUN · not executed</span> ${a.status === 'approved_dry_run' ? '<span class="badge-attack">approved by ' + esc(a.approved_by) + '</span>' : ''}
          <br><code style="display:block;white-space:pre-wrap;margin-top:4px;">${esc(a.command_text)}</code>
          ${a.rollback_text ? '<span style="font-size:11px;color:#64748b;">rollback: <code>' + esc(a.rollback_text) + '</code></span>' : ''}
          ${['open', 'investigating'].includes(c.status) ? `<br><button class="btn" style="padding:2px 8px;margin-top:4px;" onclick="caseAction('${esc(c.id)}','approve_containment','${esc(a.id)}')">Approve containment (dry-run)</button>` : ''}</div>`).join('');
      const tl = (c.timeline || []).map(t => `<li>${esc((t.ts_utc || '').slice(0, 19))}Z · <b>${esc(t.event)}</b> · ${esc(t.by)}${t.note ? ' — ' + esc(t.note) : ''}</li>`).join('');
      return `<div class="alert-card" style="border:1px solid #1e293b;border-radius:8px;padding:10px;margin-bottom:10px;">
        <div class="headline" style="font-size:14px;font-weight:600;">${caseBadge(c.status)} <code>${esc(c.id)}</code> ${esc(c.title || '')} ${c.test_run ? '<span class="badge-test">TEST DATA</span>' : ''}</div>
        <div style="font-size:12px;color:#94a3b8;margin-top:3px;">playbook <b>${esc(c.playbook.name)}</b> · ${c.alert_count} alert(s) · severity ${esc(c.severity)} · max risk ${esc(c.max_risk)} · ${esc(en.attack_technique || '')} ${en.mitre_tactic ? '(' + esc(en.mitre_tactic) + ')' : ''}
          · related alerts (same entity, ${esc(en.related_window_minutes || 60)} min): ${esc(en.related_alerts_same_entity ?? en.status)}</div>
        ${why ? '<div style="font-size:12px;color:#cbd5e1;">Why (SHAP): ' + why + '</div>' : ''}
        <details style="margin-top:6px;"><summary style="cursor:pointer;color:#93c5fd;">Recommended response, timeline and actions</summary>
          ${acts}<ul style="font-size:12px;color:#cbd5e1;">${tl}</ul>
          ${c.resolution ? '<div style="font-size:12px;">Resolution: <b>' + esc(c.resolution.code) + '</b> — ' + esc(c.resolution.note) + '</div>' : ''}
          ${c.status === 'open' ? `<button class="btn" onclick="caseAction('${esc(c.id)}','investigate')">Start investigating</button>` : ''}
          ${c.status !== 'closed' ? `<button class="btn" onclick="caseAction('${esc(c.id)}','close')">Close case</button>` : ''}
        </details></div>`;
    }).join('');
    document.getElementById('caseList').innerHTML = html || '<span style="color:#94a3b8;">No cases yet. High/Critical alerts open one automatically.</span>';
  } catch (e) { const el = document.getElementById('caseList'); if (el) el.textContent = 'Case manager unavailable.'; }
}
async function caseAction(id, action, actionId) {
  const body = {action: action};
  if (action === 'approve_containment') {
    body.action_id = actionId;
    body.note = (window.prompt('Why approve this containment? (min 10 characters, audited). Nothing will be executed.', '') || '').trim();
    if (body.note.length < 10) { window.alert('Not saved: a note of at least 10 characters is required.'); return; }
  } else if (action === 'close') {
    body.resolution = (window.prompt('Resolution: true_positive_contained, true_positive_no_action, false_positive, benign_test or duplicate', 'benign_test') || '').trim();
    body.note = (window.prompt('Closing note (min 10 characters, audited):', '') || '').trim();
    if (body.note.length < 10) { window.alert('Not saved: a note of at least 10 characters is required.'); return; }
  } else {
    body.note = (window.prompt('Optional note:', '') || '').trim();
  }
  const out = await policyFetch('/api/cases/' + encodeURIComponent(id), {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  if (out) loadCases();
}
async function loadCni() {
  const state = document.getElementById('cniState'), table = document.getElementById('cniAlerts');
  let d;
  try { d = await (await fetch('/api/cni')).json(); } catch (e) { d = {state: 'offline'}; }
  const when = t => t ? new Date(t * 1000).toLocaleString() : '-';
  const line = {
    watching: 'Watching live. Judged up to ' + when(d.judged_until) + '.',
    learning: 'Learning the normal traffic: ' + Math.round((d.learn_progress || 0) * 100) + '%. No alerts until this ends.',
    stale: 'NOT WATCHING: the detector has stopped answering with new results.',
    offline: 'OFFLINE: the plant container is not running (docker compose project sentinel-cni-lab).',
    invalid: 'NOT WATCHING: unexpected answer from the detector.'}[d.state] || 'Unknown state.';
  const good = d.state === 'watching';
  state.innerHTML = `<b style="color:${good ? '#4ade80' : '#fbbf24'};">${esc(line)}</b>` + (d.urgent === undefined ? '' :
    ` ${esc(d.urgent)} urgent, ${esc(d.review)} to check, ${esc(d.packets_last_hour)} packets in memory.`);
  const rows = (d.alerts || []).map(a => `<tr><td>${esc(when(a.first))}</td><td><span class="sev sev-${a.level === 'urgent' ? 'high' : 'low'}">${a.level === 'urgent' ? 'URGENT' : 'CHECK'}</span></td>
    <td>${esc(a.meaning)}</td><td>${esc(a.address)}${a.device ? ' (' + esc(a.device) + ')' : ''}</td></tr>`).join('');
  table.innerHTML = '<tr><th>Time</th><th>Level</th><th>What the detector saw</th><th>Device (simulated)</th></tr>' +
    (rows || '<tr><td colspan="4" style="color:#94a3b8;">No alerts.</td></tr>');
}
async function loadDbDemo() {
  const state = document.getElementById('dbDemoState'), table = document.getElementById('dbDemoAlerts');
  let d;
  try { d = await (await fetch('/api/db-demo')).json(); } catch (e) { d = {available: false}; }
  const when = t => t ? new Date(t).toLocaleString() : '-';
  state.innerHTML = d.available
    ? `<b>${esc(d.events)}</b> database events recorded, newest ${esc(when(d.last_event))}. <b>${esc(d.alert_count)}</b> demo alerts, ${esc((d.rules_fired || []).length)} of ${esc(d.rules_total)} rules have fired.`
    : '<b style="color:#fbbf24;">The demo records cannot be read right now.</b>';
  const rows = (d.alerts || []).map(a => `<tr><td>${esc(when(a.time))}</td><td><span class="sev sev-${['critical', 'high', 'medium', 'low'].includes(a.severity) ? a.severity : 'low'}">${esc(a.severity)}</span></td>
    <td>${esc(a.title)}</td><td><code>${esc(a.user)}</code></td><td>${esc(a.reason)}<div style="font-size:11px;color:#94a3b8;">${esc(a.statement)}</div></td><td>${esc(a.advice)}</td></tr>`).join('');
  table.innerHTML = '<tr><th>Time</th><th>Level</th><th>What happened</th><th>Demo account</th><th>Details</th><th>Advice</th></tr>' +
    (rows || '<tr><td colspan="6" style="color:#94a3b8;">No alerts.</td></tr>');
}
setInterval(() => { if (!document.getElementById('tab-cni').classList.contains('hidden')) loadCni(); }, 5000);
setInterval(() => loadCases(true), 15000);
loadCases();

loadSnapshot(false).then(() => { try { lastGenerated = null; } catch (e) {} });
connectStream();
</script>
<button id="chatFab" onclick="toggleChat()" title="Ask questions about your security data (read-only)">💬 Ask Sentinel</button>
<div id="chatPanel">
  <div class="ch-head"><span>💬 Sentinel AI Assistant <span class="ch-meta">(read-only)</span></span>
    <span><label class="ch-meta" title="Off = facts from fixed queries only: instant, and nothing is sent anywhere."><input type="checkbox" id="chatAi" checked /> AI</label>
    <button class="tr-btn" onclick="toggleChat()">✕</button></span></div>
  <div id="chatLog"><div class="ch-a">Ask about failed logins, network attacks, insider alerts, host events, compliance or posture. Add a time like "last 6 hours" or "7 days" (default: last 24 hours).<div class="ch-meta" id="chatMode">Read-only: it cannot change anything.</div></div></div>
  <form onsubmit="sendChat(event)"><input id="chatQ" maxlength="300" placeholder="e.g. How many failed logins in the last 24 hours?" autocomplete="off" /><button class="btn btn-primary" id="chatSend">Ask</button></form>
</div>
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

    def _stream(self) -> None:
        """Server-Sent Events: pushes new high/critical alerts as the watcher finds them (keep-alive comments
        every SSE_KEEPALIVE_SECONDS). The browser's EventSource reconnects on its own."""
        if _WATCHER is None:
            self._send_json(503, {"error": "alert watcher not running"})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        q = _WATCHER.subscribe()

        def send(data: str) -> None:
            self.wfile.write(data.encode("utf-8"))
            self.wfile.flush()

        try:
            hello = {"type": "hello", "status": _WATCHER.status(),
                     "recent": [dict(e, replay=True) for e in _WATCHER.recent[-10:]]}
            send("retry: 3000\nevent: hello\ndata: " + json.dumps(hello) + "\n\n")
            while True:
                try:
                    ev = q.get(timeout=SSE_KEEPALIVE_SECONDS)
                except Exception:  # queue.Empty
                    send(": keepalive " + time.strftime("%H:%M:%S") + "\n\n")
                    continue
                send(f"id: {ev.get('id', '')}\nevent: {ev.get('type', 'alert')}\ndata: " + json.dumps(ev) + "\n\n")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            _WATCHER.unsubscribe(q)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path in PAGE_FILES:
            name, ctype = PAGE_FILES[path]
            self._send_bytes(200, ctype, (STATIC_DIR / name).read_bytes(), {"Cache-Control": "no-cache"})
            return

        if path == "/classic":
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
                    "realtime": realtime_status(),
                },
            )
            return

        if path == "/api/stream":
            self._stream()
            return

        if path == "/api/alerts/explain":
            if explain_alert is None:
                self._send_json(503, {"error": "AI explainer module unavailable"})
                return
            aid = str(parse_qs(parsed.query).get("id", [""])[0])[:32]
            res = explain_alert(_REFRESHER.current(), aid)
            self._send_json(int(res.pop("http", 500)), res)
            return

        if path == "/api/alerts/explain/partial":
            aid = str(parse_qs(parsed.query).get("id", [""])[0])[:32]
            self._send_json(200, llm_ollama.partial_fields(aid, ("explanation", "impact", "fix")) if llm_ollama else {})
            return

        if path == "/api/alerts/investigate":
            aid = str(parse_qs(parsed.query).get("id", [""])[0])[:32]
            job = alert_investigator.status(aid) if alert_investigator else None
            self._send_json(200 if job else 404, job or {"error": "no investigation for this alert"})
            return

        if path == "/api/cni":
            self._send_json(200, cni_client.status())
            return

        if path == "/api/db-demo":
            es, auth, ca = _es_context()
            self._send_json(200, db_demo_client.status(lambda p, body: _es_request("POST", es, p, auth, ca, payload=body)))
            return

        if path == "/api/ai/status":
            self._send_json(200, claude_chat.cloud_status() if claude_chat else {"cloud": None})
            return

        if path == "/api/alerts/live":
            st = realtime_status()
            st["recent"] = list(_WATCHER.recent) if _WATCHER else []
            self._send_json(200, st)
            return

        if path == "/api/snapshot":
            qs = parse_qs(parsed.query)
            mode = qs.get("refresh", ["0"])[0]
            if mode == "async":  # auto-refresh: never waits; starts a background refresh when stale
                started = request_auto_refresh()
                snap = dict(_REFRESHER.current() or {})
                snap["refresh_status"] = {"auto": True, "started": started, "refreshing": _REFRESHER.refreshing,
                                          "age_s": round(time.monotonic() - _REFRESHER.last_refresh_mono, 1)}
                self._send_json(200, snap)
                return
            force = mode in ("1", "true", "yes")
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

        if path == "/api/assessment-report":
            self._assessment_report(parse_qs(parsed.query))
            return

        if path in CONSOLE_VIEWS:
            try:
                self._send_json(200, _console_view(path))
            except Exception as exc:
                print(f"[console] {path}: {type(exc).__name__}", flush=True)
                self._send_json(503, {"error": "This data is not available right now. Try again in a minute."})
            return

        if path.startswith("/api/assessment-reports/"):
            f = soc_views.report_file(ASSESSMENT_DIR, path[len("/api/assessment-reports/"):])
            if f is None:
                self._send_json(404, {"error": "Unknown report"})
                return
            self._send_bytes(200, "application/pdf", f.read_bytes(), {"Content-Disposition": f'attachment; filename="{f.name}"', "Cache-Control": "no-store"})
            return

        if path == "/api/cases" or path.startswith("/api/cases/"):
            if _CASES is None:
                self._send_json(503, {"error": "case manager not running"})
                return
            if path == "/api/cases":
                self._send_json(200, _CASES.summary())
            else:
                c = _CASES.get(path[len("/api/cases/"):][:64])
                self._send_json(200 if c else 404, c or {"error": "Unknown case"})
            return

        if path in ("/api/policy/rules", "/api/policy/results"):
            if _POLICY_STORE is None:
                self._send_json(503, {"error": f"policy module unavailable ({_POLICY_IMPORT_ERROR})"})
                return
            try:
                if path == "/api/policy/rules":
                    out = _POLICY_STORE.active()
                    out["label"] = "Organisation Policy Compliance (separate from the Phase 5 NIST/ISO score)"
                    self._send_json(200, out)
                else:
                    self._send_json(200, _POLICY_STORE.results_for_active() or {"results": [], "counts": {}, "evaluated_utc": None})
            except Exception as exc:
                self._send_json(500, {"error": f"policy store error: {type(exc).__name__}"})
            return

        self._send_json(404, {"error": "Not found"})

    def _assessment_report(self, qs: Dict[str, Any]) -> None:
        """GET /api/assessment-report?range=24h  or  ?range=custom&start=<ISO>&end=<ISO> -> PDF download."""
        if generate_assessment is None:
            self._send_json(503, {"error": f"assessment report module unavailable ({_ASSESS_IMPORT_ERROR})"})
            return
        rng = str(qs.get("range", ["24h"])[0])[:16]
        start = str(qs.get("start", [""])[0])[:40] or None
        end = str(qs.get("end", [""])[0])[:40] or None
        if not _ASSESS_LOCK.acquire(blocking=False):
            self._send_json(429, {"error": "A report is already being generated; try again in a minute."})
            return
        try:
            res = generate_assessment(rng, start, end, ai=str(qs.get("ai", ["1"])[0]) != "0")
        except RangeError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        except Exception as exc:
            self._send_json(500, {"error": f"report generation failed ({type(exc).__name__})"})
            return
        finally:
            _ASSESS_LOCK.release()
        self._send_bytes(200, "application/pdf", res["pdf_bytes"], {
            "Content-Disposition": f'{"inline" if str(qs.get("inline", ["0"])[0]) == "1" else "attachment"}; filename="{res["report_id"]}.pdf"',
            "X-Report-Id": res["report_id"], "X-Report-Seconds": str(res["seconds"]),
            "X-Report-SHA256": res["sha256"], "Cache-Control": "no-store"})

    # ------------------------------------------------------------ policy module (token-protected writes)
    def _policy_auth(self, event: str, **ctx: Any) -> Optional[str]:
        """Return the analyst name, or send 401/503 (audited) and return None. Same tokens as triage."""
        client_ip = str(self.client_address[0] if self.client_address else "")
        if _POLICY_STORE is None:
            self._send_json(503, {"error": f"policy module unavailable ({_POLICY_IMPORT_ERROR})"})
            return None
        analysts = active_analysts()
        presented = self.headers.get(TOKEN_HEADER, "")
        name = authenticate(presented, analysts) if (analysts and presented) else None
        if name:
            return name
        if not analysts:
            code, result, msg = 503, "refused_no_analysts_configured", "Policy changes are disabled: no analyst tokens are configured."
        elif not presented:
            code, result, msg = 401, "rejected_missing_token", f"Analyst token required ({TOKEN_HEADER} header)."
        else:
            code, result, msg = 401, "rejected_invalid_token", "Invalid or revoked analyst token."
        _POLICY_STORE.audit(event=event, result=result, http_status=code, analyst="", client_ip=client_ip, **ctx)
        self._send_json(code, {"error": msg})
        return None

    def _json_only(self) -> bool:
        """AI calls cost CPU or API credit: requiring this header stops another web page from triggering them (CORS preflight)."""
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() == "application/json":
            return True
        self._send_json(415, {"error": "Content-Type must be application/json"})
        return False

    def _read_json_body(self, limit: int = 64 * 1024) -> Optional[Dict[str, Any]]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > limit:
            self._send_json(413, {"error": "Request body too large"})
            return None
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8") if length > 0 else "{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Invalid JSON body"})
            return None
        return body if isinstance(body, dict) else {}

    def _policy_post(self, path: str) -> None:
        client_ip = str(self.client_address[0] if self.client_address else "")
        if path == "/api/policy/upload":
            length = int(self.headers.get("Content-Length", "0") or 0)
            fname = Path(str(self.headers.get("X-Filename", "") or "")).name[:120]
            analyst = self._policy_auth("policy_upload", filename=fname)
            if analyst is None:
                return
            max_bytes = policy_extractor.MAX_BYTES
            if length <= 0 or length > max_bytes:
                _POLICY_STORE.audit(event="policy_upload", result="rejected_size", http_status=413, analyst=analyst,
                                    client_ip=client_ip, filename=fname, bytes=length)
                self._send_json(413, {"error": f"Upload must be 1..{max_bytes} bytes (10 MB)."})
                return
            data = self.rfile.read(length)
            try:
                out = _POLICY_STORE.ingest(fname, data, analyst)
            except policy_extractor.PolicyInputError as exc:
                _POLICY_STORE.audit(event="policy_upload", result="rejected_input", http_status=400, analyst=analyst,
                                    client_ip=client_ip, filename=fname, reason=str(exc))
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {"status": "ok", "duplicate": out["duplicate"], "document": out["document"],
                                  "rules_proposed": len(out["rules"]),
                                  "note": "Rules are PROPOSED. Confirm, edit or reject each one before evaluation."})
            return

        if path == "/api/policy/load-sample":
            if self._read_json_body() is None:
                return
            analyst = self._policy_auth("policy_load_sample")
            if analyst is None:
                return
            sample = next((p for p in POLICY_SAMPLE_CANDIDATES if p.is_file()), None)
            if sample is None:
                self._send_json(404, {"error": "Sample policy file is not available on this server."})
                return
            out = _POLICY_STORE.ingest(sample.name, sample.read_bytes(), analyst, sample=True)
            self._send_json(200, {"status": "ok", "sample": True, "document": out["document"],
                                  "rules_proposed": len(out["rules"]),
                                  "note": "SAMPLE / DEMO policy of an invented organisation - not your organisation's policy."})
            return

        if path.startswith(POLICY_RULE_PATH):
            rule_id = path[len(POLICY_RULE_PATH):][:64]
            body = self._read_json_body()
            if body is None:
                return
            action = str(body.get("action") or "")[:16]
            analyst = self._policy_auth("policy_rule_review", rule_id=rule_id, action=action)
            if analyst is None:
                return
            changes = {k: body[k] for k in ("operator", "value", "unit", "scope") if k in body}
            try:
                rule = _POLICY_STORE.review(rule_id, action, analyst, changes, str(body.get("note") or ""))
            except KeyError:
                self._send_json(404, {"error": f"Unknown rule {rule_id}"})
                return
            except ValueError as exc:
                _POLICY_STORE.audit(event="policy_rule_review", result="rejected_validation", http_status=400,
                                    analyst=analyst, client_ip=client_ip, rule_id=rule_id, reason=str(exc))
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {"status": "ok", "rule": rule})
            return

        if path == "/api/policy/evaluate":
            if self._read_json_body() is None:
                return
            analyst = self._policy_auth("policy_evaluate")
            if analyst is None:
                return
            act = _POLICY_STORE.active()
            if not act["document"]:
                self._send_json(400, {"error": "No policy uploaded yet."})
                return
            results = policy_evaluator.evaluate(_policy_evidence_context(), act["document"], act["rules"])
            results["evaluated_by"] = analyst
            results["sample"] = act["sample"]
            _POLICY_STORE.save_results(results)
            _POLICY_STORE.audit(event="policy_evaluate", result="success", http_status=200, analyst=analyst,
                                client_ip=client_ip, document_id=act["document"]["id"], counts=results["counts"],
                                rules_evaluated=results["rules_evaluated"])
            self._send_json(200, results)
            return

        self._send_json(404, {"error": "Not found"})

    def _stream_ingest(self) -> None:
        """Push path: the Phase 3 receiver hands over an alert right after indexing it (ES poller = fallback)."""
        client_ip = str(self.client_address[0] if self.client_address else "")
        code, reason = check_ingest(client_ip, self.headers.get("X-Forwarded-For"),
                                    self.headers.get(INGEST_HEADER), os.environ.get("SENTINEL_STREAM_INGEST_SECRET", ""))
        if code != 200:
            self._send_json(code, {"error": reason})
            return
        if _WATCHER is None:
            self._send_json(503, {"error": "alert watcher not running"})
            return
        body = self._read_json_body(limit=256 * 1024)
        if body is None:
            return
        result, ev = _WATCHER.ingest_hit(body)
        self._send_json(200, {"result": result, "id": (ev or {}).get("id")})

    def _case_post(self, case_id: str) -> None:
        """SOAR-lite analyst workflow (dry-run only). Same per-analyst tokens as triage; every attempt audited."""
        client_ip = str(self.client_address[0] if self.client_address else "")
        if _CASES is None:
            self._send_json(503, {"error": "case manager not running"})
            return
        body = self._read_json_body()
        if body is None:
            return
        action = str(body.get("action") or "")[:32]
        analysts = active_analysts()
        presented = self.headers.get(TOKEN_HEADER, "")
        analyst = authenticate(presented, analysts) if (analysts and presented) else None
        if not analyst:
            if not analysts:
                code, result, msg = 503, "refused_no_analysts_configured", "Case changes are disabled: no analyst tokens are configured."
            elif not presented:
                code, result, msg = 401, "rejected_missing_token", f"Analyst token required ({TOKEN_HEADER} header)."
            else:
                code, result, msg = 401, "rejected_invalid_token", "Invalid or revoked analyst token."
            _CASES.audit(event="case_change_attempt", result=result, http_status=code, case_id=case_id,
                         action=action, client_ip=client_ip, by="")
            self._send_json(code, {"error": msg})
            return
        try:
            case = _CASES.transition(case_id, action, analyst, note=str(body.get("note") or ""),
                                     action_id=str(body.get("action_id") or "")[:64],
                                     resolution=str(body.get("resolution") or "")[:40], client_ip=client_ip)
        except KeyError:
            self._send_json(404, {"error": f"Unknown case {case_id}"})
            return
        except ValueError as exc:
            _CASES.audit(event="case_change_attempt", result="rejected_validation", http_status=400, case_id=case_id,
                         action=action, client_ip=client_ip, by=analyst, reason=str(exc))
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, {"status": "ok", "case": case,
                              "note": "Dry-run only: Sentinel-AI never executes containment commands."})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/cases/"):
            self._case_post(parsed.path[len("/api/cases/"):][:64])
            return
        if parsed.path == "/api/stream/ingest":
            self._stream_ingest()
            return
        if parsed.path.startswith("/api/policy/"):
            self._policy_post(parsed.path)
            return
        if parsed.path == "/api/chat":
            if chat_answer is None:
                self._send_json(503, {"error": "chatbot module unavailable"})
                return
            if not self._json_only():
                return
            body = self._read_json_body(limit=32 * 1024)
            if body is None:
                return
            hist = body.get("history")
            hist = [h for h in hist if isinstance(h, dict)][-4:] if isinstance(hist, list) else []
            res = chat_answer(str(body.get("question") or ""), _REFRESHER.current(), use_ai=body.get("ai", True) is not False, history=hist)
            self._send_json(int(res.pop("http", 500)), res)
            return
        if parsed.path == "/api/alerts/investigate":
            if alert_investigator is None:
                self._send_json(503, {"error": "investigation module unavailable"})
                return
            if not self._json_only():
                return
            body = self._read_json_body(limit=1024)
            if body is None:
                return
            res = alert_investigator.start(_REFRESHER.current(), str(body.get("id") or "")[:32])
            self._send_json(int(res.pop("http", 500)), res)
            return
        if parsed.path == "/api/ai/warm":
            if not self._json_only():
                return
            self._send_json(200, {"loading": bool(llm_ollama and llm_ollama.warm())})
            return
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
                    evidence=evidence_for(_REFRESHER.current(), req_alert),
                )
            except ValueError as exc:
                _reject(400, "rejected_validation", str(exc), analyst=analyst_name)
                return
            except TriageStateError as exc:
                _reject(503, "refused_state_unavailable", str(exc), analyst=analyst_name)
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
    start_realtime()
    server = ThreadingHTTPServer(("0.0.0.0", port), DashboardHandler)
    server.daemon_threads = True
    print(f"Sentinel-AI Phase 6 Unified Dashboard listening on http://0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
