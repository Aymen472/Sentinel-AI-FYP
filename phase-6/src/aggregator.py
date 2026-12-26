"""Multi-phase live telemetry, AI metrics, and compliance aggregator for Phase 6."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

try:
    from mitre_attack import NETWORK_FAMILY_MAP, tags_for_insider, tags_for_network  # metadata only
except Exception:  # pragma: no cover
    NETWORK_FAMILY_MAP = {}
    tags_for_insider = None
    tags_for_network = None

PHASE6_ROOT = Path(__file__).resolve().parents[1]
VALID_TRIAGE_STATUSES = {"open", "investigating", "resolved", "false_positive"}
CLOSING_TRIAGE_STATUSES = {"resolved", "false_positive"}
MIN_JUSTIFICATION_CHARS = 10

# Posture constants (documented; the sensitivity table in each snapshot shows their effect at +/-20%).
DEFAULT_POSTURE_PARAMS: Dict[str, float] = {
    "w_platform": 0.20,          # pillar weights (renormalised over pillars whose data is available)
    "w_network": 0.25,
    "w_insider": 0.25,
    "w_compliance": 0.30,
    "net_attack_rate_cap": 60.0,  # max points lost for live attack rate
    "net_per_open_alert": 3.0,    # points per open/investigating network alert
    "net_open_alert_cap": 25.0,
    "net_stale_capture": 15.0,    # points lost when the last live capture is older than STALE_CAPTURE_DAYS
    "ins_per_open_high": 5.5,     # points per open high-severity insider alert
    "ins_high_cap": 55.0,
    "ins_per_open_medium": 2.0,
    "ins_medium_cap": 20.0,
    "pen_per_noncompliant": 5.0,  # penalty points per Non-compliant control
    "pen_cluster_red": 10.0,
}


# Dataset rows replayed before the sentinel.test_run flag existed (14 Nov 2026). They carry CICIDS2017 labels and lab
# addresses, not traffic of this network, so they are replay data. Same rule as the assessment report.
REPLAY_DATASETS = ["cicids2017_replay", "cicids2017_api", "cicids2017_api_batch", "cicids2017_phase3_replay"]
# Phase 4 demo batch: synthetic V3 employees (EMP_0001 ...), not accounts of this organisation.
SYNTHETIC_INSIDER_QUERY: Dict[str, Any] = {
    "bool": {"must": [{"term": {"event.dataset.keyword": "sentinel.insider_threat"}},
                      {"prefix": {"user.name.keyword": "EMP_"}}]}
}
# v4's own verdict on a flow: sentinel.v4_second_opinion.alert where stored (v11j decided), else sentinel.alert (v4 decided).
V4_ALERT_QUERY: Dict[str, Any] = {"bool": {"should": [
    {"term": {"sentinel.v4_second_opinion.alert": True}},
    {"bool": {"must": [{"term": {"sentinel.alert": True}}],
              "must_not": [{"exists": {"field": "sentinel.v4_second_opinion"}}]}}], "minimum_should_match": 1}}

LIVE_NETWORK_QUERY: Dict[str, Any] = {
    "bool": {"must_not": [{"term": {"sentinel.test_run": True}}, {"terms": {"event.dataset.keyword": REPLAY_DATASETS}}]}
}
MAX_POSTURE_ALERTS = 1000
MAX_OPEN_SHOWN, MAX_CLOSED_SHOWN, MAX_DEMO_SHOWN, MAX_FEED = 40, 8, 3, 70
# "No attacks seen" in an old capture says little about today, so a stale capture cannot score 100.
STALE_CAPTURE_DAYS = 7


def capture_age_days(latest: Any, now: Optional[datetime] = None) -> Optional[float]:
    try:
        ts = datetime.fromisoformat(str(latest).replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0.0, ((now or datetime.now(timezone.utc)) - ts).total_seconds() / 86400.0)


def is_network_replay(test_run: Any, dataset: Any) -> bool:
    return bool(test_run) or str(dataset or "") in REPLAY_DATASETS


def is_synthetic_insider(dataset: Any, user: Any) -> bool:
    return str(dataset or "") == "sentinel.insider_threat" and str(user or "").startswith("EMP_")


def _default_reports_dir() -> Path:
    return Path(os.environ.get("PHASE6_REPORTS_OUT", str(PHASE6_ROOT / "reports")))


def _load_triage_state(reports_dir: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    rdir = reports_dir or _default_reports_dir()
    path = rdir / "alert_triage_state.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


class TriageStateError(RuntimeError):
    """The triage state file cannot be read or written; nothing was changed."""


# The dashboard serves requests in parallel. Without this lock, quick repeated clicks read a half-written state file as
# empty and saved only their own entry over every earlier decision (happened on 2026-12-25).
_TRIAGE_LOCK = threading.Lock()


def _read_triage_state_strict(path: Path) -> Dict[str, Dict[str, Any]]:
    """State to build a new version on. An unreadable file is an error here, never 'no decisions'."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TriageStateError(f"{path.name} is unreadable ({type(exc).__name__}); triage change not saved.") from exc
    if not isinstance(data, dict):
        raise TriageStateError(f"{path.name} is not a JSON object; triage change not saved.")
    return data


def _write_triage_state(path: Path, state: Dict[str, Dict[str, Any]]) -> None:
    """Replace the file in one step, so a reader sees the old or the new version and never a part of it."""
    tmp = path.with_suffix(".json.tmp")
    try:
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        for attempt in range(20):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:  # Windows: another process has the file open for a moment
                if attempt == 19:
                    raise
                time.sleep(0.05)
    except OSError as exc:
        raise TriageStateError(f"{path.name} could not be written ({type(exc).__name__}); triage change not saved.") from exc


def _triage_justified(entry: Dict[str, Any]) -> bool:
    """A closure only counts if a named analyst gave a written justification."""
    return bool(
        str(entry.get("analyst", "")).strip()
        and len(str(entry.get("note", "")).strip()) >= MIN_JUSTIFICATION_CHARS
    )


REOPENED_TEXT = "Reopened: new evidence after closure"


def insider_alert_id(index: Any, doc_id: Any) -> str:
    """Stable id of an insider alert. The 10-minute job re-scores the same document, so its time and text change."""
    return hashlib.sha1(f"INSIDER UEBA|{index}|{doc_id}".encode("utf-8")).hexdigest()[:12]


def insider_evidence(risk_score: Any, reasons: Any) -> Dict[str, Any]:
    """What a triage decision is based on: the risk and the kinds of reasons (text before the first bracket)."""
    try:
        risk = round(float(risk_score), 2)
    except (TypeError, ValueError):
        risk = 0.0
    return {"risk_score": risk, "reason_kinds": sorted({str(r).split("(")[0].strip() for r in (reasons or [])} - {""})}


def evidence_for(snapshot: Optional[Dict[str, Any]], alert_id: str) -> Optional[Dict[str, Any]]:
    """Current evidence of an insider alert, from the server's own snapshot (never from the request)."""
    for a in ((snapshot or {}).get("insider_ueba") or {}).get("recent_alerts") or []:
        if a.get("doc_id") and insider_alert_id(a.get("doc_index"), a["doc_id"]) == alert_id:
            return insider_evidence(a.get("risk_score"), a.get("reasons"))
    return None


def new_evidence(closed_on: Any, current: Dict[str, Any]) -> str:
    """Why a closed insider alert must be looked at again; empty if nothing was added since the closure."""
    if not isinstance(closed_on, dict):
        return "the evidence at closure was not recorded"
    parts = []
    old_risk = float(closed_on.get("risk_score") or 0.0)
    if current["risk_score"] > old_risk:
        parts.append(f"risk {old_risk:g} -> {current['risk_score']:g}")
    added = [k for k in current["reason_kinds"] if k not in (closed_on.get("reason_kinds") or [])]
    if added:
        parts.append("new: " + ", ".join(added))
    return "; ".join(parts)


def apply_triage(item: Dict[str, Any], triage_state: Dict[str, Dict[str, Any]]) -> None:
    """Set alert_id and the triage fields of one feed item.

    Insider items with a document id use the stable id. Decisions stored earlier under the old text-based key still
    count until there is one under the stable id. A stable id must not hide new evidence, so a closure under it only
    holds while the document has no higher risk and no new kind of reason.
    """
    raw_key = f"{item['source']}|{item['entity']}|{item['timestamp']}|{item['summary']}"
    aid = old_id = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:12]
    doc = item.pop("_doc", None)
    if doc and doc[1]:
        aid = insider_alert_id(*doc)
    stable = aid != old_id and aid in triage_state
    entry = triage_state.get(aid) or triage_state.get(old_id) or {}
    status = entry.get("status", "open")
    if status not in VALID_TRIAGE_STATUSES:
        status = "open"
    reopened = ""
    if stable and status in CLOSING_TRIAGE_STATUSES:
        why = new_evidence(entry.get("evidence"), item["evidence"])
        if why:
            status, reopened = "open", f"{REOPENED_TEXT} ({why})"
    item["alert_id"] = aid
    item["triage_status"] = status
    item["triage_reopened"] = reopened
    item["triage_note"] = entry.get("note", "")
    item["triage_analyst"] = entry.get("analyst", "")
    item["triage_justified"] = _triage_justified(entry) if status in CLOSING_TRIAGE_STATUSES else None
    item["triage_updated_utc"] = entry.get("updated_utc")


def save_triage_entry(
    reports_dir: Path,
    alert_id: str,
    status: str,
    note: str = "",
    analyst: str = "",
    client: str = "",
    audit_extra: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    clean_status = str(status or "").strip().lower()
    if clean_status not in VALID_TRIAGE_STATUSES:
        raise ValueError(f"Invalid triage status '{status}'. Must be one of {sorted(VALID_TRIAGE_STATUSES)}.")
    clean_id = str(alert_id or "").strip()
    if not clean_id:
        raise ValueError("alert_id is required.")
    clean_analyst = str(analyst or "").strip()[:80]
    clean_note = str(note or "").strip()[:1000]
    if clean_status in CLOSING_TRIAGE_STATUSES and not _triage_justified({"analyst": clean_analyst, "note": clean_note}):
        raise ValueError(
            f"Closing an alert as '{clean_status}' requires an analyst name and a justification note "
            f"of at least {MIN_JUSTIFICATION_CHARS} characters."
        )

    reports_dir.mkdir(parents=True, exist_ok=True)
    entry = {
        "status": clean_status,
        "note": clean_note,
        "analyst": clean_analyst,
        "updated_utc": datetime.now(timezone.utc).isoformat(),
    }
    if evidence:
        entry["evidence"] = evidence
    state_path = reports_dir / "alert_triage_state.json"
    with _TRIAGE_LOCK:
        state = _read_triage_state_strict(state_path)
        previous = state.get(clean_id, {}).get("status", "open")
        state[clean_id] = entry
        _write_triage_state(state_path, state)
        # Append-only audit trail: every triage change is kept, never rewritten.
        audit = {"alert_id": clean_id, "from": previous, "to": clean_status, "client": str(client or "")[:64], **entry}
        if audit_extra:
            audit.update({k: v for k, v in audit_extra.items() if k not in audit})
        with (reports_dir / "alert_triage_audit.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(audit) + "\n")
    return {"alert_id": clean_id, **entry}


def trim_feed(feed: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Cut the model alerts of the feed to a readable length.

    An open live alert lowers the posture score, so the analyst must be able to see and triage it: open and
    closed ones have separate limits per source. Before 2026-12-21 closed
    alerts with a higher risk could push open ones out of the list while they still cost points.
    """
    def is_open(i: Dict[str, Any]) -> bool:
        closed = i.get("triage_status") in CLOSING_TRIAGE_STATUSES and bool(i.get("triage_justified"))
        return not closed

    keep, shown = set(), {}
    for idx, item in enumerate(feed):
        if item["source"] in {"NETWORK AI", "INSIDER UEBA"}:
            demo = item["provenance"] in {"REPLAY_TEST", "UEBA_BATCH"}
            state = "demo" if demo else ("open" if is_open(item) else "closed")
            limit = {"demo": MAX_DEMO_SHOWN, "open": MAX_OPEN_SHOWN, "closed": MAX_CLOSED_SHOWN}[state]
            slot = (item["source"], state)
            if shown.get(slot, 0) >= limit:
                continue
            shown[slot] = shown.get(slot, 0) + 1
        keep.add(idx)
    return [item for idx, item in enumerate(feed) if idx in keep]


def _grade(score: Optional[float]) -> str:
    if score is None:
        return "?"
    return "A" if score >= 85 else ("B" if score >= 75 else ("C" if score >= 65 else ("D" if score >= 50 else "F")))


def compute_posture(inp: Dict[str, Any], params: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    """Pure security-posture calculation. Pillars whose data source is unavailable are marked
    'unknown' and excluded (weights renormalised) instead of being scored 0, so an outage shows up
    in Operational Health, not as a fake security failure. Triage closures count only if justified."""
    P = dict(DEFAULT_POSTURE_PARAMS)
    P.update(params or {})

    pillars: List[Dict[str, Any]] = []
    platform = (
        (30.0 if inp["es_reachable"] else 0.0)
        + (25.0 if (inp["ca_ok"] and inp["es_reachable"]) else 0.0)
        + (20.0 if inp["kibana_reachable"] else 0.0)
        + (25.0 if inp["local_live_win"] else 0.0)
    )
    pillars.append({"key": "platform", "name": "Platform & Live CNI Telemetry", "score": round(platform, 1), "known": True})

    if not inp["es_reachable"]:
        net, net_known = None, False
    elif inp["network_total_docs"] <= 0:
        net, net_known = 0.0, True
    elif inp["live_flow_count"] <= 0:
        net, net_known = None, False  # replay data only: nothing is known about this network
    else:
        rate = float(inp["live_attack_count"]) / float(max(inp["live_flow_count"], 1))
        raw = 100.0 - min(P["net_attack_rate_cap"], P["net_attack_rate_cap"] * rate) - min(
            P["net_open_alert_cap"], P["net_per_open_alert"] * inp["open_net_alerts"]
        ) - (P["net_stale_capture"] if inp.get("network_capture_stale") else 0.0)
        net, net_known = round(max(10.0, min(100.0, raw)), 1), True
    pillars.append({"key": "network", "name": "Network AI Defense", "score": net, "known": net_known})

    if not inp["es_reachable"]:
        ins, ins_known = None, False
    elif inp["insider_total_docs"] <= 0:
        ins, ins_known = 0.0, True
    elif inp.get("insider_live_docs", inp["insider_total_docs"]) <= 0:
        ins, ins_known = None, False  # synthetic demo sessions only
    else:
        raw = 100.0 - min(P["ins_high_cap"], P["ins_per_open_high"] * inp["effective_high_in"]) - min(
            P["ins_medium_cap"], P["ins_per_open_medium"] * inp["effective_med_in"]
        )
        ins, ins_known = round(max(10.0, min(100.0, raw)), 1), True
    pillars.append({"key": "insider", "name": "Insider Threat UEBA", "score": ins, "known": ins_known})

    comp = inp.get("comp_score")
    pillars.append({"key": "compliance", "name": "Compliance & Governance", "score": (round(float(comp), 1) if comp is not None else None), "known": comp is not None})

    weights = {"platform": P["w_platform"], "network": P["w_network"], "insider": P["w_insider"], "compliance": P["w_compliance"]}
    known_w = sum(weights[p["key"]] for p in pillars if p["known"])
    raw_weighted = (
        sum(weights[p["key"]] * p["score"] for p in pillars if p["known"]) / known_w if known_w > 0 else 0.0
    )
    for p in pillars:
        p["weight"] = weights[p["key"]]
        p["effective_weight"] = round(weights[p["key"]] / known_w, 4) if (p["known"] and known_w > 0) else 0.0

    penalties: List[Dict[str, Any]] = []
    if inp["non_comp_cnt"] > 0:
        penalties.append({
            "reason": f"Critical Non-Compliant Controls ({inp['non_comp_cnt']}"
                      + (f": {', '.join(inp['non_comp_ids'])})" if inp.get("non_comp_ids") else ")"),
            "points": round(P["pen_per_noncompliant"] * inp["non_comp_cnt"], 1),
        })
    if inp.get("cluster_red"):
        penalties.append({"reason": "Elasticsearch cluster health RED", "points": P["pen_cluster_red"]})
    total_pen = round(sum(x["points"] for x in penalties), 1)
    overall = round(max(0.0, raw_weighted - total_pen), 1)
    return {
        "overall_score": overall,
        "raw_weighted_score": round(raw_weighted, 1),
        "grade": _grade(overall),
        "pillars": pillars,
        "penalties": penalties,
        "total_penalty_points": total_pen,
        "known_weight_share": round(known_w, 4),
    }


def posture_sensitivity(inp: Dict[str, Any], delta: float = 0.20) -> Dict[str, Any]:
    """Re-score with each constant moved by +/-delta (one at a time) to show how fragile the grade is."""
    base = compute_posture(inp)
    rows: List[Dict[str, Any]] = []
    for key, val in DEFAULT_POSTURE_PARAMS.items():
        lo = compute_posture(inp, {key: val * (1 - delta)})["overall_score"]
        hi = compute_posture(inp, {key: val * (1 + delta)})["overall_score"]
        rows.append({
            "parameter": key, "base_value": val, "score_at_minus": lo, "score_at_plus": hi,
            "max_abs_change": round(max(abs(lo - base["overall_score"]), abs(hi - base["overall_score"])), 2),
        })
    rows.sort(key=lambda r: -r["max_abs_change"])
    all_scores = [base["overall_score"]] + [r["score_at_minus"] for r in rows] + [r["score_at_plus"] for r in rows]
    grades = sorted({_grade(x) for x in all_scores})
    return {
        "delta_pct": int(delta * 100),
        "base_score": base["overall_score"],
        "min_score": min(all_scores),
        "max_score": max(all_scores),
        "grades_observed": grades,
        "grade_stable": len(grades) == 1,
        "most_influential": rows[:5],
        "rows": rows,
    }


def _pick_existing(candidates: List[Path], marker: Optional[str] = None) -> Optional[Path]:
    for cand in candidates:
        if not cand:
            continue
        if marker:
            if (cand / marker).exists():
                return cand
        elif cand.exists():
            return cand
    return None


def discover_paths() -> Dict[str, Optional[Path]]:
    """Locate Phase 1-5 directories/reports on Windows host or inside Docker mounts."""
    parent = PHASE6_ROOT.parent
    phase1 = _pick_existing(
        [
            Path(os.environ["PHASE1_DIR"]) if os.environ.get("PHASE1_DIR") else None,
            parent / "phase-1" / "Sentinel AI",
            Path("/app/external/phase-1"),
        ],
        "docker-compose.yml",
    )
    phase2_model = _pick_existing(
        [
            Path(os.environ["PHASE2_MODEL_DIR"]) if os.environ.get("PHASE2_MODEL_DIR") else None,
            parent / "phase-2" / "sentinel-ai-ml" / "runs" / "cicids_hybrid_v4",
            Path("/app/external/phase-2-model"),
        ],
        "reports/hybrid_results.json",
    )
    phase3_reports = _pick_existing(
        [
            Path(os.environ["PHASE3_REPORTS_DIR"]) if os.environ.get("PHASE3_REPORTS_DIR") else None,
            parent / "phase-3" / "sentinel-ai-inference" / "reports",
            Path("/app/external/phase-3-reports"),
        ]
    )
    phase4_reports = _pick_existing(
        [
            Path(os.environ["PHASE4_REPORTS_DIR"]) if os.environ.get("PHASE4_REPORTS_DIR") else None,
            parent / "phase-4" / "reports",
            Path("/app/external/phase-4-reports"),
        ]
    )
    phase5_reports = _pick_existing(
        [
            Path(os.environ["PHASE5_REPORTS_DIR"]) if os.environ.get("PHASE5_REPORTS_DIR") else None,
            parent / "phase-5" / "reports",
            Path("/app/external/phase-5-reports"),
        ]
    )
    phase7_reports = _pick_existing(
        [
            Path(os.environ["PHASE7_REPORTS_DIR"]) if os.environ.get("PHASE7_REPORTS_DIR") else None,
            parent / "phase-7" / "reports",
            Path("/app/external/phase-7-reports"),
        ]
    )
    ca_path = _pick_existing(
        [
            Path(os.environ["ES_CA_PATH"]) if os.environ.get("ES_CA_PATH") else None,
            (phase1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem") if phase1 else None,
            Path("/app/external/phase-1/elasticsearch/config/certs/kibana/elasticsearch-ca.pem"),
        ]
    )
    return {
        "phase1": phase1,
        "phase2_model": phase2_model,
        "phase3_reports": phase3_reports,
        "phase4_reports": phase4_reports,
        "phase5_reports": phase5_reports,
        "phase7_reports": phase7_reports,
        "ca_path": ca_path,
    }


def parse_env_file(env_path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


_ES_ROLE_VARS = {
    "dashboard": ("SENTINEL_DASHBOARD_ES_USER", "SENTINEL_DASHBOARD_ES_PASSWORD"),  # read-only
    "report": ("SENTINEL_REPORT_ES_USER", "SENTINEL_REPORT_ES_PASSWORD"),  # + sentinel-executive-reports
    "admin": (None, None),  # elastic: Kibana provisioning only
}


def load_elastic_credentials(phase1_dir: Optional[Path], role: str = "dashboard") -> Tuple[str, str]:
    """Least privilege: each caller gets its own service account; fall back to elastic only for
    role="admin" or when the service-account variables are not configured yet."""
    env_vals = parse_env_file(phase1_dir / ".env") if phase1_dir is not None else {}
    uvar, pvar = _ES_ROLE_VARS.get(role, (None, None))
    if uvar and pvar:
        user = (os.environ.get(uvar) or env_vals.get(uvar) or "").strip()
        password = (os.environ.get(pvar) or env_vals.get(pvar) or "").strip()
        if user and password:
            return user, password
    user = os.environ.get("ELASTIC_USER", "elastic").strip() or "elastic"
    password = (os.environ.get("ELASTIC_PASSWORD") or env_vals.get("ELASTIC_PASSWORD") or "").strip()
    return user, password


def _read_json(path: Optional[Path]) -> Optional[Dict[str, Any]]:
    if not path or not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _es_request(
    method: str,
    es_url: str,
    path: str,
    auth: Tuple[str, str],
    verify_ca: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout: int = 12,
) -> Optional[Dict[str, Any]]:
    url = f"{es_url.rstrip('/')}/{path.lstrip('/')}"
    resp = requests.request(
        method,
        url,
        auth=auth,
        verify=verify_ca,
        json=payload,
        timeout=timeout,
    )
    resp.raise_for_status()
    return resp.json() if resp.text else {}


def _es_count(es_url: str, index_pattern: str, auth: Tuple[str, str], verify_ca: str) -> Optional[int]:
    try:
        data = _es_request("GET", es_url, f"{index_pattern}/_count", auth, verify_ca)
        return int(data.get("count", 0)) if data else 0
    except Exception:
        return None


def _probe_http_json(url: str, timeout: int = 2) -> Dict[str, Any]:
    try:
        r = requests.get(url, timeout=timeout)
        ok = r.status_code < 400
        body = {}
        try:
            body = r.json()
        except Exception:
            body = {"text": r.text[:160]}
        return {"reachable": ok, "status_code": r.status_code, "url": url, "details": body}
    except Exception:
        return {"reachable": False, "status_code": None, "url": url, "details": None}


def _agg_buckets(agg_obj: Dict[str, Any], name: str) -> Dict[str, int]:
    buckets = agg_obj.get(name, {}).get("buckets", [])
    out: Dict[str, int] = {}
    for b in buckets:
        key = b.get("key_as_string", b.get("key"))
        if key is True:
            key = "true"
        elif key is False:
            key = "false"
        out[str(key)] = int(b.get("doc_count", 0))
    return out


def collect_unified_snapshot(
    es_url: Optional[str] = None,
    kibana_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Collect live ES telemetry, local model/evaluation reports, and service health."""
    paths = discover_paths()
    in_docker = Path("/.dockerenv").exists()
    default_es = os.environ.get("ELASTICSEARCH_URL", "https://elasticsearch:9200" if in_docker else "https://127.0.0.1:9200")
    default_kb = os.environ.get("KIBANA_URL", "https://kibana:5601" if in_docker else "https://localhost:5601")
    es_base = (es_url or default_es).rstrip("/")
    kb_base = (kibana_url or default_kb).rstrip("/")
    service_host = os.environ.get("SERVICE_PROBE_HOST", "host.docker.internal" if in_docker else "127.0.0.1")

    user, password = load_elastic_credentials(paths["phase1"])
    ca_path = str(paths["ca_path"]) if paths["ca_path"] else None

    es_reachable = False
    es_cluster_health: Dict[str, Any] = {}
    es_version = None
    es_error = None

    if ca_path and password:
        try:
            info = _es_request("GET", es_base, "", (user, password), ca_path, timeout=8)
            es_version = info.get("version", {}).get("number") if info else None
            es_cluster_health = _es_request("GET", es_base, "_cluster/health", (user, password), ca_path, timeout=8) or {}
            es_reachable = True
        except Exception as exc:
            es_error = str(exc)
    else:
        es_error = "Missing CA certificate or ELASTIC_PASSWORD from phase-1/.env."

    # Kibana probe
    kibana_reachable = False
    kibana_status = None
    try:
        kb_verify = ca_path if ca_path else True
        kr = (
            requests.get(f"{kb_base}/api/status", auth=(user, password), verify=kb_verify, timeout=5)
            if password
            else requests.get(f"{kb_base}/api/status", verify=kb_verify, timeout=5)
        )
        kibana_reachable = kr.status_code == 200
        if kibana_reachable:
            kibana_status = kr.json().get("status", {}).get("overall", {}).get("level")
    except Exception:
        kibana_reachable = False

    # Probe Phase 3 and Phase 5 microservices
    probes = {
        "phase3_inference_api": _probe_http_json(f"http://{service_host}:8000/health"),
        "phase3_flow_receiver": _probe_http_json(f"http://{service_host}:8001/health"),
        "phase5_compliance_api": _probe_http_json(f"http://{service_host}:8002/health"),
    }

    # Index counts
    index_counts: Dict[str, Optional[int]] = {}
    monitored_cni_hosts: List[Dict[str, Any]] = []
    local_host_name = os.environ.get("HOST_COMPUTERNAME") or os.environ.get("COMPUTERNAME") or "DESKTOP-839O98J"
    if es_reachable and ca_path:
        for key, pattern in [
            ("auth_logs", "sentinel-auth-*"),
            ("windows_events", "sentinel-windows-*"),
            ("ml_alerts", "sentinel-ml-alerts"),
            ("insider_alerts", "sentinel-insider-alerts"),
            ("compliance_controls_docs", "sentinel-compliance-controls"),
            ("compliance_summary_docs", "sentinel-compliance-summary"),
            ("executive_reports_docs", "sentinel-executive-reports"),
        ]:
            index_counts[key] = _es_count(es_base, pattern, (user, password), ca_path)

        try:
            host_q = {
                "size": 0,
                "aggs": {
                    "hosts": {
                        "terms": {"field": "host.name.keyword", "size": 20},
                        "aggs": {
                            "latest_ts": {"max": {"field": "@timestamp"}},
                            "channels": {"terms": {"field": "winlog.channel.keyword", "size": 10}},
                        },
                    }
                },
            }
            hresp = _es_request("POST", es_base, "sentinel-windows-*/_search", (user, password), ca_path, payload=host_q)
            for hb in (hresp.get("aggregations", {}).get("hosts", {}).get("buckets", []) if hresp else []):
                hname = str(hb.get("key") or "unknown")
                latest_str = hb.get("latest_ts", {}).get("value_as_string")
                ch_list = [str(cb.get("key")) for cb in hb.get("channels", {}).get("buckets", [])]
                monitored_cni_hosts.append(
                    {
                        "host": hname,
                        "events": int(hb.get("doc_count", 0)),
                        "latest_timestamp": latest_str,
                        "channels": ch_list,
                        "is_local_node": (hname.upper() == local_host_name.upper()),
                    }
                )
        except Exception:
            monitored_cni_hosts = []

        recent_host_events: List[Dict[str, Any]] = []
        try:
            rh_q = {
                "size": 8,
                "query": {
                    "bool": {
                        "must": [{"term": {"host.name.keyword": local_host_name}}],
                        "should": [
                            {"term": {"winlog.channel.keyword": "Security"}},
                            {"term": {"winlog.channel.keyword": "Windows PowerShell"}},
                        ],
                        "minimum_should_match": 1,
                    }
                },
                "sort": [{"@timestamp": {"order": "desc"}}],
            }
            rh_resp = _es_request("POST", es_base, "sentinel-windows-*/_search", (user, password), ca_path, payload=rh_q)
            for h in (rh_resp.get("hits", {}).get("hits", []) if rh_resp else []):
                src = h.get("_source", {})
                wl = src.get("winlog", {}) or {}
                evd = wl.get("event_data", {}) or {}
                code = wl.get("event_id") or (src.get("event") or {}).get("code")
                chan = wl.get("channel")
                target_u = evd.get("TargetUserName") or (src.get("user") or {}).get("name") or local_host_name
                recent_host_events.append(
                    {
                        "timestamp": src.get("@timestamp"),
                        "host": local_host_name,
                        "channel": chan,
                        "event_id": str(code),
                        "user": str(target_u),
                        "task": wl.get("task") or (src.get("event") or {}).get("action") or "Event",
                    }
                )
        except Exception:
            recent_host_events = []
    else:
        recent_host_events = []

    # Phase 2 ML Governance
    hybrid_results = _read_json(paths["phase2_model"] / "reports" / "hybrid_results.json") if paths["phase2_model"] else None
    ml_governance: Dict[str, Any] = {
        "provenance": "OFFLINE_EVAL_ARTIFACT",
        "model_family": "CICIDS2017 RF+XGBoost+DNN Weighted Soft-Voting Hybrid + Multiclass XGBoost Family Hypothesis",
        "feature_count": hybrid_results.get("feature_count", 79) if hybrid_results else 79,
        "weights": hybrid_results.get("hybrid", {}).get("weights", {"random_forest": 0.1, "xgboost": 0.1, "dnn": 0.8}) if hybrid_results else {},
        "threshold": hybrid_results.get("hybrid", {}).get("test", {}).get("threshold") if hybrid_results else None,
        "dev_test_metrics": {
            "rows": hybrid_results.get("hybrid", {}).get("test", {}).get("rows"),
            "accuracy": hybrid_results.get("hybrid", {}).get("test", {}).get("accuracy"),
            "balanced_accuracy": hybrid_results.get("hybrid", {}).get("test", {}).get("balanced_accuracy"),
            "macro_f1": hybrid_results.get("hybrid", {}).get("test", {}).get("macro_f1"),
            "attack_precision": hybrid_results.get("hybrid", {}).get("test", {}).get("attack_precision"),
            "attack_recall": hybrid_results.get("hybrid", {}).get("test", {}).get("attack_recall"),
            "false_positive_rate": hybrid_results.get("hybrid", {}).get("test", {}).get("false_positive_rate"),
        } if hybrid_results else {},
        "known_limitations": [
            "Development-split metrics (79 features) are not external validation; unseen Friday/external captures showed generalization gaps.",
            "Live CICFlowMeter exports duration in seconds while CICIDS2017 training data uses microseconds (35/79 numerical fields differ).",
            "Confidence, risk_score, severity, and family_hypothesis are uncalibrated prototype triage fields, not confirmed attribution.",
        ],
    }

    # Phase 3 Network Detection (ES live + phase3 report)
    e2e_report = _read_json(paths["phase3_reports"] / "phase3_live_e2e_report.json") if paths["phase3_reports"] else None
    network_detection: Dict[str, Any] = {
        "provenance": "LIVE_ELK_WITH_REPLAY_SEPARATION",
        "total_docs": index_counts.get("ml_alerts") or 0,
        "prediction_counts": {},
        "severity_counts": {},
        "test_run_counts": {},
        "threat_type_counts": {},
        "recent_attacks": [],
        "latest_e2e_replay": e2e_report.get("summary") if e2e_report else None,
        "latest_e2e_batch_id": e2e_report.get("test_batch_id") if e2e_report else None,
    }
    if es_reachable and ca_path:
        try:
            agg_query = {
                "size": 0,
                "aggs": {
                    "predictions": {"terms": {"field": "sentinel.prediction.keyword", "size": 10}},
                    "severities": {"terms": {"field": "sentinel.severity.keyword", "size": 10}},
                    "test_runs": {"terms": {"field": "sentinel.test_run", "size": 5}},
                    "threat_types": {"terms": {"field": "sentinel.threat_type.keyword", "size": 15}},
                    "live_attacks": {
                        "filter": {"bool": {"must": [{"term": {"sentinel.prediction.keyword": "ATTACK"}}, LIVE_NETWORK_QUERY]}}
                    },
                    # v11j vs v4 on the same flows. Since 2026-12-23 (user decision) v11j java5 decides live network alerts and v4 is
                    # the second opinion (sentinel.v4_second_opinion); older docs: v4 decided (sentinel.alert)
                    "v11_shadow_24h": {
                        "filter": {"bool": {"must": [{"range": {"@timestamp": {"gte": "now-24h"}}},
                                                     {"term": {"sentinel.v11_shadow.status.keyword": "scored"}}]}},
                        "aggs": {"live": {"filter": LIVE_NETWORK_QUERY},
                                 "pairs": {"filters": {"filters": {
                                     "both": {"bool": {"must": [V4_ALERT_QUERY,
                                                                {"term": {"sentinel.v11_shadow.alert": True}}]}},
                                     "only_v4": {"bool": {"must": [V4_ALERT_QUERY,
                                                                   {"term": {"sentinel.v11_shadow.alert": False}}]}},
                                     "only_v11": {"bool": {"must": [{"term": {"sentinel.v11_shadow.alert": True}}],
                                                           "must_not": [V4_ALERT_QUERY]}}}}}}},
                    "decided_by_24h": {"filter": {"range": {"@timestamp": {"gte": "now-24h"}}},
                                       "aggs": {"by": {"terms": {"field": "sentinel.decided_by.keyword", "size": 8,
                                                                 "missing": "v4"}}}},
                    "live_flows": {"filter": LIVE_NETWORK_QUERY, "aggs": {"latest": {"max": {"field": "@timestamp"}}}},
                },
            }
            agg_resp = _es_request("POST", es_base, "sentinel-ml-alerts/_search", (user, password), ca_path, payload=agg_query)
            aggs = agg_resp.get("aggregations", {}) if agg_resp else {}
            network_detection["prediction_counts"] = _agg_buckets(aggs, "predictions")
            network_detection["severity_counts"] = _agg_buckets(aggs, "severities")
            network_detection["test_run_counts"] = _agg_buckets(aggs, "test_runs")
            network_detection["threat_type_counts"] = _agg_buckets(aggs, "threat_types")
            v11 = aggs.get("v11_shadow_24h") or {}
            pairs = {k: int(v.get("doc_count", 0)) for k, v in ((v11.get("pairs") or {}).get("buckets") or {}).items()}
            network_detection["v11_shadow_24h"] = {
                "role": "Decision: v11m combo since 2026-12-26 (v11j, v4 = second opinion); v11j decided 2026-12-23 to 2026-12-26",
                "scored": int(v11.get("doc_count", 0)),
                "scored_live": int((v11.get("live") or {}).get("doc_count", 0)),
                "v11_alerts": pairs.get("both", 0) + pairs.get("only_v11", 0),
                "both_alert": pairs.get("both", 0),
                "only_v4": pairs.get("only_v4", 0),
                "only_v11": pairs.get("only_v11", 0),
            }
            network_detection["decided_by_24h"] = {str(b["key"]): int(b["doc_count"]) for b in
                                                   ((aggs.get("decided_by_24h") or {}).get("by") or {}).get("buckets", [])}
            network_detection["live_attack_count"] = int(aggs.get("live_attacks", {}).get("doc_count", 0))
            network_detection["live_flow_count"] = int(aggs.get("live_flows", {}).get("doc_count", 0))
            network_detection["latest_live_flow_utc"] = (aggs.get("live_flows", {}).get("latest") or {}).get("value_as_string")

            # Every live ATTACK (posture counts all of them, not only the ones that fit in the feed), then recent replays.
            live_q = {
                "size": MAX_POSTURE_ALERTS,
                "query": {"bool": {"must": [{"term": {"sentinel.prediction.keyword": "ATTACK"}}, LIVE_NETWORK_QUERY]}},
                "sort": [{"@timestamp": {"order": "desc"}}],
            }
            live_resp = _es_request("POST", es_base, "sentinel-ml-alerts/_search", (user, password), ca_path, payload=live_q)
            live_hits = live_resp.get("hits", {}).get("hits", []) if live_resp else []
            recent_q = {
                "size": 15,
                "query": {"bool": {"must": [{"term": {"sentinel.alert": True}}], "must_not": [LIVE_NETWORK_QUERY]}},
                "sort": [{"@timestamp": {"order": "desc"}}],
            }
            rec_resp = _es_request("POST", es_base, "sentinel-ml-alerts/_search", (user, password), ca_path, payload=recent_q)
            hits = live_hits + (rec_resp.get("hits", {}).get("hits", []) if rec_resp else [])
            for h in hits:
                src = h.get("_source", {})
                s = src.get("sentinel", {})
                ev = src.get("event", {})
                network_detection["recent_attacks"].append(
                    {
                        "timestamp": src.get("@timestamp"),
                        "flow_id": s.get("flow_id"),
                        "prediction": s.get("prediction"),
                        "threat_type": s.get("threat_type") or s.get("family_hypothesis"),
                        "severity": s.get("severity"),
                        "risk_score": s.get("risk_score"),
                        "test_run": is_network_replay(s.get("test_run", False), ev.get("dataset")),
                        "dataset": ev.get("dataset"),
                        "why": [
                            {"feature": t.get("feature"), "contribution": t.get("contribution")}
                            for t in ((s.get("explanation") or {}).get("top_features") or [])[:3]
                        ],
                        "why_method": (s.get("explanation") or {}).get("method"),
                        "v11": ({"alert": bool(s["v11_shadow"].get("alert")), "score": s["v11_shadow"].get("score")}
                                if (s.get("v11_shadow") or {}).get("status") == "scored" else None),
                        "decided_by": s.get("decided_by") or "v4",
                        "escalated": bool(s.get("escalated", False)),
                        "v4": ({"alert": bool(s["v4_second_opinion"].get("alert")),
                                "score": s["v4_second_opinion"].get("attack_score")}
                               if isinstance(s.get("v4_second_opinion"), dict) else None),
                    }
                )
        except Exception as exc:
            network_detection["es_query_error"] = str(exc)

    # Phase 4 Insider UEBA (ES live + Track A SPEDIA & Track B V3 reports)
    v3_eval = _read_json(paths["phase4_reports"] / "sentinel_v3_evaluation.json") if paths["phase4_reports"] else None
    spedia_eval = _read_json(paths["phase4_reports"] / "spedia_evaluation.json") if paths["phase4_reports"] else None
    insider_ueba: Dict[str, Any] = {
        "provenance": "LIVE_ELK_SYNTHETIC_BATCH_PLUS_REAL_AUTH",
        "total_docs": index_counts.get("insider_alerts") or 0,
        "active_alerts_count": 0,
        "severity_counts": {},
        "dataset_counts": {},
        "top_risky_users": [],
        "recent_alerts": [],
        "benchmarks": {
            "track_a_spedia_real": spedia_eval.get("ablation_held_out_test", {}).get("hybrid_ueba_risk_engine") if spedia_eval else None,
            "track_b_sentinel_v3_synthetic": v3_eval.get("ablation_held_out_test", {}).get("hybrid_ueba_risk_engine") if v3_eval else None,
            "v3_five_seed_stability": v3_eval.get("five_seed_stability") if v3_eval else None,
            "v3_per_threat_recall": v3_eval.get("per_threat_type_recall") if v3_eval else None,
        },
        "limitations": [
            "30-session batch uses operational synthetic profiles (Oct 2026 timestamps); SPEDIA uses 25-day exercise SIEM logs.",
            "Live auth-only ingestion (--mode live-auth) imputes missing DB/file telemetry to global normal means until DB/file logs connect.",
        ],
    }
    if es_reachable and ca_path:
        try:
            in_agg_q = {
                "size": 0,
                "aggs": {
                    "alerts": {"terms": {"field": "sentinel.alert", "size": 5}},
                    "severities": {"terms": {"field": "sentinel.severity.keyword", "size": 10}},
                    "live": {"filter": {"bool": {"must_not": [SYNTHETIC_INSIDER_QUERY]}}},
                    "datasets": {"terms": {"field": "event.dataset.keyword", "size": 10}},
                    "top_users": {
                        "terms": {
                            "field": "user.name.keyword",
                            "size": 10,
                            "order": {"max_risk": "desc"},
                        },
                        "aggs": {
                            "max_risk": {"max": {"field": "sentinel.risk_score"}},
                            "avg_risk": {"avg": {"field": "sentinel.risk_score"}},
                            "alert_hits": {"filter": {"term": {"sentinel.alert": True}}},
                        },
                    },
                },
            }
            in_resp = _es_request("POST", es_base, "sentinel-insider-alerts/_search", (user, password), ca_path, payload=in_agg_q)
            in_aggs = in_resp.get("aggregations", {}) if in_resp else {}
            alert_map = _agg_buckets(in_aggs, "alerts")
            insider_ueba["active_alerts_count"] = alert_map.get("true", 0)
            insider_ueba["severity_counts"] = _agg_buckets(in_aggs, "severities")
            insider_ueba["dataset_counts"] = _agg_buckets(in_aggs, "datasets")
            insider_ueba["live_sessions_count"] = int(in_aggs.get("live", {}).get("doc_count", 0))
            for b in in_aggs.get("top_users", {}).get("buckets", []):
                insider_ueba["top_risky_users"].append(
                    {
                        "user": b.get("key"),
                        "sessions": int(b.get("doc_count", 0)),
                        "alerts": int(b.get("alert_hits", {}).get("doc_count", 0)),
                        "max_risk": round(float(b.get("max_risk", {}).get("value") or 0.0), 2),
                        "avg_risk": round(float(b.get("avg_risk", {}).get("value") or 0.0), 2),
                    }
                )

            # Every alert of this organisation's accounts first (posture counts all of them), then the synthetic demo batch.
            in_hits: List[Dict[str, Any]] = []
            for size, clause in ((MAX_POSTURE_ALERTS, "must_not"), (15, "must")):
                rec_in_q = {
                    "size": size,
                    "query": {"bool": {"filter": [{"term": {"sentinel.alert": True}}], clause: [SYNTHETIC_INSIDER_QUERY]}},
                    "sort": [{"sentinel.risk_score": {"order": "desc"}}, {"@timestamp": {"order": "desc"}}],
                }
                rec_in = _es_request("POST", es_base, "sentinel-insider-alerts/_search", (user, password), ca_path, payload=rec_in_q)
                in_hits += rec_in.get("hits", {}).get("hits", []) if rec_in else []
            for h in in_hits:
                src = h.get("_source", {})
                s = src.get("sentinel", {})
                u = src.get("user", {})
                roles = u.get("roles") or []
                insider_ueba["recent_alerts"].append(
                    {
                        "doc_index": h.get("_index"),
                        "doc_id": h.get("_id"),
                        "timestamp": src.get("@timestamp"),
                        "user": u.get("name"),
                        "role": roles[0] if isinstance(roles, list) and roles else str(roles),
                        "risk_score": s.get("risk_score"),
                        "ml_score": s.get("ml_score"),
                        "baseline_score": s.get("baseline_score"),
                        "severity": s.get("severity"),
                        "reasons": s.get("reasons", []),
                        "dataset": src.get("event", {}).get("dataset"),
                        "synthetic": is_synthetic_insider(src.get("event", {}).get("dataset"), u.get("name")),
                    }
                )
        except Exception as exc:
            insider_ueba["es_query_error"] = str(exc)

    # MITRE ATT&CK coverage (read-time tagging, so alerts indexed before tagging existed are included)
    attack_coverage: Dict[str, Any] = {
        "framework": "MITRE ATT&CK (Enterprise; ICS analogues shown as CNI context only)",
        "note": "Analyst-defined mapping of model outputs/reasons to techniques; 'approximate' tags are loose matches. Not vendor-validated detections.",
        "techniques": {},
        "network_alert_docs_tagged": 0,
        "insider_alerts_tagged": 0,
        "insider_alerts_total": 0,
    }

    def _add_tech(tag: Dict[str, str], source: str, n: int) -> None:
        t = attack_coverage["techniques"].setdefault(
            tag["id"],
            {"id": tag["id"], "name": tag["name"], "tactic": tag["tactic"], "confidence": tag["confidence"],
             "ics_analogue": tag.get("ics_analogue", ""), "network_alerts": 0, "insider_alerts": 0},
        )
        t["network_alerts" if source == "network" else "insider_alerts"] += int(n)

    if tags_for_network is not None:
        for ttype, cnt in (network_detection.get("threat_type_counts") or {}).items():
            tags = tags_for_network(ttype)
            for tg in tags:
                _add_tech(tg, "network", cnt)
            if tags:
                attack_coverage["network_alert_docs_tagged"] += int(cnt)
    if tags_for_insider is not None and es_reachable and ca_path:
        try:
            all_in_q = {"size": 1000, "_source": ["sentinel.reasons"], "query": {"term": {"sentinel.alert": True}}}
            all_in = _es_request("POST", es_base, "sentinel-insider-alerts/_search", (user, password), ca_path, payload=all_in_q)
            hits_in = all_in.get("hits", {}).get("hits", []) if all_in else []
            attack_coverage["insider_alerts_total"] = len(hits_in)
            for h in hits_in:
                tags = tags_for_insider(((h.get("_source") or {}).get("sentinel") or {}).get("reasons") or [])
                for tg in tags:
                    _add_tech(tg, "insider", 1)
                if tags:
                    attack_coverage["insider_alerts_tagged"] += 1
        except Exception as exc:
            attack_coverage["es_query_error"] = str(exc)
    attack_coverage["techniques_observed"] = len(attack_coverage["techniques"])
    attack_coverage["tactics_observed"] = sorted({t["tactic"] for t in attack_coverage["techniques"].values()})
    attack_coverage["techniques"] = sorted(
        attack_coverage["techniques"].values(), key=lambda t: -(t["network_alerts"] + t["insider_alerts"])
    )

    # Phase 5 Compliance (latest ES doc + local compliance_summary.json for complete gaps/functions)
    p5_file_summary = _read_json(paths["phase5_reports"] / "compliance_summary.json") if paths["phase5_reports"] else None
    es_comp_latest: Optional[Dict[str, Any]] = None
    if es_reachable and ca_path:
        try:
            comp_q = {"size": 1, "sort": [{"@timestamp": {"order": "desc"}}]}
            comp_resp = _es_request("POST", es_base, "sentinel-compliance-summary/_search", (user, password), ca_path, payload=comp_q)
            chits = comp_resp.get("hits", {}).get("hits", []) if comp_resp else []
            if chits:
                es_comp_latest = chits[0].get("_source", {}).get("compliance", {})
                es_comp_latest["timestamp"] = chits[0].get("_source", {}).get("@timestamp")
        except Exception:
            es_comp_latest = None

    comp_src = es_comp_latest or p5_file_summary or {}
    # Prefer rich file gaps/functions if ES summary omitted nested fields, keeping live ES numbers authoritative
    compliance_posture: Dict[str, Any] = {
        "provenance": "AUTOMATED_LIVE_ELK_PLUS_UNASSESSED_MANUAL",
        "source_used": "live_elasticsearch_latest" if es_comp_latest else "phase5_report_json",
        "generated_utc": comp_src.get("timestamp") or (p5_file_summary or {}).get("generated_utc"),
        "posture_band": comp_src.get("posture_band") or (p5_file_summary or {}).get("posture_band"),
        "overall": comp_src.get("overall") or (p5_file_summary or {}).get("overall") or {},
        "status_counts": comp_src.get("status_counts") or (p5_file_summary or {}).get("status_counts") or {},
        "source_counts": comp_src.get("source_counts") or (p5_file_summary or {}).get("source_counts") or {},
        "framework_scores": comp_src.get("framework_scores") or (p5_file_summary or {}).get("framework_scores") or {},
        "function_scores": (p5_file_summary or {}).get("function_scores") or comp_src.get("function_scores") or {},
        "gaps_count": comp_src.get("gaps_count") or (p5_file_summary or {}).get("gaps_count") or 0,
        "prioritized_gaps": ((p5_file_summary or {}).get("prioritized_gaps") or [])[:12],
        "disclaimer": (p5_file_summary or {}).get(
            "disclaimer",
            "Automated academic security assessment prototype. Not an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification.",
        ),
    }

    # Synthesize Executive Summary ("As-a-Whole" Command Center)
    total_telemetry = sum(
        v for k, v in index_counts.items()
        if v is not None and k in ("auth_logs", "windows_events", "ml_alerts", "insider_alerts")
    )
    attack_count = network_detection["prediction_counts"].get("ATTACK", 0)
    replay_count = network_detection["test_run_counts"].get("true", 0)
    live_attack_count = int(network_detection.get("live_attack_count", 0))
    live_flow_count = int(network_detection.get("live_flow_count", 0))
    comp_overall = compliance_posture.get("overall", {})
    unassessed_cnt = int(compliance_posture.get("status_counts", {}).get("Insufficient evidence", 0))
    non_comp_cnt = int(compliance_posture.get("status_counts", {}).get("Non-compliant", 0))
    non_comp_ids = [str(g.get("control_id")) for g in compliance_posture.get("prioritized_gaps", [])
                    if str(g.get("status")) == "Non-compliant" and g.get("control_id")]

    local_cni_entry = next((h for h in monitored_cni_hosts if h.get("is_local_node")), None)
    local_live_win = bool(local_cni_entry and local_cni_entry.get("events", 0) > 0)

    # Build Unified Cross-Module Threat & Event Feed first so persistent analyst triage informs posture scoring
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "none": 5}
    triage_state = _load_triage_state()
    unified_feed: List[Dict[str, Any]] = []
    for a in network_detection.get("recent_attacks", []):
        unified_feed.append(
            {
                "timestamp": a.get("timestamp") or "",
                "source": "NETWORK AI",
                "entity": str(a.get("flow_id") or "flow"),
                "summary": f"{a.get('prediction')} — {a.get('threat_type')} (risk={a.get('risk_score')})",
                "severity": str(a.get("severity") or "medium").lower(),
                "provenance": "REPLAY_TEST" if a.get("test_run") else "LIVE_ELK",
                "mitre": [t["id"] for t in (tags_for_network(a.get("threat_type")) if tags_for_network else [])],
                "why": a.get("why") or [],
                "why_method": a.get("why_method"),
                "v11": a.get("v11"),
                "decided_by": a.get("decided_by"),
                "escalated": bool(a.get("escalated", False)),
                "v4": a.get("v4"),
            }
        )
    for ia in insider_ueba.get("recent_alerts", []):
        unified_feed.append(
            {
                "timestamp": ia.get("timestamp") or "",
                "source": "INSIDER UEBA",
                "entity": f"{ia.get('user')} ({ia.get('role')})",
                "summary": f"Risk {ia.get('risk_score')}/100 — {', '.join((ia.get('reasons') or [])[:2])}",
                "severity": str(ia.get("severity") or "medium").lower(),
                "provenance": "UEBA_BATCH" if ia.get("synthetic") else "LIVE_WINDOWS",
                "mitre": [t["id"] for t in (tags_for_insider(ia.get("reasons") or []) if tags_for_insider else [])],
                "evidence": insider_evidence(ia.get("risk_score"), ia.get("reasons")),
                "_doc": (ia.get("doc_index"), ia.get("doc_id")),
            }
        )
    for g in compliance_posture.get("prioritized_gaps", [])[:5]:
        if str(g.get("status")) in {"Non-compliant", "Partially compliant"}:
            unified_feed.append(
                {
                    "timestamp": compliance_posture.get("generated_utc") or "",
                    "source": "COMPLIANCE",
                    "entity": f"{g.get('control_id')} ({g.get('framework')})",
                    "summary": f"{g.get('status')}: {g.get('control')} — {g.get('remediation')}",
                    "severity": str(g.get("severity") or "medium").lower(),
                    "provenance": "PHASE5_AUDIT",
                }
            )
    for he in recent_host_events[:5]:
        ev_sev = "medium" if he.get("event_id") == "4625" else "info"
        unified_feed.append(
            {
                "timestamp": he.get("timestamp") or "",
                "source": "CNI HOST",
                "entity": f"{he.get('host')} ({he.get('user')})",
                "summary": f"[{he.get('channel')}] Event {he.get('event_id')} — {he.get('task')}",
                "severity": ev_sev,
                "provenance": "LIVE_WINLOGBEAT",
            }
        )

    for item in unified_feed:
        apply_triage(item, triage_state)

    # Posture uses every live alert; replayed flows and synthetic employees stay visible in the feed but are not threats
    # to this network. The feed itself is then cut to a readable length (live alerts before demo ones).
    live_alerts = [i for i in unified_feed if i["provenance"] in {"LIVE_ELK", "LIVE_WINDOWS"}]
    unified_feed = trim_feed(unified_feed)

    # Sort newest-first within each severity level
    unified_feed.sort(key=lambda item: item.get("timestamp") or "", reverse=True)
    unified_feed.sort(key=lambda item: sev_order.get(item["severity"], 9))
    unified_feed = unified_feed[:MAX_FEED]

    triage_counts: Dict[str, int] = {"open": 0, "investigating": 0, "resolved": 0, "false_positive": 0}
    for item in unified_feed:
        st_k = item.get("triage_status", "open")
        triage_counts[st_k] = triage_counts.get(st_k, 0) + 1

    # Dual Scoring Model: Operational Health (is the platform up?) is kept separate from Security Posture
    # (how exposed are we?). Unavailable data is excluded from posture, never scored as 0.
    artifacts_ready = bool(v3_eval is not None and (p5_file_summary is not None or es_comp_latest is not None))
    p5_api_reachable = bool(probes.get("phase5_compliance_api", {}).get("reachable"))
    operational_health_score = round(
        (25.0 if es_reachable else 0.0)
        + (20.0 if (ca_path and es_reachable) else 0.0)
        + (15.0 if kibana_reachable else 0.0)
        + (15.0 if local_live_win else 0.0)
        + (15.0 if artifacts_ready else 0.0)
        + (10.0 if p5_api_reachable else 0.0),
        1,
    )

    def _closed_justified(item: Dict[str, Any]) -> bool:
        return item.get("triage_status") in CLOSING_TRIAGE_STATUSES and bool(item.get("triage_justified"))

    open_net_alerts = sum(1 for i in live_alerts if i["source"] == "NETWORK AI" and not _closed_justified(i))

    def _insider(sev: str, closed: bool) -> int:
        return sum(1 for i in live_alerts
                   if i["source"] == "INSIDER UEBA" and i["severity"] == sev and _closed_justified(i) == closed)

    effective_high_in, resolved_high_ueba = _insider("high", False), _insider("high", True)
    effective_med_in, resolved_med_ueba = _insider("medium", False), _insider("medium", True)
    synthetic_in = int(insider_ueba.get("total_docs", 0) or 0) - int(insider_ueba.get("live_sessions_count", 0))
    replay_flows = int(network_detection.get("total_docs", 0) or 0) - live_flow_count
    unjustified_closures = sum(
        1 for item in live_alerts
        if item.get("triage_status") in CLOSING_TRIAGE_STATUSES and not item.get("triage_justified")
    )

    comp_score_raw = comp_overall.get("conservative_readiness_pct")
    capture_age = capture_age_days(network_detection.get("latest_live_flow_utc"))
    capture_stale = capture_age is None or capture_age > STALE_CAPTURE_DAYS
    posture_inputs = {
        "network_capture_stale": capture_stale,
        "es_reachable": bool(es_reachable),
        "ca_ok": bool(ca_path),
        "kibana_reachable": bool(kibana_reachable),
        "local_live_win": bool(local_live_win),
        "network_total_docs": int(network_detection.get("total_docs", 0) or 0),
        "live_attack_count": live_attack_count,
        "live_flow_count": live_flow_count,
        "open_net_alerts": open_net_alerts,
        "insider_total_docs": int(insider_ueba.get("total_docs", 0) or 0),
        "insider_live_docs": int(insider_ueba.get("live_sessions_count", 0)),
        "effective_high_in": effective_high_in,
        "effective_med_in": effective_med_in,
        "comp_score": float(comp_score_raw) if comp_score_raw is not None else None,
        "non_comp_cnt": non_comp_cnt,
        "non_comp_ids": non_comp_ids,
        "cluster_red": es_cluster_health.get("status") == "red",
    }
    posture = compute_posture(posture_inputs)
    sensitivity = posture_sensitivity(posture_inputs)

    details = {
        "platform": f"ES HTTPS + Kibana + Winlogbeat ({local_cni_entry.get('events', 0) if local_cni_entry else 0:,} local events)",
        "network": (
            f"{live_flow_count:,} live flows, {live_attack_count} ATTACK, {open_net_alerts} open | last live capture "
            f"{str(network_detection.get('latest_live_flow_utc') or 'never')[:10]}"
            + (f" (older than {STALE_CAPTURE_DAYS} days: -{DEFAULT_POSTURE_PARAMS['net_stale_capture']:.0f})" if capture_stale else "")
            + f" | {replay_flows:,} replay/test flows not scored"
        ),
        "insider": (
            f"{insider_ueba.get('live_sessions_count', 0)} live sessions | {effective_high_in} open high, {effective_med_in} open medium "
            f"({resolved_high_ueba + resolved_med_ueba} closed with justification) | {synthetic_in} synthetic demo sessions not scored"
        ),
        "compliance": f"Coverage {comp_overall.get('evidence_coverage_pct', 0)}% | Conservative {comp_score_raw}%",
    }
    pillar_scores = [
        {
            "name": p["name"],
            "weight": p["weight"],
            "effective_weight": p["effective_weight"],
            "score": p["score"] if p["known"] else "UNKNOWN",
            "detail": details[p["key"]] if p["known"] else "Data source unavailable - excluded from posture (see Operational Health)",
        }
        for p in posture["pillars"]
    ]
    excluded = [p["name"] for p in posture["pillars"] if not p["known"]]
    penalties = posture["penalties"]
    total_penalty = posture["total_penalty_points"]
    overall_score = posture["overall_score"]
    raw_weighted = posture["raw_weighted_score"]
    grade = posture["grade"]
    status_label = (
        "Strong CNI Prototype Posture" if overall_score >= 85
        else ("Good — Targeted Remediation Needed" if overall_score >= 75
              else ("Moderate — Active Threats / Gaps" if overall_score >= 60 else "At Risk"))
    )
    if excluded:
        status_label = f"{status_label} (PARTIAL: {len(excluded)} pillar(s) unknown)"
    active_threat_risk_level = (
        "HIGH"
        if ((effective_high_in > 0 and overall_score < 72) or non_comp_cnt >= 2)
        else ("MODERATE" if (overall_score < 85 or effective_high_in > 0) else "LOW")
    )
    unified_posture = {
        "overall_score": overall_score,
        "raw_weighted_score": round(raw_weighted, 1),
        "operational_health_score": operational_health_score,
        "active_threat_risk_level": active_threat_risk_level,
        "grade": grade,
        "status_label": status_label,
        "formula": "(0.20*Platform + 0.25*NetworkAI + 0.25*InsiderUEBA + 0.30*Compliance) / sum(weights of available pillars) - Penalties",
        "penalties": penalties,
        "total_penalty_points": total_penalty,
        "triage_counts": triage_counts,
        "total_active_threats": int(attack_count + insider_ueba.get("active_alerts_count", 0) + non_comp_cnt),
        "open_feed_alerts": int(triage_counts["open"] + triage_counts["investigating"]),
        "pillar_scores": pillar_scores,
        "pillars_excluded_unknown": excluded,
        "score_completeness_pct": round(posture["known_weight_share"] * 100.0, 1),
        "triage_integrity": {
            "rule": f"Resolved/false-positive closures reduce risk only with a named analyst and a >= {MIN_JUSTIFICATION_CHARS}-char justification; every change is appended to alert_triage_audit.jsonl.",
            "closures_counted": int(resolved_high_ueba + resolved_med_ueba),
            "closures_ignored_unjustified": int(unjustified_closures),
        },
        "sensitivity": sensitivity,
        "constants": DEFAULT_POSTURE_PARAMS,
    }

    if unassessed_cnt > 0:
        gov_rec = {
            "priority": "HIGH",
            "area": "Phase 5 Governance & Compliance",
            "action": (
                f"Complete human auditor evidence for the {unassessed_cnt} remaining "
                "Insufficient evidence controls in data/manual_evidence.csv."
            ),
        }
    else:
        gov_rec = {
            "priority": "HIGH",
            "area": "Phase 5 Governance & Compliance",
            "action": (
                f"Evidence Coverage is {comp_overall.get('evidence_coverage_pct', 0)}%! Priority remediation: "
                + (f"fix {non_comp_cnt} Non-compliant control(s) ({', '.join(non_comp_ids) or 'see gaps'}) and " if non_comp_cnt else "")
                + f"close {compliance_posture['status_counts'].get('Partially compliant', 0)} Partially compliant controls."
            ),
        }

    recommendations: List[Dict[str, str]] = [
        gov_rec,
        {
            "priority": "HIGH",
            "area": "Phase 3 Live Feature Contract",
            "action": (
                "Keep opt-in unit normalization (seconds -> microseconds) verified with duration_unit='seconds' "
                "and retrain end-to-end on real CNI captures before unsupervised live blocking."
            ),
        },
        {
            "priority": "MEDIUM",
            "area": "Phase 4 Insider Telemetry",
            "action": (
                "Connect real database and file-audit logs alongside live Winlogbeat Security logs so DB/file "
                "features no longer rely on training global mean imputation."
            ),
        },
        {
            "priority": "MEDIUM",
            "area": "Phase 1 Platform Resilience",
            "action": (
                "Configure single-node index replica=0 template & automated off-host Elasticsearch snapshots so cluster "
                "health moves from yellow/red historical shards to green with verified disaster recovery."
            ),
        },
    ]

    module_statuses = [
        {
            "phase": "Phase 1: ELK Telemetry Foundation",
            "status": "Operational" if es_reachable and kibana_reachable else "Degraded",
            "provenance": "LIVE_ELK",
            "metric": f"{total_telemetry:,} events indexed | ES {es_version or 'N/A'} | HTTPS Verified",
        },
        {
            "phase": "Phase 2: AI Models & Calibration",
            "status": "Prototype (Limited Generalization)",
            "provenance": "OFFLINE_EVAL",
            "metric": f"{ml_governance['feature_count']} features | Hybrid dev accuracy {round((ml_governance['dev_test_metrics'].get('accuracy') or 0)*100, 2)}%",
        },
        {
            "phase": "Phase 3: Real-Time Network Inference",
            "status": "Live Verified (Replay)" if network_detection["total_docs"] > 0 else "Standby",
            "provenance": f"LIVE_ELK ({replay_count} tagged replay/test flows)",
            "metric": f"{network_detection['total_docs']:,} flows indexed | {attack_count:,} ATTACK alerts",
        },
        {
            "phase": "Phase 4: Insider Threat UEBA V3",
            "status": "Operational (SPEDIA + V3)",
            "provenance": "LIVE_ELK (30 synthetic + live auth)",
            "metric": f"{insider_ueba['total_docs']} sessions | {insider_ueba['active_alerts_count']} active alerts | SPEDIA AUC 0.9206",
        },
        {
            "phase": "Phase 5: Automated Compliance Audit",
            "status": comp_overall.get("evidence_coverage_pct", 0) >= 90 and "Full Prototype Evidence" or "Incomplete Evidence (Prototype)",
            "provenance": f"{compliance_posture['source_counts'].get('automated-live', 0) + compliance_posture['source_counts'].get('automated-config', 0)} Automated + {compliance_posture['source_counts'].get('manual-auditor', 0)} Manual",
            "metric": (
                f"Assessed {comp_overall.get('assessed_compliance_pct', 0)}% | "
                f"Conservative {comp_overall.get('conservative_readiness_pct', 0)}% | "
                f"Coverage {comp_overall.get('evidence_coverage_pct', 0)}%"
            ),
        },
    ]

    return {
        "metadata": {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "module": "phase-6-unified-dashboard",
            "runtime_mode": "docker" if in_docker else "host",
            "es_url": es_base,
            "kibana_url": kb_base,
            "discovered_paths": {k: (str(v) if v else None) for k, v in paths.items()},
            "data_provenance_legend": {
                "LIVE_ELK": "Queried in real time from Phase 1 Elasticsearch over verified TLS (elasticsearch-ca.pem).",
                "REPLAY_TEST": "CICIDS-contract replay flows tagged sentinel.test_run=true for pipeline verification.",
                "SYNTHETIC_BATCH": "Calibrated operational test batch (Oct 2026 timestamps) + real SPEDIA benchmark metrics.",
                "MANUAL_UNASSESSED": "Human-auditor controls verified via policy pack or awaiting evidence.",
            },
        },
        "platform_health": {
            "es_reachable": es_reachable,
            "es_version": es_version,
            "es_cluster_status": es_cluster_health.get("status"),
            "es_error": es_error,
            "kibana_reachable": kibana_reachable,
            "kibana_status": kibana_status,
            "tls_verified": bool(ca_path and es_reachable),
            "service_probes": probes,
            "index_counts": index_counts,
            "local_cni_host": local_host_name,
            "monitored_cni_hosts": monitored_cni_hosts,
            "recent_host_events": recent_host_events,
            "total_telemetry_events": total_telemetry,
        },
        "ml_governance": ml_governance,
        "network_detection": network_detection,
        "insider_ueba": insider_ueba,
        "compliance_posture": compliance_posture,
        "executive_summary": {
            "overall_security_posture": compliance_posture.get("posture_band"),
            "unified_posture": unified_posture,
            "unified_threat_feed": unified_feed,
            "module_statuses": module_statuses,
            "recommendations": recommendations,
        },
        "attack_coverage": attack_coverage,
        "verification_scorecard": _load_phase7_scorecard(paths.get("phase7_reports")),
    }


def _load_phase7_scorecard(phase7_reports: Optional[Path]) -> Dict[str, Any]:
    data = _read_json(phase7_reports / "phase7_e2e_evaluation.json") if phase7_reports else None
    if not data:
        return {"available": False, "verdict": "NOT RUN YET", "check_counts": {"PASS": 0, "WARN": 0, "FAIL": 0}, "checks": []}
    return {
        "available": True,
        "verdict": data.get("verdict"),
        "generated_utc": data.get("generated_utc"),
        "total_eval_seconds": data.get("total_eval_seconds"),
        "check_counts": data.get("check_counts", {}),
        "checks": data.get("checks", []),
    }
