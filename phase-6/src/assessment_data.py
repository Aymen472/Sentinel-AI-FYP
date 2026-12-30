"""Sentinel-AI Professional Cybersecurity Assessment & AI Auditing Report - data layer.

Collects every number the PDF shows, for one chosen time range (Kibana-style quick ranges or an
absolute custom range) plus the previous period of the same length, from:

  * live Elasticsearch sentinel-* indices (read-only dashboard account, verified TLS, never verify=False)
  * Phase 2 / Phase 4 held-out TEST-set evaluation reports (ML metrics come only from these files,
    never from operational alert counts)
  * Phase 5 compliance evidence (compliance_summary.json + compliance_audit_results.csv)
  * Phase 6 dual posture scoring (executive_summary.json), SOAR-lite cases and triage state
  * Phase 7 verification report (limitations / WARN checks)

Nothing here invents a value: a missing source is reported as "not available" and listed under data
limitations. Derived values (risk register, recommendations, period threat level) follow the rules
written in METHODOLOGY below, and the PDF prints those rules.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from aggregator import PHASE6_ROOT, _es_request, discover_paths, load_elastic_credentials

# ------------------------------------------------------------------------------------------ time ranges
QUICK_RANGES: Dict[str, Tuple[str, timedelta]] = {
    "15m": ("Last 15 minutes", timedelta(minutes=15)),
    "1h": ("Last 1 hour", timedelta(hours=1)),
    "24h": ("Last 24 hours", timedelta(hours=24)),
    "7d": ("Last 7 days", timedelta(days=7)),
    "30d": ("Last 30 days", timedelta(days=30)),
    "90d": ("Last 90 days", timedelta(days=90)),
}
MAX_CUSTOM_SPAN = timedelta(days=400)
LOCAL_TZ_OFFSET_HOURS = float(os.environ.get("SENTINEL_REPORT_TZ_OFFSET_HOURS", "5"))  # PKT (UTC+5)
LOCAL_TZ_NAME = os.environ.get("SENTINEL_REPORT_TZ_NAME", "PKT (UTC+5)")
ORG_NAME = os.environ.get("SENTINEL_ORG_NAME", "Sentinel-AI CNI Security Lab (FYP prototype environment)")
BRUTE_FORCE_THRESHOLD = int(os.environ.get("SENTINEL_BF_THRESHOLD", "5"))  # failed logons per account per period


class RangeError(ValueError):
    pass


def _parse_ts(value: str) -> datetime:
    v = value.strip().replace(" ", "T")
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:  # a naive custom time is the analyst's local time (PKT by default)
        dt = dt.replace(tzinfo=timezone(timedelta(hours=LOCAL_TZ_OFFSET_HOURS)))
    return dt.astimezone(timezone.utc)


def resolve_range(range_key: str = "24h", start: Optional[str] = None, end: Optional[str] = None,
                  now: Optional[datetime] = None) -> Dict[str, Any]:
    """Return {start, end, prev_start, prev_end, key, label}. Previous period = same length, just before."""
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    key = (range_key or "24h").strip().lower()
    if key == "custom" or (start and end and key not in QUICK_RANGES):
        if not start or not end:
            raise RangeError("custom range needs both start and end")
        try:
            s, e = _parse_ts(start), _parse_ts(end)
        except ValueError as exc:
            raise RangeError(f"bad timestamp: {exc}") from None
        if e <= s:
            raise RangeError("end must be after start")
        if e - s > MAX_CUSTOM_SPAN:
            raise RangeError("custom range longer than 400 days")
        if s > now:
            raise RangeError("start is in the future")
        e = min(e, now)
        label = f"Custom: {fmt_local(s)} to {fmt_local(e)}"
        key = "custom"
    else:
        if key not in QUICK_RANGES:
            raise RangeError(f"unknown range '{range_key}' (use {', '.join(QUICK_RANGES)} or custom)")
        label, delta = QUICK_RANGES[key]
        s, e = now - delta, now
    span = e - s
    return {"key": key, "label": label, "start": s, "end": e, "prev_start": s - span, "prev_end": s,
            "span_seconds": int(span.total_seconds())}


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fmt_local(dt: Optional[Any]) -> str:
    if dt is None or dt == "":
        return "-"
    if isinstance(dt, str):
        try:
            dt = _parse_ts(dt)
        except ValueError:
            return dt
    loc = dt.astimezone(timezone(timedelta(hours=LOCAL_TZ_OFFSET_HOURS)))
    return loc.strftime("%Y-%m-%d %H:%M:%S")


def _hist_interval(span_s: int) -> str:
    """Bucket size for timelines and gap detection (about 60-120 buckets per range)."""
    for limit, interval in ((3600, "1m"), (6 * 3600, "5m"), (2 * 86400, "15m"), (8 * 86400, "1h"),
                            (32 * 86400, "6h"), (100 * 86400, "1d")):
        if span_s <= limit:
            return interval
    return "7d"


def _interval_seconds(interval: str) -> int:
    n, unit = int(interval[:-1]), interval[-1]
    return n * {"m": 60, "h": 3600, "d": 86400}[unit]


# ------------------------------------------------------------------------------------------ reference data
# Windows Event IDs the report tracks. Severity here is the report's own documented triage rule.
EVENT_WATCHLIST: List[Dict[str, Any]] = [
    {"id": "4624", "channel": "Security", "name": "Successful logon", "category": "Authentication", "notable": None},
    {"id": "4625", "channel": "Security", "name": "Failed logon", "category": "Authentication", "notable": None},
    {"id": "4634", "channel": "Security", "name": "Logoff", "category": "Authentication", "notable": None},
    {"id": "4647", "channel": "Security", "name": "User-initiated logoff", "category": "Authentication", "notable": None},
    {"id": "4648", "channel": "Security", "name": "Logon with explicit credentials", "category": "Authentication", "notable": None},
    {"id": "4672", "channel": "Security", "name": "Special privileges assigned to new logon", "category": "Privilege use", "notable": None},
    {"id": "4688", "channel": "Security", "name": "Process creation", "category": "System activity", "notable": None},
    {"id": "4697", "channel": "Security", "name": "Service installed (Security log)", "category": "Persistence", "notable": "medium"},
    {"id": "4719", "channel": "Security", "name": "System audit policy changed", "category": "Defense evasion", "notable": "medium"},
    {"id": "4720", "channel": "Security", "name": "User account created", "category": "Account management", "notable": "medium"},
    {"id": "4722", "channel": "Security", "name": "User account enabled", "category": "Account management", "notable": "low"},
    {"id": "4724", "channel": "Security", "name": "Password reset attempt", "category": "Account management", "notable": "medium"},
    {"id": "4725", "channel": "Security", "name": "User account disabled", "category": "Account management", "notable": "low"},
    {"id": "4726", "channel": "Security", "name": "User account deleted", "category": "Account management", "notable": "medium"},
    {"id": "4728", "channel": "Security", "name": "Member added to global security group", "category": "Privilege change", "notable": "medium"},
    {"id": "4732", "channel": "Security", "name": "Member added to local security group", "category": "Privilege change", "notable": "medium"},
    {"id": "4740", "channel": "Security", "name": "Account locked out", "category": "Authentication", "notable": "medium"},
    {"id": "4798", "channel": "Security", "name": "Local group membership enumerated", "category": "Discovery", "notable": None},
    {"id": "4616", "channel": "Security", "name": "System time changed", "category": "Defense evasion", "notable": "low"},
    {"id": "5379", "channel": "Security", "name": "Credential Manager credentials read", "category": "Credential access", "notable": None},
    {"id": "1102", "channel": "Security", "name": "Security audit log cleared", "category": "Log tampering", "notable": "high"},
    {"id": "104", "channel": "System", "name": "System/application event log cleared", "category": "Log tampering", "notable": "high"},
    {"id": "7045", "channel": "System", "name": "New service installed", "category": "Persistence", "notable": "medium"},
]
WATCH_BY_ID = {(w["channel"], w["id"]): w for w in EVENT_WATCHLIST}

STATUS_MAP = {  # Phase 5 status -> report status vocabulary (evidence-based, never LLM)
    "Compliant": "Compliant",
    "Partially compliant": "Partially Compliant",
    "Non-compliant": "Non-Compliant",
    "Insufficient evidence": "Not Assessed",
    "Not applicable": "Not Applicable",
}

ROLES = {  # from the RACI matrix (phase-5/docs/policies/01_Information_Security_Policy_and_RACI.md, GV.RR-02)
    "soc": "SOC Lead / FYP Admin",
    "ml": "ML Engineer",
    "endpoint": "CNI Endpoint Operator",
    "audit": "Internal Auditor",
}

METHODOLOGY = {
    "risk_matrix": "5x5 qualitative risk matrix (ISO/IEC 27005 style). Risk score = Likelihood (1-5) x Impact (1-5).",
    "risk_bands": [("Critical", 15, 25), ("High", 10, 14), ("Medium", 5, 9), ("Low", 1, 4)],
    "likelihood_scale": [
        (5, "Almost certain", "Activity observed repeatedly on live (non-test) telemetry in this period and a follow-on step seen"),
        (4, "Likely", "Activity observed on live (non-test) telemetry in this period, or a Phase 5 control is Non-Compliant"),
        (3, "Possible", "A documented weakness, a Partially Compliant control, low-volume live evidence, or a live attempt with no observed success"),
        (2, "Unlikely", "Seen only in replay/test data, or a single isolated live event"),
        (1, "Rare", "No evidence in this period; theoretical only"),
    ],
    "impact_scale": [
        (5, "Severe", "Loss of CNI availability/integrity or of the audit trail itself"),
        (4, "Major", "Account or host compromise, or a critical Phase 5 control gap"),
        (3, "Moderate", "Reduced detection/visibility or a high-severity Phase 5 gap"),
        (2, "Minor", "Medium-severity control gap; limited, recoverable effect"),
        (1, "Negligible", "Low-severity control gap; no direct effect on operations"),
    ],
    "gap_impact": {"critical": 4, "high": 3, "medium": 2, "low": 1},
    "gap_likelihood": {"Non-compliant": 4, "Partially compliant": 3, "Insufficient evidence": 3},
    "deadline_days": {"Critical": 7, "High": 14, "Medium": 30, "Low": 90},
    "threat_level_rule": [
        "CRITICAL: an audit log was cleared, or a brute-force burst was followed by a successful logon on the same account (live data).",
        "HIGH: at least one LIVE (non-test) high-severity network or insider alert in the period.",
        "ELEVATED: live medium alerts, failed-logon bursts below the critical rule, or notable account/policy changes.",
        "LOW: none of the above on live data. Replay/test detections are reported but never raise the level.",
    ],
}


def risk_level(score: int) -> str:
    for name, lo, hi in METHODOLOGY["risk_bands"]:
        if lo <= score <= hi:
            return name
    return "Low"


# ------------------------------------------------------------------------------------------ helpers
def _read_json(path: Optional[Path]) -> Optional[Any]:
    try:
        if path and path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    return None


def _buckets(aggs: Dict[str, Any], name: str) -> List[Tuple[str, int]]:
    out = []
    for b in (aggs.get(name) or {}).get("buckets", []) or []:
        k = b.get("key_as_string", b.get("key"))
        out.append((str(k), int(b.get("doc_count", 0))))
    return out


class ES:
    """Tiny read-only search client (dashboard account, CA-verified TLS)."""

    def __init__(self) -> None:
        paths = discover_paths()
        in_docker = Path("/.dockerenv").exists()
        self.url = os.environ.get("ELASTICSEARCH_URL", "https://elasticsearch:9200" if in_docker else "https://127.0.0.1:9200").rstrip("/")
        self.auth = load_elastic_credentials(paths["phase1"])
        self.ca = str(paths["ca_path"]) if paths["ca_path"] else None
        self.errors: List[str] = []
        self.queries = 0

    @property
    def ready(self) -> bool:
        return bool(self.ca and self.auth[1])

    def search(self, index: str, body: Dict[str, Any], label: str) -> Optional[Dict[str, Any]]:
        if not self.ready:
            self.errors.append(f"{label}: Elasticsearch credentials/CA not available")
            return None
        try:
            self.queries += 1
            return _es_request("POST", self.url, f"{index}/_search?ignore_unavailable=true", self.auth, self.ca,
                               payload=body, timeout=60)
        except Exception as exc:  # report the failure; never fake a zero
            self.errors.append(f"{label}: {type(exc).__name__}: {str(exc)[:160]}")
            return None


def _range_q(start: datetime, end: datetime) -> Dict[str, Any]:
    return {"range": {"@timestamp": {"gte": iso(start), "lt": iso(end)}}}


def _total(resp: Optional[Dict[str, Any]]) -> Optional[int]:
    if not resp:
        return None
    t = resp.get("hits", {}).get("total", 0)
    return int(t.get("value", 0)) if isinstance(t, dict) else int(t)


# ------------------------------------------------------------------------------------------ ES collection
def collect_windows(es: ES, start: datetime, end: datetime, light: bool = False) -> Dict[str, Any]:
    span_s = int((end - start).total_seconds())
    interval = _hist_interval(span_s)
    rq = _range_q(start, end)
    sec = {"term": {"winlog.channel.keyword": "Security"}}
    body: Dict[str, Any] = {
        "size": 0, "track_total_hits": True, "query": rq,
        "aggs": {
            "sec_ids": {"filter": sec, "aggs": {"ids": {"terms": {"field": "winlog.event_id.keyword", "size": 60}}}},
            "sys_ids": {"filter": {"term": {"winlog.channel.keyword": "System"}},
                        "aggs": {"ids": {"terms": {"field": "winlog.event_id.keyword", "size": 60}}}},
            "failed": {"filter": {"bool": {"filter": [sec, {"term": {"winlog.event_id.keyword": "4625"}}]}},
                       "aggs": {"users": {"terms": {"field": "winlog.event_data.TargetUserName.keyword", "size": 15},
                                          "aggs": {"first": {"min": {"field": "@timestamp"}},
                                                   "last": {"max": {"field": "@timestamp"}},
                                                   "ips": {"terms": {"field": "winlog.event_data.IpAddress.keyword", "size": 5}},
                                                   "hosts": {"terms": {"field": "host.name.keyword", "size": 5}}}}}},
        },
    }
    if not light:
        body["aggs"].update({
            "hosts": {"terms": {"field": "host.name.keyword", "size": 25},
                      "aggs": {"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}},
                               "channels": {"terms": {"field": "winlog.channel.keyword", "size": 12},
                                            "aggs": {"last": {"max": {"field": "@timestamp"}}}},
                               "timeline": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval, "min_doc_count": 0,
                                                               "extended_bounds": {"min": iso(start), "max": iso(end - timedelta(seconds=1))}}}}},
            "channels": {"terms": {"field": "winlog.channel.keyword", "size": 12}},
            "timeline": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval, "min_doc_count": 0,
                                            "extended_bounds": {"min": iso(start), "max": iso(end - timedelta(seconds=1))}}},
            "logon_types": {"filter": {"bool": {"filter": [sec, {"term": {"winlog.event_id.keyword": "4624"}}]}},
                            "aggs": {"t": {"terms": {"field": "winlog.event_data.LogonType.keyword", "size": 12}},
                                     "users": {"terms": {"field": "winlog.event_data.TargetUserName.keyword", "size": 10}}}},
            "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}},
        })
    resp = es.search("sentinel-windows-*", body, "windows events")
    out: Dict[str, Any] = {"available": resp is not None, "interval": interval}
    if resp is None:
        return out
    a = resp.get("aggregations", {})
    out["total"] = _total(resp)
    out["security_ids"] = dict(_buckets(a.get("sec_ids", {}), "ids"))
    out["system_ids"] = dict(_buckets(a.get("sys_ids", {}), "ids"))
    failed_users = []
    for b in a.get("failed", {}).get("users", {}).get("buckets", []):
        failed_users.append({
            "user": b["key"], "count": int(b["doc_count"]),
            "first": b.get("first", {}).get("value_as_string"), "last": b.get("last", {}).get("value_as_string"),
            "ips": [x for x, _ in _buckets(b, "ips")], "hosts": [x for x, _ in _buckets(b, "hosts")],
        })
    out["failed_logons"] = int(a.get("failed", {}).get("doc_count", 0))
    out["failed_by_user"] = failed_users
    if light:
        return out
    out["first"] = a.get("first", {}).get("value_as_string")
    out["last"] = a.get("last", {}).get("value_as_string")
    out["channels"] = dict(_buckets(a, "channels"))
    out["timeline"] = [(b.get("key_as_string"), int(b.get("doc_count", 0))) for b in a.get("timeline", {}).get("buckets", [])]
    out["logon_types"] = dict(_buckets(a.get("logon_types", {}), "t"))
    out["logon_users"] = _buckets(a.get("logon_types", {}), "users")
    hosts, gaps = [], []
    step = _interval_seconds(interval)
    for hb in a.get("hosts", {}).get("buckets", []):
        chans = {c["key"]: {"events": int(c["doc_count"]), "last": c.get("last", {}).get("value_as_string")}
                 for c in hb.get("channels", {}).get("buckets", [])}
        hosts.append({"host": hb["key"], "events": int(hb["doc_count"]), "first": hb.get("first", {}).get("value_as_string"),
                      "last": hb.get("last", {}).get("value_as_string"), "channels": chans})
        # gaps: runs of >=2 empty buckets (or 1 empty bucket of >= 1 hour) inside the period
        run_start, run_len = None, 0
        tl = hb.get("timeline", {}).get("buckets", [])
        for i, b in enumerate(tl + [{"doc_count": 1, "key_as_string": None}]):
            if b.get("doc_count", 0) == 0 and b.get("key_as_string"):
                if run_start is None:
                    run_start = b["key_as_string"]
                run_len += 1
            else:
                if run_start is not None and (run_len >= 2 or run_len * step >= 3600):
                    gaps.append({"host": hb["key"], "from": run_start, "buckets": run_len,
                                 "duration_min": round(run_len * step / 60), "to_open": b.get("key_as_string") is None})
                run_start, run_len = None, 0
        # channels silent for the last 2+ buckets of the period
        for cname, c in chans.items():
            if c["last"]:
                silent = (end - _parse_ts(c["last"])).total_seconds()
                if silent >= max(2 * step, 1800):
                    gaps.append({"host": hb["key"], "channel": cname, "silent_since": c["last"],
                                 "duration_min": round(silent / 60), "type": "channel_silent"})
    out["hosts"] = hosts
    out["gaps"] = gaps
    return out


def collect_notables(es: ES, start: datetime, end: datetime, sec_ids: Dict[str, int], sys_ids: Dict[str, int]) -> List[Dict[str, Any]]:
    """Evidence for watch-list events with a 'notable' rule that actually occurred in the period."""
    found = []
    for w in EVENT_WATCHLIST:
        if not w["notable"]:
            continue
        n = (sec_ids if w["channel"] == "Security" else sys_ids).get(w["id"], 0)
        if not n:
            continue
        body = {"size": 5, "sort": [{"@timestamp": "desc"}],
                "_source": ["@timestamp", "host.name", "winlog.record_id", "winlog.event_data.TargetUserName",
                            "winlog.event_data.SubjectUserName", "winlog.event_data.ServiceName", "message", "event.original"],
                "query": {"bool": {"filter": [_range_q(start, end), {"term": {"winlog.channel.keyword": w["channel"]}},
                                              {"term": {"winlog.event_id.keyword": w["id"]}}]}}}
        resp = es.search("sentinel-windows-*", body, f"notable {w['id']}")
        ev = []
        for h in (resp or {}).get("hits", {}).get("hits", []):
            s = h.get("_source", {})
            wl = (s.get("winlog") or {}).get("event_data") or {}
            msg = (s.get("message") or (s.get("event") or {}).get("original") or "").split("\n")[0][:110]
            ev.append({"timestamp": s.get("@timestamp"), "host": (s.get("host") or {}).get("name"),
                       "record_id": (s.get("winlog") or {}).get("record_id"),
                       "user": wl.get("TargetUserName") or wl.get("SubjectUserName") or wl.get("ServiceName") or "-",
                       "message": msg, "index": h.get("_index")})
        found.append({**w, "count": n, "evidence": ev})
    return found


def correlate_brute_force(es: ES, start: datetime, end: datetime, failed_by_user: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deterministic investigation: for each account with failed logons, was there a successful logon
    (4624, Security channel) on the same account after the first failure, inside the period?"""
    out = []
    for fu in failed_by_user[:10]:
        if not fu.get("first"):
            continue
        q = {"size": 1, "sort": [{"@timestamp": "asc"}], "track_total_hits": True,
             "_source": ["@timestamp", "host.name", "winlog.record_id", "winlog.event_data.LogonType", "winlog.event_data.IpAddress"],
             "query": {"bool": {"filter": [
                 {"range": {"@timestamp": {"gte": fu["first"], "lt": iso(end)}}},
                 {"term": {"winlog.channel.keyword": "Security"}}, {"term": {"winlog.event_id.keyword": "4624"}},
                 {"term": {"winlog.event_data.TargetUserName.keyword": fu["user"]}}]}}}
        resp = es.search("sentinel-windows-*", q, f"brute-force correlation {fu['user']}")
        hits = (resp or {}).get("hits", {}).get("hits", [])
        first_ok = hits[0]["_source"] if hits else None
        out.append({
            **fu,
            "burst": fu["count"] >= BRUTE_FORCE_THRESHOLD,
            "success_after": bool(first_ok),
            "success_count_after": _total(resp) or 0,
            "first_success": (first_ok or {}).get("@timestamp"),
            "first_success_logon_type": ((first_ok or {}).get("winlog", {}).get("event_data") or {}).get("LogonType"),
            "first_success_record": ((first_ok or {}).get("winlog") or {}).get("record_id"),
            "checked": resp is not None,
        })
    return out


def replay_filter() -> Dict[str, Any]:
    """ES filter for replay/test network flows: tagged sentinel.test_run=true, or an offline CICIDS2017
    dataset row (replay / API batch) from the older schema without the tag. Live/Wi-Fi captures excluded."""
    return {"bool": {"should": [
        {"term": {"sentinel.test_run": True}},
        {"bool": {"filter": [{"prefix": {"event.dataset.keyword": "cicids2017"}}],
                  "must_not": [{"wildcard": {"event.dataset.keyword": "*live*"}},
                               {"wildcard": {"event.dataset.keyword": "*wifi*"}}]}}], "minimum_should_match": 1}}


def collect_network(es: ES, start: datetime, end: datetime, light: bool = False) -> Dict[str, Any]:
    rq = _range_q(start, end)
    # Replay/test = tagged sentinel.test_run=true, OR an offline CICIDS2017 dataset row (replay / API batch) from the
    # older schema that predates the test_run tag. Only the remainder counts as live traffic.
    test = replay_filter()
    live = {"bool": {"must_not": [test]}}
    atk = {"term": {"sentinel.prediction.keyword": "ATTACK"}}
    body: Dict[str, Any] = {
        "size": 0, "track_total_hits": True, "query": rq,
        "aggs": {
            "live": {"filter": live, "aggs": {"pred": {"terms": {"field": "sentinel.prediction.keyword", "size": 5}},
                                             "sev": {"filter": atk, "aggs": {"s": {"terms": {"field": "sentinel.severity.keyword", "size": 6}}}},
                                             "types": {"filter": atk, "aggs": {"t": {"terms": {"field": "sentinel.threat_type.keyword", "size": 15}}}}}},
            "test": {"filter": test, "aggs": {"pred": {"terms": {"field": "sentinel.prediction.keyword", "size": 5}},
                                             "sev": {"filter": atk, "aggs": {"s": {"terms": {"field": "sentinel.severity.keyword", "size": 6}}}},
                                             "types": {"filter": atk, "aggs": {"t": {"terms": {"field": "sentinel.threat_type.keyword", "size": 15}}}}}},
        },
    }
    if not light:
        body["aggs"].update({
            "datasets": {"terms": {"field": "event.dataset.keyword", "size": 10}},
            "src": {"filter": atk, "aggs": {"t": {"terms": {"field": "sentinel.source_ip.keyword", "size": 10}}}},
            "dst": {"filter": atk, "aggs": {"t": {"terms": {"field": "sentinel.destination_ip.keyword", "size": 10}}}},
            "conf": {"filter": atk, "aggs": {"avg": {"avg": {"field": "sentinel.confidence"}}, "min": {"min": {"field": "sentinel.confidence"}},
                                            "max": {"max": {"field": "sentinel.confidence"}}}},
            "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}},
        })
    resp = es.search("sentinel-ml-alerts", body, "network ML alerts")
    out: Dict[str, Any] = {"available": resp is not None}
    if resp is None:
        return out
    a = resp.get("aggregations", {})
    out["total"] = _total(resp)
    for k in ("live", "test"):
        pa = a.get(k, {})
        pred = dict(_buckets(pa, "pred"))
        out[k] = {"flows": int(pa.get("doc_count", 0)), "attack": pred.get("ATTACK", 0), "benign": pred.get("BENIGN", 0),
                  "severity": dict(_buckets(pa.get("sev", {}), "s")), "types": dict(_buckets(pa.get("types", {}), "t"))}
    if light:
        return out
    out["datasets"] = dict(_buckets(a, "datasets"))
    out["top_src"] = _buckets(a.get("src", {}), "t")
    out["top_dst"] = _buckets(a.get("dst", {}), "t")
    c = a.get("conf", {})
    out["confidence"] = {k: (c.get(k, {}) or {}).get("value") for k in ("avg", "min", "max")}
    out["first"] = a.get("first", {}).get("value_as_string")
    out["last"] = a.get("last", {}).get("value_as_string")
    src_fields = ["@timestamp", "event.dataset", "sentinel.flow_id", "sentinel.prediction", "sentinel.threat_type",
                  "sentinel.family_hypothesis", "sentinel.severity", "sentinel.risk_score", "sentinel.confidence",
                  "sentinel.attack_score", "sentinel.threshold", "sentinel.model_scores", "sentinel.model_name",
                  "sentinel.source_ip", "sentinel.destination_ip", "sentinel.source_port", "sentinel.destination_port",
                  "sentinel.protocol", "sentinel.test_run", "sentinel.test_batch_id", "sentinel.ground_truth_label",
                  "sentinel.explanation", "threat.technique", "threat.tactic"]
    alerts = []
    for flt, label in ((live, "live"), (test, "test")):
        q = {"size": 12 if label == "live" else 8, "_source": src_fields,
             "sort": [{"sentinel.risk_score": {"order": "desc", "unmapped_type": "float"}}, {"@timestamp": "desc"}],
             "query": {"bool": {"filter": [rq, flt, {"term": {"sentinel.alert": True}}]}}}
        r = es.search("sentinel-ml-alerts", q, f"top {label} network alerts")
        for h in (r or {}).get("hits", {}).get("hits", []):
            s = h.get("_source", {})
            se = s.get("sentinel", {}) or {}
            ex = se.get("explanation") or {}
            th = s.get("threat") or {}
            alerts.append({
                "doc_id": h.get("_id"), "index": h.get("_index"), "timestamp": s.get("@timestamp"),
                "dataset": (s.get("event") or {}).get("dataset"), "flow_id": se.get("flow_id"),
                "prediction": se.get("prediction"), "threat_type": se.get("threat_type") or se.get("family_hypothesis"),
                "severity": se.get("severity"), "risk_score": se.get("risk_score"), "confidence": se.get("confidence"),
                "attack_score": se.get("attack_score"), "threshold": se.get("threshold"),
                "model_scores": se.get("model_scores") or {}, "model_name": se.get("model_name"),
                "src_ip": se.get("source_ip"), "dst_ip": se.get("destination_ip"), "src_port": se.get("source_port"),
                "dst_port": se.get("destination_port"), "protocol": se.get("protocol"),
                "test_run": label == "test", "test_batch_id": se.get("test_batch_id"),
                "ground_truth": se.get("ground_truth_label"),
                "top_features": [(t.get("feature"), t.get("contribution")) for t in (ex.get("top_features") or [])[:3]],
                "explain_method": ex.get("method"),
                "mitre": list(zip((th.get("technique") or {}).get("id") or [], (th.get("technique") or {}).get("name") or [])),
                "tactic": ((th.get("tactic") or {}).get("name") or [None])[0],
            })
    out["alerts"] = alerts
    return out


def collect_insider(es: ES, start: datetime, end: datetime, light: bool = False) -> Dict[str, Any]:
    rq = _range_q(start, end)
    body: Dict[str, Any] = {"size": 0, "track_total_hits": True, "query": rq, "aggs": {
        "alerts": {"filter": {"term": {"sentinel.alert": True}}, "aggs": {"sev": {"terms": {"field": "sentinel.severity.keyword", "size": 6}}}},
        "sev": {"terms": {"field": "sentinel.severity.keyword", "size": 6}},
    }}
    if not light:
        body["aggs"].update({
            "datasets": {"terms": {"field": "event.dataset.keyword", "size": 6}},
            "users": {"terms": {"field": "user.name.keyword", "size": 10, "order": {"max_risk": "desc"}},
                      "aggs": {"max_risk": {"max": {"field": "sentinel.risk_score"}},
                               "alerts": {"filter": {"term": {"sentinel.alert": True}}}}},
        })
    resp = es.search("sentinel-insider-alerts", body, "insider UEBA")
    out: Dict[str, Any] = {"available": resp is not None}
    if resp is None:
        return out
    a = resp.get("aggregations", {})
    out["sessions"] = _total(resp)
    out["alerts"] = int(a.get("alerts", {}).get("doc_count", 0))
    out["alert_severity"] = dict(_buckets(a.get("alerts", {}), "sev"))
    out["severity"] = dict(_buckets(a, "sev"))
    if light:
        return out
    out["datasets"] = dict(_buckets(a, "datasets"))
    out["users"] = [{"user": b["key"], "sessions": int(b["doc_count"]), "alerts": int(b.get("alerts", {}).get("doc_count", 0)),
                     "max_risk": round(float((b.get("max_risk") or {}).get("value") or 0), 2)}
                    for b in a.get("users", {}).get("buckets", [])]
    q = {"size": 10, "sort": [{"sentinel.risk_score": {"order": "desc", "unmapped_type": "float"}}, {"@timestamp": "desc"}],
         "query": {"bool": {"filter": [rq, {"term": {"sentinel.alert": True}}]}}}
    r = es.search("sentinel-insider-alerts", q, "top insider alerts")
    rows = []
    for h in (r or {}).get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        se = s.get("sentinel", {}) or {}
        u = s.get("user", {}) or {}
        rows.append({"doc_id": h.get("_id"), "timestamp": s.get("@timestamp"), "user": u.get("name"),
                     "role": (u.get("roles") or [None])[0] if isinstance(u.get("roles"), list) else u.get("roles"),
                     "host": (s.get("host") or {}).get("name"), "dataset": (s.get("event") or {}).get("dataset"),
                     "risk_score": se.get("risk_score"), "ml_score": se.get("ml_score"), "baseline_score": se.get("baseline_score"),
                     "severity": se.get("severity"), "threshold": se.get("alert_threshold"), "model_version": se.get("model_version"),
                     "reasons": se.get("reasons") or [], "signals": se.get("windows_signals") or {}})
    out["top_alerts"] = rows
    return out


def collect_auth(es: ES, start: datetime, end: datetime) -> Dict[str, Any]:
    body = {"size": 0, "track_total_hits": True, "query": _range_q(start, end), "aggs": {
        "status": {"terms": {"field": "status.keyword", "size": 5}},
        "users": {"terms": {"field": "user.name.keyword", "size": 8}},
        "ips": {"terms": {"field": "source.ip.keyword", "size": 8}}}}
    resp = es.search("sentinel-auth-*", body, "application auth logs")
    if resp is None:
        return {"available": False}
    a = resp.get("aggregations", {})
    return {"available": True, "total": _total(resp), "status": dict(_buckets(a, "status")),
            "users": _buckets(a, "users"), "ips": _buckets(a, "ips")}


# ------------------------------------------------------------------------------------------ file sources
def _report_paths() -> Dict[str, Optional[Path]]:
    p = discover_paths()
    root = PHASE6_ROOT.parent
    ext = Path("/app/external")

    def first(*cands: Path) -> Optional[Path]:
        for c in cands:
            if c and c.exists():
                return c
        return None

    return {
        "phase2_model": p.get("phase2_model"),
        "phase2_manifest": first(ext / "phase-2-model-manifest.json", root / "phase-2" / "sentinel-ai-ml" / "model_manifest.json"),
        "phase4_reports": p.get("phase4_reports"),
        "phase4_manifest": first(ext / "phase-4-model-manifest.json", root / "phase-4" / "models" / "model_manifest.json"),
        "phase5_reports": p.get("phase5_reports"),
        "phase7_reports": p.get("phase7_reports"),
        "phase6_reports": PHASE6_ROOT / "reports",
    }


def load_static_sources() -> Dict[str, Any]:
    rp = _report_paths()
    p5 = rp["phase5_reports"]
    controls: List[Dict[str, str]] = []
    csv_path = p5 / "compliance_audit_results.csv" if p5 else None
    if csv_path and csv_path.exists():
        with csv_path.open(encoding="utf-8") as fh:
            controls = list(csv.DictReader(fh))
    hybrid = _read_json(rp["phase2_model"] / "reports" / "hybrid_results.json") if rp["phase2_model"] else None
    sources = {
        "hybrid_results": hybrid,
        "phase2_manifest": _read_json(rp["phase2_manifest"]),
        "spedia_eval": _read_json(rp["phase4_reports"] / "spedia_evaluation.json") if rp["phase4_reports"] else None,
        "v3_eval": _read_json(rp["phase4_reports"] / "sentinel_v3_evaluation.json") if rp["phase4_reports"] else None,
        "phase4_manifest": _read_json(rp["phase4_manifest"]),
        "compliance_summary": _read_json(p5 / "compliance_summary.json") if p5 else None,
        "compliance_controls": controls,
        "executive_summary": _read_json(rp["phase6_reports"] / "executive_summary.json"),
        "phase7": _read_json(rp["phase7_reports"] / "phase7_e2e_evaluation.json") if rp["phase7_reports"] else None,
        "cases": _read_json(rp["phase6_reports"] / "cases.json"),
        "triage": _read_json(rp["phase6_reports"] / "alert_triage_state.json") or {},
        "playbooks": _read_json(PHASE6_ROOT / "config" / "playbooks.json"),
    }
    sources["_files"] = {k: (str(v) if v else None) for k, v in rp.items()}
    return sources


def _in_period(ts: Optional[str], start: datetime, end: datetime) -> bool:
    if not ts:
        return False
    try:
        t = _parse_ts(ts)
    except ValueError:
        return False
    return start <= t < end


def cases_in_period(cases_doc: Optional[Dict[str, Any]], start: datetime, end: datetime) -> List[Dict[str, Any]]:
    out = []
    for c in (cases_doc or {}).get("cases", []) or []:
        alert_ts = [a.get("timestamp") for a in c.get("alerts", []) or []]
        if any(_in_period(t, start, end) for t in alert_ts + [c.get("created_utc"), c.get("updated_utc")]):
            out.append(c)
    return out


# ------------------------------------------------------------------------------------------ ML metrics (files only)
def ml_metrics(src: Dict[str, Any]) -> Dict[str, Any]:
    def row(name: str, m: Optional[Dict[str, Any]], split: str, source: str) -> Optional[Dict[str, Any]]:
        if not m:
            return None
        cm = m.get("confusion_matrix") or {}
        tn, fp, fn, tp = (cm.get(k, m.get(k)) for k in ("tn", "fp", "fn", "tp"))
        prec = m.get("attack_precision", m.get("precision"))
        rec = m.get("attack_recall", m.get("recall"))
        f1 = m.get("f1")
        if f1 is None:
            cr = (m.get("classification_report") or {}).get("ATTACK") or {}
            f1 = cr.get("f1-score")
        fpr = m.get("false_positive_rate", m.get("fpr"))
        fnr = (fn / (fn + tp)) if isinstance(fn, (int, float)) and isinstance(tp, (int, float)) and (fn + tp) else None
        return {"model": name, "split": split, "rows": m.get("rows") or ((tn or 0) + (fp or 0) + (fn or 0) + (tp or 0)),
                "accuracy": m.get("accuracy"), "precision": prec, "recall": rec, "f1": f1, "fpr": fpr, "fnr": fnr,
                "roc_auc": m.get("roc_auc"), "tn": tn, "fp": fp, "fn": fn, "tp": tp, "threshold": m.get("threshold"),
                "source": source}

    out: Dict[str, Any] = {"network": [], "insider": [], "notes": []}
    h = src.get("hybrid_results")
    hsrc = "phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/reports/hybrid_results.json"
    if h:
        out["network_protocol"] = h.get("protocol")
        out["network_split_rows"] = h.get("split_rows")
        out["network_feature_count"] = h.get("feature_count")
        out["hybrid_weights"] = (h.get("hybrid") or {}).get("weights")
        for key, label in (("random_forest", "Random Forest"), ("xgboost", "XGBoost"), ("dnn", "DNN (deep neural network)")):
            r = row(label, ((h.get("base_models") or {}).get(key) or {}).get("test_at_validation_threshold"), "held-out test", hsrc)
            if r:
                out["network"].append(r)
        r = row("Hybrid (weighted soft voting)", (h.get("hybrid") or {}).get("test"), "held-out test", hsrc)
        if r:
            out["network"].append(r)
    else:
        out["notes"].append("Phase 2 hybrid_results.json not available: network model metrics omitted.")
    out["svm_note"] = ("SVM is not part of Sentinel-AI's detector. Two SVMs were trained for comparison only, on the same data split; "
                       "neither did better overall than the hybrid. Results: phase-2/sentinel-ai-ml/runs/svm_comparison_v1/SVM_COMPARISON.md.")
    for key, label, fname in (("spedia_eval", "SPEDIA 2025 (real exercise SIEM logs)", "phase-4/reports/spedia_evaluation.json"),
                              ("v3_eval", "Sentinel V3 multi-session (synthetic)", "phase-4/reports/sentinel_v3_evaluation.json")):
        ev = src.get(key)
        if not ev:
            continue
        ab = ev.get("ablation_held_out_test") or {}
        for mk, mlabel in (("isolation_forest_val_tuned", "Isolation Forest (val-tuned)"), ("hybrid_ueba_risk_engine", "Hybrid UEBA risk engine")):
            r = row(f"{mlabel}", ab.get(mk), f"held-out test - {label}", fname)
            if r:
                out["insider"].append(r)
    gen = []
    p7 = src.get("phase7") or {}
    for c in p7.get("checks", []) or []:
        if c.get("status") == "WARN":
            gen.append(f"{c.get('phase')}: {c.get('check')} - {c.get('detail')}")
    out["generalisation_limits"] = gen
    return out


# ------------------------------------------------------------------------------------------ derived analytics
def clip(text: Any, limit: int) -> str:
    """Shorten at a word boundary and mark the cut with '...'."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    return t[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "..."


def _risk(rid: str, title: str, desc: str, L: int, I: int, asset: str, mitigation: str, owner: str,
          category: str, evidence: str, refs: str = "") -> Dict[str, Any]:
    score = L * I
    return {"id": rid, "title": title, "description": desc, "likelihood": L, "impact": I, "score": score,
            "level": risk_level(score), "asset": asset, "mitigation": mitigation, "owner": owner,
            "category": category, "evidence": evidence, "control_refs": refs}


def build_risk_register(d: Dict[str, Any]) -> List[Dict[str, Any]]:
    risks: List[Dict[str, Any]] = []
    win, net, ins = d["windows"], d["network"], d["insider"]
    n = 0

    def nid() -> str:
        nonlocal n
        n += 1
        return f"R-{n:02d}"

    # 1. Audit log tampering
    cleared = [x for x in d["notables"] if x["id"] in ("1102", "104")]
    if cleared:
        cnt = sum(x["count"] for x in cleared)
        risks.append(_risk(nid(), "Audit log cleared", f"{cnt} event(s) show a Windows event log being cleared in this period.",
                           4, 5, ", ".join(sorted({e['host'] for x in cleared for e in x['evidence'] if e.get('host')})) or "Monitored hosts",
                           "Confirm who cleared the log and why; restrict the 'Manage auditing and security log' right; forward logs off-host in real time.",
                           ROLES["soc"], "Log tampering", f"Event IDs {', '.join(x['id'] for x in cleared)} (count {cnt})", "DE.CM-01; ISO A.8.15"))
    # 2. Brute force
    bf = d["brute_force"]
    bursts = [b for b in bf if b["burst"]]
    if bursts:
        succ = [b for b in bursts if b["success_after"]]
        L = 5 if succ else 3  # attempted-only bursts: Possible; burst + later success: Almost certain
        accts = ", ".join(b["user"] for b in bursts[:4])
        risks.append(_risk(nid(), "Password guessing / brute force on Windows accounts",
                           f"{len(bursts)} account(s) had >= {BRUTE_FORCE_THRESHOLD} failed logons (4625) in the period"
                           + (f"; {len(succ)} later logged on successfully (4624) - possible compromise, needs analyst verification." if succ else "; no later successful logon seen."),
                           L, 4, f"Accounts: {accts}", "Verify the account owners; reset passwords where unexplained; enable account lockout policy and MFA on interactive logons.",
                           ROLES["soc"], "Identity", f"4625 counts: " + ", ".join(f"{b['user']}={b['count']}" for b in bursts[:4]), "PR.AA-03; ISO A.5.17 / A.8.5"))
    elif win.get("failed_logons"):
        risks.append(_risk(nid(), "Isolated failed logons", f"{win['failed_logons']} failed logon(s) (4625) below the brute-force threshold of {BRUTE_FORCE_THRESHOLD} per account.",
                           2, 3, ", ".join(f["user"] for f in win.get("failed_by_user", [])[:4]) or "Windows accounts",
                           "Keep monitoring; review if the same account keeps failing.", ROLES["soc"], "Identity",
                           f"4625 total {win['failed_logons']}", "DE.CM-01"))
    # 3. Live network attacks
    live, test = net.get("live", {}), net.get("test", {})
    if live.get("attack"):
        hi = live.get("severity", {}).get("high", 0)
        L = 5 if live["attack"] >= 10 else 4
        top = ", ".join(f"{k} ({v})" for k, v in sorted(live.get("types", {}).items(), key=lambda x: -x[1])[:3])
        risks.append(_risk(nid(), "Network attacks detected on live traffic",
                           f"{live['attack']} live (non-test) flows classified ATTACK by the hybrid model ({hi} high severity). Top families: {top}.",
                           L, 4, ", ".join(x for x, _ in net.get("top_dst", [])[:3]) or "Monitored network segment",
                           "Validate each alert against host logs; block confirmed malicious sources at the firewall (SOAR-lite playbook, dry-run); review exposed services.",
                           ROLES["soc"], "Network", f"sentinel-ml-alerts live ATTACK={live['attack']}", "DE.CM-01; DE.AE-02"))
    elif test.get("attack"):
        risks.append(_risk(nid(), "Attack patterns seen only in replay/test traffic",
                           f"{test['attack']} ATTACK detections came from CICIDS replay / test captures (sentinel.test_run=true); no live attack in this period.",
                           2, 3, "Detection pipeline (Phase 3)", "No incident action needed; keep replay tests separated from production alerts.",
                           ROLES["ml"], "Network", f"test_run ATTACK={test['attack']}", "DE.CM-01"))
    # 4. Insider threat
    ih = ins.get("alert_severity", {}).get("high", 0)
    if ins.get("alerts"):
        L = 4 if ih >= 3 else 3
        users = ", ".join(u["user"] for u in ins.get("users", []) if u["alerts"])[:120]
        risks.append(_risk(nid(), "Insider behaviour anomalies (UEBA)",
                           f"{ins['alerts']} UEBA session alert(s) in the period ({ih} high). Main reasons are listed in Section 4.",
                           L, 4, users or "User accounts", "Review the flagged sessions with the account owner; confirm off-hours/privileged activity was authorised.",
                           ROLES["endpoint"], "Insider", f"sentinel-insider-alerts alerts={ins['alerts']}", "DE.AE-02; PR.AA-05"))
    # 5. Notable account / policy changes
    changes = [x for x in d["notables"] if x["id"] not in ("1102", "104")]
    if changes:
        cnt = sum(x["count"] for x in changes)
        risks.append(_risk(nid(), "Account, privilege or audit-policy changes",
                           f"{cnt} notable change event(s): " + ", ".join(f"{x['id']} {x['name']} ({x['count']})" for x in changes[:4]) + ".",
                           3, 3, ", ".join(sorted({e['host'] for x in changes for e in x['evidence'] if e.get('host')})) or "Monitored hosts",
                           "Match each change to an approved change request; revert unapproved changes.", ROLES["soc"], "Change control",
                           "Windows Security/System log", "PR.AA-05; ISO A.8.32"))
    # 6. Monitoring gaps
    gaps = win.get("gaps", [])
    if gaps:
        hosts = sorted({g["host"] for g in gaps})
        risks.append(_risk(nid(), "Log collection gaps (monitoring blind spots)",
                           f"{len(gaps)} gap(s) / silent channel(s) on {len(hosts)} host(s); attacks during a gap would not be seen.",
                           3, 3, ", ".join(hosts[:4]), "Check Winlogbeat service and network path on the affected hosts; add an ingestion heartbeat alert.",
                           ROLES["soc"], "Monitoring", "date_histogram of sentinel-windows-*", "DE.CM-01; ISO A.8.16"))
    # 7. Model generalisation (documented, from Phase 7)
    if d["ml"].get("generalisation_limits"):
        risks.append(_risk(nid(), "Detection model may miss unseen attack types",
                           "Phase 7 documents that the network model generalises poorly to unseen days/datasets and that live flow features differ from training data.",
                           3, 4, "Network AI (Phase 2-3)", "Keep signature/host-log rules alongside the ML model; retrain on live-feature-compatible data (future work; frozen models are not modified here).",
                           ROLES["ml"], "AI model", "phase7_e2e_evaluation.json WARN checks", "ID.RA-01"))
    # 8. Phase 5 compliance gaps (evidence-based)
    cs = d["sources"].get("compliance_summary") or {}
    for g in cs.get("prioritized_gaps", []) or []:
        L = METHODOLOGY["gap_likelihood"].get(g.get("status"), 3)
        I = METHODOLOGY["gap_impact"].get(str(g.get("severity", "")).lower(), 2)
        risks.append(_risk(nid(), f"Control gap: {g.get('control')}",
                           f"{g.get('framework')} {g.get('control_id')} is {STATUS_MAP.get(g.get('status'), g.get('status'))}. {clip(g.get('evidence_summary'), 170)}",
                           L, I, g.get("function") or "Organisation", clip(g.get("remediation"), 230), ROLES["audit"] if g.get("source") == "manual-auditor" else ROLES["soc"],
                           "Compliance", f"Phase 5 ({g.get('source')})", str(g.get("control_id"))))
    risks.sort(key=lambda r: (-r["score"], r["id"]))
    return risks


def build_recommendations(d: Dict[str, Any], risks: List[Dict[str, Any]], generated: datetime) -> List[Dict[str, Any]]:
    case_status = {}
    for c in d["cases"]:
        case_status[c.get("source")] = c.get("status")
    recs = []
    for r in risks:
        prio = r["level"]
        status = "Pending"
        if r["category"] == "Network" and case_status.get("NETWORK AI") in ("investigating",):
            status = "In Progress"
        due = generated + timedelta(days=METHODOLOGY["deadline_days"][prio])
        recs.append({"priority": prio, "risk_id": r["id"], "recommendation": r["mitigation"], "issue": r["title"],
                     "owner": r["owner"], "deadline": due.strftime("%Y-%m-%d"), "status": status, "refs": r["control_refs"]})
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    recs.sort(key=lambda x: (order[x["priority"]], x["risk_id"]))
    return recs


def threat_level(d: Dict[str, Any]) -> Dict[str, Any]:
    reasons = []
    cleared = [x for x in d["notables"] if x["id"] in ("1102", "104")]
    bf_succ = [b for b in d["brute_force"] if b["burst"] and b["success_after"]]
    live = d["network"].get("live", {})
    live_hi = live.get("severity", {}).get("high", 0)
    ins_hi = d["insider"].get("alert_severity", {}).get("high", 0)
    if cleared:
        reasons.append("audit log cleared")
    if bf_succ:
        reasons.append(f"failed-logon burst followed by success on {', '.join(b['user'] for b in bf_succ)}")
    if reasons:
        return {"level": "CRITICAL", "reasons": reasons}
    if live_hi or ins_hi:
        why = ([f"{live_hi} live high-severity network alert(s)"] if live_hi else []) + ([f"{ins_hi} high-severity insider UEBA alert(s)"] if ins_hi else [])
        return {"level": "HIGH", "reasons": why}
    elev = []
    if live.get("attack"):
        elev.append(f"{live['attack']} live ATTACK flows")
    if d["insider"].get("alerts"):
        elev.append(f"{d['insider']['alerts']} insider alerts")
    if any(b["burst"] for b in d["brute_force"]):
        elev.append("failed-logon burst(s) without later success")
    if [x for x in d["notables"] if x["id"] not in ("1102", "104")]:
        elev.append("notable account/policy changes")
    if elev:
        return {"level": "ELEVATED", "reasons": elev}
    return {"level": "LOW", "reasons": ["no live high-severity detections in this period"]}


def comparison(cur: Dict[str, Any], prev: Dict[str, Any]) -> List[Dict[str, Any]]:
    def g(dd: Dict[str, Any], *path: str) -> Optional[float]:
        x: Any = dd
        for p in path:
            if not isinstance(x, dict):
                return None
            x = x.get(p)
        return x if isinstance(x, (int, float)) else None

    def top_type(dd: Dict[str, Any]) -> str:
        t: Dict[str, int] = {}
        for k in ("live", "test"):
            for name, v in (dd.get("network", {}).get(k, {}).get("types", {}) or {}).items():
                t[name] = t.get(name, 0) + v
        return max(t.items(), key=lambda x: x[1])[0] if t else "-"

    metrics = [
        ("Windows events analysed", ("windows", "total")),
        ("Failed logons (4625)", ("windows", "failed_logons")),
        ("Network flows scored", ("network", "total")),
        ("Live ATTACK detections", ("network", "live", "attack")),
        ("Replay/test ATTACK detections", ("network", "test", "attack")),
        ("High-severity network alerts (live)", ("network", "live", "severity", "high")),
        ("Insider UEBA sessions", ("insider", "sessions")),
        ("Insider alerts", ("insider", "alerts")),
        ("High insider alerts", ("insider", "alert_severity", "high")),
    ]
    rows = []
    for label, path in metrics:
        c, p = g(cur, *path), g(prev, *path)
        if c is None and p is None:
            continue
        c0, p0 = c or 0, p or 0
        delta = c0 - p0
        pct = (delta / p0 * 100.0) if p0 else None
        trend = "no change" if delta == 0 else ("increased" if delta > 0 else "decreased")
        rows.append({"metric": label, "current": c, "previous": p, "delta": delta, "pct": pct, "trend": trend})
    rows.append({"metric": "Most frequent attack category", "current": top_type(cur), "previous": top_type(prev),
                 "delta": None, "pct": None, "trend": "-"})
    return rows


# ------------------------------------------------------------------------------------------ entry point
def collect_report_data(range_key: str = "24h", start: Optional[str] = None, end: Optional[str] = None) -> Dict[str, Any]:
    rng = resolve_range(range_key, start, end)
    generated = datetime.now(timezone.utc).replace(microsecond=0)
    es = ES()
    s, e = rng["start"], rng["end"]
    windows = collect_windows(es, s, e)
    notables = collect_notables(es, s, e, windows.get("security_ids", {}), windows.get("system_ids", {})) if windows.get("available") else []
    brute = correlate_brute_force(es, s, e, windows.get("failed_by_user", [])) if windows.get("available") else []
    network = collect_network(es, s, e)
    insider = collect_insider(es, s, e)
    auth = collect_auth(es, s, e)
    prev = {"windows": collect_windows(es, rng["prev_start"], rng["prev_end"], light=True),
            "network": collect_network(es, rng["prev_start"], rng["prev_end"], light=True),
            "insider": collect_insider(es, rng["prev_start"], rng["prev_end"], light=True)}
    src = load_static_sources()
    d: Dict[str, Any] = {
        "range": rng, "generated": generated, "org": ORG_NAME, "tz_name": LOCAL_TZ_NAME,
        "windows": windows, "notables": notables, "brute_force": brute, "network": network,
        "insider": insider, "auth": auth, "previous": prev, "sources": src,
        "cases": cases_in_period(src.get("cases"), s, e), "ml": ml_metrics(src),
    }
    d["risks"] = build_risk_register(d)
    d["recommendations"] = build_recommendations(d, d["risks"], generated)
    d["threat_level"] = threat_level(d)
    d["comparison"] = comparison({"windows": windows, "network": network, "insider": insider}, prev)
    d["es_errors"] = es.errors
    d["es_queries"] = es.queries
    digest = hashlib.sha256(f"{iso(s)}|{iso(e)}|{iso(generated)}".encode()).hexdigest()[:6].upper()
    d["report_id"] = f"SAI-AR-{generated.strftime('%Y%m%d-%H%M%S')}-{rng['key'].upper()}-{digest}"
    return d


def _jsonable(o: Any) -> Any:
    if isinstance(o, datetime):
        return iso(o)
    if isinstance(o, dict):
        return {str(k): _jsonable(v) for k, v in o.items() if k != "sources"}
    if isinstance(o, (list, tuple)):
        return [_jsonable(x) for x in o]
    return o


def report_data_json(d: Dict[str, Any]) -> str:
    """Machine-readable copy of the derived report data (static source files are referenced, not copied)."""
    out = _jsonable(d)
    out["source_files"] = d["sources"].get("_files")
    return json.dumps(out, indent=2, default=str)


_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


def safe_name(s: str) -> str:
    return _SAFE.sub("_", s)
