"""Read-only view of the citizen database DEMO (db-monitor/), for one dashboard panel.

The database holds 5,000 made-up people and its attacks are test activity. Its alerts live in their own index
(sentinel-db-alerts) and are shown for information only: they never enter the unified alert feed, the cases, the
notifications or the security posture score. Never raises: when nothing can be read the panel says so.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

MAX_ALERTS = 25
NOTE = ("Demo database with 5,000 made-up people, not NADRA and not real data. Shown for information only: "
        "not part of the alert feed, the cases or the posture score.")
RULES = {
    "bulk_read": "Many citizen records read", "table_export": "Citizen table exported", "odd_hours": "Opened outside working hours",
    "failed_logins": "Repeated failed logins", "denied_access": "Refused access attempts",
    "permission_change": "Access rights changed", "log_settings": "Tried to change the database log",
}


def _dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _text(v: Any, limit: int = 200) -> str:
    return str(v if v is not None else "")[:limit]


def base() -> Dict[str, Any]:
    return {"available": False, "demo": True, "in_posture_score": False, "note": NOTE, "rules_total": len(RULES), "rules_fired": [], "alerts": [],
            "alert_count": 0, "events": 0, "last_event": None}


def summarise(alerts: Any, access: Any) -> Dict[str, Any]:
    """Two Elasticsearch answers -> what the panel shows. Only known fields are passed on."""
    a_hits, e_hits = _dict(_dict(alerts).get("hits")), _dict(_dict(access).get("hits"))
    rows: List[Dict[str, Any]] = []
    for h in a_hits.get("hits") or []:
        src = _dict(_dict(h).get("_source"))
        s, db = _dict(src.get("sentinel")), _dict(src.get("database"))
        if s.get("demo_database") is not True:  # only the demo belongs here
            continue
        rule = _text(s.get("threat_type"), 40)
        reasons = s.get("reasons") if isinstance(s.get("reasons"), list) else []
        rows.append({"time": _text(src.get("@timestamp"), 40), "rule": rule, "title": RULES.get(rule, rule), "severity": _text(s.get("severity"), 12),
                     "user": _text(_dict(src.get("user")).get("name"), 60), "reason": _text(reasons[0] if reasons else ""),
                     "statement": _text(db.get("statement"), 160), "advice": _text(s.get("recommended_action"))})
    fired = [_text(b.get("key"), 40) for b in _dict(_dict(_dict(alerts).get("aggregations")).get("rules")).get("buckets") or []]
    newest = next(iter(e_hits.get("hits") or []), None)
    return {**base(), "available": True, "alerts": rows, "alert_count": int(_dict(a_hits.get("total")).get("value") or 0),
            "rules_fired": sorted(r for r in fired if r in RULES), "events": int(_dict(e_hits.get("total")).get("value") or 0),
            "last_event": _text(_dict(_dict(newest).get("_source")).get("@timestamp"), 40) or None}


def status(search: Callable[[str, Dict[str, Any]], Optional[Dict[str, Any]]]) -> Dict[str, Any]:
    """search(path, body) runs one read-only Elasticsearch search."""
    opts = "ignore_unavailable=true&allow_no_indices=true"
    try:
        alerts = search(f"sentinel-db-alerts/_search?{opts}", {
            "size": MAX_ALERTS, "track_total_hits": True, "query": {"term": {"sentinel.demo_database": True}},
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "aggs": {"rules": {"terms": {"field": "sentinel.threat_type.keyword", "size": 20}}}})
        access = search(f"sentinel-db-access-*/_search?{opts}", {
            "size": 1, "track_total_hits": True, "_source": ["@timestamp"], "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]})
        if alerts is None or access is None:
            raise RuntimeError("no answer")
        return summarise(alerts, access)
    except Exception as exc:
        return {**base(), "error": type(exc).__name__}
