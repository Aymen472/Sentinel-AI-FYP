"""Real-time alert watcher for the Phase 6 SOC dashboard (read-only).

One background thread polls Elasticsearch every POLL_SECONDS (default 1 s) with the dashboard's read-only account for NEW
high/critical alerts in sentinel-ml-alerts (network) and sentinel-insider-alerts (insider UEBA). Each new alert
becomes a compact event that is fanned out to subscribers: the SSE endpoint (/api/stream, one queue per browser)
and the e-mail notifier.

New = @timestamp inside an overlap window after the last poll AND an _id not seen before (bounded memory), so
documents made visible by the ES refresh a little after their @timestamp are not missed and none is sent twice.
Network alerts whose SHAP explanation is still being computed (Phase 3 async mode) are re-checked for up to
WHY_FOLLOW_SECONDS; when the explanation lands a second "why" event is sent for the same alert id.
Nothing here writes to Elasticsearch.
"""
from __future__ import annotations

import os
import queue
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

POLL_SECONDS = float(os.environ.get("ALERT_STREAM_POLL_SECONDS", "1"))
OVERLAP_SECONDS = float(os.environ.get("ALERT_STREAM_OVERLAP_SECONDS", "30"))
WHY_FOLLOW_SECONDS = float(os.environ.get("ALERT_STREAM_WHY_FOLLOW_SECONDS", "120"))
STREAM_SEVERITIES = [s.strip().lower() for s in
                     os.environ.get("ALERT_STREAM_SEVERITIES", "high,critical").split(",") if s.strip()]
SOURCES = {
    "sentinel-ml-alerts": "NETWORK AI",
    "sentinel-insider-alerts": "INSIDER UEBA",
}
SEEN_MAX = 5000


def _parse_ts(ts: Any) -> Optional[datetime]:
    if not ts:
        return None
    try:
        s = str(ts).replace("Z", "+00:00")
        d = datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def why_from_source(sen: Dict[str, Any], k: int = 3) -> List[Dict[str, Any]]:
    expl = sen.get("explanation") or {}
    return [{"feature": t.get("feature"), "contribution": t.get("contribution")}
            for t in (expl.get("top_features") or [])[:k]]


def event_from_hit(hit: Dict[str, Any], detected_at: Optional[datetime] = None) -> Dict[str, Any]:
    """Compact, secret-free event for one ES alert document (pure function)."""
    src = hit.get("_source", {}) or {}
    sen = src.get("sentinel", {}) or {}
    index = str(hit.get("_index", ""))
    base = next((k for k in SOURCES if index.startswith(k) or k in index), index)
    source = SOURCES.get(base, index)
    detected_at = detected_at or datetime.now(timezone.utc)
    ts = src.get("@timestamp")
    t = _parse_ts(ts)
    if source == "INSIDER UEBA":
        user = (src.get("user") or {}).get("name")
        title = f"Insider risk: {user}"
        threat = "insider_risk"
        entity = str(user or "unknown")
    else:
        threat = sen.get("threat_type") or sen.get("family_hypothesis") or "attack"
        entity = str(sen.get("source_ip") or "unknown")
        title = f"{threat} from {entity} -> {sen.get('destination_ip', '?')}:{sen.get('destination_port', '?')}"
    return {
        "type": "alert",
        "id": str(hit.get("_id", "")),
        "index": index,
        "source": source,
        "severity": str(sen.get("severity") or "").lower(),
        "threat_type": threat,
        "entity": entity,
        "title": title,
        "risk_score": sen.get("risk_score"),
        "timestamp": ts,
        "detected_utc": detected_at.isoformat(),
        "lag_ms": round((detected_at - t).total_seconds() * 1000.0, 1) if t else None,
        "test_run": bool(sen.get("test_run", False)),
        "why": why_from_source(sen),
        "why_status": sen.get("explanation_status") or ("done" if sen.get("explanation") else None),
        "reasons": (sen.get("reasons") or [])[:3] if source == "INSIDER UEBA" else [],
        "attack": _attack_tag(src.get("threat") or {}),
        "src_ip": sen.get("source_ip") if source != "INSIDER UEBA" else None,
        "dst_ip": sen.get("destination_ip") if source != "INSIDER UEBA" else None,
        "dst_port": sen.get("destination_port") if source != "INSIDER UEBA" else None,
        "user": entity if source == "INSIDER UEBA" else None,
        "tactic": _first(((src.get("threat") or {}).get("tactic") or {}).get("name")) or "",
        "headline": _headline(source, str(sen.get("severity") or ""), threat, entity, sen),
    }


def _first(v: Any) -> Any:
    return v[0] if isinstance(v, list) and v else (None if isinstance(v, list) else v)


def _attack_tag(threat: Dict[str, Any]) -> str:
    """'T1046 Network Service Discovery (Discovery)' from ECS threat.* fields, or ''."""
    tech = threat.get("technique") or {}
    tid, tname = _first(tech.get("id")), _first(tech.get("name"))
    tactic = _first((threat.get("tactic") or {}).get("name"))
    if not tid:
        return ""
    return f"{tid} {tname or ''}".strip() + (f" ({tactic})" if tactic else "")


def _headline(source: str, severity: str, threat: str, entity: str, sen: Dict[str, Any]) -> str:
    """One plain-English line an analyst can read at a glance."""
    sev = severity.upper() or "ALERT"
    if source == "INSIDER UEBA":
        return f"{sev} - Unusual user behaviour (insider risk): {entity}"
    dst = f"{sen.get('destination_ip', '?')}:{sen.get('destination_port', '?')}"
    return f"{sev} - Network attack detected: {threat} from {entity} -> {dst}"


def build_query(since: datetime, severities: List[str], size: int = 200) -> Dict[str, Any]:
    """New alerts since `since`: by event time (@timestamp) OR by when Sentinel indexed them (event.ingested).

    Insider UEBA documents carry the time of the user's last event as @timestamp, which can be minutes old when a
    scheduled job indexes them; event.ingested catches those. Duplicates are removed by index/_id in _claim().
    """
    return {
        "size": size,
        "query": {"bool": {
            "filter": [
                {"term": {"sentinel.alert": True}},
                {"terms": {"sentinel.severity.keyword": severities}},
            ],
            "should": [
                {"range": {"@timestamp": {"gte": since.isoformat()}}},
                {"range": {"event.ingested": {"gte": since.isoformat()}}},
            ],
            "minimum_should_match": 1,
        }},
        "sort": [{"@timestamp": {"order": "asc"}}],
    }


INGEST_HEADER = "X-Sentinel-Ingest-Secret"


def check_ingest(client_ip: str, forwarded_for: Optional[str], presented: Optional[str],
                 expected: Optional[str]) -> Tuple[int, str]:
    """Authorise a push from the Phase 3 receiver. Returns (http_code, reason); 200 = allowed.

    - disabled (503) when no shared secret is configured;
    - only direct local callers: loopback, or the Docker host gateway (x.x.x.1 on a private network,
      which is how 127.0.0.1:8080 on the host reaches the container); anything that came through a
      proxy (X-Forwarded-For present, e.g. Caddy) is refused;
    - the shared secret is compared in constant time and never logged.
    """
    import hmac
    import ipaddress

    if not expected:
        return 503, "push ingest disabled (no shared secret configured)"
    if forwarded_for:
        return 403, "proxied requests are not accepted"
    try:
        ip = ipaddress.ip_address(str(client_ip or ""))
    except ValueError:
        return 403, "unknown client address"
    local = ip.is_loopback or (ip.is_private and ip.version == 4 and str(ip).endswith(".1"))
    if not local:
        return 403, "only local callers may push"
    if not presented or not hmac.compare_digest(str(presented).encode(), str(expected).encode()):
        return 401, "missing or invalid ingest secret"
    return 200, "ok"


class AlertWatcher:
    def __init__(self, es_url: str, auth: Tuple[str, str], ca_path: Optional[str],
                 indices: Optional[List[str]] = None, poll_seconds: float = POLL_SECONDS,
                 http: Callable[..., Any] = requests.post) -> None:
        self.es_url = es_url.rstrip("/")
        self.auth = auth
        self.ca_path = ca_path
        self.indices = indices or list(SOURCES)
        self.poll_seconds = poll_seconds
        self._http = http
        self._lock = threading.Lock()
        self._subs: List["queue.Queue[Dict[str, Any]]"] = []
        self._seen: "OrderedDict[str, None]" = OrderedDict()
        self._pending_why: Dict[str, Tuple[str, float]] = {}
        self._since = datetime.now(timezone.utc)  # only alerts that arrive after start-up are pushed
        self.started_utc = self._since.isoformat()
        self.polls = 0
        self.poll_errors = 0
        self.events_sent = 0
        self.events_dropped = 0
        self.last_poll_utc: Optional[str] = None
        self.last_ok_utc: Optional[str] = None
        self.last_error: Optional[str] = None
        self.recent: List[Dict[str, Any]] = []  # last 20 events, for clients that connect later
        self.ingested = 0            # alerts pushed by the Phase 3 receiver
        self.ingest_duplicates = 0   # pushes for alerts already sent (dedupe by index/_id)
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------ subscribers
    def subscribe(self, maxsize: int = 200) -> "queue.Queue[Dict[str, Any]]":
        q: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=maxsize)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: "queue.Queue[Dict[str, Any]]") -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    @property
    def subscribers(self) -> int:
        with self._lock:
            return len(self._subs)

    def publish(self, ev: Dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subs)
            if ev.get("type") == "alert":
                self.recent = (self.recent + [ev])[-20:]
        for q in subs:
            try:
                q.put_nowait(ev)
                with self._lock:
                    self.events_sent += 1
            except queue.Full:
                with self._lock:
                    self.events_dropped += 1

    # ------------------------------------------------------------------ dedupe (shared by push + poll)
    def _claim(self, hit: Dict[str, Any]) -> bool:
        """True the first time an index/_id is seen; thread-safe (push handler vs poll thread)."""
        hid = f"{hit.get('_index')}/{hit.get('_id')}"
        with self._lock:
            if hid in self._seen:
                return False
            self._seen[hid] = None
            while len(self._seen) > SEEN_MAX:
                self._seen.popitem(last=False)
            return True

    # ------------------------------------------------------------------ push path
    def ingest_hit(self, hit: Dict[str, Any]) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Alert pushed by the Phase 3 receiver right after its ES index succeeded.

        `hit` has the ES shape {_index, _id, _source}. Returns (result, event): result is
        'published', 'duplicate' (the poller or an earlier push already sent it) or 'ignored'
        (not an alert / not High-Critical / not a known alert index). The ES poller stays the fallback.
        """
        index = str(hit.get("_index") or "")
        src = hit.get("_source") if isinstance(hit.get("_source"), dict) else {}
        sen = src.get("sentinel") if isinstance(src.get("sentinel"), dict) else {}
        if not hit.get("_id") or not any(index.startswith(k) for k in self.indices):
            return "ignored", None
        if not sen.get("alert") or str(sen.get("severity") or "").lower() not in STREAM_SEVERITIES:
            return "ignored", None
        if not self._claim(hit):
            with self._lock:
                self.ingest_duplicates += 1
            return "duplicate", None
        ev = event_from_hit(hit, detected_at=datetime.now(timezone.utc))
        ev["via"] = "push"
        with self._lock:
            self.ingested += 1
            if ev["source"] == "NETWORK AI" and not ev["why"]:
                self._pending_why[ev["id"]] = (index, time.monotonic())
        self.publish(ev)
        return "published", ev

    # ------------------------------------------------------------------ polling
    def _search(self, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
        r = self._http(f"{self.es_url}/{index}/_search", json=body, auth=self.auth,
                       verify=self.ca_path, timeout=10)
        r.raise_for_status()
        return r.json()

    def poll_once(self, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        now = now or datetime.now(timezone.utc)
        since = self._since - timedelta(seconds=OVERLAP_SECONDS)
        new_events: List[Dict[str, Any]] = []
        errors = []
        for index in self.indices:
            try:
                data = self._search(index, build_query(since, STREAM_SEVERITIES))
            except Exception as exc:
                errors.append(f"{index}: {type(exc).__name__}: {exc}"[:200])
                continue
            for hit in data.get("hits", {}).get("hits", []):
                if not self._claim(hit):
                    continue  # already pushed by the receiver (or seen in an earlier poll)
                ev = event_from_hit(hit, detected_at=datetime.now(timezone.utc))
                ev["via"] = "poll"
                new_events.append(ev)
                if ev["source"] == "NETWORK AI" and not ev["why"]:
                    with self._lock:
                        self._pending_why[ev["id"]] = (str(hit.get("_index")), time.monotonic())
        new_events.extend(self._follow_why())
        with self._lock:
            self.polls += 1
            self.last_poll_utc = now.isoformat()
            if errors:
                self.poll_errors += 1
                self.last_error = "; ".join(errors)
            else:
                self.last_ok_utc = now.isoformat()
                self.last_error = None
        if not errors:
            self._since = now
        for ev in new_events:
            self.publish(ev)
        return new_events

    def _follow_why(self) -> List[Dict[str, Any]]:
        if not self._pending_why:
            return []
        out = []
        cutoff = time.monotonic() - WHY_FOLLOW_SECONDS
        with self._lock:  # the push handler adds entries from another thread
            for aid, (_idx, t0) in list(self._pending_why.items()):
                if t0 < cutoff:
                    self._pending_why.pop(aid, None)
            pending = list(self._pending_why.items())
        by_index: Dict[str, List[str]] = {}
        for aid, (idx, _t0) in pending:
            by_index.setdefault(idx, []).append(aid)
        for idx, ids in by_index.items():
            try:
                data = self._search(idx, {"size": len(ids), "query": {"ids": {"values": ids}},
                                          "_source": ["sentinel.explanation", "sentinel.explanation_status"]})
            except Exception:
                continue
            for hit in data.get("hits", {}).get("hits", []):
                sen = (hit.get("_source") or {}).get("sentinel", {}) or {}
                status = sen.get("explanation_status")
                why = why_from_source(sen)
                if why or status == "error":
                    with self._lock:
                        self._pending_why.pop(str(hit.get("_id")), None)
                    out.append({"type": "why", "id": str(hit.get("_id")), "why": why,
                                "why_status": status or "done",
                                "detected_utc": datetime.now(timezone.utc).isoformat()})
        return out

    def _run(self) -> None:
        while True:
            t0 = time.monotonic()
            try:
                self.poll_once()
            except Exception as exc:  # never let the watcher die
                with self._lock:
                    self.poll_errors += 1
                    self.last_error = f"{type(exc).__name__}: {exc}"[:200]
            time.sleep(max(0.2, self.poll_seconds - (time.monotonic() - t0)))

    def start(self) -> "AlertWatcher":
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="alert-watcher", daemon=True)
            self._thread.start()
        return self

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": bool(self._thread and self._thread.is_alive()),
                "poll_seconds": self.poll_seconds,
                "severities": STREAM_SEVERITIES,
                "indices": self.indices,
                "started_utc": self.started_utc,
                "polls": self.polls,
                "poll_errors": self.poll_errors,
                "last_poll_utc": self.last_poll_utc,
                "last_ok_utc": self.last_ok_utc,
                "last_error": self.last_error,
                "subscribers": len(self._subs),
                "events_sent": self.events_sent,
                "events_dropped": self.events_dropped,
                "pending_why": len(self._pending_why),
                "ingested_push": self.ingested,
                "ingest_duplicates": self.ingest_duplicates,
            }

    def healthy(self, max_age_s: float = 30.0) -> bool:
        with self._lock:
            t = _parse_ts(self.last_ok_utc)
        return bool(t and (datetime.now(timezone.utc) - t).total_seconds() <= max_age_s)


__all__ = ["AlertWatcher", "event_from_hit", "build_query", "why_from_source", "SOURCES"]
