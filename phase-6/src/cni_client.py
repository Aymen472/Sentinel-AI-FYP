"""Read-only client for the industrial (Modbus/CNI) detector v3.6, which runs in its own compose project (sentinel-cni-lab).

The detector watches a sealed SIMULATED water plant. Its alerts are shown in the dashboard for information only: they
never enter the unified alert feed, the cases or the security posture score. If the detector is off, stopped or sends
something unexpected, the dashboard shows that and keeps working.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from typing import Any, Dict, List, Optional

URL = os.environ.get("SENTINEL_CNI_URL", "http://host.docker.internal:8095/status")
HOST_HEADER = "127.0.0.1:8095"   # the detector's screen answers only to this name
TIMEOUT_S = 2.0
CACHE_S = 3.0
STALE_S = 45.0                   # the detector judges a window every 10 s; older than this means that it hangs
MAX_BYTES = 2_000_000
MAX_ALERTS = 25

NOTE = ("Simulated water plant, not a real site and not this network. Shown for information only: "
        "not part of the alert feed, the cases or the posture score.")

_lock = threading.Lock()
_cache: Dict[str, Any] = {"at": 0.0, "value": None}


def _num(v: Any) -> Optional[float]:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _text(v: Any, limit: int = 160) -> str:
    return str(v if v is not None else "")[:limit]


def _alerts(raw: Any, names: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for a in raw if isinstance(raw, list) else []:
        if not isinstance(a, dict):
            continue
        address = _text(a.get("address"), 40)
        out.append({"level": "urgent" if a.get("level") == "urgent" else "review", "check": _text(a.get("check"), 60),
                    "meaning": _text(a.get("meaning")), "address": address, "device": _text(names.get(address), 40),
                    "first": _num(a.get("first")), "last": _num(a.get("last")), "raised": _num(a.get("raised")),
                    "approved": bool(a.get("approved"))})
    return out


def summarise(raw: Any, now: float) -> Dict[str, Any]:
    """Status file of the detector -> what the dashboard shows. Only known fields are passed on."""
    base = {"available": False, "simulated": True, "detector": "v3.6", "in_posture_score": False, "note": NOTE}
    if not isinstance(raw, dict) or raw.get("simulation") is not True or _num(raw.get("time")) is None:
        return {**base, "state": "invalid", "error": "unexpected answer from the detector"}
    names = raw["names"] if isinstance(raw.get("names"), dict) else {}
    alerts = _alerts(raw.get("alerts"), names)
    learning = bool(raw.get("learning"))
    judged = _num(raw.get("judged_until")) or 0.0
    age = now - float(raw["time"])
    stale = age > STALE_S or (not learning and judged > 0 and now - judged > STALE_S)
    return {**base, "available": not stale, "state": "stale" if stale else ("learning" if learning else "watching"),
            "age_s": round(age, 1), "learn_progress": _num(raw.get("progress")), "judged_until": judged or None,
            "packets_last_hour": int(_num(raw.get("packets")) or 0), "late_packets": int(_num(raw.get("late")) or 0),
            "running_scenario": _text(raw.get("running"), 40) or None,
            "urgent": sum(a["level"] == "urgent" for a in alerts), "review": sum(a["level"] == "review" for a in alerts),
            "alerts": alerts[-MAX_ALERTS:][::-1]}


def _fetch() -> Any:
    req = urllib.request.Request(URL, headers={"Host": HOST_HEADER})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=TIMEOUT_S) as r:
        body = r.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("answer too large")
    return json.loads(body)


def status() -> Dict[str, Any]:
    """Never raises. One request at a time, and at most one every CACHE_S seconds."""
    with _lock:
        if _cache["value"] is None or time.monotonic() - _cache["at"] > CACHE_S:
            try:
                _cache["value"] = summarise(_fetch(), time.time())
            except Exception as exc:
                _cache["value"] = {"available": False, "simulated": True, "detector": "v3.6", "in_posture_score": False,
                                   "note": NOTE, "state": "offline", "error": type(exc).__name__}
            _cache["at"] = time.monotonic()
        return _cache["value"]
