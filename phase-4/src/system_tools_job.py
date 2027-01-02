"""Reads and writes for system_tools.py (rules 3.1). new_program_job.py calls run(); by hand: system_tools_job.py --hours N (prints, writes nothing)."""
from __future__ import annotations

import argparse
import json
import socket
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_elk_pipeline as pipe  # noqa: E402
import system_tools as T  # noqa: E402

ES, SYSMON, ROLE = "https://127.0.0.1:9200", "sentinel-sysmon-*", "analyst"
TEST_LOG = Path(__file__).resolve().parents[1] / "logs" / "system_tools_test.jsonl"
LATE, MAX_BACK = timedelta(minutes=15), timedelta(hours=48)
E_ = "winlog.event_data."
FIELDS = ["@timestamp", "host.name", "winlog.event_id", "winlog.channel", "winlog.record_id", *(E_ + k for k in (
    "NewProcessName", "ParentProcessName", "CommandLine", "SubjectUserName", "TargetUserName", "Image", "OriginalFileName", "User", "Initiated",
    "DestinationIp", "DestinationPort"))]


def _ends(field: str, names) -> Dict[str, Any]:
    return {"bool": {"minimum_should_match": 1, "should": [
        {"wildcard": {E_ + field + ".keyword": {"value": "*\\\\" + n, "case_insensitive": True}}} for n in sorted(names)]}}


def _any(*queries: Dict[str, Any]) -> Dict[str, Any]:
    return {"bool": {"minimum_should_match": 1, "should": list(queries)}}


def _user(host: str, ev: Dict[str, Any]) -> str:
    name = str(T.data(ev).get("User") or "")  # Sysmon: DOMAIN\name
    if name:
        domain, _, short = name.rpartition("\\")
        return f"{host}\\{'SYSTEM' if domain.upper() == 'NT AUTHORITY' else short}"
    return f"{host}\\{pipe.event_actor(ev, 'local-operator')}"


def read(start: datetime, end: datetime, host: str, auth, ca) -> Tuple[List[T.Hit], bool]:
    """Hits in [start, end) and whether Sysmon could be read."""
    def get(*filters: Dict[str, Any], **kw: Any) -> List[Dict[str, Any]]:
        hits, _ = pipe.fetch_all_events(ES, [{"term": {"host.name.keyword": host}}, *filters], start.isoformat(), end.isoformat(), auth, ca, fields=FIELDS, **kw)
        return [h["_source"] for h in hits]

    from_app = {"bool": {"filter": [_ends("ParentProcessName", T.OFFICE | T.OTHER_APPS), _ends("NewProcessName", T.CHILDREN)]}}
    events = get({"term": {"winlog.event_id": "4688"}}, _any(_ends("NewProcessName", T.STRONG.keys() | T.WEAK.keys()), from_app))
    sysmon = True
    try:
        events += get({"term": {"winlog.event_id": "1"}}, _any(*(
            {"term": {E_ + "OriginalFileName.keyword": {"value": n, "case_insensitive": True}}} for n in sorted(T.ORIGINAL))), index=SYSMON)
        events += get({"term": {"winlog.event_id": "3"}}, _ends("Image", T.QUIET | T.POWERSHELL), index=SYSMON)
    except pipe.requests.HTTPError as exc:
        if exc.response is None or exc.response.status_code not in (403, 404):
            raise
        sysmon = False
    hits: List[T.Hit] = []
    seen = set()
    for ev in events:
        wl = ev.get("winlog") or {}
        key = (wl.get("channel"), str(wl.get("record_id")))
        if wl.get("record_id") is not None and key in seen:  # some events are stored twice
            continue
        seen.add(key)
        user = _user(host, ev)
        hits += [h for h in ([T.connect_hit(ev, user)] if str(wl.get("event_id")) == "3" else T.start_hits(ev, user)) if h]
    return hits, sysmon


def run(now: datetime, host: str, since: str, auth, ca) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[T.Hit], Dict[str, Any]]:
    """Whole UTC hours from the last finished run on, so that an hour's document is always built from the full hour."""
    start = max((datetime.fromisoformat(since) if since else now) - LATE, now - MAX_BACK).replace(minute=0, second=0, microsecond=0)
    hits, sysmon = read(start, now, host, auth, ca)
    live, test = T.split(hits)
    return T.alerts(ROLE, live), test, {"system_tools": dict(Counter(h.kind for h in live)), "test_stage": dict(Counter(h.kind for h in test)),
                                        "system_tools_sysmon": sysmon}


def log_test(hits: List[T.Hit], path: Path = TEST_LOG) -> int:
    """Test-stage hits go to a local file, each one once."""
    old = set(path.read_text(encoding="utf-8").splitlines()) if path.exists() else set()
    rows = [json.dumps({"time": h.when.isoformat(), "user": h.user, "kind": h.kind, "reason": h.reason}) for h in hits]
    new = [r for r in dict.fromkeys(rows) if r not in old]
    if new:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write("".join(r + "\n" for r in new))
    return len(new)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--host", default=socket.gethostname())
    a = ap.parse_args()
    now = datetime.now(timezone.utc)
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    hits, sysmon = read(now - timedelta(hours=a.hours), now, a.host, auth, ca)
    docs = T.alerts(ROLE, T.split(hits)[0])
    print(json.dumps({"hours": a.hours, "sysmon": sysmon, "hits": dict(Counter(h.kind for h in hits)), "alerts": len(docs),
                      "severity": dict(Counter(d["sentinel"]["severity"] for _, d in docs)), "days_with_alerts": len({d["@timestamp"][:10] for _, d in docs})}))
    for (day, reason), n in sorted(Counter((h.when.date().isoformat(), h.reason) for h in hits).items()):
        print(day, n, reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
