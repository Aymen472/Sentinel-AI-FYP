"""Replay OTRF Security-Datasets (Mordor) Windows host logs through the *unchanged* Phase 4 live-signal path.

How it stays honest and safe
- It calls `run_elk_pipeline.main()` itself in `--mode live-windows --dry-run`, so the session aggregation
  (fetch_windows_events_as_sessions), the frozen model scoring and the Windows-signal boosts are the production code,
  not a copy. The only thing replaced is the HTTP search call: instead of querying sentinel-windows-*, it returns
  the OTRF events shaped like Winlogbeat hits (same 2,000-newest cap the live query uses).
- Dry-run returns before the bulk-index step, and `requests.post` is replaced for the whole run, so no request can
  reach Elasticsearch. Credentials are never read (resolve_es_auth_and_ca is stubbed).
- The frozen model is loaded read-only; its SHA-256 is checked before and after.
- OTRF files are untrusted data: they are only parsed as JSON lines, never executed.

Usage: python replay_otrf.py [--data-dir data] [--out results.json]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import zipfile
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

HERE = Path(__file__).resolve().parent
PHASE4 = HERE.parents[1]
sys.path.insert(0, str(PHASE4 / "src"))

import run_elk_pipeline as rep  # noqa: E402

BUNDLE = PHASE4 / "models" / "insider_model_bundle.pkl"
BUNDLE_SHA = "82c453fb428a7b9cc7fd04968d1b1710657d0b700b61113050f1b26eb2bd3a91"
MAX_LINE = 2_000_000  # bytes; skip absurd lines
LIVE_CAP = 2000       # the live query asks ES for the newest 2,000 events


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_events(zpath: Path) -> List[Dict[str, Any]]:
    """Parse JSON-lines members of an OTRF zip (size-capped, no extraction to disk)."""
    events: List[Dict[str, Any]] = []
    with zipfile.ZipFile(zpath) as zf:
        total = sum(i.file_size for i in zf.infolist())
        if total > 500_000_000:
            raise ValueError(f"{zpath.name}: uncompressed size {total} too large")
        for info in zf.infolist():
            if info.is_dir() or not info.filename.lower().endswith((".json", ".jsonl", ".log")):
                continue
            with zf.open(info) as fh:
                for raw in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                    if not raw.strip() or len(raw) > MAX_LINE:
                        continue
                    try:
                        ev = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(ev, dict):
                        events.append(ev)
    return events


def to_winlogbeat_hit(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Map a flat Mordor event to the Winlogbeat document shape the live path reads.
    Winlogbeat puts the XML EventData fields under winlog.event_data and (for Security events) sets
    user.name from the subject account; we do the same."""
    skip = {"@timestamp", "EventID", "Channel", "Hostname", "Message", "@version", "host", "tags", "port"}
    event_data = {k: v for k, v in ev.items() if k not in skip and not isinstance(v, (dict, list))}
    subject = ev.get("SubjectUserName") or ev.get("User") or ""
    if isinstance(subject, str) and "\\" in subject:
        subject = subject.split("\\")[-1]
    src = {
        "@timestamp": str(ev.get("@timestamp") or ev.get("TimeCreated") or ""),
        "host": {"name": str(ev.get("Hostname") or ev.get("Computer") or "otrf-host")},
        "message": str(ev.get("Message") or ""),
        "winlog": {"event_id": str(ev.get("EventID") or ""), "channel": str(ev.get("Channel") or ""),
                   "event_data": event_data},
        "user": {"name": subject} if subject else {},
    }
    return {"_source": src}


class _FakeResp:
    def __init__(self, hits: List[Dict[str, Any]]):
        self._hits = hits

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Dict[str, Any]:
        return {"hits": {"hits": self._hits}}


def replay(events: List[Dict[str, Any]], out_jsonl: Path) -> Dict[str, Any]:
    hits = [to_winlogbeat_hit(e) for e in events]
    hits.sort(key=lambda h: h["_source"]["@timestamp"], reverse=True)
    hits = hits[:LIVE_CAP]
    calls: List[str] = []

    def fake_post(url, *a, **kw):
        calls.append(url)
        if not url.endswith("/sentinel-windows-*/_search"):
            raise RuntimeError(f"blocked non-search request in replay: {url}")
        return _FakeResp(hits)

    argv = ["run_elk_pipeline.py", "--mode", "live-windows", "--dry-run", "--dry-run-out", str(out_jsonl),
            "--host", "otrf-replay"]
    buf = io.StringIO()
    with mock.patch.object(rep.requests, "post", side_effect=fake_post), \
            mock.patch.object(rep, "resolve_es_auth_and_ca", return_value=(("x", "x"), Path("unused"))), \
            mock.patch.object(rep, "bulk_index_docs", side_effect=AssertionError("ES write attempted")), \
            mock.patch.object(sys, "argv", argv), redirect_stdout(buf):
        rep.main()
    summary = json.loads(buf.getvalue()[buf.getvalue().index("{"):]) if "{" in buf.getvalue() else {}
    docs = [json.loads(l) for l in out_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()] if out_jsonl.exists() else []
    return {"summary": summary, "docs": docs, "es_requests": calls, "events_fed": len(hits)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=HERE / "data")
    ap.add_argument("--out", type=Path, default=HERE / "results.json")
    args = ap.parse_args()

    before = sha256(BUNDLE)
    results: Dict[str, Any] = {"frozen_bundle_sha256_before": before, "frozen_bundle_ok_before": before == BUNDLE_SHA,
                               "datasets": []}
    for z in sorted(args.data_dir.rglob("*.zip")):
        rec: Dict[str, Any] = {"dataset": str(z.relative_to(args.data_dir)).replace("\\", "/"),
                               "zip_sha256": sha256(z)}
        try:
            events = read_events(z)
        except Exception as exc:
            rec["error"] = f"{type(exc).__name__}: {exc}"[:300]
            results["datasets"].append(rec)
            continue
        ids = Counter(str(e.get("EventID")) for e in events)
        rec["events_total"] = len(events)
        rec["event_ids_of_interest"] = {k: ids.get(k, 0) for k in
                                        ("4624", "4625", "4672", "4688", "4103", "4104", "4720", "4698", "7045", "1", "10")}
        rec["channels"] = dict(Counter(str(e.get("Channel")) for e in events).most_common(6))
        out = HERE / "out" / (z.stem + ".jsonl")
        out.parent.mkdir(parents=True, exist_ok=True)
        r = replay(events, out)
        rec["events_fed_to_live_path"] = r["events_fed"]
        rec["es_requests"] = r["es_requests"]
        rec["sessions_scored"] = len(r["docs"])
        rec["alerts"] = sum(1 for d in r["docs"] if (d.get("sentinel") or {}).get("alert") or (d.get("event") or {}).get("kind") == "alert" and False)
        sess = []
        for d in r["docs"]:
            s = d.get("sentinel") or {}
            sess.append({"user": (d.get("user") or {}).get("name") or s.get("user_id"),
                         "host": (d.get("host") or {}).get("name"),
                         "risk_score": s.get("risk_score"), "severity": s.get("severity"),
                         "alert": s.get("alert"), "windows_signals": s.get("windows_signals"),
                         "reasons": s.get("reasons"), "attack": ((d.get("threat") or {}).get("technique") or [])})
        rec["alerts"] = sum(1 for s in sess if s["alert"])
        rec["sessions"] = sess
        results["datasets"].append(rec)

    after = sha256(BUNDLE)
    results["frozen_bundle_sha256_after"] = after
    results["frozen_bundle_ok_after"] = after == BUNDLE_SHA
    args.out.write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")
    for d in results["datasets"]:
        print(d["dataset"], d.get("events_total"), "->", d.get("sessions_scored"), "sessions,", d.get("alerts"), "alerts",
              d.get("error", ""))
    print("frozen bundle unchanged:", results["frozen_bundle_ok_before"] and results["frozen_bundle_ok_after"])


if __name__ == "__main__":
    main()
