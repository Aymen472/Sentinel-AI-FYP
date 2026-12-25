"""Build the per-user baseline for live Windows scoring from this host's own stored hours, and measure the rules on them.

history.jsonl keeps one line per user and past hour (counts only, no command text). Hours already in it are not read
again, so later runs take seconds. An hour with a strong rule hit is never used as "normal" (an attacker must not be able
to teach the baseline). user_baseline.json is what run_elk_pipeline.py reads; the frozen model is only read.

  python build_live_baseline.py              update history + user_baseline.json
  python build_live_baseline.py --evaluate   also write the walk-forward before/after report (each hour is scored with a
                                             baseline made from EARLIER days only)
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_rules as lr  # noqa: E402
import run_elk_pipeline as pipe  # noqa: E402

DIR = lr.BASELINE_PATH.parent
HISTORY = DIR / "history.jsonl"
ES = "https://127.0.0.1:9200"
HISTORY_DAYS = 45


def active_hours(auth, ca, host: str) -> List[datetime]:
    now = datetime.now(timezone.utc)
    this_hour = now.replace(minute=0, second=0, microsecond=0)
    q = {"size": 0, "query": {"bool": {"filter": [
            {"term": {"host.name.keyword": host}},
            {"range": {"@timestamp": {"gte": (this_hour - timedelta(days=HISTORY_DAYS)).isoformat(), "lt": this_hour.isoformat()}}}]}},
         "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h", "min_doc_count": 1}}}}
    r = requests.post(f"{ES}/sentinel-windows-*/_search", json=q, auth=auth, verify=str(ca), timeout=60)
    r.raise_for_status()
    return [datetime.fromtimestamp(b["key"] / 1000, timezone.utc) for b in r.json()["aggregations"]["h"]["buckets"]]


def load_history() -> List[Dict[str, Any]]:
    if not HISTORY.exists():
        return []
    rows = []
    for x in HISTORY.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(x))
        except ValueError:  # blank, or cut off when the PC went down during a write: that hour is read again
            continue
    return rows


def update_history(host: str, workers: int, deadline: Optional[float] = None) -> List[Dict[str, Any]]:
    """Read the hours not stored yet. deadline (time.monotonic) stops between hours; TimeoutError then says how many are
    left, and the next run continues there because every finished hour is already in the file."""
    DIR.mkdir(parents=True, exist_ok=True)
    rows = load_history()
    done = {r["window"] for r in rows}
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    todo = [h for h in active_hours(auth, ca, host) if h.isoformat() not in done]
    if not todo:
        return rows
    engine = pipe.InsiderThreatEngine.load(pipe.PHASE4_ROOT / "models" / "insider_model_bundle.pkl")

    def one(start: datetime):
        return start, *pipe.fetch_windows_events_as_sessions(ES, 1, host, auth, ca, engine,
                                                             window=(start, start + timedelta(hours=1)))

    def results(ex):
        for i in range(0, len(todo), workers):
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError(f"{len(todo) - i} hours left")
            yield from ex.map(one, todo[i:i + workers])

    with ThreadPoolExecutor(workers) as ex, HISTORY.open("a", encoding="utf-8") as fh:
        for start, sessions, metas in results(ex):
            new = [{"window": start.isoformat(), "user": None}]  # marks the hour as read, also when nobody was active
            if sessions:
                scored = engine.score_dataframe(pd.DataFrame(sessions))
                for s, m, (_, sc) in zip(sessions, metas, scored.iterrows()):
                    local = datetime.fromisoformat(s["timestamp"]).astimezone()
                    new.append({"window": start.isoformat(), "user": s["user_id"], "date": local.strftime("%Y-%m-%d"),
                                "hour": int(s["login_hour"]), "signals": m["windows_signals"],
                                "model": {"risk_score": float(sc["risk_score"]), "severity": str(sc["severity"]),
                                          "alert": bool(sc["alert"]), "reasons": list(sc["reasons"])}})
            fh.write("".join(json.dumps(r) + "\n" for r in new))  # one write, so an hour is stored whole or not at all
            fh.flush()
            rows += new
    return rows


def backfill_ps_volume(rows: List[Dict[str, Any]], host: str, workers: int) -> int:
    """Add ps_volume to stored hours read before 2026-12-21. Only their PowerShell events are read again."""
    need = [r for r in rows if r["user"] and "ps_volume" not in r["signals"]]
    if not need:
        return 0
    for r in need:
        if not r["signals"].get("ps_events"):
            r["signals"]["ps_volume"] = 0
    todo = sorted({r["window"] for r in need if "ps_volume" not in r["signals"]})
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    engine = pipe.InsiderThreatEngine.load(pipe.PHASE4_ROOT / "models" / "insider_model_bundle.pkl")
    only_ps = [{"bool": {"should": [{"term": {"winlog.channel.keyword": "Windows PowerShell"}},
                                    {"terms": {"winlog.event_id": sorted(pipe.PS_EVENT_IDS)}}]}}]

    def one(w: str):
        start = datetime.fromisoformat(w)
        ses, metas = pipe.fetch_windows_events_as_sessions(ES, 1, host, auth, ca, engine, extra_filters=only_ps,
                                                           window=(start, start + timedelta(hours=1)))
        return w, {s["user_id"]: m["windows_signals"] for s, m in zip(ses, metas)}

    missing = 0
    with ThreadPoolExecutor(workers) as ex:
        found = dict(ex.map(one, todo))
    for r in need:
        if "ps_volume" in r["signals"]:
            continue
        new = found.get(r["window"], {}).get(r["user"], {})
        if new.get("ps_events") == r["signals"]["ps_events"]:
            r["signals"]["ps_volume"] = new["ps_volume"]
        else:  # the stored events changed since: keep the raw count rather than guess
            r["signals"]["ps_volume"] = r["signals"]["ps_events"]
            missing += 1
    tmp = HISTORY.with_suffix(".tmp")
    tmp.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    tmp.replace(HISTORY)
    print(f"ps_volume added for {len(need)} user-hours ({len(todo)} hours read, {missing} kept at the raw count)")
    return len(need)


def normal_hours(rows: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        if not r["user"] or lr.is_service_identity(r["user"].split("\\")[-1]):
            continue
        if lr.rule_hits(r["signals"], None)["strong"]:
            continue
        out[r["user"]].append({"date": r["date"], "hour": r["hour"], "priv_4672": r["signals"].get("priv_4672", 0),
                               "ps_events": r["signals"].get("ps_events", 0), "ps_volume": r["signals"].get("ps_volume")})
    return out


def walk_forward(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Score every stored hour with a baseline built only from earlier local dates."""
    hist, cache, out = normal_hours(rows), {}, []
    for r in rows:
        if not r["user"]:
            continue
        key = (r["user"], r["date"])
        if key not in cache:
            cache[key] = lr.make_baseline([h for h in hist.get(r["user"], []) if h["date"] < r["date"]])
        s = lr.score_live(r["model"], r["signals"], r["user"].split("\\")[-1], r["hour"], cache[key])
        out.append({**r, "v2": {k: s[k] for k in ("risk_score", "severity", "alert", "reasons", "context", "rule_hit")},
                    "baseline_trusted": lr.trusted(cache[key])})
    return out


def refresh(host: str, workers: int, deadline: Optional[float] = None):
    """New hours into history.jsonl, then user_baseline.json (replaced in one step: the scoring job may read it any time)."""
    rows = sorted(update_history(host, workers, deadline), key=lambda r: r["window"])
    backfill_ps_volume(rows, host, workers)
    users = {u: lr.make_baseline(h) for u, h in normal_hours(rows).items()}
    tmp = lr.BASELINE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps({"built_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "host": host, "users": users}, indent=1), encoding="utf-8")
    tmp.replace(lr.BASELINE_PATH)
    return rows, users


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default=socket.gethostname())
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--evaluate", type=Path, nargs="?", const=DIR / "walk_forward.jsonl", default=None)
    args = ap.parse_args()
    rows, users = refresh(args.host, args.workers)
    print(json.dumps({u: {k: b[k] for k in ("active_hours", "active_days", "p99_priv_4672", "p99_ps_events", "p99_ps_volume") if k in b}
                      for u, b in users.items()}, indent=1))
    if args.evaluate:
        res = walk_forward(rows)
        args.evaluate.write_text("\n".join(json.dumps(r) for r in res) + "\n", encoding="utf-8")
        print("walk-forward rows", len(res), "alerts", sum(r["v2"]["alert"] for r in res))


if __name__ == "__main__":
    main()
