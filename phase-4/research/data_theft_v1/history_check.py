"""How many extra alerts would live rules 2.2 (data theft) have raised on this PC's own stored history?

Reads every stored 4688 event of the last 45 days (read only, UEBA account, TLS verified), applies is_exfil_command and
rescores each hour that has a hit with and without the new signal. History holds no 4663/6416 events (that auditing was
off), so only the command rule can be checked here; the file-read and USB rules cannot.
results.json gets counts only. --private-out writes the matching commands to a local file for review; never commit it.

  python history_check.py [--private-out FILE] [--workers 4]
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
import build_live_baseline as blb  # noqa: E402
import live_rules as lr  # noqa: E402
import run_elk_pipeline as pipe  # noqa: E402
from data_theft_signals import _UPLOAD, _cmdline, _runnable, is_exfil_command, watched_folders  # noqa: E402

# Tool names only, so a zero in the results can be told from "nobody used these tools" or a broken reader.
TOOLS = {"curl": r"\bcurl\b", "rclone": r"\brclone\b", "web_request": r"invoke-(?:webrequest|restmethod)|\b(?:iwr|irm)\b",
         "archive_or_copy": r"compress-archive|\b(?:7z|rar|tar|robocopy|xcopy)\b|copy-item"}
CONTROLS = [r"curl.exe -T D:\a.zip https://example.org/up", r"robocopy D:\Sentinel_Confidential E:\x /E"]
FIELDS = ["@timestamp", "process.command_line", "winlog.record_id",
          "winlog.event_data.CommandLine", "winlog.event_data.SubjectUserName", "winlog.event_data.TargetUserName"]


def read_slice(start, end, auth, ca, host):
    """All 4688 events in [start, end); pages like pipe.fetch_all_events but with the needed fields only."""
    out, seen, upper = [], set(), {"lt": end.isoformat()}
    while True:
        q = {"size": pipe.PAGE, "sort": [{"@timestamp": "desc"}], "_source": FIELDS, "query": {"bool": {"filter": [
            {"term": {"winlog.event_id": "4688"}}, {"term": {"host.name.keyword": host}},
            {"range": {"@timestamp": {"gte": start.isoformat(), **upper}}}]}}}
        r = requests.post(f"{blb.ES}/sentinel-windows-*/_search?filter_path=hits.hits._index,hits.hits._id,hits.hits._source", json=q, auth=auth, verify=str(ca), timeout=120)
        r.raise_for_status()
        page = r.json().get("hits", {}).get("hits", [])
        new = [h for h in page if (h["_index"], h["_id"]) not in seen]
        seen.update((h["_index"], h["_id"]) for h in new)
        out += [h["_source"] for h in new]
        if len(page) < pipe.PAGE:
            return out
        oldest = page[-1]["_source"]["@timestamp"]
        if not new or upper.get("lte") == oldest:
            raise RuntimeError(f"slice {start} could not be read completely")
        upper = {"lte": oldest}


def actor(ev):
    ed = ev["winlog"].get("event_data") or {}
    subj, tgt = (str(ed.get(k) or "").strip() for k in ("SubjectUserName", "TargetUserName"))
    name = ("" if subj == "-" or subj.endswith("$") else subj) or ("" if tgt == "-" else tgt)
    return "SYSTEM" if lr.is_service_identity(name) else name


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--private-out", type=Path)
    args = ap.parse_args()
    t0, host, folders = time.monotonic(), socket.gethostname(), watched_folders()
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    end = datetime.now(timezone.utc)
    begin = end - timedelta(days=blb.HISTORY_DAYS)
    step = timedelta(hours=2)  # small slices keep the workers evenly busy
    slices = [(begin + i * step, min(begin + (i + 1) * step, end)) for i in range(int((end - begin) / step) + 1)]
    cache, records, hits, n = {}, set(), [], 0
    with ThreadPoolExecutor(args.workers) as ex:
        for evs in ex.map(lambda s: read_slice(*s, auth, ca, host) if s[0] < s[1] else [], slices):
            for ev in evs:
                rec = ev["winlog"].get("record_id")
                if rec is not None:
                    if rec in records:
                        continue
                    records.add(rec)
                n += 1
                cl = _cmdline(ev)
                if cl not in cache:
                    cache[cl] = is_exfil_command(cl, folders)
                if cache[cl]:
                    hits.append((ev["@timestamp"], actor(ev), cl))
    if not all(is_exfil_command(c, folders) for c in CONTROLS):
        raise RuntimeError("the rule misses its positive controls; a zero below would mean nothing")
    tools = {k: sum(bool(re.search(rx, c, re.I)) for c in cache) for k, rx in TOOLS.items()}
    t_read = time.monotonic() - t0
    kinds, per_hour = Counter(), defaultdict(int)
    for ts, user, cl in hits:
        kinds["upload" if _UPLOAD.search(_runnable(cl)) else "watched_folder_packing"] += 1
        w = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(minute=0, second=0, microsecond=0)
        per_hour[(w.isoformat(), f"{host}\\{user}")] += 1

    rows = blb.load_history()
    hist = blb.normal_hours(rows)
    by_key = {(r["window"], r["user"]): r for r in rows if r["user"]}
    new_alerts = raised = already = 0
    not_rescored = []
    for key, count in sorted(per_hour.items()):
        r = by_key.get(key)
        if r is None:  # hour newer than history.jsonl, or a SYSTEM group with no other signal
            not_rescored.append(key)
            continue
        base = lr.make_baseline([h for h in hist.get(r["user"], []) if h["date"] < r["date"]])
        old_sig = {k: v for k, v in r["signals"].items() if k != "exfil_commands"}
        name = r["user"].split("\\")[-1]
        old = lr.score_live(r["model"], old_sig, name, r["hour"], base)
        new = lr.score_live(r["model"], {**old_sig, "exfil_commands": count}, name, r["hour"], base)
        new_alerts += new["alert"] and not old["alert"]
        already += bool(old["alert"])
        raised += old["alert"] and new["severity"] != old["severity"]
    res = {"built_utc": end.isoformat(timespec="seconds"), "days": blb.HISTORY_DAYS, "events_4688": n,
           "distinct_commands": len(cache), "empty_commands": int("" in cache),
           "distinct_commands_naming_tool": tools, "matching_events": len(hits), "matching_distinct_commands": len({h[2] for h in hits}),
           "matches_by_kind": dict(kinds), "user_hours_with_match": len(per_hour),
           "stored_user_hours_in_history": len(by_key), "rescored_user_hours": len(per_hour) - len(not_rescored),
           "extra_alerts_2_2_vs_2_1": new_alerts, "already_alert_in_2_1": already, "severity_changed": raised,
           "user_hours_not_in_history": len(not_rescored), "file_and_usb_rules": "not testable on history (no 4663/6416 events)"}
    (HERE / "results.json").write_text(json.dumps({"history_check": res}, indent=1) + "\n", encoding="utf-8")
    if args.private_out:
        args.private_out.write_text("\n".join(json.dumps(h) for h in hits), encoding="utf-8")
    print(json.dumps(res, indent=1), f"read+match {t_read:.0f}s, total {time.monotonic() - t0:.0f}s")


if __name__ == "__main__":
    main()
