"""False alarms of the file, USB, upload, own-past, bait, chain and upload-program rules on this PC, walk-forward (each day judged with earlier days only).

  python false_alarm_report.py        re-run at any time; the "this_pc" part of results.json is replaced (counts only)

Announced tests in announced_tests.json (UTC times) are left out and are not counted as normal use.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
import bait_files as bf  # noqa: E402
import build_live_baseline as blb  # noqa: E402
import live_rules as lr  # noqa: E402
import slow_theft as st  # noqa: E402
import slow_theft_job as job  # noqa: E402
import upload_programs as up  # noqa: E402

START = datetime(2026, 12, 23, 15, 14, tzinfo=timezone.utc)


def upper95(k: int, n: int):
    """Rule of three for 0 alerts, else the exact (Clopper-Pearson) one-sided 95% upper bound."""
    if not n:
        return None
    if k == 0:
        return round(min(1.0, 3 / n), 4)
    from scipy.stats import beta
    return round(float(beta.ppf(0.95, k + 1, n - k)) if k < n else 1.0, 4)


def rate(k: int, n: int):
    return {"alerts": k, "of": n, "rate": round(k / n, 4) if n else None, "upper_95": upper95(k, n)}


def main():
    tests = [tuple(datetime.fromisoformat(x) for x in t["utc"]) for t in json.loads((HERE / "announced_tests.json").read_text(encoding="utf-8"))]
    announced = lambda t: any(a <= t < b for a, b in tests)  # noqa: E731
    now, host = datetime.now(timezone.utc), socket.gethostname()
    auth, ca = job.pipe.resolve_es_auth_and_ca(job.pipe.find_phase1_dir(None))
    today = now.astimezone().date()

    # ---- file and USB rules: Event 4663 since auditing was switched on
    files, _, n_events = job.fetch(START, now, host, auth, ca)
    for by_day in files.values():
        for day in list(by_day):
            for kind in list(by_day[day]):
                by_day[day][kind] = {h: s for h, s in by_day[day][kind].items() if not announced(h.astimezone(timezone.utc))}
    rows = [r for by_day in files.values() for r in st.judge_files(by_day)]
    hourly = Counter(k for by_day in files.values() for kinds in by_day.values() for k, hours in kinds.items()
                     for s in hours.values() if len(st._files_only(s)) >= st.HOUR_LIMIT[k])
    activity = {k: {"user_days_with_files": len([r for r in rows if r["kind"] == k and (r["day"] or r["hour_rule"])]),
                    "hours_with_files": sum(1 for b in files.values() for kinds in b.values() for s in kinds.get(k, {}).values() if s),
                    "most_files_in_one_day": max((r["day"] for r in rows if r["kind"] == k), default=0)} for k in st.KINDS}

    # ---- user-hours: every hour with any stored event of a person (history.jsonl; run the daily refresh first)
    hist = [r for r in blb.load_history() if r["user"] and not lr.is_service_identity(r["user"].split("\\")[-1])]
    since = [r for r in hist if datetime.fromisoformat(r["window"]) + timedelta(hours=1) > START and not announced(datetime.fromisoformat(r["window"]))]
    days = {(r["user"], r["date"]) for r in since}
    upload = sum(r["signals"].get("exfil_commands", 0) > 0 for r in since)

    # ---- rules 2.6: bait files (only since the first one exists) and read-then-send chain
    baits = bf.load_baits()
    bait_from = min((datetime.fromisoformat(b["from"]) for b in baits), default=None)
    acc = [a for a in job.bait_accesses(START, now, host, auth, ca) if not announced(a.when)]
    bait_hours = [r for r in since if bait_from and datetime.fromisoformat(r["window"]) + timedelta(hours=1) > bait_from]

    # ---- rules 2.7: protected files read by a browser, messenger, mail or cloud sync program
    sent = list(up.judge(acc, up.load_groups(), baits, os.path.isdir).values())

    # ---- own-past profile: all days since 30 Nov
    theft, profile = {}, {"days": [], "weeks": []}
    values = st.day_values(hist)
    for u, v in values.items():
        done = {d: x for d, x in v.items() if d < today}
        bad = theft.get(u, ())
        profile["days"] += st.judge_profile_days(done, bad)
        profile["weeks"] += st.judge_profile_weeks(done, today, bad)
    res = {
        "made_utc": now.isoformat(timespec="seconds"), "since_utc": START.isoformat(), "announced_tests_left_out": len(tests),
        "history_ends_utc": max((r["window"] for r in hist), default=None),
        "active_user_hours": len(since), "active_user_days": len(days), "events_4663": n_events, "file_activity": activity,
        "hourly_file_rule": rate(hourly["read"], len(since)), "hourly_usb_rule": rate(hourly["usb"], len(since)),
        "upload_command_rule": rate(upload, len(since)),
        "bait_files_since_utc": bait_from.isoformat(timespec="seconds") if bait_from else None,
        "bait_rule": rate(len(bf.judge_bait(acc, baits)), len(bait_hours)), "chain_rule": rate(len(bf.judge_chain(acc)), len(since)),
        "upload_program_rule": {**rate(len(sent), len(since)), "high": sum(r["risk"] >= bf.HIGH for r in sent)},
        **{f"{w}_{k}_rule": rate(sum(r["kind"] == k and r["fired"] == w for r in rows), len(days)) for w in ("day", "week") for k in st.KINDS},
        "profile_days": {"active_days": sum(len(v) for v in values.values()), **rate(sum(p["alert"] for p in profile["days"]), len(profile["days"])),
                         "one_group_only": sum(len(p["groups"]) == 1 for p in profile["days"]),
                         "groups_seen": dict(Counter(g for p in profile["days"] for g in p["groups"])),
                         "alert_days": [{"day": p["period"], "groups": sorted(p["groups"])} for p in profile["days"] if p["alert"]],
                         "days_with_a_strong_rule_hit": sum(x["strong"] for v in values.values() for x in v.values())},
        "profile_weeks": rate(sum(p["alert"] for p in profile["weeks"]), len(profile["weeks"])),
    }
    path = HERE / "results.json"
    allres = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    allres["this_pc"] = res
    path.write_text(json.dumps(allres, indent=1), encoding="utf-8")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
