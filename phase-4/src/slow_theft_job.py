"""Reads and writes for slow_theft.py. Started by live_insider_job.py, never by hand in normal use.

  slow_theft_job.py [--dry-run]             today (in the first 15 minutes after local midnight also yesterday): read the
                                            4663 events of the last 7 local days, write one document per alerting user and day
  slow_theft_job.py --daily [--max-seconds N]  once a day after midnight: refresh history.jsonl and user_baseline.json, store
                                            the file counts of finished days, compare finished days and weeks with the own past.
                                            Exit 3 = time is up, the next run continues.
Both also judge USB plug-ins (6416) against the user's own past (usb_behaviour.py) and look for a visiting account that uses USB
on this PC (usb_visitor.py; sign-ins of the last 90 days are read again, nothing is stored). Rules 2.6 (bait_files.py): a bait file
was opened, or protected files were read and then sent, packed or copied to USB. Rules 2.7 (upload_programs.py): a browser,
messenger, mail or cloud sync program read a protected file. Rule 2.8 (pc_visits.py, daily): an account signs in on more and more
PCs of other people. Rule 2.9 (habit_live.py): a USB day that does not fit the account's own habits.

Local files in data/live_baseline (git-ignored, counts only, no file names): file_days.jsonl, profile_days.jsonl, usb_days.jsonl,
refresh_state.json.
The first --daily run only fills them: alerts for days before the installation are printed, not written to Elasticsearch.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_elk_pipeline as pipe  # noqa: E402
import bait_files as bf  # noqa: E402
import habit_live as hl  # noqa: E402
import pc_visits as pv  # noqa: E402
import slow_theft as st  # noqa: E402
import upload_programs as up  # noqa: E402
import usb_behaviour as ub  # noqa: E402
import usb_visitor as uv  # noqa: E402
from data_theft_signals import is_usb_connect, watched_folders  # noqa: E402
from live_rules import BASELINE_PATH  # noqa: E402

ES, INDEX, ROLE = "https://127.0.0.1:9200", "sentinel-insider-alerts", "analyst"
DIR = BASELINE_PATH.parent
FILE_DAYS, PROFILE_DAYS, STATE = DIR / "file_days.jsonl", DIR / "profile_days.jsonl", DIR / "refresh_state.json"
USB_DAYS, HISTORY = DIR / "usb_days.jsonl", DIR / "history.jsonl"
GRACE_MIN, FIRST_DAYS, VISIT_DAYS, HABIT_DAYS = 15, 45, 90, 400
FIELDS = ["@timestamp", "host.name", "user.name", "winlog.event_id", "winlog.channel", "winlog.record_id", "winlog.task",
          "winlog.event_data.ObjectName", "winlog.event_data.AccessMask", "winlog.event_data.SubjectUserName"]
SIGN_FIELDS = ["@timestamp", "host.name", "winlog.event_id", *(f"winlog.event_data.{k}" for k in ("TargetUserName", "LogonType", "LogonProcessName"))]
SIGN_FILTER = [{"bool": {"minimum_should_match": 1, "should": [{"term": {"winlog.event_id": "4647"}}, {"bool": {"filter": [
    {"term": {"winlog.event_id": "4624"}}, {"terms": {"winlog.event_data.LogonType.keyword": sorted(uv.PERSON_LOGONS)}}]}}]}}]
CMD_FIELDS = [*FIELDS, "event.code", "process.command_line", "winlog.user.name", *(f"winlog.event_data.{k}" for k in ("CommandLine", "TargetUserName", "ProcessName"))]
USB_FIELDS = ["@timestamp", "host.name", "winlog.event_id", *(f"winlog.event_data.{k}" for k in ("DeviceId", "ClassName", "CompatibleIds", "VendorIds"))]


def read_rows(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []


def add_rows(path: Path, rows: List[Dict[str, Any]]) -> None:
    if rows:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(r) + "\n" for r in rows))


def by_user(rows: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        out[r["user"]].append(r)
    return out


def read_state() -> Dict[str, Any]:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}


def operator(host: str) -> str:
    return f"{host}\\{os.environ.get('USERNAME', 'local-operator')}"


def midnight(d: date) -> datetime:
    return datetime(d.year, d.month, d.day).astimezone()


def targets(now: datetime) -> List[date]:
    """Local days to score at `now`: today, and yesterday in the first minutes of a day."""
    local = now.astimezone()
    early = local.hour == 0 and local.minute < GRACE_MIN
    return ([local.date() - timedelta(days=1)] if early else []) + [local.date()]


def collect(events: List[Dict[str, Any]], folders: List[str], operator: str = "local-operator") -> Tuple[st.Files, Dict[Tuple[str, date], datetime]]:
    """4663 events -> files per user, local day and hour; and the time of the last counted event of each user and day."""
    files: st.Files = {}
    last: Dict[Tuple[str, date], datetime] = {}
    seen = set()
    for src in events:
        host, rec = str((src.get("host") or {}).get("name") or ""), (src.get("winlog") or {}).get("record_id")
        if rec is not None and (host, str(rec)) in seen:  # some events are stored twice
            continue
        seen.add((host, str(rec)))
        hit = st.file_kind(src, folders)
        if not hit:
            continue
        name = pipe.event_actor(src, operator)
        if name == "SYSTEM" and hit[0] == "read":  # antivirus, search indexing and backup read every file
            continue
        when, user = datetime.fromisoformat(src["@timestamp"].replace("Z", "+00:00")), f"{host}\\{name}"
        st.add_file(files, user, *hit, when)
        key = (user, when.astimezone().date())
        last[key] = max(last.get(key, when), when)
    return files, last


def _file_filters(host: str, folders: List[str]) -> List[Dict[str, Any]]:
    wanted = [{"term": {"winlog.task.keyword": "Removable Storage"}}] + [
        {"prefix": {"winlog.event_data.ObjectName.keyword": {"value": f + "\\", "case_insensitive": True}}} for f in folders]
    return [{"term": {"winlog.event_id": "4663"}}, {"term": {"host.name.keyword": host}}, {"bool": {"should": wanted, "minimum_should_match": 1}}]


def fetch(start: datetime, end: datetime, host: str, auth, ca) -> Tuple[st.Files, Dict[Tuple[str, date], datetime], int]:
    folders = watched_folders()
    hits, complete = pipe.fetch_all_events(ES, _file_filters(host, folders), start.astimezone(timezone.utc).isoformat(),
                                           end.astimezone(timezone.utc).isoformat(), auth, ca, fields=FIELDS)
    if not complete:
        print("warning: not every 4663 event could be read", file=sys.stderr)
    return (*collect([h["_source"] for h in hits], folders), len(hits))


def usb_connects(start: datetime, end: datetime, host: str, auth, ca) -> Tuple[ub.Connects, Dict[date, datetime]]:
    """Plug-ins per local day and hour, and the last one of each day. Windows logs 6416 with the machine account."""
    filters = [{"term": {"winlog.event_id": "6416"}}, {"term": {"host.name.keyword": host}}]
    hits, _ = pipe.fetch_all_events(ES, filters, start.astimezone(timezone.utc).isoformat(), end.astimezone(timezone.utc).isoformat(),
                                    auth, ca, fields=USB_FIELDS)
    times = [datetime.fromisoformat(h["_source"]["@timestamp"].replace("Z", "+00:00")) for h in hits if is_usb_connect(h["_source"])]
    days: ub.Connects = {}
    last: Dict[date, datetime] = {}
    for t in ub.plug_ins(times):
        local = t.astimezone()
        hours = days.setdefault(local.date(), {})
        hours[local.hour] = hours.get(local.hour, 0) + 1
        last[local.date()] = t
    return days, last


def judge_usb(user: str, days: List[date], new: ub.Connects, last: Dict[date, datetime], since: date,
              history: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Tuple[str, Dict[str, Any]]]]:
    """Rows and alerts of the given days; new: plug-ins just read, earlier days come from usb_days.jsonl."""
    hours: Dict[date, List[int]] = defaultdict(list)
    for r in history:
        if r["user"] == user:
            hours[date.fromisoformat(r["date"])].append(int(r["hour"]))
    spans = {d: (min(h), max(h)) for d, h in hours.items()}
    known = {date.fromisoformat(r["date"]): {int(h): n for h, n in r["hours"].items()} for r in read_rows(USB_DAYS) if r["user"] == user}
    rows = [r for r in (ub.judge(d, spans, {**known, **new}, since) for d in days) if r]
    alerts = [ub.alert(user, ROLE, last[date.fromisoformat(r["date"])], r) for r in rows]
    return rows, [a for a in alerts if a]


def visitor_alerts(days: List[date], now: datetime, host: str, auth, ca) -> List[Tuple[str, Dict[str, Any]]]:
    """Rules 2.5. The second query is only made when a drive was plugged in on one of the days or just before them."""
    if not days:
        return []
    connects, _ = usb_connects(midnight(min(days) - timedelta(days=uv.DAYS)), now, host, auth, ca)
    if not connects:
        return []
    start = midnight(min(days) - timedelta(days=VISIT_DAYS))
    get = lambda f, names: [h["_source"] for h in pipe.fetch_all_events(  # noqa: E731
        ES, [{"term": {"host.name.keyword": host}}, *f], start.astimezone(timezone.utc).isoformat(), now.astimezone(timezone.utc).isoformat(),
        auth, ca, fields=names)[0]]
    signs = get(SIGN_FILTER, SIGN_FIELDS)
    drives = [datetime.fromisoformat(e["@timestamp"].replace("Z", "+00:00")) for e in get([{"term": {"winlog.event_id": "6416"}}], USB_FIELDS) if is_usb_connect(e)]
    spans: uv.Spans = {}
    for r in read_rows(HISTORY):
        if r.get("user"):
            d, h, mine = date.fromisoformat(r["date"]), int(r["hour"]), spans.setdefault(r["user"].split("\\")[-1].lower(), {})
            a, b = mine.get(d, (h, h))
            mine[d] = (min(a, h), max(b, h))
    return uv.alerts(host, ROLE, uv.judge([x for x in map(uv.session_event, signs) if x], ub.plug_ins(drives), spans), days)


def all_pcs(filters: List[Dict[str, Any]], start: datetime, end: datetime, auth, ca, names: List[str]) -> List[Dict[str, Any]]:
    hits, complete = pipe.fetch_all_events(ES, filters, start.astimezone(timezone.utc).isoformat(), end.astimezone(timezone.utc).isoformat(), auth, ca, fields=names)
    if not complete:
        print("warning: not every sign-in or USB event could be read", file=sys.stderr)
    return [h["_source"] for h in hits]


def habit_alerts(days: List[date], now: datetime, auth, ca) -> List[Tuple[str, Dict[str, Any]]]:
    """Rule 2.9, every PC that sends its log. The long history is only read when a drive was plugged in on one of the days."""
    if not days:
        return []
    usb = [{"term": {"winlog.event_id": "6416"}}]
    if not any(is_usb_connect(e) for e in all_pcs(usb, midnight(min(days)), now, auth, ca, USB_FIELDS)):
        return []
    start = midnight(max(days) - timedelta(days=HABIT_DAYS))
    drives: Dict[str, List[datetime]] = defaultdict(list)
    for e in all_pcs(usb, start, now, auth, ca, USB_FIELDS):
        if is_usb_connect(e):
            drives[str((e.get("host") or {}).get("name") or "").lower()].append(datetime.fromisoformat(e["@timestamp"].replace("Z", "+00:00")))
    return hl.alerts(ROLE, hl.judge(all_pcs(SIGN_FILTER, start, now, auth, ca, SIGN_FIELDS), drives), days)


def visit_alerts(days: List[date], now: datetime, auth, ca) -> List[Tuple[str, Dict[str, Any]]]:
    """Rule 2.8, sign-ins of every PC. Silent while only one PC sends its log."""
    if not days:
        return []
    return pv.alerts(ROLE, pv.judge(all_pcs(SIGN_FILTER, midnight(max(days) - timedelta(days=HABIT_DAYS)), now, auth, ca, SIGN_FIELDS)), days)


def bait_accesses(start: datetime, end: datetime, host: str, auth, ca) -> List[bf.Access]:
    """Protected reads, USB writes and send commands of persons. Commands are only read around protected reads: there are many."""
    folders = watched_folders()
    get = lambda f, a, b: [h["_source"] for h in pipe.fetch_all_events(  # noqa: E731
        ES, f, a.astimezone(timezone.utc).isoformat(), b.astimezone(timezone.utc).isoformat(), auth, ca, fields=CMD_FIELDS)[0]]
    actor = lambda ev: pipe.event_actor(ev, "local-operator")  # noqa: E731
    files = bf.accesses(get(_file_filters(host, folders), start, end), folders, actor)
    reads = [a.when for a in files if a.kind == "read"]
    commands: Dict[Tuple[str, datetime], bf.Access] = {}
    while reads:  # one query per group of reads that lie close together
        first = last = reads[0]
        while reads and reads[0] - last <= bf.CHAIN_BEFORE:
            last = reads.pop(0)
        events = get([{"term": {"winlog.event_id": "4688"}}, {"term": {"host.name.keyword": host}}], first - bf.CHAIN_AFTER, min(end, last + bf.CHAIN_BEFORE))
        commands.update({(a.user, a.when): a for a in bf.accesses(events, folders, actor)})
    return sorted([*files, *commands.values()], key=lambda a: a.when)


def bait_alerts(days: List[date], now: datetime, host: str, auth, ca) -> List[Tuple[str, Dict[str, Any]]]:
    """Rules 2.6 and 2.7 for the given local days."""
    if not days:
        return []
    acc = bait_accesses(midnight(min(days)) - bf.CHAIN_BEFORE, now, host, auth, ca)
    mine = lambda r: r["when"].astimezone().date() in days  # noqa: E731
    baits = bf.load_baits()
    bait = {k: r for k, r in bf.judge_bait(acc, baits).items() if mine(r)}
    sent = {k: r for k, r in up.judge(acc, up.load_groups(), baits, os.path.isdir).items() if mine(r)}
    chain = {k: r for k, r in bf.judge_chain(acc).items() if mine(r)}
    if chain:
        ids = {k: bf.hourly_id(*k) for k in chain}
        r = pipe.requests.post(f"{ES}/{INDEX}/_mget", json={"ids": sorted(ids.values())}, auth=auth, verify=str(ca), timeout=30)
        found = {d["_id"]: d["_source"] for d in r.json().get("docs", []) if d.get("found")} if r.status_code == 200 else {}
        chain = {k: v for k, v in chain.items() if not bf.covers_chain(found.get(ids[k]))}
    return bf.alerts(ROLE, bait, chain) + up.alerts(ROLE, sent)


def write(alerts: List[Tuple[str, Dict[str, Any]]], auth, ca, dry_run: bool) -> Dict[str, Any]:
    if not alerts or dry_run:
        return {"alerts": len(alerts), "written": 0}
    now = datetime.now(timezone.utc).isoformat()
    for _, d in alerts:
        d["event"]["ingested"] = now
        tags = pipe.tags_for_insider(d["sentinel"]["reasons"]) if pipe.tags_for_insider else []
        if tags:
            d["threat"] = pipe.ecs_threat_block(tags)
    res = pipe.index_live_docs(ES, INDEX, [d for _, d in alerts], [i for i, _ in alerts], auth, ca)
    if res["errors"]:
        raise RuntimeError("an alert document was not written; the next run repeats it")
    return {"alerts": len(alerts), "written": res["indexed"]}


def score(now: datetime, host: str, dry_run: bool) -> Dict[str, Any]:
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    days = targets(now)
    files, last, n = fetch(midnight(days[0] - timedelta(days=st.WEEK_DAYS - 1)), now, host, auth, ca)
    stored, alerts, counts = by_user(read_rows(FILE_DAYS)), [], []
    for user, by_day in files.items():
        rows = st.judge_files(by_day, stored.get(user, []))
        for d in days:
            today = [r for r in rows if r["date"] == d.isoformat()]
            counts += [{k: r[k] for k in ("date", "kind", "day", "week", "fired")} for r in today]
            a = st.files_alert(user, ROLE, last[(user, d)], today) if today else None
            alerts += [a] if a else []
    state, usb = read_state(), []
    if "usb_since" in state:  # set by the first --daily run
        connects, last_usb = usb_connects(midnight(date.fromisoformat(state["through"]) + timedelta(days=1)), now, host, auth, ca)
        if any(d in connects for d in days):
            usb, more = judge_usb(operator(host), days, connects, last_usb, date.fromisoformat(state["usb_since"]), read_rows(HISTORY))
            alerts += more
    visits = visitor_alerts(days, now, host, auth, ca)
    baits = bait_alerts(days, now, host, auth, ca)
    habits = habit_alerts(days, now, auth, ca)
    alerts += visits + baits + habits
    return {"mode": "slow-theft", "events": n, "days": counts, "usb": usb, "usb_visitor": len(visits), "habit": len(habits),
            "bait_or_chain": sum(not i.startswith("live-upload-") for i, _ in baits), "upload_programs": sum(i.startswith("live-upload-") for i, _ in baits), "bait_files": sum(not b["to"] for b in bf.load_baits()), **write(alerts, auth, ca, dry_run)}


def daily(now: datetime, host: str, dry_run: bool, max_seconds: float) -> Dict[str, Any]:
    import build_live_baseline as blb
    rows, _ = blb.refresh(host, 1, time.monotonic() + max_seconds)
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    today = now.astimezone().date()
    state = read_state()
    first = "through" not in state
    start = today - timedelta(days=FIRST_DAYS) if first else date.fromisoformat(state["through"]) + timedelta(days=1)
    alerts: List[Tuple[str, Dict[str, Any]]] = []

    files, last, _ = fetch(midnight(start - timedelta(days=st.WEEK_DAYS - 1)), midnight(today), host, auth, ca)
    stored = by_user(read_rows(FILE_DAYS))
    new_files = []
    for user, by_day in files.items():
        mine = [r for r in st.judge_files(by_day, stored.get(user, [])) if r["date"] >= start.isoformat()]
        new_files += [{"user": user, **r} for r in mine]
        for d in sorted({r["date"] for r in mine}):
            a = st.files_alert(user, ROLE, last[(user, date.fromisoformat(d))], [r for r in mine if r["date"] == d])
            alerts += [a] if a else []

    usb_since = date.fromisoformat(state.get("usb_since", today.isoformat()))  # recording starts today on the first run
    connects, last_usb = usb_connects(midnight(max(start, usb_since)), midnight(today), host, auth, ca) if usb_since < today else ({}, {})
    alerts += judge_usb(operator(host), sorted(connects), connects, last_usb, usb_since, rows)[1]
    alerts += visitor_alerts([start + timedelta(days=i) for i in range((today - start).days)], midnight(today), host, auth, ca)
    alerts += bait_alerts([start + timedelta(days=i) for i in range((today - start).days)], midnight(today), host, auth, ca)
    alerts += habit_alerts([start + timedelta(days=i) for i in range((today - start).days)], midnight(today), auth, ca)
    alerts += visit_alerts([start + timedelta(days=i) for i in range((today - start).days)], midnight(today), auth, ca)

    theft = defaultdict(set)
    for r in [*read_rows(FILE_DAYS), *new_files]:
        if r["fired"]:
            theft[r["user"]].add(date.fromisoformat(r["date"]))
    new_profile = []
    for user, values in st.day_values(rows).items():
        done = {d: v for d, v in values.items() if d < today}
        for p in st.judge_profile_days(done, theft[user]) + st.judge_profile_weeks(done, today, theft[user]):
            if p["end"] >= start.isoformat():
                new_profile.append({"user": user, **p})
                a = st.profile_alert(user, ROLE, midnight(date.fromisoformat(p["end"]) + timedelta(days=1)) - timedelta(seconds=1), p)
                alerts += [a] if a else []

    out = {"mode": "daily", "first_run": first, "from": start.isoformat(), "file_days": len(new_files),
           "profile_periods": len(new_profile), "one_group_only": sum(len(p["groups"]) == 1 for p in new_profile),
           "alert_ids": [i for i, _ in alerts], **write(alerts, auth, ca, dry_run or first)}
    if not dry_run:  # rows last: if something above failed, the next run repeats the same days (same document ids)
        add_rows(FILE_DAYS, new_files)
        add_rows(PROFILE_DAYS, new_profile)
        add_rows(USB_DAYS, [{"user": operator(host), "date": d.isoformat(), "hours": h} for d, h in sorted(connects.items())])
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps({"through": (today - timedelta(days=1)).isoformat(), "usb_since": usb_since.isoformat()}), encoding="utf-8")
        tmp.replace(STATE)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--daily", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--max-seconds", type=float, default=200)
    ap.add_argument("--host", default=socket.gethostname())
    a = ap.parse_args()
    now = datetime.now(timezone.utc)
    try:
        print(json.dumps(daily(now, a.host, a.dry_run, a.max_seconds) if a.daily else score(now, a.host, a.dry_run)))
    except TimeoutError as exc:
        print(json.dumps({"mode": "daily", "not_finished": str(exc)}))
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
