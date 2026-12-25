"""Slow data theft and own-past profile for live Windows scoring (rules 2.3). Pure functions: no Elasticsearch, no model.

The hourly rules (live_rules.py) miss a thief who stays below 20 files an hour. Here the same Event 4663 records are added
up per LOCAL day and per trailing 7 local days. Definitions and limits were fixed in
phase-4/research/slow_theft_v1/protocol.json before any result was seen:

  slow count   distinct files over the clock hours that were each BELOW the hourly limit. A bulk hour already has its own alert.
  day rule     slow count of one local day at or above the limit.
  week rule    today and the 6 days before it, without days whose own day rule fired, and only if today added at least
               MIN_NEW_TODAY files that no earlier day of that week had.
  own limit    1.5 x the user's highest earlier day (or week) without an alert, never below the fixed limit and never above
               3 x the fixed limit, so nobody can slowly teach the system a high limit.
  profile      a completed local day (or ISO week) compared with the same user's own earlier days (weeks).
"""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import date, datetime, timedelta, tzinfo
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from data_theft_signals import READ, WRITE, _OS_FILES, _files_only, _mask
from live_rules import MIN_PROTECTED, MIN_USB, is_service_identity, rule_hits, severity

RULES_VERSION = "live-rules-2.3"
KINDS = ("read", "usb")
HOUR_LIMIT = {"read": MIN_PROTECTED, "usb": MIN_USB}
DAY_LIMIT = {"read": 40, "usb": 15}
WEEK_LIMIT = {"read": 60, "usb": 25}
WEEK_DAYS = 7
MIN_NEW_TODAY = 5
OWN_FACTOR, OWN_CAP, MIN_FILE_DAYS = 1.5, 3, 10
RISK_ONE, RISK_TWO, RISK_PROFILE = 60.0, 75.0, 50.0

GROUPS: Dict[str, Dict[str, float]] = {
    "time": {"active_hours": 12, "night_hours": 3},
    "commands": {"ps_volume": 300, "proc_4688": 1000},
    "privilege": {"priv_4672": 200},
    "failed logons": {"failed_4625": 5},
}
MIN_PROFILE_DAYS, MIN_PROFILE_WEEKS, WEEK_FLOOR_FACTOR = 10, 3, 5
LABEL = {"active_hours": "active hours", "night_hours": "hours between 00 and 05", "ps_volume": "PowerShell events",
         "proc_4688": "programs started", "priv_4672": "special-privilege logons", "failed_4625": "failed logons"}

# files[user][local date][kind][clock hour] = names of files
Files = Dict[str, Dict[date, Dict[str, Dict[datetime, Set[str]]]]]


# ------------------------------------------------------------------------------------------------ file rules
def file_kind(ev: Dict[str, Any], folders: List[str]) -> Optional[Tuple[str, str]]:
    """("read" | "usb", file name) of a 4663 event that counts, by the same tests as the hourly rules; else None."""
    wl = ev.get("winlog") or {}
    ed = wl.get("event_data") or {}
    if str(wl.get("event_id") or "") != "4663":
        return None
    name, mask = str(ed.get("ObjectName") or "").lower(), _mask(ed.get("AccessMask"))
    if not name or _OS_FILES.search(name):
        return None
    if str(wl.get("task") or "").lower() == "removable storage":
        return ("usb", name) if mask & WRITE else None
    return ("read", name) if mask & READ and any(name.startswith(f + "\\") for f in folders) else None


def add_file(files: Files, user: str, kind: str, name: str, when: datetime, tz: Optional[tzinfo] = None) -> None:
    """when: aware event time. tz None is the time zone of this PC."""
    local = when.astimezone(tz)
    hour = local.replace(minute=0, second=0, microsecond=0)
    files.setdefault(user, {}).setdefault(local.date(), {}).setdefault(kind, {}).setdefault(hour, set()).add(name)


def _union(sets: Iterable[Set[str]]) -> Set[str]:
    return set().union(*sets)


def _slow(hours: Dict[datetime, Set[str]], limit: int) -> Set[str]:
    return _union(s for s in hours.values() if len(_files_only(s)) < limit)


def own_limit(fixed: int, earlier: List[int], days: int) -> int:
    """earlier: the user's values on earlier days without an alert; days: earlier days with any file activity."""
    if days < MIN_FILE_DAYS or not earlier:
        return fixed
    return math.ceil(min(OWN_CAP * fixed, max(fixed, OWN_FACTOR * max(earlier))))


def judge_files(by_day: Dict[date, Dict[str, Dict[datetime, Set[str]]]], stored: Iterable[Dict[str, Any]] = (),
                hour_limit: Dict[str, int] = HOUR_LIMIT, day_limit: Dict[str, int] = DAY_LIMIT,
                week_limit: Dict[str, int] = WEEK_LIMIT, personal: bool = True) -> List[Dict[str, Any]]:
    """One row (counts only) per day and kind of ONE user, oldest day first, each judged with earlier days only.

    stored: rows of earlier runs for the same user. A stored day is not judged again; its row is used for the own limit
    and for "did the day rule fire", its files (if given) still count for the week."""
    old = {(r["date"], r["kind"]): r for r in stored}
    out: List[Dict[str, Any]] = []
    for kind in KINDS:
        rows = {date.fromisoformat(d): r for (d, k), r in old.items() if k == kind}
        active = sorted(d for d in by_day if by_day[d].get(kind))
        slow_of = {d: _slow(by_day[d][kind], hour_limit[kind]) for d in active}
        for day in active:
            if day in rows:
                continue
            hours, slow = by_day[day][kind], slow_of[day]
            n_day, bulk = len(_files_only(slow)), any(len(_files_only(s)) >= hour_limit[kind] for s in hours.values())
            before = [r for d, r in rows.items() if d < day]
            quiet = [r for r in before if not r["fired"] and not r["hour_rule"]]
            lim_d = own_limit(day_limit[kind], [r["day"] for r in quiet] if personal else [], len(before))
            lim_w = own_limit(week_limit[kind], [r["week"] for r in quiet] if personal else [], len(before))
            week, seen = set(slow), set()
            for back in range(1, WEEK_DAYS):
                d = day - timedelta(days=back)
                if d in slow_of:
                    seen |= _union(by_day[d][kind].values())
                    if rows.get(d, {}).get("fired") != "day":
                        week |= slow_of[d]
            n_week, new = len(_files_only(week)), len(_files_only(slow) - seen)
            fired = "day" if n_day >= lim_d else ("week" if n_week >= lim_w and new >= MIN_NEW_TODAY else None)
            rows[day] = {"date": day.isoformat(), "kind": kind, "day": n_day, "day_limit": lim_d, "week": n_week,
                         "week_limit": lim_w, "new_today": new, "hour_rule": bulk, "fired": fired}
            out.append(rows[day])
    return sorted(out, key=lambda r: (r["date"], r["kind"]))


def file_reason(r: Dict[str, Any]) -> str:
    what = "Slow read of protected files" if r["kind"] == "read" else "Slow copy to USB storage"
    if r["fired"] == "day":
        return f"{what} (Event 4663: {r['day']} different files in one day, limit {r['day_limit']})"
    return f"{what} over several days (Event 4663: {r['week']} different files in 7 days, {r['new_today']} new that day, limit {r['week_limit']})"


# ------------------------------------------------------------------------------------------------ own-past profile
def day_values(rows: Iterable[Dict[str, Any]]) -> Dict[str, Dict[date, Dict[str, Any]]]:
    """history.jsonl rows (one per user and active hour) -> per user and local day: sums, and whether a strong rule hit."""
    out: Dict[str, Dict[date, Dict[str, Any]]] = defaultdict(dict)
    hours: Dict[Tuple[str, date], Set[int]] = defaultdict(set)
    for r in rows:
        if not r.get("user") or is_service_identity(r["user"].split("\\")[-1]):
            continue
        d, s = date.fromisoformat(r["date"]), r["signals"]
        v = out[r["user"]].setdefault(d, {"ps_volume": 0, "proc_4688": 0, "priv_4672": 0, "failed_4625": 0, "strong": False})
        hours[(r["user"], d)].add(int(r["hour"]))
        v["ps_volume"] += s["ps_volume"] if s.get("ps_volume") is not None else s.get("ps_events", 0)
        for k in ("proc_4688", "priv_4672", "failed_4625"):
            v[k] += s.get(k, 0)
        v["strong"] = v["strong"] or rule_hits(s, None)["strong"]
    for (u, d), hs in hours.items():
        out[u][d].update(active_hours=len(hs), night_hours=sum(h <= 5 for h in hs))
    return dict(out)


def _unusual(now: Dict[str, float], earlier: List[Dict[str, float]], floor_factor: int = 1) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for group, floors in GROUPS.items():
        for k, floor in floors.items():
            limit = max(floor * floor_factor, OWN_FACTOR * max(e[k] for e in earlier))
            if now[k] > limit:
                out.setdefault(group, []).append({"signal": k, "value": now[k], "limit": limit})
    return out


def judge_profile_days(days: Dict[date, Dict[str, Any]], theft_days: Iterable[date] = ()) -> List[Dict[str, Any]]:
    """Every day of one user that has enough earlier days without a strong rule hit or slow-theft alert."""
    bad, out = set(theft_days), []
    for d in sorted(days):
        earlier = [v for e, v in days.items() if e < d and not v["strong"] and e not in bad]
        if len(earlier) >= MIN_PROFILE_DAYS:
            groups = _unusual(days[d], earlier)
            out.append({"period": d.isoformat(), "end": d.isoformat(), "groups": groups, "alert": len(groups) >= 2})
    return out


def judge_profile_weeks(days: Dict[date, Dict[str, Any]], today: date, theft_days: Iterable[date] = ()) -> List[Dict[str, Any]]:
    """The same for completed ISO weeks; bad days are left out of the weeks a later week is compared with."""
    bad, keys = set(theft_days), [k for f in GROUPS.values() for k in f]
    full: Dict[date, Dict[str, float]] = {}
    clean: Dict[date, Dict[str, float]] = {}
    for d, v in days.items():
        monday = d - timedelta(days=d.weekday())
        for table, use in ((full, True), (clean, not v["strong"] and d not in bad)):
            if use:
                w = table.setdefault(monday, dict.fromkeys(keys, 0))
                for k in keys:
                    w[k] += v[k]
    out = []
    for monday in sorted(full):
        earlier = [w for m, w in clean.items() if m < monday]
        if monday + timedelta(days=7) <= today and len(earlier) >= MIN_PROFILE_WEEKS:
            groups = _unusual(full[monday], earlier, WEEK_FLOOR_FACTOR)
            year, week, _ = monday.isocalendar()
            out.append({"period": f"{year}-W{week:02d}", "end": (monday + timedelta(days=6)).isoformat(), "groups": groups,
                        "alert": len(groups) >= 2})
    return out


def profile_reasons(p: Dict[str, Any]) -> List[str]:
    unit = "weeks" if "-W" in p["period"] else "days"
    return [f"Unusual {g} against own past {unit} (" + ", ".join(f"{LABEL[x['signal']]} {x['value']:.0f}, limit {x['limit']:.0f}" for x in xs) + ")"
            for g, xs in p["groups"].items()]


# ------------------------------------------------------------------------------------------------ alert documents
def doc_id(what: str, user: str, period: str) -> str:
    """what: day | profile | weekprofile. user is HOST\\name."""
    return f"live-{what}-{user}-{period}".replace(" ", "_").replace("\\", "-")


def alert_doc(user: str, role: str, when: datetime, reasons: List[str], risk: float, signals: Dict[str, Any], basis: str) -> Dict[str, Any]:
    """Same fields as the hourly insider documents, so dashboard, triage and reports read it without a special case."""
    sev = severity(risk)
    return {
        "@timestamp": when.isoformat(),
        "user": {"name": user, "roles": [role]},
        "host": {"name": user.split("\\")[0]},
        "source": {"ip": "127.0.0.1"},
        "event": {"category": "intrusion_detection", "dataset": "sentinel.insider_threat_live_windows", "kind": "alert",
                  "outcome": "alert", "severity": {"high": 3, "medium": 2}[sev]},
        "sentinel": {"module": "phase-4-insider-threat", "risk_score": risk, "severity": sev, "alert": True, "alert_threshold": 45.0,
                     "reasons": reasons, "windows_signals": signals, "rules_version": RULES_VERSION,
                     "context": f"{basis}: rules only, the frozen model is not used"},
    }


def files_alert(user: str, role: str, when: datetime, rows: List[Dict[str, Any]]) -> Optional[Tuple[str, Dict[str, Any]]]:
    """(document id, document) for the rows of one user and ONE day, or None when no slow rule fired."""
    hit = [r for r in rows if r["fired"]]
    if not hit:
        return None
    signals = {f"slow_{r['kind']}_{k}": r[k] for r in hit for k in ("day", "week", "new_today")}
    doc = alert_doc(user, role, when, [file_reason(r) for r in hit], RISK_TWO if len(hit) > 1 else RISK_ONE, signals,
                    "whole local day and trailing 7 days")
    return doc_id("day", user, hit[0]["date"].replace("-", "")), doc


def profile_alert(user: str, role: str, when: datetime, p: Dict[str, Any]) -> Optional[Tuple[str, Dict[str, Any]]]:
    if not p["alert"]:
        return None
    signals = {f"own_past_{x['signal']}": x["value"] for xs in p["groups"].values() for x in xs}
    what = "weekprofile" if "-W" in p["period"] else "profile"
    return (doc_id(what, user, p["period"].replace("-", "")),
            alert_doc(user, role, when, profile_reasons(p), RISK_PROFILE, signals, "completed period compared with the user's own past"))
