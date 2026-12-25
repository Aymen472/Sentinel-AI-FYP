"""New-behaviour USB rules (rules 2.4): is this USB use new for THIS user? Pure functions, no file counts, no model.

Definitions and limits: phase-4/research/slow_theft_v1/addendum.json, limits chosen on one half of the CERT r4.2 users.
  odd hour  a connect in an hour that lay inside the user's own first-to-last-event span on fewer than SHARE of the last 60
            earlier active days, and at most PRIOR earlier USB days; needs MIN_ACTIVE_DAYS earlier active days
  rate      connects of the last 7 days at least FLOOR and at least FACTOR x the own weekly mean over the 56 days before
            those 7 days; needs MIN_WEEKS weeks of history before them
"""
from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

import slow_theft as st

RULES_VERSION = "live-rules-2.4"
SHARE, PRIOR, FACTOR, FLOOR = 0.05, 3, 2.0, 5
MIN_ACTIVE_DAYS, SPAN_DAYS, MIN_WEEKS, BASE_DAYS = 10, 60, 4, 56
SAME_CONNECT = timedelta(minutes=2)  # one plug-in is logged as several 6416 events (disk, volume, portable device)
RISK = 60.0

# spans[date] = (first, last) active local hour; connects[date][hour] = number of plug-ins
Spans = Dict[date, Tuple[int, int]]
Connects = Dict[date, Dict[int, int]]


def plug_ins(times: Iterable[datetime]) -> List[datetime]:
    """Event times -> one time per plug-in: an event within 2 minutes of the previous event belongs to the same one."""
    out: List[datetime] = []
    last: Optional[datetime] = None
    for t in sorted(times):
        if last is None or t - last > SAME_CONNECT:
            out.append(t)
        last = t
    return out


def judge(day: date, spans: Spans, connects: Connects, since: date) -> Optional[Dict[str, Any]]:
    """Row for one user and day, or None without a connect that day. since: first day on which connects were recorded;
    days before it say nothing about USB use, so they do not count as history."""
    today = connects.get(day)
    if not today:
        return None
    past = [spans[d] for d in sorted(spans) if since <= d < day]
    recent = past[-SPAN_DAYS:]
    share = min(sum(a <= h <= b for a, b in recent) / len(recent) for h in today) if recent else None
    prior = sum(1 for d, h in connects.items() if since <= d < day and h)
    start = day - timedelta(days=st.WEEK_DAYS - 1)
    base_from = max(since, start - timedelta(days=BASE_DAYS))
    weeks = (start - base_from).days / 7
    count = lambda a, b: sum(sum(h.values()) for d, h in connects.items() if a <= d < b)  # noqa: E731
    last7 = count(start, day + timedelta(days=1))
    own = count(base_from, start) / weeks if weeks >= MIN_WEEKS else None
    fired = []
    if len(past) >= MIN_ACTIVE_DAYS and share < SHARE and prior <= PRIOR:
        fired.append("odd_hour")
    if own is not None and last7 >= FLOOR and last7 >= FACTOR * own:
        fired.append("rate")
    return {"date": day.isoformat(), "active_days": len(past), "share": share, "prior_usb_days": prior,
            "last7": last7, "own_week": own, "fired": fired}


def reasons(r: Dict[str, Any]) -> List[str]:
    out = []
    if "odd_hour" in r["fired"]:
        out.append(f"USB storage used at an hour this user almost never works ({r['share']:.0%} of {min(r['active_days'], SPAN_DAYS)} earlier days, "
                   f"{r['prior_usb_days']} earlier USB days)")
    if "rate" in r["fired"]:
        out.append(f"USB storage used more often than before ({r['last7']} times in 7 days, own weekly mean {r['own_week']:.1f})")
    return out


def alert(user: str, role: str, when: datetime, r: Optional[Dict[str, Any]]) -> Optional[Tuple[str, Dict[str, Any]]]:
    if not r or not r["fired"]:
        return None
    signals = {"usb_plug_ins_7_days": r["last7"], "usb_earlier_days": r["prior_usb_days"]}
    doc = st.alert_doc(user, role, when, reasons(r), RISK, signals, "USB use compared with the user's own past")
    doc["sentinel"]["rules_version"] = RULES_VERSION
    return st.doc_id("usb", user, r["date"].replace("-", "")), doc
