"""Rule 2.8: an account signs in on more and more PCs that belong to other people. Sign-ins only, no web, mail or USB log, no model.

Limits were chosen on CERT r4.2 and r5.2 and frozen in phase-4/research/pc_visits_v1/protocol.json before the check on other releases.
  foreign PC  on that day another account has at least MIN_MAIN earlier sign-in days there and more than this account
  alert       at least NEED PCs became foreign-and-visited for the FIRST time in the last 30 days, and at most PAST in the 90 days before,
              after at least RECORD days of records for this account. One alert per 30 days.
It compares PCs, so it stays silent while only one PC sends its log. Account names must mean one person on every PC (a domain): the same
local name on two PCs would look like one person.
"""
from __future__ import annotations

from bisect import bisect_left
from datetime import date, datetime, timedelta, tzinfo
from typing import Any, Dict, Iterable, List, Optional, Tuple

import slow_theft as st
from usb_visitor import session_event

RULES_VERSION = "live-rules-2.8"
NEED, PAST, RECORD, MIN_MAIN, WINDOW, BEFORE = 3, 3, 60, 20, 30, 90
RISK = 60.0


def first_visits(logons: Dict[Any, Dict[str, List[int]]]) -> Dict[str, List[int]]:
    """logons[pc][account] = sorted day numbers -> account -> first day on each foreign PC, in order"""
    out: Dict[str, List[int]] = {}
    for accounts in logons.values():
        if len(accounts) < 2:
            continue
        for user, days in accounts.items():
            others = [v for u, v in accounts.items() if u != user]
            for own, d in enumerate(days):
                main = max(bisect_left(v, d) for v in others)
                if main >= MIN_MAIN and main > own:
                    out.setdefault(user, []).append(d)
                    break
    return {u: sorted(v) for u, v in out.items()}


def alert_days(visits: List[int], first: int) -> List[int]:
    """visits: first visits of one account; first: its first recorded day"""
    out: List[int] = []
    for d in sorted(set(visits)):
        now = sum(d - WINDOW < x <= d for x in visits)
        before = sum(d - WINDOW - BEFORE < x <= d - WINDOW for x in visits)
        if d - first >= RECORD and now >= NEED and before <= PAST and not (out and d - out[-1] < WINDOW):
            out.append(d)
    return out


def judge(events: Iterable[Dict[str, Any]], tz: Optional[tzinfo] = None) -> List[Dict[str, Any]]:
    """4624 events of every PC -> hits, oldest first. Only sign-ins of a person at the screen count (usb_visitor.session_event)."""
    found: Dict[str, Dict[str, Dict[int, datetime]]] = {}
    for ev in events:
        s, pc = session_event(ev), str((ev.get("host") or {}).get("name") or "").lower()
        if s and s[2] and pc:
            days = found.setdefault(pc, {}).setdefault(s[1], {})
            d = s[0].astimezone(tz).date().toordinal()
            days[d] = max(days.get(d, s[0]), s[0])
    if len(found) < 2:
        return []
    visits = first_visits({pc: {u: sorted(d) for u, d in a.items()} for pc, a in found.items()})
    out = []
    for user, v in visits.items():
        first = min(min(a[user]) for a in found.values() if user in a)
        for d in alert_days(v, first):
            pc, when = max(((pc, a[user][d]) for pc, a in found.items() if d in a.get(user, {})), key=lambda x: x[1])
            out.append({"user": user, "pc": pc, "date": date.fromordinal(d).isoformat(), "when": when, "new_pcs": sum(d - WINDOW < x <= d for x in v)})
    return sorted(out, key=lambda r: r["when"])


def reason(r: Dict[str, Any]) -> str:
    return f"Account signed in on {r['new_pcs']} PCs of other people for the first time within {WINDOW} days (Event 4624)"


def alerts(role: str, hits: Iterable[Dict[str, Any]], days: Iterable[date]) -> List[Tuple[str, Dict[str, Any]]]:
    want, out = {d.isoformat() for d in days}, []
    for r in hits:
        if r["date"] in want:
            user = f"{r['pc'].upper()}\\{r['user']}"
            doc = st.alert_doc(user, role, r["when"], [reason(r)], RISK, {"new_foreign_pcs": r["new_pcs"]}, "Sign-ins on PCs that mainly belong to other accounts")
            doc["sentinel"]["rules_version"] = RULES_VERSION
            out.append((st.doc_id("pcvisits", r["user"], r["date"].replace("-", "")), doc))
    return out
