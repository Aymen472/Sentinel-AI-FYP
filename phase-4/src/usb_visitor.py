"""USB rules 2.5: a visiting account uses USB storage on someone else's PC. Pure functions, no model.

Definitions and limits were frozen in phase-4/research/usb_change_v1/protocol.json on CERT r4.2 and scored once on CERT r5.2.
  visitor  first USB plug-in of an account on this PC, when it had at most MAX_OWN earlier logon days here and another account
           had at least MIN_MAIN
  handoff  within DAYS days after such a plug-in the visitor logs off, and within MINUTES another account logs on at an hour
           inside its own first-to-last-event span on fewer than SHARE of its last 60 active days. The alert is for the visitor.
Everything is seen on one PC, but it needs more than one account there: with a single account neither rule can fire.
A plug-in (6416) is logged with the machine account, so it is credited to the account that signed in last and has not signed out.
In the study a visitor who had done this on another PC before gave no visitor alert; one PC cannot see that.
"""
from __future__ import annotations

from bisect import bisect_left
from datetime import date, datetime, timedelta, tzinfo
from typing import Any, Dict, Iterable, List, Optional, Tuple

import slow_theft as st
from live_rules import is_service_identity

RULES_VERSION = "live-rules-2.5"
MAX_OWN, MIN_MAIN = 2, 20
DAYS, MINUTES, SHARE = 3, 30, 0.1
SPAN_DAYS, MIN_SPAN_DAYS = 60, 10
RISK = 60.0
PERSON_LOGONS = {"2", "7", "10", "11"}  # at the keyboard, unlock, remote desktop, cached

Session = Tuple[datetime, str, bool]  # time, account, True = signed in / False = signed out
Spans = Dict[str, Dict[date, Tuple[int, int]]]  # account -> local day -> first and last active hour


def session_event(ev: Dict[str, Any]) -> Optional[Session]:
    """4624 of a person at the Windows sign-in screen, or 4647 (sign-out started by the user); else None. 4634 is not used:
    Windows also writes it after every unlock."""
    wl = ev.get("winlog") or {}
    ed = wl.get("event_data") or {}
    code, user = str(wl.get("event_id") or ""), str(ed.get("TargetUserName") or "").strip().lower()
    if is_service_identity(user) or code not in ("4624", "4647"):
        return None
    if code == "4624" and (str(ed.get("LogonType")) not in PERSON_LOGONS or str(ed.get("LogonProcessName") or "").strip().lower() != "user32"):
        return None  # "run as another user" and services do not mean that this person sits at the PC
    return datetime.fromisoformat(str(ev["@timestamp"]).replace("Z", "+00:00")), user, code == "4624"


def signed_in(sessions: List[Session], when: datetime) -> Optional[str]:
    """The account that signed in last before `when` and has not signed out since. sessions in time order."""
    user = None
    for t, u, on in sessions:
        if t > when:
            break
        user = u if on else (None if u == user else user)
    return user


def judge(sessions: Iterable[Session], plug_ins: Iterable[datetime], spans: Spans, tz: Optional[tzinfo] = None) -> List[Dict[str, Any]]:
    """Every visitor and handoff hit in the given history, oldest first. tz None is the time zone of this PC."""
    ses = sorted(sessions)
    local = lambda t: t.astimezone(tz)  # noqa: E731
    days: Dict[str, List[date]] = {}
    for t, u, on in ses:
        d = local(t).date()
        if on and (not days.get(u) or days[u][-1] != d):
            days.setdefault(u, []).append(d)
    out, seen = [], set()
    for t in sorted(plug_ins):
        who = signed_in(ses, t)
        if who is None or who in seen:
            continue
        seen.add(who)
        d = local(t).date()
        own = bisect_left(days[who], d)
        main = max((bisect_left(x, d) for u, x in days.items() if u != who), default=0)
        if own > MAX_OWN or main < MIN_MAIN:
            continue
        base = {"user": who, "own_logon_days": own, "main_logon_days": main}
        out.append({**base, "kind": "visitor", "date": d.isoformat(), "when": t})
        left = None
        for s, u, on in ses:
            if s < t or local(s).date() > d + timedelta(days=DAYS):
                continue
            if u == who:
                left = s if not on else left
            elif on and left is not None and s - left <= timedelta(minutes=MINUTES):
                at = local(s)
                past = [v for _, v in sorted(x for x in spans.get(u, {}).items() if x[0] < at.date())][-SPAN_DAYS:]
                if len(past) >= MIN_SPAN_DAYS and sum(a <= at.hour <= b for a, b in past) / len(past) < SHARE:
                    out.append({**base, "kind": "handoff", "date": at.date().isoformat(), "when": s, "minutes": int((s - left).total_seconds() // 60)})
                    break
    return sorted(out, key=lambda r: r["when"])


def reason(r: Dict[str, Any]) -> str:
    if r["kind"] == "visitor":
        return (f"USB drive used by a visiting account on this PC (Event 6416: {r['own_logon_days']} earlier logon days here, "
                f"the main account has {r['main_logon_days']})")
    return (f"Another account signed in {r['minutes']} minutes after a visiting account with a USB drive signed out, "
            "at an hour that account almost never works (Events 4624, 4647)")


def alerts(host: str, role: str, hits: Iterable[Dict[str, Any]], days: Iterable[date]) -> List[Tuple[str, Dict[str, Any]]]:
    """(document id, document) per hit on one of the given local days; the id stays the same in every later run"""
    want, out = {d.isoformat() for d in days}, []
    for r in hits:
        if r["date"] in want:
            user = f"{host}\\{r['user']}"
            doc = st.alert_doc(user, role, r["when"], [reason(r)], RISK, {"usb_own_logon_days": r["own_logon_days"], "usb_main_logon_days": r["main_logon_days"]},
                               "USB use on a PC that mainly belongs to another account")
            doc["sentinel"]["rules_version"] = RULES_VERSION
            out.append((st.doc_id("usb" + r["kind"], user, r["date"].replace("-", "")), doc))
    return out
