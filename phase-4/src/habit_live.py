"""Live input for the frozen habit model (habit_model.py, rule 2.9): raw Windows events of every PC -> alerts. Nothing is stored.

A USB day is judged when the account has at least 30 days of sign-in records. Plug-ins (6416) carry the machine account, so they are
credited to the account signed in on that PC (usb_visitor.signed_in)."""
from __future__ import annotations

from datetime import date, datetime, tzinfo
from typing import Any, Dict, Iterable, List, Optional, Tuple

import habit_model as hm
import slow_theft as st
import usb_behaviour as ub
from usb_visitor import session_event, signed_in

MONDAY = 1  # date.fromordinal(1) was a Monday


def judge(signs: Iterable[Dict[str, Any]], drives: Dict[str, List[datetime]], tz: Optional[tzinfo] = None, model=None) -> List[Dict[str, Any]]:
    """signs: 4624 and 4647 events; drives: PC -> times of USB storage plug-ins. Hits oldest first."""
    sessions: Dict[str, list] = {}
    for ev in signs:
        s, pc = session_event(ev), str((ev.get("host") or {}).get("name") or "").lower()
        if s and pc:
            sessions.setdefault(pc, []).append(s)
    pcs = {pc: i for i, pc in enumerate(sorted(sessions))}
    rows: Dict[str, List[Tuple[int, int, int, int]]] = {}
    last: Dict[Tuple[str, int], Tuple[datetime, str]] = {}
    logons: Dict[int, Dict[str, List[int]]] = {}

    def add(user, when, pc, kind):
        t = when.astimezone(tz)
        rows.setdefault(user, []).append((t.date().toordinal(), t.hour, pcs[pc], kind))
        return t.date().toordinal()

    for pc, ses in sessions.items():
        ses.sort()
        for t, user, on in ses:
            d = add(user, t, pc, hm.LOGON if on else hm.LOGOFF)
            if on:
                days = logons.setdefault(pcs[pc], {}).setdefault(user, [])
                if not days or days[-1] != d:
                    days.append(d)
        for t in ub.plug_ins(sorted(drives.get(pc, []))):
            user = signed_in(ses, t)
            if user:
                d = add(user, t, pc, hm.CONNECT)
                last[(user, d)] = max(last.get((user, d), (t, pc)), (t, pc))
    out, model = [], model or hm.load()
    for user in {u for u, _ in last}:
        act, f = hm.features(user, *zip(*rows[user]), logons, MONDAY)
        plugs = {d: sum(r[0] == d and r[3] == hm.CONNECT for r in rows[user]) for d in {d for u, d in last if u == user}}
        for i in hm.alert_days(model, act, f):
            d = int(act[i])
            t, pc = last[(user, d)]
            month, before = sum(n for x, n in plugs.items() if d - 30 < x <= d), sum(n for x, n in plugs.items() if x <= d - 30)
            out.append({"user": user, "pc": pc, "date": date.fromordinal(d).isoformat(), "when": t, "month": month,
                        "usual": 30 * before / max(d - 29 - int(act[0]), 30), "score": float(hm.decision(model, f[[i]])[0]), "limit": model["limit"]})
    return sorted(out, key=lambda r: r["when"])


def reason(r: Dict[str, Any]) -> str:
    return (f"USB storage used in a way that does not fit this account's own habits (Event 6416: {r['month']} plug-ins in 30 days, "
            f"before {r['usual']:.1f} per 30 days; habit score {r['score']:.1f}, limit {r['limit']:.1f})")


def alerts(role: str, hits: Iterable[Dict[str, Any]], days: Iterable[date]) -> List[Tuple[str, Dict[str, Any]]]:
    want, out = {d.isoformat() for d in days}, []
    for r in hits:
        if r["date"] in want:
            user = f"{r['pc'].upper()}\\{r['user']}"
            doc = st.alert_doc(user, role, r["when"], [reason(r)], hm.RISK, {"usb_plug_ins_30_days": r["month"], "habit_score": round(r["score"], 2)},
                               "USB day compared with the account's own past")
            doc["sentinel"]["context"] = "USB day compared with the account's own past: small habit model of rule 2.9, the frozen Phase 4 model is not used"
            doc["sentinel"]["rules_version"] = hm.RULES_VERSION
            out.append((st.doc_id("habit", user, r["date"].replace("-", "")), doc))
    return out
