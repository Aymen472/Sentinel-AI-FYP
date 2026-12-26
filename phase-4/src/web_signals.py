"""Web signs for insider rules: PREPARED, SWITCHED OFF, not called by the live job. Design: research/web_mail_v1/LIVE_DESIGN.md

Input would be Event 3008 of Microsoft-Windows-DNS-Client/Operational (name, time, account). Only names on the short fixed list below are
kept, reduced to the list entry; every other name is dropped by Winlogbeat before it leaves the PC (winlogbeat_filter) and again here.
  job_usb  rule and limits of research/web_mail_v1/protocol.json
  away     a weaker stand-in for the mail rule: this PC logs no mail, so it is a visiting account that opens webmail or cloud storage here
"""
from __future__ import annotations

import json
import re
from bisect import bisect_left
from datetime import date
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

CONFIG = Path(__file__).resolve().parents[1] / "config" / "web_signals.json"
JOB = ("monster.com", "simplyhired.com", "job-hunt.org", "jobhuntersbible.com", "careerbuilder.com", "indeed.com", "linkedin.com", "craigslist.org",
       "glassdoor.com", "dice.com", "ziprecruiter.com", "hotjobs.com", "snagajob.com", "usajobs.gov", "jobs.com", "rozee.pk", "mustakbil.com")
CLOUD = ("dropbox.com", "drive.google.com", "onedrive.live.com", "box.com", "mega.nz", "mega.co.nz", "mediafire.com", "4shared.com",
         "wetransfer.com", "icloud.com", "wikileaks.org")
WEBMAIL = ("mail.google.com", "gmail.com", "mail.yahoo.com", "outlook.live.com", "hotmail.com", "mail.live.com", "mail.aol.com", "proton.me", "gmx.com")
KIND = {**dict.fromkeys(JOB, "job"), **dict.fromkeys(CLOUD, "cloud"), **dict.fromkeys(WEBMAIL, "webmail")}
CHANNEL, EVENT = "Microsoft-Windows-DNS-Client/Operational", 3008

SITES, WINDOW, RATIO = 2, 60, 1.0
BASE, WEEK, RECORD, MIN_WEEK = 56, 7, 28, 5
AWAY_DAYS, AWAY_PAST, MIN_MAIN = 2, 1, 20


def enabled(path: Path = CONFIG) -> bool:
    """Only an explicit true switches it on; a missing or damaged file means off."""
    try:
        return json.loads(path.read_text(encoding="utf-8-sig")).get("enabled") is True
    except (OSError, ValueError, AttributeError):
        return False


def pattern() -> str:
    return r"(?i)(^|\.)(" + "|".join(re.escape(d) for d in KIND) + r")\.?$"


_LIST = re.compile(pattern())


def listed(name: Any) -> Optional[str]:
    """The list entry a queried name belongs to, else None. The full name (which can hold more detail) is never returned."""
    m = _LIST.search(str(name or "").strip())
    return m.group(2).lower() if m else None


def winlogbeat_filter() -> str:
    """The block for winlogbeat.yml. It is only printed; nothing here edits that file."""
    return f"""  - name: {CHANNEL}
    event_id: {EVENT}
    ignore_older: 1h
    processors:
      - drop_event.when.not.regexp:
          winlog.event_data.QueryName: '{pattern()}'
      - drop_fields:
          fields: ["message", "event.original", "winlog.event_data.QueryResults", "winlog.event_data.QueryOptions"]
          ignore_missing: true
"""


def day_rows(events: Iterable[Tuple[str, date, Any]]) -> Dict[str, Dict[date, Set[str]]]:
    """(account, local day, queried name) -> account -> day -> list entries. No time of day, no count, no other name."""
    out: Dict[str, Dict[date, Set[str]]] = {}
    for user, day, name in events:
        d = listed(name)
        if d:
            out.setdefault(user, {}).setdefault(day, set()).add(d)
    return out


def job_usb(sites: Dict[date, Set[str]], plugs: Dict[date, int], first: date) -> List[Dict[str, Any]]:
    """One user. first: first day on which both signs were recorded. One alert per WINDOW days, never for one sign alone."""
    s = {d.toordinal(): {x for x in v if KIND.get(x) == "job"} for d, v in sites.items()}
    p, f = {d.toordinal(): n for d, n in plugs.items() if n}, first.toordinal()
    signs = []
    for d in sorted(k for k, v in s.items() if v):
        a = d - WEEK + 1
        if a - f >= RECORD:
            week = set().union(*(s.get(x, ()) for x in range(a, d + 1)))
            new = week - set().union(*(s.get(x, ()) for x in range(a - BASE, a)))
            if len(new) >= SITES:
                signs.append((d, len(new)))
    out: List[Dict[str, Any]] = []
    for d in sorted(p):
        i = bisect_left(signs, (d + 1, 0)) - 1
        if i < 0 or d - signs[i][0] > WINDOW or (out and d - out[-1]["day"] <= WINDOW):
            continue
        a = d - WEEK + 1
        start = max(f, a - BASE)
        if a - start < RECORD:
            continue
        week, own = sum(p.get(x, 0) for x in range(a, d + 1)), sum(p.get(x, 0) for x in range(start, a)) / ((a - start) / 7)
        if week >= MIN_WEEK and week >= RATIO * own:
            out.append({"day": d, "date": date.fromordinal(d).isoformat(), "new_sites": signs[i][1], "week": week, "own_week": round(own, 1)})
    return out


def away(days: Iterable[date]) -> List[date]:
    """days: local days on which a visiting account opened webmail or cloud storage here"""
    ds, out = sorted({d.toordinal() for d in days}), []
    for d in ds:
        if (sum(d - 30 < x <= d for x in ds) >= AWAY_DAYS and sum(d - 120 < x <= d - 30 for x in ds) <= AWAY_PAST
                and not (out and d - out[-1] < 30)):
            out.append(d)
    return [date.fromordinal(d) for d in out]


def visitor_days(sites: Dict[date, Set[str]], own_logons: List[date], other_logons: List[List[date]]) -> List[date]:
    """Days with webmail or cloud storage on which another account is the main one: at least MIN_MAIN earlier logon days and more than
    this account. Logon days in order."""
    out = []
    for d, names in sorted(sites.items()):
        main = max((bisect_left(x, d) for x in other_logons), default=0)
        if main >= MIN_MAIN and main > bisect_left(own_logons, d) and any(KIND.get(n) in ("cloud", "webmail") for n in names):
            out.append(d)
    return out


if __name__ == "__main__":
    print(f"# web signs are {'ON' if enabled() else 'OFF'}; block for winlogbeat.yml (not applied):\n{winlogbeat_filter()}")
