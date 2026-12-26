"""Candidate rules with web and mail signs. Pure functions; only the past of the same user (and PC). No model.

  job_usb   sign 1: within 7 days the user visited at least SITES job sites of the fixed list that they had not visited in the 56 days before
            (at least 28 days of recording before those 7 days). Sign 2: within WINDOW days after it a USB plug-in, with at least 5 plug-ins
            in 7 days, and at least RATIO x the user's own weekly mean of the 56 days before the 7 days (RATIO 0: no comparison).
            One alert per WINDOW days. Neither sign alone gives an alert.
  away_mail the account sends mail with attachments to an outside address from a PC where another account has at least 20 earlier logon
            days and more than this account. Alert on a day with such mail when there were at least DAYS such days in the last 30 days, and
            in the 90 days before those 30 at most PAST. One alert per 30 days.
"""
from __future__ import annotations

from bisect import bisect_left
from typing import Dict, List

BASE, WEEK, RECORD, MIN_WEEK, MIN_MAIN = 56, 7, 28, 5, 20


def new_site_days(sites: Dict[int, set], first: int, need: int) -> List[int]:
    """sites: day -> job sites visited; first: first recorded day -> days on which sign 1 is true"""
    out = []
    for d in sorted(sites):
        if d - WEEK + 1 - first < RECORD:
            continue
        week = set().union(*(sites.get(x, ()) for x in range(d - WEEK + 1, d + 1)))
        if len(week) >= need:
            before = set().union(*(sites.get(x, ()) for x in range(d - WEEK + 1 - BASE, d - WEEK + 1)))
            if len(week - before) >= need:
                out.append(d)
    return out


def job_usb(signs: List[int], plugs: Dict[int, int], first: int, window: int, ratio: float) -> List[int]:
    out: List[int] = []
    for d in sorted(plugs):
        i = bisect_left(signs, d + 1) - 1
        if i < 0 or d - signs[i] > window or (out and d - out[-1] <= window):
            continue
        week = sum(plugs.get(x, 0) for x in range(d - WEEK + 1, d + 1))
        start = d - WEEK + 1
        base = max(first, start - BASE)
        own = sum(plugs.get(x, 0) for x in range(base, start)) / ((start - base) / 7) if start - base >= RECORD else None
        if week >= MIN_WEEK and own is not None and week >= ratio * own:
            out.append(d)
    return out


def away(own_days: int, other_days: int) -> bool:
    return other_days >= MIN_MAIN and other_days > own_days


def away_mail(days: List[int], need: int, past: int) -> List[int]:
    """days: distinct days with such mail, in order"""
    out: List[int] = []
    for d in days:
        now = sum(d - 30 < x <= d for x in days)
        before = sum(d - 120 < x <= d - 30 for x in days)
        if now >= need and before <= past and not (out and d - out[-1] < 30):
            out.append(d)
    return out
