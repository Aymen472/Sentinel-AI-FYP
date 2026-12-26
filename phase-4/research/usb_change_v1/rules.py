"""Candidate USB rules 2.5: pure functions, only the past of the same user and the same PC. No model.

  visitor  a USB plug-in on a PC where the account had at most MAX_OWN earlier logon days and no earlier USB day, while another
           account had at least MIN_MAIN earlier logon days there, and the account did this on at most MAX_VISITS PCs before.
           All but the last test needs only that one PC (4624, 6416); with one PC the last test is always true.
  handoff  within DAYS days after such a first plug-in (any number of earlier visits) the visitor logs off from that PC, and
           within MINUTES another account logs on there at an hour inside its own first-to-last-event span on fewer than
           SHARE of its last 60 active days (at least 10). The alert is for the visitor, on the day of that logon. One PC is enough.
  change   one-sided CUSUM of plug-ins per active day: S = max(0, S + (x - mean) / sd - K), alert when S >= H and x > 0, then S
           starts at 0 again. mean and sd: the user's own active days in the 56 days that end 7 days before the day judged,
           sd at least 1; needs 28 days of recording and MIN_DAYS active days in that time.
"""
from __future__ import annotations

from typing import Iterable, List, Optional, Tuple

SPAN_DAYS, MIN_SPAN_DAYS = 60, 10
BASE_DAYS, GAP_DAYS, MIN_RECORD, MIN_DAYS = 56, 7, 28, 10


def visitor(own_logon_days: int, own_usb_days: int, other_max_logon_days: int, earlier_visits: int,
            max_own: int, min_main: int, max_visits: int) -> bool:
    return own_usb_days == 0 and earlier_visits <= max_visits and own_logon_days <= max_own and other_max_logon_days >= min_main


def span_share(hour: int, spans: List[Tuple[int, int]]) -> Optional[float]:
    """spans: (first, last) active hour of the account's earlier active days, in order; None with too few days"""
    past = spans[-SPAN_DAYS:]
    return sum(a <= hour <= b for a, b in past) / len(past) if len(past) >= MIN_SPAN_DAYS else None


def handoff(days_after: int, gap_seconds: int, share: Optional[float], days: int, minutes: int, limit: float) -> bool:
    """days_after: from the plug-in to the other account's logon; gap: from the visitor's last logoff before that logon."""
    return 0 <= days_after <= days and 0 <= gap_seconds <= 60 * minutes and share is not None and share < limit


def z_values(series: List[Tuple[int, int]]) -> List[Tuple[int, int, float]]:
    """series: (day number, plug-ins) of every active day, in order -> (day, plug-ins, z) for days with enough history."""
    out, lo, hi, n, s, q = [], 0, 0, 0, 0, 0
    first = series[0][0] if series else 0
    for d, x in series:
        while hi < len(series) and series[hi][0] < d - GAP_DAYS + 1:
            v = series[hi][1]; n += 1; s += v; q += v * v; hi += 1  # noqa: E702
        while lo < hi and series[lo][0] < d - GAP_DAYS + 1 - BASE_DAYS:
            v = series[lo][1]; n -= 1; s -= v; q -= v * v; lo += 1  # noqa: E702
        if d - GAP_DAYS + 1 - first >= MIN_RECORD and n >= MIN_DAYS:
            mean = s / n
            out.append((d, x, (x - mean) / max(1.0, (q / n - mean * mean) ** 0.5)))
    return out


def change_days(z: Iterable[Tuple[int, int, float]], k: float, h: float) -> List[int]:
    out, c = [], 0.0
    for d, x, v in z:
        c = max(0.0, c + v - k)
        if x and c >= h:
            out.append(d)
            c = 0.0
    return out
