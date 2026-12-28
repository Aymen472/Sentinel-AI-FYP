"""Live file rules (slow_theft.judge_files, kind "read") on hashed paths, and the six counts the candidate rules use.

One user is by_day[day number][clock hour] = {path hash}. parent maps a path hash to the hash of its folder. Day number = days
since 1970-01-01 in local time. test_engine.py compares judge_live with the deployed slow_theft.judge_files."""
import sys
from pathlib import Path
from zoneinfo import ZoneInfo
from datetime import datetime, timezone

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from slow_theft import DAY_LIMIT, MIN_NEW_TODAY, WEEK_DAYS, WEEK_LIMIT, own_limit  # noqa: E402
from live_rules import MIN_PROTECTED  # noqa: E402

HOUR, DAY, WEEK = MIN_PROTECTED, DAY_LIMIT["read"], WEEK_LIMIT["read"]
NEW_DAYS = 30
FEATURES = ("all_hour", "all_day", "all_week", "new_hour", "new_day", "new_week")
TZ = ZoneInfo("Europe/Vienna")


def local_hours(sec: np.ndarray) -> np.ndarray:
    """UTC seconds -> clock hours since 1970 in local time."""
    h = sec // 3600
    u = np.unique(h)
    off = np.array([int(datetime.fromtimestamp(int(x) * 3600, timezone.utc).astimezone(TZ).utcoffset().total_seconds()) // 3600 for x in u])
    return h + off[np.searchsorted(u, h)]


def files_only(s: set, parent: dict) -> set:
    return s - {parent[x] for x in s}


def judge_live(by_day: dict, parent: dict, rows: dict, days) -> None:
    """Add rows[day] = (slow day count, slow week count, bulk hour, fired) for the given days in order; earlier rows must exist."""
    for day in days:
        hours = by_day[day]
        slow = _slow(hours, parent)
        n_day, bulk = len(files_only(slow, parent)), any(len(files_only(s, parent)) >= HOUR for s in hours.values())
        before = [r for d, r in rows.items() if d < day]
        quiet = [r for r in before if not r[3] and not r[2]]
        lim_d, lim_w = own_limit(DAY, [r[0] for r in quiet], len(before)), own_limit(WEEK, [r[1] for r in quiet], len(before))
        week, seen = set(slow), set()
        for d in range(day - WEEK_DAYS + 1, day):
            if d in by_day:
                seen = seen.union(*by_day[d].values())
                if d not in rows or rows[d][3] != "day":
                    week |= _slow(by_day[d], parent)
        n_week, new = len(files_only(week, parent)), len(files_only(slow, parent) - seen)
        rows[day] = (n_day, n_week, bulk, "day" if n_day >= lim_d else ("week" if n_week >= lim_w and new >= MIN_NEW_TODAY else None))


def _slow(hours: dict, parent: dict) -> set:
    return set().union(*(s for s in hours.values() if len(files_only(s, parent)) < HOUR))


def counts(by_day: dict, parent: dict, days, last_open=None) -> list:
    """FEATURES for each of the given days."""
    out, new_of = [], {}

    def new(d):  # new files of a day per hour, and in the whole day
        if d not in new_of:
            old = set().union(*(s for b in range(d - NEW_DAYS, d) if b in by_day for s in by_day[b].values()))
            new_of[d] = (max(len(files_only(s, parent) - old) for s in by_day[d].values()),
                         files_only(set().union(*by_day[d].values()), parent) - old)
        return new_of[d]
    for d in days:
        back = [b for b in range(d - WEEK_DAYS + 1, d + 1) if b in by_day]
        whole = set().union(*by_day[d].values())
        out.append((max(len(files_only(s, parent)) for s in by_day[d].values()), len(files_only(whole, parent)),
                    len(files_only(set().union(*(s for b in back for s in by_day[b].values())), parent)),
                    new(d)[0], len(new(d)[1]), len(set().union(*(new(b)[1] for b in back)))))
    return out


def load(path: Path):
    """Yield (user number, by_day, parent) for one partition file."""
    a = np.fromfile(path, dtype=np.int64).reshape(-1, 4)
    a[:, 1] = local_hours(a[:, 1])
    a = a[np.lexsort((a[:, 2], a[:, 1], a[:, 0]))]
    keep = np.ones(len(a), bool)
    keep[1:] = (a[1:, :3] != a[:-1, :3]).any(1)
    a = a[keep]
    cut = np.flatnonzero(np.diff(a[:, 0])) + 1
    for part in np.split(a, cut) if len(a) else []:
        by_day, hours = {}, part[:, 1]
        hcut = np.flatnonzero(np.diff(hours)) + 1
        starts = np.r_[0, hcut]
        for s, g in zip(starts, np.split(part[:, 2], hcut)):
            h = int(hours[s])
            by_day.setdefault(h // 24, {})[h] = set(g.tolist())
        yield int(part[0, 0]), by_day, dict(zip(part[:, 2].tolist(), part[:, 3].tolist()))


def service_like(by_day: dict) -> bool:
    busy = sum(len(h) >= 18 for h in by_day.values())
    return busy >= 3 and busy >= 0.10 * len(by_day)
