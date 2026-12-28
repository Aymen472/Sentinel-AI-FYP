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


def judge_live(by_day: dict, parent: dict, rows: dict, days, cache=None) -> None:
    """Add rows[day] = (slow day count, slow week count, bulk hour, fired) for the given days in order. rows may only hold days
    before the first of them. cache keeps per-day sets between calls with the same by_day."""
    cache = {} if cache is None else cache

    def day_sets(d):  # (slow files, all files, a bulk hour)
        if d not in cache:
            slow, whole, bulk = set(), set(), False
            for s in by_day[d].values():
                whole |= s
                if len(files_only(s, parent)) < HOUR:
                    slow |= s
                else:
                    bulk = True
            cache[d] = (slow, whole, bulk)
        return cache[d]
    quiet = [r for r in rows.values() if not r[3] and not r[2]]
    top = [max((r[0] for r in quiet), default=None), max((r[1] for r in quiet), default=None)]
    for day in days:
        slow, _, bulk = day_sets(day)
        lim_d, lim_w = (own_limit(fixed, [] if t is None else [t], len(rows)) for fixed, t in ((DAY, top[0]), (WEEK, top[1])))
        week, seen = set(slow), set()
        for d in range(day - WEEK_DAYS + 1, day):
            if d in by_day:
                other, whole, _ = day_sets(d)
                seen |= whole
                if d not in rows or rows[d][3] != "day":
                    week |= other
        n_day, n_week, new = len(files_only(slow, parent)), len(files_only(week, parent)), len(files_only(slow, parent) - seen)
        fired = "day" if n_day >= lim_d else ("week" if n_week >= lim_w and new >= MIN_NEW_TODAY else None)
        rows[day] = (n_day, n_week, bulk, fired)
        if not fired and not bulk:
            top = [n_day if top[0] is None else max(top[0], n_day), n_week if top[1] is None else max(top[1], n_week)]


class Counts:
    """FEATURES of one user. Added theft files are new, unique and no folders, so they simply add to every count."""

    def __init__(self, by_day: dict, parent: dict):
        self.by_day, self.parent, self.hours, self.new, self.whole = by_day, parent, {}, {}, {}
        last = {}
        for d in sorted(by_day):
            per_hour, whole = {}, set()
            for h, s in by_day[d].items():
                f = files_only(s, parent)
                per_hour[h] = (len(f), sum(last.get(x, -10**9) < d - NEW_DAYS for x in f))
                whole |= s
            self.hours[d], self.whole[d] = per_hour, whole
            self.new[d] = {x for x in files_only(whole, parent) if last.get(x, -10**9) < d - NEW_DAYS}
            last.update(dict.fromkeys(whole, d))

    def row(self, d: int, added: dict = {}) -> tuple:
        """added[day][clock hour] = number of theft files."""
        real, extra = self.hours.get(d, {}), added.get(d, {})
        hour = [max((real.get(h, (0, 0))[i] + extra.get(h, 0) for h in {*real, *extra}), default=0) for i in (0, 1)]
        n_day = sum(extra.values())
        back = range(d - WEEK_DAYS + 1, d + 1)
        n_week = sum(sum(added[b].values()) for b in back if b in added)
        days = [b for b in back if b in self.whole]
        return (hour[0], len(files_only(self.whole.get(d, set()), self.parent)) + n_day,
                len(files_only(set().union(*(self.whole[b] for b in days)), self.parent)) + n_week,
                hour[1], len(self.new.get(d, ())) + n_day, len(set().union(*(self.new[b] for b in days))) + n_week)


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
