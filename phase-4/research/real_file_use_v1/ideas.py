"""Extra ideas on half A after no setting of the protocol grid qualified.   python ideas.py <A|B> <work>   -> ideas_<half>.npz

Counts per user-day and per attack day, for the clock hour, the day and 7 days:
  new        files not opened by this user in the 30 days before (as in the protocol)
  foreign    new files that this user did not create, write or rename up to the end of that clock hour
Added theft files are foreign."""
import json
import sys
from pathlib import Path

import numpy as np

import engine as en
from extract import PARTS, half
from score import KEEP, SEED, TYPES, plan, quantiles

NAMES = ("new", "foreign")


def writes(path: Path) -> dict:
    """user -> {path hash: first clock hour (local) it was written}"""
    a = np.fromfile(path, dtype=np.int64).reshape(-1, 4)
    a[:, 1] = en.local_hours(a[:, 1])
    a = a[np.lexsort((a[:, 1], a[:, 2], a[:, 0]))]
    keep = np.ones(len(a), bool)
    keep[1:] = (a[1:, [0, 2]] != a[:-1, [0, 2]]).any(1)
    out = {}
    for u, h, p in a[keep][:, :3].tolist():
        out.setdefault(u, {})[p] = h
    return out


def per_day(by_day: dict, parent: dict, own: dict) -> dict:
    """day -> (per clock hour (new, foreign), new files of the day, foreign files of the day)"""
    last, out, never = {}, {}, -10**9
    for d in sorted(by_day):
        hours, whole, foreign = {}, set(), set()
        for h, s in by_day[d].items():
            f = {x for x in en.files_only(s, parent) if last.get(x, never) < d - en.NEW_DAYS}
            g = {x for x in f if own.get(x, 10**9) > h}
            hours[h] = (len(f), len(g))
            whole |= f
            foreign |= g
        out[d] = (hours, len(whole), len(foreign))
        for s in by_day[d].values():
            last.update(dict.fromkeys(s, d))
    return out


def row(t: dict, d: int, added: dict) -> tuple:
    real, extra = t.get(d, ({}, 0, 0)), added.get(d, {})
    out = []
    for i in (0, 1):
        hour = max((real[0].get(h, (0, 0))[i] + extra.get(h, 0) for h in {*real[0], *extra}), default=0)
        week = sum(t[b][1 + i] for b in range(d - 6, d + 1) if b in t) + sum(sum(added[b].values()) for b in range(d - 6, d + 1) if b in added)
        out += [hour, real[1 + i] + sum(extra.values()), week]
    return tuple(out)


def main(which: str, work: str) -> None:
    work = Path(work)
    if which != "A":
        sys.exit("half A only: this idea was not frozen")
    names = json.loads((work / "users.json").read_text(encoding="utf-8"))
    mine = sorted((u, i) for i, u in enumerate(names) if half(u) == which)
    draws = dict(zip((i for _, i in mine), np.random.default_rng(SEED).random((len(mine), len(TYPES), 2))))
    base, attacks, n_base = [], [], 0
    for p in range(PARTS):
        own = writes(work / f"W_{which}{p:02d}.bin")
        for user, by_day, parent in en.load(work / f"{which}{p:02d}.bin"):
            t, days = per_day(by_day, parent, own.get(user, {})), sorted(by_day)
            f = [row(t, d, {}) for d in days]
            index = {d: i for i, d in enumerate(days)}
            base += [(user, d, i, *f[i], *quantiles(f[max(0, i - KEEP):i])) if i else (user, d, 0, *f[0], *[0] * 12) for i, d in enumerate(days)]
            for k, (u, v) in enumerate(draws[user]):
                added = plan(TYPES[k], days[int(u * len(days))], v)
                first, end = min(added), max(added)
                at = sum(d < first for d in days)
                past, n = f[max(0, at - KEEP):at], at
                for d in sorted({*added, *(x for x in days if first <= x <= end)}):
                    r = row(t, d, added)
                    if d in added:
                        attacks.append((user, k, sorted(added).index(d), n, n_base + index[d] if d in index else -1, *r,
                                        *(quantiles(past) if past else [0] * 12)))
                    past.append(r)
                    n += 1
            n_base = len(base)
    np.savez_compressed(work / f"ideas_{which}.npz", base=np.array(base, dtype=np.int64), attacks=np.array(attacks, dtype=np.int64))


if __name__ == "__main__":
    main(*sys.argv[1:3])
