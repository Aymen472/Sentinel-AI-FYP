"""Per user-day counts, unchanged live rules, and simulated theft for one half.   python score.py <A|B> <work dir>
Half B needs a committed freeze.json (protocol). Writes <work dir>/scored_<half>.npz; no names leave the machine."""
import json
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

import engine as en
from extract import PARTS, half

HERE, SEED = Path(__file__).resolve().parent, 20261228
TYPES = ("bulk_30", "bulk_100", "slow_6h", "slow_15", "slow_25", "slow_40")
QS, KEEP = (0.9, 1.0), 60
CODE = {None: 0, "hour": 1, "day": 2, "week": 3}


def weekday(d: int) -> int:
    return (d + 3) % 7  # 1970-01-01 was a Thursday; 0 = Monday


def plan(kind: str, day: int, u: float) -> dict:
    """added[day][clock hour] = files"""
    if kind.startswith("bulk"):
        return {day: {day * 24 + 9 + int(u * 9): int(kind[5:])}}
    if kind == "slow_6h":
        return {day: {day * 24 + 9 + int(u * 4) + i: 10 for i in range(6)}}
    n, days = int(kind[5:]), []
    while len(days) < 10:
        if weekday(day) < 5:
            days.append(day)
        day += 1
    return {d: {d * 24 + 9 + i: n // 8 + (i < n % 8) for i in range(8)} for d in days}


def quantiles(past: list) -> list:
    """q-quantiles (upper value) of the last KEEP rows, for every feature."""
    if not past:
        return [0] * (len(QS) * len(en.FEATURES))
    v = np.sort(np.array(past[-KEEP:]), axis=0)
    return np.concatenate([v[int(np.ceil(q * (len(v) - 1)))] for q in QS]).tolist()


def score_user(by_day: dict, parent: dict, draws) -> tuple:
    days, cache, rows = sorted(by_day), {}, {}
    en.judge_live(by_day, parent, rows, days, cache)
    c = en.Counts(by_day, parent)
    feats = [c.row(d) for d in days]
    base = [(d, i, 1 if rows[d][2] else CODE[rows[d][3]], *feats[i], *quantiles(feats[max(0, i - KEEP):i])) for i, d in enumerate(days)]
    index, attacks = {d: i for i, d in enumerate(days)}, []
    for t, (u, v) in enumerate(draws):
        at = int(u * len(days))
        added = plan(TYPES[t], days[at], v)
        first, last = min(added), max(added)
        at = sum(d < first for d in days)
        real = {d: by_day[d] for d in days if first - en.WEEK_DAYS < d <= last}
        both, par, k = dict(real), dict(parent), -2
        for d, hours in added.items():
            both[d] = dict(both.get(d, {}))
            for h, n in hours.items():
                both[d][h] = both[d].get(h, set()) | set(range(k - n, k))
                par.update(dict.fromkeys(range(k - n, k), -1))
                k -= n
        judged = {d: rows[d] for d in days if d < first}
        sets = {d: cache[d] for d in real if d not in added}
        span = [d for d in sorted(both) if d >= first]
        en.judge_live(both, par, judged, span, sets)
        past = feats[max(0, at - KEEP):at]
        for d in span:
            f = c.row(d, added) if d in added or any(b in added for b in range(d - 6, d)) else feats[index[d]]
            if d in added:
                attacks.append((t, sorted(added).index(d), at + len(past) - min(at, KEEP), index.get(d, -1),
                                1 if judged[d][2] else CODE[judged[d][3]], *f, *quantiles(past)))
            past.append(f)
    return base, attacks


def main(which: str, work: str) -> None:
    work, t0 = Path(work), time.time()
    if which == "B":
        rel = "phase-4/research/real_file_use_v1/freeze.json"
        root = HERE.parents[2]
        clean = subprocess.run(["git", "diff", "--quiet", "HEAD", "--", rel], cwd=root).returncode == 0
        known = subprocess.run(["git", "cat-file", "-e", f"HEAD:{rel}"], cwd=root, capture_output=True).returncode == 0
        if not (clean and known) or (work / "scored_B.npz").exists():
            sys.exit("half B: freeze.json is not committed, or B was already scored")
    names = json.loads((work / "users.json").read_text(encoding="utf-8"))
    mine = sorted((u, i) for i, u in enumerate(names) if half(u) == which)
    draws = dict(zip((i for _, i in mine), np.random.default_rng(SEED).random((len(mine), len(TYPES), 2))))
    base, attacks, service, n_base = [], [], [], 0
    for p in range(PARTS):
        for user, by_day, parent in en.load(work / f"{which}{p:02d}.bin"):
            b, a = score_user(by_day, parent, draws[user])
            base.append(np.array([(user, *r) for r in b], dtype=np.int32))
            a = np.array([(user, *r) for r in a], dtype=np.int32)
            a[:, 4] = np.where(a[:, 4] >= 0, a[:, 4] + n_base, -1)  # row of the same day without theft
            attacks.append(a)
            n_base += len(b)
            if en.service_like(by_day):
                service.append(user)
        print(f"part {p + 1}/{PARTS} {time.time() - t0:.0f}s users {len(base)}", flush=True)
    np.savez_compressed(work / f"scored_{which}.npz", base=np.concatenate(base), attacks=np.concatenate(attacks), service=np.array(service))


if __name__ == "__main__":
    main(*sys.argv[1:3])
