"""Numbers from scored_<half>.npz.

  python analyse.py live <A|B> <work>      unchanged live rules
  python analyse.py grid <work>            candidate grid of the protocol, half A only
  python analyse.py final <A|B> <work>     live rules and the frozen rules of freeze.json, with 95% user-bootstrap intervals"""
import itertools
import json
import sys
from pathlib import Path

import numpy as np

from score import KEEP, QS, TYPES, weekday

FIXED, MIN_DAYS = np.array([20, 40, 60]), 10
GRID = {"count": ["all", "new"], "q": [0.9, 1.0], "k": [1.5, 2, 3], "m": [1, 1.5, 2, 3], "c": [3, 5, 10], "s": [1, 2, 3, 5]}


class Half:
    def __init__(self, which: str, work: str, with_service: bool = False):
        z = np.load(Path(work) / f"scored_{which}.npz")
        self.base, self.att, self.service = z["base"], z["attacks"], z["service"]
        self.b_ok = np.ones(len(self.base), bool) if with_service else ~np.isin(self.base[:, 0], self.service)
        self.a_ok = np.ones(len(self.att), bool) if with_service else ~np.isin(self.att[:, 0], self.service)
        self.live_b, self.live_a = self.base[:, 3] > 0, self.att[:, 5] > 0

    def candidate(self, p: dict):
        """Alert per base row and per attack row."""
        def fire(f, q, n):
            i = (0 if p["count"] == "all" else 3) + np.arange(3)
            floor = p["m"] * FIXED
            limit = np.clip(p["k"] * q[:, 6 * QS.index(p["q"]) + i], floor, p["c"] * floor)
            return (f[:, i] >= np.where((n >= MIN_DAYS)[:, None], np.ceil(limit), p["s"] * floor)).any(1)
        return (fire(self.base[:, 4:10], self.base[:, 10:22], self.base[:, 2]), fire(self.att[:, 6:12], self.att[:, 12:24], self.att[:, 3]))

    def per_user(self, fb, fa) -> dict:
        """Per account: days, alerts, weekday alerts, present weekdays, early days and alerts; caught, delay, chance per type."""
        b, fb = self.base[self.b_ok], fb[self.b_ok]
        users, u = np.unique(b[:, 0], return_inverse=True)
        n, count = len(users), lambda w: np.bincount(u, w, len(users))
        first, last = np.full(n, 10**9), np.zeros(n, int)
        np.minimum.at(first, u, b[:, 1])
        np.maximum.at(last, u, b[:, 1])
        present = np.array([np.busday_count(np.datetime64(int(x), "D"), np.datetime64(int(y) + 1, "D")) for x, y in zip(first, last)])
        early = b[:, 2] < MIN_DAYS
        out = {"users": users, "days": count(None), "alerts": count(fb * 1.0), "work_alerts": count(fb * (weekday(b[:, 1]) < 5) * 1.0),
               "present": present, "early_days": count(early * 1.0), "early_alerts": count((early & fb) * 1.0)}
        a = self.att[self.a_ok]
        hit, chance = fa[self.a_ok], np.where(a[:, 4] >= 0, self.fb_all(fb)[a[:, 4]], False)
        at, key = np.searchsorted(users, a[:, 0]), a[:, 1]
        caught, delay = np.zeros((n, len(TYPES)), bool), np.full((n, len(TYPES)), 99)
        luck, history = np.zeros((n, len(TYPES)), bool), np.zeros((n, len(TYPES)), int)
        np.logical_or.at(caught, (at, key), hit)
        np.logical_or.at(luck, (at, key), chance)
        np.minimum.at(delay, (at[hit], key[hit]), a[hit, 2])
        start = a[:, 2] == 0
        history[at[start], key[start]] = a[start, 3]
        return {**out, "caught": caught, "delay": delay, "luck": luck, "history": history}

    def fb_all(self, fb):
        full = np.zeros(len(self.base), bool)
        full[np.flatnonzero(self.b_ok)] = fb
        return full


def rates(r: dict, w=None) -> dict:
    w = np.ones(len(r["users"])) if w is None else w
    s = lambda k: float((w * r[k]).sum())  # noqa: E731
    return {"false_alarm_pct": 100 * s("alerts") / s("days"), "per_1000_users_per_working_day": 1000 * s("work_alerts") / s("present"),
            **{t: 100 * float((w * r["caught"][:, i]).sum() / w.sum()) for i, t in enumerate(TYPES)}}


def describe(r: dict, boot: int = 0) -> dict:
    out = {"accounts": len(r["users"]), "user_days": int(r["days"].sum()), "alert_days": int(r["alerts"].sum()), **rates(r)}
    late_days, late_alerts = r["days"] - r["early_days"], r["alerts"] - r["early_alerts"]
    out.update(first_10_days_pct=100 * r["early_alerts"].sum() / max(1, r["early_days"].sum()), later_days_pct=100 * late_alerts.sum() / max(1, late_days.sum()),
               accounts_with_an_alert_pct=100 * float((r["alerts"] > 0).mean()))
    out["share_of_alerts_from_top_5pct_accounts"] = 100 * float(np.sort(r["alerts"])[::-1][:max(1, len(r["users"]) // 20)].sum() / max(1, r["alerts"].sum()))
    for i, t in enumerate(TYPES):
        c, h = r["caught"][:, i], r["history"][:, i] >= MIN_DAYS
        quiet = ~r["luck"][:, i]
        out[t + "_detail"] = {"caught_by_the_attack_pct": 100 * float(c[quiet].mean()), "under_10_days_history_pct": 100 * float(c[~h].mean()) if (~h).any() else None,
                              "10_or_more_pct": 100 * float(c[h].mean()) if h.any() else None, "median_delay_days": float(np.median(r["delay"][c, i])) if c.any() else None}
    if boot:
        rng = np.random.default_rng(1)
        runs = [rates(r, np.bincount(rng.integers(0, len(r["users"]), len(r["users"])), minlength=len(r["users"]))) for _ in range(boot)]
        out["ci95"] = {k: np.percentile([x[k] for x in runs], [2.5, 97.5]).round(3).tolist() for k in runs[0]}
    return out


def short(x):
    return json.loads(json.dumps(x), parse_float=lambda v: round(float(v), 3))


def grid(work: str, limit: float = 0.40) -> None:
    h = Half("A", work)
    live = rates(h.per_user(h.live_b, h.live_a))
    rows = []
    for v in itertools.product(*GRID.values()):
        p = dict(zip(GRID, v))
        r = rates(h.per_user(*h.candidate(p)))
        ok = r["false_alarm_pct"] <= limit and all(r[t] >= live[t] - 5 for t in ("bulk_30", "bulk_100"))
        rows.append({**p, "ok": ok, "mean_detection": float(np.mean([r[t] for t in TYPES])), **r})
    rows.sort(key=lambda r: (-r["ok"], -r["mean_detection"], r["false_alarm_pct"], r["c"] * r["m"]))
    (Path(work) / "grid_A.json").write_text(json.dumps(short(rows), indent=0), encoding="utf-8")
    print("live", short(live), "\nqualify:", sum(r["ok"] for r in rows), "of", len(rows))
    for r in rows[:8]:
        print(short(r))
    print("closest on false alarms:")
    for r in sorted(rows, key=lambda r: r["false_alarm_pct"])[:4]:
        print(short(r))
    for cap in (0.4, 0.6, 1, 1.5, 2, 3):
        best = [r for r in rows if r["false_alarm_pct"] <= cap]
        if best:
            print("best at", cap, short(max(best, key=lambda r: r["mean_detection"])))


def main() -> None:
    what, *rest = sys.argv[1:]
    if what == "grid":
        return grid(rest[0])
    which, work = rest
    out = {}
    for name, svc in (("main", False), ("service_like_included", True)):
        h = Half(which, work, svc)
        out[name] = {"service_like_accounts": len(h.service), "live": describe(h.per_user(h.live_b, h.live_a), 2000 if what == "final" and not svc else 0)}
        kinds = h.base[h.b_ok, 3]
        out[name]["live"]["alert_days_by_rule"] = {k: int((kinds == i).sum()) for k, i in (("hour", 1), ("day", 2), ("week", 3))}
        if what == "final":
            p = json.loads(Path(__file__).with_name("freeze.json").read_text(encoding="utf-8"))["rules"]
            out[name]["new"] = describe(h.per_user(*h.candidate(p)), 0 if svc else 2000)
    text = json.dumps(short(out), indent=1)
    if what == "final":
        Path(__file__).with_name(f"results_{which}.json").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
