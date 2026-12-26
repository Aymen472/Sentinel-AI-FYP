"""USB rules 2.4 and the candidates of 2.5 on a CERT release.

  study.py tune     CERT r4.2, all users (design data): the grid -> tuning.json
  study.py design   CERT r4.2 with the limits of protocol.json -> design_r42.json
  study.py fresh    CERT r5.2 with the same limits, once: needs the frozen protocol.json (sha256) -> fresh_r52.json
"""
from __future__ import annotations

import bisect
import csv
import hashlib
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "slow_theft_v1"), str(HERE), str(HERE.parents[1] / "src")]
import events as E  # noqa: E402
import rules as R  # noqa: E402
import usb_behaviour as live  # noqa: E402
import usb_new_behaviour as old  # noqa: E402

DATA = HERE.parents[1] / "data"
ANSWERS = DATA / "cert_r42" / "answers" / "answers"
num = lambda s: (datetime.strptime(s[:10], "%m/%d/%Y") - E.T0).days  # noqa: E731


def load_answers(release: str):
    """insider -> scenario, first and last malicious day, days with a malicious USB connect; and (user, day) of every malicious row"""
    ins, bad = {}, set()
    for folder in sorted(p for p in ANSWERS.glob(f"{release}-*") if p.is_dir()):
        for f in sorted(folder.glob("*.csv")):
            who, days, usb = f.stem.split("-")[-1], [], []
            for r in csv.reader(open(f, encoding="utf-8", errors="replace")):
                d = num(r[2])
                bad.add((r[3], d))
                if r[3] == who:
                    days.append(d)
                    if r[0] == "device" and "connect" in (c.strip().lower() for c in r[5:7]):  # r5.2 has one more column
                        usb.append(d)
            assert who not in ins
            ins[who] = {"scenario": int(folder.name.split("-")[-1]), "first": min(days), "last": max(days), "usb": sorted(set(usb))}
    return ins, bad


class Release:
    def __init__(self, npz: Path):
        z = np.load(npz)
        self.names, self.u, self.pc, self.t, self.kind = [str(x) for x in z["users"]], z["user"], z["pc"], z["t"], z["kind"]
        u, t = self.u, self.t
        self.day, self.hour = t // 86400, t % 86400 // 3600
        cut = np.searchsorted(u, np.arange(len(self.names) + 1))
        self.rows = {n: slice(cut[i], cut[i + 1]) for i, n in enumerate(self.names)}
        self.first, self.last = int(self.day.min()), int(self.day.max())
        self.active = {n: np.unique(self.day[s]) for n, s in self.rows.items()}
        self.logons, self.usb = defaultdict(dict), defaultdict(list)  # logons[pc][user] = sorted days
        for n, s in self.rows.items():
            for kind, add in ((E.LOGON, self._logon), (E.CONNECT, self._usb)):
                m = self.kind[s] == kind
                pairs = np.unique(np.stack([self.pc[s][m].astype(np.int64), self.day[s][m].astype(np.int64)]), axis=1)
                add(n, pairs)

    def _logon(self, n, pairs):
        for p, d in pairs.T.tolist():
            self.logons[p].setdefault(n, []).append(d)

    def _usb(self, n, pairs):
        self.usb[n] = sorted((d, p) for p, d in pairs.T.tolist())

    def rules_24(self):
        """user -> days on which the live 2.4 rules fire (study code, equal to the live code by unit test)"""
        out = {}
        for n, s in self.rows.items():
            table = {}
            m = self.kind[s] == E.CONNECT
            if not m.any():
                continue
            for d, h in set(zip(self.day[s].tolist(), self.hour[s].tolist())):
                table.setdefault(str((E.T0 + timedelta(days=d)).date()), {}).setdefault("log", {})[str(h)] = 1
            for (d, h), c in Counter(zip(self.day[s][m].tolist(), self.hour[s][m].tolist())).items():
                table[str((E.T0 + timedelta(days=d)).date())].setdefault("usb", {})[str(h)] = c
            out[n] = {"odd_hour": [], "rate": []}
            for d, f in old.features(table).items():
                k = (datetime.fromisoformat(d) - E.T0).days
                if old.odd_hour(f, live.SHARE, live.PRIOR):
                    out[n]["odd_hour"].append(k)
                if old.rate(f, live.FACTOR, live.FLOOR):
                    out[n]["rate"].append(k)
        return out

    def visits(self):
        """first USB day of a user on each PC, in order: (user, day, own earlier logon days there, most earlier logon days of another account there)"""
        out = []
        for n, uses in self.usb.items():
            seen = set()
            for d, p in uses:
                if p not in seen:
                    seen.add(p)
                    before = {u: bisect.bisect_left(ds, d) for u, ds in self.logons[p].items()}
                    out.append((n, d, before.pop(n, 0), max(before.values(), default=0)))
        return out

    def z(self):
        out = {}
        for n, s in self.rows.items():
            c = Counter(self.day[s][self.kind[s] == E.CONNECT].tolist())
            if c:
                out[n] = R.z_values([(d, c.get(d, 0)) for d in self.active[n].tolist()])
        return out


def first_uses(rel):
    """(user, day, pc) of the first USB day of a user on each PC"""
    for n, uses in rel.usb.items():
        seen = set()
        for d, p in uses:
            if p not in seen:
                seen.add(p)
                yield n, d, p


def handoffs(rel, max_own, min_main, max_days=7, max_minutes=60):
    """(visitor, day of the logon, days after the plug-in, seconds after the visitor's logoff, share of the other account's days at that hour)"""
    out, spans, order, number = [], {}, np.lexsort((rel.t, rel.pc)), {n: i for i, n in enumerate(rel.names)}
    pcs, t_, u_, k_, d_ = rel.pc[order], rel.t[order], rel.u[order], rel.kind[order], rel.day[order]

    def share(user, d, hour):
        if user not in spans:
            s = rel.rows[user]
            act, at = np.unique(rel.day[s], return_index=True)
            spans[user] = act.tolist(), list(zip(np.minimum.reduceat(rel.hour[s], at).tolist(), np.maximum.reduceat(rel.hour[s], at).tolist()))
        act, sp = spans[user]
        return R.span_share(hour, sp[:bisect.bisect_left(act, d)])

    for (n, d, p), (_, _, own, other) in zip(first_uses(rel), rel.visits()):
        if not R.visitor(own, 0, other, 0, max_own, min_main, 0):
            continue
        a, b = np.searchsorted(pcs, [p, p + 1])
        a, b = a + np.searchsorted(d_[a:b], [d, d + max_days + 1])
        left = None
        for t, u, k, day in zip(t_[a:b].tolist(), u_[a:b].tolist(), k_[a:b].tolist(), d_[a:b].tolist()):
            if u == number[n]:
                left = t if k == E.LOGOFF else left
            elif k == E.LOGON and left is not None and t - left <= 60 * max_minutes:
                out.append((n, day, day - d, t - left, share(rel.names[u], day, t % 86400 // 3600)))
    return out


def handoff_days(events, days, minutes, limit):
    out = defaultdict(set)
    for n, day, after, gap, share in events:
        if R.handoff(after, gap, share, days, minutes, limit):
            out[n].add(day)
    return out


def visitor_days(visits, max_own, min_main, max_visits):
    """an earlier visit is one that meets the two logon limits, whether or not it raised an alert, on an earlier day"""
    out, past = defaultdict(list), defaultdict(list)
    for n, d, own, other in visits:
        if R.visitor(own, 0, other, sum(x < d for x in past[n]), max_own, min_main, max_visits):
            out[n].append(d)
        if R.visitor(own, 0, other, 0, max_own, min_main, 0):
            past[n].append(d)
    return out


def merge(*sets):
    out = defaultdict(set)
    for s in sets:
        for n, ds in s.items():
            out[n] |= set(ds)
    return out


def wilson(k, n, z=1.959964):
    if not n:
        return None
    p, c = k / n, 1 + z * z / n
    m, w = (p + z * z / (2 * n)) / c, z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5 / c
    return [round(max(0, m - w), 5), round(min(1, m + w), 5)]


def score(rel, ins, bad, hits, full=False):
    """hits: user -> alert days"""
    normal = [n for n in rel.rows if n not in ins]
    n_days = sum(len(rel.active[n]) for n in normal) - sum((n, d) in bad for n in normal for d in rel.active[n].tolist())
    per = {n: sum((n, d) not in bad for d in set(hits.get(n, ()))) for n in normal}
    fa = sum(per.values())
    first = {n: min((d for d in hits.get(n, ()) if v["first"] <= d <= v["last"]), default=None) for n, v in ins.items()}
    scen = sorted({v["scenario"] for v in ins.values()})
    weekdays = int(np.busday_count(str((E.T0 + timedelta(days=rel.first)).date()), str((E.T0 + timedelta(days=rel.last + 1)).date())))
    out = {"false_alarms": fa, "normal_user_days": n_days, "false_alarm_rate": round(fa / n_days, 6),
           "alerts_per_1000_users_per_weekday": round(1000 * fa / len(normal) / weekdays, 2),
           "normal_users": len(normal), "normal_users_with_an_alarm": sum(x > 0 for x in per.values()), "by_scenario": {}}
    if full:  # users are drawn, not days: alarms of one user belong together
        rng, a = np.random.default_rng(42), np.array([[per[n], len(rel.active[n])] for n in normal])
        boot = [(lambda s: s[0] / s[1])(a[rng.integers(0, len(a), len(a))].sum(0)) for _ in range(2000)]
        out["false_alarm_rate_95"] = [round(float(x), 6) for x in np.percentile(boot, [2.5, 97.5])]
    for s in scen:
        g = [n for n, v in ins.items() if v["scenario"] == s]
        c = [n for n in g if first[n] is not None]
        b = {"caught": len(c), "insiders": len(g)}
        # not caught counts as one day after the end of the window
        b["median_days_to_first_alert"] = statistics.median((first[n] if first[n] is not None else ins[n]["last"] + 1) - ins[n]["first"] for n in g)
        if full:
            b["recall_95"] = wilson(len(c), len(g))
            for key, f in (("days_after_first_malicious_day", lambda n: first[n] - ins[n]["first"]),
                           ("days_after_first_malicious_usb", lambda n: first[n] - ins[n]["usb"][0] if ins[n]["usb"] else None),
                           ("days_left_before_last_malicious_day", lambda n: ins[n]["last"] - first[n])):
                v = [f(n) for n in c if f(n) is not None]
                b[key] = {"min": min(v), "median": statistics.median(v), "max": max(v), "n": len(v)} if v else None
        out["by_scenario"][str(s)] = b
    return (out, first) if full else out


def tune():
    rel = Release(DATA / "cert_r42" / "events.npz")
    ins, bad = load_answers("r4.2")
    r24 = {n: v["odd_hour"] + v["rate"] for n, v in rel.rules_24().items()}
    vis, z = rel.visits(), rel.z()
    slim = lambda h: (lambda s: {"rate": s["false_alarm_rate"], **{k: f"{v['caught']}/{v['insiders']} d{v['median_days_to_first_alert']}" for k, v in s["by_scenario"].items()}})(score(rel, ins, bad, h))  # noqa: E731
    out = {"rules_2_4": score(rel, ins, bad, r24), "visitor": [], "change": []}
    print("2.4", slim(r24), flush=True)
    out["handoff"] = []
    for a in (0, 2, 5):
        for m in (10, 20):
            for v in (0, 1, 3, 5, 10):
                out["visitor"].append({"max_own": a, "min_main": m, "max_visits": v, "alone": slim(visitor_days(vis, a, m, v))})
    hand = handoffs(rel, 2, 20)
    print(len(hand), 'handoff candidates', flush=True)
    for days in (1, 3, 7):
        for minutes in (15, 30, 60):
            for share in (0.05, 0.1, 0.2):
                h = handoff_days(hand, days, minutes, share)
                out["handoff"].append({"days": days, "minutes": minutes, "share": share, "alone": slim(h)})
                print(days, minutes, share, slim(h), flush=True)
    for k in (0.25, 0.5, 0.75, 1.0, 1.5):
        for H in (2, 3, 4, 5, 6, 8, 10, 15):
            h = {n: R.change_days(v, k, H) for n, v in z.items()}
            out["change"].append({"k": k, "h": H, "alone": slim(h), "with_2_4": slim(merge(r24, h))})
    (HERE / "tuning.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


def volume_days(rel, folder):
    """the live file-count rules 2.2 (hour) and 2.3 (day, week): only reported, they were not changed here"""
    import cert_eval as ce
    copies, hours = defaultdict(dict), {}
    with open(folder / "file.csv", encoding="utf-8", errors="replace", newline="") as fh:
        rd = csv.reader(fh)
        ix = {c.strip().lower(): i for i, c in enumerate(next(rd))}
        for r in rd:
            if "to_removable_media" in ix and r[ix["to_removable_media"]].strip().lower() != "true":
                continue
            h = r[ix["date"]][:13]
            if h not in hours:
                hours[h] = datetime.strptime(h, "%m/%d/%Y %H")
            t = hours[h]
            copies[r[ix["user"]]].setdefault(t.date(), {}).setdefault("usb", {}).setdefault(t, set()).add(hash(r[ix["filename"]].lower()))
    out = defaultdict(set)
    for u, by_day in copies.items():
        named = {d: {"usb": {t: {str(x) for x in v} for t, v in k["usb"].items()}} for d, k in by_day.items()}
        for (_, d), r in ce.judge({u: named}).items():
            if r["fired"] or r["hour_rule"]:
                out[u].add((datetime(d.year, d.month, d.day) - E.T0).days)
    return out


def evaluate(release, npz, folder):
    c = json.loads((HERE / "protocol.json").read_text(encoding="utf-8"))["limits"]
    v, a, g = c["visitor"], c["handoff"], c["change"]
    rel = Release(npz)
    ins, bad = load_answers(release)
    ins = {n: x for n, x in ins.items() if n in rel.rows}
    each = rel.rules_24()
    odd, rate = ({n: x[k] for n, x in each.items()} for k in ("odd_hour", "rate"))
    r24 = merge(odd, rate)
    vis = visitor_days(rel.visits(), v["max_own"], v["min_main"], v["max_visits"])
    hand = handoff_days(handoffs(rel, v["max_own"], v["min_main"]), a["days"], a["minutes"], a["share"])
    change = {n: R.change_days(z, g["k"], g["h"]) for n, z in rel.z().items()}
    vol = volume_days(rel, folder)
    sets = {"2.4": r24, "2.4 odd hour": odd, "2.4 rate": rate, "visitor": vis, "handoff": hand, "change": change,
            "visitor or handoff": merge(vis, hand), "2.4 + new": merge(r24, vis, hand, change), "2.2 and 2.3 file counts": vol,
            "all live USB rules + new": merge(vol, r24, vis, hand, change)}
    out, first = {"release": release, "users": len(rel.names), "insiders": len(ins), "rules": {}}, {}
    for name, h in sets.items():
        out["rules"][name], first[name] = score(rel, ins, bad, h, full=True)
        print(name, out["rules"][name]["false_alarm_rate"], {k: f"{x['caught']}/{x['insiders']}" for k, x in out["rules"][name]["by_scenario"].items()}, flush=True)
    rng, days = np.random.default_rng(42), {}
    g2 = [n for n, x in ins.items() if x["scenario"] == 2]
    for name in ("2.4", "2.4 + new"):
        days[name] = np.array([(first[name][n] if first[name][n] is not None else ins[n]["last"] + 1) - ins[n]["first"] for n in g2])
    draw = rng.integers(0, len(g2), (5000, len(g2)))
    diff = np.median(days["2.4"][draw], axis=1) - np.median(days["2.4 + new"][draw], axis=1)
    out["scenario_2_days_earlier"] = {"median_difference": float(np.median(days["2.4"]) - np.median(days["2.4 + new"])),
                                      "ci95": [float(x) for x in np.percentile(diff, [2.5, 97.5])]}
    b, n, s3 = out["rules"]["2.4"], out["rules"]["2.4 + new"], out["rules"]["visitor or handoff"]["by_scenario"].get("3")
    ok = n["false_alarm_rate"] <= 0.005
    e = out["scenario_2_days_earlier"]
    more = n["by_scenario"]["3"]["caught"] - b["by_scenario"]["3"]["caught"]
    out["go_live"] = {"within_budget": ok, "visitor_and_handoff": bool(ok and more >= 3 and s3["caught"] >= s3["insiders"] / 2),
                      "change": bool(ok and e["median_difference"] >= 5 and e["ci95"][0] > 0)}
    print(json.dumps({"earlier": e, "go_live": out["go_live"]}))
    return out


def design():
    out = evaluate("r4.2", DATA / "cert_r42" / "events.npz", DATA / "cert_r42" / "extracted" / "r4.2")
    (HERE / "design_r42.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


def fresh():
    sha = lambda f: hashlib.sha256((HERE / f).read_bytes()).hexdigest()  # noqa: E731
    if sha("protocol.json") != (HERE / "protocol.sha256").read_text().split()[0]:
        sys.exit("protocol.json was changed after it was frozen")
    want = json.loads((HERE / "protocol.json").read_text(encoding="utf-8"))["code_sha256"]
    if any(sha(f) != h for f, h in want.items()):
        sys.exit("the code was changed after it was frozen")
    dst = HERE / "fresh_r52.json"
    with dst.open("x") as fh:  # a second run stops here
        fh.write("{}")
    dst.write_text(json.dumps(evaluate("r5.2", DATA / "cert_r52" / "events.npz", DATA / "cert_r52" / "extracted"), indent=1), encoding="utf-8")


if __name__ == "__main__":
    {"tune": tune, "design": design, "fresh": fresh}[sys.argv[1]]()
