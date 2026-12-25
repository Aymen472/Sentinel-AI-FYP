"""USB hour, day and week rules of slow_theft.py on CERT r4.2 (synthetic), exactly as written in protocol.json.

  python cert_eval.py labels    userdays.pkl of cert_r42_v1 -> a small table per user (own short process: pandas needs memory)
  python cert_eval.py           writes the "cert_r42" part of results.json (counts only); no pandas, one user half at a time
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
import slow_theft as st  # noqa: E402

DATA = HERE.parents[1] / "data" / "cert_r42" / "extracted" / "r4.2"
LABELS = HERE.parents[1] / "data" / "cert_r42" / "slow_theft_labels.json"
DAYS, WEEKS = (10, 15, 20, 25, 30, 40, 60), (15, 20, 25, 30, 40, 60, 80, 100, 150)
MAX_FPR = 0.005


def make_labels():
    import pandas as pd
    ud = pd.read_pickle(HERE.parent / "cert_r42_v1" / "userdays.pkl")[["user", "day", "malicious", "scenario", "file_copies"]]
    users = {}
    for u, g in ud.groupby("user"):
        bad = g[g["malicious"] == 1]
        users[u] = {"scenario": int(g["scenario"].iloc[0]), "normal_days": int((g["malicious"] == 0).sum()),
                    "malicious_days": sorted(str(d.date()) for d in bad["day"]), "malicious_copies": int(bad["file_copies"].sum())}
    LABELS.write_text(json.dumps({"first": str(ud["day"].min().date()), "last": str(ud["day"].max().date()), "users": users}), encoding="utf-8")


def load_copies(users):
    """user -> date -> {"usb": {hour: names}}, read line by line"""
    out, dates, hours = {}, {}, {}
    with open(DATA / "file.csv", encoding="utf-8", errors="replace", newline="") as fh:
        rd = csv.reader(fh)
        next(rd)
        for row in rd:
            when, user, name = row[1], row[2], row[4]
            if user not in users:
                continue
            key = when[:13]  # mm/dd/yyyy hh
            if key not in hours:
                hours[key] = datetime.strptime(key, "%m/%d/%Y %H")
                dates[key] = hours[key].date()
            out.setdefault(user, {}).setdefault(dates[key], {}).setdefault("usb", {}).setdefault(hours[key], set()).add(name.lower())
    return out


def halves(users):
    rng, a = np.random.default_rng(42), set()
    for s in sorted({v["scenario"] for v in users.values()}):
        group = np.array(sorted(u for u, v in users.items() if v["scenario"] == s))
        rng.shuffle(group)
        a |= {str(u) for u in group[: len(group) // 2]}
    return {"A": a, "B": set(users) - a}


def judge(copies, day=15, week=25, personal=True):
    """(user, date) -> row, for every day with a copy"""
    out = {}
    for u, by_day in copies.items():
        for r in st.judge_files(by_day, day_limit={"read": 40, "usb": day}, week_limit={"read": 60, "usb": week}, personal=personal):
            out[(u, datetime.fromisoformat(r["date"]).date())] = r
    return out


RULES = {"hour": lambda r: r["hour_rule"], "day": lambda r: r["fired"] == "day", "week": lambda r: r["fired"] == "week",
         "slow (day or week)": lambda r: bool(r["fired"]), "any": lambda r: bool(r["fired"]) or r["hour_rule"]}


def report(rows, users, weekdays):
    """rows: judged days of these users; a day with a copy is an active user-day, so it is normal unless labelled"""
    normal = {u for u, v in users.items() if v["scenario"] == 0}
    n_days = sum(users[u]["normal_days"] for u in normal)
    is_normal = lambda k: k[0] in normal and str(k[1]) not in users[k[0]]["malicious_days"]  # noqa: E731
    ins = {u: v for u, v in users.items() if v["scenario"] and v["malicious_days"]}
    inside = lambda k: k[0] in ins and ins[k[0]]["malicious_days"][0] <= str(k[1]) <= ins[k[0]]["malicious_days"][-1]  # noqa: E731
    out = {"normal_users": len(normal), "normal_user_days": n_days, "normal_user_days_with_usb_copies": sum(map(is_normal, rows)), "rules": {}}
    for name, test in RULES.items():
        hit = [k for k, r in rows.items() if test(r)]
        fa = [k for k in hit if is_normal(k)]
        caught = {k[0] for k in hit if inside(k)}
        out["rules"][name] = {
            "false_alarms": len(fa), "false_alarm_rate": round(len(fa) / n_days, 6), "normal_users_with_an_alarm": len({k[0] for k in fa}),
            "alerts_per_1000_users_per_weekday": round(1000 * len(fa) / (len(normal) * weekdays), 3),
            "alerts_on_insider_days_outside_window": sum(k[0] in ins and not inside(k) for k in hit),
            "caught": {str(s): f"{sum(ins[u]['scenario'] == s for u in caught)}/{sum(v['scenario'] == s for v in ins.values())}" for s in (1, 2, 3)},
            "caught_of_insiders_with_usb_copies_on_a_malicious_day":
                f"{sum(ins[u]['malicious_copies'] > 0 for u in caught)}/{sum(v['malicious_copies'] > 0 for v in ins.values())}"}
    return out


def main():
    lab = json.loads(LABELS.read_text(encoding="utf-8"))
    weekdays = int(np.busday_count(lab["first"], lab["last"]) + 1)
    split = {h: {u: lab["users"][u] for u in s} for h, s in halves(lab["users"]).items()}
    res = {"weekdays": weekdays, "users_with_any_usb_copy": 0, "protocol_limits": {}, "protocol_limits_without_own_limit": {}}
    limits = None
    for h in "AB":  # half A decides on tuning before half B is read
        copies, users = load_copies(split[h]), split[h]
        res["users_with_any_usb_copy"] += len(copies)
        res["protocol_limits"][h] = report(judge(copies), users, weekdays)
        res["protocol_limits_without_own_limit"][h] = report(judge(copies, personal=False), users, weekdays)
        if h == "A":
            a = res["protocol_limits"]["A"]["rules"]["slow (day or week)"]
            got, of = map(int, a["caught_of_insiders_with_usb_copies_on_a_malicious_day"].split("/"))
            res["poor_on_half_A"] = bool(a["false_alarm_rate"] > MAX_FPR or got < of / 2)
            if res["poor_on_half_A"]:
                grid = []
                for d in DAYS:
                    for w in (w for w in WEEKS if w > d):
                        s = report(judge(copies, d, w), users, weekdays)["rules"]["slow (day or week)"]
                        grid.append({"day": d, "week": w, "false_alarm_rate": s["false_alarm_rate"],
                                     "caught": sum(int(x.split("/")[0]) for x in s["caught"].values())})
                res["grid_on_half_A"] = grid
                ok = [g for g in grid if g["false_alarm_rate"] <= MAX_FPR]
                limits = max(ok, key=lambda g: (g["caught"], -g["false_alarm_rate"], g["day"], g["week"])) if ok else None
                res["tuned"] = {"limits": limits}
        if limits:
            res["tuned"][h] = report(judge(copies, limits["day"], limits["week"]), users, weekdays)
        print(h, "done", flush=True)
    path = HERE / "results.json"
    allres = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    allres["cert_r42"] = res
    path.write_text(json.dumps(allres, indent=1), encoding="utf-8")


if __name__ == "__main__":
    make_labels() if sys.argv[1:] == ["labels"] else main()
