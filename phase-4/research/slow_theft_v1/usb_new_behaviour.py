"""New-behaviour USB rules on CERT r4.2 (synthetic): the user against their own past, not a file count.

  python usb_new_behaviour.py table     device/logon/file csv -> one small table per user half (git-ignored), read line by line
  python usb_new_behaviour.py explain   half A only: why the volume rules miss the insiders
  python usb_new_behaviour.py tune      half A only: picks the limits, as written in addendum.json
  python usb_new_behaviour.py final     half B, once: refuses a second run, a changed addendum, or missing limits
"""
from __future__ import annotations

import csv
import hashlib
import json
import statistics
import sys
from datetime import date, datetime, timedelta

import cert_eval as ce

HERE = ce.HERE
OUT = HERE / "usb_new_behaviour.json"
SHARES, PRIOR = (0.02, 0.05, 0.10, 0.20), (0, 1, 3, 5)
FACTORS, FLOORS = (1.5, 2.0, 3.0, 5.0), (5, 10, 15, 20, 30)
MIN_ACTIVE_DAYS, MIN_WEEKS, BASE_DAYS, SPAN_DAYS, MAX_FPR = 10, 4, 56, 60, 0.005


def table_path(half):
    return ce.LABELS.with_name(f"usb_table_{half}.json")


def labels():
    return json.loads(ce.LABELS.read_text(encoding="utf-8"))


def make_table():
    split = ce.halves(labels()["users"])
    side = {u: h for h, s in split.items() for u in s}
    out, days = {"A": {}, "B": {}}, {}

    def add(name, kind, keep):
        with open(ce.DATA / name, encoding="utf-8", errors="replace", newline="") as fh:
            rd = csv.reader(fh)
            next(rd)
            for row in rd:
                user, key = row[2], row[1][:13]  # mm/dd/yyyy hh
                if user not in side or not keep(row):
                    continue
                if key not in days:
                    t = datetime.strptime(key, "%m/%d/%Y %H")
                    days[key] = (str(t.date()), str(t.hour))
                d, h = days[key]
                hours = out[side[user]].setdefault(user, {}).setdefault(d, {}).setdefault(kind, {})
                hours[h] = hours.get(h, 0) + 1

    add("logon.csv", "log", lambda r: True)
    add("device.csv", "usb", lambda r: r[4] == "Connect")
    add("file.csv", "copy", lambda r: True)
    for h, t in out.items():
        table_path(h).write_text(json.dumps(t), encoding="utf-8")
        print(h, len(t), "users", flush=True)


def features(by_day):
    """one user, days in order -> date -> what the rules need; only earlier days are used for the user's own past"""
    out, spans, usb, first = {}, [], {}, None
    for d in sorted(by_day):
        day, row = date.fromisoformat(d), by_day[d]
        first = first or day
        connects = {int(h): n for h, n in row.get("usb", {}).items()}
        if connects:
            past = spans[-SPAN_DAYS:]
            share = min(sum(a <= h <= b for a, b in past) / len(past) for h in connects) if past else None
            start = day - timedelta(days=6)
            base_from = max(first, start - timedelta(days=BASE_DAYS))
            weeks = (start - base_from).days / 7
            out[d] = {"active_days": len(spans), "share": share, "prior_usb_days": len(usb),
                      "last7": sum(connects.values()) + sum(n for x, n in usb.items() if x >= start),
                      "own_week": sum(n for x, n in usb.items() if base_from <= x < start) / weeks if weeks >= MIN_WEEKS else None}
            usb[day] = sum(connects.values())
        hours = [int(h) for k in ("log", "usb", "copy") for h in row.get(k, {})]
        spans.append((min(hours), max(hours)))
    return out


def odd_hour(f, share, prior):
    return f["active_days"] >= MIN_ACTIVE_DAYS and f["share"] < share and f["prior_usb_days"] <= prior


def rate(f, factor, floor):
    return f["own_week"] is not None and f["last7"] >= floor and f["last7"] >= factor * f["own_week"]


def score(feats, users, test):
    normal = {u for u, v in users.items() if v["scenario"] == 0}
    n_days = sum(users[u]["normal_days"] for u in normal)
    ins = {u: v for u, v in users.items() if v["scenario"] and v["malicious_days"]}
    false, false_users, caught, lead = 0, set(), {}, {}
    for u, days in feats.items():
        hits = [d for d, f in days.items() if test(f)]
        if u in normal:
            bad = set(users[u]["malicious_days"])
            hits = [d for d in hits if d not in bad]
            false += len(hits)
            false_users |= {u} if hits else set()
        elif u in ins:
            m = ins[u]["malicious_days"]
            inside = [d for d in hits if m[0] <= d <= m[-1]]
            if inside:
                caught[u] = inside[0]
                lead[u] = {"scenario": ins[u]["scenario"],
                           "days_after_first_malicious_day": (date.fromisoformat(inside[0]) - date.fromisoformat(m[0])).days,
                           "days_before_last_malicious_day": (date.fromisoformat(m[-1]) - date.fromisoformat(inside[0])).days}
    return {"normal_user_days": n_days, "false_alarms": false, "false_alarm_rate": round(false / n_days, 6),
            "alerts_per_1000_user_days": round(1000 * false / n_days, 3), "normal_users_with_an_alarm": len(false_users),
            "caught": {str(s): f"{sum(ins[u]['scenario'] == s for u in caught)}/{sum(v['scenario'] == s for v in ins.values())}" for s in (1, 2, 3)},
            "caught_total": len(caught), "insiders": len(ins), "lead_time": [lead[u] for u in sorted(lead)]}


def load(half):
    lab = labels()["users"]
    users = {u: lab[u] for u in ce.halves(lab)[half]}
    return json.loads(table_path(half).read_text(encoding="utf-8")), users


def save(key, value):
    res = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    res[key] = value
    OUT.write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps(value)[:3500])


def explain():
    table, users = load("A")
    rows = []
    for u, v in users.items():
        if not (v["scenario"] and v["malicious_days"]):
            continue
        t, m = table.get(u, {}), v["malicious_days"]
        f = features(t)
        window = [d for d in t if m[0] <= d <= m[-1]]
        copies = {d: sum(t[d].get("copy", {}).values()) for d in window}
        week = max((sum(n for x, n in copies.items() if 0 <= (date.fromisoformat(d) - date.fromisoformat(x)).days < 7) for d in copies), default=0)
        on = [f[d] for d in window if d in f]
        before = [d for d in t if d < m[0]]
        rows.append({"scenario": v["scenario"], "malicious_days": len(m), "max_copies_a_day": max(copies.values(), default=0),
                     "max_copies_7_days": week, "usb_days_in_window": len(on),
                     "earlier_usb_days": sum(bool(t[d].get("usb")) for d in before), "earlier_active_days": len(before),
                     "earlier_max_copies_a_day": max((sum(t[d].get("copy", {}).values()) for d in before), default=0),
                     "max_connects_7_days": max((x["last7"] for x in on), default=0),
                     "own_connects_a_week": max((round(x["own_week"], 1) for x in on if x["own_week"] is not None), default=None),
                     "lowest_share_of_own_days_at_that_hour": min((round(x["share"], 3) for x in on if x["share"] is not None), default=None)})
    out = {}
    for s in (1, 2, 3):
        g = [r for r in rows if r["scenario"] == s]
        out[str(s)] = {"insiders": len(g), "reach_15_copies_a_day": sum(r["max_copies_a_day"] >= 15 for r in g),
                       "reach_25_copies_in_7_days": sum(r["max_copies_7_days"] >= 25 for r in g)}
        for k in rows[0]:
            vals = sorted(r[k] for r in g if r[k] is not None)
            if k != "scenario" and vals:
                out[str(s)][k] = {"min": vals[0], "median": statistics.median(vals), "max": vals[-1], "n": len(vals)}
    save("why_missed_half_A", out)


def tune():
    table, users = load("A")
    feats = {u: features(t) for u, t in table.items()}
    slim = lambda r: {k: r[k] for k in ("false_alarm_rate", "caught", "caught_total")}  # noqa: E731
    pick = lambda g: max((x for x in g if x["false_alarm_rate"] <= MAX_FPR), key=lambda x: (x["caught_total"], -x["false_alarm_rate"]), default=None)  # noqa: E731
    odd = [{"share": s, "prior": p, **slim(score(feats, users, lambda f: odd_hour(f, s, p)))} for s in SHARES for p in PRIOR]
    fast = [{"factor": k, "floor": n, **slim(score(feats, users, lambda f: rate(f, k, n)))} for k in FACTORS for n in FLOORS]
    a, b = pick(odd), pick(fast)
    save("tuning_half_A", {"odd_hour": odd, "rate": fast, "chosen": {"odd_hour": a, "rate": b}})
    report("A", feats, users, a, b)


def report(half, feats, users, a, b):
    odd = (lambda f: odd_hour(f, a["share"], a["prior"])) if a else (lambda f: False)
    fast = (lambda f: rate(f, b["factor"], b["floor"])) if b else (lambda f: False)
    save(f"half_{half}", {"odd_hour": score(feats, users, odd), "rate": score(feats, users, fast),
                          "either": score(feats, users, lambda f: odd(f) or fast(f))})


def final():
    want = (HERE / "addendum.sha256").read_text(encoding="utf-8").split()[0]
    if hashlib.sha256((HERE / "addendum.json").read_bytes()).hexdigest() != want:
        sys.exit("addendum.json was changed after it was fixed")
    res = json.loads(OUT.read_text(encoding="utf-8"))
    if "half_B" in res:
        sys.exit("half B was already scored once")
    c = res["tuning_half_A"]["chosen"]
    table, users = load("B")
    report("B", {u: features(t) for u, t in table.items()}, users, c["odd_hour"], c["rate"])


if __name__ == "__main__":
    {"table": make_table, "explain": explain, "tune": tune, "final": final}[sys.argv[1]]()
