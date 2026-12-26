"""Web and mail rules on CERT.   study.py tune | design   (r4.2 only)      study.py score   (r5.2, once, after the freeze)"""
from __future__ import annotations

import bisect
import hashlib
import importlib.util
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "usb_change_v1"))
import study as S  # noqa: E402  (usb_change_v1/study.py: release tables, 2.4 and 2.5 rules, scoring)

spec = importlib.util.spec_from_file_location("web_mail_rules", HERE / "rules.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
sys.path.insert(0, str(HERE))
import domains as D  # noqa: E402


class Data:
    def __init__(self, release):
        home = S.DATA / ("cert_" + release.replace(".", ""))
        self.rel = rel = S.Release(home / "events.npz")
        self.ins, self.bad = S.load_answers(release)
        w = np.load(home / "web.npz")
        names = rel.names
        self.sites = defaultdict(dict)
        for u, d, k in zip(w["user"].tolist(), w["day"].tolist(), w["domain"].tolist()):
            if 0 <= k < len(D.JOB) and u < len(names):
                self.sites[names[u]].setdefault(d, set()).add(k)
        self.first = {n: int(rel.active[n][0]) for n in names}
        self.plugs = {n: Counter(rel.day[s][rel.kind[s] == S.E.CONNECT].tolist()) for n, s in rel.rows.items()}
        m = np.load(home / "mail.npz")
        ok = (m["attachments"] > 0) & (m["user"] < len(names))
        self.mail = set(zip(m["user"][ok].tolist(), m["pc"][ok].tolist(), (m["t"][ok] // 86400).tolist()))
        r24 = {n: v["odd_hour"] + v["rate"] for n, v in rel.rules_24().items()}
        self.live = S.merge(r24, S.visitor_days(rel.visits(), 2, 20, 0), S.handoff_days(S.handoffs(rel, 2, 20), 3, 30, 0.1))

    def away(self, n, p, d):
        lg = self.rel.logons.get(p, {})
        return R.away(bisect.bisect_left(lg.get(n, []), d), max((bisect.bisect_left(v, d) for u, v in lg.items() if u != n), default=0))

    def job(self, sites, window, ratio):
        out = {}
        for n, s in self.sites.items():
            if self.plugs.get(n):
                signs = R.new_site_days(s, self.first[n], sites)
                if signs:
                    out[n] = R.job_usb(signs, self.plugs[n], self.first[n], window, ratio)
        return out

    def away_days(self):
        out = defaultdict(set)
        for u, p, d in self.mail:
            n = self.rel.names[u]
            if self.away(n, p, d):
                out[n].add(d)
        return {n: sorted(v) for n, v in out.items()}

    def stress_days(self):
        """as if normal users also mailed attachments outside, at their own usual rate per active day, on days on another person's PC"""
        rng, sent, out = np.random.default_rng(42), defaultdict(set), {}
        for u, _, d in self.mail:
            sent[self.rel.names[u]].add(d)
        where = defaultdict(set)
        for p, lg in self.rel.logons.items():
            for n, ds in lg.items():
                if n in self.ins:
                    continue
                top = [v for u, v in lg.items() if u != n]
                for k, d in enumerate(ds):
                    if R.away(k, max((bisect.bisect_left(v, d) for v in top), default=0)):
                        where[n].add(d)
        for n, ds in where.items():
            rate = len(sent[n]) / len(self.rel.active[n])
            out[n] = [d for d in sorted(ds) if rng.random() < rate]
        return out


def slim(x, h):
    s = S.score(x.rel, x.ins, x.bad, h)
    return {"rate": s["false_alarm_rate"], **{k: f"{v['caught']}/{v['insiders']} d{v['median_days_to_first_alert']}" for k, v in s["by_scenario"].items()}}


def tune():
    x = Data("r4.2")
    out = {"live_2_5": slim(x, x.live), "job_usb": [], "away_mail": []}
    print("live 2.5", out["live_2_5"], flush=True)
    for k in (1, 2, 3, 4, 5):
        for w in (30, 60):
            for r in (0, 1.0, 1.1, 1.25, 1.5):
                h = x.job(k, w, r)
                out["job_usb"].append({"sites": k, "window": w, "ratio": r, "alone": slim(x, h), "with_live": slim(x, S.merge(x.live, h))})
                a, b = out["job_usb"][-1]["alone"], out["job_usb"][-1]["with_live"]
                print(k, w, r, a["rate"], a["1"], a["2"], a["3"], "| +live", b["rate"], b["2"], flush=True)
    real, stress = x.away_days(), x.stress_days()
    print("real days", sum(map(len, real.values())), "stress days", sum(map(len, stress.values())), "users", len(stress))
    for need in (1, 2, 3, 4):
        for past in (0, 1, 2, 999):
            f = lambda t: slim(x, {n: R.away_mail(v, need, past) for n, v in t.items()})["rate"]  # noqa: E731
            out["away_mail"].append({"days": need, "past": past, "rate_as_recorded": f(real), "rate_stress": f(stress)})
            print(need, past, out["away_mail"][-1], flush=True)
    (HERE / "tuning.json").write_text(json.dumps(out, indent=1))


def by_chance(x, hits, scenario):
    """share of normal USB users who have an alert between the first and last malicious day of an insider, averaged over the insiders:
    what "caught" would be if the alert had nothing to do with the insider"""
    users = [n for n in x.rel.rows if n not in x.ins and x.plugs.get(n)]
    days = {n: sorted(set(hits.get(n, ()))) for n in users}
    out = []
    for v in x.ins.values():
        if v["scenario"] == scenario:
            here = [n for n in users if x.rel.active[n][0] <= v["first"] and x.rel.active[n][-1] >= v["last"]]
            out.append(sum(any(v["first"] <= d <= v["last"] for d in days[n]) for n in here) / len(here))
    return round(sum(out) / len(out), 4) if out else None


def evaluate(release):
    c = json.loads((HERE / "protocol.json").read_text(encoding="utf-8"))["limits"]
    j, a = c["job_usb"], c["away_mail"]
    x = Data(release)
    job = x.job(j["sites"], j["window"], j["ratio"])
    mail, stress = x.away_days(), x.stress_days()
    away = lambda t, need, past: {n: R.away_mail(v, need, past) for n, v in t.items()}  # noqa: E731
    new = away(mail, a["days"], a["past"])
    sets = {"live 2.5": x.live, "job_usb": job, "away_mail": new, "live 2.5 + job_usb": S.merge(x.live, job), "live 2.5 + both": S.merge(x.live, job, new),
            "away_mail under stress": S.merge(new, away(stress, a["days"], a["past"])),
            "live 2.5 + both under stress": S.merge(x.live, job, new, away(stress, a["days"], a["past"])),
            "not for the decision: job_usb ratio 1.25": x.job(j["sites"], j["window"], 1.25),
            "not for the decision: job_usb ratio 0": x.job(j["sites"], j["window"], 0),
            "not for the decision: away_mail 1 day": away(mail, 1, a["past"]),
            "not for the decision: away_mail 3 days": away(mail, 3, a["past"])}
    out, first = {"release": release, "users": len(x.rel.names), "insiders": len(x.ins), "rules": {}}, {}
    for name, h in sets.items():
        r, first[name] = S.score(x.rel, x.ins, x.bad, h, full=True)
        n = sum(v is not None for v in first[name].values())
        out["rules"][name] = {**r, "caught": n, "recall_95": S.wilson(n, len(x.ins))}
        print(name, r["false_alarm_rate"], n, {k: f"{v['caught']}/{v['insiders']} d{v['median_days_to_first_alert']}" for k, v in r["by_scenario"].items()}, flush=True)
    s2 = {n: v for n, v in x.ins.items() if v["scenario"] == 2 and v["usb"]}
    got = {n: first["job_usb"][n] for n in s2 if first["job_usb"][n] is not None}
    out["scenario_2"] = {"job_usb_first_alert_before_any_malicious_usb": sum(d < s2[n]["usb"][0] for n, d in got.items()), "caught": len(got),
                         "chance_level_job_usb": by_chance(x, job, 2), "chance_level_live_2_5": by_chance(x, x.live, 2)}
    out["away_mail_days"] = {"normal_as_recorded": sum((n, d) not in x.bad for n, v in mail.items() if n not in x.ins for d in v),
                             "stress": sum(map(len, stress.values()))}
    t, b = out["rules"]["live 2.5 + both"], out["rules"]["live 2.5"]
    ok = t["false_alarm_rate"] <= 0.005
    c2 = out["rules"]["job_usb"]["by_scenario"]["2"]
    c4 = out["rules"]["away_mail"]["by_scenario"].get("4")
    out["worth_it"] = {"within_budget": ok,
                       "job_usb": bool(ok and t["by_scenario"]["2"]["caught"] - b["by_scenario"]["2"]["caught"] >= 8
                                       and c2["recall_95"][0] > 2 * out["scenario_2"]["chance_level_job_usb"]),
                       "away_mail": bool(ok and c4["caught"] >= c4["insiders"] / 2) if c4 else None}
    print(json.dumps({k: out[k] for k in ("scenario_2", "away_mail_days", "worth_it")}))
    return out


def design():
    (HERE / "design_r42.json").write_text(json.dumps(evaluate("r4.2"), indent=1), encoding="utf-8")


def score():
    sha = lambda f: hashlib.sha256((HERE / f).read_bytes()).hexdigest()  # noqa: E731
    if sha("protocol.json") != (HERE / "protocol.sha256").read_text().split()[0]:
        sys.exit("protocol.json was changed after it was frozen")
    if any(sha(f) != h for f, h in json.loads((HERE / "protocol.json").read_text(encoding="utf-8"))["code_sha256"].items()):
        sys.exit("the code was changed after it was frozen")
    dst = HERE / "score_r52.json"
    with dst.open("x") as fh:  # a second run stops here
        fh.write("{}")
    dst.write_text(json.dumps(evaluate("r5.2"), indent=1), encoding="utf-8")


if __name__ == "__main__":
    {"tune": tune, "design": design, "score": score}[sys.argv[1]]()
