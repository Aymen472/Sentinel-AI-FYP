"""evaluate.py design           r4.2 and r5.2 (both already used, design data) -> design.json
evaluate.py score             the seven other CERT releases, once, after the freeze -> score.json"""
import csv, hashlib, importlib.util, json, sys, tarfile
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path
from zlib import crc32
import numpy as np
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "web_mail_v1")]
def mod(n, p):
    s = importlib.util.spec_from_file_location(n, p); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
W = mod("wm_study", HERE.parent / "web_mail_v1" / "study.py")
V = mod("rules_v3", HERE / "rules_v3.py")
S, R, D = W.S, W.R, W.D
TEST = ("r2", "r3.1", "r3.2", "r4.1", "r5.1", "r6.1", "r6.2")
DATA = HERE.parents[1] / "data"
CLOUD = {D.LIST.index(c) for c in D.CLOUD if c != "wikileaks.org"}


def answers(release):
    """one insider per scenario; the answer file of each is <release>-<scenario>.csv (r2: r2.csv)"""
    ins, bad, skipped = {}, set(), 0
    with tarfile.open(DATA / "cert_r42" / "raw" / "answers.tar.bz2") as tf:
        text = lambda n: tf.extractfile("answers/" + n).read().decode("utf-8", "replace").splitlines()
        for q in csv.DictReader(text("insiders.csv")):
            if "r" + q["dataset"] != release: continue
            who, days, usb = q["user"].strip(), [], []
            if "answers/" + q["details"] not in tf.getnames():  # repair after the freeze: r6.1-4.csv is missing from the official archive
                a, b = ((datetime.strptime(q[c].split()[0], "%m/%d/%Y") - S.E.T0).days for c in ("start", "end"))
                ins[who] = {"scenario": int(q["scenario"]), "first": a, "last": b, "usb": []}
                continue
            for r in csv.reader(text(q["details"])):
                try: d = (datetime.strptime(r[2].split()[0], "%m/%d/%Y") - S.E.T0).days
                except (ValueError, IndexError): skipped += 1; continue
                u = r[3].strip().rsplit("/", 1)[-1]; bad.add((u, d))
                if u == who:
                    days.append(d)
                    if r[0] == "device" and "connect" in (c.strip().lower() for c in r[5:7]): usb.append(d)
            ins[who] = {"scenario": int(q["scenario"]), "first": min(days), "last": max(days), "usb": sorted(set(usb))}
    return ins, bad, skipped


def folder(release): return DATA / ("cert_" + release.replace(".", "")) if release in ("r4.2", "r5.2") else DATA / "insider_target_v1" / release


class Data(W.Data):
    def __init__(self, release):
        home = folder(release)
        self.rel = rel = S.Release(home / "events.npz")
        self.ins, self.bad, self.skipped = (*S.load_answers(release), 0) if release in ("r4.2", "r5.2") else answers(release)
        w, names = np.load(home / "web.npz"), rel.names
        self.sites, self.jobs, self.up = defaultdict(dict), defaultdict(dict), defaultdict(dict)
        up = w["uploads"].tolist() if "uploads" in w.files else [0] * len(w["user"])
        for u, d, k, v, c in zip(w["user"].tolist(), w["day"].tolist(), w["domain"].tolist(), w["visits"].tolist(), up):
            if u >= len(names): continue
            if 0 <= k < len(D.JOB):
                self.sites[names[u]].setdefault(d, set()).add(k); self.jobs[names[u]][d] = self.jobs[names[u]].get(d, 0) + v
            elif k in CLOUD and c: self.up[names[u]][d] = self.up[names[u]].get(d, 0) + c
        self.first = {n: int(rel.active[n][0]) for n in names}
        self.plugs = {n: W.Counter(rel.day[s][rel.kind[s] == S.E.CONNECT].tolist()) for n, s in rel.rows.items()}
        m = np.load(home / "mail.npz")
        ok = (m["attachments"] > 0) & (m["user"] < len(names))
        self.mail = set(zip(m["user"][ok].tolist(), m["pc"][ok].tolist(), (m["t"][ok] // 86400).tolist()))
        r24 = {n: v["odd_hour"] + v["rate"] for n, v in rel.rules_24().items()}
        self.live = S.merge(r24, S.visitor_days(rel.visits(), 2, 20, 0), S.handoff_days(S.handoffs(rel, 2, 20), 3, 30, 0.1))

    def job_v3(self):
        out = {}
        for n, s in self.sites.items():
            if self.plugs.get(n):
                g = sorted(set(R.new_site_days(s, self.first[n], V.SITES)) | set(V.surge_days(self.jobs[n], self.first[n])))
                if g: out[n] = R.job_usb(g, self.plugs[n], self.first[n], V.WINDOW, 0)
        return out


def logon_keys(e):
    """(user name, second) of every logon as one number, to see whether two releases share their background data"""
    c, m = np.array([crc32(n.encode()) for n in e.names], dtype=np.int64), e.kind == S.E.LOGON
    return np.unique((c[e.u[m]] << 31) + e.t[m])


def chance(x, hits, s):
    try: return W.by_chance(x, hits, s)
    except ZeroDivisionError: return None   # no normal USB user covers the window


def one(release):
    x = Data(release)
    away = lambda t: {n: R.away_mail(v, 2, 1) for n, v in t.items()}
    mail, stress, job = away(x.away_days()), away(x.stress_days()), x.job_v3()
    up = {n: V.upload_days(v, x.first[n]) for n, v in x.up.items()}
    v1 = S.merge(x.live, x.job(2, 60, 1.0), mail)
    v3 = S.merge(x.live, job, mail, up)
    sets = {"live 2.5": x.live, "web_mail_v1 (92/99)": v1, "job_usb_v3": job, "away_mail": mail, "cloud_upload": up, "v3": v3, "v3 under mail stress": S.merge(v3, stress)}
    out = {"release": release, "insiders": x.ins, "answer_rows_skipped": x.skipped, "chance_level": {str(s): chance(x, v3, s) for s in sorted({v["scenario"] for v in x.ins.values()})}, "rules": {}}
    for k, h in sets.items():
        s, first = S.score(x.rel, x.ins, x.bad, h, full=True)
        normal = [n for n in x.rel.rows if n not in x.ins]
        per = [[len({d for d in h.get(n, ()) if (n, d) not in x.bad}), len(x.rel.active[n])] for n in normal]
        out["rules"][k] = {"false_alarms": s["false_alarms"], "normal_user_days": s["normal_user_days"], "false_alarm_rate": s["false_alarm_rate"], "normal_users": s["normal_users"],
                           "normal_users_with_an_alarm": s["normal_users_with_an_alarm"], "by_scenario": {a: [b["caught"], b["insiders"]] for a, b in s["by_scenario"].items()}, "first_alert": first, "per": per}
    out["_keys"] = logon_keys(x.rel)
    return out


def run(releases):
    with ProcessPoolExecutor(3) as ex: res = list(ex.map(one, releases))
    keys = {r["release"]: r.pop("_keys") for r in res}
    total = {}
    for k in res[0]["rules"]:
        q = [r["rules"][k] for r in res]; c = sum(b[0] for r in q for b in r["by_scenario"].values()); n = sum(b[1] for r in q for b in r["by_scenario"].values())
        a = np.array([p for r in q for p in r.pop("per")]); rng = np.random.default_rng(42)
        boot = [(lambda s: s[0] / s[1])(a[rng.integers(0, len(a), len(a))].sum(0)) for _ in range(1000)]
        sc = defaultdict(lambda: [0, 0])
        for r in q:
            for s, b in r["by_scenario"].items(): sc[s][0] += b[0]; sc[s][1] += b[1]
        total[k] = {"caught": c, "insiders": n, "recall": round(c / n, 4), "recall_95": S.wilson(c, n), "by_scenario": dict(sc),
                    "false_alarm_rate": round(sum(r["false_alarms"] for r in q) / sum(r["normal_user_days"] for r in q), 6), "false_alarm_rate_95": [round(float(v), 6) for v in np.percentile(boot, [2.5, 97.5])],
                    "worst_release_false_alarm_rate": max(r["false_alarm_rate"] for r in q), "share_of_normal_users_ever_flagged": round(sum(r["normal_users_with_an_alarm"] for r in q) / sum(r["normal_users"] for r in q), 4)}
        print(k, json.dumps(total[k]), flush=True)
    return {"total": total, "releases": res}, keys


def score():
    sha = lambda f: hashlib.sha256((HERE / f).read_bytes()).hexdigest()
    for line in (HERE / "protocol.sha256").read_text().splitlines():
        h, f = line.split()
        if sha(f) != h: sys.exit(f"{f} was changed after the freeze")
    for r in TEST:
        if not json.loads((folder(r) / "build.json").read_text())["sha256_ok"]: sys.exit("unchecked archive " + r)
    with (HERE / "score.json").open("x") as fh: fh.write("{}")   # a second run stops here
    out, keys = run(TEST)
    old = {r: logon_keys(S.Release(folder(r) / "events.npz")) for r in ("r4.2", "r5.2")}
    allk = {**keys, **old}
    out["share_of_logons_also_in_other_release"] = {a: {b: round(float(np.isin(allk[a], allk[b]).mean()), 4) for b in allk if b != a} for a in keys}
    t = out["total"]["v3"]
    out["target"] = {"recall_at_least_95_pct": t["recall"] >= 0.95, "false_alarms_at_most_0.5_pct": t["false_alarm_rate"] <= 0.005, "false_alarms_below_5_pct_in_every_release": t["worst_release_false_alarm_rate"] < 0.05}
    (HERE / "score.json").write_text(json.dumps(out, indent=1, default=int)); print(out["target"], out["share_of_logons_also_in_other_release"])


if __name__ == "__main__":
    if sys.argv[1] == "score": score()
    else:
        out, _ = run(("r4.2", "r5.2")); (HERE / "design.json").write_text(json.dumps(out, indent=1, default=int))
