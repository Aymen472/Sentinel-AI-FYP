"""Habit model (src/habit_model.py) on CERT.   study.py train (r4.2 + r5.2 -> config/habit_model.json, design.json)   |   study.py check (the seven other releases, once, after the freeze)"""
import hashlib, importlib.util, json, sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "src")]
import habit_model as H
s = importlib.util.spec_from_file_location("pc_study", HERE.parent / "pc_visits_v1" / "study.py"); PS = importlib.util.module_from_spec(s); s.loader.exec_module(PS)
E, S, P = PS.E, PS.S, PS.P
assert (H.LOGON, H.LOGOFF, H.CONNECT) == (S.E.LOGON, S.E.LOGOFF, S.E.CONNECT)
MONDAY = -S.E.T0.weekday(); BUDGET, FOLDS = .001, 4


def events(r, n):
    """what Windows gives live: sign-in, sign-out, plug-in. CERT also has unplug and file copy rows; attempt 1 used their hours by mistake (AMENDMENT.md)"""
    i = np.arange(r.rows[n].start, r.rows[n].stop); i = i[r.kind[i] <= H.CONNECT]
    return n, r.day[i], r.hour[i], r.pc[i], r.kind[i], r.logons, MONDAY


def load(release):
    x = E.Data(release); F, U, D, r = [], [], [], x.rel
    for i, n in enumerate(r.names):
        act, f = H.features(*events(r, n)); F.append(f); U.append(np.full(len(act), i)); D.append(act)
    U, D = np.concatenate(U), np.concatenate(D); names = r.names
    ins = np.isin(U, [i for i, n in enumerate(names) if n in x.ins]); two = np.isin(U, [i for i, n in enumerate(names) if n in x.ins and x.ins[n]["scenario"] == 2])
    bad = np.array([(names[u], d) in x.bad for u, d in zip(U.tolist(), D.tolist())])
    return {"F": np.vstack(F), "U": U, "D": D, "pos": bad & two, "base": ~bad & ~ins}


def gate(t): return (t["F"][:, H.NAMES.index("usb_count")] > 0) & (t["F"][:, H.NAMES.index("history")] >= H.RECORD)


def fit(parts):
    from sklearn.ensemble import HistGradientBoostingClassifier
    X = np.vstack([t["F"][m] for t, m in parts])[:, H.USED]; y = np.concatenate([t["pos"][m] for t, m in parts])
    w = np.concatenate([np.where(t["pos"][m], (t["base"] & m).sum() / (t["pos"] & m).sum() / 20, 1.) for t, m in parts])
    return HistGradientBoostingClassifier(max_iter=80, learning_rate=.08, max_leaf_nodes=6, min_samples_leaf=300, l2_regularization=20, early_stopping=False, random_state=0).fit(X, y, sample_weight=w)


def count(U, D, m):
    n, lu, ld = 0, -1, -99
    for u, d in zip(U[m].tolist(), D[m].tolist()):
        if u != lu or d - ld >= H.COOL: n += 1; lu, ld = u, d
    return n


def train():
    with ProcessPoolExecutor(2) as ex: T = list(ex.map(load, ("r4.2", "r5.2")))
    ok = [gate(t) & (t["pos"] | t["base"]) for t in T]; fold = [np.random.default_rng(1).integers(0, FOLDS, t["U"].max() + 1)[t["U"]] for t in T]
    oof = [np.full(len(t["U"]), -99.) for t in T]
    for k in range(FOLDS):
        g = fit([(t, o & (f != k)) for t, o, f in zip(T, ok, fold)])
        for t, f, z in zip(T, fold, oof): z[f == k] = g.decision_function(t["F"][f == k][:, H.USED])
    U = np.concatenate([T[0]["U"], T[1]["U"] + 10**6]); D, Z, B = np.concatenate([t["D"] for t in T]), np.concatenate(oof), np.concatenate([t["base"] & gate(t) for t in T])
    total = sum(int((t["base"] & (t["F"][:, H.NAMES.index("history")] >= H.RECORD)).sum()) for t in T); v = np.sort(Z[B]); lo, hi = 0, len(v) - 1
    lo = len(v) * 8 // 10
    while lo < hi:
        mid = (lo + hi) // 2; lo, hi = (mid + 1, hi) if count(U, D, B & (Z > v[mid])) > BUDGET * total else (lo, mid)
    g = fit(list(zip(T, ok))); trees = [[[float(n["value"])] if n["is_leaf"] else [H.USED[int(n["feature_idx"])], float(n["num_threshold"]), int(n["left"]), int(n["right"])] for n in p[0].nodes] for p in g._predictors]
    model = {"base": float(np.ravel(g._baseline_prediction)[0]), "limit": float(v[hi]), "names": H.NAMES, "trees": trees, "trained_on": "CERT r4.2 + r5.2, scenario 2 days against normal days, USB days only"}
    for t in T: assert np.allclose(H.decision(model, t["F"][:20000]), g.decision_function(t["F"][:20000][:, H.USED]), atol=1e-6)
    H.MODEL.parent.mkdir(exist_ok=True); H.MODEL.write_text(json.dumps(model)); out = {"limit": model["limit"]}
    for r, t, z in zip(("r4.2", "r5.2"), T, oof):   # every account is judged by trees that never saw it
        x = E.Data(r); h = defaultdict(list)
        for u, d in zip(*(c[gate(t) & (z > model["limit"])].tolist() for c in (t["U"], t["D"]))):
            a = h[x.rel.names[u]]
            if not a or d - a[-1] >= H.COOL: a.append(d)
        out[r] = result(x, h); print(r, *(f"{k}: {v['by_scenario']} {v['false_alarm_rate']}" for k, v in out[r]["rules"].items()), sep="\n  ")
    (HERE / "design.json").write_text(json.dumps(out, indent=1, default=int))


def result(x, habit):
    new = {n: P.alert_days(v, x.first[n]) for n, v in P.first_visits(x.rel.logons).items()}; rules = S.merge(x.live, new); out = {"rules": {}}
    normal = [n for n in x.rel.rows if n not in x.ins]
    for k, h in {"live 2.5": x.live, "2.5 + 2.8": rules, "habit alone": habit, "2.5 + 2.8 + habit": S.merge(rules, habit)}.items():
        q, first = S.score(x.rel, x.ins, x.bad, h, full=True)
        out["rules"][k] = {**{a: q[a] for a in ("false_alarms", "normal_user_days", "false_alarm_rate", "normal_users", "normal_users_with_an_alarm")},
                           "by_scenario": {a: [b["caught"], b["insiders"]] for a, b in q["by_scenario"].items()}, "chance_scenario_2": E.chance(x, h, 2) if any(v["scenario"] == 2 for v in x.ins.values()) else None,
                           "days_to_first_alert": {n: None if d is None else d - x.ins[n]["first"] for n, d in first.items()},
                           "per": [[len({d for d in h.get(n, ()) if (n, d) not in x.bad}), len(x.rel.active[n])] for n in normal]}
    return out


def one(release):
    x = E.Data(release); model, r, h = H.load(), x.rel, {}
    for n in r.names:
        act, f = H.features(*events(r, n)); a = H.alert_days(model, act, f)
        if a: h[n] = act[a].tolist()
    return {"release": release, **result(x, h)}


def check():
    for line in (HERE / "protocol.sha256").read_text().splitlines():
        h, f = line.split()
        if hashlib.sha256((HERE / f).read_bytes()).hexdigest() != h: sys.exit(f"{f} was changed after the freeze")
    (HERE / "check.json").open("x").write("{}")
    with ProcessPoolExecutor(4) as ex: res = list(ex.map(one, E.TEST))
    total = {}
    for k in res[0]["rules"]:
        q = [r["rules"][k] for r in res]; sc = defaultdict(lambda: [0, 0])
        for r in q:
            for a, b in r["by_scenario"].items(): sc[a][0] += b[0]; sc[a][1] += b[1]
        c, n = (sum(b[i] for b in sc.values()) for i in (0, 1)); a, rng = np.array([p for r in q for p in r.pop("per")]), np.random.default_rng(42)
        boot = [(lambda t: t[0] / t[1])(a[rng.integers(0, len(a), len(a))].sum(0)) for _ in range(1000)]
        total[k] = {"caught": [c, n], "recall_95": S.wilson(c, n), "by_scenario": dict(sc), "false_alarm_rate": round(sum(r["false_alarms"] for r in q) / sum(r["normal_user_days"] for r in q), 6),
                    "false_alarm_rate_95": [round(float(v), 6) for v in np.percentile(boot, [2.5, 97.5])], "worst_release": max(r["false_alarm_rate"] for r in q),
                    "normal_users_ever_flagged": round(sum(r["normal_users_with_an_alarm"] for r in q) / sum(r["normal_users"] for r in q), 4)}
        print(k, json.dumps(total[k]))
    print("chance sc2", [(r["release"], {k: v["chance_scenario_2"] for k, v in r["rules"].items()}) for r in res if r["rules"]["habit alone"]["chance_scenario_2"]])
    (HERE / "check.json").write_text(json.dumps({"total": total, "releases": res}, indent=1, default=int))


if __name__ == "__main__": {"train": train, "check": check}[sys.argv[1]]()
