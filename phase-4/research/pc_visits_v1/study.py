"""Rule 2.8 (src/pc_visits.py) on CERT.   study.py design (r4.2, r5.2)   |   study.py check (the seven other releases, once, after the freeze)"""
import hashlib, importlib.util, json, sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "src")]
import pc_visits as P
s = importlib.util.spec_from_file_location("v3_evaluate", HERE.parent / "insider_target_v1" / "evaluate.py"); E = importlib.util.module_from_spec(s); s.loader.exec_module(E)
S = E.S


def one(release):
    x = E.Data(release)
    visits = P.first_visits(x.rel.logons)
    new = {n: P.alert_days(v, x.first[n]) for n, v in visits.items()}
    out = {"release": release, "chance_scenario_4": E.chance(x, new, 4), "chance_scenario_4_both": E.chance(x, S.merge(x.live, new), 4), "rules": {}}
    normal = [n for n in x.rel.rows if n not in x.ins]
    for k, h in {"live 2.5": x.live, "rule 2.8 alone": new, "2.5 + 2.8": S.merge(x.live, new)}.items():
        q, first = S.score(x.rel, x.ins, x.bad, h, full=True)
        out["rules"][k] = {**{a: q[a] for a in ("false_alarms", "normal_user_days", "false_alarm_rate", "normal_users", "normal_users_with_an_alarm")},
                           "by_scenario": {a: [b["caught"], b["insiders"]] for a, b in q["by_scenario"].items()},
                           "days_to_first_alert": {n: None if d is None else d - x.ins[n]["first"] for n, d in first.items()},
                           "per": [[len({d for d in h.get(n, ()) if (n, d) not in x.bad}), len(x.rel.active[n])] for n in normal]}
    return out


def run(releases):
    with ProcessPoolExecutor(3) as ex: res = list(ex.map(one, releases))
    total = {}
    for k in res[0]["rules"]:
        q = [r["rules"][k] for r in res]; sc = defaultdict(lambda: [0, 0])
        for r in q:
            for a, b in r["by_scenario"].items(): sc[a][0] += b[0]; sc[a][1] += b[1]
        c, n = (sum(b[i] for b in sc.values()) for i in (0, 1))
        a, rng = np.array([p for r in q for p in r.pop("per")]), np.random.default_rng(42)
        boot = [(lambda t: t[0] / t[1])(a[rng.integers(0, len(a), len(a))].sum(0)) for _ in range(1000)]
        total[k] = {"caught": [c, n], "recall_95": S.wilson(c, n), "by_scenario": dict(sc), "false_alarm_rate": round(sum(r["false_alarms"] for r in q) / sum(r["normal_user_days"] for r in q), 6),
                    "false_alarm_rate_95": [round(float(v), 6) for v in np.percentile(boot, [2.5, 97.5])], "worst_release": max(r["false_alarm_rate"] for r in q),
                    "normal_users_ever_flagged": round(sum(r["normal_users_with_an_alarm"] for r in q) / sum(r["normal_users"] for r in q), 4)}
        print(k, json.dumps(total[k]))
    return {"total": total, "releases": res}


if __name__ == "__main__":
    if sys.argv[1] == "design":
        out = run(("r4.2", "r5.2"))
    else:
        for line in (HERE / "protocol.sha256").read_text().splitlines():
            h, f = line.split()
            if hashlib.sha256((HERE / f).read_bytes()).hexdigest() != h: sys.exit(f"{f} was changed after the freeze")
        (HERE / "check.json").open("x").write("{}")
        out = run(E.TEST)
    (HERE / f"{sys.argv[1]}.json").write_text(json.dumps(out, indent=1, default=int))
