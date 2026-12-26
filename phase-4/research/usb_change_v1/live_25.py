"""r5.2 numbers of exactly what went live (2.4 + visitor + handoff, frozen limits), and of the visitor rule without the limit on earlier
visits to other PCs, which one PC cannot see. Written after the scoring; no limit is chosen here. -> live_25.json"""
import json

import study as S

rel = S.Release(S.DATA / "cert_r52" / "events.npz")
ins, bad = S.load_answers("r5.2")
r24 = {n: v["odd_hour"] + v["rate"] for n, v in rel.rules_24().items()}
vis, hand = rel.visits(), S.handoff_days(S.handoffs(rel, 2, 20), 3, 30, 0.1)
out = {}
for name, limit in (("live 2.5 (2.4 + visitor + handoff)", 0), ("the same, visits to other PCs not seen", 10 ** 9)):
    v = S.visitor_days(vis, 2, 20, limit)
    out[name], first = S.score(rel, ins, bad, S.merge(r24, v, hand), full=True)
    n = sum(x is not None for x in first.values())
    out[name].update(caught=n, insiders=len(ins), recall_95=S.wilson(n, len(ins)))
    if limit:
        out["visitor alone, visits to other PCs not seen"], _ = S.score(rel, ins, bad, v, full=True)
base, first = S.score(rel, ins, bad, r24, full=True)
n = sum(x is not None for x in first.values())
out["2.4"] = {**base, "caught": n, "insiders": len(ins), "recall_95": S.wilson(n, len(ins))}
(S.HERE / "live_25.json").write_text(json.dumps(out, indent=1))
for k, v in out.items():
    print(k, v.get("caught"), v.get("recall_95"), {a: v[a] for a in ("false_alarms", "false_alarm_rate", "false_alarm_rate_95", "alerts_per_1000_users_per_weekday", "normal_users_with_an_alarm")},
          {s: (b["caught"], b["insiders"], b["recall_95"]) for s, b in v["by_scenario"].items()})
