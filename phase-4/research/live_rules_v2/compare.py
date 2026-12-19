"""Before/after of the live Windows rules on this PC's stored hours (walk-forward: baseline from earlier days only).

"Before" = the rules of commit 9290eb7, scored on the same stored events (local file before_sessions.json: one row per user and hour).
"After"  = live_rules.py, from phase-4/data/live_baseline/walk_forward.jsonl (build_live_baseline.py --evaluate).
Attack hours are the project's own announced tests; every other hour is treated as normal use.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
H = "DESKTOP-839O98J\\"
ATTACKS = {("2026-12-07T14", H + "sentinel_bf_test"), ("2026-12-16T11", H + "IT STOCK"), ("2026-12-16T11", H + "sentinel_test"),
           ("2026-12-16T12", H + "IT STOCK"), ("2026-12-16T12", H + "sentinel_test"), ("2026-12-16T13", H + "IT STOCK")}
PERIODS = {"all hours (30 Nov - 19 Dec)": "2026-11-30", "from 9 Dec": "2026-12-09"}


def stats(rows, start, end):
    rows = [r for r in rows if start <= r["w"][:10] and r["w"] < end]
    att = [r for r in rows if (r["w"], r["user"]) in ATTACKS]
    nor = [r for r in rows if (r["w"], r["user"]) not in ATTACKS]
    fp = [r for r in nor if r["alert"]]
    return {"normal_user_hours": len(nor), "false_alerts": len(fp), "false_alerts_high": sum(r["severity"] == "high" for r in fp),
            "false_alert_rate": round(len(fp) / max(len(nor), 1), 4), "attack_user_hours": len(att),
            "attack_caught": sum(r["alert"] for r in att)}


before = json.loads((HERE.parents[1] / "data/live_baseline/before_sessions.json").read_text(encoding="utf-8"))
after = [{"w": r["window"][:13], "user": r["user"], "alert": r["v2"]["alert"], "severity": r["v2"]["severity"]}
         for r in map(json.loads, (HERE.parents[1] / "data/live_baseline/walk_forward.jsonl").read_text(encoding="utf-8").splitlines())]
end = min(max(r["w"] for r in before), max(r["w"] for r in after))  # compare complete hours present in both
out = {p: {"before": stats(before, s, end), "after": stats(after, s, end)} for p, s in PERIODS.items()}
(HERE / "results.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1))
