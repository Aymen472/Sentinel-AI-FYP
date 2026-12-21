"""Rules 2 against 2.1 (2026-12-21) on the same stored hours of this PC, walk-forward baseline from earlier days only.

2   = the PowerShell volume rule counts every event.
2.1 = an identical PowerShell command counts at most PS_REPEAT_CAP events per window (ps_volume).
Attack hours are the project's own announced tests; every other hour is treated as normal use.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
import build_live_baseline as b  # noqa: E402

H = "DESKTOP-839O98J\\"
ATTACKS = {("2026-12-07T14", H + "sentinel_bf_test"), ("2026-12-16T11", H + "IT STOCK"), ("2026-12-16T11", H + "sentinel_test"),
           ("2026-12-16T12", H + "IT STOCK"), ("2026-12-16T12", H + "sentinel_test"), ("2026-12-16T13", H + "IT STOCK")}


def stats(rows, start):
    rows = [r for r in rows if r["window"][:10] >= start]
    att = [r for r in rows if (r["window"][:13], r["user"]) in ATTACKS]
    nor = [r for r in rows if (r["window"][:13], r["user"]) not in ATTACKS]
    fp = [r for r in nor if r["v2"]["alert"]]
    return {"normal_user_hours": len(nor), "false_alerts": len(fp), "false_alerts_high": sum(r["v2"]["severity"] == "high" for r in fp),
            "attack_user_hours": len(att), "attack_caught": sum(r["v2"]["alert"] for r in att)}


new = sorted(b.load_history(), key=lambda r: r["window"])
old = [{**r, "signals": {k: v for k, v in r["signals"].items() if k != "ps_volume"}} if r["user"] else r for r in new]
res = {"rules_2": b.walk_forward(old), "rules_2.1": b.walk_forward(new)}
out = {"last_hour_utc": max(r["window"] for r in new)[:13],
       **{f"from {s}": {k: stats(v, s) for k, v in res.items()} for s in ("2026-11-30", "2026-12-09", "2026-12-19")}}
(HERE / "results_ps_volume.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1))
