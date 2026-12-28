"""Grid for ideas.py on half A: python ideas_grid.py <work>. "count": all = new files, new = foreign files (own writes left out).
Wider caps than the protocol grid, so the whole trade-off between false alarms and detection is visible."""
import itertools
import json
import sys
from pathlib import Path

import numpy as np

from analyse import GRID, Half, rates, short
from score import TYPES

work = sys.argv[1]
h, z = Half("A", work), np.load(Path(work) / "ideas_A.npz")
b, a = z["base"], z["attacks"]
assert (b[:, :3] == h.base[:, :3]).all() and (a[:, :5] == h.att[:, :5]).all()
assert (b[:, 3:5] == h.base[:, 7:9]).all(), "new counts must equal the first scorer"
h.base, h.att = np.insert(b, 3, 0, axis=1), np.insert(a, 5, 0, axis=1)
live, rows = rates(h.per_user(h.live_b, h.live_a)), []
for v in itertools.product(["all", "new"], [0.9, 1.0], [1.5, 2, 3], [1, 1.5, 2, 3], [3, 10, 30, 100], [1, 3, 10]):
    p = dict(zip(GRID, v))
    r = rates(h.per_user(*h.candidate(p)))
    rows.append({**p, "count": {"all": "new", "new": "foreign"}[p["count"]], "mean_detection": float(np.mean([r[t] for t in TYPES])), **r,
                 "ok": r["false_alarm_pct"] <= 0.40 and all(r[t] >= live[t] - 5 for t in ("bulk_30", "bulk_100"))})
(Path(work) / "ideas_grid_A.json").write_text(json.dumps(short(rows)), encoding="utf-8")
print("qualify", sum(r["ok"] for r in rows), "of", len(rows))
for c in ("new", "foreign"):
    mine = [r for r in rows if r["count"] == c]
    print(c, "lowest false alarms", short(min(mine, key=lambda r: r["false_alarm_pct"])))
    for cap in (0.5, 1, 2, 3, 5, 8, 12):
        best = [r for r in mine if r["false_alarm_pct"] <= cap]
        if best:
            print(c, "best at", cap, short(max(best, key=lambda r: r["mean_detection"])))
    keep = [r for r in mine if r["bulk_30"] >= 95]
    if keep:
        print(c, "bulk_30 kept", short(min(keep, key=lambda r: r["false_alarm_pct"])))
    ok = np.ones(len(h.base), bool) & h.b_ok
    col = 4 if c == "new" else 7
    print(c, "share of user-days with an hour of at least 20/30/100/300/1000/3000:",
          [round(100 * float((h.base[ok, col] >= t).mean()), 2) for t in (20, 30, 100, 300, 1000, 3000)])
