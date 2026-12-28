"""Why the live rules alert so often. Looked at AFTER both halves were scored; half A only.   python why_A.py <work>"""
import json
import sys
from pathlib import Path

import numpy as np

import engine as en
from score import weekday

work = Path(sys.argv[1])
z = np.load(work / "scored_A.npz")
b = z["base"][~np.isin(z["base"][:, 0], z["service"])]
users, u = np.unique(b[:, 0], return_inverse=True)
alert, days = np.bincount(u, b[:, 3] > 0), np.bincount(u)
order = np.sort(alert)[::-1]
pct = lambda x: round(100 * float(x), 1)  # noqa: E731
out = {"accounts": len(users), "alert_days": int(alert.sum()),
       "alert_days_by_rule_pct": {k: pct((b[b[:, 3] > 0, 3] == i).mean()) for k, i in (("hour", 1), ("day", 2), ("week", 3))},
       "share_of_alert_days_from": {f"top {n} accounts": pct(order[:n].sum() / order.sum()) for n in (1, 2, 12)},
       "own_rate_of_the_median_account_pct": pct(np.median(alert / days)), "mean_of_account_rates_pct": pct((alert / days).mean()),
       "accounts_without_alert_pct": pct((alert == 0).mean()), "accounts_at_or_below_half_percent": pct((alert / days <= 0.005).mean()),
       "rate_monday_to_friday_pct": pct((b[weekday(b[:, 1]) < 5, 3] > 0).mean()), "rate_weekend_pct": pct((b[weekday(b[:, 1]) >= 5, 3] > 0).mean()),
       "user_days_on_weekends_pct": pct((weekday(b[:, 1]) >= 5).mean())}
rows = []
for p in range(16):
    a = np.fromfile(work / f"A{p:02d}.bin", dtype=np.int64).reshape(-1, 4)
    a = a[~np.isin(a[:, 0], z["service"])]
    h = en.local_hours(a[:, 1])
    k = a[:, 0] * 10**7 + h
    o = np.lexsort((a[:, 1], k))
    a, h, k = a[o], h[o], k[o]
    for g, hh in zip(np.split(a, np.flatnonzero(np.diff(k)) + 1), h[np.r_[0, np.flatnonzero(np.diff(k)) + 1]]):
        n = len(en.files_only(set(g[:, 2].tolist()), dict(zip(g[:, 2].tolist(), g[:, 3].tolist()))))
        if n >= en.HOUR:
            _, first = np.unique(g[:, 2], return_index=True)
            rows.append((int(hh) % 24, n, np.bincount(g[first, 1] // 60 - g[0, 1] // 60).max(), len(np.unique(g[:, 3]))))
r = np.array(rows)
work_h = (r[:, 0] >= 7) & (r[:, 0] < 19)
out["hours_with_20_or_more_files"] = {"count": len(r), "between_07_and_19_pct": pct(work_h.mean()), "between_00_and_05_pct": pct((r[:, 0] < 5).mean()),
    "median_files": float(np.median(r[:, 1])), "with_20_or_more_different_files_in_one_minute_pct": pct((r[:, 2] >= 20).mean()),
    "all_files_in_at_most_2_folders_pct": pct((r[:, 3] <= 2).mean()), "by_local_hour": np.bincount(r[:, 0], minlength=24).tolist()}
Path(__file__).with_name("why_A.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
print(json.dumps(out, indent=1))
