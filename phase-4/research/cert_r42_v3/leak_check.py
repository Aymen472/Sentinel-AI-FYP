"""Why is the supervised model almost perfect? Group ablations on train+validation users only (test is not used)."""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import evaluate_v3 as e  # noqa: E402

raw = pd.read_pickle(e.V1 / "userdays.pkl")
raw = raw[raw["split"] != "test"]
bad = set(raw.loc[raw["malicious"] == 1, "user"])
rest = np.array(sorted(set(raw["user"]) - bad))
keep = bad | set(np.random.default_rng(0).choice(rest, 250, replace=False))
ud, X, rules = e.build(raw[raw["user"].isin(keep)])
y, g = ud["malicious"].to_numpy(), ud["user"].to_numpy()
cols = list(X.columns)
groups = {"all": cols, "raw same-day values only": [c for c in cols if c in e.BASE + ["login_hour", "is_weekend"]],
          "no USB features": [c for c in cols if "usb" not in c],
          "no USB, no file": [c for c in cols if "usb" not in c and "file" not in c],
          "USB features only": [c for c in cols if "usb" in c],
          "no peer features": [c for c in cols if not c.endswith("_peer")],
          "own z only": [c for c in cols if c.endswith("_own_z")]}
VOLUME = ("http_visits", "after_hours_http", "emails_sent", "session_duration_min", "data_volume_mb", "logons")
vol = [c for c in cols if c in VOLUME or any(c == f"{v}_{s}" for v in VOLUME for s in ("own_z", "s7", "s28", "wk_delta", "peer"))]
groups["no total-volume features"] = [c for c in cols if c not in vol]
groups["total web visits only"] = [c for c in vol if c.startswith("http_visits")]
out = {}
for n, m in (("malicious", y == 1), ("normal, same users", (y == 0) & np.isin(g, list(bad)))):
    q = X.loc[m, "http_visits_own_z"].quantile([0.1, 0.5, 0.9]).round(2).tolist()
    out[f"http_visits_own_z p10/p50/p90, {n}"] = q
    print(n, q, flush=True)
tr, te = next(GroupShuffleSplit(1, test_size=0.4, random_state=1).split(X, y, g))
mk = lambda: HistGradientBoostingClassifier(max_iter=150, learning_rate=0.08, max_leaf_nodes=15, min_samples_leaf=40,
                                            class_weight="balanced", early_stopping=False, random_state=42)
for n, cs in groups.items():
    m = mk().fit(X.iloc[tr][cs], y[tr])
    p = m.predict_proba(X.iloc[te][cs])[:, 1]
    out[n] = {"roc_auc": round(roc_auc_score(y[te], p), 4), "pr_auc": round(average_precision_score(y[te], p), 4)}
    print(n, out[n], flush=True)
    if n == "all":
        sub = np.concatenate([te[y[te] == 1], te[y[te] == 0][::8]])
        pi = permutation_importance(m, X.iloc[sub][cs], y[sub], scoring="average_precision", n_repeats=2, random_state=0)
        out["top_features"] = [(cs[i], round(float(pi.importances_mean[i]), 4)) for i in np.argsort(-pi.importances_mean)[:12]]
        print(out["top_features"], flush=True)
(HERE / "leak_check.json").write_text(json.dumps(out, indent=1))
