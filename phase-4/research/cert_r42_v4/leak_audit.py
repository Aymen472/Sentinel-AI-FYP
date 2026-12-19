"""Where did v3's AUC 1.000 come from, and is it gone? Train+validation days only; the 2011 test period is dropped on load."""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "cert_r42_v3")]
import evaluate_v3 as v3  # noqa: E402
import features_v4 as f4  # noqa: E402

raw = pd.read_pickle(v3.V1 / "userdays.pkl")
raw = raw[raw["split"] != "test"]
bad = set(raw.loc[raw["malicious"] == 1, "user"])
rest = np.array(sorted(set(raw["user"]) - bad))
raw = raw[raw["user"].isin(bad | set(np.random.default_rng(0).choice(rest, 300, replace=False)))].copy()
out = {"rows": len(raw), "users": int(raw["user"].nunique()), "insiders": len(bad)}

n = raw[(raw["malicious"] == 0) & (raw["day"].dt.dayofweek < 5)]
same = lambda c, d: float((d[c] == d["user"].map(n.groupby("user")[c].agg(lambda x: x.mode().iloc[0]))).mean())
m = raw[raw["malicious"] == 1]
cols = ["http_visits", "logons", "login_hour", "emails_sent", "usb_connects", "file_copies"]
out["share_of_days_equal_to_own_most_common_value"] = {
    c: {"normal_weekdays": round(same(c, n[n[c] > 0] if c in ("usb_connects", "file_copies") else n), 3),
        "malicious_days": round(same(c, m), 3)} for c in cols}


def cv(X, y, g):
    p = np.zeros(len(y))
    for a, b in StratifiedGroupKFold(4, shuffle=True, random_state=0).split(X, y, g):
        mdl = HistGradientBoostingClassifier(max_iter=100, learning_rate=0.08, max_leaf_nodes=15, min_samples_leaf=40,
                                             class_weight="balanced", early_stopping=False, random_state=42)
        p[b] = mdl.fit(X[a], y[a]).predict_proba(X[b])[:, 1]
    return {"roc_auc": round(roc_auc_score(y, p), 4), "pr_auc": round(average_precision_score(y, p), 4)}


def noisy(d, sigma):
    """Same data, but the constant daily web total gets realistic day-to-day variation (log-normal)."""
    d, rng = d.copy(), np.random.default_rng(1)
    d["http_visits"] = np.round(d["http_visits"] * rng.lognormal(0, sigma, len(d)))
    return d


def total_web(d):
    """The five total-web-visit features of v3, nothing else."""
    d = d.sort_values(["user", "day"]).reset_index(drop=True)
    u, h = d["user"], d["http_visits"].astype(float)
    r = lambda s, w, how, m=1: getattr(s.groupby(u, sort=False).rolling(w, min_periods=m), how)().reset_index(level=0, drop=True).sort_index()
    p = h.groupby(u, sort=False).shift(1)
    mean, std, s7 = r(p, 60, "mean", 5), r(p, 60, "std", 5), r(h, 7, "sum")
    X = np.c_[h, ((h - mean) / std.clip(lower=0.25)).clip(-10, 20).fillna(0), s7, r(h, 28, "sum"),
              (s7 / d.groupby("user").cumcount().add(1).clip(upper=7) - mean).fillna(0), h - h.groupby([d["day"], d["role"]]).transform("mean")]
    return X.astype("float32"), d["malicious"].to_numpy(), u.to_numpy()


for sigma in (0.0, 0.1, 0.3):
    out[f"total_web_visits_only, noise {sigma}"] = cv(*total_web(noisy(raw, sigma) if sigma else raw))
    print(sigma, out[f"total_web_visits_only, noise {sigma}"], flush=True)
ud, X = f4.build(raw)
y, g = ud["malicious"].to_numpy(), ud["user"].to_numpy()
groups = {"v4 all": list(X.columns), "v4 USB+copy only": [c for c in X if c.startswith(("usb", "copy", "exe", "night_usb", "night_copy"))],
          "v4 web share only": [c for c in X if "share" in c], "v4 night/other_pc only": [c for c in X if c.startswith(("night", "other"))]}
for k, cs in groups.items():
    out[k] = {"n": len(cs), **cv(X[cs].to_numpy(), y, g)}
    print(k, out[k], flush=True)
ud, X = f4.build(noisy(raw, 0.3))
out["v4 all, web total noise 0.3"] = cv(X.to_numpy(), ud["malicious"].to_numpy(), ud["user"].to_numpy())
print("v4 noisy", out["v4 all, web total noise 0.3"], flush=True)
ud, X = f4.build(raw)
single = {c: roc_auc_score(y, X[c].fillna(X[c].median())) for c in X}
out["v4_best_single_features_auc"] = {k: round(v, 3) for k, v in sorted(single.items(), key=lambda t: -abs(t[1] - .5))[:8]}
print(out["share_of_days_equal_to_own_most_common_value"], out["v4_best_single_features_auc"])
(HERE / "leak_audit.json").write_text(json.dumps(out, indent=1))
