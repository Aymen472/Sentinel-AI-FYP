"""CERT r4.2 v3: per-user trailing baselines + supervised model + scenario rules (see protocol.json).

Reads v1's userdays.pkl read-only and writes only to this folder. Never touches phase-4/models.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.model_selection import GroupKFold
from sklearn.preprocessing import StandardScaler

HERE = Path(__file__).resolve().parent
V1 = HERE.parent / "cert_r42_v1"
sys.path.insert(0, str(V1))
import evaluate as v1  # noqa: E402  (same metric and bootstrap code as v1)

SEED = 42
BASE = ["logons", "after_hours_logons", "logons_on_other_pcs", "usb_connects", "after_hours_usb_connects",
        "file_copies", "after_hours_file_copies", "exe_or_zip_file_copies", "emails_sent",
        "emails_to_external_domain", "email_attachments", "data_volume_mb", "http_visits", "http_visits_job_sites",
        "http_visits_cloud_storage_or_leak_sites", "after_hours_http", "distinct_systems_accessed",
        "session_duration_min"]
NAMES = ("IF", "SUP", "RULES", "ENS")


def build(ud: pd.DataFrame):
    """Causal features: rows are sorted by user and day, every history statistic is shifted by one row."""
    ud = ud.sort_values(["user", "day"]).reset_index(drop=True)
    X = {c: ud[c].astype(float) for c in BASE}
    X["login_hour"], X["is_weekend"] = ud["login_hour"].fillna(-1).astype(float), ud["is_weekend"].astype(float)
    g = ud.groupby("user", sort=False)
    prev = g[BASE].shift(1)
    u = ud["user"]

    def roll(frame, n, how, minp=1):
        r = frame.groupby(u, sort=False).rolling(n, min_periods=minp)
        return getattr(r, how)().reset_index(level=0, drop=True).sort_index()

    m60, s60 = roll(prev, 60, "mean", 5), roll(prev, 60, "std", 5)
    s7, s28 = roll(ud[BASE], 7, "sum"), roll(ud[BASE], 28, "sum")
    n7, n28 = g.cumcount().add(1).clip(upper=7), g.cumcount().add(1).clip(upper=28)
    peer = ud.groupby(["day", "role"])[BASE].transform("mean")
    for c in BASE:
        X[f"{c}_own_z"] = ((ud[c] - m60[c]) / s60[c].clip(lower=0.25)).clip(-10, 20).fillna(0.0)
        X[f"{c}_s7"], X[f"{c}_s28"] = s7[c], s28[c]
        X[f"{c}_wk_delta"] = (s7[c] / n7 - m60[c]).fillna(0.0)
        X[f"{c}_peer"] = ud[c] - peer[c]
    for c in ("usb_connects", "after_hours_logons"):
        used = (ud[c] > 0).astype(int)
        X[f"{c}_prior_days"] = (used.groupby(u, sort=False).cumsum() - used).astype(float)
        X[f"{c}_first"] = ((used == 1) & (X[f"{c}_prior_days"] == 0)).astype(float)
    X["history_days"] = g.cumcount().clip(upper=60).astype(float)
    few = X["usb_connects_prior_days"] <= 3
    old_job = m60["http_visits_job_sites"]
    r1 = (ud["after_hours_usb_connects"] > 0) & few
    r2 = (ud["usb_connects"] >= m60["usb_connects"] + 3) & (s28["http_visits_job_sites"] / n28 >= 1.5 * old_job) & (
        s28["http_visits_job_sites"] > 0)
    r3 = (ud["logons_on_other_pcs"] > 0) & ((ud["usb_connects"] > 0) | (ud["exe_or_zip_file_copies"] > 0)) & few
    rules = r1.astype(int) + r2.astype(int) + r3.astype(int)
    return ud, pd.DataFrame(X).astype("float32"), rules.to_numpy(float)


def rank(ref: np.ndarray, s: np.ndarray) -> np.ndarray:
    return np.searchsorted(np.sort(ref), s, side="right") / len(ref)


def fit(X: np.ndarray, y: np.ndarray) -> dict:
    n = X[y == 0]
    sc = StandardScaler().fit(n)
    iso = IsolationForest(n_estimators=300, max_samples=256, random_state=SEED, n_jobs=4).fit(sc.transform(n))
    sup = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=40,
                                         l2_regularization=1.0, class_weight="balanced", early_stopping=False,
                                         random_state=SEED).fit(X, y)
    m = {"scaler": sc, "iso": iso, "sup": sup}
    m["ref_if"] = np.sort(-iso.decision_function(sc.transform(X)))[::20]
    m["ref_sup"] = np.sort(sup.predict_proba(X)[:, 1])[::20]
    return m


def score(m: dict, X: np.ndarray, rules: np.ndarray) -> dict:
    a = -m["iso"].decision_function(m["scaler"].transform(X))
    s = m["sup"].predict_proba(X)[:, 1]
    ens = 0.5 * rank(m["ref_sup"], s) + 0.2 * rank(m["ref_if"], a) + 0.3 * np.minimum(rules / 3.0, 1.0)
    return {"IF": a, "SUP": s, "RULES": rules, "ENS": ens}


def main() -> None:
    t0 = time.time()
    sha = hashlib.sha256((HERE / "protocol.json").read_bytes()).hexdigest()
    assert sha == (HERE / "protocol.sha256").read_text().strip(), "protocol.json changed after freezing"
    ud, Xd, rules = build(pd.read_pickle(V1 / "userdays.pkl"))
    X, y = Xd.to_numpy(), ud["malicious"].to_numpy()
    dev, te = (ud["split"] != "test").to_numpy(), (ud["split"] == "test").to_numpy()
    print("features", X.shape, round(time.time() - t0), "s", flush=True)
    Xv, yv, rv, gv = X[dev], y[dev], rules[dev], ud.loc[dev, "user"].to_numpy()
    oof = {k: np.zeros(len(yv)) for k in NAMES}
    for i, (a, b) in enumerate(GroupKFold(5).split(Xv, yv, gv)):
        s = score(fit(Xv[a], yv[a]), Xv[b], rv[b])
        for k in NAMES:
            oof[k][b] = s[k]
        print("fold", i, round(time.time() - t0), "s", flush=True)
    thr, cv = {}, {}
    for k in NAMES:
        # RULES is an integer count: one rule fired is the alert condition
        thr[k] = 1.0 if k == "RULES" else float(np.quantile(oof[k][yv == 0], 0.99))
        cv[k] = v1.point_metrics(yv, (oof[k] >= thr[k]).astype(int), oof[k])
        print("CV", k, {m: round(cv[k][m], 4) for m in ("roc_auc", "pr_auc", "precision", "recall", "fpr")}, flush=True)
    primary = max(NAMES, key=lambda k: cv[k]["pr_auc"])
    final = fit(Xv, yv)
    st = score(final, X[te], rules[te])
    d = ud[te].reset_index(drop=True)
    seen = set(ud.loc[dev & (y == 1), "user"])
    disjoint = (~d["user"].isin(seen)).to_numpy()
    out = {"protocol_sha256": sha, "n_features": X.shape[1], "primary_by_cv_pr_auc": primary, "thresholds": thr,
           "cv_out_of_fold": cv, "test": {}, "test_user_disjoint": {}}
    for k in NAMES:
        al = (st[k] >= thr[k]).astype(int)
        for name, mask in (("test", np.ones(len(d), bool)), ("test_user_disjoint", disjoint)):
            dd = d[mask]
            r = v1.point_metrics(dd["malicious"].to_numpy(), al[mask], st[k][mask])
            r["per_scenario"] = v1.per_scenario(dd, al[mask])
            r["alerts_per_day_per_1000_users"] = v1.operational(dd, al[mask])
            r["normal_users_with_a_false_alert"] = int(dd[(al[mask] == 1) & (dd["malicious"] == 0).to_numpy()]["user"].nunique())
            if k == primary:
                r["ci95_user_bootstrap"] = v1.bootstrap(dd, al[mask], st[k][mask])
            out[name][k] = r
        print("TEST", k, {m: round(out["test"][k][m], 4) for m in ("roc_auc", "pr_auc", "precision", "recall", "f1", "fpr")},
              {s: f"{x['detected']}/{x['insiders_in_split']}" for s, x in out["test"][k]["per_scenario"].items()}, flush=True)
    out["seconds"] = round(time.time() - t0, 1)
    joblib.dump({"model": final, "features": list(Xd.columns), "thresholds": thr, "primary": primary,
                 "note": "research only, CERT r4.2 synthetic data"}, HERE / "cert_r42_v3_model.pkl")
    (HERE / "results.json").write_text(json.dumps(out, indent=1, default=float), encoding="utf-8")
    print("primary", primary, json.dumps(out["test"][primary].get("ci95_user_bootstrap")), out["seconds"], "s")


if __name__ == "__main__":
    main()
