"""CERT r4.2 evaluation following protocol.json (frozen, sha256 in protocol.sha256).

A(i)  frozen Phase 4 bundle, read-only, contract features, its own alert decision (risk >= engine threshold).
A(ii) research IsolationForest on contract + CERT-native + per-user/per-role baseline features, normal-only train.
Ablation: same IsolationForest, contract features + baselines only.
Writes results.json in this folder. Never writes to phase-4/models.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

HERE = Path(__file__).resolve().parent
PHASE4 = HERE.parents[1]
sys.path.insert(0, str(PHASE4 / "src"))
from insider_engine import InsiderThreatEngine  # noqa: E402

BUNDLE = PHASE4 / "models" / "insider_model_bundle.pkl"
BUNDLE_SHA = "82c453fb428a7b9cc7fd04968d1b1710657d0b700b61113050f1b26eb2bd3a91"
PROTO_FILE = HERE / "protocol.json"
CONTRACT = ["login_hour", "is_weekend", "failed_logins", "db_queries", "files_downloaded", "unique_ips",
            "session_duration_min", "data_volume_mb", "distinct_systems_accessed", "off_hours_flag"]
SEED = 42
N_BOOT = 2000
MIN_STD = 0.25


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def point_metrics(y: np.ndarray, alert: np.ndarray, score: np.ndarray) -> Dict[str, float]:
    tp = int(((alert == 1) & (y == 1)).sum()); fp = int(((alert == 1) & (y == 0)).sum())
    fn = int(((alert == 0) & (y == 1)).sum()); tn = int(((alert == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    out = {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": prec, "recall": rec, "f1": f1,
           "fpr": fp / (fp + tn) if fp + tn else 0.0}
    if 0 < y.sum() < len(y):
        out["roc_auc"] = float(roc_auc_score(y, score))
        out["pr_auc"] = float(average_precision_score(y, score))
    return out


def bootstrap(df: pd.DataFrame, alert: np.ndarray, score: np.ndarray) -> Dict[str, List[float]]:
    """Per-USER block bootstrap: resample users with replacement."""
    rng = np.random.default_rng(SEED)
    users = df["user"].to_numpy()
    uniq, inv = np.unique(users, return_inverse=True)
    rows_by_user = [np.where(inv == i)[0] for i in range(len(uniq))]
    y = df["malicious"].to_numpy()
    stats: Dict[str, List[float]] = {k: [] for k in ("precision", "recall", "f1", "fpr", "roc_auc")}
    for _ in range(N_BOOT):
        pick = rng.integers(0, len(uniq), len(uniq))
        idx = np.concatenate([rows_by_user[i] for i in pick])
        m = point_metrics(y[idx], alert[idx], score[idx])
        for k in stats:
            if k in m:
                stats[k].append(m[k])
    return {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] if v else None for k, v in stats.items()}


def per_scenario(df: pd.DataFrame, alert: np.ndarray) -> Dict[str, Any]:
    out = {}
    d = df.assign(alert=alert)
    for sc in (1, 2, 3):
        ins = d[(d["scenario"] == sc) & (d["malicious"] == 1)]
        users = sorted(ins["user"].unique())
        detected, delays = 0, []
        for u in users:
            mal_days = ins[ins["user"] == u]
            hit = mal_days[mal_days["alert"] == 1]
            if len(hit):
                detected += 1
                delays.append(int((hit["day"].min() - mal_days["day"].min()).days))
        out[str(sc)] = {"insiders_in_split": len(users), "detected": detected,
                        "median_days_to_first_alert": float(np.median(delays)) if delays else None}
    return out


def operational(df: pd.DataFrame, alert: np.ndarray) -> float:
    days = df["day"].nunique()
    users = df["user"].nunique()
    return round(float(alert.sum()) / days / users * 1000, 2) if days and users else 0.0


def add_baselines(ud: pd.DataFrame, cols: List[str]) -> List[str]:
    """Per-user and per-role z-scores fitted on NORMAL TRAIN user-days only."""
    fit = ud[(ud["split"] == "train") & (ud["malicious"] == 0)]
    new = []
    for c in cols:
        g_mean, g_std = fit[c].mean(), max(fit[c].std(ddof=0), MIN_STD)
        us = fit.groupby("user")[c].agg(["mean", "std"])
        rs = fit.groupby("role")[c].agg(["mean", "std"])
        um = ud["user"].map(us["mean"]).fillna(g_mean)
        usd = ud["user"].map(us["std"]).fillna(g_std).clip(lower=MIN_STD)
        rm = ud["role"].map(rs["mean"]).fillna(g_mean)
        rsd = ud["role"].map(rs["std"]).fillna(g_std).clip(lower=MIN_STD)
        ud[f"{c}_user_z"] = ((ud[c] - um) / usd).clip(-10, 20)
        ud[f"{c}_role_z"] = ((ud[c] - rm) / rsd).clip(-10, 20)
        new += [f"{c}_user_z", f"{c}_role_z"]
    return new


def run_iforest(ud: pd.DataFrame, feats: List[str]) -> Dict[str, Any]:
    tr = ud[(ud["split"] == "train") & (ud["malicious"] == 0)]
    scaler = StandardScaler().fit(tr[feats].to_numpy(float))
    model = IsolationForest(n_estimators=300, max_samples=256, random_state=SEED, n_jobs=-1)
    model.fit(scaler.transform(tr[feats].to_numpy(float)))
    score = -model.decision_function(scaler.transform(ud[feats].to_numpy(float)))
    val = ud["split"].to_numpy() == "validation"
    yv = ud["malicious"].to_numpy()
    thr_primary = float(np.quantile(score[val & (yv == 0)], 0.99))
    # secondary: F1-optimal on validation (reported only)
    cand = np.quantile(score[val], np.linspace(0.80, 0.9999, 400))
    f1s = [point_metrics(yv[val], (score[val] >= t).astype(int), score[val])["f1"] for t in cand]
    thr_f1 = float(cand[int(np.argmax(f1s))])
    return {"score": score, "thr_primary": thr_primary, "thr_f1": thr_f1}


def report_block(ud: pd.DataFrame, score: np.ndarray, alert: np.ndarray, split: str) -> Dict[str, Any]:
    m = (ud["split"] == split).to_numpy()
    d = ud[m]
    res = point_metrics(d["malicious"].to_numpy(), alert[m], score[m])
    res["per_scenario"] = per_scenario(d, alert[m])
    res["alerts_per_day_per_1000_users"] = operational(d, alert[m])
    if split == "test":
        res["ci95_user_bootstrap"] = bootstrap(d, alert[m], score[m])
    return res


def main() -> None:
    t0 = time.time()
    proto_sha = sha256(PROTO_FILE)
    assert proto_sha == (HERE / "protocol.sha256").read_text().strip(), "protocol.json changed after freezing"
    b_before = sha256(BUNDLE)
    ud = pd.read_pickle(HERE / "userdays.pkl").sort_values(["day", "user"]).reset_index(drop=True)
    out: Dict[str, Any] = {"protocol_sha256": proto_sha, "frozen_bundle_ok_before": b_before == BUNDLE_SHA,
                           "rows": {s: int((ud["split"] == s).sum()) for s in ("train", "validation", "test")}}

    # ------------------------------------------------------------ A(i) frozen transfer
    eng = InsiderThreatEngine.load(BUNDLE)
    g = eng.baseline_transformer.global_stats
    fr = ud[["user", "role"] + CONTRACT].copy().rename(columns={"user": "user_id"})
    fr["db_queries"] = round(g["db_queries"]["mean"], 2)            # as the live Windows path imputes it
    fr["login_hour"] = fr["login_hour"].fillna(round(eng.baseline_transformer.global_mean_hour))
    parts = [eng.score_dataframe(fr.iloc[i:i + 50000]) for i in range(0, len(fr), 50000)]
    sc = pd.concat(parts)
    a_score = sc["risk_score"].to_numpy(float)
    a_alert = sc["alert"].to_numpy().astype(int)
    out["A_i_frozen_transfer"] = {
        "alert_rule": f"engine decision: risk_score >= {eng.alert_threshold}",
        "validation": report_block(ud, a_score, a_alert, "validation"),
        "test": report_block(ud, a_score, a_alert, "test"),
    }
    print("A(i) done", round(time.time() - t0), "s", flush=True)

    # ------------------------------------------------------------ A(ii) research candidate + ablation
    proto = json.loads(PROTO_FILE.read_text(encoding="utf-8"))
    native = proto["features"]["cert_native"]
    ud["login_hour"] = ud["login_hour"].fillna(ud.groupby("user")["login_hour"].transform("mean")).fillna(12)
    numeric = [c for c in CONTRACT if c not in ("failed_logins", "db_queries", "is_weekend", "off_hours_flag")]
    base_contract = add_baselines(ud, numeric)
    base_native = add_baselines(ud, native)
    variants = {
        "A_ii_candidate": CONTRACT + native + base_contract + base_native,
        "ablation_contract_only": CONTRACT + base_contract,
    }
    for name, feats in variants.items():
        r = run_iforest(ud, feats)
        alert = (r["score"] >= r["thr_primary"]).astype(int)
        alert_f1 = (r["score"] >= r["thr_f1"]).astype(int)
        out[name] = {
            "n_features": len(feats),
            "threshold_primary_val_fpr_1pct": r["thr_primary"],
            "validation": report_block(ud, r["score"], alert, "validation"),
            "test": report_block(ud, r["score"], alert, "test"),
            "secondary_f1_opt_threshold": {"threshold": r["thr_f1"],
                                           "test": point_metrics(ud.loc[ud["split"] == "test", "malicious"].to_numpy(),
                                                                 alert_f1[(ud["split"] == "test").to_numpy()],
                                                                 r["score"][(ud["split"] == "test").to_numpy()])},
        }
        print(name, "done", round(time.time() - t0), "s", flush=True)

    out["frozen_bundle_ok_after"] = sha256(BUNDLE) == BUNDLE_SHA
    out["seconds"] = round(time.time() - t0, 1)
    (HERE / "results.json").write_text(json.dumps(out, indent=1, default=float), encoding="utf-8")
    for k in ("A_i_frozen_transfer", "A_ii_candidate", "ablation_contract_only"):
        t = out[k]["test"]
        print(k, {m: round(t.get(m, 0), 4) for m in ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc")},
              "CI", t.get("ci95_user_bootstrap"))


if __name__ == "__main__":
    main()
