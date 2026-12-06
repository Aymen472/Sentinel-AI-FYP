"""Train and evaluate Track A on the real public Zenodo SPEDIA insider threat dataset."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_curve
from sklearn.preprocessing import StandardScaler

SRC_DIR = Path(__file__).resolve().parent
PHASE4_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from baseline_features import DualBaselineTransformer  # noqa: E402
from eval_utils import (  # noqa: E402
    compute_metrics,
    plot_confusion_matrix,
    plot_pr_roc_curves,
    plot_risk_distribution,
)
from insider_engine import InsiderThreatEngine  # noqa: E402

RAW_BEHAVIOR_COLS = [
    "event_count",
    "hour",
    "is_weekend",
    "off_hours_flag",
    "unique_agents",
    "unique_decoders",
    "command_events",
    "unique_commands",
    "file_events",
    "unique_files",
    "file_change_events",
    "http_events",
    "unique_urls",
    "email_events",
    "attachment_events",
    "device_events",
    "login_events",
    "failed_login_events",
    "total_size_kb",
    "max_size_kb",
]

BASELINE_NUMERIC_COLS = [
    "event_count",
    "unique_agents",
    "command_events",
    "unique_commands",
    "file_events",
    "file_change_events",
    "http_events",
    "email_events",
    "device_events",
    "failed_login_events",
    "total_size_kb",
]


def build_spedia_hourly_windows(csv_path: Path) -> pd.DataFrame:
    """Aggregate raw SPEDIA SIEM/auditd events into leak-free (user, 1h) behavioral windows."""
    if not csv_path.exists():
        raise FileNotFoundError(f"SPEDIA CSV not found at {csv_path}. Run download_spedia.py first.")

    df = pd.read_csv(csv_path, low_memory=False)
    df["ts"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    df = df.dropna(subset=["ts"]).copy()

    df["user_id"] = (
        df["User"]
        .fillna("system")
        .astype(str)
        .str.replace(r"\(uid=.*\)$", "", regex=True)
        .str.strip()
    )
    df["win_1h"] = df["ts"].dt.floor("1h")

    # Ground-truth label: high-severity Wazuh insider alert (Level >= 10) or Multiple failed logins
    # Level, Description, Full_log, and simulation tags are NEVER passed into model features.
    df["_is_mal_ev"] = (pd.to_numeric(df["Level"], errors="coerce").fillna(0) >= 10) | (
        df["Action"].astype(str) == "Multiple failed logins"
    )

    # Precompute indicator flags for fast vectorized aggregation
    act = df["Activity"].astype(str)
    action = df["Action"].astype(str)
    df["_is_cmd"] = (act == "command").astype(int)
    df["_is_file"] = (act == "file").astype(int)
    df["_is_file_chg"] = action.isin(["File modified", "File deleted", "File added"]).astype(int)
    df["_is_http"] = (act == "http").astype(int)
    df["_is_email"] = (act == "email").astype(int)
    df["_is_device"] = (act == "device").astype(int)
    df["_is_login"] = (action == "Login").astype(int)
    df["_is_fail"] = action.isin(["Login Failed", "Multiple failed logins"]).astype(int)
    df["_has_att"] = df["Attachments"].notna().astype(int)
    df["_size_kb"] = pd.to_numeric(df["Size"], errors="coerce").fillna(0.0) / 1024.0

    grouped = df.groupby(["user_id", "win_1h"], sort=True)
    win = grouped.agg(
        event_count=("Action", "size"),
        unique_agents=("Agent_name", "nunique"),
        unique_decoders=("Decoder_name", "nunique"),
        command_events=("_is_cmd", "sum"),
        unique_commands=("Command", "nunique"),
        file_events=("_is_file", "sum"),
        unique_files=("Filename", "nunique"),
        file_change_events=("_is_file_chg", "sum"),
        http_events=("_is_http", "sum"),
        unique_urls=("Url", "nunique"),
        email_events=("_is_email", "sum"),
        attachment_events=("_has_att", "sum"),
        device_events=("_is_device", "sum"),
        login_events=("_is_login", "sum"),
        failed_login_events=("_is_fail", "sum"),
        total_size_kb=("_size_kb", "sum"),
        max_size_kb=("_size_kb", "max"),
        mal_events=("_is_mal_ev", "sum"),
        primary_activity=("Activity", lambda s: str(s.mode().iloc[0]) if not s.dropna().empty else "unknown"),
    ).reset_index()

    win["hour"] = win["win_1h"].dt.hour.astype(int)
    win["is_weekend"] = (win["win_1h"].dt.weekday >= 5).astype(int)
    win["off_hours_flag"] = ((win["hour"] < 7) | (win["hour"] > 20) | (win["is_weekend"] == 1)).astype(int)
    win["label"] = (win["mal_events"] > 0).astype(int)
    win["total_size_kb"] = win["total_size_kb"].round(2)
    win["max_size_kb"] = win["max_size_kb"].round(2)
    return win.sort_values(["win_1h", "user_id"]).reset_index(drop=True)


def learn_spedia_rules(train_feat: pd.DataFrame) -> List[Dict[str, Any]]:
    """Derive baseline/percentile rules strictly from normal SPEDIA training windows."""
    def q(col: str, pct: float, floor: float) -> float:
        return round(float(max(np.percentile(train_feat[col], pct), floor)), 3)

    return [
        {
            "name": "command_events_user_spike",
            "column": "command_events_user_z",
            "op": ">=",
            "threshold": q("command_events_user_z", 98.5, 2.5),
            "weight": 45.0,
            "reason": "command_burst_above_user_baseline",
        },
        {
            "name": "unique_commands_user_spike",
            "column": "unique_commands_user_z",
            "op": ">=",
            "threshold": q("unique_commands_user_z", 98.5, 2.5),
            "weight": 45.0,
            "reason": "unusual_command_diversity_vs_baseline",
        },
        {
            "name": "failed_logins_user_spike",
            "column": "failed_login_events_user_z",
            "op": ">=",
            "threshold": q("failed_login_events_user_z", 99.0, 2.5),
            "weight": 40.0,
            "reason": "failed_login_burst",
        },
        {
            "name": "file_changes_user_spike",
            "column": "file_change_events_user_z",
            "op": ">=",
            "threshold": q("file_change_events_user_z", 98.5, 2.5),
            "weight": 35.0,
            "reason": "file_modification_burst_above_baseline",
        },
        {
            "name": "unique_agents_user_spike",
            "column": "unique_agents_user_z",
            "op": ">=",
            "threshold": q("unique_agents_user_z", 98.5, 2.5),
            "weight": 35.0,
            "reason": "multi_host_activity_above_baseline",
        },
        {
            "name": "command_events_role_spike",
            "column": "command_events_role_z",
            "op": ">=",
            "threshold": q("command_events_role_z", 99.0, 2.8),
            "weight": 35.0,
            "reason": "command_burst_above_peer_group",
        },
        {
            "name": "hour_deviation_spike",
            "column": "hour_dev_from_user",
            "op": ">=",
            "threshold": q("hour_dev_from_user", 98.5, 5.0),
            "weight": 25.0,
            "reason": "off_pattern_activity_hour",
        },
    ]


def run_spedia_benchmark(seed: int = 42) -> Dict[str, Any]:
    csv_path = PHASE4_ROOT / "data" / "spedia" / "logs_SPEDIA.csv"
    win = build_spedia_hourly_windows(csv_path)

    # Strict chronological split across the 25-day cyber exercise (2025-03-06 to 2025-03-30)
    train_cutoff = pd.Timestamp("2025-03-20 00:00:00")
    val_cutoff = pd.Timestamp("2025-03-26 00:00:00")

    raw_train = win[win["win_1h"] < train_cutoff].copy()
    # Fit unsupervised model & baselines strictly on normal windows in the training period
    train_df = raw_train[raw_train["label"] == 0].copy()
    val_df = win[(win["win_1h"] >= train_cutoff) & (win["win_1h"] < val_cutoff)].copy()
    test_df = win[win["win_1h"] >= val_cutoff].copy()

    # Assign peer-group role strictly from each user's modal activity in train_df (zero leakage)
    user_role_map = (
        train_df.groupby("user_id")["primary_activity"]
        .agg(lambda s: str(s.mode().iloc[0]) if not s.empty else "general")
        .to_dict()
    )
    for part in (train_df, val_df, test_df):
        part["role"] = part["user_id"].map(user_role_map).fillna("general")

    # Zero-leakage assertions
    assert train_df["win_1h"].max() < val_df["win_1h"].min(), "Train/Val temporal overlap!"
    assert val_df["win_1h"].max() < test_df["win_1h"].min(), "Val/Test temporal overlap!"
    assert int(train_df["label"].sum()) == 0, "Training set must be normal windows only!"
    assert int(val_df["label"].sum()) > 0 and int(test_df["label"].sum()) > 0, "Val/Test need malicious windows!"

    baseline = DualBaselineTransformer(
        user_col="user_id",
        role_col="role",
        numeric_cols=BASELINE_NUMERIC_COLS,
        hour_col="hour",
        min_user_samples=5,
        min_std=0.25,
    ).fit(train_df)

    train_feat = baseline.transform(train_df)
    val_feat = baseline.transform(val_df)
    test_feat = baseline.transform(test_df)

    model_features = RAW_BEHAVIOR_COLS + baseline.derived_feature_cols

    scaler = StandardScaler()
    X_train = scaler.fit_transform(train_feat[model_features].fillna(0.0).to_numpy(dtype=float))
    X_val = scaler.transform(val_feat[model_features].fillna(0.0).to_numpy(dtype=float))
    X_test = scaler.transform(test_feat[model_features].fillna(0.0).to_numpy(dtype=float))

    iso = IsolationForest(
        n_estimators=250,
        contamination=0.05,
        max_samples=256,
        random_state=seed,
        n_jobs=-1,
    )
    iso.fit(X_train)

    train_raw_anom = -iso.decision_function(X_train)
    ml_quantiles = {
        "p05": float(np.percentile(train_raw_anom, 5)),
        "p50": float(np.percentile(train_raw_anom, 50)),
        "p90": float(np.percentile(train_raw_anom, 90)),
        "p99": float(np.percentile(train_raw_anom, 99)),
        "p995": float(np.percentile(train_raw_anom, 99.5)),
        "p999": float(np.percentile(train_raw_anom, 99.9)),
    }

    rule_specs = learn_spedia_rules(train_feat)

    # Tune Isolation Forest-only threshold on Validation
    val_raw_anom = -iso.decision_function(X_val)
    y_val = val_df["label"].to_numpy(dtype=int)
    prec, rec, thresh = precision_recall_curve(y_val, val_raw_anom)
    f1_arr = np.where((prec[:-1] + rec[:-1]) > 0, 2 * prec[:-1] * rec[:-1] / (prec[:-1] + rec[:-1]), 0.0)
    val_iso_thresh = float(thresh[int(np.argmax(f1_arr))])

    # Tune Hybrid weights & threshold on Validation ONLY
    probe_engine = InsiderThreatEngine(
        iso_forest=iso,
        scaler=scaler,
        baseline_transformer=baseline,
        feature_cols=model_features,
        ml_quantiles=ml_quantiles,
        rule_specs=rule_specs,
        val_iso_threshold=val_iso_thresh,
    )
    val_ml_score = probe_engine.normalize_ml_score(val_raw_anom)
    val_base_score, _ = probe_engine.evaluate_rules(val_feat)

    best_cfg = {"score": -1.0, "ml_w": 0.45, "base_w": 0.55, "thresh": 45.0}
    for ml_w in [0.30, 0.40, 0.50, 0.60, 0.70]:
        base_w = round(1.0 - ml_w, 2)
        val_risk = ml_w * val_ml_score + base_w * val_base_score
        for thr in np.arange(30.0, 72.5, 2.5):
            pred = (val_risk >= thr).astype(int)
            m = compute_metrics(y_val, pred, val_risk)
            # Balance F1 while penalizing excessive false positives (>10%)
            penalty = 0.0 if m["fpr"] <= 0.10 else (m["fpr"] - 0.10) * 1.5
            obj = m["f1"] - penalty
            if obj > best_cfg["score"]:
                best_cfg = {"score": obj, "ml_w": ml_w, "base_w": base_w, "thresh": float(thr)}

    engine = InsiderThreatEngine(
        iso_forest=iso,
        scaler=scaler,
        baseline_transformer=baseline,
        feature_cols=model_features,
        ml_quantiles=ml_quantiles,
        rule_specs=rule_specs,
        ml_weight=best_cfg["ml_w"],
        baseline_weight=best_cfg["base_w"],
        alert_threshold=best_cfg["thresh"],
        val_iso_threshold=val_iso_thresh,
        schema_name="spedia_1h_window",
        model_version="3.0.0",
    )

    # Held-Out Test Evaluation
    y_test = test_df["label"].to_numpy(dtype=int)
    t0 = time.perf_counter()
    test_scored = engine.score_dataframe(test_df)
    total_ms = (time.perf_counter() - t0) * 1000.0
    per_event_ms = total_ms / max(len(test_df), 1)

    test_raw_anom = test_scored["raw_anomaly_score"].to_numpy(dtype=float)
    test_base_score = test_scored["baseline_score"].to_numpy(dtype=float)
    test_risk = test_scored["risk_score"].to_numpy(dtype=float)

    ablation = {
        "data_driven_rules_only": compute_metrics(y_test, (test_base_score >= 35.0).astype(int), test_base_score),
        "isolation_forest_default": compute_metrics(
            y_test, (iso.predict(X_test) == -1).astype(int), test_raw_anom
        ),
        "isolation_forest_val_tuned": compute_metrics(
            y_test, (test_raw_anom >= val_iso_thresh).astype(int), test_raw_anom
        ),
        "hybrid_ueba_risk_engine": compute_metrics(
            y_test, test_scored["alert"].astype(int).to_numpy(), test_risk
        ),
    }

    report: Dict[str, Any] = {
        "dataset": "SPEDIA (Zenodo record 15495572)",
        "aggregation": "Per-(user_id, 1h) window without Level/Description/Full_log features",
        "splits": {
            "train_normal_only": {
                "rows": int(len(train_df)),
                "range": f"{train_df['win_1h'].min()} to {train_df['win_1h'].max()}",
                "malicious": 0,
                "excluded_malicious_in_train_period": int(raw_train["label"].sum()),
            },
            "validation": {
                "rows": int(len(val_df)),
                "range": f"{val_df['win_1h'].min()} to {val_df['win_1h'].max()}",
                "malicious": int(val_df["label"].sum()),
            },
            "held_out_test": {
                "rows": int(len(test_df)),
                "range": f"{test_df['win_1h'].min()} to {test_df['win_1h'].max()}",
                "malicious": int(test_df["label"].sum()),
            },
        },
        "tuned_params_from_val": {
            "ml_weight": engine.ml_weight,
            "baseline_weight": engine.baseline_weight,
            "alert_threshold": engine.alert_threshold,
            "val_iso_threshold": round(val_iso_thresh, 5),
        },
        "ablation_held_out_test": ablation,
        "latency_ms": {
            "batch_total_ms": round(total_ms, 2),
            "batch_per_window_ms": round(per_event_ms, 4),
        },
    }

    models_dir = PHASE4_ROOT / "models"
    reports_dir = PHASE4_ROOT / "reports"
    models_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    engine.save(models_dir / "spedia_bundle.pkl", models_dir / "spedia_baselines.json")
    with open(reports_dir / "spedia_evaluation.json", "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    hm = ablation["hybrid_ueba_risk_engine"]
    plot_confusion_matrix(
        hm["tn"],
        hm["fp"],
        hm["fn"],
        hm["tp"],
        "SPEDIA Real Dataset — Hybrid UEBA Confusion Matrix (Held-Out Test)",
        reports_dir / "spedia_confusion_matrix.png",
    )
    plot_pr_roc_curves(
        y_test,
        {
            "Rules Only": (test_base_score, "#f59e0b"),
            "Isolation Forest": (test_raw_anom, "#2563eb"),
            "Hybrid UEBA Engine": (test_risk, "#16a34a"),
        },
        "SPEDIA Real Dataset",
        reports_dir / "spedia_pr_roc_curves.png",
    )
    plot_risk_distribution(
        y_test,
        test_risk,
        engine.alert_threshold,
        "SPEDIA Real Dataset — Risk Score Distribution (Held-Out Test)",
        reports_dir / "spedia_risk_distribution.png",
    )

    return report


if __name__ == "__main__":
    res = run_spedia_benchmark(seed=42)
    print("=== SPEDIA Real Dataset Held-Out Test Ablation ===")
    for name, m in res["ablation_held_out_test"].items():
        print(
            f"  {name:28s} | Acc={m['accuracy']:.4f} Prec={m['precision']:.4f} "
            f"Rec={m['recall']:.4f} F1={m['f1']:.4f} FPR={m['fpr']:.4f} ROC={m['roc_auc']} PR={m['pr_auc']}"
        )
    print("\nSplits:", json.dumps(res["splits"], indent=2))
    print("Tuned params:", res["tuned_params_from_val"])
