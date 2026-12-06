"""Train and evaluate Sentinel-AI Phase 4 V3 (10-feature + Dual Baseline UEBA Pipeline)."""

from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
import sklearn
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

ROADMAP_FEATURES = [
    "login_hour",
    "is_weekend",
    "failed_logins",
    "db_queries",
    "files_downloaded",
    "unique_ips",
    "session_duration_min",
    "data_volume_mb",
    "distinct_systems_accessed",
    "off_hours_flag",
]

BASELINE_NUMERIC_COLS = [
    "failed_logins",
    "db_queries",
    "files_downloaded",
    "unique_ips",
    "session_duration_min",
    "data_volume_mb",
    "distinct_systems_accessed",
]

ROLE_PROFILES: Dict[str, Dict[str, Any]] = {
    "intern": {
        "count": 20,
        "hour_mean": 10.0,
        "hour_std": 1.3,
        "weekend_p": 0.03,
        "fail_lam": 0.45,
        "db_mean": 12.0,
        "db_std": 3.5,
        "dl_lam": 2.0,
        "ip_p": [0.92, 0.08],
        "dur_mean": 180.0,
        "vol_mean": 22.0,
        "sys_lam": 2.0,
    },
    "analyst": {
        "count": 35,
        "hour_mean": 11.0,
        "hour_std": 1.6,
        "weekend_p": 0.06,
        "fail_lam": 0.45,
        "db_mean": 28.0,
        "db_std": 6.5,
        "dl_lam": 4.0,
        "ip_p": [0.88, 0.12],
        "dur_mean": 235.0,
        "vol_mean": 52.0,
        "sys_lam": 3.0,
    },
    "developer": {
        "count": 30,
        "hour_mean": 13.0,
        "hour_std": 2.0,
        "weekend_p": 0.10,
        "fail_lam": 0.50,
        "db_mean": 42.0,
        "db_std": 9.5,
        "dl_lam": 6.0,
        "ip_p": [0.82, 0.18],
        "dur_mean": 280.0,
        "vol_mean": 92.0,
        "sys_lam": 4.0,
    },
    "db_admin": {
        "count": 15,
        "hour_mean": 12.0,
        "hour_std": 2.0,
        "weekend_p": 0.12,
        "fail_lam": 0.55,
        "db_mean": 88.0,
        "db_std": 16.0,
        "dl_lam": 8.0,
        "ip_p": [0.80, 0.20],
        "dur_mean": 255.0,
        "vol_mean": 165.0,
        "sys_lam": 5.0,
    },
}


def generate_sentinel_v3_dataset(seed: int = 42) -> pd.DataFrame:
    """Generate a realistic 90-day multi-session UEBA dataset with 100 employees and 4 roles."""
    rng = np.random.default_rng(seed)
    start_date = datetime(2026, 8, 1, tzinfo=timezone.utc)

    employees: List[Dict[str, Any]] = []
    emp_idx = 0
    for role, prof in ROLE_PROFILES.items():
        for _ in range(prof["count"]):
            employees.append(
                {
                    "user_id": f"EMP_{emp_idx:04d}",
                    "role": role,
                    "prof": prof,
                    "act_mult": float(np.clip(rng.normal(1.0, 0.12), 0.72, 1.32)),
                    "hour_shift": float(np.clip(rng.normal(0.0, 0.75), -2.0, 2.0)),
                    "home_ip": f"10.10.{emp_idx // 25 + 1}.{(emp_idx % 25) + 10}",
                }
            )
            emp_idx += 1

    rows: List[Dict[str, Any]] = []

    def sample_normal_row(emp: Dict[str, Any], day_idx: int) -> Dict[str, Any]:
        p = emp["prof"]
        m = emp["act_mult"]
        dt = start_date + timedelta(days=day_idx)
        is_wknd = 1 if dt.weekday() >= 5 else 0
        # Keep normal weekend sessions sparse according to role probability
        if is_wknd == 1 and rng.random() > p["weekend_p"] * 2.5:
            is_wknd = 0
            day_shift = int(rng.integers(1, 3))
            dt = dt - timedelta(days=day_shift)

        hour = int(np.clip(round(rng.normal(p["hour_mean"] + emp["hour_shift"], p["hour_std"])), 7, 19))
        ts = dt.replace(hour=hour, minute=int(rng.integers(0, 60)), second=int(rng.integers(0, 60)))
        off_flag = 1 if (hour < 7 or hour > 20 or is_wknd == 1) else 0
        return {
            "timestamp": ts.isoformat(),
            "day_index": day_idx,
            "user_id": emp["user_id"],
            "role": emp["role"],
            "source_ip": emp["home_ip"],
            "login_hour": hour,
            "is_weekend": is_wknd,
            "failed_logins": int(np.clip(rng.poisson(p["fail_lam"]), 0, 3)),
            "db_queries": int(max(1, round(rng.normal(p["db_mean"], p["db_std"]) * m))),
            "files_downloaded": int(max(0, round(rng.poisson(p["dl_lam"]) * m))),
            "unique_ips": int(rng.choice([1, 2], p=p["ip_p"])),
            "session_duration_min": int(np.clip(round(rng.normal(p["dur_mean"], 40.0) * m), 30, 520)),
            "data_volume_mb": round(float(np.clip(rng.normal(p["vol_mean"], p["vol_mean"] * 0.25) * m, 1.0, 350.0)), 2),
            "distinct_systems_accessed": int(np.clip(rng.poisson(p["sys_lam"]), 1, 8)),
            "off_hours_flag": off_flag,
            "label": 0,
            "threat_type": "normal",
        }

    # Days 0-49: strictly normal training baseline (~2,400 rows -> ~24 sessions per employee)
    for day in range(50):
        chosen = rng.choice(len(employees), size=48, replace=False)
        for idx in chosen:
            rows.append(sample_normal_row(employees[idx], day))

    def inject_suspicious(day_start: int, day_end: int, counts: Dict[str, int]) -> None:
        non_admin = [e for e in employees if e["role"] in {"intern", "analyst"}]
        for t_type, cnt in counts.items():
            for _ in range(cnt):
                day = int(rng.integers(day_start, day_end + 1))
                emp = non_admin[int(rng.integers(0, len(non_admin)))] if t_type == "type_D_role_baseline_drift" else employees[int(rng.integers(0, len(employees)))]
                row = sample_normal_row(emp, day)
                row["label"] = 1
                row["threat_type"] = t_type

                if t_type == "type_A_off_hours":
                    hour = int(rng.choice([0, 1, 2, 3, 22, 23]))
                    dt = datetime.fromisoformat(row["timestamp"]).replace(hour=hour)
                    row["timestamp"] = dt.isoformat()
                    row["login_hour"] = hour
                    row["off_hours_flag"] = 1
                    row["session_duration_min"] = int(row["session_duration_min"] + rng.integers(30, 110))
                elif t_type == "type_B_exfiltration":
                    mult = float(rng.uniform(2.8, 4.6))
                    row["db_queries"] = int(max(row["db_queries"] * mult, emp["prof"]["db_mean"] * mult))
                    row["files_downloaded"] = int(max(row["files_downloaded"] * mult, emp["prof"]["dl_lam"] * mult + 8))
                    row["data_volume_mb"] = round(float(max(row["data_volume_mb"] * mult, emp["prof"]["vol_mean"] * mult)), 2)
                elif t_type == "type_C_lateral_movement":
                    row["failed_logins"] = int(rng.integers(3, 8))
                    row["unique_ips"] = int(rng.integers(3, 7))
                    row["distinct_systems_accessed"] = int(emp["prof"]["sys_lam"] + rng.integers(4, 9))
                    row["source_ip"] = f"172.16.{int(rng.integers(10, 99))}.{int(rng.integers(10, 240))}"
                elif t_type == "type_D_role_baseline_drift":
                    # Values that look normal for a db_admin globally, but 3.5-5x above intern/analyst baseline
                    row["db_queries"] = int(rng.integers(78, 115))
                    row["files_downloaded"] = int(rng.integers(12, 20))
                    row["data_volume_mb"] = round(float(rng.uniform(145.0, 225.0)), 2)
                    row["distinct_systems_accessed"] = int(rng.integers(5, 8))

                rows.append(row)

    # Days 50-69: Validation (900 normal + 100 suspicious)
    for day in range(50, 70):
        chosen = rng.choice(len(employees), size=45, replace=False)
        for idx in chosen:
            rows.append(sample_normal_row(employees[idx], day))
    inject_suspicious(
        50,
        69,
        {
            "type_A_off_hours": 25,
            "type_B_exfiltration": 25,
            "type_C_lateral_movement": 25,
            "type_D_role_baseline_drift": 25,
        },
    )

    # Days 70-89: Held-Out Test (900 normal + 140 suspicious)
    for day in range(70, 90):
        chosen = rng.choice(len(employees), size=45, replace=False)
        for idx in chosen:
            rows.append(sample_normal_row(employees[idx], day))
    inject_suspicious(
        70,
        89,
        {
            "type_A_off_hours": 35,
            "type_B_exfiltration": 35,
            "type_C_lateral_movement": 35,
            "type_D_role_baseline_drift": 35,
        },
    )

    df = pd.DataFrame(rows).sort_values(["day_index", "timestamp", "user_id"]).reset_index(drop=True)
    return df


def learn_data_driven_rules(train_feat: pd.DataFrame) -> List[Dict[str, Any]]:
    """Derive baseline/percentile rule thresholds strictly from normal training features."""
    def q(col: str, pct: float, floor: float) -> float:
        return round(float(max(np.percentile(train_feat[col], pct), floor)), 3)

    return [
        {
            "name": "off_hours_user_deviation",
            "column": "hour_dev_from_user",
            "op": ">=",
            "threshold": q("hour_dev_from_user", 99.2, 5.5),
            "weight": 55.0,
            "reason": "unusual_login_hour_vs_user_baseline",
        },
        {
            "name": "db_queries_user_z_spike",
            "column": "db_queries_user_z",
            "op": ">=",
            "threshold": q("db_queries_user_z", 99.0, 2.8),
            "weight": 45.0,
            "reason": "db_queries_above_user_baseline",
        },
        {
            "name": "files_downloaded_user_z_spike",
            "column": "files_downloaded_user_z",
            "op": ">=",
            "threshold": q("files_downloaded_user_z", 99.0, 2.8),
            "weight": 45.0,
            "reason": "files_downloaded_above_user_baseline",
        },
        {
            "name": "data_volume_user_z_spike",
            "column": "data_volume_mb_user_z",
            "op": ">=",
            "threshold": q("data_volume_mb_user_z", 99.0, 2.8),
            "weight": 45.0,
            "reason": "data_volume_above_user_baseline",
        },
        {
            "name": "failed_logins_user_z_spike",
            "column": "failed_logins_user_z",
            "op": ">=",
            "threshold": q("failed_logins_user_z", 99.0, 2.8),
            "weight": 45.0,
            "reason": "failed_logins_spike",
        },
        {
            "name": "unique_ips_user_z_spike",
            "column": "unique_ips_user_z",
            "op": ">=",
            "threshold": q("unique_ips_user_z", 99.0, 2.8),
            "weight": 45.0,
            "reason": "multi_ip_session_anomaly",
        },
        {
            "name": "distinct_systems_user_z_spike",
            "column": "distinct_systems_accessed_user_z",
            "op": ">=",
            "threshold": q("distinct_systems_accessed_user_z", 99.0, 2.8),
            "weight": 45.0,
            "reason": "excessive_systems_accessed",
        },
        {
            "name": "db_queries_role_z_drift",
            "column": "db_queries_role_z",
            "op": ">=",
            "threshold": q("db_queries_role_z", 99.2, 3.0),
            "weight": 35.0,
            "reason": "db_queries_above_peer_role_baseline",
        },
    ]


def train_and_evaluate(seed: int = 42, save_artifacts: bool = True) -> Dict[str, Any]:
    df = generate_sentinel_v3_dataset(seed=seed)

    train_df = df[df["day_index"] < 50].copy()
    val_df = df[(df["day_index"] >= 50) & (df["day_index"] < 70)].copy()
    test_df = df[df["day_index"] >= 70].copy()

    # Zero-leakage assertions
    assert train_df["day_index"].max() < val_df["day_index"].min(), "Train/Val temporal overlap!"
    assert val_df["day_index"].max() < test_df["day_index"].min(), "Val/Test temporal overlap!"
    assert int(train_df["label"].sum()) == 0, "Training set must contain normal sessions only!"

    baseline = DualBaselineTransformer(
        user_col="user_id",
        role_col="role",
        numeric_cols=BASELINE_NUMERIC_COLS,
        hour_col="login_hour",
        min_user_samples=5,
        min_std=0.25,
    ).fit(train_df)

    train_feat = baseline.transform(train_df)
    val_feat = baseline.transform(val_df)
    test_feat = baseline.transform(test_df)

    model_features = ROADMAP_FEATURES + baseline.derived_feature_cols

    scaler = StandardScaler()
    X_train = scaler.fit_transform(train_feat[model_features].fillna(0.0).to_numpy(dtype=float))
    X_val = scaler.transform(val_feat[model_features].fillna(0.0).to_numpy(dtype=float))
    X_test = scaler.transform(test_feat[model_features].fillna(0.0).to_numpy(dtype=float))

    iso = IsolationForest(
        n_estimators=250,
        contamination=0.03,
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

    rule_specs = learn_data_driven_rules(train_feat)

    # Tune Isolation Forest-only threshold on Validation
    val_raw_anom = -iso.decision_function(X_val)
    y_val = val_df["label"].to_numpy(dtype=int)
    prec, rec, thresh = precision_recall_curve(y_val, val_raw_anom)
    f1_arr = np.where((prec[:-1] + rec[:-1]) > 0, 2 * prec[:-1] * rec[:-1] / (prec[:-1] + rec[:-1]), 0.0)
    val_iso_thresh = float(thresh[int(np.argmax(f1_arr))])

    # Tune Hybrid (ML + Baseline Rules) weights & threshold on Validation ONLY
    best_cfg = {"f1": -1.0, "ml_w": 0.45, "base_w": 0.55, "thresh": 45.0}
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

    for ml_w in [0.30, 0.40, 0.45, 0.50, 0.60]:
        base_w = round(1.0 - ml_w, 2)
        val_risk = ml_w * val_ml_score + base_w * val_base_score
        for thr in np.arange(35.0, 72.5, 2.5):
            pred = (val_risk >= thr).astype(int)
            m = compute_metrics(y_val, pred, val_risk)
            # Prefer high F1 while keeping FPR low (<= 5% if achievable)
            penalty = 0.0 if m["fpr"] <= 0.05 else (m["fpr"] - 0.05) * 2.0
            score = m["f1"] - penalty
            if score > best_cfg["f1"]:
                best_cfg = {"f1": score, "ml_w": ml_w, "base_w": base_w, "thresh": float(thr)}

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
        schema_name="sentinel_v3",
        model_version="3.0.0",
    )

    # Evaluate ONCE on Held-Out Test Set (Ablation Comparison)
    y_test = test_df["label"].to_numpy(dtype=int)
    t0 = time.perf_counter()
    test_scored = engine.score_dataframe(test_df)
    total_ms = (time.perf_counter() - t0) * 1000.0
    per_event_ms = total_ms / max(len(test_df), 1)

    # Single-session latency measurement (50 calls)
    sample_dicts = test_df.head(50).to_dict(orient="records")
    single_times = []
    for rec in sample_dicts:
        s_t0 = time.perf_counter()
        engine.score_session(rec)
        single_times.append((time.perf_counter() - s_t0) * 1000.0)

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

    # Per-threat-type recall on held-out test
    per_type_recall: Dict[str, Any] = {}
    test_with_pred = test_df.copy()
    test_with_pred["pred"] = test_scored["alert"].astype(int).to_numpy()
    test_with_pred["risk_score"] = test_risk
    for t_type, grp in test_with_pred[test_with_pred["label"] == 1].groupby("threat_type"):
        per_type_recall[t_type] = {
            "count": int(len(grp)),
            "detected": int(grp["pred"].sum()),
            "recall": round(float(grp["pred"].mean()), 4),
            "mean_risk_score": round(float(grp["risk_score"].mean()), 2),
        }

    report: Dict[str, Any] = {
        "dataset": "sentinel_v3_multi_session",
        "seed": seed,
        "splits": {
            "train_normal_only": {"rows": int(len(train_df)), "days": "0-49", "malicious": 0},
            "validation": {
                "rows": int(len(val_df)),
                "days": "50-69",
                "malicious": int(val_df["label"].sum()),
            },
            "held_out_test": {
                "rows": int(len(test_df)),
                "days": "70-89",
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
        "per_threat_type_recall": per_type_recall,
        "latency_ms": {
            "batch_total_ms": round(total_ms, 2),
            "batch_per_event_ms": round(per_event_ms, 4),
            "single_session_median_ms": round(float(np.median(single_times)), 3),
            "single_session_p95_ms": round(float(np.percentile(single_times, 95)), 3),
        },
    }

    if save_artifacts:
        data_dir = PHASE4_ROOT / "data" / "sentinel_v3"
        models_dir = PHASE4_ROOT / "models"
        reports_dir = PHASE4_ROOT / "reports"
        data_dir.mkdir(parents=True, exist_ok=True)
        models_dir.mkdir(parents=True, exist_ok=True)
        reports_dir.mkdir(parents=True, exist_ok=True)

        df.to_csv(data_dir / "sessions.csv", index=False)
        # Save balanced 30-row test sample (15 normal + 15 suspicious) for quick ELK demo
        sample_df = pd.concat(
            [
                test_df[test_df["label"] == 0].head(15),
                test_df[test_df["label"] == 1].head(15),
            ],
            ignore_index=True,
        )
        sample_df.drop(columns=["label", "threat_type", "day_index"]).to_csv(
            data_dir / "test_sample.csv", index=False
        )

        bundle_path = models_dir / "insider_model_bundle.pkl"
        baselines_path = models_dir / "user_baselines.json"
        engine.save(bundle_path, baselines_path)

        # Plots
        hm = ablation["hybrid_ueba_risk_engine"]
        plot_confusion_matrix(
            hm["tn"],
            hm["fp"],
            hm["fn"],
            hm["tp"],
            "Sentinel-AI V3 — Hybrid UEBA Confusion Matrix (Held-Out Test)",
            reports_dir / "v3_confusion_matrix.png",
        )
        plot_pr_roc_curves(
            y_test,
            {
                "Rules Only": (test_base_score, "#f59e0b"),
                "Isolation Forest": (test_raw_anom, "#2563eb"),
                "Hybrid UEBA Engine": (test_risk, "#16a34a"),
            },
            "Sentinel-AI V3",
            reports_dir / "v3_pr_roc_curves.png",
        )
        plot_risk_distribution(
            y_test,
            test_risk,
            engine.alert_threshold,
            "Sentinel-AI V3 — Risk Score Distribution (Held-Out Test)",
            reports_dir / "v3_risk_distribution.png",
        )

        # 5-seed stability analysis
        seed_metrics = []
        for s in [42, 101, 202, 303, 404]:
            r_s = train_and_evaluate(seed=s, save_artifacts=False)
            seed_metrics.append(r_s["ablation_held_out_test"]["hybrid_ueba_risk_engine"])
        report["five_seed_stability"] = {
            "seeds": [42, 101, 202, 303, 404],
            "f1_mean": round(float(np.mean([m["f1"] for m in seed_metrics])), 4),
            "f1_std": round(float(np.std([m["f1"] for m in seed_metrics])), 4),
            "recall_mean": round(float(np.mean([m["recall"] for m in seed_metrics])), 4),
            "recall_std": round(float(np.std([m["recall"] for m in seed_metrics])), 4),
            "precision_mean": round(float(np.mean([m["precision"] for m in seed_metrics])), 4),
            "fpr_mean": round(float(np.mean([m["fpr"] for m in seed_metrics])), 4),
            "roc_auc_mean": round(float(np.mean([m["roc_auc"] for m in seed_metrics])), 4),
        }

        with open(reports_dir / "sentinel_v3_evaluation.json", "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

        bundle_sha = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
        manifest = {
            "module": "phase-4-insider-threat",
            "model_version": engine.model_version,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "runtime": {
                "python": sys.version.split()[0],
                "numpy": np.__version__,
                "pandas": pd.__version__,
                "scikit_learn": sklearn.__version__,
                "joblib": joblib.__version__,
            },
            "roadmap_features": ROADMAP_FEATURES,
            "total_model_features": len(model_features),
            "artifacts": {
                "bundle_path": "models/insider_model_bundle.pkl",
                "bundle_sha256": bundle_sha,
                "baselines_json": "models/user_baselines.json",
                "evaluation_json": "reports/sentinel_v3_evaluation.json",
            },
            "held_out_hybrid_metrics": hm,
        }
        with open(models_dir / "model_manifest.json", "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2)

    return report


if __name__ == "__main__":
    res = train_and_evaluate(seed=42, save_artifacts=True)
    print("=== Sentinel-AI V3 Held-Out Test Ablation ===")
    for name, m in res["ablation_held_out_test"].items():
        print(
            f"  {name:28s} | Acc={m['accuracy']:.4f} Prec={m['precision']:.4f} "
            f"Rec={m['recall']:.4f} F1={m['f1']:.4f} FPR={m['fpr']:.4f} ROC={m['roc_auc']}"
        )
    print("\n=== Per-Threat-Type Recall ===")
    for t, info in res["per_threat_type_recall"].items():
        print(f"  {t:28s} | {info['detected']}/{info['count']} (Rec={info['recall']:.4f}, MeanRisk={info['mean_risk_score']})")
    print("\n=== 5-Seed Stability ===", res["five_seed_stability"])
    print("=== Latency (ms) ===", res["latency_ms"])
