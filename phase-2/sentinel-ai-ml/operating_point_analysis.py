"""Read-only operating-point analysis of the FROZEN CICIDS hybrid (runs/cicids_hybrid_v4).

Nothing is trained, tuned or written into runs/cicids_hybrid_v4. The script:
  1. Rebuilds the exact grouped train/validation/test split used by train_hybrid_cicids.py
     (same data file, same SEED, same split function).
  2. Loads the frozen RF / XGBoost / DNN / scaler / hybrid_config and scores the TEST rows only.
  3. Verifies the reproduced confusion matrices equal hybrid_results.json (hybrid and each base model).
  4. Reports 95% bootstrap CIs, a paired bootstrap of the Hybrid-vs-XGBoost FPR difference,
     a descriptive threshold sweep, and a base-rate table (expected precision at realistic prevalence).

The threshold sweep is DESCRIPTIVE ONLY: thresholds stay the validation-selected values.

Output: runs/operating_point_analysis_v1/operating_point_analysis.json

Usage (Phase 2 venv, from this folder):
  .\\.venv-team\\Scripts\\python.exe .\\operating_point_analysis.py [--resamples 2000]
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf

HERE = Path(__file__).resolve().parent
SEED = 42  # must equal train_hybrid_cicids.SEED
DATA_FILE = HERE / "data" / "cicids_dev.csv"
RUN_DIR = HERE / "runs" / "cicids_hybrid_v4"
MODEL_DIR = RUN_DIR / "models"
RESULTS = RUN_DIR / "reports" / "hybrid_results.json"
OUT_DIR = HERE / "runs" / "operating_point_analysis_v1"
BOOT_SEED = 2026
PREVALENCES = [0.001, 0.01, 0.05]


def split_exact_feature_groups(features, labels):
    """Verbatim copy of train_hybrid_cicids.split_exact_feature_groups (do not change)."""
    hashes = pd.util.hash_pandas_object(features, index=False).to_numpy(dtype="uint64")
    rng = np.random.default_rng(SEED)
    group_to_split = {}
    for category in (0, 1):
        category_groups = np.unique(hashes[labels == category])
        rng.shuffle(category_groups)
        if len(category_groups) < 3:
            for group in category_groups:
                group_to_split[int(group)] = "train"
            continue
        train_end = max(1, int(len(category_groups) * 0.70))
        validation_end = max(train_end + 1, int(len(category_groups) * 0.85))
        validation_end = min(validation_end, len(category_groups) - 1)
        for group in category_groups[:train_end]:
            group_to_split[int(group)] = "train"
        for group in category_groups[train_end:validation_end]:
            group_to_split[int(group)] = "validation"
        for group in category_groups[validation_end:]:
            group_to_split[int(group)] = "test"
    return np.array([group_to_split[int(g)] for g in hashes])


def counts(y, pred):
    return {
        "tn": int(((y == 0) & (pred == 0)).sum()),
        "fp": int(((y == 0) & (pred == 1)).sum()),
        "fn": int(((y == 1) & (pred == 0)).sum()),
        "tp": int(((y == 1) & (pred == 1)).sum()),
    }


def rates(c):
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    rec = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    return {
        "accuracy": (tp + tn) / (tp + fp + fn + tn),
        "attack_recall": rec,
        "false_positive_rate": fpr,
        "attack_precision": prec,
        "balanced_accuracy": (rec + (1 - fpr)) / 2,
    }


def boot_rates(y, preds, idx):
    """Vectorised bootstrap: preds is dict name->0/1 array; returns dict name->metric->array."""
    yy = y[idx]
    out = {}
    for name, p in preds.items():
        pp = p[idx]
        tp = ((yy == 1) & (pp == 1)).sum(axis=1).astype(float)
        fp = ((yy == 0) & (pp == 1)).sum(axis=1).astype(float)
        fn = ((yy == 1) & (pp == 0)).sum(axis=1).astype(float)
        tn = ((yy == 0) & (pp == 0)).sum(axis=1).astype(float)
        rec = tp / np.maximum(tp + fn, 1)
        fpr = fp / np.maximum(fp + tn, 1)
        out[name] = {
            "accuracy": (tp + tn) / yy.shape[1],
            "attack_recall": rec,
            "false_positive_rate": fpr,
            "attack_precision": tp / np.maximum(tp + fp, 1),
            "balanced_accuracy": (rec + (1 - fpr)) / 2,
        }
    return out


def ci(point, dist):
    return {
        "point": round(float(point), 6),
        "ci95_low": round(float(np.percentile(dist, 2.5)), 6),
        "ci95_high": round(float(np.percentile(dist, 97.5)), 6),
    }


def main():
    ap = argparse.ArgumentParser(description="Read-only operating-point analysis of the frozen CICIDS hybrid.")
    ap.add_argument("--resamples", type=int, default=2000)
    args = ap.parse_args()

    published = json.loads(RESULTS.read_text(encoding="utf-8"))

    df = pd.read_csv(DATA_FILE, low_memory=False)
    df.columns = df.columns.str.strip()
    labels = df["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False)
    excluded = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label", "Fwd Header Length.1"}
    feature_columns = [c for c in df.columns if c not in excluded]
    X = df[feature_columns].apply(pd.to_numeric, errors="coerce")
    X = X.replace([float("inf"), float("-inf")], np.nan).fillna(0)
    y_all = (labels != "BENIGN").astype("int8").to_numpy()
    split = split_exact_feature_groups(X, y_all)
    test_mask = split == "test"
    X_test, y = X.loc[test_mask], y_all[test_mask].astype(int)

    # Frozen artifacts: loaded read-only, never saved.
    config = joblib.load(MODEL_DIR / "hybrid_config.pkl")
    if list(config["feature_columns"]) != feature_columns:
        raise RuntimeError("Feature columns differ from the frozen hybrid_config; refusing to analyse.")
    weights, threshold = config["weights"], float(config["threshold"])
    rf = joblib.load(MODEL_DIR / "random_forest.pkl")
    xgb = joblib.load(MODEL_DIR / "xgboost.pkl")
    dnn = tf.keras.models.load_model(MODEL_DIR / "dnn.keras")
    scaler = joblib.load(MODEL_DIR / "dnn_scaler.pkl")

    probs = {
        "random_forest": rf.predict_proba(X_test)[:, 1],
        "xgboost": xgb.predict_proba(X_test)[:, 1],
        "dnn": dnn.predict(scaler.transform(X_test).astype("float32"), batch_size=1024, verbose=0).ravel(),
    }
    probs["hybrid"] = sum(weights[n] * probs[n] for n in weights)

    thresholds = {n: float(published["base_models"][n]["test_at_validation_threshold"]["threshold"]) for n in ("random_forest", "xgboost", "dnn")}
    thresholds["hybrid"] = threshold
    preds = {n: (probs[n] >= thresholds[n]).astype(int) for n in probs}

    published_cm = {n: published["base_models"][n]["test_at_validation_threshold"]["confusion_matrix"] for n in ("random_forest", "xgboost", "dnn")}
    published_cm["hybrid"] = published["hybrid"]["test"]["confusion_matrix"]
    reproduced_cm = {n: counts(y, preds[n]) for n in preds}
    match = {n: reproduced_cm[n] == {k: int(published_cm[n][k]) for k in ("tn", "fp", "fn", "tp")} for n in preds}
    all_match = all(match.values())

    point = {n: rates(reproduced_cm[n]) for n in preds}

    result = {
        "module": "phase-2-operating-point-analysis",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "frozen_run": "runs/cicids_hybrid_v4 (read-only)",
        "test_rows": int(len(y)),
        "test_benign": int((y == 0).sum()),
        "test_attack": int((y == 1).sum()),
        "thresholds_from_validation": thresholds,
        "weights": weights,
        "reproduced_confusion": reproduced_cm,
        "reproduction_match_per_model": match,
        "reproduction_matches_report": all_match,
        "reproduced_hybrid_test": point["hybrid"],
    }

    if all_match:
        rng = np.random.default_rng(BOOT_SEED)
        idx = rng.integers(0, len(y), size=(args.resamples, len(y)))
        dist = boot_rates(y, preds, idx)
        result["bootstrap"] = {"resamples": args.resamples, "seed": BOOT_SEED, "method": "percentile, rows resampled with replacement (paired across models)"}
        result["bootstrap_ci_hybrid_test"] = {m: ci(point["hybrid"][m], dist["hybrid"][m]) for m in point["hybrid"]}
        result["bootstrap_ci_per_model"] = {
            n: {m: ci(point[n][m], dist[n][m]) for m in ("accuracy", "attack_recall", "false_positive_rate")} for n in preds
        }
        diff = dist["hybrid"]["false_positive_rate"] - dist["xgboost"]["false_positive_rate"]
        d_point = point["hybrid"]["false_positive_rate"] - point["xgboost"]["false_positive_rate"]
        result["paired_fpr_difference_hybrid_minus_xgboost"] = {
            **ci(d_point, diff),
            "share_of_resamples_hybrid_fpr_higher": round(float((diff > 0).mean()), 4),
        }
    else:
        result["note"] = "Reproduction did not match hybrid_results.json; CIs withheld."

    # Descriptive threshold sweep for the hybrid (NOT used for selection)
    sweep = []
    for t in sorted(set([0.005, 0.01, threshold, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9])):
        r = rates(counts(y, (probs["hybrid"] >= t).astype(int)))
        sweep.append({"threshold": round(t, 6), "attack_recall": round(r["attack_recall"], 6), "false_positive_rate": round(r["false_positive_rate"], 6), "is_frozen_threshold": t == threshold})
    result["hybrid_threshold_sweep_descriptive"] = sweep

    # Base-rate table: what precision would a SOC see at realistic attack prevalence?
    table = []
    for p in PREVALENCES:
        for n, label in (("hybrid", "Hybrid (frozen)"), ("xgboost", "XGBoost alone")):
            R, F = point[n]["attack_recall"], point[n]["false_positive_rate"]
            prec = (R * p) / (R * p + F * (1 - p)) if (R * p + F * (1 - p)) > 0 else 0.0
            table.append({
                "prevalence": p,
                "model": label,
                "recall": round(R, 6),
                "fpr": round(F, 6),
                "expected_precision": round(prec, 6),
                "false_alerts_per_true_alert": round(F * (1 - p) / (R * p), 3) if R * p > 0 else None,
                "false_alerts_per_100k_flows": round(F * (1 - p) * 100000, 1),
            })
    result["base_rate_table"] = table
    result["base_rate_note"] = "Derived arithmetic from test recall/FPR, assuming they transfer to the deployment traffic mix (unseen-day results show they may not)."

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "operating_point_analysis.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("reproduction_matches_report", "reproduced_hybrid_test")}, indent=2))
    print(json.dumps(result.get("paired_fpr_difference_hybrid_minus_xgboost"), indent=2))
    print("Saved:", OUT_DIR / "operating_point_analysis.json")


if __name__ == "__main__":
    main()
