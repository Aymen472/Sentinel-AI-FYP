"""Validation-only calibration for UNSW hybrid v2; evaluates official test once."""
import json
import shutil
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import accuracy_score, balanced_accuracy_score, classification_report, confusion_matrix, precision_score, recall_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent
DATA = ROOT.parent / "AI Sentinal" / "data"
SOURCE = ROOT / "runs" / "unsw_hybrid_v1"
RUN = ROOT / "runs" / "unsw_hybrid_v3"
MODEL_DIR = RUN / "models"
REPORT_DIR = RUN / "reports"
if RUN.exists():
    raise FileExistsError(f"Preserving existing run: {RUN}")

train = pd.read_csv(DATA / "UNSW_NB15_training-set.csv", low_memory=False).dropna(subset=["label"])
train.columns = train.columns.str.strip()
features = [c for c in train.columns if c not in {"id", "label", "attack_cat"}]
y_all = train["label"].astype(int).to_numpy()
_, X_val_raw, _, y_val = train_test_split(
    train[features], y_all, test_size=0.20, random_state=42, stratify=y_all
)
source_models = SOURCE / "models"
preprocessor = joblib.load(source_models / "preprocessor.pkl")
X_val = np.asarray(preprocessor.transform(X_val_raw), dtype="float32")
models = {
    "random_forest": joblib.load(source_models / "random_forest.pkl"),
    "xgboost": joblib.load(source_models / "xgboost.pkl"),
    "dnn": tf.keras.models.load_model(source_models / "dnn.keras"),
}
val_prob = {
    name: (model.predict(X_val, batch_size=2048, verbose=0).ravel() if name == "dnn" else model.predict_proba(X_val)[:, 1])
    for name, model in models.items()
}

def metrics(y, score, threshold):
    pred = (score >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    report = classification_report(y, pred, labels=[0, 1], target_names=["Normal", "Attack"], output_dict=True, zero_division=0)
    return {
        "threshold": float(threshold), "rows": int(len(y)),
        "accuracy": float(accuracy_score(y, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "attack_precision": float(precision_score(y, pred, zero_division=0)),
        "attack_recall": float(recall_score(y, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "classification_report": report,
    }

# Select ensemble weights and threshold using training-derived validation only.
y_val = np.asarray(y_val, dtype="int8")
negative_scores = []
best = None
for rf_units in range(1, 9):
    for xgb_units in range(1, 10 - rf_units):
        dnn_units = 10 - rf_units - xgb_units
        if dnn_units < 1:
            continue
        weights = {"random_forest": rf_units / 10, "xgboost": xgb_units / 10, "dnn": dnn_units / 10}
        score = sum(weights[name] * val_prob[name] for name in weights)
        threshold = float(np.quantile(score[y_val == 0], 0.995, method="higher"))
        operating = metrics(y_val, score, threshold)
        if operating["false_positive_rate"] <= 0.005:
            key = (operating["accuracy"], operating["attack_recall"], -operating["false_positive_rate"])
            if best is None or key > best[0]:
                best = (key, weights, threshold, operating)
if best is None:
    raise RuntimeError("No validation candidate met the <=1% FPR calibration constraint.")
_, weights, threshold, val_metrics = best

# Freeze configuration and preserve the exact model artifacts before opening official test labels.
MODEL_DIR.mkdir(parents=True)
REPORT_DIR.mkdir(parents=True)
for filename in ("random_forest.pkl", "xgboost.pkl", "dnn.keras", "preprocessor.pkl"):
    shutil.copy2(source_models / filename, MODEL_DIR / filename)
joblib.dump({"feature_columns": features, "weights": weights, "threshold": threshold}, MODEL_DIR / "hybrid_config.pkl")

# Final evaluation only; no threshold or weight changes after this point.
test = pd.read_csv(DATA / "UNSW_NB15_testing-set.csv", low_memory=False).dropna(subset=["label"])
test.columns = test.columns.str.strip()
X_test = np.asarray(preprocessor.transform(test[features]), dtype="float32")
y_test = test["label"].astype(int).to_numpy()
test_prob = {
    name: (model.predict(X_test, batch_size=2048, verbose=0).ravel() if name == "dnn" else model.predict_proba(X_test)[:, 1])
    for name, model in models.items()
}
test_score = sum(weights[name] * test_prob[name] for name in weights)
test_metrics = metrics(y_test, test_score, threshold)
report = {
    "protocol": "V2 reuses the frozen v1 base models trained only on the 80% fit partition of the official training CSV. Ensemble weights and a conservative 0.5% validation-FPR threshold were selected only on the remaining 20% validation partition. The official test CSV was read only after config/artifacts were frozen and evaluated once; no test-driven tuning.",
    "seed": 42, "features": features, "validation_fpr_constraint": 0.005,
    "weights": weights, "threshold": threshold,
    "validation_metrics": val_metrics, "official_test_metrics": test_metrics,
    "targets": {"accuracy_at_least_0_92": test_metrics["accuracy"] >= 0.92, "false_positive_rate_below_0_05": test_metrics["false_positive_rate"] < 0.05},
    "limitations": ["The official test was previously viewed for the v2 candidate. This v3 result is exploratory and not an independent final estimate.", "Results apply to the UNSW-NB15 benchmark split; external generalization requires separate data."]
}
(REPORT_DIR / "unsw_hybrid_v3_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
print(json.dumps({"weights": weights, "threshold": threshold, "validation": {k: val_metrics[k] for k in ("accuracy", "attack_recall", "false_positive_rate")}, "official_test": {k: test_metrics[k] for k in ("accuracy", "attack_recall", "false_positive_rate")}, "targets": report["targets"], "saved_to": str(RUN)}, indent=2))

