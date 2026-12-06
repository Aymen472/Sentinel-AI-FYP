"""Evaluate the frozen UNSW v3 hybrid on a signature-disjoint raw-part-4 holdout."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import accuracy_score, balanced_accuracy_score, classification_report, confusion_matrix, precision_score, recall_score

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "unsw_hybrid_v3"
MODEL_DIR = RUN / "models"
HOLDOUT = ROOT / "data" / "unsw_north_part4_disjoint_holdout_v3.csv"
AUDIT = ROOT / "data" / "unsw_north_part4_disjoint_holdout_v3_audit.json"
OUT = RUN / "reports" / "unsw_raw_part4_disjoint_holdout_metrics.json"
if OUT.exists():
    raise FileExistsError(f"Preserving previous evaluation: {OUT}")
config = joblib.load(MODEL_DIR / "hybrid_config.pkl")
features = config["feature_columns"]
data = pd.read_csv(HOLDOUT, low_memory=False)
X_raw = data[features].replace([np.inf, -np.inf], np.nan)
y = data["label"].astype("int8").to_numpy()
preprocessor = joblib.load(MODEL_DIR / "preprocessor.pkl")
X = np.asarray(preprocessor.transform(X_raw), dtype="float32")
models = {
    "random_forest": joblib.load(MODEL_DIR / "random_forest.pkl"),
    "xgboost": joblib.load(MODEL_DIR / "xgboost.pkl"),
    "dnn": tf.keras.models.load_model(MODEL_DIR / "dnn.keras"),
}
probabilities = {
    name: (model.predict(X, batch_size=4096, verbose=0).ravel() if name == "dnn" else model.predict_proba(X)[:, 1])
    for name, model in models.items()
}
scores = sum(config["weights"][name] * probabilities[name] for name in config["weights"])
predictions = (scores >= float(config["threshold"])).astype("int8")
tn, fp, fn, tp = confusion_matrix(y, predictions, labels=[0, 1]).ravel()
class_report = classification_report(y, predictions, labels=[0, 1], target_names=["Normal", "Attack"], output_dict=True, zero_division=0)
metrics = {
    "protocol": "Frozen v3 weights/threshold; evaluated once on the prepared raw UNSW-NB15 part-4 holdout. No labels or metrics from this holdout were used to tune the model.",
    "rows": int(len(y)),
    "label_counts": {str(k): int(v) for k, v in data["label"].value_counts().sort_index().items()},
    "accuracy": float(accuracy_score(y, predictions)),
    "balanced_accuracy": float(balanced_accuracy_score(y, predictions)),
    "macro_f1": float(class_report["macro avg"]["f1-score"]),
    "attack_precision": float(precision_score(y, predictions, zero_division=0)),
    "attack_recall": float(recall_score(y, predictions, zero_division=0)),
    "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
    "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    "threshold": float(config["threshold"]), "weights": config["weights"],
    "classification_report": class_report,
    "targets": {"accuracy_at_least_0_92_met": bool(float(accuracy_score(y, predictions)) >= 0.92), "fpr_below_0_05_met": bool((fp / (fp + tn)) < 0.05)},
    "holdout_audit_file": str(AUDIT.relative_to(ROOT)),
    "limitation": "Signature-disjoint holdout from the same UNSW-NB15 release, not an independent network capture. It contains only 317 attacks among 203,864 rows (0.155%); accuracy is prevalence-sensitive, so balanced accuracy, attack recall, and FPR should be considered together."
}
OUT.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
print(json.dumps({k: metrics[k] for k in ["rows", "label_counts", "accuracy", "balanced_accuracy", "attack_recall", "false_positive_rate", "confusion_matrix", "targets"]}, indent=2))
print("Saved:", OUT)

