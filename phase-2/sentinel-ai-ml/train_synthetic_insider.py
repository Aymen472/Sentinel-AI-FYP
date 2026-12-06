"""Compare RF, XGBoost, DNN and weighted hybrid on synthetic insider data.

Users, rather than rows, are assigned to train/validation/test so sessions for
one user cannot leak across splits. This experiment is not real-world validation.
"""

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, classification_report,
    confusion_matrix, f1_score, precision_score, recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier


SEED = 42
DATA_FILE = Path("data/synthetic_insider_events_v1.csv")
META_FILE = Path("data/synthetic_insider_events_v1_metadata.json")
RUN_DIR = Path("runs/synthetic_insider_hybrid_v2")
MODEL_DIR = RUN_DIR / "models"
REPORT_DIR = RUN_DIR / "reports"
FPR_LIMIT = 0.05
NON_FEATURES = {"event_id", "user_id", "timestamp", "department", "scenario", "label"}


def metrics(y, probabilities, threshold):
    pred = (probabilities >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    report = classification_report(y, pred, labels=[0, 1], target_names=["NORMAL", "INSIDER"], output_dict=True, zero_division=0)
    return {
        "threshold": float(threshold), "rows": int(len(y)),
        "accuracy": float(accuracy_score(y, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "insider_precision": float(precision_score(y, pred, zero_division=0)),
        "insider_recall": float(recall_score(y, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "classification_report": report,
    }


def choose_threshold(y, p):
    ts = np.unique(np.concatenate(([0.0], np.quantile(p, np.linspace(0, 1, 201)), [1.0])))
    y = np.asarray(y, dtype="int8")
    pred = p[None, :] >= ts[:, None]
    positive, negative = y == 1, y == 0
    tp = pred[:, positive].sum(axis=1)
    fn = (~pred[:, positive]).sum(axis=1)
    fp = pred[:, negative].sum(axis=1)
    tn = (~pred[:, negative]).sum(axis=1)
    rec = tp / np.maximum(tp + fn, 1)
    fpr = fp / np.maximum(fp + tn, 1)
    prec = tp / np.maximum(tp + fp, 1)
    f1p = 2 * prec * rec / np.maximum(prec + rec, 1e-12)
    recn = tn / np.maximum(tn + fp, 1)
    precn = tn / np.maximum(tn + fn, 1)
    f1n = 2 * precn * recn / np.maximum(precn + recn, 1e-12)
    macro = (f1p + f1n) / 2
    acc = (tp + tn) / len(y)
    feasible = np.flatnonzero(fpr < FPR_LIMIT)
    if not len(feasible):
        raise RuntimeError("Validation has no threshold below the 5% FPR target.")
    best = max(feasible, key=lambda i: (rec[i], macro[i], acc[i]))
    return metrics(y, p, ts[best])


if RUN_DIR.exists():
    raise FileExistsError(f"Preserving earlier results; run already exists: {RUN_DIR}")
if not DATA_FILE.exists() or not META_FILE.exists():
    raise FileNotFoundError("Generate the synthetic dataset first.")
MODEL_DIR.mkdir(parents=True)
REPORT_DIR.mkdir(parents=True)

df = pd.read_csv(DATA_FILE, low_memory=False)
feature_columns = [c for c in df.columns if c not in NON_FEATURES]
X = df[feature_columns].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
y = (df["label"].astype(str).to_numpy() == "INSIDER").astype("int8")
users = df["user_id"].astype(str)
user_table = pd.DataFrame({"user": users, "positive": y}).groupby("user", as_index=False).positive.max()
train_users, temp_users = train_test_split(user_table, test_size=0.30, random_state=SEED, stratify=user_table.positive)
val_users, test_users = train_test_split(temp_users, test_size=0.50, random_state=SEED, stratify=temp_users.positive)
train_ids, val_ids, test_ids = (set(part.user) for part in (train_users, val_users, test_users))
assert train_ids.isdisjoint(val_ids) and train_ids.isdisjoint(test_ids) and val_ids.isdisjoint(test_ids)
train_mask, val_mask, test_mask = users.isin(train_ids).to_numpy(), users.isin(val_ids).to_numpy(), users.isin(test_ids).to_numpy()
X_train, X_val, X_test = X.loc[train_mask], X.loc[val_mask], X.loc[test_mask]
y_train, y_val, y_test = y[train_mask], y[val_mask], y[test_mask]
print("Rows by split:", {"train": len(y_train), "validation": len(y_val), "test": len(y_test)})
print("Positive rates:", {"train": float(y_train.mean()), "validation": float(y_val.mean()), "test": float(y_test.mean())})

models = {
    "random_forest": RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=SEED, n_jobs=4),
    "xgboost": XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.06, subsample=0.9, colsample_bytree=0.9, objective="binary:logistic", eval_metric="logloss", tree_method="hist", n_jobs=4, random_state=SEED, scale_pos_weight=float((y_train == 0).sum() / max((y_train == 1).sum(), 1))),
}
val_p, test_p, times = {}, {}, {}
for name, model in models.items():
    print("Training", name)
    started = time.time()
    model.fit(X_train, y_train)
    times[name] = round(time.time() - started, 2)
    val_p[name] = model.predict_proba(X_val)[:, 1]
    test_p[name] = model.predict_proba(X_test)[:, 1]
    joblib.dump(model, MODEL_DIR / f"{name}.pkl")

print("Training DNN")
tf.keras.utils.set_random_seed(SEED)
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train).astype("float32")
X_val_scaled = scaler.transform(X_val).astype("float32")
X_test_scaled = scaler.transform(X_test).astype("float32")
classes = np.unique(y_train)
class_vals = compute_class_weight(class_weight="balanced", classes=classes, y=y_train)
class_weights = {int(c): float(w) for c, w in zip(classes, class_vals)}
dnn = tf.keras.Sequential([
    tf.keras.layers.Input(shape=(len(feature_columns),)),
    tf.keras.layers.Dense(128, activation="relu"), tf.keras.layers.BatchNormalization(), tf.keras.layers.Dropout(0.30),
    tf.keras.layers.Dense(64, activation="relu"), tf.keras.layers.Dropout(0.20),
    tf.keras.layers.Dense(1, activation="sigmoid"),
])
dnn.compile(optimizer=tf.keras.optimizers.Adam(0.001), loss="binary_crossentropy", metrics=["accuracy"])
started = time.time()
dnn.fit(X_train_scaled, y_train, validation_split=0.15, epochs=40, batch_size=512, class_weight=class_weights, callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=5, restore_best_weights=True)], verbose=0)
times["dnn"] = round(time.time() - started, 2)
val_p["dnn"] = dnn.predict(X_val_scaled, batch_size=2048, verbose=0).ravel()
test_p["dnn"] = dnn.predict(X_test_scaled, batch_size=2048, verbose=0).ravel()
dnn.save(MODEL_DIR / "dnn.keras")
joblib.dump(scaler, MODEL_DIR / "dnn_scaler.pkl")

individual = {}
for name in val_p:
    selected = choose_threshold(y_val, val_p[name])
    individual[name] = {"validation_operating_point": selected, "test_at_validation_threshold": metrics(y_test, test_p[name], selected["threshold"]), "training_seconds": times[name]}

# Search a transparent 0.1 weight grid and require all three base models in the hybrid.
weights_grid = []
for rf_i in range(1, 9):
    for xgb_i in range(1, 10 - rf_i):
        dnn_i = 10 - rf_i - xgb_i
        if dnn_i >= 1:
            weights_grid.append({"random_forest": rf_i / 10, "xgboost": xgb_i / 10, "dnn": dnn_i / 10})
candidates = []
for weights in weights_grid:
    p = sum(weights[name] * val_p[name] for name in weights)
    operating = choose_threshold(y_val, p)
    candidates.append((operating["insider_recall"], operating["macro_f1"], operating["accuracy"], weights, operating))
_, _, _, selected_weights, selected_operating = max(candidates, key=lambda item: (item[0], item[1], item[2]))
hybrid_test_p = sum(selected_weights[name] * test_p[name] for name in selected_weights)
hybrid_test = metrics(y_test, hybrid_test_p, selected_operating["threshold"])

metadata = json.loads(META_FILE.read_text(encoding="utf-8"))
report = {
    "protocol": "Deterministic synthetic insider simulation; users stratified and assigned wholly to train/validation/test; scaler fit on training only; weights and threshold selected on validation only; held-out users evaluated once.",
    "seed": SEED, "dataset_metadata": metadata,
    "split_users": {"train": len(train_ids), "validation": len(val_ids), "test": len(test_ids)},
    "split_rows": {"train": len(y_train), "validation": len(y_val), "test": len(y_test)},
    "feature_columns": feature_columns,
    "base_models": individual,
    "hybrid": {"voting": "weighted soft voting; each base learner weight >= 0.1", "weights": selected_weights, "validation_operating_point": selected_operating, "test": hybrid_test},
    "targets": {"accuracy_at_least_0_92": hybrid_test["accuracy"] >= 0.92, "false_positive_rate_below_0_05": hybrid_test["false_positive_rate"] < 0.05},
    "limitations": ["Synthetic data only; no real insider activity was observed.", "High scores describe the generated distribution and must not be presented as real-world generalization.", "This is a behavioral-feature model and cannot accept CICIDS network-flow records."],
}
(REPORT_DIR / "synthetic_insider_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
joblib.dump({"feature_columns": feature_columns, "weights": selected_weights, "threshold": selected_operating["threshold"]}, MODEL_DIR / "hybrid_config.pkl")
print(json.dumps({"hybrid_test": hybrid_test, "weights": selected_weights, "targets": report["targets"]}, indent=2))
print("Saved run:", RUN_DIR.resolve())
