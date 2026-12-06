"""Train and evaluate a CICIDS binary soft-voting hybrid on one leakage-aware split.

Validation data selects voting weights and the operating threshold. The test split
is evaluated only after those choices are frozen. This is a development-sample
experiment; it does not replace the separate unseen-day stress test.
"""

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier


SEED = 42
DATA_FILE = Path("data/cicids_dev.csv")
RUN_DIR = Path("runs/cicids_hybrid_v4")
MODEL_DIR = RUN_DIR / "models"
REPORT_DIR = RUN_DIR / "reports"
FPR_LIMIT = 0.05


def split_exact_feature_groups(features, labels):
    """Keep identical feature vectors in one deterministic train/val/test split."""
    hashes = pd.util.hash_pandas_object(features, index=False).to_numpy(dtype="uint64")
    rng = np.random.default_rng(SEED)
    group_to_split = {}
    class_group_counts = {}
    for category in (0, 1):
        category_groups = np.unique(hashes[labels == category])
        rng.shuffle(category_groups)
        class_group_counts["BENIGN" if category == 0 else "ATTACK"] = int(len(category_groups))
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
    split = np.array([group_to_split[int(g)] for g in hashes])
    if any(not np.any((split == part) & (labels == cls)) for part in ("train", "validation", "test") for cls in (0, 1)):
        raise ValueError("Each split must contain both BENIGN and ATTACK rows.")
    return split, class_group_counts


def binary_metrics(y_true, probabilities, threshold):
    predictions = (probabilities >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
    report = classification_report(y_true, predictions, labels=[0, 1], target_names=["BENIGN", "ATTACK"], output_dict=True, zero_division=0)
    return {
        "threshold": float(threshold),
        "rows": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, predictions)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, predictions)),
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "attack_precision": float(precision_score(y_true, predictions, zero_division=0)),
        "attack_recall": float(recall_score(y_true, predictions, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "classification_report": report,
    }


def choose_threshold(y_true, probabilities):
    candidates = np.unique(np.quantile(probabilities, np.linspace(0, 1, 201)))
    candidates = np.unique(np.concatenate(([0.0], candidates, [1.0])))
    actual = np.asarray(y_true, dtype="int8")
    predicted = probabilities[None, :] >= candidates[:, None]
    positives = actual == 1
    negatives = ~positives
    tp = np.sum(predicted[:, positives], axis=1)
    fp = np.sum(predicted[:, negatives], axis=1)
    fn = np.sum(~predicted[:, positives], axis=1)
    tn = np.sum(~predicted[:, negatives], axis=1)
    recall = tp / np.maximum(tp + fn, 1)
    fpr = fp / np.maximum(fp + tn, 1)
    precision = tp / np.maximum(tp + fp, 1)
    f1_attack = 2 * precision * recall / np.maximum(precision + recall, 1e-12)
    recall_benign = tn / np.maximum(tn + fp, 1)
    precision_benign = tn / np.maximum(tn + fn, 1)
    f1_benign = 2 * precision_benign * recall_benign / np.maximum(precision_benign + recall_benign, 1e-12)
    macro_f1 = (f1_attack + f1_benign) / 2
    accuracy = (tp + tn) / len(actual)
    feasible = np.flatnonzero(fpr <= FPR_LIMIT)
    if len(feasible) == 0:
        raise RuntimeError("No validation threshold met the 5% false-positive-rate limit.")
    # Prioritize attack recall under the FPR constraint, then macro-F1 and accuracy.
    best = max(feasible, key=lambda i: (recall[i], macro_f1[i], accuracy[i]))
    return binary_metrics(actual, probabilities, candidates[best])


if RUN_DIR.exists():
    raise FileExistsError(f"Preserving existing results; run folder already exists: {RUN_DIR}")
if not DATA_FILE.exists():
    raise FileNotFoundError(DATA_FILE)
MODEL_DIR.mkdir(parents=True)
REPORT_DIR.mkdir(parents=True)

print("Loading CICIDS development sample...")
df = pd.read_csv(DATA_FILE, low_memory=False)
df.columns = df.columns.str.strip()
labels = df["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False)
excluded = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label", "Fwd Header Length.1"}
feature_columns = [column for column in df.columns if column not in excluded]
X = df[feature_columns].apply(pd.to_numeric, errors="coerce")
X = X.replace([float("inf"), float("-inf")], np.nan).fillna(0)
y = (labels != "BENIGN").astype("int8").to_numpy()
split, group_counts = split_exact_feature_groups(X, y)

train_mask, val_mask, test_mask = (split == part for part in ("train", "validation", "test"))
X_train, X_val, X_test = X.loc[train_mask], X.loc[val_mask], X.loc[test_mask]
y_train, y_val, y_test = y[train_mask], y[val_mask], y[test_mask]
print("Split sizes:", {name: int(np.sum(split == name)) for name in ("train", "validation", "test")})

models = {
    "random_forest": RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=SEED, n_jobs=4),
    "xgboost": XGBClassifier(n_estimators=200, max_depth=8, learning_rate=0.08, subsample=0.9, colsample_bytree=0.9, objective="binary:logistic", eval_metric="logloss", tree_method="hist", n_jobs=4, random_state=SEED),
}
validation_probabilities = {}
test_probabilities = {}
training_seconds = {}

for name, model in models.items():
    print(f"Training {name}...")
    started = time.time()
    model.fit(X_train, y_train)
    training_seconds[name] = round(time.time() - started, 2)
    validation_probabilities[name] = model.predict_proba(X_val)[:, 1]
    test_probabilities[name] = model.predict_proba(X_test)[:, 1]
    joblib.dump(model, MODEL_DIR / f"{name}.pkl")

print("Training DNN...")
tf.keras.utils.set_random_seed(SEED)
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train).astype("float32")
X_val_scaled = scaler.transform(X_val).astype("float32")
X_test_scaled = scaler.transform(X_test).astype("float32")
class_ids = np.unique(y_train)
weights = compute_class_weight(class_weight="balanced", classes=class_ids, y=y_train)
class_weights = {int(k): float(v) for k, v in zip(class_ids, weights)}
dnn = tf.keras.Sequential([
    tf.keras.layers.Input(shape=(X_train_scaled.shape[1],)),
    tf.keras.layers.Dense(128, activation="relu"),
    tf.keras.layers.BatchNormalization(),
    tf.keras.layers.Dropout(0.30),
    tf.keras.layers.Dense(64, activation="relu"),
    tf.keras.layers.Dropout(0.20),
    tf.keras.layers.Dense(1, activation="sigmoid"),
])
dnn.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=0.001), loss="binary_crossentropy", metrics=["accuracy"])
started = time.time()
dnn.fit(X_train_scaled, y_train, validation_split=0.15, epochs=30, batch_size=512, class_weight=class_weights, callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=4, restore_best_weights=True)], verbose=0)
training_seconds["dnn"] = round(time.time() - started, 2)
validation_probabilities["dnn"] = dnn.predict(X_val_scaled, batch_size=1024, verbose=0).ravel()
test_probabilities["dnn"] = dnn.predict(X_test_scaled, batch_size=1024, verbose=0).ravel()
dnn.save(MODEL_DIR / "dnn.keras")
joblib.dump(scaler, MODEL_DIR / "dnn_scaler.pkl")

# Tune only on validation. Simplex grid avoids fitting arbitrary weights to the test set.
weight_sets = []
# Require every model to contribute at least 10%, so a single base model
# cannot be mislabeled as a hybrid.
for rf_tenths in range(1, 9):
    for xgb_tenths in range(1, 10 - rf_tenths):
        dnn_tenths = 10 - rf_tenths - xgb_tenths
        if dnn_tenths >= 1:
            weight_sets.append({
                "random_forest": rf_tenths / 10,
                "xgboost": xgb_tenths / 10,
                "dnn": dnn_tenths / 10,
            })

validation_candidates = []
for weights in weight_sets:
    prob = sum(weights[name] * validation_probabilities[name] for name in weights)
    selected = choose_threshold(y_val, prob)
    validation_candidates.append((selected["attack_recall"], selected["macro_f1"], selected["accuracy"], weights, selected))
_, _, _, selected_weights, selected_validation = max(validation_candidates, key=lambda row: (row[0], row[1], row[2]))
hybrid_test_prob = sum(selected_weights[name] * test_probabilities[name] for name in selected_weights)
hybrid_test = binary_metrics(y_test, hybrid_test_prob, selected_validation["threshold"])

individual = {}
for name in validation_probabilities:
    val_choice = choose_threshold(y_val, validation_probabilities[name])
    individual[name] = {
        "validation_operating_point": val_choice,
        "test_at_validation_threshold": binary_metrics(y_test, test_probabilities[name], val_choice["threshold"]),
        "training_seconds": training_seconds[name],
    }

report = {
    "protocol": "CICIDS2017 development sample; exact feature vectors are grouped into train/validation/test; base models share the same split; weights and thresholds selected using validation only; test evaluated once after freezing choices.",
    "seed": SEED,
    "fpr_limit": FPR_LIMIT,
    "feature_count": len(feature_columns),
    "class_group_counts": group_counts,
    "split_rows": {name: int(np.sum(split == name)) for name in ("train", "validation", "test")},
    "base_models": individual,
    "hybrid": {"voting": "validation-tuned weighted soft voting", "weights": selected_weights, "validation_operating_point": selected_validation, "test": hybrid_test},
    "targets": {"accuracy_at_least_0_92": hybrid_test["accuracy"] >= 0.92, "false_positive_rate_below_0_05": hybrid_test["false_positive_rate"] < 0.05},
    "limitations": ["Development sample results are not external validation.", "Report separately from the existing unseen-day test, where the current RF missed the held-out Friday attack classes.", "Synthetic insider behavior is a different feature domain and needs its own dataset and models."],
}
(REPORT_DIR / "hybrid_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
joblib.dump({"weights": selected_weights, "threshold": selected_validation["threshold"], "feature_columns": feature_columns}, MODEL_DIR / "hybrid_config.pkl")
print(json.dumps({"hybrid_test": hybrid_test, "weights": selected_weights, "targets": report["targets"]}, indent=2))
print("Saved run:", RUN_DIR.resolve())
