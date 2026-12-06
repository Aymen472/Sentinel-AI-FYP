"""Train RF/XGBoost/DNN and a validation-tuned hybrid on UNSW-NB15 binary labels.

The official test CSV is held untouched until model weights and threshold are
selected on a validation partition carved from the official training CSV.
"""

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, balanced_accuracy_score, classification_report, confusion_matrix, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier


SEED = 42
DATA_DIR = Path("../AI Sentinal/data")
TRAIN_FILE = DATA_DIR / "UNSW_NB15_training-set.csv"
TEST_FILE = DATA_DIR / "UNSW_NB15_testing-set.csv"
RUN_DIR = Path("runs/unsw_hybrid_v1")
MODEL_DIR = RUN_DIR / "models"
REPORT_DIR = RUN_DIR / "reports"
FPR_LIMIT = 0.05


def get_metrics(y, p, threshold):
    pred = (p >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    report = classification_report(y, pred, labels=[0, 1], target_names=["Normal", "Attack"], output_dict=True, zero_division=0)
    return {"threshold": float(threshold), "rows": int(len(y)), "accuracy": float(accuracy_score(y, pred)), "balanced_accuracy": float(balanced_accuracy_score(y, pred)), "macro_f1": float(report["macro avg"]["f1-score"]), "attack_precision": float(precision_score(y, pred, zero_division=0)), "attack_recall": float(recall_score(y, pred, zero_division=0)), "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0, "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}, "classification_report": report}


def choose_threshold(y, p):
    thresholds = np.unique(np.concatenate(([0.0], np.quantile(p, np.linspace(0, 1, 201)), [1.0])))
    y = np.asarray(y, dtype="int8")
    pred = p[None, :] >= thresholds[:, None]
    pos, neg = y == 1, y == 0
    tp, fn = pred[:, pos].sum(axis=1), (~pred[:, pos]).sum(axis=1)
    fp, tn = pred[:, neg].sum(axis=1), (~pred[:, neg]).sum(axis=1)
    recall = tp / np.maximum(tp + fn, 1)
    fpr = fp / np.maximum(fp + tn, 1)
    precision = tp / np.maximum(tp + fp, 1)
    f1_pos = 2 * precision * recall / np.maximum(precision + recall, 1e-12)
    recall_neg = tn / np.maximum(tn + fp, 1)
    precision_neg = tn / np.maximum(tn + fn, 1)
    f1_neg = 2 * precision_neg * recall_neg / np.maximum(precision_neg + recall_neg, 1e-12)
    macro = (f1_pos + f1_neg) / 2
    accuracy = (tp + tn) / len(y)
    feasible = np.flatnonzero(fpr < FPR_LIMIT)
    if not len(feasible):
        raise RuntimeError("No validation threshold is below the 5% FPR target.")
    best = max(feasible, key=lambda i: (recall[i], macro[i], accuracy[i]))
    return get_metrics(y, p, thresholds[best])


if RUN_DIR.exists():
    raise FileExistsError(f"Preserving existing results; run already exists: {RUN_DIR}")
MODEL_DIR.mkdir(parents=True)
REPORT_DIR.mkdir(parents=True)
train_df = pd.read_csv(TRAIN_FILE, low_memory=False).dropna(subset=["label"])
test_df = pd.read_csv(TEST_FILE, low_memory=False).dropna(subset=["label"])
train_df.columns = train_df.columns.str.strip()
test_df.columns = test_df.columns.str.strip()
feature_columns = [c for c in train_df.columns if c not in {"id", "label", "attack_cat"}]
X_train_raw, X_val_raw, y_train, y_val = train_test_split(train_df[feature_columns], train_df["label"].astype(int).to_numpy(), test_size=0.20, random_state=SEED, stratify=train_df["label"].astype(int))
X_test_raw, y_test = test_df[feature_columns], test_df["label"].astype(int).to_numpy()
categorical = [c for c in feature_columns if X_train_raw[c].dtype == "object"]
numeric = [c for c in feature_columns if c not in categorical]
preprocessor = ColumnTransformer([
    ("numeric", Pipeline([("imputer", SimpleImputer(strategy="median")), ("scale", StandardScaler())]), numeric),
    ("categorical", Pipeline([("imputer", SimpleImputer(strategy="most_frequent")), ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False))]), categorical),
], sparse_threshold=0)
X_train = np.asarray(preprocessor.fit_transform(X_train_raw), dtype="float32")
X_val = np.asarray(preprocessor.transform(X_val_raw), dtype="float32")
X_test = np.asarray(preprocessor.transform(X_test_raw), dtype="float32")
print("Shapes:", X_train.shape, X_val.shape, X_test.shape)

models = {
    "random_forest": RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=SEED, n_jobs=4),
    "xgboost": XGBClassifier(n_estimators=250, max_depth=8, learning_rate=0.08, subsample=0.9, colsample_bytree=0.9, objective="binary:logistic", eval_metric="logloss", tree_method="hist", n_jobs=4, random_state=SEED, scale_pos_weight=float((y_train == 0).sum() / max((y_train == 1).sum(), 1))),
}
val_p, test_p, train_times = {}, {}, {}
for name, model in models.items():
    print("Training", name)
    started = time.time()
    model.fit(X_train, y_train)
    train_times[name] = round(time.time() - started, 2)
    val_p[name] = model.predict_proba(X_val)[:, 1]
    test_p[name] = model.predict_proba(X_test)[:, 1]
    joblib.dump(model, MODEL_DIR / f"{name}.pkl")

tf.keras.utils.set_random_seed(SEED)
classes = np.unique(y_train)
class_weights_values = compute_class_weight(class_weight="balanced", classes=classes, y=y_train)
class_weights = {int(c): float(w) for c, w in zip(classes, class_weights_values)}
dnn = tf.keras.Sequential([tf.keras.layers.Input(shape=(X_train.shape[1],)), tf.keras.layers.Dense(128, activation="relu"), tf.keras.layers.BatchNormalization(), tf.keras.layers.Dropout(0.3), tf.keras.layers.Dense(64, activation="relu"), tf.keras.layers.Dropout(0.2), tf.keras.layers.Dense(1, activation="sigmoid")])
dnn.compile(optimizer=tf.keras.optimizers.Adam(0.001), loss="binary_crossentropy", metrics=["accuracy"])
started = time.time()
dnn.fit(X_train, y_train, validation_split=0.15, epochs=35, batch_size=512, class_weight=class_weights, callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=5, restore_best_weights=True)], verbose=0)
train_times["dnn"] = round(time.time() - started, 2)
val_p["dnn"] = dnn.predict(X_val, batch_size=2048, verbose=0).ravel()
test_p["dnn"] = dnn.predict(X_test, batch_size=2048, verbose=0).ravel()
dnn.save(MODEL_DIR / "dnn.keras")
joblib.dump(preprocessor, MODEL_DIR / "preprocessor.pkl")

individual = {}
for name in val_p:
    op = choose_threshold(y_val, val_p[name])
    individual[name] = {"validation_operating_point": op, "official_test_at_validation_threshold": get_metrics(y_test, test_p[name], op["threshold"]), "training_seconds": train_times[name]}
weights_grid = []
for r in range(1, 9):
    for x in range(1, 10 - r):
        d = 10 - r - x
        if d >= 1:
            weights_grid.append({"random_forest": r / 10, "xgboost": x / 10, "dnn": d / 10})
choices = []
for weights in weights_grid:
    val_score = sum(weights[n] * val_p[n] for n in weights)
    op = choose_threshold(y_val, val_score)
    choices.append((op["attack_recall"], op["macro_f1"], op["accuracy"], weights, op))
_, _, _, selected_weights, selected_op = max(choices, key=lambda q: (q[0], q[1], q[2]))
hybrid_test_p = sum(selected_weights[n] * test_p[n] for n in selected_weights)
hybrid_test = get_metrics(y_test, hybrid_test_p, selected_op["threshold"])
report = {
    "protocol": "Official UNSW-NB15 training CSV split into train/validation; preprocessing and model weights fit on train; threshold and ensemble weights selected on validation; official testing CSV evaluated once after choices are frozen.",
    "seed": SEED, "training_rows": int(len(y_train) + len(y_val)), "fit_rows": int(len(y_train)), "validation_rows": int(len(y_val)), "official_test_rows": int(len(y_test)),
    "features": feature_columns, "categorical_features": categorical,
    "base_models": individual,
    "hybrid": {"voting": "weighted soft voting; every model contributes at least 10%", "weights": selected_weights, "validation_operating_point": selected_op, "official_test": hybrid_test},
    "targets": {"accuracy_at_least_0_92": hybrid_test["accuracy"] >= 0.92, "false_positive_rate_below_0_05": hybrid_test["false_positive_rate"] < 0.05},
    "limitations": ["UNSW official test metrics reflect this benchmark split only.", "Threshold tuning used an internal validation split from the official training CSV.", "CICIDS flow features and synthetic insider-behavior features are separate model domains."],
}
(REPORT_DIR / "unsw_hybrid_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
joblib.dump({"feature_columns": feature_columns, "weights": selected_weights, "threshold": selected_op["threshold"]}, MODEL_DIR / "hybrid_config.pkl")
print(json.dumps({"hybrid_official_test": hybrid_test, "weights": selected_weights, "targets": report["targets"]}, indent=2))
print("Saved:", RUN_DIR.resolve())
