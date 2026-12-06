import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
)
from xgboost import XGBClassifier


DEV_FILE = Path("data/cicids_dev.csv")
ORIGINAL_FILE = Path(
    "../AI Sentinal/data/cleaned_combined.csv"
)

MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

CHUNK_SIZE = 100000

print("Loading development dataset...")

dev_df = pd.read_csv(
    DEV_FILE,
    low_memory=False,
)

dev_df.columns = dev_df.columns.str.strip()

remove_columns = [
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
    "Fwd Header Length.1",
]

feature_columns = [
    column
    for column in dev_df.columns
    if column not in remove_columns
]

X_train = dev_df[feature_columns].copy()

X_train = X_train.apply(
    pd.to_numeric,
    errors="coerce",
)

X_train = X_train.replace(
    [float("inf"), float("-inf")],
    np.nan,
)

X_train = X_train.fillna(0)

y_train = (
    dev_df["Label"]
    .astype(str)
    .str.strip()
    .str.replace("\x96", "-", regex=False)
    .ne("BENIGN")
    .astype(int)
    .to_numpy()
)

print("Training rows:", len(X_train))
print("Training features:", len(feature_columns))
print("Training attack distribution:")
print(pd.Series(y_train).value_counts())

models = {}

print()
print("Training binary Random Forest...")

start = time.time()

rf_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced",
)

rf_model.fit(X_train, y_train)

models["random_forest"] = rf_model

joblib.dump(
    rf_model,
    MODEL_DIR / "random_forest_cicids_binary.pkl",
)

print(
    "Random Forest training seconds:",
    round(time.time() - start, 2),
)

print()
print("Training binary XGBoost...")

start = time.time()

xgb_model = XGBClassifier(
    n_estimators=100,
    max_depth=8,
    learning_rate=0.1,
    subsample=0.9,
    colsample_bytree=0.9,
    objective="binary:logistic",
    eval_metric="logloss",
    tree_method="hist",
    n_jobs=-1,
    random_state=42,
)

xgb_model.fit(X_train, y_train)

models["xgboost"] = xgb_model

joblib.dump(
    xgb_model,
    MODEL_DIR / "xgboost_cicids_binary.pkl",
)

print(
    "XGBoost training seconds:",
    round(time.time() - start, 2),
)

joblib.dump(
    feature_columns,
    MODEL_DIR / "feature_columns_cicids_binary.pkl",
)

true_values = []
predictions = {
    "random_forest": [],
    "xgboost": [],
}

total_rows = 0

print()
print("Evaluating on the original imbalanced dataset...")

for chunk in pd.read_csv(
    ORIGINAL_FILE,
    chunksize=CHUNK_SIZE,
    low_memory=False,
):
    chunk.columns = chunk.columns.str.strip()

    chunk["Label"] = (
        chunk["Label"]
        .astype(str)
        .str.strip()
        .str.replace("\x96", "-", regex=False)
    )

    X_chunk = chunk[feature_columns].copy()

    X_chunk = X_chunk.apply(
        pd.to_numeric,
        errors="coerce",
    )

    X_chunk = X_chunk.replace(
        [float("inf"), float("-inf")],
        np.nan,
    )

    X_chunk = X_chunk.fillna(0)

    y_chunk = (
        chunk["Label"]
        .ne("BENIGN")
        .astype(int)
        .to_numpy()
    )

    true_values.append(y_chunk)

    for model_name, model in models.items():
        predictions[model_name].append(
            model.predict(X_chunk)
        )

    total_rows += len(chunk)

    print(
        f"Processed approximately {total_rows:,} rows"
    )

y_true = np.concatenate(true_values)

results = {}

for model_name in models:
    y_pred = np.concatenate(
        predictions[model_name]
    )

    report = classification_report(
        y_true,
        y_pred,
        labels=[0, 1],
        target_names=["BENIGN", "ATTACK"],
        output_dict=True,
        zero_division=0,
    )

    results[model_name] = {
        "rows_evaluated": int(len(y_true)),
        "accuracy": accuracy_score(
            y_true,
            y_pred,
        ),
        "balanced_accuracy": balanced_accuracy_score(
            y_true,
            y_pred,
        ),
        "macro_f1": report["macro avg"]["f1-score"],
        "macro_precision": report["macro avg"]["precision"],
        "macro_recall": report["macro avg"]["recall"],
        "classification_report": report,
    }

    print()
    print(model_name)
    print(
        "Accuracy:",
        results[model_name]["accuracy"],
    )
    print(
        "Balanced accuracy:",
        results[model_name]["balanced_accuracy"],
    )
    print(
        "Macro F1:",
        results[model_name]["macro_f1"],
    )
    print(
        classification_report(
            y_true,
            y_pred,
            labels=[0, 1],
            target_names=["BENIGN", "ATTACK"],
            zero_division=0,
        )
    )

with open(
    REPORT_DIR / "cicids_binary_original_results.json",
    "w",
    encoding="utf-8",
) as file:
    json.dump(results, file, indent=2)

print()
print("CICIDS binary evaluation completed.")
print(
    "Report saved to:",
    (
        REPORT_DIR
        / "cicids_binary_original_results.json"
    ).resolve(),
)