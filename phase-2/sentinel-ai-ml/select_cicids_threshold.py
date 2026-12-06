import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


DEV_FILE = Path("data/cicids_dev.csv")
ORIGINAL_FILE = Path(
    "../AI Sentinal/data/cleaned_combined.csv"
)

MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

CHUNK_SIZE = 100000

remove_columns = [
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
    "Fwd Header Length.1",
]

print("Loading development dataset...")

dev_df = pd.read_csv(
    DEV_FILE,
    low_memory=False,
)

dev_df.columns = dev_df.columns.str.strip()

feature_columns = [
    column
    for column in dev_df.columns
    if column not in remove_columns
]

X = dev_df[feature_columns].copy()

X = X.apply(
    pd.to_numeric,
    errors="coerce",
)

X = X.replace(
    [float("inf"), float("-inf")],
    np.nan,
)

X = X.fillna(0)

y = (
    dev_df["Label"]
    .astype(str)
    .str.strip()
    .str.replace("\x96", "-", regex=False)
    .ne("BENIGN")
    .astype(int)
    .to_numpy()
)

X_train, X_validation, y_train, y_validation = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y,
)

print("Training rows:", len(X_train))
print("Validation rows:", len(X_validation))

print()
print("Training validation model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced",
)

model.fit(X_train, y_train)

validation_probabilities = model.predict_proba(
    X_validation
)[:, 1]

thresholds = [
    0.50,
    0.60,
    0.70,
    0.80,
    0.85,
    0.90,
    0.95,
]

validation_results = []

for threshold in thresholds:
    predictions = (
        validation_probabilities >= threshold
    ).astype(int)

    validation_results.append({
        "threshold": threshold,
        "accuracy": accuracy_score(
            y_validation,
            predictions,
        ),
        "balanced_accuracy": balanced_accuracy_score(
            y_validation,
            predictions,
        ),
        "macro_f1": f1_score(
            y_validation,
            predictions,
            average="macro",
        ),
        "attack_precision": precision_score(
            y_validation,
            predictions,
            zero_division=0,
        ),
        "attack_recall": recall_score(
            y_validation,
            predictions,
            zero_division=0,
        ),
    })

best = max(
    validation_results,
    key=lambda item: (
        item["macro_f1"],
        item["attack_recall"],
    ),
)

selected_threshold = best["threshold"]

print()
print("Validation threshold results")

for result in validation_results:
    print(
        f"Threshold {result['threshold']:.2f} | "
        f"Macro F1 {result['macro_f1']:.4f} | "
        f"Attack precision {result['attack_precision']:.4f} | "
        f"Attack recall {result['attack_recall']:.4f}"
    )

print()
print(
    "Selected validation threshold:",
    selected_threshold,
)

print()
print("Evaluating selected threshold on original data...")

true_values = []
probabilities = []

total_rows = 0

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

    probability_chunk = model.predict_proba(
        X_chunk
    )[:, 1]

    true_values.append(y_chunk)
    probabilities.append(probability_chunk)

    total_rows += len(chunk)

    print(
        f"Processed approximately {total_rows:,} rows"
    )

y_original = np.concatenate(true_values)
probabilities_original = np.concatenate(probabilities)

predictions_original = (
    probabilities_original >= selected_threshold
).astype(int)

original_result = {
    "threshold_selected_on": "development validation split",
    "threshold": selected_threshold,
    "rows_evaluated": int(len(y_original)),
    "accuracy": accuracy_score(
        y_original,
        predictions_original,
    ),
    "balanced_accuracy": balanced_accuracy_score(
        y_original,
        predictions_original,
    ),
    "macro_f1": f1_score(
        y_original,
        predictions_original,
        average="macro",
    ),
    "attack_precision": precision_score(
        y_original,
        predictions_original,
        zero_division=0,
    ),
    "attack_recall": recall_score(
        y_original,
        predictions_original,
        zero_division=0,
    ),
}

output = {
    "validation_results": validation_results,
    "selected_threshold": selected_threshold,
    "original_evaluation": original_result,
}

with open(
    REPORT_DIR / "cicids_validation_threshold_results.json",
    "w",
    encoding="utf-8",
) as file:
    json.dump(output, file, indent=2)

joblib.dump(
    model,
    MODEL_DIR / "random_forest_cicids_binary_validation.pkl",
)

joblib.dump(
    feature_columns,
    MODEL_DIR / "feature_columns_cicids_binary_validation.pkl",
)

print()
print("Validation-based threshold evaluation completed.")
print(
    "Selected threshold:",
    selected_threshold,
)
print(
    "Original accuracy:",
    original_result["accuracy"],
)
print(
    "Original balanced accuracy:",
    original_result["balanced_accuracy"],
)
print(
    "Original macro F1:",
    original_result["macro_f1"],
)
print(
    "Report saved to:",
    (
        REPORT_DIR
        / "cicids_validation_threshold_results.json"
    ).resolve(),
)