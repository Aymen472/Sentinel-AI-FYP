import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

SOURCE_FILE = Path(
    "../AI Sentinal/data/cleaned_combined.csv"
)

CHUNK_SIZE = 100000

model = joblib.load(
    MODEL_DIR / "random_forest_cicids_binary.pkl"
)

feature_columns = joblib.load(
    MODEL_DIR / "feature_columns_cicids_binary.pkl"
)

true_values = []
attack_probabilities = []

total_rows = 0

print("Reading original dataset...")

for chunk in pd.read_csv(
    SOURCE_FILE,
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

    probabilities = model.predict_proba(
        X_chunk
    )[:, 1]

    true_values.append(y_chunk)
    attack_probabilities.append(probabilities)

    total_rows += len(chunk)

    print(
        f"Processed approximately {total_rows:,} rows"
    )

y_true = np.concatenate(true_values)
attack_probabilities = np.concatenate(
    attack_probabilities
)

thresholds = [
    0.50,
    0.60,
    0.70,
    0.80,
    0.90,
    0.95,
]

results = []

for threshold in thresholds:
    predictions = (
        attack_probabilities >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1],
    ).ravel()

    false_positive_rate = fp / (fp + tn)
    false_negative_rate = fn / (fn + tp)

    results.append({
        "threshold": threshold,
        "accuracy": accuracy_score(
            y_true,
            predictions,
        ),
        "balanced_accuracy": balanced_accuracy_score(
            y_true,
            predictions,
        ),
        "macro_f1": f1_score(
            y_true,
            predictions,
            average="macro",
        ),
        "attack_precision": precision_score(
            y_true,
            predictions,
            pos_label=1,
            zero_division=0,
        ),
        "attack_recall": recall_score(
            y_true,
            predictions,
            pos_label=1,
            zero_division=0,
        ),
        "false_positive_rate": false_positive_rate,
        "false_negative_rate": false_negative_rate,
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    })

print()
print("Threshold comparison")

for result in results:
    print(
        f"Threshold {result['threshold']:.2f} | "
        f"Accuracy {result['accuracy']:.4f} | "
        f"Macro F1 {result['macro_f1']:.4f} | "
        f"Attack precision {result['attack_precision']:.4f} | "
        f"Attack recall {result['attack_recall']:.4f} | "
        f"False positive rate {result['false_positive_rate']:.4f}"
    )

best_result = max(
    results,
    key=lambda item: (
        item["macro_f1"],
        item["attack_recall"],
    ),
)

output = {
    "model": "random_forest_cicids_binary",
    "rows_evaluated": int(len(y_true)),
    "thresholds": results,
    "recommended_threshold_by_macro_f1": best_result,
}

output_file = (
    REPORT_DIR
    / "cicids_threshold_results.json"
)

with open(
    output_file,
    "w",
    encoding="utf-8",
) as file:
    json.dump(output, file, indent=2)

print()
print(
    "Recommended threshold:",
    best_result["threshold"],
)

print(
    "Results saved to:",
    output_file.resolve(),
)