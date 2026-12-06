import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
)


SOURCE_FILE = Path(
    "../AI Sentinal/data/cleaned_combined.csv"
)

MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

CHUNK_SIZE = 100000

print("Loading saved models...")

models = {
    "random_forest": joblib.load(
        MODEL_DIR / "random_forest_cicids_dev.pkl"
    ),
    "xgboost": joblib.load(
        MODEL_DIR / "xgboost_cicids_dev.pkl"
    ),
}

encoder = joblib.load(
    MODEL_DIR / "label_encoder_cicids.pkl"
)

feature_columns = joblib.load(
    MODEL_DIR / "feature_columns_cicids.pkl"
)

all_true = []
all_predictions = []

total_rows = 0
start_time = time.time()

print("Reading original imbalanced dataset...")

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

    chunk = chunk.dropna(
        subset=["Label"]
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

    y_chunk = encoder.transform(
        chunk["Label"]
    )

    predictions = {}

    for model_name, model in models.items():
        predictions[model_name] = model.predict(
            X_chunk
        )

    all_true.append(y_chunk)

    for model_name in models:
        if model_name == "random_forest":
            all_predictions.append(
                predictions[model_name]
            )

    total_rows += len(chunk)

    print(
        f"Processed approximately {total_rows:,} rows"
    )


y_true = np.concatenate(all_true)

rf_predictions = np.concatenate(
    all_predictions
)

report = classification_report(
    y_true,
    rf_predictions,
    labels=list(range(len(encoder.classes_))),
    target_names=encoder.classes_,
    output_dict=True,
    zero_division=0,
)

results = {
    "dataset": str(SOURCE_FILE),
    "rows_evaluated": int(len(y_true)),
    "model": "random_forest_cicids_dev",
    "accuracy": accuracy_score(
        y_true,
        rf_predictions,
    ),
    "balanced_accuracy": balanced_accuracy_score(
        y_true,
        rf_predictions,
    ),
    "macro_f1": report["macro avg"]["f1-score"],
    "macro_precision": report["macro avg"]["precision"],
    "macro_recall": report["macro avg"]["recall"],
    "false_positive_rate_note": (
        "See the BENIGN row and confusion matrix for "
        "normal traffic errors."
    ),
    "classification_report": report,
    "confusion_matrix": confusion_matrix(
        y_true,
        rf_predictions,
    ).tolist(),
    "evaluation_seconds": round(
        time.time() - start_time,
        2,
    ),
}

output_file = REPORT_DIR / (
    "cicids_original_random_forest_results.json"
)

with open(
    output_file,
    "w",
    encoding="utf-8",
) as file:
    json.dump(results, file, indent=2)

print()
print("Original CICIDS2017 evaluation completed.")
print("Rows evaluated:", len(y_true))
print("Accuracy:", results["accuracy"])
print(
    "Balanced accuracy:",
    results["balanced_accuracy"],
)
print("Macro F1:", results["macro_f1"])
print(
    "Results saved to:",
    output_file.resolve(),
)