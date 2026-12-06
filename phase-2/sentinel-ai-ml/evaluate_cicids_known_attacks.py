import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


DATA_FILE = Path("data/cicids_dev.csv")
RUN_DIR = Path("runs/cicids_known_attacks_v1")
MODEL_DIR = RUN_DIR / "models"
REPORT_DIR = RUN_DIR / "reports"

SEED = 42
THRESHOLDS = [0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90, 0.95]

if RUN_DIR.exists():
    raise FileExistsError(
        f"Run folder already exists: {RUN_DIR}. "
        "Keep those results; choose a new run folder for a rerun."
    )

MODEL_DIR.mkdir(parents=True)
REPORT_DIR.mkdir(parents=True)

print("Loading development dataset...")
df = pd.read_csv(DATA_FILE, low_memory=False)
df.columns = df.columns.str.strip()

labels = (
    df["Label"]
    .astype(str)
    .str.strip()
    .str.replace("\x96", "-", regex=False)
)

excluded_columns = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
    "Fwd Header Length.1",
}

feature_columns = [
    column for column in df.columns
    if column not in excluded_columns
]

X = df[feature_columns].apply(pd.to_numeric, errors="coerce")
X = X.replace([float("inf"), float("-inf")], np.nan).fillna(0)

# Identical model-input rows receive the same group ID and cannot be split
# across training, validation, and test.
groups = pd.util.hash_pandas_object(
    X,
    index=False,
).to_numpy(dtype="uint64")

rng = np.random.default_rng(SEED)
group_to_split = {}
class_group_counts = {}

print("Assigning feature groups by class...")

for category in sorted(labels.unique()):
    category_mask = labels.to_numpy() == category
    category_groups = np.unique(groups[category_mask])
    rng.shuffle(category_groups)
    class_group_counts[category] = int(len(category_groups))

    if len(category_groups) < 3:
        # Too few independent groups for a three-way evaluation.
        for group_id in category_groups:
            group_to_split[int(group_id)] = "train"
        continue

    train_end = max(1, int(len(category_groups) * 0.70))
    validation_end = max(
        train_end + 1,
        int(len(category_groups) * 0.85),
    )
    validation_end = min(validation_end, len(category_groups) - 1)

    for group_id in category_groups[:train_end]:
        group_to_split[int(group_id)] = "train"

    for group_id in category_groups[train_end:validation_end]:
        group_to_split[int(group_id)] = "validation"

    for group_id in category_groups[validation_end:]:
        group_to_split[int(group_id)] = "test"

split_names = np.array([
    group_to_split[int(group_id)]
    for group_id in groups
])

train_mask = split_names == "train"
validation_mask = split_names == "validation"
test_mask = split_names == "test"

y_binary = (labels != "BENIGN").astype(int).to_numpy()

X_train = X.loc[train_mask]
X_validation = X.loc[validation_mask]
X_test = X.loc[test_mask]

y_train = y_binary[train_mask]
y_validation = y_binary[validation_mask]
y_test = y_binary[test_mask]

category_train = labels.to_numpy()[train_mask]
category_validation = labels.to_numpy()[validation_mask]
category_test = labels.to_numpy()[test_mask]

print("Training rows:", len(X_train))
print("Validation rows:", len(X_validation))
print("Test rows:", len(X_test))
print("Training binary counts:", np.bincount(y_train, minlength=2))
print("Validation binary counts:", np.bincount(y_validation, minlength=2))
print("Test binary counts:", np.bincount(y_test, minlength=2))

if len(np.unique(y_train)) != 2:
    raise ValueError("Training split must contain BENIGN and ATTACK.")

if len(np.unique(y_validation)) != 2:
    raise ValueError(
        "Validation split lacks BENIGN or ATTACK; "
        "threshold selection would not be meaningful."
    )

print("Training Random Forest...")
model = RandomForestClassifier(
    n_estimators=100,
    class_weight="balanced",
    random_state=SEED,
    n_jobs=4,
)
model.fit(X_train, y_train)

validation_probabilities = model.predict_proba(X_validation)[:, 1]
validation_results = []

for threshold in THRESHOLDS:
    predictions = (validation_probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(
        y_validation, predictions, labels=[0, 1]
    ).ravel()

    validation_results.append({
        "threshold": threshold,
        "accuracy": accuracy_score(y_validation, predictions),
        "balanced_accuracy": balanced_accuracy_score(
            y_validation, predictions
        ),
        "macro_f1": f1_score(
            y_validation, predictions, average="macro", zero_division=0
        ),
        "attack_precision": precision_score(
            y_validation, predictions, zero_division=0
        ),
        "attack_recall": recall_score(
            y_validation, predictions, zero_division=0
        ),
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
    })

# First prefer thresholds that retain at least 90% attack recall on validation.
eligible = [
    result for result in validation_results
    if result["attack_recall"] >= 0.90
]

if not eligible:
    raise ValueError(
        "No tested threshold achieved 90% validation attack recall. "
        "Do not approve a threshold yet; inspect the validation report."
    )

selected = max(
    eligible,
    key=lambda result: (
        result["macro_f1"],
        result["attack_precision"],
    ),
)
threshold = selected["threshold"]

print("\nValidation threshold comparison:")
for result in validation_results:
    print(
        f"Threshold {result['threshold']:.2f} | "
        f"Macro F1 {result['macro_f1']:.4f} | "
        f"Attack precision {result['attack_precision']:.4f} | "
        f"Attack recall {result['attack_recall']:.4f} | "
        f"FPR {result['false_positive_rate']:.4f}"
    )

print("\nSelected threshold:", threshold)
print("Evaluating once on grouped test split...")

test_probabilities = model.predict_proba(X_test)[:, 1]
test_predictions = (test_probabilities >= threshold).astype(int)

test_report = classification_report(
    y_test,
    test_predictions,
    labels=[0, 1],
    target_names=["BENIGN", "ATTACK"],
    output_dict=True,
    zero_division=0,
)

tn, fp, fn, tp = confusion_matrix(
    y_test,
    test_predictions,
    labels=[0, 1],
).ravel()

test_summary = {
    "threshold": threshold,
    "rows": int(len(y_test)),
    "accuracy": accuracy_score(y_test, test_predictions),
    "balanced_accuracy": balanced_accuracy_score(
        y_test, test_predictions
    ),
    "macro_f1": test_report["macro avg"]["f1-score"],
    "attack_precision": test_report["ATTACK"]["precision"],
    "attack_recall": test_report["ATTACK"]["recall"],
    "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
    "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
    "false_alerts_per_1000_normal_flows": (
        1000 * fp / (fp + tn) if fp + tn else 0.0
    ),
    "true_negatives": int(tn),
    "false_positives": int(fp),
    "false_negatives": int(fn),
    "true_positives": int(tp),
}

category_counts = pd.Series(category_test).value_counts()
category_results = {}

for category, support in category_counts.items():
    if category == "BENIGN":
        continue
    mask = category_test == category
    detected = int(test_predictions[mask].sum())
    category_results[category] = {
        "support": int(support),
        "detected_as_attack": detected,
        "attack_recall": detected / int(support),
    }

joblib.dump(model, MODEL_DIR / "random_forest_binary.pkl")
joblib.dump(feature_columns, MODEL_DIR / "feature_columns.pkl")

report = {
    "protocol": (
        "Development-file evaluation. Identical feature rows are grouped "
        "and kept in one split. Threshold is chosen on validation only. "
        "The balanced development sample does not represent live prevalence."
    ),
    "seed": SEED,
    "class_group_counts": class_group_counts,
    "split_rows": {
        "train": int(train_mask.sum()),
        "validation": int(validation_mask.sum()),
        "test": int(test_mask.sum()),
    },
    "validation_threshold_results": validation_results,
    "selected_threshold": threshold,
    "test": test_summary,
    "test_attack_category_recall": category_results,
    "test_classification_report": test_report,
}

(REPORT_DIR / "known_attacks_results.json").write_text(
    json.dumps(report, indent=2),
    encoding="utf-8",
)

print("\nFinal grouped test results:")
print(json.dumps(test_summary, indent=2))
print("\nPer-attack recall:")
print(json.dumps(category_results, indent=2))
print("\nSaved run folder:", RUN_DIR.resolve())