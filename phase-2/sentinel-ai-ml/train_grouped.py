import json
import time
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier


DATA_FILE = Path("data/cicids_dev.csv")
REPORT_DIR = Path("reports")
MODEL_DIR = Path("models")

REPORT_DIR.mkdir(exist_ok=True)
MODEL_DIR.mkdir(exist_ok=True)

print("Loading development dataset...")

df = pd.read_csv(DATA_FILE, low_memory=False)
df.columns = df.columns.str.strip()

groups = df["Flow ID"].astype(str)

remove_columns = [
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
    "Fwd Header Length.1",
]

feature_columns = [
    column for column in df.columns
    if column not in remove_columns
]

X = df[feature_columns].apply(pd.to_numeric, errors="coerce")
X = X.replace([float("inf"), float("-inf")], pd.NA)
X = X.fillna(0)

encoder = LabelEncoder()
y = encoder.fit_transform(df["Label"].astype(str))

all_labels = list(range(len(encoder.classes_)))

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42,
)

train_indices, test_indices = next(
    splitter.split(X, y, groups=groups)
)

X_train = X.iloc[train_indices]
X_test = X.iloc[test_indices]

y_train = y[train_indices]
y_test = y[test_indices]

print("Training rows:", len(X_train))
print("Testing rows:", len(X_test))
print("Training groups:", groups.iloc[train_indices].nunique())
print("Testing groups:", groups.iloc[test_indices].nunique())

print()
print("Classes missing from training data:")

for label_number, label_name in enumerate(encoder.classes_):
    if label_number not in set(y_train):
        print("-", label_name)

print()
print("Classes missing from testing data:")

for label_number, label_name in enumerate(encoder.classes_):
    if label_number not in set(y_test):
        print("-", label_name)

results = {}


def evaluate_model(name, model, start_time):
    predictions = model.predict(X_test)

    report = classification_report(
        y_test,
        predictions,
        labels=all_labels,
        target_names=encoder.classes_,
        output_dict=True,
        zero_division=0,
    )

    results[name] = {
        "accuracy": accuracy_score(y_test, predictions),
        "balanced_accuracy": balanced_accuracy_score(
            y_test,
            predictions,
        ),
        "macro_f1": report["macro avg"]["f1-score"],
        "macro_precision": report["macro avg"]["precision"],
        "macro_recall": report["macro avg"]["recall"],
        "training_seconds": round(
            time.time() - start_time,
            2,
        ),
        "classification_report": report,
    }

    print()
    print(name)
    print("Accuracy:", results[name]["accuracy"])
    print(
        "Balanced accuracy:",
        results[name]["balanced_accuracy"],
    )
    print("Macro F1:", results[name]["macro_f1"])

    print(
        classification_report(
            y_test,
            predictions,
            labels=all_labels,
            target_names=encoder.classes_,
            zero_division=0,
        )
    )


print()
print("Training grouped Random Forest...")

start = time.time()

rf_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced_subsample",
)

rf_model.fit(X_train, y_train)

evaluate_model(
    "grouped_random_forest",
    rf_model,
    start,
)


print()
print("Training grouped XGBoost...")

start = time.time()

xgb_model = XGBClassifier(
    n_estimators=100,
    max_depth=8,
    learning_rate=0.1,
    subsample=0.9,
    colsample_bytree=0.9,
    objective="multi:softprob",
    eval_metric="mlogloss",
    tree_method="hist",
    n_jobs=-1,
    random_state=42,
)

xgb_model.fit(X_train, y_train)

evaluate_model(
    "grouped_xgboost",
    xgb_model,
    start,
)


output_file = REPORT_DIR / "grouped_results.json"

with open(output_file, "w", encoding="utf-8") as file:
    json.dump(results, file, indent=2)

print()
print("Grouped evaluation completed.")
print("Results saved to:", output_file.resolve())