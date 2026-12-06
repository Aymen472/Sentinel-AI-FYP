import json
import time
from pathlib import Path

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

REPORT_DIR.mkdir(exist_ok=True)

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
all_y = encoder.fit_transform(df["Label"].astype(str))

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42,
)

train_indices, test_indices = next(
    splitter.split(X, all_y, groups=groups)
)

y_train_original = all_y[train_indices]
y_test_original = all_y[test_indices]

train_classes = set(y_train_original)
test_classes = set(y_test_original)
common_classes = sorted(train_classes.intersection(test_classes))

excluded_classes = [
    encoder.classes_[number]
    for number in sorted(set(all_y) - set(common_classes))
]

print()
print("Classes excluded because they are missing from one split:")
for class_name in excluded_classes:
    print("-", class_name)

train_mask = [value in common_classes for value in y_train_original]
test_mask = [value in common_classes for value in y_test_original]

X_train = X.iloc[train_indices].loc[train_mask]
X_test = X.iloc[test_indices].loc[test_mask]

y_train_original = y_train_original[train_mask]
y_test_original = y_test_original[test_mask]

class_mapping = {
    old_value: new_value
    for new_value, old_value in enumerate(common_classes)
}

y_train = [class_mapping[value] for value in y_train_original]
y_test = [class_mapping[value] for value in y_test_original]

common_names = [
    encoder.classes_[number]
    for number in common_classes
]

all_labels = list(range(len(common_names)))

print()
print("Training rows:", len(X_train))
print("Testing rows:", len(X_test))
print("Classes used:", common_names)

results = {}


def evaluate_model(name, model, start_time):
    predictions = model.predict(X_test)

    report = classification_report(
        y_test,
        predictions,
        labels=all_labels,
        target_names=common_names,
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
            target_names=common_names,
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
    "grouped_common_random_forest",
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
    num_class=len(common_names),
)

xgb_model.fit(X_train, y_train)

evaluate_model(
    "grouped_common_xgboost",
    xgb_model,
    start,
)


output = {
    "excluded_classes": excluded_classes,
    "evaluated_classes": common_names,
    "results": results,
}

output_file = REPORT_DIR / "grouped_common_results.json"

with open(output_file, "w", encoding="utf-8") as file:
    json.dump(output, file, indent=2)

print()
print("Grouped common-class evaluation completed.")
print("Results saved to:", output_file.resolve())