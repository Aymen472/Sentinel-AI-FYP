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
    confusion_matrix,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier


DATA_FILE = Path("data/cicids_dev.csv")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

print("Loading development dataset...")
df = pd.read_csv(DATA_FILE, low_memory=False)

df.columns = df.columns.str.strip()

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

label_encoder = LabelEncoder()
y = label_encoder.fit_transform(df["Label"].astype(str))

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y,
)

print("Training rows:", len(X_train))
print("Testing rows:", len(X_test))
print("Features:", len(feature_columns))
print("Classes:", list(label_encoder.classes_))

results = {}


def evaluate_model(name, model, start_time):
    predictions = model.predict(X_test)

    report = classification_report(
        y_test,
        predictions,
        target_names=label_encoder.classes_,
        output_dict=True,
        zero_division=0,
    )

    results[name] = {
        "accuracy": accuracy_score(y_test, predictions),
        "balanced_accuracy": balanced_accuracy_score(y_test, predictions),
        "macro_f1": report["macro avg"]["f1-score"],
        "macro_precision": report["macro avg"]["precision"],
        "macro_recall": report["macro avg"]["recall"],
        "training_seconds": round(time.time() - start_time, 2),
        "classification_report": report,
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
    }

    print()
    print(name)
    print("Accuracy:", results[name]["accuracy"])
    print("Balanced accuracy:", results[name]["balanced_accuracy"])
    print("Macro F1:", results[name]["macro_f1"])
    print(classification_report(
        y_test,
        predictions,
        target_names=label_encoder.classes_,
        zero_division=0,
    ))


print()
print("Training Random Forest...")
start = time.time()

rf_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced_subsample",
)

rf_model.fit(X_train, y_train)
evaluate_model("random_forest", rf_model, start)

joblib.dump(rf_model, MODEL_DIR / "random_forest_cicids_dev.pkl")


print()
print("Training XGBoost...")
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
evaluate_model("xgboost", xgb_model, start)

joblib.dump(xgb_model, MODEL_DIR / "xgboost_cicids_dev.pkl")


joblib.dump(label_encoder, MODEL_DIR / "label_encoder_cicids.pkl")
joblib.dump(feature_columns, MODEL_DIR / "feature_columns_cicids.pkl")

with open(REPORT_DIR / "baseline_results.json", "w", encoding="utf-8") as file:
    json.dump(results, file, indent=2)

print()
print("Training completed successfully.")
print("Models saved in:", MODEL_DIR.resolve())
print("Results saved in:", (REPORT_DIR / "baseline_results.json").resolve())