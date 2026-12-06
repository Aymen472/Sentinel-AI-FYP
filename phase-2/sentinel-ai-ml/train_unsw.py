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
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import (
    LabelEncoder,
    OneHotEncoder,
    StandardScaler,
)
from sklearn.utils.class_weight import compute_class_weight
from xgboost import XGBClassifier


DATA_DIR = Path("../AI Sentinal/data")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

TRAIN_FILE = DATA_DIR / "UNSW_NB15_training-set.csv"
TEST_FILE = DATA_DIR / "UNSW_NB15_testing-set.csv"

print("Loading UNSW-NB15 files...")

train_df = pd.read_csv(TRAIN_FILE, low_memory=False)
test_df = pd.read_csv(TEST_FILE, low_memory=False)

train_df.columns = train_df.columns.str.strip()
test_df.columns = test_df.columns.str.strip()

target_column = "attack_cat"

train_df[target_column] = train_df[target_column].astype(str).str.strip()
test_df[target_column] = test_df[target_column].astype(str).str.strip()

train_df = train_df[
    train_df[target_column].notna()
    & (train_df[target_column] != "")
    & (train_df[target_column].str.lower() != "nan")
]

test_df = test_df[
    test_df[target_column].notna()
    & (test_df[target_column] != "")
    & (test_df[target_column].str.lower() != "nan")
]

drop_columns = [
    "id",
    "label",
    "attack_cat",
]

feature_columns = [
    column
    for column in train_df.columns
    if column not in drop_columns
]

X_train_raw = train_df[feature_columns].copy()
X_test_raw = test_df[feature_columns].copy()

y_train_text = train_df[target_column]
y_test_text = test_df[target_column]

encoder = LabelEncoder()

y_train = encoder.fit_transform(y_train_text)

unknown_test_labels = sorted(
    set(y_test_text) - set(encoder.classes_)
)

if unknown_test_labels:
    raise ValueError(
        f"Test contains unknown attack categories: {unknown_test_labels}"
    )

y_test = encoder.transform(y_test_text)

categorical_columns = [
    column
    for column in feature_columns
    if X_train_raw[column].dtype == "object"
]

numeric_columns = [
    column
    for column in feature_columns
    if column not in categorical_columns
]

print("Training rows:", len(X_train_raw))
print("Testing rows:", len(X_test_raw))
print("Numeric features:", len(numeric_columns))
print("Categorical features:", categorical_columns)
print("Classes:", list(encoder.classes_))

numeric_pipeline = Pipeline([
    (
        "imputer",
        SimpleImputer(strategy="median"),
    ),
    (
        "scaler",
        StandardScaler(),
    ),
])

categorical_pipeline = Pipeline([
    (
        "imputer",
        SimpleImputer(strategy="most_frequent"),
    ),
    (
        "onehot",
        OneHotEncoder(
            handle_unknown="ignore",
            sparse_output=False,
        ),
    ),
])

preprocessor = ColumnTransformer(
    transformers=[
        (
            "numeric",
            numeric_pipeline,
            numeric_columns,
        ),
        (
            "categorical",
            categorical_pipeline,
            categorical_columns,
        ),
    ],
    sparse_threshold=0,
)

print()
print("Fitting preprocessing pipeline...")

X_train = preprocessor.fit_transform(X_train_raw)
X_test = preprocessor.transform(X_test_raw)

X_train = np.asarray(X_train).astype("float32")
X_test = np.asarray(X_test).astype("float32")

print("Processed training shape:", X_train.shape)
print("Processed testing shape:", X_test.shape)

joblib.dump(
    preprocessor,
    MODEL_DIR / "preprocessor_unsw.pkl",
)

joblib.dump(
    encoder,
    MODEL_DIR / "label_encoder_unsw_attack_cat.pkl",
)

joblib.dump(
    feature_columns,
    MODEL_DIR / "feature_columns_unsw.pkl",
)

class_numbers = np.unique(y_train)

weights = compute_class_weight(
    class_weight="balanced",
    classes=class_numbers,
    y=y_train,
)

class_weights = {
    int(class_number): float(weight)
    for class_number, weight in zip(class_numbers, weights)
}

results = {}


def evaluate_model(name, model, start_time):
    predictions = model.predict(X_test)

    report = classification_report(
        y_test,
        predictions,
        labels=list(range(len(encoder.classes_))),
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
            labels=list(range(len(encoder.classes_))),
            target_names=encoder.classes_,
            zero_division=0,
        )
    )


print()
print("Training UNSW Random Forest...")

start = time.time()

rf_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced_subsample",
)

rf_model.fit(X_train, y_train)

evaluate_model(
    "unsw_random_forest",
    rf_model,
    start,
)

joblib.dump(
    rf_model,
    MODEL_DIR / "random_forest_unsw.pkl",
)


print()
print("Training UNSW XGBoost...")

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
    num_class=len(encoder.classes_),
)

xgb_model.fit(X_train, y_train)

evaluate_model(
    "unsw_xgboost",
    xgb_model,
    start,
)

joblib.dump(
    xgb_model,
    MODEL_DIR / "xgboost_unsw.pkl",
)


print()
print("Training UNSW DNN...")

dnn = tf.keras.Sequential([
    tf.keras.layers.Input(
        shape=(X_train.shape[1],)
    ),
    tf.keras.layers.Dense(
        128,
        activation="relu",
    ),
    tf.keras.layers.BatchNormalization(),
    tf.keras.layers.Dropout(0.30),
    tf.keras.layers.Dense(
        64,
        activation="relu",
    ),
    tf.keras.layers.Dropout(0.20),
    tf.keras.layers.Dense(
        len(encoder.classes_),
        activation="softmax",
    ),
])

dnn.compile(
    optimizer=tf.keras.optimizers.Adam(
        learning_rate=0.001,
    ),
    loss="sparse_categorical_crossentropy",
    metrics=["accuracy"],
)

early_stopping = tf.keras.callbacks.EarlyStopping(
    monitor="val_loss",
    patience=4,
    restore_best_weights=True,
)

start = time.time()

dnn.fit(
    X_train,
    y_train,
    validation_split=0.15,
    epochs=30,
    batch_size=512,
    class_weight=class_weights,
    callbacks=[early_stopping],
    verbose=1,
)

probabilities = dnn.predict(
    X_test,
    batch_size=1024,
    verbose=0,
)

dnn_predictions = np.argmax(
    probabilities,
    axis=1,
)

dnn_report = classification_report(
    y_test,
    dnn_predictions,
    labels=list(range(len(encoder.classes_))),
    target_names=encoder.classes_,
    output_dict=True,
    zero_division=0,
)

results["unsw_dnn"] = {
    "accuracy": accuracy_score(y_test, dnn_predictions),
    "balanced_accuracy": balanced_accuracy_score(
        y_test,
        dnn_predictions,
    ),
    "macro_f1": dnn_report["macro avg"]["f1-score"],
    "macro_precision": dnn_report["macro avg"]["precision"],
    "macro_recall": dnn_report["macro avg"]["recall"],
    "training_seconds": round(
        time.time() - start,
        2,
    ),
    "classification_report": dnn_report,
}

print()
print("unsw_dnn")
print("Accuracy:", results["unsw_dnn"]["accuracy"])
print(
    "Balanced accuracy:",
    results["unsw_dnn"]["balanced_accuracy"],
)
print("Macro F1:", results["unsw_dnn"]["macro_f1"])

print(
    classification_report(
        y_test,
        dnn_predictions,
        labels=list(range(len(encoder.classes_))),
        target_names=encoder.classes_,
        zero_division=0,
    )
)

dnn.save(
    MODEL_DIR / "dnn_model_unsw_fresh.keras"
)

with open(
    REPORT_DIR / "unsw_results.json",
    "w",
    encoding="utf-8",
) as file:
    json.dump(results, file, indent=2)

print()
print("UNSW-NB15 training completed.")
print(
    "Results saved to:",
    (REPORT_DIR / "unsw_results.json").resolve(),
)