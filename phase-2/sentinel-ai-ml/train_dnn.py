import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.utils.class_weight import compute_class_weight


DATA_FILE = Path("data/cicids_dev.csv")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

print("TensorFlow version:", tf.__version__)
print("Loading dataset...")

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
X = X.replace([float("inf"), float("-inf")], np.nan)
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

train_mask = [
    value in common_classes
    for value in y_train_original
]

test_mask = [
    value in common_classes
    for value in y_test_original
]

X_train = X.iloc[train_indices].loc[train_mask]
X_test = X.iloc[test_indices].loc[test_mask]

y_train_original = y_train_original[train_mask]
y_test_original = y_test_original[test_mask]

class_mapping = {
    old_value: new_value
    for new_value, old_value in enumerate(common_classes)
}

y_train = np.array([
    class_mapping[value]
    for value in y_train_original
])

y_test = np.array([
    class_mapping[value]
    for value in y_test_original
])

class_names = [
    encoder.classes_[number]
    for number in common_classes
]

print()
print("Excluded classes:")
for class_name in excluded_classes:
    print("-", class_name)

print()
print("Training rows:", len(X_train))
print("Testing rows:", len(X_test))
print("Features:", len(feature_columns))
print("Classes:", class_names)

scaler = StandardScaler()

X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

X_train_scaled = X_train_scaled.astype("float32")
X_test_scaled = X_test_scaled.astype("float32")

classes = np.unique(y_train)

weights = compute_class_weight(
    class_weight="balanced",
    classes=classes,
    y=y_train,
)

class_weights = {
    int(class_number): float(weight)
    for class_number, weight in zip(classes, weights)
}

print()
print("Training DNN...")

model = tf.keras.Sequential([
    tf.keras.layers.Input(
        shape=(X_train_scaled.shape[1],)
    ),
    tf.keras.layers.Dense(
        128,
        activation="relu"
    ),
    tf.keras.layers.BatchNormalization(),
    tf.keras.layers.Dropout(0.30),
    tf.keras.layers.Dense(
        64,
        activation="relu"
    ),
    tf.keras.layers.Dropout(0.20),
    tf.keras.layers.Dense(
        len(class_names),
        activation="softmax"
    ),
])

model.compile(
    optimizer=tf.keras.optimizers.Adam(
        learning_rate=0.001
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

model.fit(
    X_train_scaled,
    y_train,
    validation_split=0.15,
    epochs=30,
    batch_size=512,
    class_weight=class_weights,
    callbacks=[early_stopping],
    verbose=1,
)

training_seconds = round(
    time.time() - start,
    2,
)

probabilities = model.predict(
    X_test_scaled,
    batch_size=1024,
    verbose=0,
)

predictions = np.argmax(
    probabilities,
    axis=1,
)

report = classification_report(
    y_test,
    predictions,
    labels=list(range(len(class_names))),
    target_names=class_names,
    output_dict=True,
    zero_division=0,
)

results = {
    "accuracy": accuracy_score(y_test, predictions),
    "balanced_accuracy": balanced_accuracy_score(
        y_test,
        predictions,
    ),
    "macro_f1": report["macro avg"]["f1-score"],
    "macro_precision": report["macro avg"]["precision"],
    "macro_recall": report["macro avg"]["recall"],
    "training_seconds": training_seconds,
    "excluded_classes": excluded_classes,
    "classification_report": report,
}

print()
print("DNN results")
print("Accuracy:", results["accuracy"])
print(
    "Balanced accuracy:",
    results["balanced_accuracy"],
)
print("Macro F1:", results["macro_f1"])

print(
    classification_report(
        y_test,
        predictions,
        labels=list(range(len(class_names))),
        target_names=class_names,
        zero_division=0,
    )
)

model.save(
    MODEL_DIR / "dnn_cicids_grouped.keras"
)

joblib.dump(
    scaler,
    MODEL_DIR / "scaler_dnn_cicids.pkl"
)

joblib.dump(
    encoder,
    MODEL_DIR / "label_encoder_dnn_cicids.pkl"
)

joblib.dump(
    feature_columns,
    MODEL_DIR / "feature_columns_dnn_cicids.pkl"
)

with open(
    REPORT_DIR / "dnn_grouped_results.json",
    "w",
    encoding="utf-8",
) as file:
    json.dump(results, file, indent=2)

print()
print("DNN training completed.")
print(
    "Model saved to:",
    (MODEL_DIR / "dnn_cicids_grouped.keras").resolve(),
)
print(
    "Report saved to:",
    (REPORT_DIR / "dnn_grouped_results.json").resolve(),
)