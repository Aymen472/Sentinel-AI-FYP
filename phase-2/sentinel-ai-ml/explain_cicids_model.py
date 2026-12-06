import json
from pathlib import Path

import joblib
import pandas as pd


MODEL_FILE = Path(
    "models/random_forest_cicids_binary_validation.pkl"
)

FEATURE_FILE = Path(
    "models/feature_columns_cicids_binary_validation.pkl"
)

REPORT_DIR = Path("reports")
REPORT_DIR.mkdir(exist_ok=True)

model = joblib.load(MODEL_FILE)
feature_columns = joblib.load(FEATURE_FILE)

importance_values = model.feature_importances_

importance_df = pd.DataFrame({
    "feature": feature_columns,
    "importance": importance_values,
})

importance_df = importance_df.sort_values(
    "importance",
    ascending=False,
).reset_index(drop=True)

importance_df["importance_percent"] = (
    importance_df["importance"] * 100
)

print("Top 20 important features:")
print(
    importance_df.head(20).to_string(
        index=False
    )
)

csv_file = REPORT_DIR / (
    "cicids_binary_feature_importance.csv"
)

json_file = REPORT_DIR / (
    "cicids_binary_feature_importance.json"
)

importance_df.to_csv(
    csv_file,
    index=False,
)

importance_df.to_json(
    json_file,
    orient="records",
    indent=2,
)

print()
print("Feature importance files created:")
print(csv_file.resolve())
print(json_file.resolve())