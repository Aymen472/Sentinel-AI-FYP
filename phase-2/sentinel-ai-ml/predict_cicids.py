import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


MODEL_FILE = Path(
    "runs/cicids_known_attacks_v1/models/random_forest_binary.pkl"
)
FEATURE_FILE = Path(
    "runs/cicids_known_attacks_v1/models/feature_columns.pkl"
)
DEFAULT_INPUT = Path("data/cicids_dev.csv")
THRESHOLD = 0.60


def main():
    parser = argparse.ArgumentParser(
        description="Predict BENIGN or ATTACK for CICIDS-compatible CSV rows."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_INPUT,
        help="CSV file containing compatible network-flow features.",
    )
    parser.add_argument(
        "--rows",
        type=int,
        default=20,
        help="Maximum number of rows to process.",
    )
    args = parser.parse_args()

    if args.rows < 1:
        parser.error("--rows must be at least 1")

    print("Loading model and feature list...")
    model = joblib.load(MODEL_FILE)
    feature_columns = joblib.load(FEATURE_FILE)

    if not args.input.exists():
        raise FileNotFoundError(f"Input CSV not found: {args.input}")

    print(f"Reading up to {args.rows} rows from: {args.input}")
    data = pd.read_csv(args.input, nrows=args.rows, low_memory=False)
    data.columns = data.columns.str.strip()

    missing = [
        feature for feature in feature_columns
        if feature not in data.columns
    ]
    if missing:
        raise ValueError(
            "Input CSV is missing required model features: "
            + ", ".join(missing)
        )

    X = data[feature_columns].apply(pd.to_numeric, errors="coerce")
    X = X.replace([float("inf"), float("-inf")], np.nan).fillna(0)

    attack_scores = model.predict_proba(X)[:, 1]
    predictions = (attack_scores >= THRESHOLD).astype(int)

    print()
    print(f"Alert threshold: {THRESHOLD:.2f}")
    print("Predictions:")

    for index, (prediction, score) in enumerate(
        zip(predictions, attack_scores),
        start=1,
    ):
        result = "ATTACK" if prediction == 1 else "BENIGN"
        line = f"Row {index}: {result} | attack score {score:.4f}"

        if "Label" in data.columns:
            actual_label = str(data.iloc[index - 1]["Label"]).strip()
            line += f" | dataset label {actual_label}"

        print(line)

    print()
    print("Rows processed:", len(data))
    print("Predicted attacks:", int(predictions.sum()))
    print("Predicted benign:", int((predictions == 0).sum()))
    print()
    print("This is a CSV replay test, not live network monitoring.")


if __name__ == "__main__":
    main()