"""Inference wrapper for a trained CICIDS RF/XGBoost/DNN soft-voting model."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf


RUN_DIR = Path(__file__).resolve().parent / "runs" / "cicids_hybrid_v4"
MODEL_DIR = RUN_DIR / "models"


class CICIDSHybridEngine:
    def __init__(self, run_dir=RUN_DIR):
        model_dir = Path(run_dir) / "models"
        config = joblib.load(model_dir / "hybrid_config.pkl")
        self.features = config["feature_columns"]
        self.weights = config["weights"]
        self.threshold = float(config["threshold"])
        self.rf = joblib.load(model_dir / "random_forest.pkl")
        self.xgb = joblib.load(model_dir / "xgboost.pkl")
        self.dnn = tf.keras.models.load_model(model_dir / "dnn.keras")
        self.scaler = joblib.load(model_dir / "dnn_scaler.pkl")

    def predict_one(self, values):
        missing = [name for name in self.features if name not in values]
        if missing:
            raise ValueError(f"Missing CICIDS features: {missing[:5]}")
        row = pd.DataFrame([[values[name] for name in self.features]], columns=self.features)
        row = row.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
        model_scores = {
            "random_forest": float(self.rf.predict_proba(row)[0, 1]),
            "xgboost": float(self.xgb.predict_proba(row)[0, 1]),
            "dnn": float(self.dnn.predict(self.scaler.transform(row).astype("float32"), verbose=0)[0, 0]),
        }
        score = sum(self.weights[name] * model_scores[name] for name in self.weights)
        return {
            "prediction": "ATTACK" if score >= self.threshold else "BENIGN",
            "attack_score": float(score),
            "threshold": self.threshold,
            "model": "CICIDS2017 RF+XGBoost+DNN weighted soft-voting hybrid",
            "model_scores": model_scores,
            "weights": self.weights,
            "note": "Development-sample model; not validated for unseen attack families or general live traffic.",
        }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Run the CICIDS hybrid on one JSON feature object.")
    parser.add_argument("json_file", help="JSON file containing a flat CICIDS feature object")
    args = parser.parse_args()
    features = json.loads(Path(args.json_file).read_text(encoding="utf-8"))
    print(json.dumps(CICIDSHybridEngine().predict_one(features), indent=2))
