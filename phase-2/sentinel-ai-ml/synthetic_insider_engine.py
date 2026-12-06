"""Inference wrapper for synthetic insider-behavior RF/XGBoost/DNN hybrid."""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf


RUN_DIR = Path(__file__).resolve().parent / "runs" / "synthetic_insider_hybrid_v2"


class SyntheticInsiderHybridEngine:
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
            raise ValueError(f"Missing insider-behavior features: {missing[:5]}")
        row = pd.DataFrame([[values[name] for name in self.features]], columns=self.features)
        row = row.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
        base_scores = {
            "random_forest": float(self.rf.predict_proba(row)[0, 1]),
            "xgboost": float(self.xgb.predict_proba(row)[0, 1]),
            "dnn": float(self.dnn.predict(self.scaler.transform(row).astype("float32"), verbose=0)[0, 0]),
        }
        risk_score = sum(self.weights[name] * base_scores[name] for name in self.weights)
        return {
            "prediction": "INSIDER" if risk_score >= self.threshold else "NORMAL",
            "risk_score": float(risk_score),
            "threshold": self.threshold,
            "model": "Synthetic insider RF+XGBoost+DNN weighted soft-voting hybrid",
            "model_scores": base_scores,
            "weights": self.weights,
            "note": "Trained and evaluated on synthetic data only; not validated on real employee behavior.",
        }
