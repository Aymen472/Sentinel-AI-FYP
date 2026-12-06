"""Inference wrapper for the UNSW-NB15 RF/XGBoost/DNN soft-voting hybrid."""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf


RUN_DIR = Path(__file__).resolve().parent / "runs" / "unsw_hybrid_v3"


class UNSWHybridEngine:
    def __init__(self, run_dir=RUN_DIR):
        model_dir = Path(run_dir) / "models"
        config = joblib.load(model_dir / "hybrid_config.pkl")
        self.features = config["feature_columns"]
        self.weights = config["weights"]
        self.threshold = float(config["threshold"])
        self.preprocessor = joblib.load(model_dir / "preprocessor.pkl")
        self.rf = joblib.load(model_dir / "random_forest.pkl")
        self.xgb = joblib.load(model_dir / "xgboost.pkl")
        self.dnn = tf.keras.models.load_model(model_dir / "dnn.keras")

    def predict_one(self, values):
        missing = [name for name in self.features if name not in values]
        if missing:
            raise ValueError(f"Missing UNSW-NB15 features: {missing[:5]}")
        raw = pd.DataFrame([[values[name] for name in self.features]], columns=self.features)
        raw = raw.replace([np.inf, -np.inf], np.nan)
        numeric_columns = []
        for name, _, columns in self.preprocessor.transformers_:
            if name == "numeric":
                numeric_columns = list(columns)
                break
        for column in numeric_columns:
            raw[column] = pd.to_numeric(raw[column], errors="coerce")
        raw = raw.replace("", np.nan)
        matrix = np.asarray(self.preprocessor.transform(raw), dtype="float32")
        base_scores = {
            "random_forest": float(self.rf.predict_proba(matrix)[0, 1]),
            "xgboost": float(self.xgb.predict_proba(matrix)[0, 1]),
            "dnn": float(self.dnn.predict(matrix, verbose=0)[0, 0]),
        }
        score = sum(self.weights[name] * base_scores[name] for name in self.weights)
        return {
            "prediction": "ATTACK" if score >= self.threshold else "NORMAL",
            "attack_score": float(score),
            "threshold": self.threshold,
            "model": "UNSW-NB15 RF+XGBoost+DNN weighted soft-voting hybrid",
            "model_scores": base_scores,
            "weights": self.weights,
            "note": "V3 meets targets on a signature-disjoint holdout from the same UNSW release; 317 attacks were present, so confirm on external captures before generalizing.",
        }

