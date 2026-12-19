"""Fast read-only scoring of the frozen Phase 2 hybrid, shared by /predict and /explain.

Same models, weights and inputs as hybrid_engine.predict_one; only the per-call overhead is removed (DataFrame
conversion in XGBoost, the RandomForest thread pool, keras.predict set-up). tests/test_batch_scoring.py compares both.
"""

from __future__ import annotations

from typing import Dict

import numpy as np
import pandas as pd


def forest_attack_probability(forest, x: np.ndarray) -> np.ndarray:
    """Same value as forest.predict_proba(x)[:, 1]."""
    x32 = x.astype("float32")
    total = np.zeros(len(x), dtype="float64")
    for tree in forest.estimators_:
        votes = tree.tree_.predict(x32).reshape(len(x), -1)
        total += votes[:, 1] / votes.sum(axis=1)
    return total / len(forest.estimators_)


def model_scores(engine, x: np.ndarray) -> Dict[str, np.ndarray]:
    """Attack score of each model. x: finite floats, one row per flow, columns in engine.features order."""
    scaled = engine.scaler.transform(pd.DataFrame(x, columns=engine.features)).astype("float32")
    return {"random_forest": forest_attack_probability(engine.rf, x),
            "xgboost": engine.xgb.predict_proba(x)[:, 1],
            "dnn": engine.dnn(scaled, training=False).numpy()[:, 0]}
