"""Per-alert SHAP explanations for the frozen Phase 2 v4 Hybrid (RF 0.1 + XGBoost 0.1 + DNN 0.8).

READ-ONLY use of the frozen models: nothing is trained, refit or written into phase-2. The explainer only calls
predict_proba / predict on the models already loaded by CICIDSHybridEngine.

What is explained: the WHOLE hybrid attack score f(x) = sum_m w_m * p_m(x), not one component (the DNN carries 0.8
of the weight, so explaining XGBoost alone would be misleading).

Method: Shapley values with a single benign reference r ("baseline Shapley"): a feature that is "absent" takes its
value from r = median of BENIGN rows of the development CSV (explain_reference.json).
Reference choice: r is the benign median of the SAME protocol as the explained flow when explain_reference.json has
one for it (by_protocol, built only from protocols with >= 500 benign rows); otherwise the global benign median.
Reason: the global benign median flow is UDP (Protocol 17, port 53 = DNS) while almost all attacks are TCP, so a
global reference makes "Protocol" the top feature for most alerts - it would explain "TCP vs a typical DNS flow"
rather than what is unusual about this flow compared with normal traffic of its own protocol. With a
protocol-matched reference Protocol equals r and has exactly zero contribution.
Features where x == r have exactly zero contribution and are not players. With M players:
  M <= EXACT_MAX_PLAYERS : exact Shapley values by enumerating all 2^M coalitions
  M >  EXACT_MAX_PLAYERS : KernelSHAP (Lundberg & Lee 2017) with paired coalition sampling from the Shapley kernel
                           and the efficiency constraint enforced exactly.
In both cases sum(contributions) == f(x) - f(r) (additivity); the residual is reported as additivity_error.
Contributions are in attack-score units: positive pushes towards ATTACK, negative towards BENIGN.
"""
from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
REFERENCE_PATH = Path(os.environ.get("SENTINEL_EXPLAIN_REFERENCE", HERE / "explain_reference.json"))
EXACT_MAX_PLAYERS = int(os.environ.get("SENTINEL_EXPLAIN_EXACT_MAX", "10"))
KERNEL_SAMPLES = int(os.environ.get("SENTINEL_EXPLAIN_SAMPLES", "1024"))
TOP_K = int(os.environ.get("SENTINEL_EXPLAIN_TOPK", "5"))
# Rows scored per model call. With a shared model lock this bounds how long a concurrent /predict can wait.
SCORE_CHUNK = int(os.environ.get("SENTINEL_EXPLAIN_CHUNK", "256"))
METHOD_NOTE = ("Baseline Shapley values of the full hybrid score against a benign-median reference; "
               "exact when <= {n} features differ from the reference, KernelSHAP otherwise. "
               "Explains the model's decision, not ground truth about the traffic.").format(n=EXACT_MAX_PLAYERS)


def load_reference(features: List[str], path: Path = REFERENCE_PATH) -> Dict[str, Any]:
    ref = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = [f for f in features if f not in ref["reference"]]
    if missing:
        raise ValueError(f"explain_reference.json lacks features: {missing[:5]}")
    return ref


class HybridExplainer:
    def __init__(self, engine, reference: Optional[Dict[str, Any]] = None, seed: int = 2026,
                 model_lock=None) -> None:
        self.engine = engine
        self.model_lock = model_lock  # optional lock shared with the prediction path, taken per chunk
        self.features = list(engine.features)
        ref = reference or load_reference(self.features)
        self.reference_meta = {k: v for k, v in ref.items() if k not in ("reference", "by_protocol")}
        self.r = np.array([float(ref["reference"][f]) for f in self.features], dtype="float64")
        self.r_by_proto: Dict[int, np.ndarray] = {}
        for k, med in (ref.get("by_protocol") or {}).items():
            if all(f in med for f in self.features):
                self.r_by_proto[int(float(k))] = np.array([float(med[f]) for f in self.features], dtype="float64")
        self.proto_idx: Optional[int] = self.features.index("Protocol") if "Protocol" in self.features else None
        self._f_ref_by: Dict[int, float] = {}
        self.seed = seed
        self._f_ref: Optional[float] = None

    # ----------------------------------------------------------------- model evaluation (batched, read-only)
    def score_matrix(self, Z: np.ndarray) -> np.ndarray:
        if self.model_lock is None or len(Z) <= SCORE_CHUNK:
            return self._score_locked(Z)
        return np.concatenate([self._score_locked(Z[i:i + SCORE_CHUNK]) for i in range(0, len(Z), SCORE_CHUNK)])

    def _score_locked(self, Z: np.ndarray) -> np.ndarray:
        if self.model_lock is None:
            return self._score(Z)
        with self.model_lock:
            return self._score(Z)

    def _score(self, Z: np.ndarray) -> np.ndarray:
        df = pd.DataFrame(Z, columns=self.features)
        w = self.engine.weights
        p_rf = self.engine.rf.predict_proba(df)[:, 1]
        p_xgb = self.engine.xgb.predict_proba(df)[:, 1]
        p_dnn = self.engine.dnn.predict(self.engine.scaler.transform(df).astype("float32"), verbose=0,
                                        batch_size=4096)[:, 0]
        return w["random_forest"] * p_rf + w["xgboost"] * p_xgb + w["dnn"] * p_dnn

    def clean_row(self, values: Dict[str, Any]) -> np.ndarray:
        row = pd.DataFrame([[values.get(f, 0.0) for f in self.features]], columns=self.features)
        row = row.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
        return row.to_numpy(dtype="float64")[0]

    def f_ref(self) -> float:
        """Score of the GLOBAL reference (kept for backward compatibility)."""
        if self._f_ref is None:
            self._f_ref = float(self.score_matrix(self.r[None, :])[0])
        return self._f_ref

    def reference_for(self, x: np.ndarray):
        """(reference vector, label) for row x: same-protocol benign median if available, else the global one."""
        if self.proto_idx is not None and self.r_by_proto:
            v = x[self.proto_idx]
            if np.isfinite(v) and float(v) == int(v) and int(v) in self.r_by_proto:
                p = int(v)
                return self.r_by_proto[p], f"benign median, protocol {p}"
        return self.r, "benign median, all protocols"

    def _score_ref(self, r: np.ndarray) -> float:
        if r is self.r:
            return self.f_ref()
        key = id(r)
        if key not in self._f_ref_by:
            self._f_ref_by[key] = float(self.score_matrix(r[None, :])[0])
        return self._f_ref_by[key]

    # ----------------------------------------------------------------- Shapley estimation
    def _rows(self, x: np.ndarray, r: np.ndarray, players: np.ndarray, masks: np.ndarray) -> np.ndarray:
        Z = np.repeat(r[None, :], len(masks), axis=0)
        for j, p in enumerate(players):
            on = masks[:, j]
            Z[on, p] = x[p]
        return Z

    def _exact(self, x, r, players):
        M = len(players)
        codes = np.arange(2 ** M)
        masks = ((codes[:, None] >> np.arange(M)[None, :]) & 1).astype(bool)
        f = self.score_matrix(self._rows(x, r, players, masks))
        sizes = masks.sum(1)
        fact = [math.factorial(k) for k in range(M + 1)]
        phi = np.zeros(M)
        for i in range(M):
            without = ~masks[:, i]
            s = sizes[without]
            wts = np.array([fact[k] * fact[M - k - 1] / fact[M] for k in s])
            phi[i] = np.sum(wts * (f[codes[without] | (1 << i)] - f[without]))
        return phi, f[-1], f[0], int(len(masks))

    def _kernel(self, x, r, players, n_samples, rng):
        M = len(players)
        sizes = np.arange(1, M)
        p_size = (M - 1) / (sizes * (M - sizes))
        p_size = p_size / p_size.sum()
        half = max(1, n_samples // 2)
        masks = np.zeros((2 * half, M), dtype=bool)
        draw = rng.choice(sizes, size=half, p=p_size)
        for k, s in enumerate(draw):
            idx = rng.choice(M, size=s, replace=False)
            masks[2 * k, idx] = True
            masks[2 * k + 1] = ~masks[2 * k]               # paired (complement) sample
        full = np.ones((1, M), bool)
        empty = np.zeros((1, M), bool)
        f_all = self.score_matrix(self._rows(x, r, players, np.vstack([masks, full, empty])))
        f, fx, f0 = f_all[:-2], f_all[-2], f_all[-1]
        delta = fx - f0
        # min ||(f - f0) - Z phi||^2 s.t. sum(phi) = delta; eliminate the last player (uniform weights because
        # coalitions were sampled from the Shapley kernel distribution)
        Zm = masks.astype("float64")
        y = (f - f0) - Zm[:, -1] * delta
        A = Zm[:, :-1] - Zm[:, [-1]]
        sol, *_ = np.linalg.lstsq(A, y, rcond=None)
        phi = np.append(sol, delta - sol.sum())
        return phi, fx, f0, int(len(masks) + 2)

    def explain(self, values: Dict[str, Any], top_k: int = TOP_K, n_samples: int = KERNEL_SAMPLES,
                seed: Optional[int] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        x = self.clean_row(values)
        r, ref_label = self.reference_for(x)
        players = np.flatnonzero(~np.isclose(x, r, rtol=0.0, atol=0.0))
        M = len(players)
        if M == 0:
            f_r = self._score_ref(r)
            phi, fx, f0, evals, method = np.zeros(0), f_r, f_r, 1, "none (flow equals reference)"
        elif M <= EXACT_MAX_PLAYERS:
            phi, fx, f0, evals = self._exact(x, r, players)
            method = "exact_shapley"
        else:
            rng = np.random.default_rng(self.seed if seed is None else seed)
            phi, fx, f0, evals = self._kernel(x, r, players, n_samples, rng)
            method = "kernel_shap"
        order = np.argsort(-np.abs(phi))
        top = []
        for j in order[:top_k]:
            p = players[j]
            top.append({"feature": self.features[p], "value": float(x[p]), "reference": float(r[p]),
                        "contribution": round(float(phi[j]), 6),
                        "direction": "towards_attack" if phi[j] > 0 else "towards_benign"})
        return {
            "method": method,
            "top_features": top,
            "score": round(float(fx), 6),
            "reference_score": round(float(f0), 6),
            "sum_contributions": round(float(phi.sum()), 6),
            "additivity_error": float(abs(phi.sum() - (fx - f0))),
            "players": int(M),
            "model_evaluations": evals,
            "explain_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "reference": ref_label,
            "note": METHOD_NOTE,
            "_all": {self.features[players[j]]: float(phi[j]) for j in range(M)},
        }


def public(expl: Dict[str, Any]) -> Dict[str, Any]:
    """Drop the full contribution vector before it goes into an API response / ES document."""
    return {k: v for k, v in expl.items() if not k.startswith("_")}


def top_pairs(expl: Dict[str, Any], k: int = TOP_K) -> List[str]:
    return [t["feature"] for t in expl.get("top_features", [])[:k]]


__all__ = ["HybridExplainer", "load_reference", "public", "top_pairs", "METHOD_NOTE"]
