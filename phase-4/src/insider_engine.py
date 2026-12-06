"""Production Behavioral Risk Scoring, Severity & Explainable Alert Engine (Phase 4)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd


def map_severity(risk_score: float) -> str:
    """Map 0-100 risk score to Sentinel-AI severity tiers."""
    if risk_score >= 85.0:
        return "high"
    if risk_score >= 65.0:
        return "medium"
    if risk_score >= 40.0:
        return "low"
    return "none"


def severity_to_int(severity: str) -> int:
    return {"none": 0, "low": 1, "medium": 2, "high": 3}.get(severity, 0)


class InsiderThreatEngine:
    """Combines Isolation Forest anomaly scoring with data-driven baseline rules."""

    def __init__(
        self,
        iso_forest: Any,
        baseline_transformer: Any,
        feature_cols: List[str],
        ml_quantiles: Dict[str, float],
        rule_specs: List[Dict[str, Any]],
        scaler: Any = None,
        ml_weight: float = 0.55,
        baseline_weight: float = 0.45,
        alert_threshold: float = 50.0,
        val_iso_threshold: Optional[float] = None,
        schema_name: str = "sentinel_v3",
        model_version: str = "3.0.0",
    ) -> None:
        self.iso_forest = iso_forest
        self.scaler = scaler
        self.baseline_transformer = baseline_transformer
        self.feature_cols = list(feature_cols)
        self.ml_quantiles = dict(ml_quantiles)
        self.rule_specs = list(rule_specs)
        self.ml_weight = float(ml_weight)
        self.baseline_weight = float(baseline_weight)
        self.alert_threshold = float(alert_threshold)
        self.val_iso_threshold = val_iso_threshold
        self.schema_name = schema_name
        self.model_version = model_version

    def raw_anomaly_scores(self, df_feat: pd.DataFrame) -> np.ndarray:
        """Return -decision_function where higher values mean stronger anomaly."""
        X = df_feat[self.feature_cols].fillna(0.0).to_numpy(dtype=float)
        if self.scaler is not None:
            X = self.scaler.transform(X)
        return -self.iso_forest.decision_function(X)

    def normalize_ml_score(self, raw_scores: np.ndarray) -> np.ndarray:
        """Calibrate raw Isolation Forest scores to [0, 100] via normal training quantiles."""
        q = self.ml_quantiles
        xp = np.array([q["p05"], q["p50"], q["p90"], q["p99"], q["p995"], q["p999"]], dtype=float)
        # Ensure strictly non-decreasing breakpoints
        xp = np.maximum.accumulate(xp)
        for i in range(1, len(xp)):
            if xp[i] <= xp[i - 1]:
                xp[i] = xp[i - 1] + 1e-4
        fp = np.array([0.0, 15.0, 45.0, 75.0, 90.0, 100.0], dtype=float)
        return np.clip(np.interp(raw_scores, xp, fp), 0.0, 100.0)

    def evaluate_rules(self, df_feat: pd.DataFrame) -> tuple[np.ndarray, List[List[str]]]:
        """Apply data-driven baseline/percentile rules and produce explainable reasons."""
        n = len(df_feat)
        rule_scores = np.zeros(n, dtype=float)
        reasons: List[List[str]] = [[] for _ in range(n)]

        for spec in self.rule_specs:
            col = spec["column"]
            if col not in df_feat.columns:
                continue
            vals = pd.to_numeric(df_feat[col], errors="coerce").fillna(0.0).to_numpy(dtype=float)
            thresh = float(spec["threshold"])
            op = spec.get("op", ">=")
            weight = float(spec["weight"])

            if op == ">=":
                hit = vals >= thresh
            elif op == ">":
                hit = vals > thresh
            elif op == "==":
                hit = vals == thresh
            else:
                raise ValueError(f"Unsupported rule operator: {op}")

            rule_scores += np.where(hit, weight, 0.0)
            label = spec.get("reason", col)
            for idx in np.where(hit)[0]:
                reasons[idx].append(f"{label} ({vals[idx]:.2f} vs {thresh:.2f})")

        return np.clip(rule_scores, 0.0, 100.0), reasons

    def score_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Score a DataFrame of sessions/daily records with full risk breakdown."""
        df_feat = self.baseline_transformer.transform(df)
        raw_anom = self.raw_anomaly_scores(df_feat)
        ml_score = self.normalize_ml_score(raw_anom)
        baseline_score, reasons = self.evaluate_rules(df_feat)

        risk_score = np.clip(
            self.ml_weight * ml_score + self.baseline_weight * baseline_score,
            0.0,
            100.0,
        )

        # Append ML trigger note when Isolation Forest strongly flags a record
        for i, ms in enumerate(ml_score):
            if ms >= 65.0:
                reasons[i].insert(0, f"isolation_forest_anomaly (score={ms:.1f}/100)")

        severities = [map_severity(float(s)) for s in risk_score]
        alerts = risk_score >= self.alert_threshold

        return pd.DataFrame(
            {
                "raw_anomaly_score": np.round(raw_anom, 5),
                "ml_score": np.round(ml_score, 2),
                "baseline_score": np.round(baseline_score, 2),
                "risk_score": np.round(risk_score, 2),
                "severity": severities,
                "alert": alerts.astype(bool),
                "reasons": reasons,
            },
            index=df.index,
        )

    def score_session(self, session: Dict[str, Any]) -> Dict[str, Any]:
        """Score a single session dictionary."""
        res = self.score_dataframe(pd.DataFrame([session])).iloc[0]
        return {
            "raw_anomaly_score": float(res["raw_anomaly_score"]),
            "ml_score": float(res["ml_score"]),
            "baseline_score": float(res["baseline_score"]),
            "risk_score": float(res["risk_score"]),
            "severity": str(res["severity"]),
            "alert": bool(res["alert"]),
            "reasons": list(res["reasons"]),
        }

    def to_es_alert(self, session: Dict[str, Any], score: Dict[str, Any]) -> Dict[str, Any]:
        """Format a scored session into an ECS-compatible Elasticsearch document."""
        ts = session.get("timestamp")
        if not ts:
            ts = datetime.now(timezone.utc).isoformat()
        user_id = str(session.get("user_id", "unknown"))
        role = str(session.get("role", "unknown"))
        src_ip = session.get("source_ip") or session.get("fake_ip")

        doc: Dict[str, Any] = {
            "@timestamp": ts,
            "user": {"name": user_id, "roles": [role]},
            "event": {
                "category": "intrusion_detection",
                "dataset": "sentinel.insider_threat",
                "kind": "alert" if score["alert"] else "event",
                "outcome": "alert" if score["alert"] else "benign",
                "severity": severity_to_int(score["severity"]),
            },
            "sentinel": {
                "module": "phase-4-insider-threat",
                "schema": self.schema_name,
                "model_version": self.model_version,
                "risk_score": score["risk_score"],
                "ml_score": score["ml_score"],
                "baseline_score": score["baseline_score"],
                "severity": score["severity"],
                "alert": score["alert"],
                "alert_threshold": self.alert_threshold,
                "reasons": score["reasons"],
                "features": {
                    k: (float(v) if isinstance(v, (int, float, np.number)) else v)
                    for k, v in session.items()
                    if k not in {"user_id", "role", "timestamp", "source_ip", "fake_ip"}
                },
            },
        }
        if src_ip:
            doc["source"] = {"ip": str(src_ip)}
        return doc

    def save(self, bundle_path: Path, baselines_json_path: Optional[Path] = None) -> None:
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, bundle_path)
        if baselines_json_path is not None:
            self.baseline_transformer.save_json(baselines_json_path)

    @classmethod
    def load(cls, bundle_path: Path) -> "InsiderThreatEngine":
        obj = joblib.load(bundle_path)
        if not isinstance(obj, cls):
            raise TypeError(f"Expected InsiderThreatEngine in {bundle_path}, got {type(obj)}")
        return obj
