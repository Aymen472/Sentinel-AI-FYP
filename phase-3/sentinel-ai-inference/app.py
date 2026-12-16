"""Phase 3 Real-Time Hybrid Network Inference API (Port 8000)."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

INFERENCE_DIR = Path(__file__).resolve().parent
if str(INFERENCE_DIR) not in sys.path:
    sys.path.insert(0, str(INFERENCE_DIR))

from flow_feature_map import map_flow_to_cicids  # noqa: E402

try:  # ATT&CK tagging is metadata only
    from mitre_attack import tags_for_network  # noqa: E402
except Exception:  # pragma: no cover
    tags_for_network = None

try:  # per-alert SHAP explanations (read-only use of the frozen models)
    from explain_hybrid import HybridExplainer, public as explanation_public  # noqa: E402
except Exception as _exc:  # pragma: no cover
    HybridExplainer = None
    explanation_public = None
    _EXPLAIN_IMPORT_ERROR = str(_exc)
else:
    _EXPLAIN_IMPORT_ERROR = None


def discover_phase2_dir(explicit: Optional[Path] = None) -> Path:
    """Locate phase-2/sentinel-ai-ml directory containing hybrid_engine.py and models."""
    candidates: List[Path] = []
    env_p2 = os.environ.get("PHASE2_ML_DIR", "").strip()
    if explicit is not None:
        candidates.append(explicit)
    if env_p2:
        candidates.append(Path(env_p2))
    candidates.extend(
        [
            INFERENCE_DIR.parents[1] / "phase-2" / "sentinel-ai-ml",
            Path(r"D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml"),
            Path(r"D:\phase-2\sentinel-ai-ml"),
            Path.home() / "Downloads" / "Sentinel_AI project" / "phase-2" / "sentinel-ai-ml",
        ]
    )
    for cand in candidates:
        if (cand / "hybrid_engine.py").exists() and (cand / "runs" / "cicids_hybrid_v4" / "models").exists():
            return cand
    raise FileNotFoundError(
        "Could not locate phase-2/sentinel-ai-ml with runs/cicids_hybrid_v4/models. "
        "Set PHASE2_ML_DIR env var."
    )


def compute_severity(prediction: str, attack_score: float) -> str:
    """Prototype display severity bands matching Sentinel-AI roadmap status spec."""
    if prediction != "ATTACK":
        return "none"
    if attack_score >= 0.90:
        return "high"
    if attack_score >= 0.75:
        return "medium"
    return "low"


class Phase3Predictor:
    """Thread-safe wrapper combining Phase 2 binary hybrid + multiclass family hypothesis."""

    def __init__(self, phase2_dir: Path) -> None:
        self.phase2_dir = phase2_dir
        if str(phase2_dir) not in sys.path:
            sys.path.insert(0, str(phase2_dir))

        from hybrid_engine import CICIDSHybridEngine  # noqa: E402

        self.lock = threading.Lock()
        self.hybrid = CICIDSHybridEngine(run_dir=phase2_dir / "runs" / "cicids_hybrid_v4")

        models_dir = phase2_dir / "models"
        self.multiclass_loaded = False
        self.mc_model = None
        self.mc_encoder = None
        self.mc_features = list(self.hybrid.features)

        mc_path = models_dir / "xgboost_cicids_dev.pkl"
        enc_path = models_dir / "label_encoder_cicids.pkl"
        fc_path = models_dir / "feature_columns_cicids.pkl"
        if mc_path.exists() and enc_path.exists() and fc_path.exists():
            self.mc_model = joblib.load(mc_path)
            self.mc_encoder = joblib.load(enc_path)
            self.mc_features = list(joblib.load(fc_path))
            self.multiclass_loaded = True

        # Explanations are computed for ALERTS only; SENTINEL_EXPLAIN=0 switches them off.
        # SENTINEL_EXPLAIN_MODE: "async" (default) = /predict returns at once with explanation_pending and the
        # caller fetches POST /explain afterwards (the receiver does this in a background worker, so alert
        # latency is not increased); "inline" = /predict computes the explanation before answering.
        mode = os.environ.get("SENTINEL_EXPLAIN_MODE", "async").strip().lower()
        self.explain_mode = mode if mode in ("async", "inline") else "async"
        self.explainer = None
        self.explain_error: Optional[str] = _EXPLAIN_IMPORT_ERROR
        if os.environ.get("SENTINEL_EXPLAIN", "1") != "0" and HybridExplainer is not None:
            try:
                # The explainer takes the model lock per scoring chunk, never for the whole explanation, so a
                # /predict waits at most one chunk while an explanation is running.
                self.explainer = HybridExplainer(self.hybrid, model_lock=self.lock)
            except Exception as exc:  # missing reference file etc.: API still serves predictions
                self.explain_error = str(exc)

    def _map(self, raw_payload: Dict[str, Any]):
        raw_features = raw_payload.get("features") if isinstance(raw_payload.get("features"), dict) else raw_payload
        norm_units = bool(raw_payload.get("normalize_live_units", False))
        return map_flow_to_cicids(raw_features, self.hybrid.features, normalize_live_units=norm_units)

    def explain_flow(self, raw_payload: Dict[str, Any]) -> Dict[str, Any]:
        """Explanation only (same payload and feature mapping as /predict). Raises if no explainer is loaded."""
        if self.explainer is None:
            raise RuntimeError(self.explain_error or "explainer not loaded")
        mapped_features, _ = self._map(raw_payload)
        return explanation_public(self.explainer.explain(mapped_features))

    def predict_flow(self, raw_payload: Dict[str, Any]) -> Dict[str, Any]:
        mapped_features, map_meta = self._map(raw_payload)

        t0 = time.perf_counter()
        with self.lock:
            res = self.hybrid.predict_one(mapped_features)

            family_hypothesis = "UNKNOWN"
            family_score = 0.0
            if self.multiclass_loaded and self.mc_model is not None and self.mc_encoder is not None:
                mc_row = pd.DataFrame(
                    [[mapped_features.get(col, 0.0) for col in self.mc_features]],
                    columns=self.mc_features,
                )
                mc_row = mc_row.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
                probs = self.mc_model.predict_proba(mc_row)[0]
                best_idx = int(np.argmax(probs))
                family_hypothesis = str(self.mc_encoder.inverse_transform([best_idx])[0])
                family_score = float(probs[best_idx])

        inference_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        prediction = str(res["prediction"])
        attack_score = float(res["attack_score"])
        threshold = float(res["threshold"])
        is_alert = prediction == "ATTACK"
        confidence = round(attack_score if is_alert else max(0.0, 1.0 - attack_score), 6)
        risk_score = round(min(max(attack_score * 100.0, 0.0), 100.0), 2)
        severity = compute_severity(prediction, attack_score)

        explanation = None
        explanation_pending = False
        if is_alert and self.explainer is not None:
            if self.explain_mode == "inline":
                try:  # timed separately from inference_ms (explain_ms inside the explanation)
                    explanation = explanation_public(self.explainer.explain(mapped_features))
                except Exception as exc:
                    explanation = {"error": str(exc)}
            else:
                explanation_pending = True

        if is_alert:
            threat_type = family_hypothesis if family_hypothesis not in {"BENIGN", "UNKNOWN"} else "unclassified_attack"
        else:
            threat_type = "benign"

        return {
            "prediction": prediction,
            "attack_score": round(attack_score, 6),
            "threshold": threshold,
            "model_name": res["model"],
            "confidence": confidence,
            "risk_score": risk_score,
            "severity": severity,
            "alert": is_alert,
            "threat_type": threat_type,
            "model_scores": res["model_scores"],
            "model_weights": res["weights"],
            "family_hypothesis": family_hypothesis,
            "family_hypothesis_score": round(family_score, 6),
            "mitre_attack": (tags_for_network(threat_type) if (is_alert and tags_for_network) else []),
            "inference_ms": inference_ms,
            "explanation": explanation,
            "explanation_pending": explanation_pending,
            "unit_normalized_sec_to_us": bool(map_meta.get("unit_normalized_sec_to_us", False)),
            "feature_mapping": map_meta,
            "score_note": "Prototype score-derived values; not calibrated probabilities or validated severity.",
            "family_note": (
                "Separate development multiclass model; hypothesis only, uncalibrated and not "
                "validated for unseen families or live traffic."
            ),
        }


def make_handler(predictor: Phase3Predictor):
    class InferenceHandler(BaseHTTPRequestHandler):
        server_version = "SentinelInferenceAPI/1.0"

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stdout.write(f"[inference-api] {self.address_string()} - {format % args}\n")
            sys.stdout.flush()

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ready",
                        "service": "sentinel-ai-inference",
                        "feature_count": len(predictor.hybrid.features),
                        "threshold": predictor.hybrid.threshold,
                        "weights": predictor.hybrid.weights,
                        "multiclass_loaded": predictor.multiclass_loaded,
                        "explainer_loaded": predictor.explainer is not None,
                        "explain_error": predictor.explain_error,
                        "explain_mode": predictor.explain_mode,
                        "phase2_dir": str(predictor.phase2_dir),
                    },
                )
                return
            self._send_json(404, {"error": "Not found", "endpoints": ["GET /health", "POST /predict", "POST /predict/batch", "POST /explain"]})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                self._send_json(400, {"error": "Empty JSON body"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except json.JSONDecodeError as exc:
                self._send_json(400, {"error": f"Invalid JSON: {exc}"})
                return

            try:
                if path == "/predict":
                    if not isinstance(payload, dict):
                        self._send_json(400, {"error": "Expected JSON object"})
                        return
                    self._send_json(200, predictor.predict_flow(payload))
                    return
                if path == "/explain":
                    if not isinstance(payload, dict):
                        self._send_json(400, {"error": "Expected JSON object"})
                        return
                    if predictor.explainer is None:
                        self._send_json(503, {"error": "explainer not loaded", "detail": predictor.explain_error})
                        return
                    self._send_json(200, {"explanation": predictor.explain_flow(payload)})
                    return
                if path == "/predict/batch":
                    flows = payload.get("flows") if isinstance(payload, dict) else None
                    if not isinstance(flows, list):
                        self._send_json(400, {"error": "Expected {'flows': [...]}"})
                        return
                    preds = [predictor.predict_flow(f) for f in flows]
                    self._send_json(200, {"count": len(preds), "predictions": preds})
                    return
                self._send_json(404, {"error": "Not found"})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

    return InferenceHandler


def main() -> None:
    phase2_dir = discover_phase2_dir()
    print(f"Loading Phase 2 Hybrid + Multiclass models from: {phase2_dir}")
    predictor = Phase3Predictor(phase2_dir)
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer((host, port), make_handler(predictor))
    print(f"Sentinel-AI Phase 3 Inference API listening on http://{host}:{port} (features={len(predictor.hybrid.features)})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Shutting down inference API...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
