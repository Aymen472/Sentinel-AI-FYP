"""Phase 3 Real-Time Hybrid Network Inference API (Port 8000)."""

from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

INFERENCE_DIR = Path(__file__).resolve().parent
if str(INFERENCE_DIR) not in sys.path:
    sys.path.insert(0, str(INFERENCE_DIR))

from fast_scoring import model_scores  # noqa: E402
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

try:  # live decider "v11m_combo" (owner decision 2026-12-26): v11m + beacon v2 + host escalation
    from combo_decider import ComboDecider  # noqa: E402
    _COMBO_IMPORT_ERROR: Optional[str] = None
except Exception as _combo_exc:  # pragma: no cover
    ComboDecider = None
    _COMBO_IMPORT_ERROR = str(_combo_exc)

try:  # v11 SHADOW score (second opinion next to frozen v4; never changes the v4 verdict)
    from v11_shadow import V11Shadow, default_bundle_dir  # noqa: E402
except Exception as _exc:  # pragma: no cover
    V11Shadow = None
    default_bundle_dir = None
    _V11_IMPORT_ERROR = str(_exc)
else:
    _V11_IMPORT_ERROR = None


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


# (high, medium) lower limits per deciding model. The v4 pair is the original one. v11j scores sit much lower: with 0.90
# only 2 of the 3,630 flows of the 21 Dec 2026 lab attacks were "high" (none of the SYN flood), so e-mail, dashboard
# push and playbooks, which start at "high", stayed silent. 0.60 was chosen on that lab capture, so it is not an
# independent test. Measured on saved scores in parity/severity_v11j_eval.json (attack and normal flows).
SEVERITY_BANDS = {"v4": (0.90, 0.75), "v11j": (0.60, 0.45)}


def compute_severity(prediction: str, attack_score: float, decided_by: str = "v4") -> str:
    """Prototype display severity, not a calibrated probability. v4_fallback and v4_replay use the v4 bands."""
    if prediction != "ATTACK":
        return "none"
    high, medium = SEVERITY_BANDS["v11j" if decided_by in ("v11j", "v11j_fallback", "v11m_combo") else "v4"]
    if attack_score >= high:
        return "high"
    if attack_score >= medium:
        return "medium"
    return "low"


MODEL_NAME = "CICIDS2017 RF+XGBoost+DNN weighted soft-voting hybrid"  # same text as hybrid_engine.py
V11_MODEL_NAME = "v11 hybrid pair with flow context (bundle {bundle}, {op})"
NETWORK_DECIDERS = ("v11m_combo", "v11j", "v4")
COMBO_MODEL_NAME = "v11m combo: v11m flow model OR beacon v2 OR host escalation (owner-calibrated thresholds)"
MAX_BATCH = max(1, int(os.environ.get("SENTINEL_MAX_BATCH", "256")))  # flows scored in one model call
MAX_REQUEST_FLOWS = 5000  # upper limit for one /predict/batch request


class _Pending:
    """One flow waiting for the scoring thread."""

    __slots__ = ("features", "meta", "t0", "event", "result", "error")

    def __init__(self, features: Dict[str, float], meta: Optional[Dict[str, Any]] = None) -> None:
        self.features = features
        self.meta = meta
        self.t0 = time.perf_counter()
        self.event = threading.Event()
        self.result: Optional[Dict[str, Any]] = None
        self.error: Optional[BaseException] = None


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

        # v11 model (SENTINEL_V11_SHADOW=0 switches it off). Scored in the same batch as v4 and reported as "v11_shadow".
        # Since 2026-12-23 it decides live network alerts (SENTINEL_NETWORK_DECIDER=v11j, see _build_response).
        self.v11 = None
        self.v11_error: Optional[str] = _V11_IMPORT_ERROR
        if os.environ.get("SENTINEL_V11_SHADOW", "1") != "0" and V11Shadow is not None:
            try:
                self.v11 = V11Shadow(default_bundle_dir(phase2_dir))
                self.v11_error = None
            except Exception as exc:  # bundle missing etc.: v4 path keeps working
                self.v11_error = str(exc)

        # Since 2026-12-26 (owner decision) the default decider is "v11m_combo"; v11j and v4 are second opinions.
        # Rollback: SENTINEL_NETWORK_DECIDER=v11j (or v4) and restart.
        self.decider = os.environ.get("SENTINEL_NETWORK_DECIDER", "v11m_combo").strip().lower()
        if self.decider not in NETWORK_DECIDERS:
            raise ValueError(f"SENTINEL_NETWORK_DECIDER must be one of {NETWORK_DECIDERS}, not {self.decider!r}")
        self.combo = None
        self.combo_error: Optional[str] = _COMBO_IMPORT_ERROR
        if self.decider == "v11m_combo" and ComboDecider is not None:
            try:
                self.combo = ComboDecider(phase2_dir, r7_shadow_on=True)  # R7 shadow: logs only
                self.combo_error = None
            except Exception as exc:  # bundle or calibration missing: v11j / v4 keep working
                self.combo_error = str(exc)
        if self.decider == "v11m_combo" and self.combo is None:
            self.decider_note = f"combo not loaded ({self.combo_error}); flows fall back to v11j, then v4"
        elif self.decider in ("v11j", "v11m_combo") and self.v11 is None:
            self.decider_note = f"v11 bundle not loaded ({self.v11_error}); every flow falls back to v4"
        else:
            self.decider_note = None

        # Micro-batching: request threads queue their flow, one thread scores everything that is waiting in a
        # single model call. A lone flow is scored at once; there is no artificial waiting time.
        self.batches = 0
        self.batched_flows = 0
        self._queue: "queue.Queue[_Pending]" = queue.Queue()
        threading.Thread(target=self._score_loop, name="score-batcher", daemon=True).start()

    def _score_loop(self) -> None:
        while True:
            items = [self._queue.get()]
            while len(items) < MAX_BATCH:
                try:
                    items.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                for item, result in zip(items, self._score_rows([i.features for i in items], [i.meta for i in items])):
                    item.result = result
            except Exception as exc:
                for item in items:
                    item.error = exc
            for item in items:
                item.event.set()

    def _score_rows(self, rows: List[Dict[str, float]],
                    metas: Optional[List[Optional[Dict[str, Any]]]] = None) -> List[Dict[str, Any]]:
        """Frozen hybrid + family model on many flows; same weights and threshold as hybrid_engine.predict_one.
        Rows come from map_flow_to_cicids, so every value is already a finite float."""
        h = self.hybrid
        x = np.array([[r[c] for c in h.features] for r in rows], dtype="float64")
        with self.lock:
            p = model_scores(h, x)
            fam = None
            if self.multiclass_loaded:
                mc = np.array([[r.get(c, 0.0) for c in self.mc_features] for r in rows], dtype="float64")
                fam = self.mc_model.predict_proba(mc)
            self.batches += 1
            self.batched_flows += len(rows)
            v11 = None
            if self.v11 is not None:
                try:
                    v11 = self.v11.score_flows(rows, metas or [None] * len(rows))
                except Exception as exc:  # shadow must never break the v4 path
                    v11 = [{"status": "error", "error": str(exc)[:300]}] * len(rows)
            combo = None
            if self.combo is not None:
                try:
                    combo = self.combo.score_flows(rows, metas or [None] * len(rows))
                except Exception as exc:  # combo must never break the v11j / v4 path
                    combo = [{"status": "error", "error": str(exc)[:300]}] * len(rows)
        out = []
        for i in range(len(rows)):
            scores = {k: float(v[i]) for k, v in p.items()}
            res = {"score": float(sum(h.weights[k] * scores[k] for k in h.weights)), "model_scores": scores,
                   "family": "UNKNOWN", "family_score": 0.0, "batch_size": len(rows)}
            if fam is not None:
                best = int(np.argmax(fam[i]))
                res["family"] = str(self.mc_encoder.inverse_transform([best])[0])
                res["family_score"] = float(fam[i][best])
            if v11 is not None:
                res["v11"] = v11[i]
            if combo is not None:
                res["combo"] = combo[i]
            out.append(res)
        return out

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
        return self.predict_flows([raw_payload])[0]

    def predict_flows(self, raw_payloads: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        mapped = [self._map(p) for p in raw_payloads]
        pending = [_Pending(features, p.get("flow_meta") if isinstance(p.get("flow_meta"), dict) else None)
                   for (features, _), p in zip(mapped, raw_payloads)]
        for item in pending:
            self._queue.put(item)
        out = []
        for item, (features, meta) in zip(pending, mapped):
            item.event.wait()
            if item.error is not None:
                raise RuntimeError(f"scoring failed: {item.error}")
            out.append(self._build_response(features, meta, item.result,
                                            round((time.perf_counter() - item.t0) * 1000.0, 3), item.meta))
        return out

    def _build_response(self, mapped_features: Dict[str, float], map_meta: Dict[str, Any], res: Dict[str, Any],
                        inference_ms: float, flow_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """inference_ms = waiting in the queue + scoring of the whole batch."""
        family_hypothesis, family_score = res["family"], res["family_score"]
        v4_score, v4_threshold = res["score"], self.hybrid.threshold
        v4_prediction = "ATTACK" if v4_score >= v4_threshold else "BENIGN"
        # Who decides the alert (SENTINEL_NETWORK_DECIDER, user decision 2026-12-23): "v11j" = the v11 shadow bundle
        # decides and frozen v4 is kept as a second opinion; a flow v11 cannot score (no IPs, error) falls back to v4.
        # "v4" = the earlier behaviour (v4 decides, v11 is the shadow).
        # Replay/test rows (flow_meta test_run=True: single CICIDS CSV rows sampled out of their flow stream) are
        # decided by v4: they test the frozen v4 contract path, and v11's stream context means nothing for them.
        # "v11m_combo" (default since 2026-12-26): the combo decides (see combo_decider.py); attack_score / threshold
        # are the v11m score and its owner-calibrated threshold, and a flow can also be an alert through beacon v2 or
        # host escalation (combo.reasons). v11j and v4 are second opinions. No combo score -> v11j -> v4.
        v11 = res.get("v11") if self.v11 is not None else None
        combo = res.get("combo") if self.combo is not None else None
        replay = bool((flow_meta or {}).get("test_run"))
        combo_alert = None
        v11_ok = isinstance(v11, dict) and v11.get("status") == "scored"
        if self.decider in ("v11j", "v11m_combo") and replay:
            decided_by, attack_score, threshold, model_name = "v4_replay", v4_score, v4_threshold, MODEL_NAME
        elif self.decider == "v11m_combo" and isinstance(combo, dict) and combo.get("status") == "scored":
            decided_by = "v11m_combo"
            attack_score, threshold = float(combo["v11m_score"]), float(combo["v11m_threshold"])
            combo_alert = bool(combo["alert"])
            model_name = COMBO_MODEL_NAME
        elif self.decider in ("v11j", "v11m_combo") and v11_ok:
            decided_by = "v11j" if self.decider == "v11j" else "v11j_fallback"
            attack_score, threshold = float(v11["score"]), float(v11["threshold"])
            model_name = V11_MODEL_NAME.format(bundle=self.v11.dir.parent.name + "/" + self.v11.dir.name, op=self.v11.op)
        else:
            decided_by = "v4_fallback" if self.decider in ("v11j", "v11m_combo") else "v4"
            attack_score, threshold, model_name = v4_score, v4_threshold, MODEL_NAME
        if combo_alert is not None:
            prediction = "ATTACK" if combo_alert else "BENIGN"
        else:
            prediction = "ATTACK" if attack_score >= threshold else "BENIGN"
        is_alert = prediction == "ATTACK"
        confidence = round(attack_score if is_alert else max(0.0, 1.0 - attack_score), 6)
        risk_score = round(min(max(attack_score * 100.0, 0.0), 100.0), 2)
        severity = compute_severity(prediction, attack_score, decided_by)  # combo: v11j bands on the v11m score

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
            "model_name": model_name,
            "decided_by": decided_by,
            "escalated": bool(isinstance(combo, dict) and combo.get("escalated") and decided_by == "v11m_combo"),
            "v4_second_opinion": {"prediction": v4_prediction, "attack_score": round(v4_score, 6),
                                  "threshold": v4_threshold, "alert": v4_prediction == "ATTACK",
                                  "role": "decision" if decided_by.startswith("v4") else "second opinion"},
            "combo": combo if self.combo is not None else {"status": "off", "error": self.combo_error},
            "confidence": confidence,
            "risk_score": risk_score,
            "severity": severity,
            "alert": is_alert,
            "threat_type": threat_type,
            "model_scores": res["model_scores"],
            "model_weights": self.hybrid.weights,
            "family_hypothesis": family_hypothesis,
            "family_hypothesis_score": round(family_score, 6),
            "mitre_attack": (tags_for_network(threat_type) if (is_alert and tags_for_network) else []),
            "inference_ms": inference_ms,
            "batch_size": res["batch_size"],
            "explanation": explanation,
            "explanation_model": "v4 hybrid (SHAP)",
            "explanation_pending": explanation_pending,
            "v11_shadow": res.get("v11") if self.v11 is not None else {"status": "off", "error": self.v11_error},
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
                        "network_decider": {"decider": predictor.decider, "note": predictor.decider_note,
                                            "fallback": "v11m_combo -> v11j -> v4 for flows a model cannot score (no IPs, error); v4 for replay/test rows (test_run)",
                                            "rollback": "SENTINEL_NETWORK_DECIDER=v11j (or v4) and restart"},
                        "combo": (predictor.combo.info() if predictor.combo is not None
                                  else {"loaded": False, "error": predictor.combo_error}),
                        "severity_bands": {k: {"high": h, "medium": m} for k, (h, m) in SEVERITY_BANDS.items()},
                        "v11_shadow": (predictor.v11.info() if predictor.v11 is not None
                                       else {"loaded": False, "error": predictor.v11_error}),
                        "max_batch": MAX_BATCH,
                        "batches_scored": predictor.batches,
                        "flows_scored": predictor.batched_flows,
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
                    if len(flows) > MAX_REQUEST_FLOWS or not all(isinstance(f, dict) for f in flows):
                        self._send_json(400, {"error": f"'flows' must hold at most {MAX_REQUEST_FLOWS} JSON objects"})
                        return
                    preds = predictor.predict_flows(flows)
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
    ThreadingHTTPServer.request_queue_size = 128  # default 5 refuses bursts of clients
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
