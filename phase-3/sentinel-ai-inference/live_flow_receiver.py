"""Phase 3 Live Flow Receiver & Elasticsearch Indexer (Port 8001)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

INFERENCE_DIR = Path(__file__).resolve().parent
if str(INFERENCE_DIR) not in sys.path:
    sys.path.insert(0, str(INFERENCE_DIR))

from flow_feature_map import map_flow_to_cicids  # noqa: E402

try:  # ATT&CK tagging is metadata only; never block alerting if the module is missing
    from mitre_attack import ecs_threat_block, tags_for_network  # noqa: E402
except Exception:  # pragma: no cover
    ecs_threat_block = None
    tags_for_network = None


def find_phase1_dir(explicit: Optional[Path] = None) -> Optional[Path]:
    candidates: List[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    candidates.extend(
        [
            INFERENCE_DIR.parents[1] / "phase-1" / "Sentinel AI",
            Path.home() / "Downloads" / "Sentinel_AI project" / "phase-1" / "Sentinel AI",
        ]
    )
    for cand in candidates:
        if (cand / "docker-compose.yml").exists():
            return cand
    return None


def parse_env_file(env_path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def resolve_es_auth_and_ca(phase1_dir: Optional[Path]) -> Tuple[Optional[Tuple[str, str]], Optional[Path]]:
    # Least privilege: prefer the dedicated sentinel_ml_writer account; fall back to elastic
    # only when the service-account variables are not configured yet.
    env_vals = parse_env_file(phase1_dir / ".env") if phase1_dir is not None else {}
    user = (os.environ.get("SENTINEL_ML_ES_USER") or env_vals.get("SENTINEL_ML_ES_USER") or "").strip()
    password = (os.environ.get("SENTINEL_ML_ES_PASSWORD") or env_vals.get("SENTINEL_ML_ES_PASSWORD") or "").strip()
    if not (user and password):
        user = "elastic"
        password = (os.environ.get("ELASTIC_PASSWORD") or env_vals.get("ELASTIC_PASSWORD") or "").strip()
    ca_env = os.environ.get("ES_CA_PATH", "").strip()
    ca_path = Path(ca_env) if ca_env and Path(ca_env).exists() else None

    if phase1_dir is not None:
        if ca_path is None:
            cand = phase1_dir / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
            if cand.exists():
                ca_path = cand

    auth = (user, password) if password else None
    return auth, ca_path


def _opt_int(val: Any, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def build_es_flow_doc(
    payload: Dict[str, Any],
    mapped_features: Dict[str, float],
    pred: Dict[str, Any],
) -> Dict[str, Any]:
    """Build an ECS document matching the existing sentinel-ml-alerts index schema."""
    now_iso = datetime.now(timezone.utc).isoformat()
    ts = str(payload.get("timestamp") or now_iso)
    is_alert = bool(pred["alert"])

    sentinel_block: Dict[str, Any] = {
        "prediction": pred["prediction"],
        "attack_score": pred["attack_score"],
        "threshold": pred["threshold"],
        "model_name": pred["model_name"],
        "capture_file": str(payload.get("capture_file", "live_flow_receiver")),
        "flow_id": str(payload.get("flow_id") or uuid.uuid4().hex),
        "confidence": pred["confidence"],
        "risk_score": pred["risk_score"],
        "severity": pred["severity"],
        "alert": is_alert,
        "threat_type": pred["threat_type"],
        "score_note": pred["score_note"],
        "model_scores": pred["model_scores"],
        "model_weights": pred["model_weights"],
        "family_hypothesis": pred["family_hypothesis"],
        "family_hypothesis_score": pred["family_hypothesis_score"],
        "family_note": pred["family_note"],
        "source_ip": str(payload.get("source_ip") or payload.get("src_ip") or "0.0.0.0"),
        "destination_ip": str(payload.get("destination_ip") or payload.get("dst_ip") or "0.0.0.0"),
        "dataset_timestamp": str(payload.get("dataset_timestamp") or now_iso),
        "source_port": _opt_int(mapped_features.get("Source Port", 0)),
        "destination_port": _opt_int(mapped_features.get("Destination Port", 0)),
        "protocol": _opt_int(mapped_features.get("Protocol", 0)),
        "inference_ms": pred.get("inference_ms", 0.0),
        "test_run": bool(payload.get("test_run", False)),
    }
    if payload.get("test_batch_id"):
        sentinel_block["test_batch_id"] = str(payload["test_batch_id"])
    if payload.get("ground_truth_label"):
        sentinel_block["ground_truth_label"] = str(payload["ground_truth_label"])

    doc: Dict[str, Any] = {
        "@timestamp": ts,
        "event": {
            "kind": "alert" if is_alert else "event",
            "category": "intrusion_detection",
            "dataset": str(payload.get("dataset", "cicids2017_phase3_receiver")),
        },
        "sentinel": sentinel_block,
    }
    if is_alert and tags_for_network is not None:
        tags = tags_for_network(pred.get("threat_type", ""))
        if tags:
            doc["threat"] = ecs_threat_block(tags)
    return doc


class ReceiverState:
    def __init__(
        self,
        api_url: str,
        es_url: str,
        es_index: str,
        auth: Optional[Tuple[str, str]],
        ca_path: Optional[Path],
        dry_run: bool,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.es_url = es_url.rstrip("/")
        self.es_index = es_index
        self.auth = auth
        self.ca_path = ca_path
        self.dry_run = dry_run
        self.lock = threading.Lock()
        self.processed_flows = 0
        self.alerts_indexed = 0
        self.benign_indexed = 0
        self.es_errors = 0

    def process_flow(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        raw_features = payload.get("features") if isinstance(payload.get("features"), dict) else payload
        mapped_features, map_meta = map_flow_to_cicids(raw_features)

        api_resp = requests.post(
            f"{self.api_url}/predict",
            json={"features": mapped_features},
            timeout=15,
        )
        api_resp.raise_for_status()
        pred = api_resp.json()

        es_doc = build_es_flow_doc(payload, mapped_features, pred)
        es_status: Dict[str, Any] = {"indexed": False, "index": self.es_index}

        if not self.dry_run:
            if not self.auth or not self.ca_path:
                raise RuntimeError("Missing ES credentials or elasticsearch-ca.pem for live indexing.")
            es_resp = requests.post(
                f"{self.es_url}/{self.es_index}/_doc",
                json=es_doc,
                auth=self.auth,
                verify=str(self.ca_path),
                timeout=20,
            )
            es_resp.raise_for_status()
            es_body = es_resp.json()
            es_status = {
                "indexed": True,
                "index": self.es_index,
                "id": es_body.get("_id"),
                "result": es_body.get("result"),
            }

        e2e_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        with self.lock:
            self.processed_flows += 1
            if pred["alert"]:
                self.alerts_indexed += 1
            else:
                self.benign_indexed += 1

        return {
            "status": "ok",
            "flow_id": es_doc["sentinel"]["flow_id"],
            "prediction": pred["prediction"],
            "attack_score": pred["attack_score"],
            "risk_score": pred["risk_score"],
            "severity": pred["severity"],
            "alert": pred["alert"],
            "threat_type": pred["threat_type"],
            "family_hypothesis": pred["family_hypothesis"],
            "inference_ms": pred.get("inference_ms"),
            "e2e_ms": e2e_ms,
            "feature_mapping": map_meta,
            "elasticsearch": es_status,
            "es_doc": es_doc if self.dry_run else None,
        }


def make_handler(state: ReceiverState):
    class ReceiverHandler(BaseHTTPRequestHandler):
        server_version = "SentinelFlowReceiver/1.0"

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stdout.write(f"[flow-receiver] {self.address_string()} - {format % args}\n")
            sys.stdout.flush()

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ready",
                        "service": "sentinel-flow-receiver",
                        "api_url": state.api_url,
                        "es_url": state.es_url,
                        "es_index": state.es_index,
                        "dry_run": state.dry_run,
                        "processed_flows": state.processed_flows,
                        "alerts_indexed": state.alerts_indexed,
                        "benign_indexed": state.benign_indexed,
                    },
                )
                return
            self._send_json(404, {"error": "Not found", "endpoints": ["GET /health", "POST /flow"]})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/flow":
                self._send_json(404, {"error": "Not found"})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                self._send_json(400, {"error": "Empty JSON body"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    self._send_json(400, {"error": "Expected JSON object"})
                    return
                res = state.process_flow(payload)
                self._send_json(200, res)
            except Exception as exc:
                with state.lock:
                    state.es_errors += 1
                self._send_json(500, {"error": str(exc)})

    return ReceiverHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 3 Live Flow Receiver.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--es-url", default="https://127.0.0.1:9200")
    parser.add_argument("--index", default="sentinel-ml-alerts")
    parser.add_argument("--phase1-dir", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    phase1_dir = find_phase1_dir(args.phase1_dir)
    auth, ca_path = resolve_es_auth_and_ca(phase1_dir)
    if not args.dry_run and (not auth or not ca_path):
        raise RuntimeError(
            "Live Elasticsearch mode requires Phase 1 .env + elasticsearch-ca.pem. "
            "Pass --phase1-dir or run with --dry-run."
        )

    state = ReceiverState(
        api_url=args.api_url,
        es_url=args.es_url,
        es_index=args.index,
        auth=auth,
        ca_path=ca_path,
        dry_run=args.dry_run,
    )
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    print(
        f"Sentinel-AI Phase 3 Flow Receiver listening on http://{args.host}:{args.port} "
        f"-> API={args.api_url} -> ES={args.es_url}/{args.index} (dry_run={args.dry_run})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Shutting down flow receiver...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
