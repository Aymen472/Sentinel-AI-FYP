"""Phase 3 Live Flow Receiver & Elasticsearch Indexer (Port 8001)."""

from __future__ import annotations

import argparse
import json
import os
import queue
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


def explanation_block(expl: Dict[str, Any]) -> Dict[str, Any]:
    """The part of an API explanation stored in ES (sentinel.explanation)."""
    return {
        "method": expl.get("method"),
        "top_features": expl.get("top_features"),
        "top_feature_names": [t.get("feature") for t in expl.get("top_features", [])],
        "reference": expl.get("reference"),
        "score": expl.get("score"),
        "reference_score": expl.get("reference_score"),
        "additivity_error": expl.get("additivity_error"),
        "players": expl.get("players"),
        "explain_ms": expl.get("explain_ms"),
        "note": expl.get("note"),
    }


def load_push_secret() -> str:
    """Shared secret for the dashboard push path: env SENTINEL_STREAM_INGEST_SECRET, else the
    git-ignored file .env.push next to this script. Never logged. Empty = push disabled."""
    val = os.environ.get("SENTINEL_STREAM_INGEST_SECRET", "").strip()
    if val:
        return val
    try:
        vals = parse_env_file(Path(__file__).resolve().parent / ".env.push")
    except Exception:
        return ""
    return str(vals.get("SENTINEL_STREAM_INGEST_SECRET", "")).strip()


def flow_meta(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Addresses and start time for the v11 stream context (top-level fields or Java CICFlowMeter column names)."""
    feats = payload.get("features") if isinstance(payload.get("features"), dict) else payload

    def pick(*names: str) -> Any:
        for src in (payload, feats):
            for n in names:
                v = src.get(n)
                if v not in (None, ""):
                    return v
        return None

    return {"src_ip": pick("source_ip", "src_ip", "Src IP", "Source IP"),
            "dst_ip": pick("destination_ip", "dst_ip", "Dst IP", "Destination IP"),
            "timestamp": pick("flow_start", "Timestamp", "timestamp") or time.time(),
            "protocol": pick("protocol", "Protocol"),  # for the R7 shadow host windows (r7_shadow.py)
            "test_run": bool(payload.get("test_run", False))}  # replay/test rows are decided by v4 (app.py)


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
    # v11m_combo (default since 2026-12-26) | v11j | v11j_fallback | v4 | v4_fallback | v4_replay
    sentinel_block["decided_by"] = str(pred.get("decided_by", "v4"))
    sentinel_block["escalated"] = bool(pred.get("escalated", False))
    combo = pred.get("combo")
    if isinstance(combo, dict) and combo.get("status"):
        sentinel_block["combo"] = combo  # v11m + beacon v2 + escalation details; the decision when decided_by == v11m_combo
    if isinstance(pred.get("v4_second_opinion"), dict):
        sentinel_block["v4_second_opinion"] = pred["v4_second_opinion"]
    v11 = pred.get("v11_shadow")
    if isinstance(v11, dict) and v11.get("status"):
        sentinel_block["v11_shadow"] = v11  # the v11 score; it is the decision when decided_by == "v11j"
    expl = pred.get("explanation")
    if is_alert and isinstance(expl, dict) and expl.get("top_features"):
        sentinel_block["explanation"] = explanation_block(expl)
        sentinel_block["explanation_model"] = str(pred.get("explanation_model", "v4 hybrid (SHAP)"))
        sentinel_block["explanation_status"] = "done"
    elif is_alert and pred.get("explanation_pending"):
        sentinel_block["explanation_status"] = "pending"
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


MAX_FLOWS = 1000  # per POST /flows request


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
        # Reuses the TLS connection to Elasticsearch instead of a new handshake per flow.
        self.http = requests.Session()
        self.http.mount("https://", requests.adapters.HTTPAdapter(pool_maxsize=32))
        self.lock = threading.Lock()
        self.processed_flows = 0
        self.alerts_indexed = 0
        self.benign_indexed = 0
        self.es_errors = 0
        # Asynchronous explanations: alerts are indexed first, then one background worker asks the API for the
        # explanation and updates the same ES document. Bounded queue; when full, explanations are dropped
        # (counted) and the alert stays explanation_status=pending. Alerting itself never waits for this.
        self.explanations_done = 0
        self.explanations_failed = 0
        self.explanations_dropped = 0
        self.explain_queue: "queue.Queue[Tuple[Dict[str, Any], str, str]]" = queue.Queue(
            maxsize=int(os.environ.get("SENTINEL_EXPLAIN_QUEUE", "1000")))
        self.explain_worker = threading.Thread(target=self._explain_loop, name="explain-worker", daemon=True)
        self.explain_worker.start()
        # Push path to the SOC dashboard: after a successful ES index of a High/Critical alert, hand the
        # document to the dashboard's /api/stream/ingest so the SSE event does not wait for ES refresh +
        # polling. Background thread, 1 s timeout; it never delays or blocks indexing; failures are counted.
        # The dashboard's ES poller remains the fallback and dedupes by index/_id.
        self.push_url = os.environ.get("SENTINEL_STREAM_INGEST_URL", "http://127.0.0.1:8080/api/stream/ingest")
        self.push_secret = load_push_secret()
        self.push_sent = 0
        self.push_failed = 0
        self.push_dropped = 0
        self.push_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=1000)
        if self.push_secret and not self.dry_run:
            threading.Thread(target=self._push_loop, name="dashboard-push", daemon=True).start()

    def _push_loop(self) -> None:
        session = requests.Session()
        while True:
            hit = self.push_queue.get()
            try:
                r = session.post(self.push_url, json=hit, timeout=1.0,
                                 headers={"X-Sentinel-Ingest-Secret": self.push_secret})
                with self.lock:
                    if r.status_code == 200:
                        self.push_sent += 1
                    else:
                        self.push_failed += 1
            except Exception:
                with self.lock:
                    self.push_failed += 1
            finally:
                self.push_queue.task_done()

    def push_alert(self, index: str, doc_id: str, es_doc: Dict[str, Any]) -> None:
        if not self.push_secret or self.dry_run:
            return
        sev = str((es_doc.get("sentinel") or {}).get("severity") or "").lower()
        if sev not in ("high", "critical"):
            return
        try:
            self.push_queue.put_nowait({"_index": index, "_id": doc_id, "_source": es_doc})
        except queue.Full:
            with self.lock:
                self.push_dropped += 1

    def _es_update_sentinel(self, index: str, doc_id: str, fields: Dict[str, Any]) -> None:
        resp = self.http.post(
            f"{self.es_url}/{index}/_update/{doc_id}",
            json={"doc": {"sentinel": fields}},
            auth=self.auth,
            verify=str(self.ca_path),
            timeout=20,
        )
        resp.raise_for_status()

    def _explain_loop(self) -> None:
        while True:
            features, index, doc_id = self.explain_queue.get()
            try:
                r = requests.post(f"{self.api_url}/explain", json={"features": features}, timeout=120)
                if r.status_code == 200 and isinstance(r.json().get("explanation"), dict) \
                        and r.json()["explanation"].get("top_features"):
                    self._es_update_sentinel(index, doc_id, {
                        "explanation": explanation_block(r.json()["explanation"]),
                        "explanation_status": "done"})
                    with self.lock:
                        self.explanations_done += 1
                else:
                    msg = (r.json().get("error") if r.headers.get("Content-Type", "").startswith("application/json")
                           else None) or f"HTTP {r.status_code}"
                    self._es_update_sentinel(index, doc_id, {"explanation_status": "error",
                                                             "explanation_error": str(msg)[:300]})
                    with self.lock:
                        self.explanations_failed += 1
            except Exception as exc:
                with self.lock:
                    self.explanations_failed += 1
                try:
                    self._es_update_sentinel(index, doc_id, {"explanation_status": "error",
                                                             "explanation_error": str(exc)[:300]})
                except Exception:
                    pass
            finally:
                self.explain_queue.task_done()

    def _map(self, payload: Dict[str, Any]) -> Tuple[Dict[str, float], Dict[str, Any]]:
        raw_features = payload.get("features") if isinstance(payload.get("features"), dict) else payload
        mapped_features, map_meta = map_flow_to_cicids(raw_features)
        # Opt-in exporter adapter (Java CICFlowMeter 98a5eba -> CICIDS2017 contract). Off unless
        # SENTINEL_CFM_ADAPTER lists rules (e.g. "subflow"); applied only to CICIDS-named (Java) input.
        rules = [r.strip() for r in os.environ.get("SENTINEL_CFM_ADAPTER", "").split(",") if r.strip()]
        if rules and map_meta.get("input_format") == "cicids_direct":
            from cicflowmeter_adapter import adapt_record
            mapped_features = {k: adapt_record(mapped_features, rules).get(k, v) for k, v in mapped_features.items()}
            map_meta = {**map_meta, "exporter_adapter_rules": rules}
        return mapped_features, map_meta

    def _es_post(self, path: str, **kwargs: Any) -> Dict[str, Any]:
        if not self.auth or not self.ca_path:
            raise RuntimeError("Missing ES credentials or elasticsearch-ca.pem for live indexing.")
        resp = self.http.post(f"{self.es_url}/{path}", auth=self.auth, verify=str(self.ca_path), timeout=20, **kwargs)
        resp.raise_for_status()
        return resp.json()

    def _after_index(self, es_body: Dict[str, Any], es_doc: Dict[str, Any], pred: Dict[str, Any],
                     mapped_features: Dict[str, float]) -> Dict[str, Any]:
        """Dashboard push + explanation queue for a document Elasticsearch has accepted."""
        index, doc_id = es_body.get("_index") or self.es_index, es_body.get("_id")
        es_status = {"indexed": True, "index": self.es_index, "id": doc_id, "result": es_body.get("result")}
        if pred.get("alert") and doc_id:
            self.push_alert(index, doc_id, es_doc)
            if pred.get("explanation_pending"):
                try:
                    self.explain_queue.put_nowait((mapped_features, index, doc_id))
                    es_status["explanation"] = "queued"
                except queue.Full:
                    with self.lock:
                        self.explanations_dropped += 1
                    es_status["explanation"] = "dropped"
        return es_status

    def _result(self, es_doc: Dict[str, Any], pred: Dict[str, Any], map_meta: Dict[str, Any],
                es_status: Dict[str, Any], t0: float) -> Dict[str, Any]:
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

    def process_flow(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        mapped_features, map_meta = self._map(payload)
        api_resp = self.http.post(f"{self.api_url}/predict",
                                  json={"features": mapped_features, "flow_meta": flow_meta(payload)}, timeout=15)
        api_resp.raise_for_status()
        pred = api_resp.json()
        es_doc = build_es_flow_doc(payload, mapped_features, pred)
        es_status: Dict[str, Any] = {"indexed": False, "index": self.es_index}
        if not self.dry_run:
            es_status = self._after_index(self._es_post(f"{self.es_index}/_doc", json=es_doc), es_doc, pred,
                                          mapped_features)
        return self._result(es_doc, pred, map_meta, es_status, t0)

    def process_flows(self, payloads: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Many flows with one scoring request and one Elasticsearch _bulk request."""
        t0 = time.perf_counter()
        mapped = [self._map(p) for p in payloads]
        api_resp = self.http.post(f"{self.api_url}/predict/batch",
                                  json={"flows": [{"features": f, "flow_meta": flow_meta(p)}
                                                  for (f, _), p in zip(mapped, payloads)]}, timeout=60)
        api_resp.raise_for_status()
        preds = api_resp.json()["predictions"]
        if len(preds) != len(payloads):
            raise RuntimeError(f"API returned {len(preds)} predictions for {len(payloads)} flows")
        docs = [build_es_flow_doc(p, f, pred) for p, (f, _), pred in zip(payloads, mapped, preds)]
        items: List[Optional[Dict[str, Any]]] = [None] * len(docs)
        if not self.dry_run:
            body = "".join('{"index":{}}\n' + json.dumps(d) + "\n" for d in docs)
            items = [i["index"] for i in self._es_post(f"{self.es_index}/_bulk", data=body.encode("utf-8"),
                                                       headers={"Content-Type": "application/x-ndjson"})["items"]]
        out = []
        for (features, meta), pred, doc, item in zip(mapped, preds, docs, items):
            if item is not None and item.get("error"):  # this document was refused; the others are stored
                with self.lock:
                    self.es_errors += 1
                out.append({"status": "error", "flow_id": doc["sentinel"]["flow_id"],
                            "error": str(item["error"].get("reason") or item["error"])[:300]})
                continue
            es_status = ({"indexed": False, "index": self.es_index} if item is None
                         else self._after_index(item, doc, pred, features))
            out.append(self._result(doc, pred, meta, es_status, t0))
        return out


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
                        "es_errors": state.es_errors,
                        "alerts_indexed": state.alerts_indexed,
                        "benign_indexed": state.benign_indexed,
                        "explanations_done": state.explanations_done,
                        "explanations_failed": state.explanations_failed,
                        "explanations_dropped": state.explanations_dropped,
                        "explanations_queued": state.explain_queue.qsize(),
                        "dashboard_push": {"enabled": bool(state.push_secret and not state.dry_run),
                                           "sent": state.push_sent, "failed": state.push_failed,
                                           "dropped": state.push_dropped, "queued": state.push_queue.qsize()},
                    },
                )
                return
            self._send_json(404, {"error": "Not found", "endpoints": ["GET /health", "POST /flow", "POST /flows"]})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in ("/flow", "/flows"):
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
                if path == "/flows":
                    flows = payload.get("flows")
                    if not isinstance(flows, list) or not 0 < len(flows) <= MAX_FLOWS \
                            or not all(isinstance(f, dict) for f in flows):
                        self._send_json(400, {"error": f"Expected {{'flows': [1 to {MAX_FLOWS} JSON objects]}}"})
                        return
                    results = state.process_flows(flows)
                    self._send_json(200, {"count": len(results), "results": results,
                                          "errors": sum(r["status"] != "ok" for r in results)})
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
    ThreadingHTTPServer.request_queue_size = 128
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
