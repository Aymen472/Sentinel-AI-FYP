"""Complete 7-Module End-to-End Evaluation, Security Hardening & Report Harness (Phase 7)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import socket
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
import requests

PHASE7_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = PHASE7_ROOT.parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_env(env_path: Path) -> Dict[str, str]:
    vals: Dict[str, str] = {}
    if not env_path.exists():
        return vals
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def timed_http(method: str, url: str, **kwargs: Any) -> Tuple[Optional[requests.Response], float, Optional[str]]:
    t0 = time.perf_counter()
    try:
        r = requests.request(method, url, **kwargs)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return r, ms, None
    except Exception as exc:
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, ms, str(exc)


def add_check(checks: List[Dict[str, Any]], phase: str, name: str, status: str, detail: str, ms: Optional[float] = None) -> None:
    checks.append(
        {
            "phase": phase,
            "check": name,
            "status": status,  # PASS | WARN | FAIL
            "latency_ms": ms,
            "detail": detail,
        }
    )


EXPECTED_HASHES_PATH = PHASE7_ROOT / "config" / "expected_hashes.json"


def load_pinned_hashes() -> Dict[str, str]:
    """Pinned SHA-256 values for frozen models (phase-7/config/expected_hashes.json)."""
    if not EXPECTED_HASHES_PATH.exists():
        return {}
    data = json.loads(EXPECTED_HASHES_PATH.read_text(encoding="utf-8"))
    return {str(k): str(v).lower() for k, v in data.get("artifacts", {}).items()}


def verify_pinned(rel_paths: List[str], pinned: Dict[str, str]) -> Dict[str, Any]:
    """Compare actual SHA-256 of each artifact against its pinned value."""
    results: Dict[str, Any] = {}
    for rel in rel_paths:
        path = PROJECT_ROOT / rel
        actual = sha256_file(path) if path.exists() else None
        expected = pinned.get(rel)
        results[rel] = {
            "expected": expected,
            "actual": actual,
            "match": bool(actual and expected and actual == expected),
        }
    return results


def log(msg: str) -> None:
    """Progress goes to stderr so stdout stays pure JSON for verify_all_phases.ps1."""
    print(msg, file=sys.stderr, flush=True)


def wait_for_stack_ready(timeout_s: int, poll_s: int = 10) -> Dict[str, Any]:
    """Block until all 5 containers are healthy, ES answers over verified TLS (cluster not red)
    and Kibana /api/status is 200, or until timeout. Prevents cold-start false FAILs."""
    p1_dir = PROJECT_ROOT / "phase-1" / "Sentinel AI"
    ca_path = p1_dir / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
    password = parse_env(p1_dir / ".env").get("ELASTIC_PASSWORD", "")
    expected = ["sentinel-elasticsearch", "sentinel-logstash", "sentinel-kibana", "sentinel-compliance", "sentinel-dashboard"]
    t0 = time.perf_counter()
    state: Dict[str, Any] = {}
    while True:
        containers: Dict[str, str] = {}
        try:
            proc = subprocess.run(["docker", "ps", "--format", "{{.Names}}|{{.Status}}"], capture_output=True, text=True, timeout=20)
            for line in proc.stdout.strip().splitlines():
                if "|" in line:
                    name, st = line.split("|", 1)
                    containers[name.strip()] = st.strip()
        except Exception as exc:  # docker CLI missing / daemon down
            containers = {"error": str(exc)}
        healthy = [c for c in expected if "(healthy)" in containers.get(c, "")]
        r_h, _, _ = timed_http(
            "GET", "https://127.0.0.1:9200/_cluster/health", auth=("elastic", password), verify=str(ca_path), timeout=10
        )
        cluster = r_h.json().get("status") if (r_h is not None and r_h.status_code == 200) else None
        r_k, _, _ = timed_http("GET", "https://localhost:5601/api/status", auth=("elastic", password), verify=str(ca_path), timeout=10)
        kibana_ok = bool(r_k is not None and r_k.status_code == 200)
        waited = round(time.perf_counter() - t0, 1)
        state = {
            "healthy_containers": f"{len(healthy)}/{len(expected)}",
            "es_cluster_status": cluster,
            "kibana_ok": kibana_ok,
            "waited_seconds": waited,
        }
        ready = len(healthy) == len(expected) and cluster in {"green", "yellow"} and kibana_ok
        if ready:
            state["ready"] = True
            log(f"[phase7] Stack ready after {waited}s: {state}")
            return state
        if waited >= timeout_s:
            state["ready"] = False
            log(f"[phase7] Stack NOT ready after {waited}s: {state}")
            return state
        log(f"[phase7] Waiting for stack ({waited}s/{timeout_s}s): {state}")
        time.sleep(poll_s)


def evaluate_phase1(checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    p1_dir = PROJECT_ROOT / "phase-1" / "Sentinel AI"
    ca_path = p1_dir / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
    password = parse_env(p1_dir / ".env").get("ELASTIC_PASSWORD", "")

    # 1. Docker containers
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["docker", "ps", "--format", "{{.Names}}|{{.Status}}"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    docker_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    containers: Dict[str, str] = {}
    if proc.returncode == 0:
        for line in proc.stdout.strip().splitlines():
            if "|" in line:
                name, st = line.split("|", 1)
                containers[name.strip()] = st.strip()
    expected = [
        "sentinel-elasticsearch",
        "sentinel-logstash",
        "sentinel-kibana",
        "sentinel-compliance",
        "sentinel-dashboard",
    ]
    healthy_map = {c: ("(healthy)" in containers.get(c, "")) for c in expected}
    all_healthy = all(healthy_map.values())
    add_check(
        checks,
        "Phase 1",
        "Docker Containers Healthy (All 5)",
        "PASS" if all_healthy else "FAIL",
        f"healthy={sum(healthy_map.values())}/5: {containers}",
        docker_ms,
    )

    # 2. Elasticsearch verified HTTPS
    es_url = "https://127.0.0.1:9200"
    es_info: Dict[str, Any] = {}
    r_es, es_ms, es_err = timed_http("GET", es_url, auth=("elastic", password), verify=str(ca_path), timeout=15)
    es_ok = bool(r_es is not None and r_es.status_code == 200)
    if es_ok:
        es_info = r_es.json()
    add_check(
        checks,
        "Phase 1",
        "Elasticsearch Verified HTTPS (CA Cert)",
        "PASS" if es_ok else "FAIL",
        f"ES {es_info.get('version', {}).get('number', 'N/A')} HTTP {r_es.status_code if r_es is not None else es_err}",
        es_ms,
    )

    # 3. Unauthenticated rejection (401)
    r_unauth, unauth_ms, unauth_err = timed_http("GET", es_url, verify=str(ca_path), timeout=10)
    unauth_ok = bool(r_unauth is not None and r_unauth.status_code == 401)
    add_check(
        checks,
        "Phase 1",
        "Elasticsearch Auth Enforced (401 Unauth)",
        "PASS" if unauth_ok else "FAIL",
        f"Unauthenticated HTTP={r_unauth.status_code if r_unauth is not None else unauth_err}",
        unauth_ms,
    )

    # 4. Kibana status + live index counts
    r_kb, kb_ms, kb_err = timed_http("GET", "https://localhost:5601/api/status", auth=("elastic", password), verify=str(ca_path), timeout=10)
    kb_ok = bool(r_kb is not None and r_kb.status_code == 200)
    add_check(
        checks,
        "Phase 1",
        "Kibana API Status",
        "PASS" if kb_ok else "FAIL",
        f"HTTP {r_kb.status_code if r_kb is not None else kb_err}",
        kb_ms,
    )

    index_counts: Dict[str, Optional[int]] = {}
    for pat in [
        "sentinel-auth-*",
        "sentinel-windows-*",
        "sentinel-ml-alerts",
        "sentinel-insider-alerts",
        "sentinel-compliance-controls",
        "sentinel-compliance-summary",
        "sentinel-executive-reports",
    ]:
        rc, _, _ = timed_http("GET", f"{es_url}/{pat}/_count", auth=("elastic", password), verify=str(ca_path), timeout=10)
        index_counts[pat] = int(rc.json().get("count", 0)) if (rc is not None and rc.status_code == 200) else None

    # Services without a login page of their own must not be reachable from other machines
    bindings: Dict[str, List[str]] = {}
    for name in ["sentinel-elasticsearch", "sentinel-kibana", "sentinel-compliance", "sentinel-dashboard"]:
        proc = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", name], capture_output=True, text=True, timeout=20)
        ports = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
        bindings[name] = [f"{b['HostIp']}:{b['HostPort']}" for binds in (ports or {}).values() for b in (binds or [])]
    local_only = all(binds and all(b.startswith("127.0.0.1:") for b in binds) for binds in bindings.values())
    add_check(
        checks,
        "Phase 1",
        "ES/Kibana/Compliance/Dashboard Ports on 127.0.0.1 Only",
        "PASS" if local_only else "FAIL",
        ", ".join(f"{n.replace('sentinel-', '')}={'/'.join(b) or 'not published'}" for n, b in bindings.items()),
    )

    # 5. Secret hygiene (.gitignore + share zips)
    gi_path = p1_dir / ".gitignore"
    gi_lines = set(gi_path.read_text(encoding="utf-8", errors="ignore").splitlines()) if gi_path.exists() else set()
    gi_ok = {".env", "*.p12", "*.key"}.issubset(gi_lines)
    leaked_in_zips: List[str] = []
    for zname in ["phase-4-share.zip", "phase-5-share.zip"]:
        zp = PROJECT_ROOT / "docs" / zname
        if zp.exists():
            with zipfile.ZipFile(zp) as zf:
                for member in zf.namelist():
                    low = member.lower()
                    if low.endswith(".env") or low.endswith(".p12") or low.endswith(".key") or "elasticsearch-ca.pem" in low:
                        leaked_in_zips.append(f"{zname}:{member}")
    add_check(
        checks,
        "Phase 1",
        "Secret Hygiene (.gitignore & Share Zips)",
        "PASS" if (gi_ok and not leaked_in_zips) else "FAIL",
        f".gitignore_protected={gi_ok}, zip_secret_leaks={len(leaked_in_zips)}",
    )

    return {
        "containers": containers,
        "es_version": es_info.get("version", {}).get("number"),
        "es_latency_ms": es_ms,
        "kibana_latency_ms": kb_ms,
        "index_counts": index_counts,
        "ca_path": str(ca_path),
    }


PHASE2_PINNED = [
    "phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/models/dnn.keras",
    "phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/models/dnn_scaler.pkl",
    "phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/models/hybrid_config.pkl",
    "phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/models/random_forest.pkl",
    "phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/models/xgboost.pkl",
    "phase-2/sentinel-ai-ml/models/xgboost_cicids_dev.pkl",
]
V11J_BUNDLE = "phase-2/sentinel-ai-ml/runs/cicids_v11j_live/bundle_all"
V11J_PINNED = [f"{V11J_BUNDLE}/{f}" for f in (
    "dnn_A.keras", "dnn_B.keras", "rf_A.pkl", "rf_B.pkl", "xgb_A.pkl", "xgb_B.pkl", "v11_config.json", "java_calibration.json")]
PARITY_DIR = PROJECT_ROOT / "phase-3" / "sentinel-ai-inference" / "parity"
TARGET_RECALL, TARGET_FPR = 0.95, 0.05  # project targets for unseen attacks / unseen networks


def generalization_boundary() -> Tuple[str, str]:
    """PASS only when the saved unseen-data results reach the project targets, otherwise WARN with the measured gap."""
    try:
        cal = json.loads((PARITY_DIR / "v11_calibrate_java.json").read_text(encoding="utf-8"))
        fri = cal["calibration"]["monday"]["bundle_monthu"]["java5"]["friday"]["families"]
        # DDoS and Botnet are absent from the Mon-Thu training days; PortScan is not, so it does not count as unseen
        recall = {f: float(fri[f]["recall"]) for f in ("DDoS", "Botnet")}
        cse = json.loads((PARITY_DIR / "zero_day_table.json").read_text(encoding="utf-8"))["sets"]["cse18"]["v11j"]
        fpr = float(cse["benign_fpr_all_non_c2"]["pct"]) / 100
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return "FAIL", f"saved unseen-data results unreadable: {type(exc).__name__}: {exc}"
    ok = min(recall.values()) >= TARGET_RECALL and fpr < TARGET_FPR
    return ("PASS" if ok else "WARN"), (
        "v11j saved results on unseen data: recall " + ", ".join(f"{k} {v * 100:.2f}%" for k, v in recall.items())
        + f" (Mon-Thu model on Friday); false alarms on another network (CSE-CIC-IDS2018) {fpr * 100:.2f}%. "
        f"Targets: recall >= {TARGET_RECALL * 100:.0f}%, false alarms < {TARGET_FPR * 100:.0f}%.")


def exporter_boundary() -> Tuple[str, str]:
    """PASS only when the official exporter reproduces every training feature in the saved flow-by-flow comparison."""
    try:
        d = json.loads((PARITY_DIR / "java_cicflowmeter_parity_v4_friday_full.json").read_text(encoding="utf-8"))
        differing, total, matched = int(d["features_differing"]), len(d["per_feature"]), int(d["matching"]["matched"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return "FAIL", f"saved exporter comparison unreadable: {type(exc).__name__}: {exc}"
    return ("PASS" if differing == 0 else "WARN"), (
        f"{differing}/{total} features differ between the official Java CICFlowMeter and the CICIDS2017 training CSV on "
        f"{matched:,} matched Friday flows (rule: 95% of flows within 1%). The live Python Wi-Fi exporter was not re-measured.")


def _comparison_row(name: str, test_m: Dict[str, Any], val_m: Dict[str, Any]) -> Dict[str, Any]:
    cm = test_m.get("confusion_matrix", {})
    return {
        "model": name,
        "threshold": test_m.get("threshold"),
        "test_accuracy": test_m.get("accuracy"),
        "test_attack_recall": test_m.get("attack_recall"),
        "test_fpr": test_m.get("false_positive_rate"),
        "test_macro_f1": test_m.get("macro_f1"),
        "test_fp": cm.get("fp"),
        "test_fn": cm.get("fn"),
        "validation_attack_recall": val_m.get("attack_recall"),
        "validation_fpr": val_m.get("false_positive_rate"),
    }


def evaluate_phase2(checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    p2_dir = PROJECT_ROOT / "phase-2" / "sentinel-ai-ml"
    pinned = load_pinned_hashes()
    integrity = verify_pinned(PHASE2_PINNED, pinned)
    matched = sum(1 for v in integrity.values() if v["match"])
    mismatched = [Path(k).name for k, v in integrity.items() if not v["match"]]
    hashes = {Path(k).name: v["actual"] for k, v in integrity.items() if v["actual"]}

    res_path = p2_dir / "runs" / "cicids_hybrid_v4" / "reports" / "hybrid_results.json"
    hyb_res = json.loads(res_path.read_text(encoding="utf-8")) if res_path.exists() else {}
    test_m = hyb_res.get("hybrid", {}).get("test", {})

    if not pinned:
        detail = "NO pinned hash file (phase-7/config/expected_hashes.json) - integrity cannot be verified"
    else:
        detail = f"{matched}/{len(PHASE2_PINNED)} artifacts match pinned SHA-256" + (f"; MISMATCH/MISSING: {mismatched}" if mismatched else "")
    add_check(
        checks,
        "Phase 2",
        "Frozen Model Artifacts & SHA-256 Check",
        "PASS" if (pinned and matched == len(PHASE2_PINNED)) else "FAIL",
        f"{detail}; dev_acc={round(test_m.get('accuracy', 0)*100, 2)}%, fpr={round(test_m.get('false_positive_rate', 0)*100, 2)}%",
    )
    v11j = verify_pinned(V11J_PINNED, pinned)
    v11j_bad = [Path(k).name for k, v in v11j.items() if not v["match"]]
    add_check(
        checks,
        "Phase 2",
        "Live v11j Model SHA-256 Check",
        "FAIL" if v11j_bad else "PASS",
        f"{len(v11j) - len(v11j_bad)}/{len(v11j)} bundle files match pinned SHA-256" + (f"; MISMATCH/MISSING: {v11j_bad}" if v11j_bad else ""),
    )
    status, detail = generalization_boundary()
    add_check(checks, "Phase 2", "Generalization to Unseen Attacks/Networks (v11j, saved results)", status, detail)

    # Model comparison (same grouped test split, thresholds chosen on validation only)
    comparison: List[Dict[str, Any]] = []
    labels = {"random_forest": "Random Forest", "xgboost": "XGBoost", "dnn": "DNN (Keras)"}
    for key, label in labels.items():
        bm = hyb_res.get("base_models", {}).get(key, {})
        if bm:
            comparison.append(_comparison_row(label, bm.get("test_at_validation_threshold", {}), bm.get("validation_operating_point", {})))
    if test_m:
        w = hyb_res.get("hybrid", {}).get("weights", {})
        comparison.append(
            _comparison_row(
                f"Hybrid (RF {w.get('random_forest')} / XGB {w.get('xgboost')} / DNN {w.get('dnn')})",
                test_m,
                hyb_res.get("hybrid", {}).get("validation_operating_point", {}),
            )
        )

    op_path = p2_dir / "runs" / "operating_point_analysis_v1" / "operating_point_analysis.json"
    operating_point = json.loads(op_path.read_text(encoding="utf-8")) if op_path.exists() else None

    return {
        "artifact_hashes": hashes,
        "pinned_integrity": {**integrity, **v11j},
        "hybrid_dev_test": test_m,
        "weights": hyb_res.get("hybrid", {}).get("weights"),
        "threshold": test_m.get("threshold"),
        "model_comparison": comparison,
        "selection_rule": "Validation only: maximise attack recall subject to FPR <= 5%, then macro-F1, then accuracy (train_hybrid_cicids.py choose_threshold).",
        "operating_point_analysis": operating_point,
    }


def evaluate_phase3(checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    p2_py = PROJECT_ROOT / "phase-2" / "sentinel-ai-ml" / ".venv-team" / "Scripts" / "python.exe"
    replay_script = PROJECT_ROOT / "phase-3" / "sentinel-ai-inference" / "replay_e2e_test.py"
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(p2_py), str(replay_script), "--standalone", "--count", "20"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    parsed: Dict[str, Any] = {}
    if proc.returncode == 0:
        try:
            parsed = json.loads(proc.stdout)
        except Exception:
            parsed = {}
    s = parsed.get("summary", {})
    es_v = parsed.get("elasticsearch_verification", {})
    ok = (
        proc.returncode == 0
        and s.get("benign_predicted_benign") == 10
        and s.get("attack_detected") == 10
        and es_v.get("retrieved_count") == 20
        and parsed.get("snake_case_mapper_check", {}).get("prediction") == "ATTACK"
    )
    add_check(
        checks,
        "Phase 3",
        "Standalone 20-Flow Live Inference -> ES E2E",
        "PASS" if ok else "FAIL",
        (
            f"batch={parsed.get('test_batch_id')}, benign={s.get('benign_predicted_benign')}/10, attack={s.get('attack_detected')}/10, "
            f"ES retrieved={es_v.get('retrieved_count')}/20, API med={s.get('api_inference_median_ms')}ms, "
            f"E2E med={s.get('e2e_median_ms')}ms"
            + ("" if proc.returncode == 0 else f", exit={proc.returncode}, error={((proc.stderr or '').strip().splitlines() or ['none'])[-1][:200]}")
        ),
        s.get("e2e_median_ms") or wall_ms,
    )
    # The replay above is decided by v4 (replay rows). This one runs the live decider on a recorded lab attack.
    t1 = time.perf_counter()
    try:
        v_proc = subprocess.run([str(p2_py), str(replay_script.with_name("v11j_decision_check.py"))],
                                capture_output=True, text=True, timeout=240)
        v11j = json.loads(v_proc.stdout)
    except (subprocess.TimeoutExpired, ValueError) as exc:
        v11j = {"ok": False, "problems": [f"check did not finish: {type(exc).__name__}"]}
    v_ms = round((time.perf_counter() - t1) * 1000.0, 2)
    steps = {k: s for k, s in v11j.get("slices", {}).items() if s.get("attack_flows")}
    normal = v11j.get("normal", {})
    add_check(
        checks,
        "Phase 3",
        f"Live Decider {v11j.get('decider', 'v11j')} on Recorded Lab Attacks",
        "PASS" if v11j.get("ok") else "FAIL",
        "; ".join(v11j.get("problems", []))
        + ("; " if v11j.get("problems") else "")
        + ("attack flows alerted (high): " + ", ".join(f"{k} {s['attack_alerts']}/{s['attack_flows']} ({s['attack_high']})" for k, s in steps.items())
           + f"; normal flows alerted {normal.get('alerts')}/{normal.get('flows')} ({normal.get('rate_pct')}%)" if steps else "")
        + (f"; {v11j['note']}" if v11j.get("note") else ""),
        v_ms,
    )
    status, detail = exporter_boundary()
    add_check(checks, "Phase 3", "Flow Exporter vs Training Features (saved comparison)", status, detail)
    return {"replay_result": parsed, "wall_ms": wall_ms, "v11j_decision_check": v11j}


def evaluate_phase4(checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    p4_dir = PROJECT_ROOT / "phase-4"
    p4_py = p4_dir / ".venv-phase4" / "Scripts" / "python.exe"
    pipeline_py = p4_dir / "src" / "run_elk_pipeline.py"

    # 1. Health mode
    t0 = time.perf_counter()
    h_proc = subprocess.run([str(p4_py), str(pipeline_py), "--mode", "health"], capture_output=True, text=True, timeout=45)
    h_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    h_json = json.loads(h_proc.stdout) if h_proc.returncode == 0 else {}
    add_check(
        checks,
        "Phase 4",
        "Insider ES Index Health (sentinel-insider-alerts)",
        "PASS" if h_proc.returncode == 0 and h_json.get("doc_count", 0) >= 31 else "FAIL",
        f"index={h_json.get('index')}, doc_count={h_json.get('doc_count')}",
        h_ms,
    )

    # 2. Dry-run batch scoring
    t1 = time.perf_counter()
    b_proc = subprocess.run(
        [str(p4_py), str(pipeline_py), "--mode", "batch", "--dry-run"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    b_ms = round((time.perf_counter() - t1) * 1000.0, 2)
    b_json = json.loads(b_proc.stdout) if b_proc.returncode == 0 else {}
    add_check(
        checks,
        "Phase 4",
        "UEBA Batch Scoring Dry-Run (30 Sessions)",
        "PASS" if b_proc.returncode == 0 and b_json.get("total_scored") == 30 and b_json.get("alerts_triggered") == 14 else "FAIL",
        f"scored={b_json.get('total_scored')}, alerts={b_json.get('alerts_triggered')}",
        b_ms,
    )

    # 3. Manifest SHA-256 verification
    manifest = json.loads((p4_dir / "models" / "model_manifest.json").read_text(encoding="utf-8"))
    bundle_rel = manifest.get("artifacts", {}).get("bundle_path", "")
    expected_sha = manifest.get("artifacts", {}).get("bundle_sha256", "")
    actual_sha = sha256_file(p4_dir / bundle_rel) if (p4_dir / bundle_rel).exists() else ""
    pinned_p4 = load_pinned_hashes().get("phase-4/models/insider_model_bundle.pkl")
    sha_ok = bool(expected_sha and actual_sha == expected_sha and pinned_p4 and actual_sha == pinned_p4)
    add_check(
        checks,
        "Phase 4",
        "Model Manifest SHA-256 Integrity",
        "PASS" if sha_ok else "FAIL",
        f"bundle_sha256_match(manifest+pinned)={sha_ok} ({actual_sha[:16]}...)",
    )

    spedia = json.loads((p4_dir / "reports" / "spedia_evaluation.json").read_text(encoding="utf-8"))
    v3_eval = json.loads((p4_dir / "reports" / "sentinel_v3_evaluation.json").read_text(encoding="utf-8"))
    ci_path = p4_dir / "reports" / "bootstrap_ci.json"
    bootstrap_ci = json.loads(ci_path.read_text(encoding="utf-8")) if ci_path.exists() else None
    return {
        "bootstrap_ci": bootstrap_ci,
        "es_health": h_json,
        "dry_run": b_json,
        "manifest_sha_ok": sha_ok,
        "spedia_hybrid": spedia.get("ablation_held_out_test", {}).get("hybrid_ueba_risk_engine"),
        "v3_hybrid": v3_eval.get("ablation_held_out_test", {}).get("hybrid_ueba_risk_engine"),
        "v3_five_seed": v3_eval.get("five_seed_stability"),
        "health_ms": h_ms,
        "dry_run_ms": b_ms,
    }


def evaluate_phase5(checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    r_h, h_ms, h_err = timed_http("GET", "http://127.0.0.1:8002/health", timeout=8)
    h_json = r_h.json() if (r_h is not None and r_h.status_code == 200) else {}
    add_check(
        checks,
        "Phase 5",
        "Compliance Container /health (Port 8002)",
        "PASS" if h_json.get("status") == "ready" else "FAIL",
        f"status={h_json.get('status', h_err)}, controls={h_json.get('controls_count')}",
        h_ms,
    )

    r_a, a_ms, a_err = timed_http("GET", "http://127.0.0.1:8002/audit/latest", timeout=10)
    a_json = r_a.json() if (r_a is not None and r_a.status_code == 200) else {}
    ov = a_json.get("overall", {})
    add_check(
        checks,
        "Phase 5",
        "NIST CSF 2.0 + ISO 27001 Dual Audit Endpoint",
        "PASS" if ov.get("total_controls") == 30 else "FAIL",
        (
            f"assessed={ov.get('assessed_compliance_pct')}%, "
            f"conservative={ov.get('conservative_readiness_pct')}%, "
            f"coverage={ov.get('evidence_coverage_pct')}%"
        ),
        a_ms,
    )

    r_rep, rep_ms, _ = timed_http("GET", "http://127.0.0.1:8002/report", timeout=8)
    manual_csv = PROJECT_ROOT / "phase-5" / "data" / "manual_evidence.csv"
    rep_ok = bool(r_rep is not None and r_rep.status_code == 200 and "Sentinel-AI" in r_rep.text)
    add_check(
        checks,
        "Phase 5",
        "Live HTML Report & Read-Only Auditor CSV",
        "PASS" if (rep_ok and manual_csv.exists()) else "FAIL",
        f"/report HTTP={r_rep.status_code if r_rep is not None else 'ERR'}, manual_csv={manual_csv.exists()}",
        rep_ms,
    )
    return {"health": h_json, "audit_overall": ov, "health_ms": h_ms, "audit_ms": a_ms}


def evaluate_phase6(checks: List[Dict[str, Any]], password: str) -> Dict[str, Any]:
    ca_path = PROJECT_ROOT / "phase-1" / "Sentinel AI" / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
    r_h, h_ms, h_err = timed_http("GET", "http://127.0.0.1:8080/health", timeout=8)
    h_json = r_h.json() if (r_h is not None and r_h.status_code == 200) else {}
    add_check(
        checks,
        "Phase 6",
        "Unified Dashboard Container /health (Port 8080)",
        "PASS" if h_json.get("status") == "ready" and h_json.get("es_reachable") else "FAIL",
        f"status={h_json.get('status', h_err)}, es={h_json.get('es_reachable')}, kibana={h_json.get('kibana_reachable')}",
        h_ms,
    )

    r_s, s_ms, _ = timed_http("GET", "http://127.0.0.1:8080/api/snapshot", timeout=15)
    s_json = r_s.json() if (r_s is not None and r_s.status_code == 200) else {}
    add_check(
        checks,
        "Phase 6",
        "Unified /api/snapshot Multi-Phase Data",
        "PASS" if s_json.get("platform_health", {}).get("tls_verified") else "FAIL",
        f"mode={s_json.get('metadata', {}).get('runtime_mode')}, telemetry={s_json.get('platform_health', {}).get('total_telemetry_events')}",
        s_ms,
    )

    rep_statuses: Dict[str, int] = {}
    for route in ["/", "/report/pdf", "/report/html", "/report/md", "/report/chart.png"]:
        rr, _, _ = timed_http("HEAD", f"http://127.0.0.1:8080{route}", timeout=8)
        rep_statuses[route] = rr.status_code if rr is not None else 0
    all_200 = all(code == 200 for code in rep_statuses.values())
    add_check(
        checks,
        "Phase 6",
        "Dashboard UI & PDF/HTML/MD/PNG Routes",
        "PASS" if all_200 else "FAIL",
        f"routes={rep_statuses}",
    )

    r_kd, kd_ms, _ = timed_http(
        "GET",
        "https://localhost:5601/api/saved_objects/dashboard/sentinel-ai-unified-executive-v1",
        auth=("elastic", password),
        verify=str(ca_path),
        timeout=10,
    )
    kd_ok = bool(r_kd is not None and r_kd.status_code == 200)
    panel_count = len(json.loads(r_kd.json()["attributes"]["panelsJSON"])) if kd_ok else 0
    add_check(
        checks,
        "Phase 6",
        "Kibana Unified Executive Dashboard",
        "PASS" if kd_ok and panel_count == 6 else "FAIL",
        f"id=sentinel-ai-unified-executive-v1, panels={panel_count}",
        kd_ms,
    )

    # Check 20: Local CNI workstation live telemetry (Winlogbeat + Phase 4 live-windows UEBA)
    local_host = socket.gethostname()
    cni_hosts = s_json.get("platform_health", {}).get("monitored_cni_hosts", [])
    local_entry = next((h for h in cni_hosts if str(h.get("host", "")).upper() == local_host.upper()), None)

    p1_dir = PROJECT_ROOT / "phase-1" / "Sentinel AI"
    ca_path = p1_dir / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"
    r_win_in, win_in_ms, _ = timed_http(
        "POST",
        "https://127.0.0.1:9200/sentinel-insider-alerts/_count",
        auth=("elastic", password),
        verify=str(ca_path),
        json={"query": {"term": {"host.name.keyword": local_host}}},
        timeout=10,
    )
    in_cnt = r_win_in.json().get("count", 0) if (r_win_in is not None and r_win_in.status_code == 200) else 0
    cni_ok = bool(local_entry and local_entry.get("events", 0) > 0 and in_cnt > 0)
    add_check(
        checks,
        "Phase 6",
        f"Live Local CNI Host Connected ({local_host})",
        "PASS" if cni_ok else "FAIL",
        (
            f"winlogbeat_events={local_entry.get('events') if local_entry else 0}, "
            f"channels={local_entry.get('channels') if local_entry else []}, "
            f"ueba_live_sessions={in_cnt}"
        ),
        win_in_ms,
    )
    return {
        "health": h_json,
        "routes": rep_statuses,
        "kibana_panels": panel_count,
        "snapshot_ms": s_ms,
        "local_cni_host": local_entry,
        "local_ueba_sessions": in_cnt,
    }


def render_charts(summary: Dict[str, Any], out_png: Path) -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": "#0f172a",
            "axes.facecolor": "#1e293b",
            "axes.edgecolor": "#334155",
            "axes.labelcolor": "#e2e8f0",
            "text.color": "#e2e8f0",
            "xtick.color": "#cbd5e1",
            "ytick.color": "#cbd5e1",
            "grid.color": "#334155",
        }
    )
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.8), dpi=160)
    fig.suptitle("Sentinel-AI Phase 7 Complete End-to-End Evaluation", fontsize=13.5, fontweight="bold", y=0.98)

    # Panel 1: Check status counts
    ax0 = axes[0]
    counts = summary["check_counts"]
    labels = ["PASS", "WARN (Honest Boundary)", "FAIL"]
    vals = [counts.get("PASS", 0), counts.get("WARN", 0), counts.get("FAIL", 0)]
    cols = ["#22c55e", "#f59e0b", "#ef4444"]
    b0 = ax0.bar(labels, vals, color=cols, width=0.55)
    ax0.bar_label(b0, padding=3, fontsize=10, fontweight="bold")
    ax0.set_ylim(0, max(vals) + 4)
    ax0.set_title("Automated 7-Phase Audit Results", fontsize=10.5, fontweight="bold")
    ax0.grid(axis="y", linestyle="--", alpha=0.35)

    # Panel 2: AI Benchmarks
    ax1 = axes[1]
    p2_t = summary["phases"]["phase2"]["hybrid_dev_test"]
    p4_sp = summary["phases"]["phase4"]["spedia_hybrid"]
    p4_v3 = summary["phases"]["phase4"]["v3_hybrid"]
    bench_names = ["Ph2 Hybrid\n(Dev Split)", "Ph4 SPEDIA\n(Real Logs)", "Ph4 V3\n(Synthetic)"]
    acc_vals = [
        round(p2_t.get("accuracy", 0) * 100, 1),
        round(p4_sp.get("accuracy", 0) * 100, 1),
        round(p4_v3.get("accuracy", 0) * 100, 1),
    ]
    f1_vals = [
        round(p2_t.get("macro_f1", 0) * 100, 1),
        round(p4_sp.get("f1", 0) * 100, 1),
        round(p4_v3.get("f1", 0) * 100, 1),
    ]
    x = [0, 1, 2]
    w = 0.34
    ba = ax1.bar([i - w / 2 for i in x], acc_vals, width=w, label="Accuracy %", color="#38bdf8")
    bf = ax1.bar([i + w / 2 for i in x], f1_vals, width=w, label="F1 %", color="#a855f7")
    ax1.bar_label(ba, fmt="%.1f", padding=2, fontsize=8)
    ax1.bar_label(bf, fmt="%.1f", padding=2, fontsize=8)
    ax1.set_xticks(x)
    ax1.set_xticklabels(bench_names, fontsize=8.5)
    ax1.set_ylim(0, 115)
    ax1.legend(frameon=False, fontsize=8, loc="lower right")
    ax1.set_title("AI Detection Benchmarks (Track Scope Noted)", fontsize=10.5, fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    # Panel 3: Measured Live Latencies (ms)
    ax2 = axes[2]
    lat_map = {
        "P1 ES HTTPS": summary["phases"]["phase1"]["es_latency_ms"],
        "P1 Kibana": summary["phases"]["phase1"]["kibana_latency_ms"],
        "P3 API Med": summary["phases"]["phase3"]["replay_result"].get("summary", {}).get("api_inference_median_ms") or 0,
        "P3 E2E Med": summary["phases"]["phase3"]["replay_result"].get("summary", {}).get("e2e_median_ms") or 0,
        "P5 Audit API": summary["phases"]["phase5"]["audit_ms"],
        "P6 Snapshot": summary["phases"]["phase6"]["snapshot_ms"],
    }
    lk = list(lat_map.keys())[::-1]
    lv = [lat_map[k] for k in lk]
    b2 = ax2.barh(lk, lv, color="#14b8a6", height=0.58)
    ax2.bar_label(b2, fmt="%.1f ms", padding=3, fontsize=8)
    ax2.set_xlim(0, max(max(lv), 10) * 1.28)
    ax2.set_title("Measured Live Endpoint Latencies (ms)", fontsize=10.5, fontweight="bold")
    ax2.grid(axis="x", linestyle="--", alpha=0.35)

    fig.tight_layout(rect=[0, 0.02, 1, 0.92])
    fig.savefig(out_png, dpi=160)
    plt.close(fig)


def _pct(v: Any, nd: int = 2) -> str:
    return "n/a" if v is None else f"{float(v) * 100:.{nd}f}%"


def _ci_str(entry: Optional[Dict[str, Any]], pct: bool = True) -> str:
    if not entry:
        return "n/a"
    if pct:
        return f"{entry['point']*100:.2f}% [{entry['ci95_low']*100:.2f}, {entry['ci95_high']*100:.2f}]"
    return f"{entry['point']:.4f} [{entry['ci95_low']:.4f}, {entry['ci95_high']:.4f}]"


def build_evidence_sections_html(summary: Dict[str, Any]) -> str:
    """Model comparison + statistical uncertainty sections (read from report files, never invented)."""
    p2 = summary["phases"]["phase2"]
    p4 = summary["phases"]["phase4"]
    out: List[str] = []
    comp = p2.get("model_comparison") or []
    if comp:
        best_fpr = min(r["test_fpr"] for r in comp if r.get("test_fpr") is not None)
        tr_list = []
        for r in comp:
            fpr_style = " style='color:#22c55e;font-weight:700'" if r["test_fpr"] == best_fpr else ""
            tr_list.append(
                f"<tr><td>{html.escape(r['model'])}</td><td>{_pct(r['test_accuracy'])}</td><td>{_pct(r['test_attack_recall'], 3)}</td>"
                f"<td{fpr_style}>{_pct(r['test_fpr'])}</td>"
                f"<td>{r['test_macro_f1']:.4f}</td><td>{r['test_fp']}</td><td>{r['test_fn']}</td>"
                f"<td>{_pct(r['validation_attack_recall'], 3)}</td><td>{_pct(r['validation_fpr'])}</td></tr>"
            )
        trs = "".join(tr_list)
        out.append(
            "<div class='card'><h2>Phase 2 Model Comparison (same grouped test split)</h2>"
            "<table><thead><tr><th>Model</th><th>Test Acc</th><th>Test Recall</th><th>Test FPR</th><th>Macro-F1</th><th>FP</th><th>FN</th>"
            f"<th>Val Recall</th><th>Val FPR</th></tr></thead><tbody>{trs}</tbody></table>"
            f"<p style='color:#94a3b8;font-size:12px;'>Selection rule: {html.escape(p2.get('selection_rule', ''))} "
            "The hybrid was chosen because it reached 100% validation recall; XGBoost alone missed a validation attack row but has a lower test FPR. "
            "Source: phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/reports/hybrid_results.json. Frozen models; no retraining.</p></div>"
        )
    op = p2.get("operating_point_analysis")
    if op:
        rep_m = op.get("reproduced_hybrid_test", {})
        cis = op.get("bootstrap_ci_hybrid_test", {})
        ci_rows = "".join(f"<tr><td>{html.escape(k)}</td><td>{_ci_str(v)}</td></tr>" for k, v in cis.items())
        br = op.get("base_rate_table", [])
        br_rows = "".join(
            f"<tr><td>{r['prevalence']*100:g}%</td><td>{html.escape(r['model'])}</td><td>{_pct(r['expected_precision'])}</td>"
            f"<td>{r['false_alerts_per_true_alert']:.1f}</td><td>{r['false_alerts_per_100k_flows']:,.0f}</td></tr>"
            for r in br
        )
        out.append(
            "<div class='card'><h2>Phase 2 Reproduction, 95% Bootstrap CIs & Base-Rate Analysis</h2>"
            f"<p>Frozen models re-scored on the regenerated test split: reproduced={op.get('reproduction_matches_report')} "
            f"(acc {_pct(rep_m.get('accuracy'))}, FPR {_pct(rep_m.get('false_positive_rate'))}).</p>"
            f"<table><thead><tr><th>Hybrid metric</th><th>Point [95% CI]</th></tr></thead><tbody>{ci_rows}</tbody></table>"
            "<h3>Expected precision at realistic attack prevalence (derived from test recall/FPR)</h3>"
            "<table><thead><tr><th>Prevalence</th><th>Model</th><th>Precision</th><th>False alerts per true alert</th><th>False alerts / 100k flows</th></tr></thead>"
            f"<tbody>{br_rows}</tbody></table></div>"
        )
    bc = p4.get("bootstrap_ci")
    if bc:
        rows = []
        for track, block in bc.get("tracks", {}).items():
            c = block.get("ci", {})
            rows.append(
                f"<tr><td>{html.escape(track)}</td><td>{block.get('reproduction_matches_report')}</td><td>{_ci_str(c.get('f1'), pct=False)}</td>"
                f"<td>{_ci_str(c.get('precision'))}</td><td>{_ci_str(c.get('recall'))}</td><td>{_ci_str(c.get('fpr'))}</td>"
                f"<td>{_ci_str(c.get('roc_auc'), pct=False)}</td></tr>"
            )
        out.append(
            "<div class='card'><h2>Phase 4 UEBA 95% Bootstrap Confidence Intervals</h2>"
            "<table><thead><tr><th>Track</th><th>Reproduced</th><th>F1</th><th>Precision</th><th>Recall</th><th>FPR</th><th>ROC-AUC</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            f"<p style='color:#94a3b8;font-size:12px;'>{html.escape(bc.get('method', ''))}</p></div>"
        )
    return "\n".join(out)


def build_evidence_sections_text(summary: Dict[str, Any]) -> List[Tuple[str, bool]]:
    p2 = summary["phases"]["phase2"]
    p4 = summary["phases"]["phase4"]
    lines: List[Tuple[str, bool]] = [("MODEL COMPARISON & STATISTICAL EVIDENCE", True)]
    comp = p2.get("model_comparison") or []
    if comp:
        lines.append(("Phase 2 - same grouped test split, thresholds chosen on validation only", True))
        lines.append((f"{'Model':<34}{'Acc':>9}{'Recall':>10}{'FPR':>8}{'FP':>6}{'FN':>5}", False))
        for r in comp:
            lines.append((f"{r['model'][:33]:<34}{_pct(r['test_accuracy']):>9}{_pct(r['test_attack_recall'],2):>10}{_pct(r['test_fpr']):>8}{r['test_fp']:>6}{r['test_fn']:>5}", False))
        lines.append(("Hybrid chosen by recall-first rule on validation; XGBoost alone has lower test FPR.", False))
    op = p2.get("operating_point_analysis")
    if op:
        lines.append(("Phase 2 hybrid 95% bootstrap CIs (frozen models re-scored)", True))
        lines.append((f"reproduced_matches_report={op.get('reproduction_matches_report')}", False))
        for k, v in op.get("bootstrap_ci_hybrid_test", {}).items():
            lines.append((f"  {k:<22}{_ci_str(v)}", False))
        lines.append(("Base-rate analysis (expected precision at prevalence)", True))
        for r in op.get("base_rate_table", []):
            lines.append((f"  prev {r['prevalence']*100:>5g}%  {r['model'][:20]:<21} precision {_pct(r['expected_precision']):>8}  FP/100k {r['false_alerts_per_100k_flows']:>8,.0f}", False))
    bc = p4.get("bootstrap_ci")
    if bc:
        lines.append(("Phase 4 UEBA 95% bootstrap CIs", True))
        for track, block in bc.get("tracks", {}).items():
            c = block.get("ci", {})
            lines.append((f"  {track} (reproduced={block.get('reproduction_matches_report')})", False))
            lines.append((f"    F1 {_ci_str(c.get('f1'), pct=False)}  Recall {_ci_str(c.get('recall'))}", False))
            lines.append((f"    FPR {_ci_str(c.get('fpr'))}  AUC {_ci_str(c.get('roc_auc'), pct=False)}", False))
    if len(lines) == 1:
        lines.append(("No comparison / CI artifacts found yet.", False))
    return lines


def render_html_and_pdf(summary: Dict[str, Any], out_png: Path, out_html: Path, out_pdf: Path) -> None:
    rows = "".join(
        f"<tr><td><strong>{html.escape(c['phase'])}</strong></td>"
        f"<td>{html.escape(c['check'])}</td>"
        f"<td><span class='st st-{c['status'].lower()}'>{c['status']}</span></td>"
        f"<td>{'' if c['latency_ms'] is None else str(c['latency_ms']) + ' ms'}</td>"
        f"<td>{html.escape(c['detail'])}</td></tr>"
        for c in summary["checks"]
    )
    b64 = base64.b64encode(out_png.read_bytes()).decode("ascii") if out_png.exists() else ""
    cc = summary["check_counts"]
    extra_html = build_evidence_sections_html(summary)
    html_doc = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>Sentinel-AI Phase 7 Verification Scorecard</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#070d19; color:#e2e8f0; margin:0; padding:26px; }}
  .wrap {{ max-width:1240px; margin:0 auto; }}
  .card {{ background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:18px; margin-bottom:18px; }}
  h1, h2 {{ margin-top:0; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:18px; }}
  .kpi-val {{ font-size:28px; font-weight:700; color:#38bdf8; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th, td {{ border-bottom:1px solid #1e293b; padding:9px 10px; text-align:left; vertical-align:top; }}
  th {{ color:#93c5fd; }}
  .st {{ padding:3px 9px; border-radius:999px; font-weight:700; font-size:11px; }}
  .st-pass {{ background:#14532d; color:#bbf7d0; }}
  .st-warn {{ background:#78350f; color:#fde68a; }}
  .st-fail {{ background:#7f1d1d; color:#fecaca; }}
</style></head>
<body><div class="wrap">
  <h1>Sentinel-AI Phase 7 — Complete 7-Module E2E Verification Scorecard</h1>
  <p style="color:#94a3b8;">Evaluated UTC: <code>{html.escape(summary['generated_utc'])}</code> | Total Wall Time: <code>{summary['total_eval_seconds']}s</code></p>
  <div class="kpis">
    <div class="card"><div>Passed Checks</div><div class="kpi-val" style="color:#22c55e;">{cc['PASS']}</div></div>
    <div class="card"><div>Honest Limitation Flags</div><div class="kpi-val" style="color:#f59e0b;">{cc['WARN']}</div></div>
    <div class="card"><div>Failed Checks</div><div class="kpi-val" style="color:{'#ef4444' if cc['FAIL'] else '#22c55e'};">{cc['FAIL']}</div></div>
    <div class="card"><div>Overall Readiness</div><div class="kpi-val">{html.escape(summary['verdict'])}</div></div>
  </div>
  <div class="card"><h2>Benchmark & Latency Charts</h2><img style="width:100%;border-radius:8px;" src="data:image/png;base64,{b64}" /></div>
  <div class="card"><h2>Detailed 7-Phase Verification Matrix</h2>
    <table><thead><tr><th>Phase</th><th>Verification Check</th><th>Status</th><th>Latency</th><th>Observed Evidence</th></tr></thead><tbody>{rows}</tbody></table>
  </div>
  {extra_html}
</div></body></html>"""
    out_html.write_text(html_doc, encoding="utf-8")

    # 2-page formal PDF
    plt.rcParams.update({"figure.facecolor": "#ffffff", "axes.facecolor": "#ffffff", "text.color": "#0f172a"})
    with PdfPages(out_pdf) as pdf:
        fig1 = plt.figure(figsize=(8.27, 11.69), dpi=150)
        ax1 = fig1.add_axes([0.06, 0.05, 0.88, 0.90])
        ax1.axis("off")
        ax1.text(0.0, 0.97, "SENTINEL-AI PHASE 7: FINAL 7-MODULE VERIFICATION REPORT", fontsize=13.5, fontweight="bold")
        ax1.text(0.0, 0.945, f"Generated UTC: {summary['generated_utc']}  |  Verdict: {summary['verdict']}  |  PASS={cc['PASS']} WARN={cc['WARN']} FAIL={cc['FAIL']}", fontsize=8.8, color="#475569")
        ax1.plot([0, 1], [0.93, 0.93], color="#0284c7", linewidth=2)
        y = 0.895
        for c in summary["checks"]:
            ax1.text(0.0, y, f"[{c['status']}] {c['phase']} — {c['check']}" + (f" ({c['latency_ms']} ms)" if c["latency_ms"] is not None else ""), fontsize=8.8, fontweight="bold", color="#0f172a")
            det = c["detail"][:105] + ("..." if len(c["detail"]) > 105 else "")
            ax1.text(0.02, y - 0.018, det, fontsize=7.6, color="#475569")
            y -= min(0.044, 0.88 / max(1, len(summary["checks"])))
        pdf.savefig(fig1)
        plt.close(fig1)

        fig2 = plt.figure(figsize=(11.69, 6.2), dpi=150)
        ax2 = fig2.add_axes([0.03, 0.05, 0.94, 0.90])
        ax2.axis("off")
        ax2.imshow(plt.imread(str(out_png)))
        pdf.savefig(fig2)
        plt.close(fig2)

        lines = build_evidence_sections_text(summary)
        fig3 = plt.figure(figsize=(8.27, 11.69), dpi=150)
        ax3 = fig3.add_axes([0.05, 0.04, 0.90, 0.92])
        ax3.axis("off")
        y3 = 0.985
        for ln, bold in lines:
            ax3.text(0.0, y3, ln, fontsize=8.6 if bold else 7.4, fontweight="bold" if bold else "normal",
                     family="monospace" if not bold else None, color="#0f172a")
            y3 -= 0.024 if bold else 0.019
            if y3 < 0.02:
                break
        pdf.savefig(fig3)
        plt.close(fig3)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Sentinel-AI Phase 7 Complete E2E Evaluation.")
    parser.add_argument("--reports-dir", default=str(PHASE7_ROOT / "reports"))
    parser.add_argument("--ready-timeout", type=int, default=420, help="Seconds to wait for the Docker/ELK stack to become healthy (default 420).")
    parser.add_argument("--no-wait", action="store_true", help="Skip the readiness gate (not recommended).")
    args = parser.parse_args()

    out_dir = Path(args.reports_dir)
    history_dir = out_dir / "history"
    history_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    t_start = time.perf_counter()

    # 0. Readiness gate: never score a stack that is still starting (prevents cold-start false FAILs)
    readiness: Dict[str, Any] = {"ready": True, "skipped": True}
    if not args.no_wait:
        readiness = wait_for_stack_ready(args.ready_timeout)
    if not readiness.get("ready"):
        not_ready = {
            "module": "phase-7-final-e2e-evaluation",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "total_eval_seconds": round(time.perf_counter() - t_start, 2),
            "verdict": "NOT READY (STACK STARTING) - NO CHECKS RUN",
            "readiness": readiness,
            "check_counts": {"PASS": 0, "WARN": 0, "FAIL": 0},
            "checks": [],
            "promoted": False,
        }
        hist_json = history_dir / f"phase7_e2e_{stamp}_NOT_READY.json"
        hist_json.write_text(json.dumps(not_ready, indent=2), encoding="utf-8")
        not_ready["outputs"] = {"history_json": str(hist_json), "json": "(unchanged - last promoted run kept)", "html": "(unchanged)", "pdf": "(unchanged)"}
        print(json.dumps(not_ready, indent=2))
        sys.exit(2)

    # The Phase 6 dashboard caches its snapshot; one built while ES/Kibana were still booting stays
    # degraded until refreshed. Rebuild it once now that the stack is confirmed ready.
    r_ref, ref_ms, ref_err = timed_http("GET", "http://127.0.0.1:8080/api/snapshot?refresh=1", timeout=90)
    readiness["dashboard_snapshot_refresh"] = {
        "http": r_ref.status_code if r_ref is not None else ref_err,
        "ms": ref_ms,
    }
    log(f"[phase7] Dashboard snapshot refresh: {readiness['dashboard_snapshot_refresh']}")
    checks: List[Dict[str, Any]] = []
    p1_env = parse_env(PROJECT_ROOT / "phase-1" / "Sentinel AI" / ".env")
    password = p1_env.get("ELASTIC_PASSWORD", "")

    p1_data = evaluate_phase1(checks)
    p2_data = evaluate_phase2(checks)
    p3_data = evaluate_phase3(checks)
    p4_data = evaluate_phase4(checks)
    p5_data = evaluate_phase5(checks)
    p6_data = evaluate_phase6(checks, password)

    counts = {
        "PASS": sum(1 for c in checks if c["status"] == "PASS"),
        "WARN": sum(1 for c in checks if c["status"] == "WARN"),
        "FAIL": sum(1 for c in checks if c["status"] == "FAIL"),
    }
    verdict = "VERIFIED (FYP READY)" if counts["FAIL"] == 0 else "ATTENTION REQUIRED"
    summary = {
        "module": "phase-7-final-e2e-evaluation",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "total_eval_seconds": round(time.perf_counter() - t_start, 2),
        "verdict": verdict,
        "readiness": readiness,
        "check_counts": counts,
        "checks": checks,
        "phases": {
            "phase1": p1_data,
            "phase2": p2_data,
            "phase3": p3_data,
            "phase4": p4_data,
            "phase5": p5_data,
            "phase6": p6_data,
        },
        "promoted": True,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "phase7_e2e_evaluation.json"
    out_png = out_dir / "phase7_evaluation_charts.png"
    out_html = out_dir / "phase7_evaluation_report.html"
    out_pdf = out_dir / "phase7_evaluation_report.pdf"
    hist_json = history_dir / f"phase7_e2e_{stamp}_{'VERIFIED' if counts['FAIL'] == 0 else 'ATTENTION'}.json"

    # History is append-only: every completed run is kept, so one bad run never erases a good one.
    hist_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    render_charts(summary, out_png)
    render_html_and_pdf(summary, out_png, out_html, out_pdf)

    print(
        json.dumps(
            {
                "verdict": verdict,
                "total_eval_seconds": summary["total_eval_seconds"],
                "readiness": readiness,
                "check_counts": counts,
                "checks": checks,
                "outputs": {
                    "json": str(out_json),
                    "history_json": str(hist_json),
                    "png": str(out_png),
                    "html": str(out_html),
                    "pdf": str(out_pdf),
                },
            },
            indent=2,
        )
    )
    if counts["FAIL"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
