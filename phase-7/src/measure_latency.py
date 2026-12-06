"""Sentinel-AI end-to-end latency measurement (no detection logic is changed).

Measures, over repeated runs:
  1. Phase 3 API inference latency per flow      (inference_ms reported by the receiver)
  2. Phase 3 flow -> ES indexed latency per flow  (e2e_ms: POST /flow -> API inference -> ES index ack)
     plus the ES indexing overhead (e2e_ms - inference_ms). Documents become searchable within the
     index refresh interval (1 s default) after the ack.
  3. Phase 4 UEBA batch scoring wall time        (`run_elk_pipeline.py --mode batch --dry-run`, 30 sessions)
  4. Phase 6 dashboard snapshot time             (GET /api/snapshot?refresh=1 -> live ES collection + reports)

Phase 3 uses the same standalone CICIDS-contract replay as verify_all_phases.ps1 (test docs are tagged
`sentinel.test_run=true` with a batch id). Phase 4 runs in --dry-run mode (nothing is written to ES).

Usage:
  phase-6\\.venv-phase6\\Scripts\\python.exe phase-7\\src\\measure_latency.py [--flows 20] [--p4-runs 5] [--snapshot-runs 20]
Output: phase-7/reports/latency_<UTC stamp>.json (median, p95, min, max, count per metric).
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import requests

PHASE7_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = PHASE7_ROOT.parent
P2_PY = PROJECT_ROOT / "phase-2" / "sentinel-ai-ml" / ".venv-team" / "Scripts" / "python.exe"
P3_DIR = PROJECT_ROOT / "phase-3" / "sentinel-ai-inference"
P4_PY = PROJECT_ROOT / "phase-4" / ".venv-phase4" / "Scripts" / "python.exe"
P4_PIPELINE = PROJECT_ROOT / "phase-4" / "src" / "run_elk_pipeline.py"
DASHBOARD = "http://127.0.0.1:8080"


def stats(values: List[float]) -> Dict[str, Any]:
    vals = sorted(float(v) for v in values)
    if not vals:
        return {"count": 0}
    rank = max(1, math.ceil(0.95 * len(vals)))  # nearest-rank p95
    return {
        "count": len(vals),
        "median_ms": round(statistics.median(vals), 2),
        "p95_ms": round(vals[rank - 1], 2),
        "min_ms": round(vals[0], 2),
        "max_ms": round(vals[-1], 2),
        "mean_ms": round(statistics.fmean(vals), 2),
    }


def measure_phase3(flows: int) -> Dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(P2_PY), str(P3_DIR / "replay_e2e_test.py"), "--standalone", "--count", str(flows)],
        capture_output=True, text=True, timeout=600,
    )
    wall_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        return {"error": f"replay exited {proc.returncode}", "stderr_tail": proc.stderr[-800:]}
    rep = json.loads((P3_DIR / "reports" / "phase3_live_e2e_report.json").read_text(encoding="utf-8"))
    samples = rep.get("sample_predictions", [])
    inf = [float(s["inference_ms"]) for s in samples]
    e2e = [float(s["e2e_ms"]) for s in samples]
    summ = rep.get("summary", {})
    return {
        "test_batch_id": rep.get("test_batch_id"),
        "flows": len(samples),
        "correct": {"benign": f"{summ.get('benign_predicted_benign')}/{summ.get('benign_count')}",
                    "attack": f"{summ.get('attack_detected')}/{summ.get('attack_count')}"},
        "es_retrieved": rep.get("elasticsearch_verification", {}).get("retrieved_count"),
        "api_inference": stats(inf),
        "flow_to_es_indexed": stats(e2e),
        "es_index_overhead": stats([b - a for a, b in zip(inf, e2e)]),
        "replay_wall_ms_incl_startup": round(wall_ms, 2),
    }


def measure_phase4(runs: int) -> Dict[str, Any]:
    times, outcomes = [], []
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run([str(P4_PY), str(P4_PIPELINE), "--mode", "batch", "--dry-run"],
                              capture_output=True, text=True, timeout=180)
        times.append((time.perf_counter() - t0) * 1000.0)
        j = json.loads(proc.stdout) if proc.returncode == 0 else {}
        outcomes.append(f"{j.get('total_scored')}/{j.get('alerts_triggered')}")
    return {"batch_dry_run_wall_incl_python_startup": stats(times),
            "scored_alerts_per_run": outcomes,
            "all_runs_30_14": all(o == "30/14" for o in outcomes)}


def _poll_health(stop: threading.Event, out: List[Dict[str, Any]], interval_s: float = 0.5) -> None:
    """Hit /health continuously (as the Docker healthcheck would) while refreshes run."""
    while not stop.is_set():
        t0 = time.perf_counter()
        try:
            r = requests.get(f"{DASHBOARD}/health", timeout=5)
            out.append({"code": r.status_code, "ms": (time.perf_counter() - t0) * 1000.0,
                        "refreshing": bool(r.json().get("refreshing"))})
        except Exception as exc:  # timeout / connection error counts as a failed probe
            out.append({"code": 0, "ms": (time.perf_counter() - t0) * 1000.0, "error": type(exc).__name__})
        stop.wait(interval_s)


def measure_snapshot(runs: int) -> Dict[str, Any]:
    fresh, cached, codes, fresh_flags = [], [], [], []
    probes: List[Dict[str, Any]] = []
    stop = threading.Event()
    poller = threading.Thread(target=_poll_health, args=(stop, probes), daemon=True)
    poller.start()
    try:
        for _ in range(runs):
            t0 = time.perf_counter()
            r = requests.get(f"{DASHBOARD}/api/snapshot?refresh=1", timeout=180)
            fresh.append((time.perf_counter() - t0) * 1000.0)
            codes.append(r.status_code)
            try:
                fresh_flags.append(bool(r.json().get("refresh_status", {}).get("fresh", True)))
            except ValueError:
                fresh_flags.append(False)
            t1 = time.perf_counter()
            requests.get(f"{DASHBOARD}/api/snapshot", timeout=60)
            cached.append((time.perf_counter() - t1) * 1000.0)
    finally:
        stop.set()
        poller.join(timeout=10)
    return {"refresh_snapshot": stats(fresh), "cached_snapshot": stats(cached),
            "http_ok": all(c == 200 for c in codes),
            "refreshes_fresh_within_wait_budget": f"{sum(fresh_flags)}/{len(fresh_flags)}",
            "health_during_refresh": {
                "probes": len(probes),
                "http_200": sum(1 for p in probes if p["code"] == 200),
                "non_200_or_error": sum(1 for p in probes if p["code"] != 200),
                "probes_seen_while_refreshing": sum(1 for p in probes if p.get("refreshing")),
                "latency": stats([p["ms"] for p in probes]),
            }}


def main() -> None:
    ap = argparse.ArgumentParser(description="Measure Sentinel-AI end-to-end latency.")
    ap.add_argument("--flows", type=int, default=20, help="Phase 3 replay flows (half benign, half attack)")
    ap.add_argument("--p4-runs", type=int, default=5, help="Phase 4 dry-run repetitions")
    ap.add_argument("--snapshot-runs", type=int, default=20, help="Dashboard snapshot repetitions")
    args = ap.parse_args()

    started = datetime.now(timezone.utc)
    result = {
        "module": "phase-7-latency-measurement",
        "generated_utc": started.isoformat(),
        "host_note": "Single Windows 11 workstation, Docker Desktop ELK 9.5.2; numbers are for this host only.",
        "phase3": measure_phase3(args.flows),
        "phase4": measure_phase4(args.p4_runs),
        "phase6": measure_snapshot(args.snapshot_runs),
    }
    out = PHASE7_ROOT / "reports" / f"latency_{started.strftime('%Y%m%dT%H%M%SZ')}.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"\nWritten: {out}")


if __name__ == "__main__":
    main()
