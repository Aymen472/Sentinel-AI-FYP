"""End-to-end replay test: Phase 2 Hybrid API (8000) -> Flow Receiver (8001) -> Elasticsearch."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
import requests

INFERENCE_DIR = Path(__file__).resolve().parent
if str(INFERENCE_DIR) not in sys.path:
    sys.path.insert(0, str(INFERENCE_DIR))

from app import discover_phase2_dir  # noqa: E402
from flow_feature_map import CICIDS_FEATURES  # noqa: E402
from live_flow_receiver import find_phase1_dir, resolve_es_auth_and_ca  # noqa: E402


def wait_for_health(url: str, timeout_sec: float = 90.0) -> Dict[str, Any]:
    deadline = time.time() + timeout_sec
    last_err = None
    while time.time() < deadline:
        try:
            r = requests.get(f"{url.rstrip('/')}/health", timeout=3)
            if r.status_code == 200:
                return r.json()
        except Exception as exc:
            last_err = exc
        time.sleep(0.5)
    raise TimeoutError(f"Service at {url} did not become healthy within {timeout_sec}s: {last_err}")


def sample_balanced_flows(csv_path: Path, count: int) -> pd.DataFrame:
    """Sample half BENIGN and half diverse ATTACK rows from cicids_dev.csv (read-only)."""
    df = pd.read_csv(csv_path, low_memory=False)
    n_benign = count // 2
    n_attack = count - n_benign

    benign_df = df[df["Label"] == "BENIGN"].sample(n=min(n_benign, (df["Label"] == "BENIGN").sum()), random_state=42)

    attacks = df[df["Label"] != "BENIGN"]
    attack_families = sorted(attacks["Label"].unique().tolist())
    picked_parts: List[pd.DataFrame] = []
    idx = 0
    while sum(len(p) for p in picked_parts) < n_attack and idx < len(attack_families) * 3:
        fam = attack_families[idx % len(attack_families)]
        fam_rows = attacks[attacks["Label"] == fam]
        offset = idx // len(attack_families)
        if offset < len(fam_rows):
            picked_parts.append(fam_rows.iloc[[offset]])
        idx += 1
    attack_df = pd.concat(picked_parts, ignore_index=True).head(n_attack)
    return pd.concat([benign_df, attack_df], ignore_index=True)


def run_e2e(
    count: int = 20,
    standalone: bool = True,
    api_url: str = "http://127.0.0.1:8000",
    receiver_url: str = "http://127.0.0.1:8001",
    es_url: str = "https://127.0.0.1:9200",
    es_index: str = "sentinel-ml-alerts",
    dry_run: bool = False,
    phase1_dir: Optional[Path] = None,
    phase2_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    p2_dir = discover_phase2_dir(phase2_dir)
    p1_dir = find_phase1_dir(phase1_dir)
    csv_path = p2_dir / "data" / "cicids_dev.csv"
    if not csv_path.exists():
        raise FileNotFoundError(f"Development CSV not found: {csv_path}")

    sample_df = sample_balanced_flows(csv_path, count)
    batch_id = f"p3-e2e-{uuid.uuid4().hex[:10]}"

    procs: List[subprocess.Popen] = []
    try:
        if standalone:
            env = os.environ.copy()
            env["PHASE2_ML_DIR"] = str(p2_dir)
            api_proc = subprocess.Popen(
                [sys.executable, str(INFERENCE_DIR / "app.py")],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            procs.append(api_proc)
            api_health = wait_for_health(api_url, timeout_sec=120.0)

            recv_cmd = [
                sys.executable,
                str(INFERENCE_DIR / "live_flow_receiver.py"),
                "--api-url",
                api_url,
                "--es-url",
                es_url,
                "--index",
                es_index,
            ]
            if p1_dir:
                recv_cmd.extend(["--phase1-dir", str(p1_dir)])
            if dry_run:
                recv_cmd.append("--dry-run")

            recv_proc = subprocess.Popen(recv_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            procs.append(recv_proc)
            recv_health = wait_for_health(receiver_url, timeout_sec=30.0)
        else:
            api_health = wait_for_health(api_url, timeout_sec=10.0)
            recv_health = wait_for_health(receiver_url, timeout_sec=10.0)

        # Verify snake_case CICFlowMeter alias mapping works via /predict
        snake_probe = {
            "src_port": 54321,
            "dst_port": 443,
            "protocol": 6,
            "flow_duration": 150000,
            "tot_fwd_pkts": 4,
            "tot_bwd_pkts": 3,
        }
        snake_resp = requests.post(f"{api_url}/predict", json=snake_probe, timeout=15)
        snake_resp.raise_for_status()
        snake_json = snake_resp.json()

        results: List[Dict[str, Any]] = []
        inf_times: List[float] = []
        e2e_times: List[float] = []

        for idx, row in sample_df.iterrows():
            feat_dict = {}
            for col in CICIDS_FEATURES:
                val = row[col]
                feat_dict[col] = 0.0 if pd.isna(val) or not np.isfinite(float(val)) else float(val)

            payload = {
                "source_ip": str(row.get("Source IP", "192.0.2.10")),
                "destination_ip": str(row.get("Destination IP", "198.51.100.20")),
                "capture_file": "cicids_dev_e2e_replay",
                "dataset": "cicids2017_phase3_replay",
                "flow_id": f"{batch_id}-{idx:03d}",
                "test_run": True,
                "test_batch_id": batch_id,
                "ground_truth_label": str(row["Label"]),
                "features": feat_dict,
            }
            resp = requests.post(f"{receiver_url}/flow", json=payload, timeout=30)
            resp.raise_for_status()
            item = resp.json()
            inf_times.append(float(item.get("inference_ms") or 0.0))
            e2e_times.append(float(item.get("e2e_ms") or 0.0))
            results.append(
                {
                    "flow_id": item["flow_id"],
                    "ground_truth": str(row["Label"]),
                    "prediction": item["prediction"],
                    "attack_score": item["attack_score"],
                    "risk_score": item["risk_score"],
                    "severity": item["severity"],
                    "family_hypothesis": item["family_hypothesis"],
                    "inference_ms": item["inference_ms"],
                    "e2e_ms": item["e2e_ms"],
                }
            )

        es_verified = {"checked": False, "retrieved_count": 0}
        if not dry_run:
            auth, ca_path = resolve_es_auth_and_ca(p1_dir)
            if auth and ca_path:
                requests.post(
                    f"{es_url.rstrip('/')}/{es_index}/_refresh",
                    auth=auth,
                    verify=str(ca_path),
                    timeout=15,
                )
                search_resp = requests.post(
                    f"{es_url.rstrip('/')}/{es_index}/_search",
                    json={
                        "size": count + 20,
                        "query": {"match_phrase": {"sentinel.test_batch_id": batch_id}},
                    },
                    auth=auth,
                    verify=str(ca_path),
                    timeout=15,
                )
                search_resp.raise_for_status()
                hits = search_resp.json().get("hits", {}).get("hits", [])
                es_verified = {
                    "checked": True,
                    "index": es_index,
                    "test_batch_id": batch_id,
                    "retrieved_count": len(hits),
                }

        benign_rows = [r for r in results if r["ground_truth"] == "BENIGN"]
        attack_rows = [r for r in results if r["ground_truth"] != "BENIGN"]
        benign_correct = sum(1 for r in benign_rows if r["prediction"] == "BENIGN")
        attack_detected = sum(1 for r in attack_rows if r["prediction"] == "ATTACK")

        report = {
            "test_batch_id": batch_id,
            "dry_run": dry_run,
            "api_health": api_health,
            "receiver_health": recv_health,
            "snake_case_mapper_check": {
                "input_format": snake_json["feature_mapping"]["input_format"],
                "mapped_count": snake_json["feature_mapping"]["mapped_count"],
                "prediction": snake_json["prediction"],
            },
            "summary": {
                "total_replayed": len(results),
                "benign_count": len(benign_rows),
                "benign_predicted_benign": benign_correct,
                "attack_count": len(attack_rows),
                "attack_detected": attack_detected,
                "api_inference_median_ms": round(float(np.median(inf_times)), 2),
                "api_inference_p95_ms": round(float(np.percentile(inf_times, 95)), 2),
                "e2e_median_ms": round(float(np.median(e2e_times)), 2),
                "e2e_p95_ms": round(float(np.percentile(e2e_times, 95)), 2),
            },
            "elasticsearch_verification": es_verified,
            "sample_predictions": results,
        }

        out_path = INFERENCE_DIR / "reports" / "phase3_live_e2e_report.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return report
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 3 E2E replay test.")
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--standalone", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--es-url", default="https://127.0.0.1:9200")
    parser.add_argument("--index", default="sentinel-ml-alerts")
    parser.add_argument("--phase1-dir", type=Path, default=None)
    parser.add_argument("--phase2-dir", type=Path, default=None)
    args = parser.parse_args()

    rep = run_e2e(
        count=args.count,
        standalone=args.standalone,
        dry_run=args.dry_run,
        es_url=args.es_url,
        es_index=args.index,
        phase1_dir=args.phase1_dir,
        phase2_dir=args.phase2_dir,
    )
    print(
        json.dumps(
            {
                "test_batch_id": rep["test_batch_id"],
                "api_feature_count": rep["api_health"]["feature_count"],
                "snake_case_mapper_check": rep["snake_case_mapper_check"],
                "summary": rep["summary"],
                "elasticsearch_verification": rep["elasticsearch_verification"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
