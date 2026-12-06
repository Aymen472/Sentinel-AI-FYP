"""CLI runner for Phase 6 executive snapshot aggregation, report generation & ES push."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import requests
from aggregator import PHASE6_ROOT, collect_unified_snapshot, discover_paths, load_elastic_credentials
from report_generator import generate_all_reports


def push_executive_snapshot_to_es(snapshot: dict, es_url: str, ca_path: Path, auth: tuple) -> dict:
    """Index executive summary snapshot into sentinel-executive-reports over verified HTTPS."""
    doc = {
        "@timestamp": snapshot["metadata"]["generated_utc"],
        "event": {
            "kind": "metric",
            "category": "configuration",
            "dataset": "sentinel.executive_summary",
        },
        "sentinel_executive": {
            "module": snapshot["metadata"]["module"],
            "runtime_mode": snapshot["metadata"]["runtime_mode"],
            "total_telemetry_events": snapshot["platform_health"]["total_telemetry_events"],
            "ml_alerts_total": snapshot["network_detection"]["total_docs"],
            "ml_attack_count": snapshot["network_detection"]["prediction_counts"].get("ATTACK", 0),
            "insider_sessions_total": snapshot["insider_ueba"]["total_docs"],
            "insider_active_alerts": snapshot["insider_ueba"]["active_alerts_count"],
            "compliance_assessed_pct": snapshot["compliance_posture"]["overall"].get("assessed_compliance_pct"),
            "compliance_conservative_pct": snapshot["compliance_posture"]["overall"].get("conservative_readiness_pct"),
            "compliance_coverage_pct": snapshot["compliance_posture"]["overall"].get("evidence_coverage_pct"),
            "posture_band": snapshot["compliance_posture"].get("posture_band"),
        },
    }
    resp = requests.post(
        f"{es_url.rstrip('/')}/sentinel-executive-reports/_doc",
        auth=auth,
        verify=str(ca_path),
        json=doc,
        timeout=15,
    )
    resp.raise_for_status()
    body = resp.json()
    return {
        "index": body.get("_index"),
        "id": body.get("_id"),
        "result": body.get("result"),
        "errors": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Sentinel-AI Phase 6 executive reports.")
    parser.add_argument("--es-url", default=None, help="Override Elasticsearch URL")
    parser.add_argument("--kibana-url", default=None, help="Override Kibana URL")
    parser.add_argument("--output-dir", default=str(PHASE6_ROOT / "reports"), help="Output folder")
    parser.add_argument("--push-es", action="store_true", help="Push executive snapshot to sentinel-executive-reports")
    args = parser.parse_args()

    snapshot = collect_unified_snapshot(es_url=args.es_url, kibana_url=args.kibana_url)
    files = generate_all_reports(snapshot, Path(args.output_dir))

    es_push = None
    if args.push_es:
        paths = discover_paths()
        auth = load_elastic_credentials(paths["phase1"], role="report")
        if paths["ca_path"] and auth[1]:
            es_push = push_executive_snapshot_to_es(snapshot, snapshot["metadata"]["es_url"], paths["ca_path"], auth)
        else:
            es_push = {"errors": True, "reason": "Missing CA cert or ELASTIC_PASSWORD"}

    print(
        json.dumps(
            {
                "generated_utc": snapshot["metadata"]["generated_utc"],
                "es_reachable": snapshot["platform_health"]["es_reachable"],
                "total_telemetry_events": snapshot["platform_health"]["total_telemetry_events"],
                "ml_alerts_total": snapshot["network_detection"]["total_docs"],
                "insider_alerts_total": snapshot["insider_ueba"]["total_docs"],
                "compliance_overall": snapshot["compliance_posture"]["overall"],
                "generated_files": files,
                "elasticsearch_push": es_push,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
