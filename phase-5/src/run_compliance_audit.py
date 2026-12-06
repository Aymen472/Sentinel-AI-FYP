"""CLI runner for Sentinel-AI Phase 5 Automated Compliance Auditing."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

SRC_DIR = Path(__file__).resolve().parent
PHASE5_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from compliance_engine import build_es_documents, evaluate_compliance, render_reports  # noqa: E402
from evidence_collector import (  # noqa: E402
    collect_all_evidence,
    discover_project_dirs,
    resolve_es_credentials,
    resolve_es_user,
)


def push_to_elasticsearch(
    es_url: str,
    es_docs: Dict[str, List[Dict[str, Any]]],
    phase1_dir: Optional[Path],
) -> Dict[str, Any]:
    """Bulk-index compliance controls and summary snapshot into Elasticsearch with verified TLS."""
    password, ca_path = resolve_es_credentials(phase1_dir)
    if not password:
        raise RuntimeError("ELASTIC_PASSWORD not found. Set env var or provide --phase1-dir with .env.")
    if not ca_path or not ca_path.exists():
        raise FileNotFoundError("elasticsearch-ca.pem not found. Provide --phase1-dir or ES_CA_PATH.")

    lines: List[str] = []
    for doc in es_docs["controls"]:
        lines.append(json.dumps({"index": {"_index": "sentinel-compliance-controls"}}))
        lines.append(json.dumps(doc))
    for doc in es_docs["summary"]:
        lines.append(json.dumps({"index": {"_index": "sentinel-compliance-summary"}}))
        lines.append(json.dumps(doc))

    payload = "\n".join(lines) + "\n"
    resp = requests.post(
        f"{es_url.rstrip('/')}/_bulk",
        data=payload.encode("utf-8"),
        headers={"Content-Type": "application/x-ndjson"},
        auth=(resolve_es_user(phase1_dir)[0], password),
        verify=str(ca_path),
        timeout=30,
    )
    resp.raise_for_status()
    body = resp.json()
    return {
        "indexed_controls": len(es_docs["controls"]),
        "indexed_summary": len(es_docs["summary"]),
        "errors": bool(body.get("errors", False)),
        "took_ms": body.get("took"),
    }


def run_audit(
    catalog_path: Path = PHASE5_ROOT / "config" / "controls_catalog.json",
    manual_csv: Path = PHASE5_ROOT / "data" / "manual_evidence.csv",
    phase1_dir: Optional[Path] = None,
    phase3_dir: Optional[Path] = None,
    phase4_dir: Optional[Path] = None,
    es_url: str = os.environ.get("ELASTICSEARCH_URL", "https://127.0.0.1:9200"),
    kibana_url: str = os.environ.get("KIBANA_URL", "https://127.0.0.1:5601"),
    out_dir: Path = PHASE5_ROOT / "reports",
    push_es: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    collected = collect_all_evidence(
        phase1_dir=phase1_dir,
        phase3_dir=phase3_dir,
        phase4_dir=phase4_dir,
        es_url=es_url,
        kibana_url=kibana_url,
    )
    res = evaluate_compliance(catalog_path, manual_csv, collected)
    results_df = res["results_df"]
    summary = res["summary"]
    render_reports(results_df, summary, out_dir)

    es_docs = build_es_documents(results_df, summary)
    if dry_run or not push_es:
        jsonl_path = out_dir / "sample_es_compliance_docs.jsonl"
        with open(jsonl_path, "w", encoding="utf-8") as fh:
            for idx_name, docs in (
                ("sentinel-compliance-controls", es_docs["controls"]),
                ("sentinel-compliance-summary", es_docs["summary"]),
            ):
                for d in docs:
                    fh.write(json.dumps({"_index": idx_name, "document": d}) + "\n")
        summary["es_dry_run_jsonl"] = str(jsonl_path)

    if push_es:
        dirs = discover_project_dirs(phase1_dir, phase3_dir, phase4_dir)
        summary["elasticsearch_push"] = push_to_elasticsearch(es_url, es_docs, dirs["phase1"])

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Sentinel-AI Phase 5 Compliance Audit.")
    parser.add_argument("--catalog", type=Path, default=PHASE5_ROOT / "config" / "controls_catalog.json")
    parser.add_argument("--manual-csv", type=Path, default=PHASE5_ROOT / "data" / "manual_evidence.csv")
    parser.add_argument("--phase1-dir", type=Path, default=None)
    parser.add_argument("--phase3-dir", type=Path, default=None)
    parser.add_argument("--phase4-dir", type=Path, default=None)
    parser.add_argument("--es-url", default=os.environ.get("ELASTICSEARCH_URL", "https://127.0.0.1:9200"))
    parser.add_argument("--kibana-url", default=os.environ.get("KIBANA_URL", "https://127.0.0.1:5601"))
    parser.add_argument("--out-dir", type=Path, default=PHASE5_ROOT / "reports")
    parser.add_argument("--push-es", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    summary = run_audit(
        catalog_path=args.catalog,
        manual_csv=args.manual_csv,
        phase1_dir=args.phase1_dir,
        phase3_dir=args.phase3_dir,
        phase4_dir=args.phase4_dir,
        es_url=args.es_url,
        kibana_url=args.kibana_url,
        out_dir=args.out_dir,
        push_es=args.push_es,
        dry_run=args.dry_run,
    )
    print(
        json.dumps(
            {
                "posture_band": summary["posture_band"],
                "overall": summary["overall"],
                "status_counts": summary["status_counts"],
                "source_counts": summary["source_counts"],
                "gaps_count": summary["gaps_count"],
                "es_dry_run_jsonl": summary.get("es_dry_run_jsonl"),
                "elasticsearch_push": summary.get("elasticsearch_push"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
