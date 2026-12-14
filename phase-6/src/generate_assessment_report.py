"""CLI + library entry point: Sentinel-AI Professional Cybersecurity Assessment & AI Auditing Report.

Examples (inside the dashboard container, or any Python env with the Phase 6 requirements):
    python src/generate_assessment_report.py --range 24h
    python src/generate_assessment_report.py --range 7d
    python src/generate_assessment_report.py --start "2026-12-10 09:00" --end "2026-12-13 18:00"   # local time (PKT)
Quick ranges: 15m, 1h, 24h, 7d, 30d, 90d. Output: reports/assessments/<report_id>.pdf (+ .json data file).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from aggregator import PHASE6_ROOT  # noqa: E402
from assessment_data import QUICK_RANGES, RangeError, collect_report_data, report_data_json  # noqa: E402
from assessment_pdf import render_pdf  # noqa: E402

OUT_DIR = Path(os.environ.get("SENTINEL_ASSESSMENT_DIR", str(PHASE6_ROOT / "reports" / "assessments")))
KEEP_LATEST = int(os.environ.get("SENTINEL_ASSESSMENT_KEEP", "30"))


def _prune(out_dir: Path) -> None:
    pdfs = sorted(out_dir.glob("SAI-AR-*.pdf"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in pdfs[KEEP_LATEST:]:
        for ext in (".pdf", ".json"):
            try:
                old.with_suffix(ext).unlink()
            except OSError:
                pass


def generate(range_key: str = "24h", start: Optional[str] = None, end: Optional[str] = None,
             out_dir: Optional[Path] = None, write_files: bool = True, ai: bool = True) -> Dict[str, Any]:
    t0 = time.monotonic()
    d = collect_report_data(range_key, start, end)
    d["ai_enabled"] = bool(ai)
    pdf = render_pdf(d)
    result: Dict[str, Any] = {
        "report_id": d["report_id"], "range": d["range"]["label"], "pdf_bytes": pdf,
        "sha256": hashlib.sha256(pdf).hexdigest(), "seconds": round(time.monotonic() - t0, 1),
        "threat_level": d["threat_level"]["level"], "es_errors": d["es_errors"],
    }
    if write_files:
        od = out_dir or OUT_DIR
        od.mkdir(parents=True, exist_ok=True)
        pdf_path = od / f"{d['report_id']}.pdf"
        pdf_path.write_bytes(pdf)
        (od / f"{d['report_id']}.json").write_text(report_data_json(d), encoding="utf-8")
        result["pdf_path"] = str(pdf_path)
        _prune(od)
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate the Sentinel-AI Cybersecurity Assessment & AI Auditing Report (PDF)")
    ap.add_argument("--range", default="24h", help=f"quick range: {', '.join(QUICK_RANGES)} (default 24h); ignored with --start/--end")
    ap.add_argument("--start", help="custom absolute start (ISO, e.g. 2026-12-10T09:00; no offset = local PKT)")
    ap.add_argument("--end", help="custom absolute end")
    ap.add_argument("--no-ai", action="store_true", help="skip the local LLM explanations (fast mode, ~10-20 s)")
    ap.add_argument("--out", help="output directory (default reports/assessments)")
    a = ap.parse_args()
    key = "custom" if (a.start or a.end) else a.range
    try:
        r = generate(key, a.start, a.end, Path(a.out) if a.out else None, ai=not a.no_ai)
    except RangeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    r.pop("pdf_bytes", None)
    print(json.dumps(r, indent=2))
    return 0 if not r["es_errors"] else 1


if __name__ == "__main__":
    sys.exit(main())
