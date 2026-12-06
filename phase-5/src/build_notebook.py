"""Generate the clean, reproducible Phase 5 Compliance Auditing Jupyter notebook."""

from __future__ import annotations

from pathlib import Path
import nbformat as nbf

PHASE5_ROOT = Path(__file__).resolve().parents[1]


def build_notebook(out_path: Path) -> None:
    nb = nbf.v4.new_notebook()
    cells = []

    cells.append(
        nbf.v4.new_markdown_cell(
            """# Sentinel-AI Phase 5 — Automated Compliance Auditing (NIST CSF 2.0 & ISO/IEC 27001:2022)

**Pipeline:** `Security Evidence (Real Config/ELK Probes + Read-Only manual_evidence.csv) -> Official 30-Control Mapping -> Gap Analysis -> 5 Compliance Statuses -> Dual Readiness Scoring -> HTML/Markdown/ES Reports`

### Key Design Principles
1. **Zero Fabricated Scores:** `data/manual_evidence.csv` is **strictly read-only** (never overwritten with random `0/1` values). Unreviewed manual controls remain honestly labeled `Insufficient evidence`.
2. **Real Automated Probes:** `src/evidence_collector.py` inspects Phase 1 (`elasticsearch.yml`, `logstash.conf`, `docker-compose.yml`, `.gitignore`, certificates), Phase 4 (`model_manifest.json`, `insider_model_bundle.pkl`), and live ELK endpoints over verified TLS (`elasticsearch-ca.pem`).
3. **5 Official Statuses:** `Compliant`, `Partially compliant`, `Non-compliant`, `Insufficient evidence`, and `Not applicable`.
4. **Dual Metrics:** Reports both **Assessed Compliance %** (verified controls only) and **Conservative Readiness %** (unassessed = 0%) alongside **Evidence Coverage %**."""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """import json
import sys
from pathlib import Path

import pandas as pd
import yaml
from IPython.display import Image, display

ROOT = Path.cwd()
if not (ROOT / "config").exists():
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT / "src"))

from compliance_engine import evaluate_compliance
from evidence_collector import collect_all_evidence

print("Python:", sys.version.split()[0], "| pandas:", pd.__version__, "| PyYAML:", yaml.__version__)

summary = json.loads((ROOT / "reports" / "compliance_summary.json").read_text(encoding="utf-8"))
results_df = pd.read_csv(ROOT / "reports" / "compliance_audit_results.csv")

print("\\nPosture Band:", summary["posture_band"])
print("Overall Metrics:", json.dumps(summary["overall"], indent=2))
print("Status Counts:", json.dumps(summary["status_counts"], indent=2))
print("Source Counts:", json.dumps(summary["source_counts"], indent=2))"""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """fw_df = pd.DataFrame(summary["framework_scores"]).T
fn_df = pd.DataFrame(summary["function_scores"]).T

print("=== Framework-Wise Posture ===")
display(fw_df)

print("\\n=== NIST Functions & ISO 27001 Categories ===")
display(fn_df)"""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """gaps_df = pd.DataFrame(summary["prioritized_gaps"])
print(f"=== Prioritized Gaps ({len(gaps_df)} controls) ===")
display(gaps_df[["control_id", "framework", "function", "control", "status", "severity", "source", "remediation"]])"""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """for img in ["status_distribution.png", "framework_scores.png", "function_breakdown.png"]:
    p = ROOT / "reports" / img
    if p.exists():
        display(Image(filename=str(p)))"""
        )
    )

    cells.append(
        nbf.v4.new_markdown_cell(
            """## 5-Status Math Demonstration (In-Memory Using `sample_auditor_filled_evidence.csv`)

This cell demonstrates how `evaluate_compliance()` scores a sample auditor-filled CSV containing all 5 official statuses (`Compliant`, `Partially compliant`, `Non-compliant`, `Insufficient evidence`, and `Not applicable`) without modifying `data/manual_evidence.csv`."""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """collected = collect_all_evidence()
sample_eval = evaluate_compliance(
    ROOT / "config" / "controls_catalog.json",
    ROOT / "data" / "sample_auditor_filled_evidence.csv",
    collected,
)
s_sum = sample_eval["summary"]
print("Sample Posture Band:", s_sum["posture_band"])
print("Sample Overall Metrics:", json.dumps(s_sum["overall"], indent=2))
print("Sample Status Counts:", json.dumps(s_sum["status_counts"], indent=2))"""
        )
    )

    cells.append(
        nbf.v4.new_markdown_cell(
            """## Honest Limitations
- **Automated Assessment Tool, Not Official Certification:** Checks technical configurations, TLS, authentication enforcement, and AI telemetry; organizational, people, and physical controls require human auditor evidence in `data/manual_evidence.csv`.
- **30-Control Representative Subset:** Covers all 6 NIST CSF 2.0 functions and all 4 ISO/IEC 27001:2022 categories at FYP prototype scope rather than all 93 ISO Annex A controls."""
        )
    )

    nb["cells"] = cells
    nb["metadata"]["kernelspec"] = {
        "display_name": "Python 3.9 (.venv-phase5)",
        "language": "python",
        "name": "python3",
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        nbf.write(nb, fh)
    print(f"Wrote notebook: {out_path}")


if __name__ == "__main__":
    build_notebook(PHASE5_ROOT / "compliance_audit.ipynb")
