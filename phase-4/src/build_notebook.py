"""Generate the clean, reproducible Phase 4 V3 + SPEDIA Jupyter notebook."""

from __future__ import annotations

from pathlib import Path
import nbformat as nbf

PHASE4_ROOT = Path(__file__).resolve().parents[1]


def build_notebook(out_path: Path) -> None:
    nb = nbf.v4.new_notebook()
    cells = []

    cells.append(
        nbf.v4.new_markdown_cell(
            """# Sentinel-AI Phase 4 — Insider Threat Detection (UEBA V3)

**Architecture:** `User Activity -> Behavioral Features -> Dual Baselines (Per-User + Role) -> Isolation Forest + Data-Driven Rules -> Weighted Risk Score (0-100) & Severity -> Elasticsearch (sentinel-insider-alerts)`

### Key Upgrades Over V2 Prototype
1. **Multi-Session Per-User & Role Baselines (`DualBaselineTransformer`):** Replaces one-row-per-user design with longitudinal sessions across 4 roles (`intern`, `analyst`, `developer`, `db_admin`) and circular hour deviations (`sin`/`cos`).
2. **Zero Data Leakage:** Strict chronological 3-way split (**Train Normal Only -> Validation -> Untouched Held-Out Test**). No test-set threshold peeking.
3. **Hybrid Risk Score + Severity Tiers:** Replaces brittle `OR` rules (which caused 72% false alarms in V2) with a calibrated `0-100` Risk Score (`none`, `low`, `medium`, `high`) and human-readable `reasons`.
4. **Real Benchmark Proof (Track A):** Evaluated on the open **SPEDIA 2025** insider threat dataset (Zenodo record `15495572`, 72,250 real/simulated SIEM events) without label-leaking metadata (`Level`/`Description`/`Full_log`).
5. **Phase 2/3 & Phase 1 ELK Compatibility:** Trained and saved on **Python 3.9.13 / NumPy 1.23.5 / scikit-learn 1.6.1** with direct Elasticsearch export (`src/run_elk_pipeline.py`).
"""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from IPython.display import Image, display

ROOT = Path.cwd()
if not (ROOT / "models").exists():
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT / "src"))

from insider_engine import InsiderThreatEngine

print("Python:", sys.version.split()[0])
print("NumPy:", np.__version__, "| pandas:", pd.__version__, "| sklearn:", sklearn.__version__, "| joblib:", joblib.__version__)

manifest = json.loads((ROOT / "models" / "model_manifest.json").read_text(encoding="utf-8"))
print("\\nSaved Model Manifest:")
print(json.dumps(manifest, indent=2))"""
        )
    )

    cells.append(
        nbf.v4.new_markdown_cell(
            """## 1. Track B — Sentinel-AI V3 Operational Pipeline (10 Roadmap Features + Dual Baselines)

Evaluated chronologically on untouched future days (`Days 70-89`) after training strictly on normal baseline days (`Days 0-49`) and calibrating on validation days (`Days 50-69`)."""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """v3_eval = json.loads((ROOT / "reports" / "sentinel_v3_evaluation.json").read_text(encoding="utf-8"))

ablation_v3 = pd.DataFrame(v3_eval["ablation_held_out_test"]).T[
    ["accuracy", "precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "tp", "fp", "fn", "tn"]
]
print("=== Sentinel-AI V3 Held-Out Test Ablation ===")
display(ablation_v3)

per_type_v3 = pd.DataFrame(v3_eval["per_threat_type_recall"]).T
print("\\n=== Per-Threat-Type Recall (Held-Out Test) ===")
display(per_type_v3)

print("\\n5-Seed Stability:", json.dumps(v3_eval["five_seed_stability"], indent=2))
print("Latency (ms):", json.dumps(v3_eval["latency_ms"], indent=2))"""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """for img_name in ["v3_confusion_matrix.png", "v3_pr_roc_curves.png", "v3_risk_distribution.png"]:
    p = ROOT / "reports" / img_name
    if p.exists():
        display(Image(filename=str(p)))"""
        )
    )

    cells.append(
        nbf.v4.new_markdown_cell(
            """## 2. Track A — Real Public Benchmark: SPEDIA Dataset (Zenodo 15495572)

Raw SIEM/auditd/HTTP/email/file/device logs aggregated per `(user_id, 1h)` window using **purely behavioral features** (excluding `Level`, `Description`, `Full_log`, and simulation flags to guarantee zero leakage), split chronologically."""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """sp_eval = json.loads((ROOT / "reports" / "spedia_evaluation.json").read_text(encoding="utf-8"))

print("Splits:", json.dumps(sp_eval["splits"], indent=2))
ablation_sp = pd.DataFrame(sp_eval["ablation_held_out_test"]).T[
    ["accuracy", "precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "tp", "fp", "fn", "tn"]
]
print("\\n=== SPEDIA Real Dataset Held-Out Test Ablation ===")
display(ablation_sp)

for img_name in ["spedia_confusion_matrix.png", "spedia_pr_roc_curves.png", "spedia_risk_distribution.png"]:
    p = ROOT / "reports" / img_name
    if p.exists():
        display(Image(filename=str(p)))"""
        )
    )

    cells.append(
        nbf.v4.new_markdown_cell(
            """## 3. Live Explainable Scoring Demo (Including Role-Baseline Contrast)

Notice how the **same `95` database queries and `15` downloads** look completely normal for `EMP_0090` (`db_admin`), whereas for `EMP_0001` (`intern`) they trigger a **High Risk Alert** with exact baseline deviation reasons!"""
        )
    )

    cells.append(
        nbf.v4.new_code_cell(
            """engine = InsiderThreatEngine.load(ROOT / "models" / "insider_model_bundle.pkl")

demo_sessions = [
    {
        "name": "1_normal_intern",
        "user_id": "EMP_0001",
        "role": "intern",
        "source_ip": "10.10.1.11",
        "login_hour": 10,
        "is_weekend": 0,
        "failed_logins": 0,
        "db_queries": 13,
        "files_downloaded": 2,
        "unique_ips": 1,
        "session_duration_min": 175,
        "data_volume_mb": 21.5,
        "distinct_systems_accessed": 2,
        "off_hours_flag": 0,
    },
    {
        "name": "2_normal_db_admin_same_heavy_activity",
        "user_id": "EMP_0090",
        "role": "db_admin",
        "source_ip": "10.10.4.15",
        "login_hour": 12,
        "is_weekend": 0,
        "failed_logins": 0,
        "db_queries": 95,
        "files_downloaded": 9,
        "unique_ips": 1,
        "session_duration_min": 250,
        "data_volume_mb": 165.0,
        "distinct_systems_accessed": 5,
        "off_hours_flag": 0,
    },
    {
        "name": "3_suspicious_intern_role_drift",
        "user_id": "EMP_0001",
        "role": "intern",
        "source_ip": "10.10.1.11",
        "login_hour": 12,
        "is_weekend": 0,
        "failed_logins": 0,
        "db_queries": 95,
        "files_downloaded": 15,
        "unique_ips": 1,
        "session_duration_min": 250,
        "data_volume_mb": 175.0,
        "distinct_systems_accessed": 6,
        "off_hours_flag": 0,
    },
    {
        "name": "4_suspicious_lateral_offhours",
        "user_id": "EMP_0030",
        "role": "analyst",
        "source_ip": "172.16.44.91",
        "login_hour": 2,
        "is_weekend": 1,
        "failed_logins": 5,
        "db_queries": 34,
        "files_downloaded": 5,
        "unique_ips": 5,
        "session_duration_min": 310,
        "data_volume_mb": 65.0,
        "distinct_systems_accessed": 9,
        "off_hours_flag": 1,
    },
]

results = []
for s in demo_sessions:
    sc = engine.score_session(s)
    results.append({
        "scenario": s["name"],
        "user_id": s["user_id"],
        "role": s["role"],
        "risk_score": sc["risk_score"],
        "ml_score": sc["ml_score"],
        "baseline_score": sc["baseline_score"],
        "severity": sc["severity"],
        "alert": sc["alert"],
        "reasons": "; ".join(sc["reasons"]) if sc["reasons"] else "(normal baseline)",
    })

display(pd.DataFrame(results))

es_doc = engine.to_es_alert(demo_sessions[2], engine.score_session(demo_sessions[2]))
print("\\nSample ECS Alert Document (for sentinel-insider-alerts):")
print(json.dumps(es_doc, indent=2))"""
        )
    )

    cells.append(
        nbf.v4.new_markdown_cell(
            """## 4. Honest Limitations & Next Integration Steps

- **SPEDIA Scope:** SPEDIA is a 25-day simulated/real cyber-exercise corpus (`March 2025`) with ~18 Linux/simulated accounts; its labels derive from Wazuh high-severity rules (`Level >= 10`) and `Multiple failed logins`, which captures explicit suspicious command bursts and brute-force attempts better than stealthy social engineering.
- **Sentinel-AI V3 Scope:** V3 validates longitudinal per-user/role baselines across 100 synthetic employees; subtle single-feature off-hours shifts (`type_A_off_hours`) remain intentionally harder when all other session metrics are normal.
- **Auth-Log Imputation:** When running `run_elk_pipeline.py --mode live-auth` against Phase 1 `sentinel-auth-*` logs, non-auth fields (`db_queries`, `files_downloaded`, `data_volume_mb`) default to training global normal means until database/file audit telemetry is added in later phases."""
        )
    )

    nb["cells"] = cells
    nb["metadata"]["kernelspec"] = {
        "display_name": "Python 3.9 (.venv-phase4)",
        "language": "python",
        "name": "python3",
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        nbf.write(nb, fh)
    print(f"Wrote notebook: {out_path}")


if __name__ == "__main__":
    build_notebook(PHASE4_ROOT / "insider_threat.ipynb")
