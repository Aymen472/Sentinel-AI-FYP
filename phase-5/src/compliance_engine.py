"""Evidence-driven NIST CSF 2.0 & ISO/IEC 27001:2022 compliance scoring & reporting engine."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

PHASE5_ROOT = Path(__file__).resolve().parents[1]

VALID_STATUSES = [
    "Compliant",
    "Partially compliant",
    "Non-compliant",
    "Insufficient evidence",
    "Not applicable",
]

STATUS_POINTS = {
    "Compliant": 1.0,
    "Partially compliant": 0.5,
    "Non-compliant": 0.0,
}

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def normalize_status(raw: Any) -> str:
    if raw is None or (isinstance(raw, float) and pd.isna(raw)):
        return "Insufficient evidence"
    val = str(raw).strip().lower()
    mapping = {
        "compliant": "Compliant",
        "1": "Compliant",
        "yes": "Compliant",
        "true": "Compliant",
        "partially compliant": "Partially compliant",
        "partial": "Partially compliant",
        "0.5": "Partially compliant",
        "non-compliant": "Non-compliant",
        "non compliant": "Non-compliant",
        "0": "Non-compliant",
        "no": "Non-compliant",
        "false": "Non-compliant",
        "insufficient evidence": "Insufficient evidence",
        "unknown": "Insufficient evidence",
        "not applicable": "Not applicable",
        "n/a": "Not applicable",
        "na": "Not applicable",
    }
    return mapping.get(val, "Insufficient evidence")


def _compute_slice_metrics(df_slice: pd.DataFrame) -> Dict[str, Any]:
    applicable = df_slice[df_slice["status"] != "Not applicable"]
    assessed = applicable[applicable["status"].isin(STATUS_POINTS.keys())]

    n_total = len(df_slice)
    n_app = len(applicable)
    n_ass = len(assessed)

    if n_ass > 0:
        w_sum = float(assessed["weight"].sum())
        w_earned = float((assessed["score_points"] * assessed["weight"]).sum())
        assessed_pct = round((w_earned / w_sum) * 100.0, 1) if w_sum > 0 else 0.0
    else:
        assessed_pct = None

    if n_app > 0:
        app_w_sum = float(applicable["weight"].sum())
        app_w_earned = float((applicable["score_points"].fillna(0.0) * applicable["weight"]).sum())
        conservative_pct = round((app_w_earned / app_w_sum) * 100.0, 1) if app_w_sum > 0 else 0.0
        coverage_pct = round((n_ass / n_app) * 100.0, 1)
    else:
        conservative_pct = None
        coverage_pct = 0.0

    return {
        "total_controls": n_total,
        "applicable_controls": n_app,
        "assessed_controls": n_ass,
        "evidence_coverage_pct": coverage_pct,
        "assessed_compliance_pct": assessed_pct,
        "conservative_readiness_pct": conservative_pct,
    }


def _readiness_band(conservative_pct: Optional[float], coverage_pct: float) -> str:
    if coverage_pct < 50.0:
        return "INCOMPLETE EVIDENCE — Additional Auditor & System Verification Required"
    if conservative_pct is None:
        return "UNASSESSED"
    if conservative_pct >= 80.0:
        return "STRONG POSTURE (Prototype Assessment)"
    if conservative_pct >= 60.0:
        return "MODERATE — Remediation Needed"
    return "WEAK — Priority Remediation Required"


def evaluate_compliance(
    catalog_path: Path,
    manual_csv_path: Path,
    collected_evidence: Dict[str, Any],
) -> Dict[str, Any]:
    """Merge catalog + read-only manual CSV + automated probes into full assessment."""
    catalog: List[Dict[str, Any]] = json.loads(catalog_path.read_text(encoding="utf-8"))
    if manual_csv_path.exists():
        manual_df = pd.read_csv(manual_csv_path, dtype=str).fillna("")
        manual_map = {str(r["control_id"]).strip(): r.to_dict() for _, r in manual_df.iterrows()}
    else:
        manual_map = {}

    probes = collected_evidence.get("control_probes", {})
    rows: List[Dict[str, Any]] = []

    for item in catalog:
        cid = item["control_id"]
        m_row = manual_map.get(cid, {})
        m_status = normalize_status(m_row.get("status", "Insufficient evidence"))
        m_notes = str(m_row.get("auditor_notes", "")).strip()
        m_ref = str(m_row.get("evidence_ref", "")).strip()
        m_by = str(m_row.get("reviewed_by", "")).strip()
        m_date = str(m_row.get("reviewed_date", "")).strip()

        probe_key = item.get("probe_key")
        probe = probes.get(probe_key) if probe_key else None

        # Precedence:
        # 1. Explicit manual auditor override (anything other than Insufficient evidence)
        #    wins for hybrid controls, and for automated controls if auditor explicitly marked N/A or verified.
        # 2. Otherwise, use real automated probe result if available.
        # 3. Otherwise, remain honestly 'Insufficient evidence' (never random/hardcoded!).
        if m_status != "Insufficient evidence":
            final_status = m_status
            source = "manual-auditor"
            evidence_text = m_notes or f"Manual auditor status: {m_status}"
            if probe and item["assessment_mode"] in {"automated", "hybrid"}:
                evidence_text = f"{evidence_text} | Automated probe note: {probe['evidence']}"
        elif probe is not None:
            final_status = probe["status"]
            source = probe["source"]
            evidence_text = probe["evidence"]
        else:
            final_status = "Insufficient evidence"
            source = "unassessed"
            evidence_text = m_notes or "No automated probe or manual auditor evidence provided yet."

        pts = STATUS_POINTS.get(final_status)
        rows.append(
            {
                "control_id": cid,
                "framework": item["framework"],
                "function": item["function"],
                "control": item["control"],
                "assessment_mode": item["assessment_mode"],
                "severity": item["severity"],
                "weight": int(item["weight"]),
                "status": final_status,
                "score_points": pts,
                "source": source,
                "evidence_summary": evidence_text,
                "evidence_ref": m_ref,
                "reviewed_by": m_by,
                "reviewed_date": m_date,
                "remediation": item["remediation"],
            }
        )

    results_df = pd.DataFrame(rows)
    overall = _compute_slice_metrics(results_df)
    status_counts = {s: int((results_df["status"] == s).sum()) for s in VALID_STATUSES}
    source_counts = results_df["source"].value_counts().to_dict()

    framework_scores = {
        fw: _compute_slice_metrics(grp)
        for fw, grp in results_df.groupby("framework", sort=False)
    }
    function_scores = {
        fn: _compute_slice_metrics(grp)
        for fn, grp in results_df.groupby("function", sort=False)
    }

    gap_mask = results_df["status"].isin(["Non-compliant", "Partially compliant", "Insufficient evidence"])
    gaps_df = results_df[gap_mask].copy()
    gaps_df["_sev_rank"] = gaps_df["severity"].map(SEVERITY_RANK).fillna(9)
    gaps_df["_status_rank"] = gaps_df["status"].map(
        {"Non-compliant": 0, "Partially compliant": 1, "Insufficient evidence": 2}
    )
    gaps_df = gaps_df.sort_values(["_status_rank", "_sev_rank", "control_id"])

    prioritized_gaps = [
        {
            "control_id": r["control_id"],
            "framework": r["framework"],
            "function": r["function"],
            "control": r["control"],
            "status": r["status"],
            "severity": r["severity"],
            "source": r["source"],
            "evidence_summary": r["evidence_summary"],
            "remediation": r["remediation"],
        }
        for _, r in gaps_df.iterrows()
    ]

    summary = {
        "module": "phase-5-compliance-audit",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "Automated academic security assessment prototype. Not an official NIST CSF 2.0 or "
            "ISO/IEC 27001:2022 certification. Organizational, people, and physical controls require "
            "human auditor verification."
        ),
        "posture_band": _readiness_band(
            overall["conservative_readiness_pct"], overall["evidence_coverage_pct"]
        ),
        "overall": overall,
        "status_counts": status_counts,
        "source_counts": {str(k): int(v) for k, v in source_counts.items()},
        "framework_scores": framework_scores,
        "function_scores": function_scores,
        "gaps_count": len(prioritized_gaps),
        "prioritized_gaps": prioritized_gaps,
        "telemetry_snapshot": {
            "discovered_dirs": collected_evidence.get("discovered_dirs", {}),
            "live_elk_checks": collected_evidence.get("live_elk_checks", {}),
        },
    }
    return {"results_df": results_df, "summary": summary}


def generate_charts(results_df: pd.DataFrame, summary: Dict[str, Any], out_dir: Path) -> None:
    """Save 3 clean matplotlib charts summarizing compliance posture and evidence coverage."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Status Distribution
    counts = summary["status_counts"]
    labels = list(counts.keys())
    vals = [counts[k] for k in labels]
    colors = ["#16a34a", "#f59e0b", "#dc2626", "#64748b", "#94a3b8"]
    fig, ax = plt.subplots(figsize=(7.2, 4.0))
    bars = ax.barh(labels, vals, color=colors)
    ax.invert_yaxis()
    ax.set_xlabel("Number of Controls (Total = 30)")
    ax.set_title("Phase 5 Compliance Status Distribution")
    for b, v in zip(bars, vals):
        ax.text(v + 0.3, b.get_y() + b.get_height() / 2, str(v), va="center", fontweight="bold")
    ax.set_xlim(0, max(vals + [5]) + 3)
    ax.grid(axis="x", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "status_distribution.png", dpi=150)
    plt.close(fig)

    # 2. Framework Comparison (Assessed Compliance vs Conservative Readiness vs Evidence Coverage)
    fw_names = list(summary["framework_scores"].keys())
    assessed_v = [summary["framework_scores"][k]["assessed_compliance_pct"] or 0.0 for k in fw_names]
    cons_v = [summary["framework_scores"][k]["conservative_readiness_pct"] or 0.0 for k in fw_names]
    cov_v = [summary["framework_scores"][k]["evidence_coverage_pct"] for k in fw_names]

    x = range(len(fw_names))
    w = 0.25
    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    ax.bar([i - w for i in x], assessed_v, width=w, label="Assessed Compliance %", color="#2563eb")
    ax.bar(list(x), cons_v, width=w, label="Conservative Readiness %", color="#16a34a")
    ax.bar([i + w for i in x], cov_v, width=w, label="Evidence Coverage %", color="#f59e0b")
    ax.set_xticks(list(x))
    ax.set_xticklabels(fw_names)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Framework Posture: Assessed vs Conservative Readiness vs Coverage")
    ax.legend(fontsize=8.5)
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "framework_scores.png", dpi=150)
    plt.close(fig)

    # 3. Function / Category Breakdown
    fn_names = list(summary["function_scores"].keys())
    fn_cons = [summary["function_scores"][k]["conservative_readiness_pct"] or 0.0 for k in fn_names]
    fn_cov = [summary["function_scores"][k]["evidence_coverage_pct"] for k in fn_names]

    y = range(len(fn_names))
    fig, ax = plt.subplots(figsize=(8.2, 5.2))
    ax.barh([i - 0.18 for i in y], fn_cons, height=0.35, label="Conservative Readiness %", color="#2563eb")
    ax.barh([i + 0.18 for i in y], fn_cov, height=0.35, label="Evidence Coverage %", color="#f59e0b")
    ax.set_yticks(list(y))
    ax.set_yticklabels(fn_names, fontsize=9)
    ax.invert_yaxis()
    ax.set_xlim(0, 110)
    ax.set_xlabel("Percentage (%)")
    ax.set_title("NIST CSF 2.0 Functions & ISO 27001 Categories")
    ax.legend(fontsize=8.5)
    ax.grid(axis="x", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "function_breakdown.png", dpi=150)
    plt.close(fig)


def render_reports(results_df: pd.DataFrame, summary: Dict[str, Any], out_dir: Path) -> None:
    """Write CSV, JSON, Markdown, HTML, and PNG chart artifacts."""
    out_dir.mkdir(parents=True, exist_ok=True)
    results_df.to_csv(out_dir / "compliance_audit_results.csv", index=False)
    with open(out_dir / "compliance_summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    generate_charts(results_df, summary, out_dir)

    ov = summary["overall"]
    assessed_str = f"{ov['assessed_compliance_pct']}%" if ov["assessed_compliance_pct"] is not None else "N/A"
    cons_str = f"{ov['conservative_readiness_pct']}%" if ov["conservative_readiness_pct"] is not None else "N/A"

    md_lines = [
        "# Sentinel-AI Compliance Assessment Report (NIST CSF 2.0 & ISO/IEC 27001:2022)",
        "",
        f"**Generated (UTC):** `{summary['generated_utc']}`  ",
        f"**Posture Band:** **{summary['posture_band']}**  ",
        f"> **Disclaimer:** {summary['disclaimer']}",
        "",
        "## Executive Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Assessed Compliance Score (verified controls only) | **{assessed_str}** |",
        f"| Conservative Readiness Score (unassessed = 0%) | **{cons_str}** |",
        f"| Evidence Coverage | **{ov['evidence_coverage_pct']}%** ({ov['assessed_controls']}/{ov['applicable_controls']} applicable) |",
        f"| Status Breakdown | " + ", ".join(f"{k}: {v}" for k, v in summary["status_counts"].items()) + " |",
        "",
        "## Control-by-Control Results",
        "",
        "| ID | Framework | Function | Control | Status | Source | Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for _, r in results_df.iterrows():
        ev = str(r["evidence_summary"]).replace("|", "/")
        md_lines.append(
            f"| `{r['control_id']}` | {r['framework']} | {r['function']} | {r['control']} | "
            f"**{r['status']}** | `{r['source']}` | {ev} |"
        )
    (out_dir / "compliance_report.md").write_text("\n".join(md_lines), encoding="utf-8")

    # Styled HTML report for /report endpoint and browser viewing
    rows_html = []
    badge_colors = {
        "Compliant": "#16a34a",
        "Partially compliant": "#d97706",
        "Non-compliant": "#dc2626",
        "Insufficient evidence": "#64748b",
        "Not applicable": "#94a3b8",
    }
    for _, r in results_df.iterrows():
        bg = badge_colors.get(r["status"], "#64748b")
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(r['control_id'])}</code></td>"
            f"<td>{html.escape(r['framework'])}</td>"
            f"<td>{html.escape(r['function'])}</td>"
            f"<td>{html.escape(r['control'])}</td>"
            f"<td><span style='background:{bg};color:#fff;padding:2px 8px;border-radius:10px;font-size:12px'>{html.escape(r['status'])}</span></td>"
            f"<td><code>{html.escape(r['source'])}</code></td>"
            f"<td>{html.escape(str(r['evidence_summary']))}</td>"
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sentinel-AI Phase 5 Compliance Report</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 28px; color: #0f172a; background: #f8fafc; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px; margin-bottom: 18px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }}
  .kpi {{ font-size: 28px; font-weight: 700; color: #1d4ed8; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; font-size: 13px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #0f172a; color: #fff; }}
</style>
</head>
<body>
  <h1>Sentinel-AI Phase 5 — Compliance Assessment Report</h1>
  <div class="card">
    <strong>Posture Band:</strong> {html.escape(summary['posture_band'])}<br>
    <strong>Generated (UTC):</strong> {html.escape(summary['generated_utc'])}<br>
    <p style="color:#475569;margin-bottom:0">{html.escape(summary['disclaimer'])}</p>
  </div>
  <div class="grid">
    <div class="card"><div>Assessed Compliance</div><div class="kpi">{assessed_str}</div></div>
    <div class="card"><div>Conservative Readiness</div><div class="kpi">{cons_str}</div></div>
    <div class="card"><div>Evidence Coverage</div><div class="kpi">{ov['evidence_coverage_pct']}%</div></div>
    <div class="card"><div>Identified Gaps</div><div class="kpi">{summary['gaps_count']} / {ov['total_controls']}</div></div>
  </div>
  <div class="card">
    <h2>30 Controls Assessment</h2>
    <table>
      <thead><tr><th>ID</th><th>Framework</th><th>Function</th><th>Control</th><th>Status</th><th>Source</th><th>Evidence</th></tr></thead>
      <tbody>{''.join(rows_html)}</tbody>
    </table>
  </div>
</body>
</html>"""
    (out_dir / "compliance_report.html").write_text(html_doc, encoding="utf-8")


def build_es_documents(results_df: pd.DataFrame, summary: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """Build ECS-compatible documents for sentinel-compliance-controls & sentinel-compliance-summary."""
    ts = summary["generated_utc"]
    control_docs: List[Dict[str, Any]] = []
    for _, r in results_df.iterrows():
        control_docs.append(
            {
                "@timestamp": ts,
                "event": {
                    "category": "configuration",
                    "dataset": "sentinel.compliance_control",
                    "kind": "state",
                },
                "compliance": {
                    "control_id": r["control_id"],
                    "framework": r["framework"],
                    "function": r["function"],
                    "control": r["control"],
                    "assessment_mode": r["assessment_mode"],
                    "severity": r["severity"],
                    "weight": int(r["weight"]),
                    "status": r["status"],
                    "score_points": float(r["score_points"]) if pd.notna(r["score_points"]) else None,
                    "source": r["source"],
                    "evidence_summary": r["evidence_summary"],
                    "remediation": r["remediation"],
                },
            }
        )

    summary_doc = {
        "@timestamp": ts,
        "event": {
            "category": "configuration",
            "dataset": "sentinel.compliance_summary",
            "kind": "metric",
        },
        "compliance": {
            "posture_band": summary["posture_band"],
            "overall": summary["overall"],
            "status_counts": summary["status_counts"],
            "source_counts": summary["source_counts"],
            "framework_scores": summary["framework_scores"],
            "gaps_count": summary["gaps_count"],
        },
    }
    return {"controls": control_docs, "summary": [summary_doc]}
