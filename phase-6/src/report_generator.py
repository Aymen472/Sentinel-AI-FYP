"""Automated chart, HTML, Markdown, JSON, and 3-page PDF executive report generator."""

from __future__ import annotations

import base64
import html
import json
from pathlib import Path
from typing import Any, Dict, List

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages


def _fmt_num(val: Any) -> str:
    if isinstance(val, (int, float)):
        return f"{val:,}" if isinstance(val, int) else f"{val:.2f}"
    return "N/A"


def render_charts_png(snapshot: Dict[str, Any], out_png: Path) -> Path:
    """Render 2x2 executive analytics PNG covering Phases 3, 4, and 5."""
    out_png.parent.mkdir(parents=True, exist_ok=True)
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
    fig, axes = plt.subplots(2, 2, figsize=(13, 8.2), dpi=160)
    fig.suptitle(
        "Sentinel-AI Executive Security & Compliance Overview",
        fontsize=14,
        fontweight="bold",
        color="#f8fafc",
        y=0.97,
    )

    # Panel 1: Phase 3 Network Threat Types
    ax1 = axes[0, 0]
    threats = snapshot.get("network_detection", {}).get("threat_type_counts", {})
    top_threats = sorted(threats.items(), key=lambda x: x[1], reverse=True)[:7]
    if top_threats:
        labels = [k for k, _ in top_threats][::-1]
        vals = [v for _, v in top_threats][::-1]
        colors = ["#22c55e" if lbl.upper() == "BENIGN" else "#ef4444" for lbl in labels]
        bars = ax1.barh(labels, vals, color=colors, height=0.6)
        ax1.bar_label(bars, padding=4, fontsize=8, color="#e2e8f0")
        ax1.set_xlim(0, max(vals) * 1.18)
    else:
        ax1.text(0.5, 0.5, "No ML alerts indexed", ha="center", va="center")
    ax1.set_title("Phase 3: Network Predictions / Threat Families", fontsize=10.5, fontweight="bold")
    ax1.grid(axis="x", linestyle="--", alpha=0.4)

    # Panel 2: Phase 4 Insider UEBA Severity Distribution
    ax2 = axes[0, 1]
    in_sev = snapshot.get("insider_ueba", {}).get("severity_counts", {})
    order = ["high", "medium", "low", "none"]
    sev_labels = [s for s in order if s in in_sev] + [k for k in in_sev if k not in order]
    sev_vals = [in_sev[s] for s in sev_labels]
    color_map = {"high": "#ef4444", "medium": "#f59e0b", "low": "#38bdf8", "none": "#22c55e"}
    if sev_labels:
        bars2 = ax2.bar(sev_labels, sev_vals, color=[color_map.get(s, "#94a3b8") for s in sev_labels], width=0.55)
        ax2.bar_label(bars2, padding=3, fontsize=9, color="#e2e8f0")
        ax2.set_ylim(0, max(sev_vals) * 1.2)
    else:
        ax2.text(0.5, 0.5, "No insider sessions indexed", ha="center", va="center")
    ax2.set_title("Phase 4: Insider Threat Severity Breakdown", fontsize=10.5, fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)

    # Panel 3: Phase 5 5-Status Compliance Breakdown
    ax3 = axes[1, 0]
    st_counts = snapshot.get("compliance_posture", {}).get("status_counts", {})
    st_order = ["Compliant", "Partially compliant", "Non-compliant", "Insufficient evidence", "Not applicable"]
    st_labels = [s for s in st_order if s in st_counts]
    st_vals = [st_counts[s] for s in st_labels]
    st_colors = {
        "Compliant": "#22c55e",
        "Partially compliant": "#f59e0b",
        "Non-compliant": "#ef4444",
        "Insufficient evidence": "#64748b",
        "Not applicable": "#94a3b8",
    }
    if st_labels:
        bars3 = ax3.barh(st_labels[::-1], st_vals[::-1], color=[st_colors[s] for s in st_labels[::-1]], height=0.58)
        ax3.bar_label(bars3, padding=4, fontsize=8.5, color="#e2e8f0")
        ax3.set_xlim(0, max(max(st_vals), 1) * 1.22)
    ax3.set_title("Phase 5: Control Status Counts (30 Controls)", fontsize=10.5, fontweight="bold")
    ax3.grid(axis="x", linestyle="--", alpha=0.4)

    # Panel 4: Framework Assessed Compliance vs Conservative Readiness
    ax4 = axes[1, 1]
    fw_scores = snapshot.get("compliance_posture", {}).get("framework_scores", {})
    if fw_scores:
        fws = list(fw_scores.keys())
        assessed = [float(fw_scores[f].get("assessed_compliance_pct") or 0.0) for f in fws]
        conserv = [float(fw_scores[f].get("conservative_readiness_pct") or 0.0) for f in fws]
        x = list(range(len(fws)))
        w = 0.34
        b_a = ax4.bar([i - w / 2 for i in x], assessed, width=w, label="Assessed %", color="#38bdf8")
        b_c = ax4.bar([i + w / 2 for i in x], conserv, width=w, label="Conservative %", color="#a855f7")
        ax4.bar_label(b_a, fmt="%.1f%%", padding=3, fontsize=8.5, color="#e2e8f0")
        ax4.bar_label(b_c, fmt="%.1f%%", padding=3, fontsize=8.5, color="#e2e8f0")
        ax4.set_xticks(x)
        ax4.set_xticklabels(fws, fontsize=9.5)
        ax4.set_ylim(0, 115)
        ax4.legend(frameon=False, fontsize=8.5, loc="upper right")
    else:
        ax4.text(0.5, 0.5, "No compliance scores", ha="center", va="center")
    ax4.set_title("Phase 5: Assessed vs Conservative Readiness", fontsize=10.5, fontweight="bold")
    ax4.grid(axis="y", linestyle="--", alpha=0.4)

    fig.tight_layout(rect=[0, 0.02, 1, 0.94])
    fig.savefig(out_png, dpi=160)
    plt.close(fig)
    return out_png


def render_executive_pdf(snapshot: Dict[str, Any], chart_png: Path, out_pdf: Path) -> Path:
    """Create a 3-page executive PDF report via Matplotlib PdfPages."""
    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "figure.facecolor": "#ffffff",
            "axes.facecolor": "#ffffff",
            "text.color": "#0f172a",
        }
    )

    ph = snapshot.get("platform_health", {})
    nd = snapshot.get("network_detection", {})
    iu = snapshot.get("insider_ueba", {})
    cp = snapshot.get("compliance_posture", {})
    ex = snapshot.get("executive_summary", {})
    comp_overall = cp.get("overall", {})

    with PdfPages(out_pdf) as pdf:
        # Page 1: Executive Cover + KPIs + Module Table
        fig1 = plt.figure(figsize=(8.27, 11.69), dpi=150)
        fig1.clf()
        ax1 = fig1.add_axes([0.07, 0.05, 0.86, 0.90])
        ax1.axis("off")

        ax1.text(0.0, 0.97, "SENTINEL-AI EXECUTIVE SECURITY & COMPLIANCE REPORT", fontsize=14.5, fontweight="bold", color="#0f172a")
        ax1.text(
            0.0,
            0.945,
            f"Generated (UTC): {snapshot['metadata']['generated_utc']}  |  Mode: {snapshot['metadata']['runtime_mode'].upper()}",
            fontsize=8.8,
            color="#475569",
        )
        ax1.plot([0.0, 1.0], [0.93, 0.93], color="#0284c7", linewidth=2)

        up = ex.get("unified_posture", {})
        kpi_lines = [
            f"0. SECURITY POSTURE: {up.get('overall_score', 'N/A')}/100 (Grade {up.get('grade', '?')}, Risk {up.get('active_threat_risk_level', 'N/A')}) | Ops Health: {up.get('operational_health_score', 'N/A')}/100",
            f"1. Platform Telemetry (Phase 1):  {ph.get('total_telemetry_events', 0):,} events indexed  |  ES={ph.get('es_version') or 'N/A'}  |  TLS Verified={ph.get('tls_verified')}",
            f"2. Network AI Alerts (Phase 3):   {nd.get('total_docs', 0):,} flows ({nd.get('prediction_counts', {}).get('ATTACK', 0):,} ATTACK / {nd.get('test_run_counts', {}).get('true', 0):,} replay-tagged)",
            f"3. Insider UEBA (Phase 4):        {iu.get('total_docs', 0)} sessions  |  {iu.get('active_alerts_count', 0)} active alerts  |  SPEDIA AUC 0.9206",
            f"4. Compliance Posture (Phase 5):  Assessed {comp_overall.get('assessed_compliance_pct', 0)}%  |  Conservative {comp_overall.get('conservative_readiness_pct', 0)}%  |  Coverage {comp_overall.get('evidence_coverage_pct', 0)}%",
        ]
        ax1.text(0.0, 0.895, "AS-A-WHOLE SECURITY POSTURE & EXECUTIVE KPIs", fontsize=11, fontweight="bold", color="#0369a1")
        y = 0.865
        for line in kpi_lines:
            ax1.text(0.01, y, line, fontsize=8.9, fontweight="bold" if line.startswith("0.") else "normal", color="#0f172a" if line.startswith("0.") else "#1e293b")
            y -= 0.028

        ax1.text(0.0, 0.70, "MODULE STATUS & DATA PROVENANCE", fontsize=11, fontweight="bold", color="#0369a1")
        y = 0.665
        for mod in ex.get("module_statuses", []):
            ax1.text(0.01, y, f"• {mod['phase']}  [{mod['status']}]", fontsize=9.2, fontweight="bold", color="#0f172a")
            ax1.text(0.03, y - 0.022, f"Metric: {mod['metric']}   (Source: {mod['provenance']})", fontsize=8.3, color="#475569")
            y -= 0.062

        ax1.text(0.0, 0.35, "TOP CROSS-PHASE RECOMMENDATIONS", fontsize=11, fontweight="bold", color="#0369a1")
        y = 0.318
        for rec in ex.get("recommendations", []):
            ax1.text(0.01, y, f"[{rec['priority']}] {rec['area']}:", fontsize=8.8, fontweight="bold", color="#991b1b" if rec["priority"] == "HIGH" else "#92400e")
            action = rec["action"]
            # Wrap neatly around 95 chars
            parts = [action[i:i+95] for i in range(0, len(action), 95)]
            for idx, p in enumerate(parts):
                ax1.text(0.03, y - 0.020 - idx * 0.018, p, fontsize=8.2, color="#334155")
            y -= 0.028 + len(parts) * 0.019

        ax1.text(
            0.0,
            0.03,
            f"PROTOTYPE NOTICE: {cp.get('disclaimer', '')}",
            fontsize=7.6,
            color="#64748b",
            wrap=True,
        )
        pdf.savefig(fig1)
        plt.close(fig1)

        # Page 2: Visual Analytics PNG
        fig2 = plt.figure(figsize=(11.69, 8.27), dpi=150)
        fig2.clf()
        ax2 = fig2.add_axes([0.03, 0.04, 0.94, 0.92])
        ax2.axis("off")
        if chart_png.exists():
            img = plt.imread(str(chart_png))
            ax2.imshow(img)
        pdf.savefig(fig2)
        plt.close(fig2)

        # Page 3: Alerts, Gaps & Honest Limitations
        fig3 = plt.figure(figsize=(8.27, 11.69), dpi=150)
        fig3.clf()
        ax3 = fig3.add_axes([0.07, 0.05, 0.86, 0.90])
        ax3.axis("off")

        ax3.text(0.0, 0.97, "TOP ALERTS, COMPLIANCE GAPS & PROTOTYPE LIMITATIONS", fontsize=12.5, fontweight="bold", color="#0f172a")
        ax3.plot([0.0, 1.0], [0.95, 0.95], color="#0284c7", linewidth=1.8)

        ax3.text(0.0, 0.915, "Top High-Risk Insider UEBA Alerts (Phase 4)", fontsize=10.5, fontweight="bold", color="#0369a1")
        y = 0.888
        for al in iu.get("recent_alerts", [])[:6]:
            reason_txt = ", ".join((al.get("reasons") or [])[:2])
            if len(reason_txt) > 70:
                reason_txt = reason_txt[:67] + "..."
            ax3.text(
                0.01,
                y,
                f"• {al.get('user')} ({al.get('role')}) | risk={al.get('risk_score')} [{al.get('severity')}] | {reason_txt}",
                fontsize=8.2,
                color="#1e293b",
            )
            y -= 0.028

        ax3.text(0.0, 0.70, "Priority Compliance Gaps (Phase 5 — Automated & Unassessed)", fontsize=10.5, fontweight="bold", color="#0369a1")
        y = 0.672
        for gap in cp.get("prioritized_gaps", [])[:8]:
            ax3.text(
                0.01,
                y,
                f"• {gap.get('control_id')} [{gap.get('severity')}] ({gap.get('status')}): {gap.get('control')}",
                fontsize=8.2,
                color="#1e293b",
            )
            y -= 0.028

        ax3.text(0.0, 0.41, "Honest Academic & Prototype Limitations", fontsize=10.5, fontweight="bold", color="#991b1b")
        lims = (
            snapshot.get("ml_governance", {}).get("known_limitations", [])
            + iu.get("limitations", [])
            + [cp.get("disclaimer", "")]
        )
        y = 0.382
        for lim in lims:
            wrapped = [lim[i:i+96] for i in range(0, len(lim), 96)]
            for idx, line in enumerate(wrapped):
                prefix = "• " if idx == 0 else "  "
                ax3.text(0.01, y, prefix + line, fontsize=8.0, color="#334155")
                y -= 0.022
            y -= 0.006

        pdf.savefig(fig3)
        plt.close(fig3)

    return out_pdf


def render_executive_markdown(snapshot: Dict[str, Any], out_md: Path) -> Path:
    ph = snapshot.get("platform_health", {})
    nd = snapshot.get("network_detection", {})
    iu = snapshot.get("insider_ueba", {})
    cp = snapshot.get("compliance_posture", {})
    ex = snapshot.get("executive_summary", {})
    ov = cp.get("overall", {})

    up = ex.get("unified_posture", {})
    lines: List[str] = [
        "# Sentinel-AI Unified Executive Security & Compliance Report",
        "",
        f"- **Generated (UTC):** `{snapshot['metadata']['generated_utc']}`",
        f"- **Runtime Mode:** `{snapshot['metadata']['runtime_mode']}`",
        f"- **Security Posture Score (As-a-Whole):** **`{up.get('overall_score', 'N/A')}/100` (Grade `{up.get('grade', '?')}`, Risk `{up.get('active_threat_risk_level', 'N/A')}` — {up.get('status_label', '')})**",
        f"- **System Operational Health:** **`{up.get('operational_health_score', 'N/A')}/100`** | **Penalty Points:** `-{up.get('total_penalty_points', 0)}`",
        f"- **Formula:** `{up.get('formula', '')}`",
        f"- **Posture Band:** `{cp.get('posture_band')}`",
        f"- **TLS Verification:** `{ph.get('tls_verified')}` (`elasticsearch-ca.pem`)",
        "",
        "## 1. Cross-Module Status & Data Provenance",
        "",
        "| Module | Status | Observed Metric | Data Provenance |",
        "|---|---|---|---|",
    ]
    for m in ex.get("module_statuses", []):
        lines.append(f"| {m['phase']} | {m['status']} | {m['metric']} | {m['provenance']} |")

    lines.extend(
        [
            "",
            "## 2. Live Telemetry Counts (Phase 1 Elasticsearch)",
            "",
            f"- `sentinel-windows-*`: **{ph.get('index_counts', {}).get('windows_events') or 0:,}**",
            f"- `sentinel-ml-alerts`: **{nd.get('total_docs', 0):,}** (`ATTACK`: **{nd.get('prediction_counts', {}).get('ATTACK', 0):,}**, `BENIGN`: **{nd.get('prediction_counts', {}).get('BENIGN', 0):,}**, Replay `test_run=true`: **{nd.get('test_run_counts', {}).get('true', 0):,}**)",
            f"- `sentinel-insider-alerts`: **{iu.get('total_docs', 0)}** (`active alerts`: **{iu.get('active_alerts_count', 0)}**)",
            f"- `sentinel-auth-*`: **{ph.get('index_counts', {}).get('auth_logs') or 0}**",
            "",
            "## 3. Compliance Metrics (Phase 5)",
            "",
            f"- **Assessed Compliance %:** `{ov.get('assessed_compliance_pct')}%` *(assessed controls only)*",
            f"- **Conservative Readiness %:** `{ov.get('conservative_readiness_pct')}%` *(treats 20 `Insufficient evidence` controls as unverified)*",
            f"- **Evidence Coverage %:** `{ov.get('evidence_coverage_pct')}%` *({ov.get('assessed_controls')} / {ov.get('applicable_controls')} controls)*",
            "",
            "## 4. Top Risky Insider Sessions (Phase 4)",
            "",
            "| User | Sessions | Alerts | Max Risk | Avg Risk |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for u in iu.get("top_risky_users", [])[:8]:
        lines.append(f"| `{u['user']}` | {u['sessions']} | {u['alerts']} | {u['max_risk']} | {u['avg_risk']} |")

    lines.extend(["", "## 5. Priority Recommendations", ""])
    for r in ex.get("recommendations", []):
        lines.append(f"- **[{r['priority']}] {r['area']}:** {r['action']}")

    lines.extend(["", "## 6. Prototype Disclaimer & Honest Limitations", "", f"> {cp.get('disclaimer')}", ""])
    for lim in snapshot.get("ml_governance", {}).get("known_limitations", []) + iu.get("limitations", []):
        lines.append(f"- {lim}")

    out_md.write_text("\n".join(lines), encoding="utf-8")
    return out_md


def render_executive_html(snapshot: Dict[str, Any], chart_png: Path, out_html: Path) -> Path:
    ph = snapshot.get("platform_health", {})
    nd = snapshot.get("network_detection", {})
    iu = snapshot.get("insider_ueba", {})
    cp = snapshot.get("compliance_posture", {})
    ex = snapshot.get("executive_summary", {})
    ov = cp.get("overall", {})

    chart_b64 = ""
    if chart_png.exists():
        chart_b64 = base64.b64encode(chart_png.read_bytes()).decode("ascii")

    mod_rows = "".join(
        f"<tr><td><strong>{html.escape(m['phase'])}</strong></td>"
        f"<td><span class='badge'>{html.escape(m['status'])}</span></td>"
        f"<td>{html.escape(m['metric'])}</td>"
        f"<td><code>{html.escape(m['provenance'])}</code></td></tr>"
        for m in ex.get("module_statuses", [])
    )
    insider_rows = "".join(
        f"<tr><td><code>{html.escape(str(a.get('user')))}</code></td>"
        f"<td>{html.escape(str(a.get('role')))}</td>"
        f"<td><strong>{html.escape(str(a.get('risk_score')))}</strong></td>"
        f"<td>{html.escape(str(a.get('severity')))}</td>"
        f"<td>{html.escape(', '.join(a.get('reasons') or []))}</td></tr>"
        for a in iu.get("recent_alerts", [])[:10]
    )
    gap_rows = "".join(
        f"<tr><td><code>{html.escape(str(g.get('control_id')))}</code></td>"
        f"<td>{html.escape(str(g.get('framework')))}</td>"
        f"<td>{html.escape(str(g.get('control')))}</td>"
        f"<td>{html.escape(str(g.get('status')))}</td>"
        f"<td>{html.escape(str(g.get('severity')))}</td>"
        f"<td>{html.escape(str(g.get('remediation')))}</td></tr>"
        for g in cp.get("prioritized_gaps", [])[:10]
    )
    rec_items = "".join(
        f"<li><strong>[{html.escape(r['priority'])}] {html.escape(r['area'])}:</strong> {html.escape(r['action'])}</li>"
        for r in ex.get("recommendations", [])
    )
    lim_items = "".join(
        f"<li>{html.escape(l)}</li>"
        for l in snapshot.get("ml_governance", {}).get("known_limitations", []) + iu.get("limitations", [])
    )
    up = ex.get("unified_posture", {})

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Sentinel-AI Unified Executive Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0b1220; color:#e2e8f0; margin:0; padding:28px; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1e293b; padding-bottom:16px; margin-bottom:22px; }}
  .btn {{ background:#0284c7; color:#fff; border:none; padding:9px 14px; border-radius:6px; cursor:pointer; font-weight:600; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:22px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:16px; margin-bottom:18px; }}
  .kpi-val {{ font-size:26px; font-weight:700; color:#38bdf8; margin:4px 0; }}
  .kpi-sub {{ font-size:12px; color:#94a3b8; }}
  .badge {{ background:#1e293b; border:1px solid #334155; padding:3px 8px; border-radius:999px; font-size:12px; }}
  .warn {{ background:#2b1c12; border:1px solid #9a3412; color:#fed7aa; padding:14px 16px; border-radius:8px; margin-bottom:18px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ border-bottom:1px solid #1f2937; padding:9px 10px; text-align:left; vertical-align:top; }}
  th {{ color:#93c5fd; font-weight:600; }}
  img.chart {{ width:100%; border-radius:8px; border:1px solid #1f2937; }}
  @media print {{ body {{ background:#fff; color:#000; }} .btn {{ display:none; }} .card {{ border-color:#cbd5e1; background:#fff; }} th {{ color:#0369a1; }} .kpi-val {{ color:#0369a1; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1 style="margin:0;">Sentinel-AI Executive Security & Compliance Report</h1>
      <div style="color:#94a3b8;font-size:13px;">Generated UTC: {html.escape(snapshot['metadata']['generated_utc'])} | Mode: {html.escape(snapshot['metadata']['runtime_mode'])} | TLS Verified: {ph.get('tls_verified')}</div>
    </div>
    <button class="btn" onclick="window.print()">Print / Save PDF</button>
  </div>

  <div class="card" style="border-color:#0284c7;">
    <h2 style="margin-top:0;">Security Posture (As-a-Whole): <span style="color:#38bdf8;">{html.escape(str(up.get('overall_score', 'N/A')))}/100 (Grade {html.escape(str(up.get('grade', '?')))} · Risk {html.escape(str(up.get('active_threat_risk_level', 'N/A')))})</span></h2>
    <div class="kpi-sub">Operational Health: <strong>{html.escape(str(up.get('operational_health_score', 'N/A')))}/100</strong> | Penalties: <strong>-{html.escape(str(up.get('total_penalty_points', 0)))}</strong> | Formula: <code>{html.escape(str(up.get('formula', '')))}</code></div>
  </div>

  <div class="kpis">
    <div class="card"><div class="kpi-sub">Phase 1 Telemetry</div><div class="kpi-val">{ph.get('total_telemetry_events', 0):,}</div><div class="kpi-sub">ES {html.escape(str(ph.get('es_version')))} | Kibana OK: {ph.get('kibana_reachable')}</div></div>
    <div class="card"><div class="kpi-sub">Phase 3 Network Alerts</div><div class="kpi-val">{nd.get('prediction_counts', {}).get('ATTACK', 0):,}</div><div class="kpi-sub">Out of {nd.get('total_docs', 0):,} flows ({nd.get('test_run_counts', {}).get('true', 0)} replay-tagged)</div></div>
    <div class="card"><div class="kpi-sub">Phase 4 Insider Alerts</div><div class="kpi-val">{iu.get('active_alerts_count', 0)}</div><div class="kpi-sub">Out of {iu.get('total_docs', 0)} UEBA sessions</div></div>
    <div class="card"><div class="kpi-sub">Phase 5 Assessed / Conservative</div><div class="kpi-val">{ov.get('assessed_compliance_pct', 0)}% / {ov.get('conservative_readiness_pct', 0)}%</div><div class="kpi-sub">Coverage {ov.get('evidence_coverage_pct', 0)}% ({cp.get('gaps_count', 0)} gaps)</div></div>
  </div>

  <div class="warn"><strong>Prototype & Provenance Notice:</strong> {html.escape(cp.get('disclaimer', ''))}</div>

  <div class="card">
    <h2 style="margin-top:0;">Cross-Module Overview</h2>
    <table><thead><tr><th>Module</th><th>Status</th><th>Metric Summary</th><th>Provenance</th></tr></thead><tbody>{mod_rows}</tbody></table>
  </div>

  <div class="card">
    <h2 style="margin-top:0;">Visual Analytics Overview</h2>
    <img class="chart" src="data:image/png;base64,{chart_b64}" alt="Executive Analytics Charts" />
  </div>

  <div class="card">
    <h2 style="margin-top:0;">Top High-Risk Insider Alerts (Phase 4)</h2>
    <table><thead><tr><th>User</th><th>Role</th><th>Risk</th><th>Severity</th><th>Trigger Reasons</th></tr></thead><tbody>{insider_rows}</tbody></table>
  </div>

  <div class="card">
    <h2 style="margin-top:0;">Priority Compliance Gaps (Phase 5)</h2>
    <table><thead><tr><th>ID</th><th>Framework</th><th>Control</th><th>Status</th><th>Severity</th><th>Remediation</th></tr></thead><tbody>{gap_rows}</tbody></table>
  </div>

  <div class="card">
    <h2 style="margin-top:0;">Priority Recommendations & Honest Limitations</h2>
    <h3>Recommendations</h3><ul>{rec_items}</ul>
    <h3>Documented Prototype Limitations</h3><ul>{lim_items}</ul>
  </div>
</div>
</body>
</html>"""
    out_html.write_text(doc, encoding="utf-8")
    return out_html


def generate_all_reports(snapshot: Dict[str, Any], output_dir: Path) -> Dict[str, str]:
    """Write JSON, PNG, PDF, Markdown, and standalone HTML executive reports."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "executive_summary.json"
    png_path = output_dir / "executive_overview_charts.png"
    pdf_path = output_dir / "executive_security_report.pdf"
    md_path = output_dir / "executive_security_report.md"
    html_path = output_dir / "executive_security_report.html"

    json_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    render_charts_png(snapshot, png_path)
    render_executive_pdf(snapshot, png_path, pdf_path)
    render_executive_markdown(snapshot, md_path)
    render_executive_html(snapshot, png_path, html_path)

    return {
        "json": str(json_path),
        "png": str(png_path),
        "pdf": str(pdf_path),
        "md": str(md_path),
        "html": str(html_path),
    }
