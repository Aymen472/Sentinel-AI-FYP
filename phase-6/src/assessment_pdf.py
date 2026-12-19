"""Render the Sentinel-AI Professional Cybersecurity Assessment & AI Auditing Report (PDF, ReportLab).

Input is the dict built by assessment_data.collect_report_data(); every figure printed here comes from
that dict. Charts are matplotlib PNGs drawn in memory.
"""

from __future__ import annotations

import io
from datetime import timedelta
from typing import Any, Dict, List, Optional, Sequence
from xml.sax.saxutils import escape

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from reportlab.graphics.shapes import Drawing, Polygon, String  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.lib.enums import TA_CENTER  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # noqa: E402
from reportlab.lib.units import mm  # noqa: E402
from reportlab.platypus import (  # noqa: E402
    BaseDocTemplate, CondPageBreak, Frame, Image, KeepTogether, NextPageTemplate, PageBreak, PageTemplate,
    Paragraph, Spacer, Table, TableStyle,
)

from ai_investigation import LLM_NOT_ENABLED, investigate  # noqa: E402
from assessment_data import (  # noqa: E402
    BRUTE_FORCE_THRESHOLD, EVENT_WATCHLIST, LOCAL_TZ_NAME, LOCAL_TZ_OFFSET_HOURS, METHODOLOGY, ROLES, STATUS_MAP, fmt_local,
)


def _tz_label() -> str:
    return LOCAL_TZ_NAME

NAVY = colors.HexColor("#0B1F3A")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748B")
LIGHT = colors.HexColor("#F1F5F9")
LINE = colors.HexColor("#CBD5E1")
ACCENT = colors.HexColor("#0E7490")
LEVEL_COLORS = {"Critical": "#B91C1C", "High": "#EA580C", "Medium": "#CA8A04", "Low": "#15803D",
                "CRITICAL": "#B91C1C", "HIGH": "#EA580C", "ELEVATED": "#CA8A04", "LOW": "#15803D"}
STATUS_COLORS = {"Compliant": "#15803D", "Partially Compliant": "#CA8A04", "Non-Compliant": "#B91C1C",
                 "Not Assessed": "#64748B", "Not Applicable": "#94A3B8"}
PAGE_W, PAGE_H = A4
MARGIN = 16 * mm
CONTENT_W = PAGE_W - 2 * MARGIN

_ss = getSampleStyleSheet()
ST = {
    "h1": ParagraphStyle("h1", parent=_ss["Heading1"], fontName="Helvetica-Bold", fontSize=16, textColor=NAVY, spaceBefore=2, spaceAfter=6),
    "h2": ParagraphStyle("h2", parent=_ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=ACCENT, spaceBefore=8, spaceAfter=4),
    "h3": ParagraphStyle("h3", parent=_ss["Heading3"], fontName="Helvetica-Bold", fontSize=9.5, textColor=SLATE, spaceBefore=6, spaceAfter=2),
    "body": ParagraphStyle("body", parent=_ss["BodyText"], fontName="Helvetica", fontSize=8.8, leading=11.6, textColor=colors.HexColor("#0F172A")),
    "small": ParagraphStyle("small", parent=_ss["BodyText"], fontName="Helvetica", fontSize=7.4, leading=9.2, textColor=MUTED),
    "cell": ParagraphStyle("cell", parent=_ss["BodyText"], fontName="Helvetica", fontSize=7.3, leading=8.9),
    "cellb": ParagraphStyle("cellb", parent=_ss["BodyText"], fontName="Helvetica-Bold", fontSize=7.3, leading=8.9),
    "hdr": ParagraphStyle("hdr", parent=_ss["BodyText"], fontName="Helvetica-Bold", fontSize=7.3, leading=8.9, textColor=colors.white),
    "bullet": ParagraphStyle("bullet", parent=_ss["BodyText"], fontName="Helvetica", fontSize=8.8, leading=11.4, leftIndent=10, bulletIndent=2),
    "kpi_v": ParagraphStyle("kpi_v", fontName="Helvetica-Bold", fontSize=15, leading=18, alignment=TA_CENTER, textColor=NAVY),
    "kpi_l": ParagraphStyle("kpi_l", fontName="Helvetica", fontSize=7.2, leading=8.8, alignment=TA_CENTER, textColor=MUTED),
    "cover_t": ParagraphStyle("cover_t", fontName="Helvetica-Bold", fontSize=24, leading=29, textColor=NAVY),
    "cover_s": ParagraphStyle("cover_s", fontName="Helvetica", fontSize=12, leading=16, textColor=SLATE),
}


# ------------------------------------------------------------------------------------------ small helpers
def P(text: Any, style: str = "body") -> Paragraph:
    return Paragraph(escape(str(text)) if not isinstance(text, Paragraph) else text, ST[style])


def PR(markup: str, style: str = "body") -> Paragraph:
    """Paragraph from trusted markup (only our own tags; data values must be escaped by the caller)."""
    return Paragraph(markup, ST[style])


def e(v: Any) -> str:
    return escape(str(v))


def n(v: Any) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, int):
        return f"{v:,}"
    if isinstance(v, float):
        return f"{v:,.2f}"
    return str(v)


def pct(v: Optional[float], digits: int = 2) -> str:
    return "n/a" if v is None else f"{v * 100:.{digits}f}%"


def tbl(rows: Sequence[Sequence[Any]], widths: Sequence[float], header: bool = True, zebra: bool = True,
        extra: Optional[List[Any]] = None, font: str = "cell") -> Table:
    data = []
    for i, r in enumerate(rows):
        data.append([c if isinstance(c, (Paragraph, Image, Table, Drawing)) else Paragraph(e(n(c)), ST["hdr" if header and i == 0 else font]) for c in r])
    t = Table(data, colWidths=[w * CONTENT_W for w in widths], repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, LINE),
             ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
             ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    if zebra:
        for i in range(1 if header else 0, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    if extra:
        style.extend(extra)
    t.setStyle(TableStyle(style))
    return t


def badge(text: str, color_hex: str) -> Table:
    t = Table([[Paragraph(f"<font color='white'><b>{e(text)}</b></font>", ST["cell"])]])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color_hex)),
                           ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                           ("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    return t


def note_box(markup: str, color_hex: str = "#E0F2FE", border: str = "#0E7490") -> Table:
    t = Table([[Paragraph(markup, ST["body"])]], colWidths=[CONTENT_W])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color_hex)),
                           ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor(border)),
                           ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                           ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return t


def kpi_row(items: List[tuple]) -> Table:
    cells = [[Paragraph(e(v), ST["kpi_v"]), Paragraph(e(l), ST["kpi_l"])] for v, l in items]
    t = Table([[Table([[c[0]], [c[1]]]) for c in cells]], colWidths=[CONTENT_W / len(items)] * len(items))
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.5, LINE),
                           ("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return t


def bullets(items: List[str], markup: bool = False) -> List[Paragraph]:
    return [Paragraph(i if markup else e(i), ST["bullet"], bulletText="•") for i in items]


def fig_image(fig: Any, width_frac: float = 1.0) -> Image:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=170, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    buf.seek(0)
    img = Image(buf)
    w = CONTENT_W * width_frac
    img.drawHeight = img.imageHeight * w / img.imageWidth
    img.drawWidth = w
    return img


def _style_ax(ax: Any) -> None:
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.tick_params(labelsize=7)
    ax.grid(axis="y", color="#E2E8F0", linewidth=0.6)
    ax.set_axisbelow(True)


def logo(size: float = 26 * mm) -> Drawing:
    d = Drawing(size, size)
    s = size
    d.add(Polygon([s * .5, s * .98, s * .92, s * .82, s * .86, s * .38, s * .5, s * .03, s * .14, s * .38, s * .08, s * .82],
                  fillColor=NAVY, strokeColor=ACCENT, strokeWidth=2))
    d.add(String(s * .5, s * .47, "S-AI", fontName="Helvetica-Bold", fontSize=s * .24, fillColor=colors.white, textAnchor="middle"))
    return d


# ------------------------------------------------------------------------------------------ charts
def chart_timeline(win: Dict[str, Any], net: Dict[str, Any]) -> Optional[Image]:
    tl = win.get("timeline") or []
    if not tl:
        return None
    from datetime import datetime
    xs = [(datetime.fromisoformat(k.replace("Z", "+00:00")) + timedelta(hours=LOCAL_TZ_OFFSET_HOURS)).replace(tzinfo=None) for k, _ in tl]
    ys = [v for _, v in tl]
    fig, ax = plt.subplots(figsize=(7.4, 2.0))
    ax.fill_between(xs, ys, step="post", color="#93C5FD", alpha=0.7, linewidth=0)
    ax.step(xs, ys, where="post", color="#1D4ED8", linewidth=0.9)
    for x, y in zip(xs, ys):
        if y == 0:
            ax.axvspan(x, x + (xs[1] - xs[0] if len(xs) > 1 else timedelta(minutes=1)), color="#FECACA", alpha=0.6, linewidth=0)
    ax.set_title(f"Windows events per {win.get('interval')} ({_tz_label()}; red = no events received)", fontsize=8)
    _style_ax(ax)
    import matplotlib.dates as mdates
    span = (xs[-1] - xs[0]).total_seconds() if len(xs) > 1 else 0
    ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks=4, maxticks=9))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M" if span <= 86400 else "%d %b %H:%M" if span <= 3 * 86400 else "%d %b"))
    ax.tick_params(axis="x", labelsize=6.5)
    return fig_image(fig)


def chart_attack_benign(net: Dict[str, Any]) -> Optional[Image]:
    if not net.get("available"):
        return None
    live, test = net.get("live", {}), net.get("test", {})
    labels = ["Live traffic", "Replay / test"]
    att = [live.get("attack", 0), test.get("attack", 0)]
    ben = [live.get("benign", 0), test.get("benign", 0)]
    types: Dict[str, int] = {}
    for k in ("live", "test"):
        for t, v in (net.get(k, {}).get("types") or {}).items():
            types[t] = types.get(t, 0) + v
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 2.3), gridspec_kw={"width_ratios": [1, 1.6]})
    ax = axes[0]
    x = range(len(labels))
    b1 = ax.bar([i - 0.18 for i in x], ben, 0.36, color="#22C55E", label="Benign")
    b2 = ax.bar([i + 0.18 for i in x], att, 0.36, color="#DC2626", label="Attack")
    ax.bar_label(b1, fontsize=6.5)
    ax.bar_label(b2, fontsize=6.5)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.legend(fontsize=6.5, frameon=False)
    ax.set_title("Attack vs benign flows", fontsize=8)
    _style_ax(ax)
    ax = axes[1]
    if types:
        it = sorted(types.items(), key=lambda kv: kv[1])[-10:]
        bars = ax.barh([k for k, _ in it], [v for _, v in it], color="#B91C1C")
        ax.bar_label(bars, fontsize=6.5, padding=2)
    else:
        ax.text(0.5, 0.5, "No attack categories in this period", ha="center", va="center", fontsize=7.5)
    ax.set_title("Attack categories (model family hypothesis)", fontsize=8)
    _style_ax(ax)
    ax.grid(axis="x", color="#E2E8F0", linewidth=0.6)
    fig.tight_layout()
    return fig_image(fig)


def chart_risk_matrix(risks: List[Dict[str, Any]]) -> Image:
    fig, ax = plt.subplots(figsize=(4.6, 3.4))
    for L in range(1, 6):
        for I in range(1, 6):
            lvl = None
            for name, lo, hi in METHODOLOGY["risk_bands"]:
                if lo <= L * I <= hi:
                    lvl = name
            ax.add_patch(plt.Rectangle((I - 0.5, L - 0.5), 1, 1, color=LEVEL_COLORS[lvl], alpha=0.28))
            ax.text(I + 0.38, L - 0.4, str(L * I), fontsize=5.5, color="#475569", ha="right")
    cells: Dict[tuple, List[str]] = {}
    for r in risks:
        cells.setdefault((r["likelihood"], r["impact"]), []).append(r["id"].replace("R-", ""))
    for (L, I), ids in cells.items():
        txt = ", ".join(ids[:6]) + ("..." if len(ids) > 6 else "")
        ax.text(I, L, txt, ha="center", va="center", fontsize=6.2, fontweight="bold", color="#0F172A", wrap=True)
    ax.set_xlim(0.5, 5.5)
    ax.set_ylim(0.5, 5.5)
    ax.set_xticks(range(1, 6))
    ax.set_yticks(range(1, 6))
    ax.set_xlabel("Impact", fontsize=7.5)
    ax.set_ylabel("Likelihood", fontsize=7.5)
    ax.tick_params(labelsize=7)
    ax.set_title("Risk heat map (numbers = risk IDs R-xx)", fontsize=8)
    return fig_image(fig, 0.62)


def chart_compliance(cs: Dict[str, Any]) -> Optional[Image]:
    fs = cs.get("function_scores") or {}
    nist = ["GOVERN", "IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER"]
    iso = [k for k in fs if k not in nist]
    if not fs:
        return None
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 2.3), gridspec_kw={"width_ratios": [1.4, 1]})
    for ax, keys, title in ((axes[0], [k for k in nist if k in fs], "NIST CSF 2.0 functions"), (axes[1], iso, "ISO/IEC 27001:2022 themes")):
        vals = [float(fs[k].get("assessed_compliance_pct") or 0) for k in keys]
        cols = ["#15803D" if v >= 80 else "#CA8A04" if v >= 60 else "#B91C1C" for v in vals]
        bars = ax.bar([k.replace(" Controls", "").title() for k in keys], vals, color=cols)
        ax.bar_label(bars, fmt="%.0f%%", fontsize=6.5)
        ax.set_ylim(0, 112)
        ax.set_title(title + " - assessed compliance %", fontsize=8)
        _style_ax(ax)
        ax.tick_params(axis="x", labelsize=6.3)
    fig.tight_layout()
    return fig_image(fig)


def chart_confusion(rows: List[Dict[str, Any]]) -> Optional[Image]:
    rows = [r for r in rows if r.get("tn") is not None]
    if not rows:
        return None
    fig, axes = plt.subplots(1, len(rows), figsize=(1.85 * len(rows), 2.0))
    if len(rows) == 1:
        axes = [axes]
    for ax, r in zip(axes, rows):
        m = [[r["tn"], r["fp"]], [r["fn"], r["tp"]]]
        ax.imshow(m, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{m[i][j]:,}", ha="center", va="center", fontsize=7,
                        color="white" if m[i][j] > max(max(m)) / 2 else "#0F172A")
        ax.set_xticks([0, 1])
        ax.set_xticklabels(["Pred benign", "Pred attack"], fontsize=5.8)
        ax.set_yticks([0, 1])
        ax.set_yticklabels(["Benign", "Attack"], fontsize=5.8)
        ax.set_title(r["model"].split(" (")[0], fontsize=7)
    fig.tight_layout()
    return fig_image(fig)


def chart_comparison(rows: List[Dict[str, Any]], cur_label: str) -> Optional[Image]:
    rows = [r for r in rows if isinstance(r.get("current"), (int, float)) or isinstance(r.get("previous"), (int, float))]
    rows = [r for r in rows if r["metric"] not in ("Windows events analysed", "Network flows scored")]
    if not rows:
        return None
    fig, ax = plt.subplots(figsize=(7.4, 2.2))
    x = range(len(rows))
    c = [r.get("current") or 0 for r in rows]
    p = [r.get("previous") or 0 for r in rows]
    b1 = ax.bar([i - 0.2 for i in x], p, 0.4, color="#94A3B8", label="Previous period")
    b2 = ax.bar([i + 0.2 for i in x], c, 0.4, color="#0E7490", label="Current period")
    ax.bar_label(b1, fontsize=6)
    ax.bar_label(b2, fontsize=6)
    ax.set_xticks(list(x))
    ax.set_xticklabels([r["metric"].replace(" (", "\n(") for r in rows], fontsize=5.8)
    ax.legend(fontsize=6.5, frameon=False)
    ax.set_title(f"Current ({cur_label}) vs previous period of equal length", fontsize=8)
    _style_ax(ax)
    return fig_image(fig)


# ------------------------------------------------------------------------------------------ document
class _Doc(BaseDocTemplate):
    def __init__(self, buf: io.BytesIO, d: Dict[str, Any]) -> None:
        super().__init__(buf, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=20 * mm, bottomMargin=16 * mm,
                         title="Sentinel-AI Professional Cybersecurity Assessment & AI Auditing Report",
                         author="Sentinel-AI automated reporting engine", subject=d["report_id"])
        self.d = d
        frame = Frame(MARGIN, 16 * mm, CONTENT_W, PAGE_H - 36 * mm, id="f")
        cover = Frame(MARGIN, 16 * mm, CONTENT_W, PAGE_H - 32 * mm, id="c")
        self.addPageTemplates([PageTemplate("cover", [cover], onPage=self._cover_page),
                               PageTemplate("body", [frame], onPage=self._body_page)])

    def _cover_page(self, c: Any, doc: Any) -> None:
        c.saveState()
        c.setFillColor(NAVY)
        c.rect(0, PAGE_H - 12 * mm, PAGE_W, 12 * mm, stroke=0, fill=1)
        c.rect(0, 0, PAGE_W, 9 * mm, stroke=0, fill=1)
        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 8)
        c.drawString(MARGIN, 3.3 * mm, "CONFIDENTIAL - INTERNAL USE ONLY")
        c.drawRightString(PAGE_W - MARGIN, 3.3 * mm, self.d["report_id"])
        c.restoreState()

    def _body_page(self, c: Any, doc: Any) -> None:
        c.saveState()
        c.setStrokeColor(LINE)
        c.setLineWidth(0.6)
        c.line(MARGIN, PAGE_H - 14 * mm, PAGE_W - MARGIN, PAGE_H - 14 * mm)
        c.setFont("Helvetica-Bold", 7.5)
        c.setFillColor(NAVY)
        c.drawString(MARGIN, PAGE_H - 12 * mm, "Sentinel-AI | Cybersecurity Assessment & AI Auditing Report")
        c.setFont("Helvetica", 7.2)
        c.setFillColor(MUTED)
        c.drawRightString(PAGE_W - MARGIN, PAGE_H - 12 * mm, f"{self.d['report_id']}  |  {self.d['range']['label']}")
        c.line(MARGIN, 12 * mm, PAGE_W - MARGIN, 12 * mm)
        c.setFillColor(colors.HexColor("#B91C1C"))
        c.setFont("Helvetica-Bold", 7)
        c.drawString(MARGIN, 8 * mm, "CONFIDENTIAL - INTERNAL USE ONLY")
        c.setFillColor(MUTED)
        c.setFont("Helvetica", 7)
        c.drawCentredString(PAGE_W / 2, 8 * mm, "Academic prototype assessment - not an official NIST/ISO certification")
        c.drawRightString(PAGE_W - MARGIN, 8 * mm, f"Page {doc.page}")
        c.restoreState()


# ------------------------------------------------------------------------------------------ sections
def _sev_counts(d: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    net, ins = d["network"], d["insider"]
    notable_sev: Dict[str, int] = {}
    for x in d["notables"]:
        notable_sev[x["notable"]] = notable_sev.get(x["notable"], 0) + x["count"]
    bf_hi = sum(1 for b in d["brute_force"] if b["burst"] and b["success_after"])
    bf_med = sum(1 for b in d["brute_force"] if b["burst"] and not b["success_after"])
    rows = {}
    for lvl in ("critical", "high", "medium", "low"):
        rows[lvl] = {
            "net_live": (net.get("live", {}).get("severity") or {}).get(lvl, 0),
            "net_test": (net.get("test", {}).get("severity") or {}).get(lvl, 0),
            "insider": (ins.get("alert_severity") or {}).get(lvl, 0),
            "windows": notable_sev.get(lvl, 0) + (bf_hi if lvl == "high" else bf_med if lvl == "medium" else 0),
        }
    return rows


def section_cover(d: Dict[str, Any]) -> List[Any]:
    r = d["range"]
    gen = d["generated"]
    out: List[Any] = [Spacer(1, 16 * mm), logo(), Spacer(1, 6 * mm),
                      PR("SENTINEL-AI", "h2"),
                      PR("Professional Cybersecurity Assessment &amp; AI Auditing Report", "cover_t"), Spacer(1, 3 * mm),
                      PR("AI-driven Critical National Infrastructure (CNI) security monitoring: SIEM telemetry, hybrid network IDS, "
                         "insider-threat UEBA and NIST CSF 2.0 / ISO/IEC 27001:2022 compliance auditing.", "cover_s"),
                      Spacer(1, 12 * mm)]
    rows = [
        ["Organization", d["org"]],
        ["Report ID", d["report_id"]],
        ["Report generated", f"{fmt_local(gen)} {d['tz_name']}  ({gen.strftime('%Y-%m-%d %H:%M:%S')} UTC)"],
        ["Monitoring period", f"{r['label']}"],
        ["Period start / end", f"{fmt_local(r['start'])}  to  {fmt_local(r['end'])}  {d['tz_name']}"],
        ["Comparison period", f"{fmt_local(r['prev_start'])}  to  {fmt_local(r['prev_end'])}"],
        ["Confidentiality", "CONFIDENTIAL - Internal Use Only. Contains host names, account names and IP addresses."],
        ["Prepared by", "Sentinel-AI automated reporting engine (Phase 6 SOC Command Center)"],
        ["Intended readers", "Management (Sections 1-2, 9-10) and security analysts / auditors (Sections 3-8, 11)"],
    ]
    t = tbl(rows, [0.26, 0.74], header=False, zebra=True,
            extra=[("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0"))])
    out += [t, Spacer(1, 10 * mm),
            note_box("<b>Scope and honesty statement.</b> Every number in this report comes from live Elasticsearch telemetry for the "
                     "selected period or from the project's verified evaluation reports. Machine-learning performance is taken only from "
                     "held-out test sets, never from alert counts. Compliance status comes from Phase 5 evidence, never from AI. "
                     "This is an academic prototype assessment, not an official NIST or ISO certification.", "#F8FAFC", "#94A3B8"),
            NextPageTemplate("body"), PageBreak()]
    return out


def section_exec(d: Dict[str, Any]) -> List[Any]:
    win, net, ins = d["windows"], d["network"], d["insider"]
    tl = d["threat_level"]
    live_att = net.get("live", {}).get("attack", 0)
    test_att = net.get("test", {}).get("attack", 0)
    bursts = sum(1 for b in d["brute_force"] if b["burst"])
    suspicious = live_att + (ins.get("alerts") or 0) + (win.get("failed_logons") or 0) + sum(x["count"] for x in d["notables"])
    total_logs = sum(x or 0 for x in (win.get("total"), net.get("total"), ins.get("sessions"), d["auth"].get("total")))
    out: List[Any] = [PR("2. Executive Summary", "h1"),
                      PR(f"This report covers <b>{e(d['range']['label'])}</b> ({e(fmt_local(d['range']['start']))} to "
                         f"{e(fmt_local(d['range']['end']))} {e(d['tz_name'])}). It is written in plain language for management; the "
                         "technical evidence behind each statement is in Sections 3 to 11.", "body"), Spacer(1, 4)]
    out.append(kpi_row([(n(total_logs), "Logs / events analysed"), (n(live_att), "Attacks detected (live traffic)"),
                        (n(test_att), "Attack detections in replay / test data"), (n(suspicious), "Suspicious activities")]))
    out.append(Spacer(1, 6))
    col = LEVEL_COLORS[tl["level"]]
    out.append(note_box(f"<b>Overall security status for this period: <font color='{col}'>{e(tl['level'])}</font></b><br/>"
                        f"Why: {e('; '.join(tl['reasons']))}.", "#FFF7ED" if tl["level"] != "LOW" else "#F0FDF4", col))
    posture = ((d["sources"].get("executive_summary") or {}).get("executive_summary") or {}).get("unified_posture") or {}
    if posture:
        gen = ((d["sources"].get("executive_summary") or {}).get("metadata") or {}).get("generated_utc")
        out += [Spacer(1, 4), PR(f"<b>Current security posture (Phase 6 dual scoring, point-in-time at {e(fmt_local(gen))}):</b> "
                                 f"Security Posture <b>{e(n(posture.get('overall_score')))}/100, grade {e(posture.get('grade'))}</b>, "
                                 f"active-threat risk <b>{e(posture.get('active_threat_risk_level'))}</b>; Operational Health "
                                 f"<b>{e(n(posture.get('operational_health_score')))}/100</b>. Penalties applied: "
                                 f"{e(n(posture.get('total_penalty_points')))} points.", "body")]
    sev = _sev_counts(d)
    out += [PR("Alerts by severity", "h2"),
            tbl([["Severity", "Network AI (live)", "Network AI (replay/test)", "Insider UEBA", "Windows log findings"]] +
                [[k.title(), v["net_live"], v["net_test"], v["insider"], v["windows"]] for k, v in sev.items()],
                [0.2, 0.2, 0.22, 0.18, 0.2]),
            PR("Severities are the values each detector emits. No detector emits 'Critical'; Critical is used only for risks in the "
               "risk register (Section 6). Windows log findings use the documented rules in Section 11.", "small")]
    out.append(PR("Most important findings", "h2"))
    top = [r for r in d["risks"] if r["level"] in ("Critical", "High")][:5] or d["risks"][:3]
    out += bullets([f"<b>{e(r['level'])}</b> - {e(r['title'])}: {e(r['description'])}" for r in top], markup=True)
    if bursts:
        out += bullets([f"{bursts} account(s) crossed the brute-force threshold ({BRUTE_FORCE_THRESHOLD}+ failed logons)."])
    out.append(PR("Top recommendations", "h2"))
    out += bullets([f"<b>{e(x['priority'])}</b> ({e(x['owner'])}, by {e(x['deadline'])}): {e(x['recommendation'])}" for x in d["recommendations"][:5]], markup=True)
    out.append(PageBreak())
    return out


def section_monitoring(d: Dict[str, Any]) -> List[Any]:
    win, net, ins, auth = d["windows"], d["network"], d["insider"], d["auth"]
    out: List[Any] = [PR("3. System Monitoring Overview", "h1")]
    if not win.get("available"):
        out.append(note_box("Windows event data could not be queried for this period (see Section 11, data limitations).", "#FEF2F2", "#B91C1C"))
    total = sum(x or 0 for x in (win.get("total"), net.get("total"), ins.get("sessions"), auth.get("total")))
    rows = [["Data source (Elasticsearch index)", "Records in period", "What it contains"],
            ["sentinel-windows-* (Winlogbeat)", win.get("total"), "Windows Security, System, Application and PowerShell event logs"],
            ["sentinel-ml-alerts (Phase 3)", net.get("total"), "Network flows scored by the hybrid ML IDS (live + replay/test)"],
            ["sentinel-insider-alerts (Phase 4)", ins.get("sessions"), "User sessions scored by the insider-threat UEBA engine"],
            ["sentinel-auth-* (app auth log)", auth.get("total"), "Application login records shipped through Logstash"],
            ["Total logs collected", total, "All of the above, for the selected period"]]
    out.append(tbl(rows, [0.32, 0.16, 0.52], extra=[("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold")]))
    out.append(Spacer(1, 4))
    out.append(PR(f"<b>Monitoring window:</b> requested {e(fmt_local(d['range']['start']))} to {e(fmt_local(d['range']['end']))}; "
                  f"first event received {e(fmt_local(win.get('first')))}, last event received {e(fmt_local(win.get('last')))} ({e(d['tz_name'])}).", "body"))
    out.append(PR("Monitored systems / hosts", "h2"))
    hrows = [["Host", "Events", "First event", "Last event", "Log channels (events)"]]
    for h in win.get("hosts", []):
        hrows.append([h["host"], h["events"], fmt_local(h["first"]), fmt_local(h["last"]),
                      ", ".join(f"{c} ({v['events']:,})" for c, v in h["channels"].items())])
    if len(hrows) == 1:
        hrows.append(["No host sent events in this period", "", "", "", ""])
    out.append(tbl(hrows, [0.18, 0.1, 0.17, 0.17, 0.38]))
    img = chart_timeline(win, net)
    if img:
        out += [Spacer(1, 4), img]
    sec = win.get("security_ids", {})
    out.append(PR("Authentication activity (Windows Security log)", "h2"))
    arows = [["Event", "Meaning", "Count"]]
    for eid in ("4624", "4625", "4634", "4647", "4648", "4672", "4740"):
        w = next(x for x in EVENT_WATCHLIST if x["id"] == eid)
        arows.append([eid, w["name"], sec.get(eid, 0)])
    lt_names = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock", "10": "RemoteInteractive (RDP)", "11": "Cached interactive"}
    lt = ", ".join(f"type {k} {lt_names.get(k, '')} ({v:,})" for k, v in (win.get("logon_types") or {}).items()) or "none"
    au = ", ".join(f"{u} ({c:,})" for u, c in (win.get("logon_users") or [])[:8]) or "none"
    out += [tbl(arows, [0.1, 0.7, 0.2]), Spacer(1, 3),
            PR(f"<b>Successful logon types:</b> {e(lt)}.<br/><b>Accounts with successful logons:</b> {e(au)}.", "small")]
    if auth.get("available") and auth.get("total"):
        out.append(PR(f"<b>Application authentication log:</b> {n(auth['total'])} records; status {e(', '.join(f'{k}={v}' for k, v in auth['status'].items()))}; "
                      f"accounts {e(', '.join(u for u, _ in auth['users'][:5]))}.", "small"))
    out.append(PR("Network activity", "h2"))
    if net.get("available") and net.get("total"):
        ds = ", ".join(f"{k} ({v:,})" for k, v in (net.get("datasets") or {}).items())
        out.append(PR(f"{n(net['total'])} network flows were scored by the hybrid IDS: {n(net['live']['flows'])} live and "
                      f"{n(net['test']['flows'])} replay/test. Datasets: {e(ds)}.", "body"))
    else:
        out.append(PR("No network flows were scored in this period (the Phase 3 flow pipeline was idle or not running).", "body"))
    out.append(PR("System activity", "h2"))
    sysids = win.get("system_ids", {})
    top_sys = ", ".join(f"{k} ({v:,})" for k, v in sorted(sysids.items(), key=lambda kv: -kv[1])[:8]) or "none"
    ch = win.get("channels", {})
    out.append(PR(f"Process creation events (4688): <b>{n(sec.get('4688', 0))}</b>; PowerShell channel events: "
                  f"<b>{n(ch.get('Windows PowerShell', 0))}</b>; System log events: <b>{n(ch.get('System', 0))}</b> "
                  f"(top IDs: {e(top_sys)}); Application log events: <b>{n(ch.get('Application', 0))}</b>.", "body"))
    out.append(PR("Log collection failures and monitoring gaps", "h2"))
    gaps = win.get("gaps", [])
    if gaps:
        grows = [["Host", "Gap type", "From", "Duration", "Note"]]
        for g in gaps[:14]:
            if g.get("type") == "channel_silent":
                grows.append([g["host"], f"Channel silent: {g['channel']}", fmt_local(g["silent_since"]), f"{g['duration_min']:,} min to period end",
                              "No events since then (may be normal inactivity or a collector failure)"])
            else:
                grows.append([g["host"], "No events received", fmt_local(g["from"]), f"{g['duration_min']:,} min",
                              f"{g['buckets']} empty {win.get('interval')} bucket(s)"])
        out.append(tbl(grows, [0.17, 0.22, 0.17, 0.16, 0.28]))
        if len(gaps) > 14:
            out.append(PR(f"{len(gaps) - 14} further gap(s) omitted.", "small"))
    else:
        out.append(PR("No collection gaps detected: every host that reported in the period sent events in every time bucket.", "body"))
    out.append(PageBreak())
    return out


def section_threats(d: Dict[str, Any]) -> List[Any]:
    net, ins, win = d["network"], d["insider"], d["windows"]
    out: List[Any] = [PR("4. Threat Detection &amp; Attack Analysis", "h1"),
                      PR("Detections from the Phase 2/3 hybrid network IDS (Random Forest + XGBoost + DNN), the Phase 4 insider UEBA engine "
                         "and rule-based checks on Windows logs. Replay/test detections (CICIDS2017 benchmark rows replayed to prove the "
                         "pipeline) are always shown separately from live traffic.", "body")]
    img = chart_attack_benign(net)
    if img:
        out.append(img)
    if net.get("available"):
        live, test = net.get("live", {}), net.get("test", {})
        conf = net.get("confidence") or {}
        out.append(tbl([["", "Live traffic", "Replay / test"],
                        ["Flows scored", live.get("flows"), test.get("flows")],
                        ["ATTACK predictions", live.get("attack"), test.get("attack")],
                        ["BENIGN predictions", live.get("benign"), test.get("benign")],
                        ["High-severity attacks", (live.get("severity") or {}).get("high", 0), (test.get("severity") or {}).get("high", 0)]],
                       [0.4, 0.3, 0.3]))
        out.append(PR(f"First / last detection in period: {e(fmt_local(net.get('first')))} / {e(fmt_local(net.get('last')))}. "
                      f"Model confidence on ATTACK flows: mean {e(n(conf.get('avg')))}, min {e(n(conf.get('min')))}, max {e(n(conf.get('max')))} "
                      "(prototype score, not a calibrated probability).", "small"))
        src = ", ".join(f"{ip} ({c})" for ip, c in net.get("top_src", [])[:8]) or "none"
        dst = ", ".join(f"{ip} ({c})" for ip, c in net.get("top_dst", [])[:8]) or "none"
        out.append(PR(f"<b>Top source IPs (attack flows):</b> {e(src)}<br/><b>Top destination IPs / affected systems:</b> {e(dst)}", "body"))
        alerts = net.get("alerts") or []
        if alerts:
            out.append(PR("Highest-risk network detections (supporting evidence)", "h2"))
            rows = [["Time", "Origin", "Source -> Destination", "Category", "Sev.", "Conf.", "RF / XGB / DNN", "Evidence (doc / top features)"]]
            for a in alerts[:14]:
                ms = a.get("model_scores") or {}
                sc = " / ".join(f"{ms.get(k):.2f}" if isinstance(ms.get(k), (int, float)) else "-" for k in ("random_forest", "xgboost", "dnn"))
                feats = "; ".join(f"{f}" for f, _ in (a.get("top_features") or [])[:2]) or "-"
                rows.append([fmt_local(a["timestamp"]), "test" if a["test_run"] else "LIVE", f"{a.get('src_ip')} -> {a.get('dst_ip')}:{a.get('dst_port')}",
                             a.get("threat_type"), a.get("severity"), n(a.get("confidence")), sc,
                             f"{a.get('flow_id') or a.get('doc_id')}; {feats}"])
            out.append(tbl(rows, [0.12, 0.06, 0.2, 0.11, 0.06, 0.08, 0.13, 0.24]))
    else:
        out.append(PR("Network detection data could not be queried for this period.", "body"))
    # Brute force / Windows
    out.append(PR("Authentication attacks and affected accounts (Windows)", "h2"))
    bf = d["brute_force"]
    if bf:
        rows = [["Account", "Failed logons", "Source IPs", "Hosts", "First / last failure", f"Burst (>= {BRUTE_FORCE_THRESHOLD})", "Later successful logon"]]
        for b in bf:
            rows.append([b["user"], b["count"], ", ".join(b["ips"]) or "-", ", ".join(b["hosts"]) or "-",
                         f"{fmt_local(b['first'])} / {fmt_local(b['last'])}", "YES" if b["burst"] else "no",
                         f"YES at {fmt_local(b['first_success'])}" if b["success_after"] else "no"])
        out.append(tbl(rows, [0.15, 0.09, 0.14, 0.14, 0.24, 0.1, 0.14]))
    else:
        out.append(PR("No failed Windows logons (Event 4625, Security channel) in this period.", "body"))
    if d["notables"]:
        out.append(PR("Notable Windows events (log evidence)", "h2"))
        rows = [["Event ID", "Meaning", "Rule severity", "Count", "Latest evidence (time / host / account / record id)"]]
        for x in d["notables"]:
            ev = x["evidence"][0] if x["evidence"] else {}
            rows.append([x["id"], x["name"], x["notable"], x["count"],
                         f"{fmt_local(ev.get('timestamp'))} / {ev.get('host')} / {ev.get('user')} / {ev.get('record_id')}"])
        out.append(tbl(rows, [0.08, 0.27, 0.1, 0.07, 0.48]))
    # Insider
    out.append(PR("Insider-threat (UEBA) detections and affected user accounts", "h2"))
    if ins.get("available") and ins.get("sessions"):
        sev_txt = ", ".join(f"{k}={v}" for k, v in (ins.get("alert_severity") or {}).items()) or "none"
        ds_txt = ", ".join(f"{k} ({v})" for k, v in (ins.get("datasets") or {}).items())
        out.append(PR(f"{n(ins['sessions'])} sessions scored, {n(ins['alerts'])} alert(s) ({e(sev_txt)}). Datasets: {e(ds_txt)}.", "body"))
        rows = [["Time", "User / host", "Risk (ML / baseline)", "Severity", "Reasons (model evidence)"]]
        for a in (ins.get("top_alerts") or [])[:8]:
            rows.append([fmt_local(a["timestamp"]), f"{a['user']} / {a.get('host') or '-'}",
                         f"{n(a['risk_score'])} ({n(a['ml_score'])} / {n(a['baseline_score'])})", a.get("severity"),
                         "; ".join(str(r) for r in (a.get("reasons") or [])[:3])])
        if len(rows) > 1:
            out.append(tbl(rows, [0.13, 0.2, 0.14, 0.08, 0.45]))
    else:
        out.append(PR("No insider UEBA sessions were scored in this period.", "body"))
    out.append(PageBreak())
    return out


def section_ai(d: Dict[str, Any]) -> List[Any]:
    res = investigate(d)
    st = res["status"]
    d["ai_status"] = st
    out: List[Any] = [PR("5. AI-Powered Threat Investigation", "h1")]
    if not st.get("enabled"):
        off = d.get("ai_enabled") is False
        head = ("AI explanations switched off for this report (fast mode)." if off else f"{e(st.get('message') or LLM_NOT_ENABLED)}.")
        tail = ("Generate the report again with AI turned on to add them." if off else f"Planned: {e(st.get('planned', ''))}")
        out.append(note_box(f"<b>{head}</b> AI-generated explanations, attack-scenario narratives and the agentic "
                            f"investigation will appear here once the local LLM is connected. {tail} "
                            "Below, for each incident, the <b>rule-based correlation</b> and the steps of the <b>read-only investigation agent</b> "
                            "(rule-based planner while no LLM is connected) are shown. No AI is involved in these checks.", "#FEF9C3", "#CA8A04"))
    else:
        out.append(note_box(f"AI provider: <b>{e(st.get('provider'))}</b>, model <b>{e(st.get('model'))}</b>, running locally on the SOC host "
                            "(no cloud API). The AI only explains the rule-based evidence shown for each incident; it does not change risk "
                            "levels, compliance status or metrics. Any IP address or event ID the model mentions that is not in the "
                            "evidence is flagged in the text. Small local models can still be wrong: treat the text as a draft for the analyst."))
    if not res["incidents"]:
        out.append(PR("No incidents to investigate in this period.", "body"))
    for inc in res["incidents"]:
        sev = str(inc.get("severity") or "-")
        color = LEVEL_COLORS.get(sev.title(), "#64748B")
        head = Table([[Paragraph(f"<b>{e(inc['id'])}</b> - {e(inc['type'])}", ST["body"]),
                       badge(("LIVE" if inc["live"] else "REPLAY/TEST") + f" | {sev.upper()}", color)]],
                     colWidths=[CONTENT_W * 0.72, CONTENT_W * 0.28])
        head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BACKGROUND", (0, 0), (-1, -1), LIGHT)]))
        ai = inc.get("ai") or {}
        ai_ok = ai.get("status") == "ok"
        ai_txt = ai.get("text") or LLM_NOT_ENABLED
        if ai_ok:
            ai_txt += f"  [local LLM {ai.get('model')}{', cached' if ai.get('cached') else ''}; AI-generated - verify against the evidence above]"
        impact = inc.get("impact") or "-"
        if ai_ok and ai.get("impact"):
            impact = f"{impact} AI view: {ai['impact']}"
        scen = ai.get("scenario") or (ai_txt if ai.get("status") in ("skipped", "error") else LLM_NOT_ENABLED + " (narrative pending)")
        rows = [
            ["Summary", P(inc["summary"], "cell")],
            ["Why it was flagged / related events (rule-based correlation)", bullets_cell(inc["evidence"])],
            ["AI-generated explanation", P(ai_txt, "cell")],
            ["Possible attack scenario", P(scen, "cell")],
            ["Potential impact", P(impact, "cell")],
            ["Investigation by AI agent", agent_cell(inc.get("agent"))],
            ["Recommended response actions", bullets_cell(inc.get("actions") or [])],
            ["Analyst approval / decision", P(inc.get("decision") or "-", "cell")],
        ]
        body = tbl(rows, [0.26, 0.74], header=False, zebra=False,
                   extra=[("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8FAFC"))])
        out += [Spacer(1, 5), KeepTogether([head, body])]
    out.append(PageBreak())
    return out


def agent_cell(agent: Optional[Dict[str, Any]]) -> Any:
    if not agent or not agent.get("steps"):
        why = (agent or {}).get("error") or (agent or {}).get("planner") or "not run"
        return P(f"Read-only investigation agent did not run for this incident ({why}).", "cell")
    head = (f"Read-only agent, planner: {agent.get('planner')}; window {agent['window']['start'][:16]} to "
            f"{agent['window']['end'][:16]} UTC. Steps performed:")
    items = [f"{i}. {s['tool']}({s['arg']}) -> {s.get('summary')}" for i, s in enumerate(agent["steps"], 1)]
    t = Table([[P(head, "cell")]] + [[Paragraph(e(x), ST["cell"])] for x in items])
    t.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    return t


def bullets_cell(items: List[str]) -> Table:
    t = Table([[Paragraph(e(i), ST["cell"], bulletText="•")] for i in items] or [[P("-", "cell")]])
    t.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    return t


def section_risk(d: Dict[str, Any]) -> List[Any]:
    risks = d["risks"]
    out: List[Any] = [PR("6. Risk Assessment", "h1"),
                      PR(f"Methodology: {e(METHODOLOGY['risk_matrix'])} Bands: " +
                         ", ".join(f"<b>{b[0]}</b> {b[1]}-{b[2]}" for b in METHODOLOGY["risk_bands"]) +
                         ". Likelihood and impact are assigned by the written rules below from the evidence in this report, "
                         "not by judgement or AI.", "body")]
    lrows = [["Likelihood", "Rule"]] + [[f"{s} {name}", rule] for s, name, rule in METHODOLOGY["likelihood_scale"]]
    irows = [["Impact", "Rule"]] + [[f"{s} {name}", rule] for s, name, rule in METHODOLOGY["impact_scale"]]
    side = Table([[tbl(lrows, [0.13, 0.37]), tbl(irows, [0.13, 0.37])]], colWidths=[CONTENT_W * 0.5, CONTENT_W * 0.5])
    side.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 2)]))
    out += [side, PR("Phase 5 control gaps: impact from gap severity (critical 4, high 3, medium 2, low 1); likelihood 4 if "
                     "Non-Compliant, 3 if Partially Compliant or not assessed.", "small")]
    out.append(chart_risk_matrix(risks))
    out.append(PR("Risk register", "h2"))
    rows = [["ID", "Risk description", "L", "I", "Score / level", "Affected asset", "Mitigation"]]
    extra = []
    for i, r in enumerate(risks, start=1):
        rows.append([r["id"], P(f"{r['title']}. {r['description']}", "cell"), r["likelihood"], r["impact"],
                     f"{r['score']} {r['level']}", r["asset"], P(r["mitigation"], "cell")])
        extra.append(("TEXTCOLOR", (4, i), (4, i), colors.HexColor(LEVEL_COLORS[r["level"]])))
        extra.append(("FONTNAME", (4, i), (4, i), "Helvetica-Bold"))
    out.append(tbl(rows, [0.06, 0.36, 0.04, 0.04, 0.09, 0.14, 0.27], extra=extra))
    out.append(PageBreak())
    return out


def section_compliance(d: Dict[str, Any]) -> List[Any]:
    cs = d["sources"].get("compliance_summary") or {}
    ctrls = d["sources"].get("compliance_controls") or []
    out: List[Any] = [PR("7. Compliance Assessment (NIST CSF 2.0 &amp; ISO/IEC 27001:2022)", "h1")]
    if not cs:
        out += [note_box("Phase 5 compliance results are not available, so no compliance status is reported.", "#FEF2F2", "#B91C1C"), PageBreak()]
        return out
    ov = cs.get("overall", {})
    out.append(PR(f"Source: Phase 5 automated + manual-auditor assessment generated {e(fmt_local(cs.get('generated_utc')))} "
                  f"({e(cs.get('posture_band'))}). Statuses come only from Phase 5 evidence (live probes, configuration checks and "
                  "hash-verified policy documents), never from AI. Evidence coverage "
                  f"<b>{e(n(ov.get('evidence_coverage_pct')))}%</b> of {e(n(ov.get('applicable_controls')))} applicable controls; "
                  f"assessed compliance <b>{e(n(ov.get('assessed_compliance_pct')))}%</b>; conservative readiness "
                  f"<b>{e(n(ov.get('conservative_readiness_pct')))}%</b>.", "body"))
    img = chart_compliance(cs)
    if img:
        out.append(img)
    fs = cs.get("function_scores") or {}
    by_fn: Dict[str, Dict[str, int]] = {}
    for c in ctrls:
        st = STATUS_MAP.get(c.get("status"), c.get("status"))
        by_fn.setdefault(c.get("function"), {}).setdefault(st, 0)
        by_fn[c.get("function")][st] += 1
    rows = [["Function / theme", "Controls", "Compliant", "Partially", "Non-Compl.", "Not Assessed", "N/A", "Assessed %"]]
    for fn in ["GOVERN", "IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER"] + [k for k in fs if k not in ("GOVERN", "IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER")]:
        if fn not in fs:
            continue
        b = by_fn.get(fn, {})
        rows.append([fn.title() if fn.isupper() else fn, fs[fn].get("total_controls"), b.get("Compliant", 0), b.get("Partially Compliant", 0),
                     b.get("Non-Compliant", 0), b.get("Not Assessed", 0), b.get("Not Applicable", 0), f"{fs[fn].get('assessed_compliance_pct')}%"])
    out.append(tbl(rows, [0.24, 0.1, 0.1, 0.1, 0.1, 0.12, 0.08, 0.16]))
    out.append(PR("Control-level assessment, evidence and findings", "h2"))
    rows = [["Control ref.", "Framework", "Control", "Status", "Evidence (source / reference)", "Finding / recommendation"]]
    extra = []
    for i, c in enumerate(ctrls, start=1):
        st = STATUS_MAP.get(c.get("status"), c.get("status"))
        rec = c.get("remediation") if st not in ("Compliant", "Not Applicable") else "No gap identified."
        rows.append([c.get("control_id"), "NIST CSF 2.0" if "NIST" in str(c.get("framework")) else "ISO 27001:2022", P(c.get("control"), "cell"), st,
                     P(f"{c.get('source')}: {c.get('evidence_summary')} [{c.get('evidence_ref') or '-'}]", "cell"), P(rec, "cell")])
        extra.append(("TEXTCOLOR", (3, i), (3, i), colors.HexColor(STATUS_COLORS.get(st, "#0F172A"))))
        extra.append(("FONTNAME", (3, i), (3, i), "Helvetica-Bold"))
    out.append(tbl(rows, [0.08, 0.1, 0.15, 0.1, 0.32, 0.25], extra=extra))
    if cs.get("disclaimer"):
        out.append(PR(e(cs["disclaimer"]), "small"))
    out.append(PageBreak())
    return out


def section_ml(d: Dict[str, Any]) -> List[Any]:
    ml = d["ml"]
    out: List[Any] = [PR("8. Machine Learning Model Performance", "h1"),
                      note_box("All metrics below are computed on <b>held-out test sets</b> recorded in the project's frozen evaluation "
                               "reports. They are not derived from operational alert counts. Attack is the positive class; FPR = FP/(FP+TN), "
                               "FNR = FN/(FN+TP).", "#F8FAFC", "#94A3B8")]
    out.append(PR("Network intrusion detection (Phase 2, CICIDS2017)", "h2"))
    if ml["network"]:
        sr = ml.get("network_split_rows") or {}
        out.append(PR(f"Protocol: {e(ml.get('network_protocol') or '-')[:300]} Features: {e(n(ml.get('network_feature_count')))}; "
                      f"split rows train/validation/test = {e(n(sr.get('train')))} / {e(n(sr.get('validation')))} / {e(n(sr.get('test')))}. "
                      f"Hybrid weights: {e(ml.get('hybrid_weights'))}.", "small"))
        rows = [["Model", "Test rows", "Accuracy", "Precision", "Recall", "F1-score", "FPR", "FNR", "Threshold"]]
        for r in ml["network"]:
            rows.append([r["model"], r["rows"], pct(r["accuracy"]), pct(r["precision"]), pct(r["recall"]), pct(r["f1"]),
                         pct(r["fpr"]), pct(r["fnr"]), f"{r['threshold']:.4f}" if isinstance(r.get("threshold"), float) else n(r.get("threshold"))])
        rows.append(["SVM", "-", "not trained", "-", "-", "-", "-", "-", "-"])
        out.append(tbl(rows, [0.24, 0.09, 0.09, 0.09, 0.09, 0.09, 0.09, 0.09, 0.13],
                       extra=[("FONTNAME", (0, len(rows) - 2), (-1, len(rows) - 2), "Helvetica-Bold")]))
        out.append(PR(e(ml["svm_note"]), "small"))
        img = chart_confusion(ml["network"])
        if img:
            out += [PR("Confusion matrices (held-out test set)", "h3"), img]
    else:
        out.append(PR("Network model evaluation report not available.", "body"))
    out.append(PR("Insider-threat UEBA (Phase 4)", "h2"))
    if ml["insider"]:
        rows = [["Model / dataset (held-out test)", "Accuracy", "Precision", "Recall", "F1-score", "FPR", "FNR", "ROC-AUC", "TN / FP / FN / TP"]]
        for r in ml["insider"]:
            rows.append([P(f"{r['model']} - {r['split'].replace('held-out test - ', '')}", "cell"), pct(r["accuracy"]), pct(r["precision"]),
                         pct(r["recall"]), n(r["f1"]), pct(r["fpr"]), pct(r["fnr"]), n(r["roc_auc"]), f"{r['tn']} / {r['fp']} / {r['fn']} / {r['tp']}"])
        out.append(tbl(rows, [0.27, 0.08, 0.08, 0.08, 0.08, 0.08, 0.08, 0.09, 0.16]))
    if ml.get("generalisation_limits"):
        out.append(PR("Known generalisation limits (Phase 7 verification, honest scope)", "h3"))
        out += bullets(ml["generalisation_limits"])
    out.append(PageBreak())
    return out


def section_recs(d: Dict[str, Any]) -> List[Any]:
    out: List[Any] = [PR("9. Security Recommendations &amp; Action Plan", "h1"),
                      PR("One action per risk in Section 6, ordered by priority. Owners follow the project RACI matrix (GV.RR-02). "
                         "Deadlines are counted from the report date: " +
                         ", ".join(f"{k} {v} days" for k, v in METHODOLOGY["deadline_days"].items()) +
                         ". Status starts as Pending and becomes In Progress / Completed when an analyst updates the linked case.", "body")]
    rows = [["Priority", "Issue (risk)", "Recommended action", "Responsible", "Deadline", "Status", "Ref."]]
    extra = []
    for i, x in enumerate(d["recommendations"], start=1):
        rows.append([x["priority"], P(f"{x['risk_id']}: {x['issue']}", "cell"), P(x["recommendation"], "cell"), x["owner"],
                     x["deadline"], x["status"], P(x["refs"] or "-", "cell")])
        extra.append(("TEXTCOLOR", (0, i), (0, i), colors.HexColor(LEVEL_COLORS[x["priority"]])))
        extra.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    out.append(tbl(rows, [0.08, 0.2, 0.34, 0.13, 0.09, 0.08, 0.08], extra=extra))
    out.append(PageBreak())
    return out


def section_compare(d: Dict[str, Any]) -> List[Any]:
    r = d["range"]
    out: List[Any] = [PR("10. Comparative Security Analysis", "h1"),
                      PR(f"Current period ({e(fmt_local(r['start']))} to {e(fmt_local(r['end']))}) compared with the previous period of the "
                         f"same length ({e(fmt_local(r['prev_start']))} to {e(fmt_local(r['prev_end']))}).", "body")]
    rows = [["Metric", "Previous", "Current", "Change", "Trend"]]
    for x in d["comparison"]:
        ch = "-" if x["delta"] is None else (f"{x['delta']:+,}" + (f" ({x['pct']:+.1f}%)" if x.get("pct") is not None else ""))
        rows.append([x["metric"], n(x["previous"]), n(x["current"]), ch, x["trend"]])
    out.append(tbl(rows, [0.38, 0.15, 0.15, 0.18, 0.14]))
    img = chart_comparison(d["comparison"], r["label"])
    if img:
        out += [Spacer(1, 4), img]
    obs = []
    for x in d["comparison"]:
        if x["metric"] in ("Live ATTACK detections", "High insider alerts", "Failed logons (4625)", "Insider alerts") and x["delta"]:
            obs.append(f"{x['metric']} {x['trend']} from {n(x['previous'])} to {n(x['current'])}.")
    if not obs:
        obs.append("No change in live attack, failed-logon or insider-alert counts between the two periods.")
    obs.append("Security improvements are tracked through the action plan (Section 9) and Phase 5 re-assessments; "
               "a change in counts alone does not prove a control improved.")
    out.append(PR("Observations", "h2"))
    out += bullets(obs)
    out.append(PageBreak())
    return out


def section_appendix(d: Dict[str, Any]) -> List[Any]:
    win = d["windows"]
    src = d["sources"]
    out: List[Any] = [PR("11. Technical Appendix", "h1"), PR("A. Important Windows Event IDs (counts in this period)", "h2")]
    rows = [["Event ID", "Channel", "Meaning", "Category", "Report rule", "Count"]]
    for w in EVENT_WATCHLIST:
        cnt = (win.get("security_ids", {}) if w["channel"] == "Security" else win.get("system_ids", {})).get(w["id"], 0)
        rows.append([w["id"], w["channel"], w["name"], w["category"], (w["notable"] or "context") + (" finding" if w["notable"] else ""), cnt])
    out.append(tbl(rows, [0.08, 0.1, 0.36, 0.17, 0.15, 0.14]))
    out.append(PR("B. Detailed log evidence", "h2"))
    ev_rows = [["Event", "Time", "Host", "Account", "Record id", "Index", "Message (first line)"]]
    for x in d["notables"]:
        for ev in x["evidence"][:3]:
            ev_rows.append([x["id"], fmt_local(ev["timestamp"]), ev["host"], ev["user"], ev["record_id"], ev["index"], P(ev["message"], "cell")])
    for b in d["brute_force"]:
        if b.get("success_after"):
            ev_rows.append(["4624", fmt_local(b["first_success"]), ", ".join(b["hosts"]), b["user"], b["first_success_record"], "sentinel-windows-*",
                            P(f"First successful logon after {b['count']} failures (logon type {b['first_success_logon_type']})", "cell")])
    if len(ev_rows) > 1:
        out.append(tbl(ev_rows, [0.07, 0.14, 0.13, 0.12, 0.09, 0.2, 0.25]))
    else:
        out.append(PR("No notable Windows log evidence in this period; network and insider evidence is in Section 4.", "body"))
    out.append(PR("C. Detection rules", "h2"))
    ml = d["ml"]
    hyb = next((r for r in ml["network"] if r["model"].startswith("Hybrid")), None)
    pbs = (src.get("playbooks") or {}).get("playbooks") or []
    rules = [
        f"Network hybrid IDS: weighted soft voting {ml.get('hybrid_weights')}; ATTACK when hybrid score >= {hyb['threshold']:.5f} (threshold tuned on the validation split)." if hyb else "Network hybrid IDS: evaluation report not available.",
        f"Insider UEBA: risk = ML weight x anomaly + baseline weight x deviation; alert when risk >= the validation-tuned threshold "
        f"(SPEDIA {((src.get('spedia_eval') or {}).get('tuned_params_from_val') or {}).get('alert_threshold')}, V3 {((src.get('v3_eval') or {}).get('tuned_params_from_val') or {}).get('alert_threshold')}).",
        f"Brute force (report rule): >= {BRUTE_FORCE_THRESHOLD} Event 4625 (Security channel only) on one account in the period; escalated when a 4624 on the same account follows the first failure.",
        "Notable Windows events: the watch-list rules in table A (log cleared = high; account/group/audit-policy/service changes = medium; time change, enable/disable = low).",
        "Monitoring gap: two or more consecutive empty time buckets (or one empty bucket of an hour or more) per host, or a log channel silent for the last two buckets.",
    ] + [f"SOAR-lite playbook {p.get('id')} ({p.get('name')}): trigger {p.get('trigger')} - dry-run recommendations only." for p in pbs]
    out += bullets(rules)
    out.append(PR("D. Model versions", "h2"))
    m2 = src.get("phase2_manifest") or {}
    m4 = src.get("phase4_manifest") or {}
    mv = [
        "Network: CICIDS2017 RF + XGBoost + DNN weighted soft-voting hybrid (run cicids_hybrid_v4, frozen; SHA-256 pinned and checked in Phase 7)"
        + (f"; Phase 2 manifest version {m2.get('manifest_version')} (created {m2.get('created')}, TensorFlow {((m2.get('environment') or {}).get('tensorflow'))})." if m2 else "."),
        f"Insider UEBA: model version {m4.get('model_version', 'n/a')} (bundle SHA-256 {str(m4.get('artifacts', {}).get('bundle_sha256', 'n/a'))[:16]}..., created {m4.get('created_utc', 'n/a')})." if m4 else
        "Insider UEBA: model version 3.0.0 as recorded on alert documents (manifest file not mounted).",
    ]
    for c in (src.get("phase7") or {}).get("checks", []) or []:
        if "Frozen" in str(c.get("check")) or "SHA" in str(c.get("check")):
            mv.append(f"Phase 7 integrity check '{c.get('check')}': {c.get('status')} - {c.get('detail')}")
    out += bullets(mv)
    out.append(PR("E. Dataset information", "h2"))
    sp, v3 = src.get("spedia_eval") or {}, src.get("v3_eval") or {}
    ds = [f"CICIDS2017 (Canadian Institute for Cybersecurity): {n((src.get('hybrid_results') or {}).get('class_group_counts'))} rows in the development sample; 79 flow features.",
          f"SPEDIA ({sp.get('dataset', 'n/a')}): {sp.get('aggregation', '')}; held-out test {n(((sp.get('splits') or {}).get('held_out_test') or {}).get('rows'))} windows.",
          f"Sentinel V3 multi-session synthetic data: held-out test {n(((v3.get('splits') or {}).get('held_out_test') or {}).get('rows'))} sessions (days 70-89).",
          "Live telemetry: Windows event logs from monitored hosts via Winlogbeat 9.5.2 -> Logstash -> Elasticsearch 9.5.2 (TLS)."]
    out += bullets(ds)
    out.append(PR("F. AI / LLM model information", "h2"))
    st = d.get("ai_status") or {}
    out += bullets([f"LLM provider: {st.get('provider', 'none')}; model: {st.get('model') or 'none'}; status: {st.get('message') or ('enabled' if st.get('enabled') else 'disabled')}.",
                    "Design: pluggable investigator hook (phase-6/src/ai_investigation.py). Planned local model via Ollama on the SOC host; "
                    "no cloud LLM API is used for this report. The LLM may only explain evidence; it never sets status, scores or metrics."])
    out.append(PR("G. Investigation references", "h2"))
    cases = d["cases"]
    if cases:
        rows = [["Case", "Status", "Source", "Entity", "Threat", "Severity", "Alerts", "Origin"]]
        for c in cases[:20]:
            rows.append([c.get("id"), c.get("status"), c.get("source"), c.get("entity"), c.get("threat_type"), c.get("severity"),
                         c.get("alert_count"), "test" if c.get("test_run") else "live"])
        out.append(tbl(rows, [0.2, 0.08, 0.13, 0.17, 0.14, 0.08, 0.08, 0.12]))
        if len(cases) > 20:
            out.append(PR(f"{len(cases) - 20} further case(s) in phase-6/reports/cases.json.", "small"))
    else:
        out.append(PR("No SOAR-lite cases were opened or updated in this period.", "body"))
    out.append(PR("H. Report methodology", "h2"))
    out += bullets([
        f"Data was queried live from Elasticsearch over CA-verified TLS with the read-only dashboard account ({d.get('es_queries')} queries), filtered on @timestamp to the selected period.",
        "Replay/test separation: flows tagged sentinel.test_run=true, and offline CICIDS2017 rows from the older schema (dataset cicids2017_replay / api), are reported as replay/test and never raise the threat level.",
        "Period threat level: " + " ".join(METHODOLOGY["threat_level_rule"]),
        f"Risk: {METHODOLOGY['risk_matrix']} Recommendations: one per risk; owners from the RACI roles ({', '.join(ROLES.values())}).",
        "Compliance: Phase 5 control results mapped to Compliant / Partially Compliant / Non-Compliant / Not Assessed / Not Applicable.",
        "Comparison: identical queries over the previous period of the same length.",
        f"Times are shown in {d['tz_name']}; the report ID and generation time are also recorded in UTC.",
    ])
    out.append(PR("I. Data limitations", "h2"))
    lim = []
    for err in d.get("es_errors") or []:
        lim.append(f"Query failed (values shown as n/a, not zero): {err}")
    lim += [
        "Some Windows events are indexed twice by the pipeline, so raw event counts can be slightly higher than unique events (dedupe key: winlog.record_id).",
        "Event 4625 is counted on the Security channel only; an unrelated Application-log event shares the same ID.",
        "Insider UEBA live mode imputes four database/file features to global normal means on standard Windows hosts (no DB/file telemetry).",
        "Network model confidence, risk score and severity are prototype values derived from model scores, not calibrated probabilities.",
        "Phase 5 manual controls are self-attested by the FYP team and backed by SHA-256-hashed policy documents; this is not an external audit.",
        "The Phase 6 posture score on page 2 is the latest point-in-time snapshot, not a value recomputed for the selected period.",
    ]
    lim += [f"Phase 7: {x}" for x in (d["ml"].get("generalisation_limits") or [])]
    out += bullets(lim)
    return out


# ------------------------------------------------------------------------------------------ entry point
def render_pdf(d: Dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = _Doc(buf, d)
    story: List[Any] = []
    for fn in (section_cover, section_exec, section_monitoring, section_threats, section_ai, section_risk,
               section_compliance, section_ml, section_recs, section_compare, section_appendix):
        story += fn(d)
    doc.build(story)
    return buf.getvalue()
