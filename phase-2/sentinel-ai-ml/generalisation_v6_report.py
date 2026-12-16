"""Write runs/generalisation_v6/REPORT.md from the result JSONs. Numbers are copied from the JSONs, never typed.

The human-written verdict (written only after reading the numbers) lives in verdict.md in the same folder and is
inserted verbatim at the top.
"""
from __future__ import annotations

import json
from pathlib import Path


def pct(v, d=2):
    return "n/a" if v is None else f"{100 * v:.{d}f}%"


def num(v, d=3):
    return "n/a" if v is None else f"{v:.{d}f}"


def ci(c):
    return "n/a" if not c or c[0] is None else f"{100 * c[0]:.1f}-{100 * c[1]:.1f}%"


def lofo_table(folds, min_rows):
    ref = folds.get("all_families_reference")
    head = ("| Held-out family | Test rows | Seen-in-training recall (reference, fused op1) | Supervised only op1 | "
            "Anomaly only op1 | **Fused op1: recall / FPR / P@1%** | Fused op1 recall 95% CI | Anomaly-only TP | "
            "Fused op5: recall / FPR | AUROC sup / anom |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
    rows = []
    for name, f in folds.items():
        h = f["held_out"]
        if h is None:
            continue
        o1, o5 = f["operating_points"]["op1"], f["operating_points"]["op5"]
        fu = o1["fused"]["families"][h]
        seen = ref["operating_points"]["op1"]["fused"]["families"].get(h, {}).get("recall") if ref else None
        fam = f["families"][h]
        flag = "" if fam["rows"] >= min_rows else " (small n)"
        rows.append(
            f"| {h}{flag} | {fam['rows']:,} | {pct(seen)} | {pct(o1['supervised_only']['families'][h]['recall'])} | "
            f"{pct(o1['anomaly_only']['families'][h]['recall'])} | **{pct(fu['recall'])} / {pct(o1['fused']['fpr'])} / "
            f"{pct(fu['p_at_1pct'], 1)}** | {ci(fu['recall_ci95'])} | {fu['anomaly_only_tp']:,} | "
            f"{pct(o5['fused']['families'][h]['recall'])} / {pct(o5['fused']['fpr'])} | "
            f"{num(fam['auroc_supervised_vs_benign'])} / {num(fam['auroc_anomaly_vs_benign'])} |")
    return head + "\n".join(rows) + "\n"


def summary_line(folds, min_rows):
    vals = [(f["held_out"], f["operating_points"]["op1"]["fused"]["families"][f["held_out"]]["recall"],
             f["operating_points"]["op1"]["fused"]["fpr"], f["families"][f["held_out"]]["rows"])
            for f in folds.values() if f["held_out"] is not None]
    big = [v for v in vals if v[3] >= min_rows]
    if not big:
        return ""
    rec = sorted(v[1] for v in big)
    med = rec[len(rec) // 2] if len(rec) % 2 else (rec[len(rec) // 2 - 1] + rec[len(rec) // 2]) / 2
    fprs = [v[2] for v in big]
    return (f"Families with >= {min_rows} rows: {len(big)}. Unseen-family recall (fused op1): median {pct(med)}, "
            f"range {pct(rec[0])}-{pct(rec[-1])}; benign test FPR range {pct(min(fprs))}-{pct(max(fprs))}.\n")


def ref_table(folds):
    ref = folds.get("all_families_reference")
    if not ref:
        return ""
    o1 = ref["operating_points"]["op1"]
    lines = ["| Family (seen in training) | Fused op1 recall | Supervised op1 recall |", "|---|---:|---:|"]
    for f, v in o1["fused"]["families"].items():
        lines.append(f"| {f} | {pct(v['recall'])} | {pct(o1['supervised_only']['families'][f]['recall'])} |")
    lines.append(f"| benign test FPR | {pct(o1['fused']['fpr'])} | {pct(o1['supervised_only']['fpr'])} |")
    return "\n".join(lines) + "\n"


def cross_section(cr):
    out = [f"Common features: {', '.join(cr['features'])}.\n\nCaveat: {cr['note']}.\n"]
    for d in ("cicids->unsw", "unsw->cicids"):
        if d not in cr:
            continue
        r = cr[d]
        out.append(f"\n### {d} (trained on {r['train_rows']:,} source rows, {r['train_attack_rows']:,} attacks)\n")
        out.append("| Normalisation | AUROC sup / anom | Supervised op1: pooled recall / FPR | Fused op1: pooled recall / FPR "
                   "| Fused op5: pooled recall / FPR |\n|---|---:|---:|---:|---:|")
        for mode in ("unseen", "adapted_1pct_target_benign"):
            m = r[mode]
            o1, o5 = m["ops"]["op1"], m["ops"]["op5"]
            src_lbl = "source benign validation rows" if mode == "unseen" else "TARGET benign calibration rows"
            out.append(f"| {mode} (thresholds from {m['calibration_benign_rows']:,} {src_lbl}) | "
                       f"{num(m['auroc_supervised_all_attacks'])} / {num(m['auroc_anomaly_all_attacks'])} | "
                       f"{pct(o1['supervised_only']['pooled_attack_recall'])} / {pct(o1['supervised_only']['fpr'])} | "
                       f"{pct(o1['fused']['pooled_attack_recall'])} / {pct(o1['fused']['fpr'])} | "
                       f"{pct(o5['fused']['pooled_attack_recall'])} / {pct(o5['fused']['fpr'])} |")
        fams = list(r["unseen"]["ops"]["op5"]["fused"]["families"])
        out.append("\nPer-family recall, fused op5 (unseen / adapted): " + "; ".join(
            f"{f} {pct(r['unseen']['ops']['op5']['fused']['families'][f]['recall'], 1)} / "
            f"{pct(r['adapted_1pct_target_benign']['ops']['op5']['fused']['families'][f]['recall'], 1)}" for f in fams) + "\n")
    return "\n".join(out) + "\n"


def write(run: Path):
    proto = json.loads((run / "protocol.json").read_text(encoding="utf-8"))
    mr = proto["min_family_rows_for_claim"]
    parts = [f"# Phase 2 generalisation study v6 - unseen attack families, CICIDS2017 + UNSW-NB15\n",
             f"Status: **{proto['status']}**. Protocol frozen {proto['frozen_at_utc']} (before any model in this study "
             f"was trained). Primary decision: {proto['primary']}.\n",
             f"Hybrid weights (fixed, not tuned): CICIDS {proto['hybrid_weights']['cicids']}, UNSW "
             f"{proto['hybrid_weights']['unsw']}. Operating points (benign VALIDATION FPR budget of the fused decision): "
             f"op1 = 1% total (0.5% anomaly), op5 = 5% total (1% anomaly). Anomaly layer = IsolationForest + kNN "
             f"distance trained on benign training rows only. 'Recall' on the held-out family = share of that family's "
             f"rows flagged; FPR is measured on unseen benign TEST rows. P@1% = precision if attacks were 1% of traffic.\n"]
    v = run / "verdict.md"
    if v.exists():
        parts.append("## Verdict (written after reading the numbers)\n\n" + v.read_text(encoding="utf-8") + "\n")
    u = run / "unsw_results.json"
    if u.exists():
        uj = json.loads(u.read_text(encoding="utf-8"))
        for variant, r in uj.items():
            parts.append(f"## UNSW-NB15 leave-one-family-out - {variant}\n\n{r['rows']:,} rows (part 4). Family counts: "
                         + ", ".join(f"{k} {v:,}" for k, v in r["family_counts"].items()) + ".\n")
            parts.append(summary_line(r["folds"], mr))
            parts.append(lofo_table(r["folds"], mr))
            parts.append("\nReference model (all families seen in training):\n\n" + ref_table(r["folds"]))
    c = run / "cicids_results.json"
    if c.exists():
        cj = json.loads(c.read_text(encoding="utf-8"))
        parts.append(f"## CICIDS2017 leave-one-family-out\n\n{cj['rows']:,} rows (5 days, corrected CICFlowMeter, "
                     "'Attempted' rows excluded). Family counts: "
                     + ", ".join(f"{k} {v:,}" for k, v in cj["family_counts"].items()) + ".\n")
        parts.append(summary_line(cj["folds"], mr))
        parts.append(lofo_table(cj["folds"], mr))
        parts.append("\nReference model (all families seen in training):\n\n" + ref_table(cj["folds"]))
    x = run / "cross_results.json"
    if x.exists():
        parts.append("## Cross-dataset CICIDS2017 <-> UNSW-NB15\n\n" + cross_section(json.loads(x.read_text(encoding="utf-8"))))
    parts.append(f"\n## Integrity\n\n{len(proto['frozen_model_sha256'])} frozen production files were hashed when the "
                 "protocol was frozen and re-hashed at the end of every sub-command; the run aborts on any change.\n")
    (run / "REPORT.md").write_text("\n".join(parts), encoding="utf-8")
