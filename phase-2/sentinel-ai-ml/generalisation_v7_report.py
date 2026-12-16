"""Write runs/generalisation_v7/REPORT.md from the v7 result JSONs (numbers copied, never typed). verdict.md inserted."""
from __future__ import annotations

import json
from pathlib import Path

from generalisation_v6_report import lofo_table, num, pct, ref_table, summary_line

RUN = Path(__file__).resolve().parent / "runs" / "generalisation_v7"


def pooled_unseen(folds, op, path):
    tp = n = fp = N = 0
    for f in folds.values():
        h = f["held_out"]
        if not h:
            continue
        o = f["operating_points"][op][path]
        tp += o["families"][h]["tp"]; n += o["families"][h]["n"]; fp += o["fp"]; N += f["test_benign_rows"]
    return tp / n, fp / N, (tp + N - fp) / (n + N), tp / (tp + fp)


def main():
    proto = json.loads((RUN / "protocol.json").read_text(encoding="utf-8"))
    mr = proto["min_family_rows_for_claim"]
    parts = ["# Phase 2 improvements v7 - leakage fix, connection-context features, fusion, cross-dataset calibration\n",
             f"Status: **{proto['status']}**. Protocol frozen {proto['frozen_at_utc']}; informed by v6 "
             f"({proto['informed_by']}). Hybrid weights fixed: CICIDS {proto['hybrid_weights']['cicids']}. "
             "op1 = 1% total benign-validation FPR (0.5% anomaly share), op1_a02 = 1% with 0.2% anomaly share, "
             "op5 = 5% (1% anomaly share).\n"]
    v = RUN / "verdict.md"
    if v.exists():
        parts.append("## Verdict (written after reading the numbers)\n\n" + v.read_text(encoding="utf-8") + "\n")
    parts.append("## Pooled unseen-family results (CICIDS2017)\n\n| Variant | Setting | Recall | FPR | Accuracy | Precision |\n|---|---|---:|---:|---:|---:|")
    for var, label in (("a", "step 1: leakage fix"), ("b", "step 2: + context features")):
        p = RUN / f"cicids_{var}_results.json"
        if not p.exists():
            continue
        folds = json.loads(p.read_text(encoding="utf-8"))["folds"]
        for op, path, name in (("op1", "supervised_only", "1%, supervised"), ("op1_a02", "fused", "1%, fused (0.2% anomaly)"),
                               ("op5", "fused", "5%, fused")):
            r, f, a, pr = pooled_unseen(folds, op, path)
            parts.append(f"| {label} | {name} | {pct(r)} | {pct(f)} | {pct(a)} | {pct(pr)} |")
    parts.append("")
    for var, label in (("a", "Step 1 - leakage-fixed split, 72 per-flow features"),
                       ("b", "Step 2 - leakage-fixed split + 6 connection-context features")):
        p = RUN / f"cicids_{var}_results.json"
        if not p.exists():
            continue
        cj = json.loads(p.read_text(encoding="utf-8"))
        parts.append(f"## CICIDS2017 leave-one-family-out - {label}\n\n{cj['rows']:,} unique rows after de-duplication "
                     f"({cj['dedup']}). Family counts: " + ", ".join(f"{k} {v:,}" for k, v in cj["family_counts"].items()) + ".\n")
        parts.append(summary_line(cj["folds"], mr))
        parts.append(lofo_table(cj["folds"], mr))
        parts.append("\nReference model (all families seen in training):\n\n" + ref_table(cj["folds"]))
    x = RUN / "cross_results.json"
    if x.exists():
        cr = json.loads(x.read_text(encoding="utf-8"))
        parts.append("## Step 4 - cross-dataset CICIDS2017 <-> UNSW-NB15 (header-inclusive bytes + context counts)\n\n"
                     f"Features: {', '.join(cr['features'])}.\n")
        for d in ("cicids->unsw", "unsw->cicids"):
            r = cr[d]
            parts.append(f"\n### {d} (trained on {r['train_rows']:,} rows)\n\n| Mode | Threshold rows | AUROC sup / anom | "
                         "Sup 1%: recall / FPR | Fused 1%: recall / FPR | Fused 5%: recall / FPR |\n|---|---:|---:|---:|---:|---:|")
            for mode, m in r.items():
                if not isinstance(m, dict) or "ops" not in m:
                    continue
                o1, o5 = m["ops"]["op1"], m["ops"]["op5"]
                parts.append(f"| {mode} | {m['threshold_rows']:,} | {num(m['auroc_supervised_all_attacks'])} / "
                             f"{num(m['auroc_anomaly_all_attacks'])} | {pct(o1['supervised_only']['pooled_attack_recall'])} / "
                             f"{pct(o1['supervised_only']['fpr'])} | {pct(o1['fused']['pooled_attack_recall'])} / "
                             f"{pct(o1['fused']['fpr'])} | {pct(o5['fused']['pooled_attack_recall'])} / {pct(o5['fused']['fpr'])} |")
    parts.append(f"\n## Integrity\n\n{len(proto['frozen_model_sha256'])} frozen production files hashed at protocol "
                 "freeze and re-hashed after every sub-command; no change.\n")
    (RUN / "REPORT.md").write_text("\n".join(parts), encoding="utf-8")


if __name__ == "__main__":
    main()
