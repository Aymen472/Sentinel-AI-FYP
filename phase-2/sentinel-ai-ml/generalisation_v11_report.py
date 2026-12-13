"""Write runs/generalisation_v11_multisplit/REPORT.md + summary.json from multisplit_results.json.
Numbers are computed from the result file, never typed. verdict.md (written by a person after reading) is inserted."""
from __future__ import annotations

import json
import statistics as st
from pathlib import Path

RUN = Path(__file__).resolve().parent / "runs" / "generalisation_v11_multisplit"
V10 = Path(__file__).resolve().parent / "runs" / "generalisation_v10" / "fusion_results.json"
NAMES = {"A_only": "A: v7 features", "B_only": "B: v9 d features", "max_pct": "fused: max pct", "mean": "fused: mean"}
SRC = {None: "original source IPs", "sources_10": "attack spread over 10 sources",
       "sources_unique": "new source per attack flow"}


def pct(v, d=1):
    return f"{100 * v:.{d}f}"


def stats(vals):
    sd = st.stdev(vals) if len(vals) > 1 else 0.0
    return {"mean": st.mean(vals), "std": sd, "min": min(vals), "max": max(vals), "n_splits": len(vals),
            "per_split": vals}


def collect(splits, op, src, k):
    """per family recall list over splits, pooled recall list, mean FPR list"""
    fam, pooled, fpr = {}, [], []
    for sname, folds in splits.items():
        tp = n = 0
        f_fpr = []
        for f in folds.values():
            h = f["held_out"]
            r = f["results"] if src is None else f["alt"][src]
            o = r[op][k]
            rec, cnt = o["families"][h]["recall"], o["families"][h]["n"]
            fam.setdefault(h, []).append(rec)
            tp += rec * cnt
            n += cnt
            f_fpr.append(o["fpr"])
        pooled.append(tp / n)
        fpr.append(sum(f_fpr) / len(f_fpr))
    return fam, pooled, fpr


def main():
    proto = json.loads((RUN / "protocol.json").read_text(encoding="utf-8"))
    D = json.loads((RUN / "multisplit_results.json").read_text(encoding="utf-8"))
    splits = D["splits"]
    summary = {"status": proto["status"], "split_salts": D["split_salts"], "results": {}}
    parts = ["# Phase 2 v11 - multi-split repeat of the v10 unseen-family study\n",
             f"Status: **{proto['status']}**. Protocol frozen {proto['frozen_at_utc']}. Fold code: "
             f"{proto['fold_code']}. {len(splits)} row splits (salts: "
             + ", ".join(f"{k} = `{v}`" for k, v in D["split_salts"].items())
             + "). split_0 is the published v10 split, re-run. Thresholds on benign validation rows only. "
             "Cells are mean +/- sample std (min-max) of recall in %, over splits.\n"]
    v = RUN / "verdict.md"
    if v.exists():
        parts.append("## Verdict (written after reading the numbers)\n\n" + v.read_text(encoding="utf-8") + "\n")
    # reproducibility: split_0 vs published v10
    if V10.exists() and "split_0" in splits:
        pub = json.loads(V10.read_text(encoding="utf-8"))["folds"]
        diffs = []
        for fn, f in splits["split_0"].items():
            if fn in pub:
                a = f["results"]["op1"]["mean"]["families"][f["held_out"]]["recall"]
                b = pub[fn]["results"]["op1"]["mean"]["families"][f["held_out"]]["recall"]
                diffs.append(abs(a - b))
        summary["split0_vs_published_v10_max_abs_recall_diff"] = max(diffs) if diffs else None
        parts.append(f"Reproducibility check: split_0 re-run vs published v10 (fused mean, 1% FPR), largest absolute "
                     f"recall difference over {len(diffs)} families = {pct(max(diffs), 2)} points.\n")
    for op, title in (("op1", "1% FPR"), ("op5", "5% FPR")):
        for src, stitle in SRC.items():
            key = f"{op}/{src or 'original'}"
            summary["results"][key] = {}
            parts += [f"## {title}, {stitle}\n", "| Family | " + " | ".join(NAMES.values()) + " |",
                      "|---|" + "---:|" * len(NAMES)]
            per = {}
            for k in NAMES:
                fam, pooled, fpr = collect(splits, op, src, k)
                per[k] = (fam, pooled, fpr)
                summary["results"][key][k] = {"families": {f: stats(x) for f, x in fam.items()},
                                              "pooled_recall": stats(pooled), "mean_benign_fpr": stats(fpr)}
            for f in per["mean"][0]:
                cells = []
                for k in NAMES:
                    s = stats(per[k][0][f])
                    cells.append(f"{pct(s['mean'])} +/- {pct(s['std'])} ({pct(s['min'])}-{pct(s['max'])})")
                parts.append(f"| {f} | " + " | ".join(cells) + " |")
            for label, idx, d in (("**pooled recall**", 1, 1), ("benign FPR", 2, 2)):
                cells = []
                for k in NAMES:
                    s = stats(per[k][idx])
                    cells.append(f"{pct(s['mean'], d)} +/- {pct(s['std'], d)}")
                parts.append(f"| {label} | " + " | ".join(cells) + " |")
            parts.append("")
    (RUN / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (RUN / "REPORT.md").write_text("\n".join(parts), encoding="utf-8")
    print("wrote", RUN / "REPORT.md")


if __name__ == "__main__":
    main()
