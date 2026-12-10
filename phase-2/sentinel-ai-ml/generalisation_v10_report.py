"""Write runs/generalisation_v10/REPORT.md from fusion_results.json (numbers copied, never typed). verdict.md inserted."""
from __future__ import annotations

import json
from pathlib import Path

RUN = Path(__file__).resolve().parent / "runs" / "generalisation_v10"
NAMES = {"A_only": "A: v7 features", "B_only": "B: v9 d features", "max_pct": "fused: max percentile",
         "mean": "fused: mean score"}


def pct(v, d=1):
    return f"{100 * v:.{d}f}%"


def main():
    proto = json.loads((RUN / "protocol.json").read_text(encoding="utf-8"))
    D = json.loads((RUN / "fusion_results.json").read_text(encoding="utf-8"))
    F = {k: v for k, v in D["folds"].items() if v["held_out"]}
    parts = ["# Phase 2 v10 - score fusion of the v7-feature and v9 d-feature Hybrids\n",
             f"Status: **{proto['status']}**. Protocol frozen {proto['frozen_at_utc']}. Models: A = {proto['models']['A']}; "
             f"B = {proto['models']['B']}. Both trained on identical rows ({proto['rows_and_split']}); thresholds on "
             "benign validation rows only. The run was interrupted after 6 folds by a PC shutdown and resumed for the "
             "remaining 2 (each fold seeds its own RNG, so results do not depend on order).\n"]
    v = RUN / "verdict.md"
    if v.exists():
        parts.append("## Verdict (written after reading the numbers)\n\n" + v.read_text(encoding="utf-8") + "\n")
    for op, title in (("op1", "1% FPR"), ("op5", "5% FPR")):
        for src, st in ((None, "original source IPs"), ("sources_10", "attack spread over 10 sources"),
                        ("sources_unique", "new source per attack flow")):
            parts += [f"## Unseen-family recall, {title}, {st}\n",
                      "| Family | rows | " + " | ".join(NAMES.values()) + " |", "|---|---:|" + "---:|" * len(NAMES)]
            tp = {k: 0 for k in NAMES}
            n = {k: 0 for k in NAMES}
            fpr = {k: [] for k in NAMES}
            for f in F.values():
                h = f["held_out"]
                r = f["results"] if src is None else f["alt"][src]
                cells = [h, f"{r[op]['A_only']['families'][h]['n']:,}"]
                for k in NAMES:
                    o = r[op][k]
                    cells.append(pct(o["families"][h]["recall"]))
                    tp[k] += o["families"][h]["recall"] * o["families"][h]["n"]
                    n[k] += o["families"][h]["n"]
                    fpr[k].append(o["fpr"])
                parts.append("| " + " | ".join(cells) + " |")
            parts.append("| **pooled** | | " + " | ".join(pct(tp[k] / n[k]) for k in NAMES) + " |")
            parts.append("| mean benign FPR | | " + " | ".join(pct(sum(fpr[k]) / len(fpr[k]), 2) for k in NAMES) + " |\n")
    (RUN / "REPORT.md").write_text("\n".join(parts), encoding="utf-8")
    print("wrote", RUN / "REPORT.md")


if __name__ == "__main__":
    main()
