"""Write runs/generalisation_v9/REPORT.md from the v9 (and v7/v8 reference) result JSONs; numbers copied, never typed."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "generalisation_v9"
SOURCES = [  # (label, file) - v8 multisource = v7 step 2 model under the same perturbation
    ("v7 step 2", ROOT / "runs/generalisation_v8/multisource_results.json"),
    ("v9 c", RUN / "cicids_c_results.json"),
    ("v9 d", RUN / "cicids_d_results.json"),
]


def pct(v, d=1):
    return "-" if v is None else f"{100 * v:.{d}f}%"


def main():
    proto = json.loads((RUN / "protocol.json").read_text(encoding="utf-8"))
    data = {lab: json.loads(p.read_text(encoding="utf-8")) for lab, p in SOURCES if p.exists()}
    fams = [f["held_out"] for f in data["v9 c"]["folds"].values() if f["held_out"]]
    parts = ["# Phase 2 v9 - destination-side context features and multi-source robustness\n",
             f"Status: **{proto['status']}**. Protocol frozen {proto['frozen_at_utc']}. Variants: "
             + "; ".join(f"**{k}** = {v}" for k, v in proto["variants"].items())
             + f". Destination features over each target host's last {proto['window_flows_per_dst']} flows: "
             + ", ".join(proto["dst_context_features"]) + ".\n",
             "Each variant de-duplicates and splits on its own model-input vector, so test rows differ between "
             "v7 and v9 (for example unseen PortScan: "
             + ", ".join(f"{lab} {next(f for f in d['folds'].values() if f['held_out'] == 'PortScan')['families']['PortScan']['rows']:,} rows"
                         for lab, d in data.items()) + "; test rows per family are capped at 60,000).\n"]
    v = RUN / "verdict.md"
    if v.exists():
        parts.append("## Verdict (written after reading the numbers)\n\n" + v.read_text(encoding="utf-8") + "\n")
    for op, path, title in (("op1", "supervised_only", "1% FPR, supervised"), ("op5", "fused", "5% FPR, + anomaly")):
        for alt, alt_title in ((None, "original source IPs"), ("sources_10", "attack spread over 10 sources"),
                               ("sources_unique", "new source per attack flow")):
            parts += [f"## Unseen-family recall, {title}, {alt_title}\n",
                      "| Family | " + " | ".join(data) + " |", "|---|" + "---:|" * len(data)]
            fprs = {}
            for fam in fams:
                cells = [fam]
                for lab, d in data.items():
                    f = next(x for x in d["folds"].values() if x["held_out"] == fam)
                    o = f["operating_points"][op][path] if alt is None else f["alt"][alt][op][path]
                    cells.append(pct(o["families"][fam]["recall"]))
                    fprs.setdefault(lab, []).append(o["fpr"])
                parts.append("| " + " | ".join(cells) + " |")
            parts.append("| mean benign FPR | " + " | ".join(pct(sum(x) / len(x), 2) for x in fprs.values()) + " |\n")
    (RUN / "REPORT.md").write_text("\n".join(parts), encoding="utf-8")
    print("wrote", RUN / "REPORT.md")


if __name__ == "__main__":
    main()
