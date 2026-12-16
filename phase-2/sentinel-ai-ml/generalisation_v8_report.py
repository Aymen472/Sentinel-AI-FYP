"""Write runs/generalisation_v8/REPORT.md from the v8 result JSONs (numbers copied, never typed). verdict.md inserted."""
from __future__ import annotations

import json
from pathlib import Path

RUN = Path(__file__).resolve().parent / "runs" / "generalisation_v8"


def pct(v, d=1):
    return "-" if v is None else f"{100 * v:.{d}f}%"


def multisource_section():
    p = RUN / "multisource_results.json"
    if not p.exists():
        return []
    d = json.loads(p.read_text(encoding="utf-8"))
    ks = list(next(f for f in d["folds"].values() if f["held_out"])["alt"])
    head = ["Unseen family", "rows", "1 source"] + [k.replace("sources_", "") for k in ks]
    out = ["## Experiment 1: multi-source robustness (v7 step 2 model, attack source IPs re-assigned at test time)\n"]
    for op, path, title in (("op1", "supervised_only", "1% FPR, supervised"), ("op5", "fused", "5% FPR, + anomaly")):
        out += [f"### {title}\n", "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
        fprs = None
        for f in d["folds"].values():
            h = f["held_out"]
            if not h:
                continue
            o = f["operating_points"][op][path]
            cells = [h, f"{f['families'][h]['rows']:,}", pct(o["families"][h]["recall"])]
            cells += [pct(f["alt"][k][op][path]["families"][h]["recall"]) for k in ks]
            out.append("| " + " | ".join(cells) + " |")
            fprs = [pct(o["fpr"], 2)] + [pct(f["alt"][k][op][path]["fpr"], 2) for k in ks]
        out.append("| benign FPR (last fold) | | " + " | ".join(fprs) + " |\n")
    return out


def joint_section():
    p = RUN / "joint_results.json"
    if not p.exists():
        return []
    J = json.loads(p.read_text(encoding="utf-8"))
    sp = RUN / "joint_sitethr_results.json"
    S = json.loads(sp.read_text(encoding="utf-8")) if sp.exists() else {"folds": {}}
    labels = [l for l in J["label_counts"] if not l.endswith(":Normal")]
    out = ["## Experiment 2: joint training on CICIDS2017 + UNSW-NB15 (17 common features)\n",
           f"Weights {J['weights']} (mean of the two dataset weightings). Each dataset normalised by its own benign "
           "training rows. FPR is measured on each dataset's own normal test rows.\n"]
    for op, path, title in (("op1", "supervised_only", "1% FPR, supervised"), ("op5", "fused", "5% FPR, + anomaly")):
        out += [f"### Unseen family recall, {title}\n",
                "| Held-out family | rows | joint, shared threshold | FPR | joint, per-dataset threshold | FPR | "
                "single-dataset | FPR |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for l in labels:
            d = l.split(":")[0]
            cells = [l, f"{J['folds'][f'heldout_{l}']['ops'][op][path]['families'][l]['n']:,}"]
            for f, key in ((J["folds"].get(f"heldout_{l}"), "ops"), (S["folds"].get(f"heldout_{l}"), "ops_site"),
                           (J["folds"].get(f"{d}_only_heldout_{l}"), "ops")):
                if f and key in f:
                    o = f[key][op][path]
                    cells += [pct(o["families"][l]["recall"]), pct(o["fpr_by_dataset"][d], 2)]
                else:
                    cells += ["-", "-"]
            out.append("| " + " | ".join(cells) + " |")
        out.append("")
        out += ["Pooled over each dataset's held-out families:\n", "| Dataset | model | recall | mean FPR |",
                "|---|---|---:|---:|"]
        for d in ("CIC", "UNSW"):
            for name, src, key, pre in (("joint, shared threshold", J, "ops", "heldout_"),
                                        ("joint, per-dataset threshold", S, "ops_site", "heldout_"),
                                        ("single-dataset", J, "ops", f"{d}_only_heldout_")):
                fl = [(l, src["folds"].get(pre + l)) for l in labels if l.startswith(d + ":")]
                if not all(f and key in f for _, f in fl):
                    continue
                tp = sum(f[key][op][path]["families"][l]["tp"] for l, f in fl)
                n = sum(f[key][op][path]["families"][l]["n"] for l, f in fl)
                fpr = sum(f[key][op][path]["fpr_by_dataset"][d] for _, f in fl) / len(fl)
                out.append(f"| {d} | {name} | {pct(tp / n)} | {pct(fpr, 2)} |")
        out.append("")
    for name, src, key in (("shared threshold", J, "ops"), ("per-dataset threshold", S, "ops_site")):
        f = src["folds"].get("heldout_DoS_both_datasets")
        if f and key in f:
            o1, o5 = f[key]["op1"]["supervised_only"], f[key]["op5"]["fused"]
            out.append(f"- DoS held out of BOTH datasets ({name}): CIC DoS {pct(o1['families']['CIC:DoS']['recall'])} / "
                       f"UNSW DoS {pct(o1['families']['UNSW:DoS']['recall'])} at 1%; "
                       f"{pct(o5['families']['CIC:DoS']['recall'])} / {pct(o5['families']['UNSW:DoS']['recall'])} at 5%.")
    for d, other in (("CIC", "UNSW"), ("UNSW", "CIC")):
        o = J["folds"][f"{d}_only_reference"]["ops"]["op1"]["supervised_only"]
        out.append(f"- Cross-dataset check: the {d}-only model, thresholded on {d} normal traffic, flags "
                   f"{pct(o['fpr_by_dataset'][other])} of {other} normal traffic (target FPR 1%).")
    return out + [""]


def main():
    proto = json.loads((RUN / "protocol.json").read_text(encoding="utf-8"))
    parts = ["# Phase 2 v8 - multi-source robustness and joint CICIDS2017 + UNSW-NB15 training\n",
             f"Status: **{proto['status']}**. Protocol frozen {proto['frozen_at_utc']} (amendments recorded in "
             "protocol.json and protocol_joint.json before the affected runs). Frozen production model hashes are "
             "re-checked at the end of every run.\n"]
    v = RUN / "verdict.md"
    if v.exists():
        parts.append("## Verdict (written after reading the numbers)\n\n" + v.read_text(encoding="utf-8") + "\n")
    parts += multisource_section() + joint_section()
    (RUN / "REPORT.md").write_text("\n".join(parts), encoding="utf-8")
    print("wrote", RUN / "REPORT.md")


if __name__ == "__main__":
    main()
