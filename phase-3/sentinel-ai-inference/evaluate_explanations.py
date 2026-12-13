"""Offline evaluation of explain_hybrid.py on the frozen v4 Hybrid (read-only; no training, no ES writes).

Rows: up to PER_LABEL attack rows per CICIDS label from phase-2 data/cicids_dev.csv (fixed seed), kept only if the
hybrid predicts ATTACK (explanations are produced for alerts only). Measured:
  additivity      max |sum(contributions) - (f(x) - f(reference))|
  latency         explain_ms median / p95 (single process, same machine as the API)
  reference       per row, the SAME reference the explanation used (protocol-matched benign median when available)
  faithfulness    deletion test: set the top-5 features to the reference value and re-score; compare the score drop
                  with setting 5 RANDOM differing features (mean of 5 draws). A faithful explanation drops more.
  flip rate       share of alerts that fall below the threshold after removing only their top-5 features
  stability       for KernelSHAP rows: top-5 overlap (Jaccard) between two sampling seeds
  per-label       most frequent top-1 features per attack label (descriptive)
Writes reports/explanation_evaluation.json.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P2 = HERE.parents[1] / "phase-2" / "sentinel-ai-ml"
sys.path.insert(0, str(P2))
sys.path.insert(0, str(HERE))
PER_LABEL = 25
SEED = 2026


def main():
    from hybrid_engine import CICIDSHybridEngine
    from explain_hybrid import HybridExplainer

    eng = CICIDSHybridEngine(run_dir=P2 / "runs" / "cicids_hybrid_v4")
    ex = HybridExplainer(eng)
    feats = list(eng.features)
    df = pd.read_csv(P2 / "data" / "cicids_dev.csv", low_memory=False)
    df.columns = df.columns.str.strip()
    lab = df["Label"].astype(str).str.strip()
    parts = [df[lab == l].sample(n=min(PER_LABEL, int((lab == l).sum())), random_state=SEED)
             for l in sorted(lab.unique()) if l.upper() != "BENIGN"]
    rows = pd.concat(parts)
    rng = np.random.default_rng(SEED)
    rec, lat, add, flips, top_drop, rnd_drop, wins, jac = [], [], [], 0, [], [], 0, []
    top1 = {}
    methods = Counter()
    ref_used = Counter()
    proto_by_label = {}
    skipped_benign = 0
    for _, r in rows.iterrows():
        values = {f: r[f] for f in feats}
        x = ex.clean_row(values)
        fx = float(ex.score_matrix(x[None, :])[0])
        if fx < eng.threshold:
            skipped_benign += 1
            continue
        e = ex.explain(values)
        r_row, r_label = ex.reference_for(x)
        ref_used[r_label] += 1
        methods[e["method"]] += 1
        lat.append(e["explain_ms"])
        add.append(e["additivity_error"])
        label = str(r["Label"]).strip()
        top = [t["feature"] for t in e["top_features"]]
        if top:
            top1.setdefault(label, Counter())[top[0]] += 1
        if ex.proto_idx is not None:
            proto_by_label.setdefault(label, Counter())[str(int(x[ex.proto_idx]))] += 1
        idx = {f: i for i, f in enumerate(feats)}
        z = x.copy()
        for f in top:
            z[idx[f]] = r_row[idx[f]]
        s_top = float(ex.score_matrix(z[None, :])[0])
        players = [f for f in e["_all"]]
        k = min(len(top), len(players))
        rd = []
        for _ in range(5):
            z2 = x.copy()
            for f in rng.choice(players, size=k, replace=False):
                z2[idx[f]] = r_row[idx[f]]
            rd.append(fx - float(ex.score_matrix(z2[None, :])[0]))
        top_drop.append(fx - s_top)
        rnd_drop.append(float(np.mean(rd)))
        wins += int((fx - s_top) > np.mean(rd))
        flips += int(s_top < eng.threshold)
        if e["method"] == "kernel_shap":
            e2 = ex.explain(values, seed=7)
            a, b = set(top), set(t["feature"] for t in e2["top_features"])
            jac.append(len(a & b) / max(1, len(a | b)))
        rec.append(label)
    n = len(rec)
    out = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "status": "Offline evaluation of per-alert explanations; frozen v4 models used read-only",
        "rows_sampled": int(len(rows)), "alerts_explained": n, "sampled_rows_scored_benign_skipped": skipped_benign,
        "per_label_cap": PER_LABEL, "seed": SEED,
        "reference_mode": "protocol-matched benign median",
        "alerts_by_reference": dict(ref_used),
        "alerts_by_protocol": dict(sum((c for c in proto_by_label.values()), Counter())),
        "protocol_by_label": {l: dict(c) for l, c in proto_by_label.items()}, "labels": dict(Counter(rec)), "methods": dict(methods),
        "additivity_error_max": float(max(add)) if add else None,
        "explain_ms": {"median": float(np.median(lat)), "p95": float(np.percentile(lat, 95)), "max": float(max(lat))},
        "deletion_test": {
            "mean_score_drop_top5": float(np.mean(top_drop)), "mean_score_drop_random5": float(np.mean(rnd_drop)),
            "share_top5_beats_random5": wins / n, "alerts_flipped_to_benign_by_removing_top5": flips / n},
        "kernel_top5_jaccard_two_seeds": {"n": len(jac), "mean": float(np.mean(jac)) if jac else None,
                                          "min": float(min(jac)) if jac else None},
        "top1_feature_by_label": {l: c.most_common(3) for l, c in top1.items()},
        "reference": ex.reference_meta,
    }
    (HERE / "reports").mkdir(exist_ok=True)
    (HERE / "reports" / "explanation_evaluation.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("alerts_explained", "methods", "alerts_by_reference", "additivity_error_max", "explain_ms",
                                         "deletion_test", "kernel_top5_jaccard_two_seeds")}, indent=2))


if __name__ == "__main__":
    main()
