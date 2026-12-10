"""Phase 2 v10 (RESEARCH ONLY - nothing deployed; frozen v4 / UNSW v3 / Phase 4 models untouched).

Score fusion of two Hybrids trained on the SAME rows:
  A = v7 step 2 features (72 flow + 6 v7 context)            - best on Botnet in v9
  B = v9 d features (72 flow + ctx_dst, ctx_dst_sport + 5 destination-context) - robust to many sources
Rows, de-duplication and split come from the v9 c feature vector (the union of A and B), so both models see identical
train / validation / test rows. Thresholds are set on benign VALIDATION rows only, at the same total FPR budget:
  A_only, B_only        each model alone
  max_pct               max of the two benign-validation percentiles (the budget is shared automatically)
  mean                  mean of the two Hybrid scores
Every result is also re-scored under the v8 multi-source perturbation (attack Src IP spread over K fake sources).
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

import generalisation_v6 as G
import generalisation_v7 as V7
import generalisation_v9 as V9

ROOT = G.ROOT
RUN = Path(os.environ.get("GEN_V10_RUN", ROOT / "runs" / "generalisation_v10"))
G.RUN = RUN
V7.RUN = RUN
V9.RUN = RUN
FPRS = {"op1": 0.01, "op5": 0.05}
COLS_A = list(range(78))                                     # 72 flow + 6 v7 context (v9 c column order)
COLS_B = list(range(72)) + [73, 75] + list(range(78, 83))   # 72 flow + ctx_dst, ctx_dst_sport + 5 dst context
FUSIONS = ["A_only", "B_only", "max_pct", "mean"]
log = logging.getLogger("gen_v10")


def pct_map(ref):
    srt = np.sort(ref)
    return lambda s: np.searchsorted(srt, s, side="right") / len(srt)


def run_fold(name, X, fam, lab, buckets, held, alt):
    caps, seed = G.CAPS["cicids"], G.SEED
    rng = np.random.default_rng(seed)
    benign = fam == "Normal"
    is_held = np.zeros(len(fam), bool) if held is None else (fam == held)
    tr_b, va_b, te_b = (np.isin(buckets, G.SPLIT[k]) for k in ("train_buckets", "val_buckets", "test_buckets"))
    tr = [G.cap_idx(np.flatnonzero(benign & tr_b), caps["benign_train"], rng)]
    for l in sorted(set(lab[~benign & ~is_held & tr_b])):
        tr.append(G.cap_idx(np.flatnonzero((lab == l) & ~is_held & tr_b), caps["attack_train_per_label"], rng))
    tr = np.sort(np.concatenate(tr))
    va_ben = G.cap_idx(np.flatnonzero(benign & va_b), caps["benign_val"], rng)
    te_ben = G.cap_idx(np.flatnonzero(benign & te_b), caps["benign_test"], rng)
    te_fam = {}
    for f in sorted(set(fam[~benign])):
        m = (fam == f) if f == held else ((fam == f) & te_b)
        te_fam[f] = G.cap_idx(np.flatnonzero(m), caps["attack_test_per_family"], rng)
    y = (~benign[tr]).astype(int)
    log.info("[%s] training rows %d (attack %d), held out %s", name, len(tr), y.sum(), held)
    models = {}
    for key, cols in (("A", COLS_A), ("B", COLS_B)):
        norm = G.RobustNorm().fit(X[tr][:, cols][benign[tr]])
        hyb = G.Hybrid(G.WEIGHTS["cicids"], seed).fit(norm(X[tr][:, cols]), y)
        models[key] = (cols, norm, hyb)

    def scores(XX, idx):
        sa = models["A"][2].score(models["A"][1](XX[idx][:, models["A"][0]]))[0]
        sb = models["B"][2].score(models["B"][1](XX[idx][:, models["B"][0]]))[0]
        return sa, sb

    va_a, va_b2 = scores(X, va_ben)
    pa, pb = pct_map(va_a), pct_map(va_b2)

    def fused(sa, sb):
        return {"A_only": sa, "B_only": sb, "max_pct": np.maximum(pa(sa), pb(sb)), "mean": (sa + sb) / 2}

    fv = fused(va_a, va_b2)
    thr = {op: {k: G.threshold_at_fpr(fv[k], r) for k in FUSIONS} for op, r in FPRS.items()}

    def measure(XX):
        sb_ = fused(*scores(XX, te_ben))
        fs = {f: fused(*scores(XX, idx)) for f, idx in te_fam.items() if len(idx)}
        res = {}
        for op in FPRS:
            res[op] = {}
            for k in FUSIONS:
                t = thr[op][k]
                fams = {f: {"recall": float((v[k] >= t).mean()), "tp": int((v[k] >= t).sum()), "n": int(len(v[k]))}
                        for f, v in fs.items()}
                res[op][k] = {"fpr": float((sb_[k] >= t).mean()), "families": fams}
        return res

    out = {"held_out": held, "train_rows": int(len(tr)), "test_benign_rows": int(len(te_ben)),
           "families_rows": {f: int(len(i)) for f, i in te_fam.items()}, "results": measure(X), "alt": {}}
    for v, XA in alt.items():
        out["alt"][v] = measure(XA)
    return out


def cmd_run(args):
    X, lab, fam, vec, alt, names, info = V9.load_v9("c")
    assert names[73] == "ctx_dst" and names[75] == "ctx_dst_sport" and names[78] == "dctx_n", names[72:]
    buckets = G.bucket(vec, "cicids-v9")  # identical split to v9 c
    counts = {k: int(v) for k, v in pd.Series(fam).value_counts().items()}
    log.info("v10: %d rows, families %s", len(fam), counts)
    out = RUN / "fusion_results.json"
    part = out.with_suffix(".partial.json")
    folds = __import__("json").loads(part.read_text(encoding="utf-8")) if part.exists() else {}
    if folds:
        log.info("v10: resuming, folds already done: %s", list(folds))  # each fold seeds its own RNG, so order-free
    for held in [None] + [f for f in counts if f != "Normal"]:
        name = "all_families_reference" if held is None else f"heldout_{held}"
        if name in folds:
            continue
        folds[name] = run_fold(name, X, fam, lab, buckets, held, alt)
        G.dump(out.with_suffix(".partial.json"), folds)
    G.dump(out, {"rows": int(len(fam)), "family_counts": counts, "dedup": info, "features_A": [names[i] for i in COLS_A],
                 "features_B": [names[i] for i in COLS_B], "folds": folds, "complete": True})
    G.check_frozen_unchanged()


def cmd_protocol(args):
    p = RUN / "protocol.json"
    if p.exists():
        raise SystemExit("protocol.json already frozen")
    G.dump(p, {"frozen_at_utc": datetime.now(timezone.utc).isoformat(),
               "status": "RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched",
               "informed_by": "v9 results (not blind): v7 step 2 best on Botnet, v9 d best on PortScan/Patator/multi-source",
               "models": {"A": "72 flow + 6 v7 context", "B": "72 flow + ctx_dst, ctx_dst_sport + 5 dst context"},
               "fusions": FUSIONS, "fpr_budgets": FPRS, "rows_and_split": "v9 c vector (union of A and B), salt cicids-v9",
               "multisource": "as v8/v9, K in " + str(V9.SOURCES_K), "anomaly_layer": "not used in v10",
               "seed": G.SEED, "hybrid_weights": G.WEIGHTS["cicids"], "frozen_model_sha256": G.frozen_hashes()})
    log.info("v10 protocol frozen")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "run"])
    args = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if args.command == "protocol":
        return cmd_protocol(args)
    if not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    cmd_run(args)


if __name__ == "__main__":
    main()
