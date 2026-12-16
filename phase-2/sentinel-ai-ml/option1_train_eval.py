"""Option 1, steps 2-4 - balanced 2017+2018 training on robust features, pre-registered external test, site adaptation.
RESEARCH ONLY: nothing is deployed; v4 (runs/cicids_hybrid_v4, models/), v5 and Phase 4 artefacts are only read.

Design (frozen in runs/option1_v1/protocol.json by option1_protocol.py BEFORE this script produced any result)
  Features   runs/option1_v1/feature_selection.json 'selected' (step 1); ablation --features all72 = v5's 72 features.
  Normaliser signed log1p + median/IQR of BENIGN rows:
               training day   -> that day's own benign training-split rows (labels of training data only)
               unseen test    -> pooled reference of benign training rows (equal rows per training day)   [PRIMARY]
               transductive   -> all rows of the test capture, label-free (v5-style)                    [secondary]
               adapted        -> a random 1% / 5% of the test capture's BENIGN rows (no attack labels)  [step 4]
  Supervised HistGradientBoosting (v5 hyper-parameters) with group-balanced sample weights: each class half the
             weight; within a class equal weight per dataset (2017, 2018), per day, per attack label.
             Training sample per day: <= 60k benign, <= 20k per attack label (from the training split).
  Anomaly    IsolationForest(200, max_samples=512) on benign training rows (<= 20k per day), same normalised space.
  Decision   alert = sup >= t_s OR anomaly >= t_a. t_a: 1% day-weighted benign FPR on the 20% grouped validation
             split of the TRAINING days; t_s: highest recall with fused day-weighted validation FPR <= 5%.
             Adapted: the same rule re-applied on the calibration benign rows only.
  Experiments LODO-2017 (train: other 2017 days + all six 2018 days), LO-2018-day-out (train: all 2017 + other 2018
             days), final model on all 11 days -> CICDDoS2019 Portmap, DrDoS_DNS, DrDoS_LDAP, DrDoS_NTP, DrDoS_SSDP
             (evaluated once; never tuned on). Adaptation repeats: 3 seeds internal, 5 seeds external.
  Metrics    recall, FPR (+95% Wilson CI), precision, F1, precision at 1% prevalence, PR-AUC/ROC-AUC of the supervised
             score, per-label recall, unseen-family recall, anomaly-only TPs.

Usage: .venv-team\\Scripts\\python.exe option1_train_eval.py --stage internal|external [--features robust|all72]
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score

import openset_fusion as F
import option1_data as D
import option1_lib as L
import train_anomaly_openset_v1 as A
import train_cicids_lodo_v5_candidate as V5

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "option1_v1"
SEED = V5.SEED
MAX_BENIGN_TRAIN_PER_DAY = 60_000
MAX_ATTACK_TRAIN_PER_LABEL = 20_000
IF_BENIGN_PER_DAY = 20_000
REF_BENIGN_PER_DAY = 20_000
FPR_TOTAL = 0.05
FPR_ANOMALY = 0.01
ADAPT_FRACS = (0.01, 0.05)
ADAPT_SEEDS_INTERNAL = 3
ADAPT_SEEDS_EXTERNAL = 5
RELAXED_KS = 0.35
PAT = "precision_at_0.01_prevalence"

log = logging.getLogger("option1")


def file_sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def code_hashes():
    return {n: file_sha(ROOT / n) for n in ("option1_lib.py", "option1_data.py", "option1_train_eval.py")}


def feature_list(kind):
    if kind == "all72":
        return [c for c in V5.v4_features() if c not in V5.CAPTURE_SPECIFIC]
    sel = json.loads((RUN / "feature_selection.json").read_text(encoding="utf-8"))
    if kind == "relaxed":  # sensitivity variant: same rule with both KS limits at RELAXED_KS (see protocol.json)
        return L.select_robust(sel["stats"], RELAXED_KS, RELAXED_KS)[0]
    return sel["selected"]


# ----------------------------------------------------------------------------------------------- data
def load_blocks(feats):
    raw_cols = L.raw_columns_needed(feats)
    blocks = {}
    for name in D.DAYS_2017:
        t0 = time.time()
        X, lab, flow, info = D.load_2017_day(name, raw_cols)
        Fm = L.compute_features(D.as_raw(X, raw_cols), feats)
        del X
        blocks[name] = mk_block("2017", name, Fm, lab, V5.grouped_split(flow, SEED), info)
        log.info("2017 %s: %d rows (%.0fs)", name, len(lab), time.time() - t0)
        gc.collect()
    for i, (name, path) in enumerate(D.DAYS_2018):
        t0 = time.time()
        # same per-day seeds and caps as cse2018_crossyear_v1 -> identical 2018 sampled rows
        X, lab, grp, info = D.load_2018_day(path, raw_cols, np.random.default_rng(SEED + 100 + i), 150_000, 60_000)
        Fm = L.compute_features(D.as_raw(X, raw_cols), feats)
        del X
        blocks[name] = mk_block("2018", name, Fm, lab, V5.grouped_split(grp, SEED), info)
        log.info("2018 %s: %d rows (%.0fs)", name, len(lab), time.time() - t0)
        gc.collect()
    return blocks


def mk_block(ds, day, Fm, lab, val, info):
    lab = A.shared_labels(lab)
    y = (lab != "BENIGN").astype(np.int8)
    b = {"dataset": ds, "day": day, "F": Fm, "y": y, "lab": lab, "val": val, "info": info}
    tr_ben = np.flatnonzero((y == 0) & ~val)
    b["norm"] = L.RobustNorm().fit(Fm[tr_ben]) if tr_ben.size else None
    return b


# ----------------------------------------------------------------------------------------------- fit
def fit_fold(blocks, train_days):
    rng = np.random.default_rng(SEED)
    Xs, ys, ws_ds, ws_day, ws_lab = [], [], [], [], []
    ifX, refF = [], []
    vS, vA, vDay = [], [], []
    for d in train_days:
        b = blocks[d]
        if b["norm"] is None:
            raise RuntimeError(f"training day {d} has no benign training rows")
        tr = np.flatnonzero(~b["val"])
        sel = tr[V5.sample_training(b["y"][tr], b["lab"][tr], rng, MAX_BENIGN_TRAIN_PER_DAY, MAX_ATTACK_TRAIN_PER_LABEL)]
        Xs.append(b["norm"](b["F"][sel])); ys.append(b["y"][sel]); ws_lab.append(b["lab"][sel])
        ws_ds.append(np.full(len(sel), b["dataset"])); ws_day.append(np.full(len(sel), d))
        ben_tr = tr[b["y"][tr] == 0]
        ifX.append(b["norm"](b["F"][rng.choice(ben_tr, size=min(IF_BENIGN_PER_DAY, len(ben_tr)), replace=False)]))
        refF.append(b["F"][rng.choice(ben_tr, size=min(REF_BENIGN_PER_DAY, len(ben_tr)), replace=False)])
    X = np.concatenate(Xs); y = np.concatenate(ys)
    w = L.balanced_weights(np.concatenate(ws_ds), np.concatenate(ws_day), y, np.concatenate(ws_lab))
    del Xs
    t0 = time.time()
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63, l2_regularization=1.0,
                                           early_stopping=False, random_state=SEED)
    model.fit(X, y, sample_weight=w)
    fit_s = time.time() - t0
    del X
    det = A.IForestDet().fit(np.concatenate(ifX))
    ref = L.RobustNorm().fit(np.concatenate(refF))
    del ifX, refF
    # validation (training days only): benign rows, day-weighted
    for d in train_days:
        b = blocks[d]
        vb = np.flatnonzero(b["val"] & (b["y"] == 0))
        Z = b["norm"](b["F"][vb])
        vS.append(model.predict_proba(Z)[:, 1]); vA.append(det.score(Z)); vDay.append(np.full(len(vb), d))
    vS = np.concatenate(vS); vA = np.concatenate(vA); vDay = np.concatenate(vDay)
    vw = L.day_equal_weights(vDay)
    t_s, t_a = L.fused_thresholds(vS, vA, vw, FPR_TOTAL, FPR_ANOMALY)
    vwn = vw / vw.sum()
    train_labels = sorted({l for d in train_days for l in set(blocks[d]["lab"][blocks[d]["y"] == 1])})
    return {"model": model, "iforest": det, "reference": ref, "t_s": t_s, "t_a": t_a,
            "train_labels": train_labels, "train_groups": sorted({F.family_group(l) for l in train_labels}),
            "fit": {"train_rows_sampled": int(len(y)), "fit_seconds": round(fit_s, 1),
                    "validation_benign_rows": int(len(vS)),
                    "validation_fpr_fused_day_weighted": float(vwn[(vS >= t_s) | (vA >= t_a)].sum()),
                    "validation_fpr_anomaly_day_weighted": float(vwn[vA >= t_a].sum()),
                    "validation_fpr_supervised_day_weighted": float(vwn[vS >= t_s].sum()),
                    "t_s": t_s, "t_a": t_a}}


# ----------------------------------------------------------------------------------------------- evaluate
def score(fit, Z):
    return fit["model"].predict_proba(Z)[:, 1], fit["iforest"].score(Z)


def metrics_block(y, lab, s, a, t_s, t_a, unseen, mask=None):
    if mask is not None:
        y, lab, s, a = y[mask], lab[mask], s[mask], a[mask]
    r = F.route(s, t_s, a, t_a)
    out = {"fused": F.fused_metrics(y, r, lab, unseen),
           "supervised_alone": F.confusion_metrics(y, s >= t_s),
           "anomaly_alone": F.confusion_metrics(y, a >= t_a)}
    fm = out["fused"]
    out["fused"]["fpr_wilson95"] = L.wilson_interval(fm["fp"], fm["fp"] + fm["tn"])
    has_both = 0 < int(y.sum()) < len(y)
    out["supervised_pr_auc"] = float(average_precision_score(y, s)) if has_both else None
    out["supervised_roc_auc"] = float(roc_auc_score(y, s)) if has_both else None
    out["anomaly_roc_auc"] = float(roc_auc_score(y, a)) if has_both else None
    out["family_recall_fused"] = F.per_label_recall(lab, y, r != F.ROUTE_NONE)
    out["family_recall_supervised"] = F.per_label_recall(lab, y, s >= t_s)
    return out


def summarise_runs(runs):
    keys = ("recall", "fpr", "f1", "precision", PAT)
    out = {}
    for k in keys:
        v = [r["fused"][k] for r in runs if r["fused"].get(k) is not None]
        out[k] = {"mean": float(np.mean(v)), "sd": float(np.std(v)), "min": float(np.min(v)), "max": float(np.max(v))} if v else None
    out["calibration_benign_rows"] = [r["calibration_benign_rows"] for r in runs]
    out["test_benign_rows"] = [r["fused"]["fp"] + r["fused"]["tn"] for r in runs]
    return out


def evaluate_capture(fit, Fm, y, lab, n_adapt_seeds):
    unseen = [l for l in sorted(set(lab[y == 1])) if F.family_group(l) not in fit["train_groups"]]
    res = {"unseen_family_labels": unseen, "rows": int(len(y)), "attack_rows": int(y.sum())}
    s, a = score(fit, fit["reference"](Fm))
    res["unseen"] = metrics_block(y, lab, s, a, fit["t_s"], fit["t_a"], unseen)
    s, a = score(fit, L.RobustNorm().fit(Fm)(Fm))
    res["transductive"] = metrics_block(y, lab, s, a, fit["t_s"], fit["t_a"], unseen)
    ben = np.flatnonzero(y == 0)
    res["adapted"] = {}
    for frac in ADAPT_FRACS:
        runs = []
        for k in range(n_adapt_seeds):
            calib, _ = L.adaptation_split(ben, frac, np.random.default_rng(SEED + 1000 + k))
            norm = L.RobustNorm().fit(Fm[calib])
            s, a = score(fit, norm(Fm))
            t_s, t_a = L.fused_thresholds(s[calib], a[calib], np.ones(len(calib)), FPR_TOTAL, FPR_ANOMALY)
            keep = np.ones(len(y), dtype=bool); keep[calib] = False
            m = metrics_block(y, lab, s, a, t_s, t_a, unseen, keep)
            m["calibration_benign_rows"] = int(len(calib)); m["t_s"] = t_s; m["t_a"] = t_a
            for drop in ("family_recall_supervised",):
                m.pop(drop)
            runs.append(m)
        res["adapted"][f"{frac:.0%}"] = {"summary": summarise_runs(runs), "runs": runs}
    return res


def log_eval(tag, ev):
    u = ev["unseen"]["fused"]; t = ev["transductive"]["fused"]
    ad = {k: v["summary"]["recall"]["mean"] if v["summary"]["recall"] else None for k, v in ev["adapted"].items()}
    adf = {k: v["summary"]["fpr"]["mean"] if v["summary"]["fpr"] else None for k, v in ev["adapted"].items()}
    log.info("%s | unseen rec=%s fpr=%s P@1%%=%s | transd rec=%s fpr=%s | adapted rec=%s fpr=%s", tag, A._p(u["recall"]),
             A._p(u["fpr"]), A._p(u[PAT]), A._p(t["recall"]), A._p(t["fpr"]),
             {k: A._p(v) for k, v in ad.items()}, {k: A._p(v) for k, v in adf.items()})


# ----------------------------------------------------------------------------------------------- baselines
def v5_baseline(Xraw, cols, y, lab):
    """Stored v5 all-days model (read-only), v5 convention: per-capture transductive normalisation, its threshold."""
    final = joblib.load(ROOT / "runs" / "cicids_lodo_v5_candidate" / "final_model.pkl")
    feats = [c for c in V5.v4_features() if c not in V5.CAPTURE_SPECIFIC]
    idx = [cols.index(c) for c in feats]
    Z = L.RobustNorm().fit(Xraw[:, idx])(Xraw[:, idx])
    s = final["model"].predict_proba(Z)[:, 1]
    m = F.confusion_metrics(y, s >= final["threshold"])
    m["family_recall"] = F.per_label_recall(lab, y, s >= final["threshold"])
    return m


def v4_baseline(Xraw, cols, y, lab):
    import pandas as pd
    sc = V5.V4Scorer()
    X = pd.DataFrame(Xraw[:, [cols.index(c) for c in sc.cols]].astype("float64"), columns=sc.cols)
    s = sc.score(X)
    m = F.confusion_metrics(y, s >= sc.thr)
    m["family_recall"] = F.per_label_recall(lab, y, s >= sc.thr)
    return m


# ----------------------------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["internal", "external"], required=True)
    ap.add_argument("--features", choices=["robust", "relaxed", "all72"], default="robust")
    ap.add_argument("--skip-v4", action="store_true")
    args = ap.parse_args()
    protocol = json.loads((RUN / "protocol.json").read_text(encoding="utf-8"))  # must exist: frozen design
    out_path = RUN / f"results_{args.stage}_{args.features}.json"
    if out_path.exists() and json.loads(out_path.read_text(encoding="utf-8")).get("complete"):
        print(f"refusing to overwrite completed {out_path.name}", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[logging.FileHandler(RUN / f"run_{args.stage}_{args.features}.log", encoding="utf-8"),
                                  logging.StreamHandler()])
    hashes = code_hashes()
    frozen = protocol.get("code_sha256", {})
    deviations = [n for n in hashes if frozen.get(n) != hashes[n]]
    feats = feature_list(args.features)
    log.info("stage=%s features=%s (%d): %s; code deviations from protocol: %s", args.stage, args.features, len(feats),
             feats, deviations or "none")
    res = {"complete": False, "stage": args.stage, "features_kind": args.features, "features": feats,
           "started_utc": datetime.now(timezone.utc).isoformat(), "code_sha256": hashes,
           "code_deviations_from_protocol": deviations, "folds": {}}
    blocks = load_blocks(feats)
    res["data"] = {d: b["info"] for d, b in blocks.items()}
    all_days = list(blocks)
    if args.stage == "internal":
        for held in all_days:
            t0 = time.time()
            fit = fit_fold(blocks, [d for d in all_days if d != held])
            b = blocks[held]
            ev = evaluate_capture(fit, b["F"], b["y"], b["lab"], ADAPT_SEEDS_INTERNAL)
            ev["fit"] = fit["fit"]; ev["dataset"] = b["dataset"]; ev["seconds"] = round(time.time() - t0, 1)
            res["folds"][held] = ev
            log_eval(f"LODO {held}", ev)
            del fit
            gc.collect()
            V5.dump(out_path, res)
    else:
        fit = fit_fold(blocks, all_days)
        res["final_fit"] = fit["fit"]
        del blocks
        gc.collect()
        feats_raw = L.raw_columns_needed(feats)
        v4_cols = V5.v4_features()
        for i, (name, path) in enumerate(D.EXTERNAL.items()):
            t0 = time.time()
            X, cols, lab, info = D.load_external(path, feats_raw, np.random.default_rng(SEED + 300 + i), extra_cols=v4_cols)
            lab = A.shared_labels(lab)
            y = (lab != "BENIGN").astype(np.int8)
            Fm = L.compute_features(D.as_raw(X, cols), feats)
            ev = evaluate_capture(fit, Fm, y, lab, ADAPT_SEEDS_EXTERNAL)
            ev["data"] = info
            if args.features == "robust":  # baselines once
                ev["baseline_v5_stored"] = v5_baseline(X, cols, y, lab)
                if not args.skip_v4:
                    ev["baseline_v4_frozen"] = v4_baseline(X, cols, y, lab)
            ev["seconds"] = round(time.time() - t0, 1)
            res["folds"][name] = ev
            log_eval(f"EXTERNAL {name}", ev)
            if "baseline_v5_stored" in ev:
                b5 = ev["baseline_v5_stored"]; b4 = ev.get("baseline_v4_frozen", {})
                log.info("   baselines: v5 rec=%s fpr=%s | v4 rec=%s fpr=%s", A._p(b5["recall"]), A._p(b5["fpr"]),
                         A._p(b4.get("recall")), A._p(b4.get("fpr")))
            del X, Fm
            gc.collect()
            V5.dump(out_path, res)
    res["complete"] = True
    res["finished_utc"] = datetime.now(timezone.utc).isoformat()
    V5.dump(out_path, res)
    log.info("done -> %s", out_path.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
