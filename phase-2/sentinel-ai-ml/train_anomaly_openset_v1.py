"""Sentinel-AI Phase 2 - benign-only anomaly layer + open-set "unknown suspicious" fusion.  RESEARCH ONLY.

Purpose
  The supervised detectors (frozen v4, research v5) only know the attack families they were trained on, and the
  v5 leave-one-day-out (LODO) study measured how badly that transfers to unseen days. This study adds a detector
  that never sees an attack label (trained on benign rows only) and asks, per held-out day, whether
      alert = supervised says attack  OR  anomaly score above a benign-calibrated threshold
  recovers unseen attack families, at what false-positive cost, and how many detections come only from the
  anomaly path (routed as "unknown suspicious"). Nothing here is deployed, nothing writes to v4/v5 or Phase 4.

Design (fixed before any held-out result was looked at)
  * Same data, exclusions, 72-feature set, per-day label-free normalisation (signed log1p + median/IQR of the
    day's own unlabelled rows) and Flow-ID-grouped 80/20 train/validation split as the v5 LODO study
    (functions imported from train_cicids_lodo_v5_candidate.py, unchanged).
  * Supervised path: the v5 fold model, re-fitted per fold with v5's exact code, seed and sampling (its threshold
    is checked against v5's results.json); for Portmap the stored v5 all-days model is loaded read-only.
    v4 is also scored read-only and fused, clearly labelled extractor-shifted (v4 was trained on the original
    CICIDS2017 extraction, which contains these days).
  * Anomaly detectors, trained ONLY on benign rows of the training part of the training days:
      iforest     IsolationForest(200 trees, max_samples=512)          score = -score_samples
      knn         mean distance to 5 nearest of 20,000 benign rows     (brute force, Euclidean)
      autoencoder MLP 72-48-16-48-72 (sklearn MLPRegressor) on standardised inputs, score = reconstruction MSE
      mahalanobis Ledoit-Wolf covariance, score = squared Mahalanobis distance
    Detector inputs are clipped to [-50, 50] after normalisation (numerical safety; the supervised path is not).
  * Thresholds: per detector at benign-validation FPR budgets of 1% and 2%, on benign rows of the training days'
    validation split only (sample of up to 100,000). The held-out day is never used for any choice.
  * Primary configuration (pre-registered): iforest at the 1% budget, per-day normalisation. All others are
    reported as secondary. Secondary normalisation 'reference': same log1p, but median/IQR from the benign
    training rows (non-transductive) - included because per-day statistics shift when a day is mostly attack
    (Friday ~47%, Portmap ~97%).
  * Per held-out day: recall (all and unseen families), FPR, F1, precision at 1% prevalence, anomaly AUROC,
    anomaly-only true/false positives, per-family recall.

Usage (CPU only; roughly 1-2 h):
  .venv-team\\Scripts\\python.exe train_anomaly_openset_v1.py [--skip-v4] [--detectors iforest,knn,autoencoder,mahalanobis]
Outputs: runs/anomaly_openset_v1/{protocol.json, results.json, REPORT.md, run.log}. Refuses to overwrite a completed run.
"""
from __future__ import annotations

import argparse
import gc
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.neighbors import NearestNeighbors
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

import openset_fusion as F
import train_cicids_lodo_v5_candidate as V5

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "anomaly_openset_v1"
V5_RUN = ROOT / "runs" / "cicids_lodo_v5_candidate"
SEED = V5.SEED
BUDGETS = (0.01, 0.02)
CLIP = 50.0
N_TRAIN_BENIGN = 200_000
N_AE = 50_000
N_KNN_REF = 20_000
N_VAL_BENIGN = 100_000
CHUNK = 100_000
PRIMARY = ("perday", "iforest", 0.01)
N_JOBS = 4  # leave cores for the running ELK stack

log = logging.getLogger("anomaly_openset_v1")
sklearn.set_config(working_memory=256)


# ----------------------------------------------------------------------------------------------- detectors
class Detector:
    name = "base"

    def fit(self, Z):
        raise NotImplementedError

    def _score(self, Z):
        raise NotImplementedError

    def score(self, Z):
        out = np.empty(len(Z), dtype="float64")
        for s in range(0, len(Z), CHUNK):
            out[s:s + CHUNK] = self._score(np.clip(Z[s:s + CHUNK], -CLIP, CLIP))
        return out


class IForestDet(Detector):
    name = "iforest"

    def fit(self, Z):
        self.m = IsolationForest(n_estimators=200, max_samples=512, random_state=SEED, n_jobs=N_JOBS)
        self.m.fit(np.clip(Z, -CLIP, CLIP))
        return self

    def _score(self, Z):
        return -self.m.score_samples(Z)


class KNNDet(Detector):
    name = "knn"

    def fit(self, Z):
        rng = np.random.default_rng(SEED + 11)
        ref = Z[rng.choice(len(Z), size=min(N_KNN_REF, len(Z)), replace=False)]
        self.m = NearestNeighbors(n_neighbors=5, algorithm="brute", n_jobs=N_JOBS).fit(np.clip(ref, -CLIP, CLIP))
        return self

    def _score(self, Z):
        d, _ = self.m.kneighbors(Z)
        return d.mean(axis=1)


class AEDet(Detector):
    name = "autoencoder"

    def fit(self, Z):
        rng = np.random.default_rng(SEED + 12)
        sub = np.clip(Z[rng.choice(len(Z), size=min(N_AE, len(Z)), replace=False)], -CLIP, CLIP)
        self.sc = StandardScaler().fit(sub)
        S = self.sc.transform(sub)
        self.m = MLPRegressor(hidden_layer_sizes=(48, 16, 48), activation="relu", alpha=1e-4, batch_size=512,
                              learning_rate_init=1e-3, max_iter=40, early_stopping=True, n_iter_no_change=5,
                              random_state=SEED)
        self.m.fit(S, S)
        return self

    def _score(self, Z):
        S = self.sc.transform(Z)
        return np.mean((S - self.m.predict(S)) ** 2, axis=1)


class MahalDet(Detector):
    name = "mahalanobis"

    def fit(self, Z):
        self.m = LedoitWolf().fit(np.clip(Z, -CLIP, CLIP))
        return self

    def _score(self, Z):
        return self.m.mahalanobis(Z)


DETECTORS = {c.name: c for c in (IForestDet, KNNDet, AEDet, MahalDet)}


# ----------------------------------------------------------------------------------------------- data
def day_stats(X: pd.DataFrame, cols):
    """The median/IQR v5's day_normalise uses (so log1p values can be reconstructed from Xn)."""
    A = X[cols].to_numpy(dtype="float64")
    A = np.sign(A) * np.log1p(np.abs(A))
    med = np.median(A, axis=0)
    q75, q25 = np.percentile(A, [75, 25], axis=0)
    iqr = q75 - q25
    iqr[iqr <= 1e-9] = 1.0
    return med.astype("float32"), iqr.astype("float32")


def shared_labels(lab):
    cat = pd.Categorical(lab)
    return np.asarray(cat.categories, dtype=object)[cat.codes]


def load_all(v4_cols, feats, v4):
    data = {}
    for name, date in V5.DAYS:
        t0 = time.time()
        X, y, lab, flow, info = V5.load_day(name, v4_cols)
        d = {"Xn": V5.day_normalise(X, feats), "y": y, "lab": shared_labels(lab), "info": info, "date": date,
             "val": V5.grouped_split(flow, SEED)}
        d["med"], d["iqr"] = day_stats(X, feats)
        if v4 is not None:
            d["s4"] = v4.score(X)
        del X, flow, lab
        gc.collect()
        data[name] = d
        log.info("Loaded %s: %s (%.0fs)", name, {k: v for k, v in info.items() if k != "families"}, time.time() - t0)
    return data


def log1p_rows(Xn, med, iqr):
    return Xn * iqr + med


class Reference:
    """Non-transductive normaliser: median/IQR of signed-log1p values of benign training rows."""

    def __init__(self, L):
        self.med = np.median(L, axis=0)
        q75, q25 = np.percentile(L, [75, 25], axis=0)
        self.iqr = q75 - q25
        self.iqr[self.iqr <= 1e-9] = 1.0

    def __call__(self, L):
        return ((L - self.med) / self.iqr).astype("float32")


# ----------------------------------------------------------------------------------------------- evaluation
def fit_supervised(Xn, y, lab, val):
    """Exactly v5's fit_candidate, but with the (row-wise identical) validation mask precomputed."""
    rng = np.random.default_rng(SEED)
    tr = np.flatnonzero(~val)
    tr = tr[V5.sample_training(y[tr], lab[tr], rng, 200_000, 30_000)]
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63, l2_regularization=1.0,
                                           class_weight="balanced", early_stopping=False, random_state=SEED)
    model.fit(Xn[tr], y[tr])
    va = np.flatnonzero(val)
    vscore = model.predict_proba(Xn[va])[:, 1]
    return model, V5.pick_threshold(y[va], vscore), va, vscore


def safe_auc(y, s):
    return float(roc_auc_score(y, s)) if 0 < int(np.sum(y)) < len(y) else None


def evaluate_paths(y, lab, unseen, sup_score, sup_thr, anom, thr, extra=None):
    """Anomaly alone, fusion with supervised path (+ optional extra supervised path, e.g. v4)."""
    out = {"threshold": thr}
    r_alone = F.route(None, 0.0, anom, thr)
    out["anomaly_alone"] = F.fused_metrics(y, r_alone, lab, unseen)
    out["anomaly_alone_family_recall"] = F.per_label_recall(lab, y, r_alone != F.ROUTE_NONE, group=True)
    r = F.route(sup_score, sup_thr, anom, thr)
    out["fusion_v5"] = F.fused_metrics(y, r, lab, unseen)
    out["fusion_v5_family_recall"] = F.per_label_recall(lab, y, r != F.ROUTE_NONE, group=True)
    if extra is not None:
        s4, t4 = extra
        r4 = F.route(s4, t4, anom, thr)
        out["fusion_v4_extractor_shifted"] = F.fused_metrics(y, r4, lab, unseen)
        out["fusion_v4_family_recall"] = F.per_label_recall(lab, y, r4 != F.ROUTE_NONE, group=True)
    return out


def run_detectors(det_names, Ztr, Zval, Ztest, y_test, lab_test, unseen, sup_test, sup_thr, sup_val_benign, sup_val_thr,
                  extra):
    res = {}
    for dn in det_names:
        t0 = time.time()
        det = DETECTORS[dn]().fit(Ztr)
        fit_s = time.time() - t0
        sv = det.score(Zval)
        st = det.score(Ztest)
        entry = {"fit_seconds": round(fit_s, 1), "score_seconds": round(time.time() - t0 - fit_s, 1),
                 "auroc_held_out": safe_auc(y_test, st), "budgets": {}}
        for b in BUDGETS:
            thr = F.threshold_at_fpr(sv, b)
            e = evaluate_paths(y_test, lab_test, unseen, sup_test, sup_thr, st, thr, extra)
            e["validation_benign_fpr_anomaly"] = float((sv >= thr).mean())
            e["validation_benign_fpr_fused_v5"] = float(((sv >= thr) | (sup_val_benign >= sup_val_thr)).mean())
            entry["budgets"][f"{b:.0%}"] = e
        res[dn] = entry
        log.info("  %-11s AUROC=%s | @1%%: alone rec=%s fpr=%s | fused rec=%s fpr=%s anomaly-only TP=%s (%.0fs)", dn,
                 _f(entry["auroc_held_out"]), _p(entry["budgets"]["1%"]["anomaly_alone"]["recall"]),
                 _p(entry["budgets"]["1%"]["anomaly_alone"]["fpr"]), _p(entry["budgets"]["1%"]["fusion_v5"]["recall"]),
                 _p(entry["budgets"]["1%"]["fusion_v5"]["fpr"]), entry["budgets"]["1%"]["fusion_v5"]["tp_anomaly_only"],
                 time.time() - t0)
        del det, sv, st
        gc.collect()
    return res


def benign_samples(y, val, rng):
    tr_b = np.flatnonzero(~val & (y == 0))
    va_b = np.flatnonzero(val & (y == 0))
    tr_b = np.sort(rng.choice(tr_b, size=min(N_TRAIN_BENIGN, len(tr_b)), replace=False))
    va_b = np.sort(rng.choice(va_b, size=min(N_VAL_BENIGN, len(va_b)), replace=False))
    return tr_b, va_b


def to_log1p(data, days, idx_by_day):
    return np.concatenate([log1p_rows(data[d]["Xn"][i], data[d]["med"], data[d]["iqr"]) for d, i in zip(days, idx_by_day)])


def split_by_day(global_idx, offsets, days):
    out = []
    for k, d in enumerate(days):
        lo, hi = offsets[k], offsets[k + 1]
        m = (global_idx >= lo) & (global_idx < hi)
        out.append(global_idx[m] - lo)
    return out


def sup_summary(y, s, thr, lab, unseen):
    m = V5.metrics(y, s, thr)
    m.update({k: v for k, v in F.fused_metrics(y, F.route(s, thr, None, 0.0), lab, unseen).items()
              if k.startswith("precision_at") or k.startswith("unseen")})
    m["family_recall"] = F.per_label_recall(lab, y, s >= thr, group=True)
    return m


# ----------------------------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-v4", action="store_true")
    ap.add_argument("--detectors", default="iforest,knn,autoencoder,mahalanobis")
    ap.add_argument("--folds", default="monday,tuesday,wednesday,thursday,friday")
    ap.add_argument("--skip-portmap", action="store_true")
    args = ap.parse_args()
    det_names = [d.strip() for d in args.detectors.split(",") if d.strip()]
    for d in det_names:
        if d not in DETECTORS:
            raise SystemExit(f"unknown detector {d}")

    RUN.mkdir(parents=True, exist_ok=True)
    if (RUN / "results.json").exists() and json.loads((RUN / "results.json").read_text(encoding="utf-8")).get("complete"):
        print(f"Refusing to overwrite completed run {RUN}", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[logging.FileHandler(RUN / "run.log", encoding="utf-8"), logging.StreamHandler()])

    v4_cols = V5.v4_features()
    feats = [c for c in v4_cols if c not in V5.CAPTURE_SPECIFIC]
    v5_results = json.loads((V5_RUN / "results.json").read_text(encoding="utf-8"))
    protocol = {
        "module": "phase2-anomaly-openset-v1", "status": "RESEARCH ONLY - not deployed; v4, v5 and Phase 4 untouched",
        "created_utc": datetime.now(timezone.utc).isoformat(), "seed": SEED,
        "data": {"improved_cicids2017_zip_sha256": V5.sha256(ROOT.parent / "module2_release_gate_v1" / "CICIDS2017_improved.zip"),
                 "portmap_sha256": V5.sha256(V5.PORTMAP) if V5.PORTMAP.exists() else None},
        "features": feats, "feature_count": len(feats), "dropped_capture_specific": V5.CAPTURE_SPECIFIC,
        "normalisation": {"perday": "v5: signed log1p + (x - median_day)/IQR_day on the day's own unlabelled rows (transductive)",
                          "reference": "signed log1p + (x - median)/IQR of the benign TRAINING rows (non-transductive; secondary)"},
        "detector_input_clip": [-CLIP, CLIP],
        "detectors": {"iforest": "IsolationForest(n_estimators=200, max_samples=512); score=-score_samples",
                      "knn": f"mean Euclidean distance to 5 nearest of {N_KNN_REF} benign training rows",
                      "autoencoder": f"MLPRegressor(48,16,48, relu, max_iter=40, early_stopping) on {N_AE} standardised benign rows; score=MSE",
                      "mahalanobis": "LedoitWolf covariance; score=squared Mahalanobis distance"},
        "detectors_run": det_names,
        "anomaly_training": f"benign rows of the training part (Flow-ID-grouped 80%) of the training days, sample {N_TRAIN_BENIGN}",
        "threshold_rule": f"per detector, FPR budgets {list(BUDGETS)} on benign rows of the training days' 20% validation split (sample {N_VAL_BENIGN}); held-out day never used",
        "fusion_rule": "alert = supervised >= its threshold OR anomaly >= its threshold; anomaly-only alerts routed 'unknown_suspicious'",
        "supervised_path": "v5 fold model re-fitted with v5's exact code/seed/sampling; threshold compared with v5 results.json. Portmap: stored v5 all-days model, read-only.",
        "v4_note": "v4 scored read-only with its frozen threshold; trained on the original CICIDS2017 extraction incl. these days, so v4 and v4-fusion rows measure extractor shift, not unseen-day skill.",
        "primary_configuration": {"normalisation": PRIMARY[0], "detector": PRIMARY[1], "budget": PRIMARY[2]},
        "prevalence_for_precision": 0.01,
        "versions": {"sklearn": sklearn.__version__, "numpy": np.__version__, "pandas": pd.__version__},
    }
    V5.dump(RUN / "protocol.json", protocol)
    log.info("Protocol written; %d features; detectors %s", len(feats), det_names)

    v4 = None
    if not args.skip_v4:
        v4 = V5.V4Scorer()
        log.info("v4 loaded read-only (threshold %.6f)", v4.thr)
    data = load_all(v4_cols, feats, v4)

    results = {"complete": False, "folds": {}, "data": {n: d["info"] for n, d in data.items()}}
    day_names = [n for n, _ in V5.DAYS]
    for held in [f.strip() for f in args.folds.split(",") if f.strip()]:
        h = data[held]
        log.info("=== Fold: hold out %s (%s)", held, h["date"])
        tr_days = [n for n in day_names if n != held]
        offsets = np.cumsum([0] + [len(data[n]["y"]) for n in tr_days])
        Xn = np.concatenate([data[n]["Xn"] for n in tr_days])
        y = np.concatenate([data[n]["y"] for n in tr_days])
        lab = np.concatenate([data[n]["lab"] for n in tr_days])
        val = np.concatenate([data[n]["val"] for n in tr_days])

        t0 = time.time()
        model, sup_thr, va, vscore = fit_supervised(Xn, y, lab, val)
        v5_thr = v5_results["folds"].get(held, {}).get("threshold")
        sup_test = model.predict_proba(h["Xn"])[:, 1]
        train_fams = set(lab[y == 1])
        unseen = sorted(set(h["lab"][h["y"] == 1]) - train_fams)
        fold = {"held_out_day": held, "date": h["date"], "train_days": tr_days, "unseen_families": unseen,
                "supervised_v5": {"threshold": sup_thr, "v5_results_threshold": v5_thr,
                                  "reproduces_v5_threshold": (v5_thr is not None and abs(sup_thr - v5_thr) <= 1e-12),
                                  "fit_seconds": round(time.time() - t0, 1),
                                  "held_out": sup_summary(h["y"], sup_test, sup_thr, h["lab"], unseen)}}
        extra = None
        if v4 is not None:
            fold["v4_extractor_shifted"] = {"threshold": v4.thr,
                                            "held_out": sup_summary(h["y"], h["s4"], v4.thr, h["lab"], unseen)}
            extra = (h["s4"], v4.thr)
        log.info("  supervised v5: thr=%.6g (v5 run %.6g, reproduced=%s) recall=%s fpr=%s", sup_thr, v5_thr or float("nan"),
                 fold["supervised_v5"]["reproduces_v5_threshold"], _p(fold["supervised_v5"]["held_out"]["recall"]),
                 _p(fold["supervised_v5"]["held_out"]["fpr"]))

        rng = np.random.default_rng(SEED + 1)
        tr_b, va_b = benign_samples(y, val, rng)
        # supervised validation scores for the benign validation sample (for fused validation FPR)
        pos = np.searchsorted(va, va_b)
        sup_val_benign = vscore[pos]
        del model, vscore, va
        gc.collect()

        fold["anomaly"] = {}
        # primary: per-day normalisation (Xn)
        fold["anomaly"]["perday"] = run_detectors(det_names, Xn[tr_b], Xn[va_b], h["Xn"], h["y"], h["lab"], unseen,
                                                  sup_test, sup_thr, sup_val_benign, sup_thr, extra)
        # secondary: reference (benign-training) normalisation
        Ltr = to_log1p(data, tr_days, split_by_day(tr_b, offsets, tr_days))
        ref = Reference(Ltr)
        Ztr = ref(Ltr); del Ltr
        Zva = ref(to_log1p(data, tr_days, split_by_day(va_b, offsets, tr_days)))
        Zte = ref(log1p_rows(h["Xn"], h["med"], h["iqr"]))
        del Xn, y, lab, val
        gc.collect()
        log.info("  -- reference normalisation")
        fold["anomaly"]["reference"] = run_detectors(det_names, Ztr, Zva, Zte, h["y"], h["lab"], unseen, sup_test, sup_thr,
                                                     sup_val_benign, sup_thr, extra)
        del Ztr, Zva, Zte
        gc.collect()
        results["folds"][held] = fold
        V5.dump(RUN / "results.json", results)

    if not args.skip_portmap and V5.PORTMAP.exists():
        log.info("=== All-days detectors -> CICDDoS2019 Portmap")
        final = joblib.load(V5_RUN / "final_model.pkl")
        offsets = np.cumsum([0] + [len(data[n]["y"]) for n in day_names])
        Xn = np.concatenate([data[n]["Xn"] for n in day_names])
        y = np.concatenate([data[n]["y"] for n in day_names])
        val = np.concatenate([data[n]["val"] for n in day_names])
        rng = np.random.default_rng(SEED + 1)
        tr_b, va_b = benign_samples(y, val, rng)
        sup_val_benign = final["model"].predict_proba(Xn[va_b])[:, 1]
        Xp, yp, labp, pinfo = V5.load_portmap(v4_cols)
        labp = shared_labels(labp)
        Xpn = V5.day_normalise(Xp, feats)
        pmed, piqr = day_stats(Xp, feats)
        sp = final["model"].predict_proba(Xpn)[:, 1]
        extra = None
        pm = {"data": pinfo, "unseen_families": ["Portmap"], "supervised_v5_final": {
            "threshold": final["threshold"], "held_out": sup_summary(yp, sp, final["threshold"], labp, ["Portmap"])}}
        if v4 is not None:
            s4p = v4.score(Xp)
            pm["v4_extractor_shifted"] = {"threshold": v4.thr, "held_out": sup_summary(yp, s4p, v4.thr, labp, ["Portmap"])}
            extra = (s4p, v4.thr)
        del Xp
        gc.collect()
        pm["anomaly"] = {"perday": run_detectors(det_names, Xn[tr_b], Xn[va_b], Xpn, yp, labp, ["Portmap"], sp,
                                                 final["threshold"], sup_val_benign, final["threshold"], extra)}
        Ltr = to_log1p(data, day_names, split_by_day(tr_b, offsets, day_names))
        ref = Reference(Ltr)
        Ztr = ref(Ltr); del Ltr
        Zva = ref(to_log1p(data, day_names, split_by_day(va_b, offsets, day_names)))
        Zte = ref(log1p_rows(Xpn, pmed, piqr))
        del Xn, y, val
        gc.collect()
        log.info("  -- reference normalisation")
        pm["anomaly"]["reference"] = run_detectors(det_names, Ztr, Zva, Zte, yp, labp, ["Portmap"], sp, final["threshold"],
                                                   sup_val_benign, final["threshold"], extra)
        results["portmap"] = pm

    results["complete"] = True
    results["finished_utc"] = datetime.now(timezone.utc).isoformat()
    V5.dump(RUN / "results.json", results)
    write_report(results, protocol)
    log.info("Done. Report: %s", RUN / "REPORT.md")
    return 0


# ----------------------------------------------------------------------------------------------- report
def _p(v):
    return "n/a" if v is None else f"{100 * v:.2f}%"


def _f(v):
    return "n/a" if v is None else f"{v:.4f}"


PAT = "precision_at_0.01_prevalence"


def _sets(results):
    sets = [(k, f"{k} ({f['date']})", f) for k, f in results["folds"].items()]
    if "portmap" in results:
        pm = dict(results["portmap"])
        pm["supervised_v5"] = pm["supervised_v5_final"]
        sets.append(("portmap", "Portmap (CICDDoS2019)", pm))
    return sets


def write_report(results, protocol):
    L = ["# Anomaly layer + open-set fusion v1 (research only)", "",
         f"Status: **{protocol['status']}**. Generated {results.get('finished_utc')}.", "",
         "Supervised path = v5 LODO fold model (re-fitted with v5's exact code). Anomaly detectors are trained on benign "
         "rows only. Fusion: alert if supervised fires OR anomaly score exceeds a threshold set on benign validation rows "
         "of the training days. 'Anomaly-only TP' = attack rows caught only via the 'unknown suspicious' route. "
         "P@1% = precision if attacks were 1% of traffic. "
         f"Primary configuration (pre-registered): {protocol['primary_configuration']}.", "",
         "## Supervised v5 reproduction check", "", "| Fold | Threshold (this run) | Threshold (v5 run) | Reproduced |",
         "|---|---:|---:|---|"]
    for k, f in results["folds"].items():
        s = f["supervised_v5"]
        L.append(f"| {k} | {s['threshold']:.6g} | {(s['v5_results_threshold'] or float('nan')):.6g} | {s['reproduces_v5_threshold']} |")

    for mode in ("perday", "reference"):
        for budget in ("1%", "2%"):
            L += ["", f"## Normalisation `{mode}`, anomaly budget {budget}"
                  + (" (primary normalisation)" if mode == "perday" else " (secondary)"), "",
                  "| Held-out | Unseen families | Path | Recall | Unseen recall | FPR | F1 | P@1% | Anomaly-only TP | Anomaly-only FP | Det. AUROC |",
                  "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
            for key, title, f in _sets(results):
                sv = f["supervised_v5"]["held_out"]
                uf = ", ".join(f.get("unseen_families", [])) or "-"
                L.append(f"| {title} | {uf} | v5 alone | {_p(sv['recall'])} | {_p(sv.get('unseen_recall'))} | {_p(sv['fpr'])} | "
                         f"{_f(sv['f1'])} | {_p(sv.get(PAT))} | - | - | - |")
                for dn, e in f["anomaly"].get(mode, {}).items():
                    b = e["budgets"][budget]
                    for path, lbl in (("anomaly_alone", f"{dn} alone"), ("fusion_v5", f"v5 + {dn}")):
                        m = b[path]
                        L.append(f"| | | {lbl} | {_p(m['recall'])} | {_p(m.get('unseen_recall'))} | {_p(m['fpr'])} | {_f(m['f1'])} | "
                                 f"{_p(m.get(PAT))} | {m['tp_anomaly_only'] if path == 'fusion_v5' else '-'} | "
                                 f"{m['fp_anomaly_only'] if path == 'fusion_v5' else '-'} | "
                                 f"{_f(e['auroc_held_out']) if path == 'anomaly_alone' else ''} |")

    # per-family table (primary normalisation, 1%)
    L += ["", "## Per-family recall (per-day normalisation, 1% budget; each family is unseen in its fold)", ""]
    dets = list(next(iter(results["folds"].values()))["anomaly"]["perday"].keys())
    L += ["| Family | Held-out | Rows | v5 alone | " + " | ".join(f"{d} alone | v5+{d}" for d in dets) + " |",
          "|---|---|---:|---:|" + "---:|" * (2 * len(dets))]
    for key, title, f in _sets(results):
        fr = f["supervised_v5"]["held_out"]["family_recall"]
        for fam, r in fr.items():
            cells = []
            for d in dets:
                b = f["anomaly"]["perday"][d]["budgets"]["1%"]
                cells += [_p(b["anomaly_alone_family_recall"][fam]["recall"]), _p(b["fusion_v5_family_recall"][fam]["recall"])]
            L.append(f"| {fam} | {key} | {r['rows']:,} | {_p(r['recall'])} | " + " | ".join(cells) + " |")

    if any("v4_extractor_shifted" in f for _, _, f in _sets(results)):
        L += ["", "## v4 fusion (EXTRACTOR-SHIFTED - not an unseen-day test for v4)", "",
              "v4 was trained on the original CICIDS2017 extraction, which contains these days; on the corrected extraction it "
              "fires on ~28-32% of benign rows. These rows show what the anomaly path adds on top of that, nothing more.", "",
              "| Held-out | v4 recall | v4 FPR | v4 + iforest@1% recall | FPR | anomaly-only TP |", "|---|---:|---:|---:|---:|---:|"]
        for key, title, f in _sets(results):
            if "v4_extractor_shifted" not in f:
                continue
            a = f["v4_extractor_shifted"]["held_out"]
            b = f["anomaly"]["perday"].get("iforest", {}).get("budgets", {}).get("1%", {}).get("fusion_v4_extractor_shifted", {})
            L.append(f"| {title} | {_p(a['recall'])} | {_p(a['fpr'])} | {_p(b.get('recall'))} | {_p(b.get('fpr'))} | {b.get('tp_anomaly_only', 'n/a')} |")

    L += ["", "## Design", ""] + [f"- **{k}:** {v}" for k, v in protocol.items() if k in (
        "normalisation", "detectors", "detector_input_clip", "anomaly_training", "threshold_rule", "fusion_rule",
        "supervised_path", "v4_note", "primary_configuration")]
    (RUN / "REPORT.md").write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
