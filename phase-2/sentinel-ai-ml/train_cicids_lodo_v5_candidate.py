"""Sentinel-AI Phase 2 - 'v5 candidate' leave-one-day-out (LODO) study.  RESEARCH ONLY.

Purpose
  The frozen v4 hybrid (runs/cicids_hybrid_v4) scores 99.26% / FPR 4.40% on its development split but
  fails on unseen traffic days (Friday recall 0% / 2.14%) and on CICDDoS2019 Portmap (0.0113%).
  This script trains a SEPARATE candidate and measures it honestly with leave-one-day-out, side by side
  with v4 on exactly the same rows. It never writes to, retrains or replaces v4, and the candidate is
  not deployed anywhere.

Data (local only, no download)
  data/cicids2017_improved/{monday..friday}.csv - CICIDS2017 re-extracted with the corrected
  CICFlowMeter (Engelen et al.), extracted from phase-2/module2_release_gate_v1/CICIDS2017_improved.zip.
  data/external_ddos2019_portmap_v1/Portmap.csv - CICDDoS2019 03-11 Portmap (external test).

Design (fixed before looking at any held-out result)
  * Features: v4's 79 minus capture-specific ones (Source/Destination Port, Fwd/Bwd Header Length,
    Init_Win_bytes_forward/backward, min_seg_size_forward) -> 72 features.
  * Per-day normalisation, label-free: x -> sign(x)*log1p(|x|), then (x - median_day) / IQR_day using
    that day's own unlabelled rows (a transductive, unsupervised adaptation; stated as such).
  * Rows labelled '... - Attempted' (failed attacks in the corrected labels) are excluded from training
    and evaluation; rows with non-finite values are excluded. Counts are reported.
  * Model: HistGradientBoostingClassifier, class_weight='balanced', fixed seed.
  * Threshold: chosen on TRAINING days only - a Flow-ID-grouped 80/20 split of the training days; the
    highest-recall threshold with validation FPR <= 1%. The held-out day is never used for any choice.
  * Folds: hold out each day (Monday is benign-only -> FPR only). Final 'all-days' model -> Portmap.
  * v4 is scored on the same held-out rows with its own frozen threshold. NOTE: v4 was trained on the
    ORIGINAL CICIDS2017 extraction, which includes rows from these days, so v4's numbers here measure
    extractor shift, not an unseen-day test for v4. Its documented unseen-day figures stay as reported.

Usage (CPU only; ~30-90 min):
  .venv-team\\Scripts\\python.exe train_cicids_lodo_v5_candidate.py [--skip-v4] [--max-benign 200000]
Outputs: runs/cicids_lodo_v5_candidate/{protocol.json, results.json, REPORT.md, run.log, final_model.pkl}
The script refuses to overwrite a completed run.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")  # CPU only
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data" / "cicids2017_improved"
PORTMAP = ROOT / "data" / "external_ddos2019_portmap_v1" / "Portmap.csv"
V4_DIR = ROOT / "runs" / "cicids_hybrid_v4"
RUN = ROOT / "runs" / "cicids_lodo_v5_candidate"
SEED = 20261206
DAYS = [("monday", "2017-07-03"), ("tuesday", "2017-07-04"), ("wednesday", "2017-07-05"),
        ("thursday", "2017-07-06"), ("friday", "2017-07-07")]

IMPROVED_TO_V4 = {
    "Src Port": "Source Port", "Dst Port": "Destination Port",
    "Total Fwd Packet": "Total Fwd Packets", "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets", "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length", "Packet Length Max": "Max Packet Length",
    "CWR Flag Count": "CWE Flag Count", "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Bwd Segment Size Avg": "Avg Bwd Segment Size", "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk", "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk", "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk",
    "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate", "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward", "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}
CAPTURE_SPECIFIC = ["Source Port", "Destination Port", "Fwd Header Length", "Bwd Header Length",
                    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "min_seg_size_forward"]
MAX_FPR_VALIDATION = 0.01

log = logging.getLogger("lodo_v5")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def dump(path: Path, obj) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, default=float), encoding="utf-8")
    os.replace(tmp, path)


def v4_features():
    return list(joblib.load(V4_DIR / "models" / "hybrid_config.pkl")["feature_columns"])


def load_day(name: str, v4_cols):
    raw = pd.read_csv(DATA / f"{name}.csv", low_memory=False)
    raw.columns = raw.columns.str.strip()
    raw = raw.rename(columns=IMPROVED_TO_V4)
    label = raw["Label"].astype(str).str.strip()
    X = raw[v4_cols].apply(pd.to_numeric, errors="coerce").astype("float64")
    finite = np.isfinite(X.to_numpy()).all(axis=1)
    attempted = label.str.contains("Attempted", case=False).to_numpy()
    keep = finite & ~attempted
    info = {"raw_rows": int(len(raw)), "attempted_excluded": int(attempted.sum()),
            "nonfinite_excluded": int((~finite & ~attempted).sum()), "kept_rows": int(keep.sum())}
    X = X.loc[keep].reset_index(drop=True)
    lab = label[keep].reset_index(drop=True)
    flow = raw.loc[keep, "Flow ID"].astype(str).reset_index(drop=True)
    y = (lab != "BENIGN").astype(np.int8).to_numpy()
    info["attack_rows"] = int(y.sum())
    info["families"] = {k: int(v) for k, v in lab.value_counts().items()}
    return X, y, lab.to_numpy(), flow.to_numpy(), info


def day_normalise(X: pd.DataFrame, cols):
    """Label-free per-day transform: signed log1p, then robust (median/IQR) scaling on this day's rows."""
    A = X[cols].to_numpy(dtype="float64")
    A = np.sign(A) * np.log1p(np.abs(A))
    med = np.median(A, axis=0)
    q75, q25 = np.percentile(A, [75, 25], axis=0)
    iqr = q75 - q25
    iqr[iqr <= 1e-9] = 1.0
    return ((A - med) / iqr).astype("float32")


def metrics(y, score, thr):
    pred = score >= thr
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    rec = tp / (tp + fn) if (tp + fn) else None
    prec = tp / (tp + fp) if (tp + fp) else None
    f1 = (2 * prec * rec / (prec + rec)) if (prec and rec) else (0.0 if rec is not None else None)
    out = {"rows": int(len(y)), "attack_rows": int(y.sum()), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
           "recall": rec, "precision": prec, "f1": f1, "fpr": fp / (fp + tn) if (fp + tn) else None}
    out["pr_auc"] = float(average_precision_score(y, score)) if 0 < y.sum() < len(y) else None
    return out


def family_recall(labels, y, score, thr):
    res = {}
    for fam in sorted(set(labels[y == 1])):
        m = labels == fam
        res[fam] = {"rows": int(m.sum()), "recall": float((score[m] >= thr).mean())}
    return res


def pick_threshold(y, score, max_fpr=MAX_FPR_VALIDATION):
    """Highest-recall threshold whose validation FPR <= max_fpr (computed on training days only)."""
    neg = np.sort(score[y == 0])
    if len(neg) == 0:
        return 0.5
    k = int(np.floor(max_fpr * len(neg)))
    thr = float(neg[len(neg) - k - 1]) if k < len(neg) else float(neg[0])
    return float(np.nextafter(thr, np.inf))


def sample_training(y, labels, rng, max_benign, max_per_family):
    idx = []
    ben = np.flatnonzero(y == 0)
    idx.append(rng.choice(ben, size=min(max_benign, len(ben)), replace=False))
    for fam in sorted(set(labels[y == 1])):
        f = np.flatnonzero(labels == fam)
        idx.append(rng.choice(f, size=min(max_per_family, len(f)), replace=False))
    return np.sort(np.concatenate(idx))


def grouped_split(flows, rng_seed, frac=0.2):
    h = pd.util.hash_array(flows.astype(object), hash_key=str(rng_seed).rjust(16, "0")[:16]) % 1000
    return h < int(frac * 1000)


def fit_candidate(Xn, y, labels, flows, seed, max_benign, max_per_family):
    rng = np.random.default_rng(seed)
    val_mask = grouped_split(flows, seed)
    tr = np.flatnonzero(~val_mask)
    tr = tr[sample_training(y[tr], labels[tr], rng, max_benign, max_per_family)]
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63,
                                           l2_regularization=1.0, class_weight="balanced",
                                           early_stopping=False, random_state=seed)
    t0 = time.time()
    model.fit(Xn[tr], y[tr])
    va = np.flatnonzero(val_mask)
    vscore = model.predict_proba(Xn[va])[:, 1]
    thr = pick_threshold(y[va], vscore)
    vm = metrics(y[va], vscore, thr)
    return model, thr, {"train_rows_sampled": int(len(tr)), "validation_rows": int(len(va)),
                        "fit_seconds": round(time.time() - t0, 1), "validation_at_threshold": vm}


class V4Scorer:
    """Read-only use of the frozen v4 hybrid (same weights/threshold as hybrid_engine.py)."""

    def __init__(self):
        import tensorflow as tf
        cfg = joblib.load(V4_DIR / "models" / "hybrid_config.pkl")
        self.cols = list(cfg["feature_columns"])
        self.w = cfg["weights"]
        self.thr = float(cfg["threshold"])
        self.rf = joblib.load(V4_DIR / "models" / "random_forest.pkl")
        self.xgb = joblib.load(V4_DIR / "models" / "xgboost.pkl")
        self.dnn = tf.keras.models.load_model(V4_DIR / "models" / "dnn.keras")
        self.scaler = joblib.load(V4_DIR / "models" / "dnn_scaler.pkl")

    def score(self, X: pd.DataFrame, chunk=200_000):
        out = np.empty(len(X), dtype="float64")
        for s in range(0, len(X), chunk):
            part = X.iloc[s:s + chunk][self.cols]
            rf = self.rf.predict_proba(part)[:, 1]
            xg = self.xgb.predict_proba(part)[:, 1]
            dn = self.dnn.predict(self.scaler.transform(part).astype("float32"), batch_size=8192, verbose=0)[:, 0]
            out[s:s + chunk] = self.w["random_forest"] * rf + self.w["xgboost"] * xg + self.w["dnn"] * dn
        return out


def load_portmap(v4_cols):
    raw = pd.read_csv(PORTMAP, low_memory=False)
    raw.columns = raw.columns.str.strip()
    label = raw["Label"].astype(str).str.strip()
    X = raw[v4_cols].apply(pd.to_numeric, errors="coerce").astype("float64")
    finite = np.isfinite(X.to_numpy()).all(axis=1)
    X = X.loc[finite].reset_index(drop=True)
    lab = label[finite].reset_index(drop=True).to_numpy()
    y = (lab != "BENIGN").astype(np.int8)
    return X, y, lab, {"raw_rows": int(len(raw)), "nonfinite_excluded": int((~finite).sum()),
                       "kept_rows": int(finite.sum()), "families": {k: int(v) for k, v in pd.Series(lab).value_counts().items()}}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-v4", action="store_true", help="Do not score v4 side by side")
    ap.add_argument("--max-benign", type=int, default=200_000)
    ap.add_argument("--max-per-family", type=int, default=30_000)
    args = ap.parse_args()

    RUN.mkdir(parents=True, exist_ok=True)
    if (RUN / "results.json").exists() and json.loads((RUN / "results.json").read_text(encoding="utf-8")).get("complete"):
        print(f"Refusing to overwrite completed run {RUN}", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[logging.FileHandler(RUN / "run.log", encoding="utf-8"), logging.StreamHandler()])

    v4_cols = v4_features()
    feats = [c for c in v4_cols if c not in CAPTURE_SPECIFIC]
    protocol = {
        "module": "phase2-cicids-lodo-v5-candidate", "status": "RESEARCH CANDIDATE - not deployed, v4 untouched",
        "created_utc": datetime.now(timezone.utc).isoformat(), "seed": SEED,
        "data": {"improved_cicids2017_zip_sha256": sha256(ROOT.parent / "module2_release_gate_v1" / "CICIDS2017_improved.zip"),
                 "portmap_sha256": sha256(PORTMAP) if PORTMAP.exists() else None},
        "features": feats, "feature_count": len(feats), "dropped_capture_specific": CAPTURE_SPECIFIC,
        "normalisation": "per-day signed log1p + (x - median_day)/IQR_day on that day's unlabelled rows (transductive, label-free)",
        "exclusions": ["labels containing 'Attempted'", "rows with non-finite feature values"],
        "model": "HistGradientBoostingClassifier(max_iter=300, lr=0.1, max_leaf_nodes=63, l2=1.0, class_weight=balanced)",
        "training_sample": {"max_benign": args.max_benign, "max_per_attack_family": args.max_per_family},
        "threshold_rule": f"highest-recall threshold with FPR <= {MAX_FPR_VALIDATION:.0%} on a Flow-ID-grouped 20% validation split of the TRAINING days",
        "v4_note": "v4 scored read-only with its frozen threshold; v4 was trained on the original CICIDS2017 extraction incl. these days, so v4 rows here measure extractor shift, not unseen-day generalisation.",
        "v4_model_sha256": {p.name: sha256(p) for p in sorted((V4_DIR / "models").glob("*"))},
    }
    dump(RUN / "protocol.json", protocol)
    log.info("Protocol written; %d features", len(feats))

    data = {}
    for name, date in DAYS:
        t0 = time.time()
        X, y, lab, flow, info = load_day(name, v4_cols)
        data[name] = {"X": X, "Xn": day_normalise(X, feats), "y": y, "lab": lab, "flow": flow, "info": info, "date": date}
        log.info("Loaded %s: %s (%.0fs)", name, {k: v for k, v in info.items() if k != "families"}, time.time() - t0)

    v4 = None
    if not args.skip_v4:
        v4 = V4Scorer()
        log.info("v4 loaded read-only (threshold %.6f)", v4.thr)

    results = {"complete": False, "folds": {}, "data": {n: d["info"] for n, d in data.items()}}
    for held, date in DAYS:
        log.info("=== Fold: hold out %s (%s)", held, date)
        train_days = [n for n, _ in DAYS if n != held]
        Xn = np.concatenate([data[n]["Xn"] for n in train_days])
        y = np.concatenate([data[n]["y"] for n in train_days])
        lab = np.concatenate([data[n]["lab"] for n in train_days])
        flow = np.concatenate([data[n]["flow"] for n in train_days])
        model, thr, fit_info = fit_candidate(Xn, y, lab, flow, SEED, args.max_benign, args.max_per_family)
        del Xn
        h = data[held]
        s5 = model.predict_proba(h["Xn"])[:, 1]
        train_fams = sorted(set(lab[y == 1]))
        test_fams = sorted(set(h["lab"][h["y"] == 1]))
        fold = {
            "held_out_day": held, "date": date, "train_days": train_days, "threshold": thr, "fit": fit_info,
            "attack_families_unseen_in_training": [f for f in test_fams if f not in train_fams],
            "v5_candidate": metrics(h["y"], s5, thr), "v5_family_recall": family_recall(h["lab"], h["y"], s5, thr),
        }
        if v4 is not None:
            t0 = time.time()
            s4 = v4.score(h["X"])
            fold["v4_same_rows"] = metrics(h["y"], s4, v4.thr)
            fold["v4_family_recall"] = family_recall(h["lab"], h["y"], s4, v4.thr)
            fold["v4_score_seconds"] = round(time.time() - t0, 1)
        results["folds"][held] = fold
        dump(RUN / "results.json", results)
        log.info("Fold %s: v5 %s | v4 %s", held,
                 {k: fold["v5_candidate"][k] for k in ("recall", "fpr", "f1", "pr_auc")},
                 {k: fold.get("v4_same_rows", {}).get(k) for k in ("recall", "fpr", "f1", "pr_auc")})

    log.info("=== Final all-days candidate -> CICDDoS2019 Portmap")
    Xn = np.concatenate([data[n]["Xn"] for n, _ in DAYS])
    y = np.concatenate([data[n]["y"] for n, _ in DAYS])
    lab = np.concatenate([data[n]["lab"] for n, _ in DAYS])
    flow = np.concatenate([data[n]["flow"] for n, _ in DAYS])
    model, thr, fit_info = fit_candidate(Xn, y, lab, flow, SEED, args.max_benign, args.max_per_family)
    del Xn
    joblib.dump({"model": model, "threshold": thr, "features": feats, "normalisation": protocol["normalisation"],
                 "status": "research candidate, not deployed"}, RUN / "final_model.pkl")
    final = {"threshold": thr, "fit": fit_info}
    if PORTMAP.exists():
        Xp, yp, labp, pinfo = load_portmap(v4_cols)
        sp = model.predict_proba(day_normalise(Xp, feats))[:, 1]
        final["portmap"] = {"data": pinfo, "v5_candidate": metrics(yp, sp, thr)}
        if v4 is not None:
            s4 = v4.score(Xp)
            final["portmap"]["v4_same_rows"] = metrics(yp, s4, v4.thr)
    results["final_all_days"] = final
    results["complete"] = True
    results["finished_utc"] = datetime.now(timezone.utc).isoformat()
    dump(RUN / "results.json", results)
    write_report(results, protocol)
    log.info("Done. Report: %s", RUN / "REPORT.md")
    return 0


def _pct(v):
    return "n/a" if v is None else f"{100 * v:.2f}%"


def _f(v):
    return "n/a" if v is None else f"{v:.4f}"


def write_report(results, protocol):
    lines = ["# v5 candidate - leave-one-day-out study (research only)", "",
             f"Status: **{protocol['status']}**. Generated {results.get('finished_utc')}.", "",
             "v4 is scored read-only on the same rows with its frozen threshold. v4 was trained on the original CICIDS2017 "
             "extraction including these days, so its rows below measure extractor shift (corrected CICFlowMeter), "
             "not unseen-day generalisation. v4's documented figures (dev 99.26% / FPR 4.40%, Friday 0% / 2.14%, "
             "Portmap 0.0113%) are unchanged.", "",
             "| Held-out day | Attack rows | Unseen families | v5 recall | v5 FPR | v5 F1 | v5 PR-AUC | v4 recall | v4 FPR | v4 F1 | v4 PR-AUC |",
             "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for held, f in results["folds"].items():
        a, b = f["v5_candidate"], f.get("v4_same_rows", {})
        lines.append(f"| {held} ({f['date']}) | {a['attack_rows']:,} | {', '.join(f['attack_families_unseen_in_training']) or '-'} | "
                     f"{_pct(a['recall'])} | {_pct(a['fpr'])} | {_f(a['f1'])} | {_f(a['pr_auc'])} | "
                     f"{_pct(b.get('recall'))} | {_pct(b.get('fpr'))} | {_f(b.get('f1'))} | {_f(b.get('pr_auc'))} |")
    pm = results.get("final_all_days", {}).get("portmap")
    if pm:
        a, b = pm["v5_candidate"], pm.get("v4_same_rows", {})
        lines += ["", "## CICDDoS2019 Portmap (external; all-days candidate)", "",
                  f"Rows kept: {pm['data']['kept_rows']:,} (non-finite excluded: {pm['data']['nonfinite_excluded']:,}).", "",
                  "| Model | Recall | FPR | F1 | PR-AUC |", "|---|---:|---:|---:|---:|",
                  f"| v5 candidate | {_pct(a['recall'])} | {_pct(a['fpr'])} | {_f(a['f1'])} | {_f(a['pr_auc'])} |",
                  f"| v4 (same rows) | {_pct(b.get('recall'))} | {_pct(b.get('fpr'))} | {_f(b.get('f1'))} | {_f(b.get('pr_auc'))} |"]
    lines += ["", "## Design", ""] + [f"- **{k}:** {v}" for k, v in protocol.items()
                                     if k in ("normalisation", "exclusions", "model", "training_sample", "threshold_rule", "dropped_capture_specific")]
    (RUN / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
