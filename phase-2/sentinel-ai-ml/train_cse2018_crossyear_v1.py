"""Sentinel-AI Phase 2 - CICIDS2017 <-> CSE-CIC-IDS2018 cross-year study (subset).  RESEARCH ONLY.

Question
  Does a detector trained on CICIDS2017 transfer to CSE-CIC-IDS2018 (same lab family of datasets, a different
  network, a year later), and does adding a small 2018 subset to training help the unseen-day / unseen-dataset
  problem measured by the v5 LODO study and the anomaly/open-set study?

Data (official 'Processed Traffic Data for ML Algorithms' CSVs, s3://cse-cic-ids2018; gitignored under data/)
  2018 subset days (6 of 10; Thuesday-20-02 (3.9 GB) and the two Infiltration days are deliberately left out):
    14-02 FTP-BruteForce, SSH-Bruteforce        15-02 DoS GoldenEye, Slowloris
    16-02 DoS Hulk, SlowHTTPTest                21-02 DDoS LOIC-UDP, HOIC
    23-02 Web Brute Force, XSS, SQL Injection    02-03 Bot
  2017: the corrected CICIDS2017 extraction used by v5 (all five days); CICDDoS2019 Portmap as external test.

Schema alignment
  The 2018 headers are the abbreviated CICFlowMeter-V3 names; they are mapped one-to-one onto the CICIDS2017 names
  (mapping table MAP_2018 below, same as runs/cicids_to_cse_cic2018_v3/reports/feature_mapping_audit.json).
  The study uses v5's 72 features (v4's 79 minus capture-specific ones). 2018 has no 'Source Port' (dropped anyway as
  capture-specific), no Flow ID / IPs. All 72 features map; no feature is imputed.
  IMPORTANT caveat: 2017 rows come from the CORRECTED CICFlowMeter (Engelen et al.), the 2018 CSVs from the ORIGINAL
  CICFlowMeter-V3. Cross-year results therefore mix network shift and extractor shift; per-day normalisation only
  partly absorbs the latter.

Protocol (same rules as v5, fixed before results)
  * Per-day label-free normalisation (signed log1p, median/IQR of the day's own rows: for 2018 computed on ALL
    finite rows of the file before sampling). Rows with non-finite values are excluded; repeated header rows dropped.
  * 2018 rows are a stratified random sample per day (memory): up to 150,000 benign + up to 60,000 per attack label.
    Recall/FPR on a day are therefore estimates on that random sample (counts reported).
  * Validation split for thresholds: 20% grouped hash split (2017: Flow ID; 2018: Timestamp + Dst Port, as no Flow ID
    exists). Supervised threshold = highest recall with validation FPR <= 1%; HistGradientBoosting as v5; training
    sample 200k benign + 30k per attack label (as v5). Anomaly path = IsolationForest at 1% benign-validation FPR
    (the pre-registered primary of anomaly_openset_v1), fused by OR.
  Experiments
    A   2017 -> 2018: stored v5 all-days model (read-only) + IsolationForest on 2017 benign; test each 2018 day.
    B1  LODO on 2017 with 2018 added to training: held-out 2017 day; compare with v5 (same rows, 2017-only training).
    B2  Leave-one-2018-day-out: train all 2017 + other 2018 days; compare with A on the same day.
    B3  All 2017 + 2018 subset -> CICDDoS2019 Portmap; compare with v5 all-days.
  v4 is not scored here: it needs 'Source Port', which the 2018 CSVs lack (v4 vs 2018 is covered by the earlier
  runs/cicids_to_cse_cic2018_v3 study). v4, v5 and Phase 4 artefacts are only read, never written.

Usage: .venv-team\\Scripts\\python.exe train_cse2018_crossyear_v1.py
Outputs: runs/cse2018_crossyear_v1/{protocol.json, results.json, REPORT.md, run.log}
"""
from __future__ import annotations

import gc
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
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

import openset_fusion as F
import train_anomaly_openset_v1 as A
import train_cicids_lodo_v5_candidate as V5

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "cse2018_crossyear_v1"
SEED = V5.SEED
D18 = ROOT / "data"
DAYS_2018 = [
    ("cse_14-02", D18 / "cse_cic_2018_subset_v1" / "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv"),
    ("cse_15-02", D18 / "cse_cic_2018_domain_v1" / "validation" / "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv"),
    ("cse_16-02", D18 / "cse_cic_2018_subset_v1" / "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv"),
    ("cse_21-02", D18 / "cse_cic_2018_subset_v1" / "Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv"),
    ("cse_23-02", D18 / "external_cse_cic_ids2018" / "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv"),
    ("cse_02-03", D18 / "cse_cic_2018_subset_v1" / "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv"),
]
MAX_BENIGN_2018 = 150_000
MAX_ATTACK_2018 = 60_000
MAP_2018 = {  # CICIDS2017 (v4) name -> CSE-CIC-IDS2018 processed-CSV name
    "Destination Port": "Dst Port", "Protocol": "Protocol", "Flow Duration": "Flow Duration",
    "Total Fwd Packets": "Tot Fwd Pkts", "Total Backward Packets": "Tot Bwd Pkts",
    "Total Length of Fwd Packets": "TotLen Fwd Pkts", "Total Length of Bwd Packets": "TotLen Bwd Pkts",
    "Fwd Packet Length Max": "Fwd Pkt Len Max", "Fwd Packet Length Min": "Fwd Pkt Len Min",
    "Fwd Packet Length Mean": "Fwd Pkt Len Mean", "Fwd Packet Length Std": "Fwd Pkt Len Std",
    "Bwd Packet Length Max": "Bwd Pkt Len Max", "Bwd Packet Length Min": "Bwd Pkt Len Min",
    "Bwd Packet Length Mean": "Bwd Pkt Len Mean", "Bwd Packet Length Std": "Bwd Pkt Len Std",
    "Flow Bytes/s": "Flow Byts/s", "Flow Packets/s": "Flow Pkts/s", "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Std": "Flow IAT Std", "Flow IAT Max": "Flow IAT Max", "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Total": "Fwd IAT Tot", "Fwd IAT Mean": "Fwd IAT Mean", "Fwd IAT Std": "Fwd IAT Std",
    "Fwd IAT Max": "Fwd IAT Max", "Fwd IAT Min": "Fwd IAT Min", "Bwd IAT Total": "Bwd IAT Tot",
    "Bwd IAT Mean": "Bwd IAT Mean", "Bwd IAT Std": "Bwd IAT Std", "Bwd IAT Max": "Bwd IAT Max",
    "Bwd IAT Min": "Bwd IAT Min", "Fwd PSH Flags": "Fwd PSH Flags", "Bwd PSH Flags": "Bwd PSH Flags",
    "Fwd URG Flags": "Fwd URG Flags", "Bwd URG Flags": "Bwd URG Flags", "Fwd Header Length": "Fwd Header Len",
    "Bwd Header Length": "Bwd Header Len", "Fwd Packets/s": "Fwd Pkts/s", "Bwd Packets/s": "Bwd Pkts/s",
    "Min Packet Length": "Pkt Len Min", "Max Packet Length": "Pkt Len Max", "Packet Length Mean": "Pkt Len Mean",
    "Packet Length Std": "Pkt Len Std", "Packet Length Variance": "Pkt Len Var", "FIN Flag Count": "FIN Flag Cnt",
    "SYN Flag Count": "SYN Flag Cnt", "RST Flag Count": "RST Flag Cnt", "PSH Flag Count": "PSH Flag Cnt",
    "ACK Flag Count": "ACK Flag Cnt", "URG Flag Count": "URG Flag Cnt", "CWE Flag Count": "CWE Flag Count",
    "ECE Flag Count": "ECE Flag Cnt", "Down/Up Ratio": "Down/Up Ratio", "Average Packet Size": "Pkt Size Avg",
    "Avg Fwd Segment Size": "Fwd Seg Size Avg", "Avg Bwd Segment Size": "Bwd Seg Size Avg",
    "Fwd Avg Bytes/Bulk": "Fwd Byts/b Avg", "Fwd Avg Packets/Bulk": "Fwd Pkts/b Avg",
    "Fwd Avg Bulk Rate": "Fwd Blk Rate Avg", "Bwd Avg Bytes/Bulk": "Bwd Byts/b Avg",
    "Bwd Avg Packets/Bulk": "Bwd Pkts/b Avg", "Bwd Avg Bulk Rate": "Bwd Blk Rate Avg",
    "Subflow Fwd Packets": "Subflow Fwd Pkts", "Subflow Fwd Bytes": "Subflow Fwd Byts",
    "Subflow Bwd Packets": "Subflow Bwd Pkts", "Subflow Bwd Bytes": "Subflow Bwd Byts",
    "Init_Win_bytes_forward": "Init Fwd Win Byts", "Init_Win_bytes_backward": "Init Bwd Win Byts",
    "act_data_pkt_fwd": "Fwd Act Data Pkts", "min_seg_size_forward": "Fwd Seg Size Min",
    "Active Mean": "Active Mean", "Active Std": "Active Std", "Active Max": "Active Max", "Active Min": "Active Min",
    "Idle Mean": "Idle Mean", "Idle Std": "Idle Std", "Idle Max": "Idle Max", "Idle Min": "Idle Min",
}

log = logging.getLogger("cse2018_crossyear_v1")


# ----------------------------------------------------------------------------------------------- loading
def load_2018_day(path: Path, feats, rng):
    cols = [MAP_2018[f] for f in feats]
    usecols = cols + ["Dst Port", "Timestamp", "Label"]
    usecols = list(dict.fromkeys(usecols))
    parts, labs, grp = [], [], []
    header_rows = 0
    for ch in pd.read_csv(path, usecols=usecols, chunksize=200_000, low_memory=False):
        ch.columns = ch.columns.str.strip()
        lab = ch["Label"].astype(str).str.strip()
        hdr = lab.eq("Label").to_numpy()
        header_rows += int(hdr.sum())
        ch = ch.loc[~hdr]
        lab = lab[~hdr]
        X = ch[cols].apply(pd.to_numeric, errors="coerce").to_numpy(dtype="float64")
        fin = np.isfinite(X).all(axis=1)
        parts.append(X[fin].astype("float32"))
        labs.append(lab.to_numpy()[fin])
        grp.append((ch["Timestamp"].astype(str) + "|" + ch["Dst Port"].astype(str)).to_numpy()[fin])
        del ch, X
    raw_rows_with_finite = sum(len(p) for p in parts)
    X = np.concatenate(parts); del parts
    lab = np.concatenate(labs); grp = np.concatenate(grp)
    lab = np.where(np.char.upper(lab.astype(str)) == "BENIGN", "BENIGN", lab).astype(object)
    # per-day stats on ALL finite rows (label-free), then stratified sample
    Lg = np.sign(X) * np.log1p(np.abs(X))
    med = np.median(Lg, axis=0)
    q75, q25 = np.percentile(Lg, [75, 25], axis=0)
    iqr = q75 - q25
    iqr[iqr <= 1e-9] = 1.0
    full_counts = {k: int(v) for k, v in pd.Series(lab).value_counts().items()}
    idx = []
    for k in sorted(full_counts):
        m = np.flatnonzero(lab == k)
        cap = MAX_BENIGN_2018 if k == "BENIGN" else MAX_ATTACK_2018
        idx.append(rng.choice(m, size=min(cap, len(m)), replace=False))
    idx = np.sort(np.concatenate(idx))
    Xn = ((Lg[idx] - med) / iqr).astype("float32")
    del Lg, X
    gc.collect()
    lab = A.shared_labels(lab[idx])
    y = (lab != "BENIGN").astype(np.int8)
    val = V5.grouped_split(grp[idx], SEED)
    info = {"file": path.name, "finite_rows": raw_rows_with_finite, "repeated_header_rows_dropped": header_rows,
            "full_label_counts": full_counts, "sampled_rows": int(len(idx)),
            "sampled_label_counts": {k: int(v) for k, v in pd.Series(lab).value_counts().items()}}
    return {"Xn": Xn, "y": y, "lab": lab, "val": val, "info": info, "med": med.astype("float32"), "iqr": iqr.astype("float32")}


def load_2017(v4_cols, feats):
    data = {}
    for name, date in V5.DAYS:
        X, y, lab, flow, info = V5.load_day(name, v4_cols)
        data[name] = {"Xn": V5.day_normalise(X, feats), "y": y, "lab": A.shared_labels(lab), "val": V5.grouped_split(flow, SEED),
                      "info": info, "date": date}
        data[name]["med"], data[name]["iqr"] = A.day_stats(X, feats)
        del X, flow
        gc.collect()
        log.info("Loaded 2017 %s (%d rows)", name, len(y))
    return data


# ----------------------------------------------------------------------------------------------- fitting on blocks
def fit_blocks(blocks, with_iforest=True):
    """v5's training rule over several day-blocks without concatenating the full feature matrices."""
    y = np.concatenate([b["y"] for b in blocks])
    lab = np.concatenate([b["lab"] for b in blocks])
    val = np.concatenate([b["val"] for b in blocks])
    offs = np.cumsum([0] + [len(b["y"]) for b in blocks])

    gather, gather_l = make_gathers(blocks)

    rng = np.random.default_rng(SEED)
    tr = np.flatnonzero(~val)
    tr = tr[V5.sample_training(y[tr], lab[tr], rng, 200_000, 30_000)]
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63, l2_regularization=1.0,
                                           class_weight="balanced", early_stopping=False, random_state=SEED)
    t0 = time.time()
    model.fit(gather(tr), y[tr])
    vs = np.concatenate([model.predict_proba(b["Xn"][b["val"]])[:, 1] for b in blocks])
    vy = np.concatenate([b["y"][b["val"]] for b in blocks])
    thr = V5.pick_threshold(vy, vs)
    out = {"model": model, "threshold": thr, "fit": {"train_rows_sampled": int(len(tr)), "fit_seconds": round(time.time() - t0, 1),
                                                     "validation_rows": int(len(vy)),
                                                     "validation_at_threshold": V5.metrics(vy, vs, thr)},
           "train_label_groups": sorted({F.family_group(l) for l in set(lab[y == 1])}),
           "train_labels": sorted(set(lab[y == 1]))}
    if with_iforest:
        out.update(fit_iforest(y, val, gather, gather_l))
    return out


def make_gathers(blocks):
    offs = np.cumsum([0] + [len(b["y"]) for b in blocks])

    def parts(gidx):
        return [(b, gidx[(gidx >= offs[k]) & (gidx < offs[k + 1])] - offs[k]) for k, b in enumerate(blocks)]

    def gather(gidx):
        return np.concatenate([b["Xn"][i] for b, i in parts(gidx)])

    def gather_l(gidx):  # signed-log1p values reconstructed from the per-day normalised rows
        return np.concatenate([A.log1p_rows(b["Xn"][i], b["med"], b["iqr"]) for b, i in parts(gidx)])
    return gather, gather_l


def fit_iforest(y, val, gather, gather_l):
    """Primary (pre-written): IF on per-day-normalised rows. Secondary (added after the anomaly_openset_v1 finding that
    per-day scaling inverts anomaly scores on attack-heavy days): IF on reference-normalised rows (benign training stats)."""
    rng = np.random.default_rng(SEED + 1)
    tr_b, va_b = A.benign_samples(y, val, rng)
    det = A.IForestDet().fit(gather(tr_b))
    sv = det.score(gather(va_b))
    thr = F.threshold_at_fpr(sv, 0.01)
    ltr = gather_l(tr_b)
    ref = A.Reference(ltr)
    det_ref = A.IForestDet().fit(ref(ltr))
    del ltr
    svr = det_ref.score(ref(gather_l(va_b)))
    thr_ref = F.threshold_at_fpr(svr, 0.01)
    return {"iforest": det, "iforest_threshold": thr, "iforest_validation_fpr": float((sv >= thr).mean()),
            "iforest_ref": det_ref, "reference": ref, "iforest_ref_threshold": thr_ref,
            "iforest_ref_validation_fpr": float((svr >= thr_ref).mean())}


def evaluate(fitted, sup_thr, d, sup_model=None, det=None, det_thr=None):
    sup_model = fitted["model"] if sup_model is None else sup_model
    s = sup_model.predict_proba(d["Xn"])[:, 1]
    y, lab = d["y"], d["lab"]
    train_labels = fitted.get("train_labels", [])
    train_groups = fitted.get("train_label_groups", [])
    test_labels = sorted(set(lab[y == 1]))
    unseen_labels = [l for l in test_labels if l not in train_labels]
    unseen_group_labels = [l for l in test_labels if F.family_group(l) not in train_groups]
    out = {"unseen_labels": unseen_labels, "unseen_family_group_labels": unseen_group_labels}
    sup = V5.metrics(y, s, sup_thr)
    fm = F.fused_metrics(y, F.route(s, sup_thr, None, 0.0), lab, unseen_group_labels)
    sup.update({k: fm[k] for k in fm if k.startswith("precision_at") or k.startswith("unseen")})
    sup["family_recall"] = F.per_label_recall(lab, y, s >= sup_thr)
    out["supervised"] = sup
    det = det or fitted.get("iforest")
    det_thr = det_thr if det_thr is not None else fitted.get("iforest_threshold")
    if det is not None:
        a = det.score(d["Xn"])
        r = F.route(s, sup_thr, a, det_thr)
        out["iforest_alone"] = F.fused_metrics(y, F.route(None, 0.0, a, det_thr), lab, unseen_group_labels)
        out["iforest_auroc"] = A.safe_auc(y, a)
        out["fusion_iforest_1pct"] = F.fused_metrics(y, r, lab, unseen_group_labels)
        out["fusion_family_recall"] = F.per_label_recall(lab, y, r != F.ROUTE_NONE)
        out["iforest_alone_family_recall"] = F.per_label_recall(lab, y, a >= det_thr)
    if fitted.get("iforest_ref") is not None:
        a = fitted["iforest_ref"].score(fitted["reference"](A.log1p_rows(d["Xn"], d["med"], d["iqr"])))
        t = fitted["iforest_ref_threshold"]
        r = F.route(s, sup_thr, a, t)
        out["iforest_ref_alone"] = F.fused_metrics(y, F.route(None, 0.0, a, t), lab, unseen_group_labels)
        out["iforest_ref_auroc"] = A.safe_auc(y, a)
        out["fusion_iforest_ref_1pct"] = F.fused_metrics(y, r, lab, unseen_group_labels)
        out["fusion_ref_family_recall"] = F.per_label_recall(lab, y, r != F.ROUTE_NONE)
    return out


# ----------------------------------------------------------------------------------------------- main
def main() -> int:
    RUN.mkdir(parents=True, exist_ok=True)
    if (RUN / "results.json").exists() and json.loads((RUN / "results.json").read_text(encoding="utf-8")).get("complete"):
        print(f"Refusing to overwrite completed run {RUN}", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[logging.FileHandler(RUN / "run.log", encoding="utf-8"), logging.StreamHandler()])
    missing = [str(p) for _, p in DAYS_2018 if not p.exists()]
    if missing:
        raise SystemExit(f"missing 2018 files: {missing}")
    v4_cols = V5.v4_features()
    feats = [c for c in v4_cols if c not in V5.CAPTURE_SPECIFIC]
    v5_results = json.loads((ROOT / "runs" / "cicids_lodo_v5_candidate" / "results.json").read_text(encoding="utf-8"))
    protocol = {
        "module": "phase2-cse2018-crossyear-v1", "status": "RESEARCH ONLY - not deployed; v4, v5 and Phase 4 untouched",
        "created_utc": datetime.now(timezone.utc).isoformat(), "seed": SEED,
        "source": "https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/",
        "files_2018": {k: {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": V5.sha256(p)} for k, p in DAYS_2018},
        "features": feats, "feature_count": len(feats), "feature_mapping_2017_to_2018": {f: MAP_2018[f] for f in feats},
        "dropped_capture_specific": V5.CAPTURE_SPECIFIC,
        "not_in_2018_csv": ["Source Port", "Flow ID", "Source IP", "Destination IP"],
        "extractor_caveat": "2017 = corrected CICFlowMeter (Engelen et al.); 2018 = original CICFlowMeter-V3 processed CSVs",
        "normalisation": "per-day signed log1p + median/IQR of that day's own finite rows (2018: before sampling)",
        "sampling_2018": f"stratified random per day: <= {MAX_BENIGN_2018} benign, <= {MAX_ATTACK_2018} per attack label",
        "validation_grouping": {"2017": "Flow ID hash", "2018": "Timestamp|Dst Port hash"},
        "supervised": "HistGradientBoosting as v5; 200k benign + 30k per label sample; threshold FPR<=1% on 20% grouped validation",
        "anomaly": "IsolationForest(200, max_samples=512) on benign training rows; threshold 1% FPR on benign validation; fused by OR",
        "anomaly_secondary": "same IsolationForest on reference-normalised rows (median/IQR of benign training rows) - ADDED after anomaly_openset_v1 showed per-day scaling inverts anomaly scores on attack-heavy days; secondary",
        "experiments": {"A": "v5 all-days model (read-only) + iforest(2017 benign) -> each 2018 day",
                        "B1": "LODO-2017 with all 2018 subset days added to training",
                        "B2": "leave-one-2018-day-out with all 2017 days in training",
                        "B3": "all 2017 + 2018 subset -> CICDDoS2019 Portmap"},
        "unseen_definition": "attack labels whose coarse family group (openset_fusion.FAMILY_GROUPS) is absent from training",
    }
    V5.dump(RUN / "protocol.json", protocol)

    d17 = load_2017(v4_cols, feats)
    d18 = {}
    for i, (name, path) in enumerate(DAYS_2018):
        t0 = time.time()
        d18[name] = load_2018_day(path, feats, np.random.default_rng(SEED + 100 + i))
        log.info("Loaded %s: %s (%.0fs)", name, {k: v for k, v in d18[name]["info"].items() if k != "full_label_counts"},
                 time.time() - t0)
    results = {"complete": False, "data_2018": {k: v["info"] for k, v in d18.items()}, "A": {}, "B1": {}, "B2": {}}

    # ---- A: 2017-only (v5 all-days, read-only) -> 2018 days
    final = joblib.load(ROOT / "runs" / "cicids_lodo_v5_candidate" / "final_model.pkl")
    blocks17 = list(d17.values())
    y = np.concatenate([b["y"] for b in blocks17]); val = np.concatenate([b["val"] for b in blocks17])
    lab = np.concatenate([b["lab"] for b in blocks17])
    gather, gather_l = make_gathers(blocks17)
    fitA = {"train_labels": sorted(set(lab[y == 1])), "train_label_groups": sorted({F.family_group(l) for l in set(lab[y == 1])})}
    fitA.update(fit_iforest(y, val, gather, gather_l))
    for name in d18:
        results["A"][name] = evaluate(fitA, final["threshold"], d18[name], sup_model=final["model"])
        _log_eval("A", name, results["A"][name])
    V5.dump(RUN / "results.json", results)

    # ---- B1: LODO-2017 + all 2018 days
    for held, date in V5.DAYS:
        blocks = [d17[n] for n, _ in V5.DAYS if n != held] + list(d18.values())
        fit = fit_blocks(blocks)
        ev = evaluate(fit, fit["threshold"], d17[held])
        ev["threshold"] = fit["threshold"]; ev["fit"] = fit["fit"]
        v5f = v5_results["folds"][held]
        ev["v5_same_day_2017_only"] = {k: v5f["v5_candidate"][k] for k in ("recall", "fpr", "f1", "precision")}
        results["B1"][held] = ev
        _log_eval("B1", held, ev)
        del fit
        gc.collect()
        V5.dump(RUN / "results.json", results)

    # ---- B2: leave-one-2018-day-out
    for held in d18:
        blocks = list(d17.values()) + [d18[n] for n in d18 if n != held]
        fit = fit_blocks(blocks)
        ev = evaluate(fit, fit["threshold"], d18[held])
        ev["threshold"] = fit["threshold"]; ev["fit"] = fit["fit"]
        results["B2"][held] = ev
        _log_eval("B2", held, ev)
        del fit
        gc.collect()
        V5.dump(RUN / "results.json", results)

    # ---- B3: all 2017 + 2018 -> Portmap
    fit = fit_blocks(list(d17.values()) + list(d18.values()))
    Xp, yp, labp, pinfo = V5.load_portmap(v4_cols)
    pm = {"Xn": V5.day_normalise(Xp, feats), "y": yp, "lab": A.shared_labels(labp)}
    pm["med"], pm["iqr"] = A.day_stats(Xp, feats)
    del Xp
    ev = evaluate(fit, fit["threshold"], pm)
    ev["threshold"] = fit["threshold"]; ev["fit"] = fit["fit"]; ev["data"] = pinfo
    ev["v5_all_days_2017_only"] = {k: v5_results["final_all_days"]["portmap"]["v5_candidate"][k] for k in ("recall", "fpr", "f1")}
    results["B3_portmap"] = ev
    _log_eval("B3", "portmap", ev)

    results["complete"] = True
    results["finished_utc"] = datetime.now(timezone.utc).isoformat()
    V5.dump(RUN / "results.json", results)
    write_report(results, protocol)
    log.info("Done. Report: %s", RUN / "REPORT.md")
    return 0


def _log_eval(exp, name, ev):
    s, f = ev["supervised"], ev.get("fusion_iforest_1pct", {})
    log.info("%s %s: sup rec=%s fpr=%s | +iforest rec=%s fpr=%s anomaly-only TP=%s | unseen=%s", exp, name, A._p(s["recall"]),
             A._p(s["fpr"]), A._p(f.get("recall")), A._p(f.get("fpr")), f.get("tp_anomaly_only"), ev["unseen_family_group_labels"])


def write_report(results, protocol):
    p, fl = A._p, A._f
    PAT = "precision_at_0.01_prevalence"
    L = ["# CICIDS2017 <-> CSE-CIC-IDS2018 cross-year study v1 (research only)", "",
         f"Status: **{protocol['status']}**. Generated {results.get('finished_utc')}.", "",
         f"Caveat: {protocol['extractor_caveat']} - cross-year numbers mix network and extractor shift. "
         f"2018 rows are a stratified sample ({protocol['sampling_2018']}). 'Unseen' = family group absent from training. "
         "P@1% = precision if attacks were 1% of traffic. Fusion = supervised OR IsolationForest@1% benign-validation FPR.", "",
         "## 2018 subset", "", "| Day | File | Finite rows | Sampled rows | Attack labels (full-file counts) |", "|---|---|---:|---:|---|"]
    for k, v in results["data_2018"].items():
        atk = ", ".join(f"{a} {n:,}" for a, n in v["full_label_counts"].items() if a != "BENIGN")
        L.append(f"| {k} | {v['file']} | {v['finite_rows']:,} | {v['sampled_rows']:,} | {atk} |")

    def row(name, ev, extra=""):
        s, f = ev["supervised"], ev.get("fusion_iforest_1pct", {})
        g = ev.get("fusion_iforest_ref_1pct", {})
        return (f"| {name} | {', '.join(ev['unseen_family_group_labels']) or '-'} | {p(s['recall'])} | {p(s['fpr'])} | {fl(s['f1'])} | "
                f"{p(s.get(PAT))} | {p(f.get('recall'))} | {p(f.get('fpr'))} | {fl(f.get('f1'))} | {p(f.get(PAT))} | "
                f"{f.get('tp_anomaly_only', 'n/a')} | {p(g.get('recall'))} | {p(g.get('fpr'))} | {p(g.get(PAT))} | "
                f"{g.get('tp_anomaly_only', 'n/a')} |{extra}")

    hdr = ("| Test set | Unseen family labels | Sup. recall | Sup. FPR | Sup. F1 | Sup. P@1% | +IF recall | +IF FPR | +IF F1 | +IF P@1% | "
           "Anomaly-only TP | +IF-ref recall | +IF-ref FPR | +IF-ref P@1% | IF-ref anomaly-only TP |")
    sep = "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    L += ["", "## A - train 2017 only (v5 all-days model) -> 2018 days", "", hdr, sep]
    L += [row(k, ev) for k, ev in results["A"].items()]
    L += ["", "## B2 - leave-one-2018-day-out (train: all 2017 + other 2018 days)", "", hdr + " A recall (2017-only) | A FPR |",
          sep + "---:|---:|"]
    for k, ev in results["B2"].items():
        a = results["A"][k]["supervised"]
        L.append(row(k, ev, f" {p(a['recall'])} | {p(a['fpr'])} |"))
    L += ["", "## B1 - LODO on 2017 with the 2018 subset added to training", "", hdr + " v5 recall (2017-only) | v5 FPR |",
          sep + "---:|---:|"]
    for k, ev in results["B1"].items():
        v = ev["v5_same_day_2017_only"]
        L.append(row(k, ev, f" {p(v['recall'])} | {p(v['fpr'])} |"))
    if "B3_portmap" in results:
        ev = results["B3_portmap"]; v = ev["v5_all_days_2017_only"]
        L += ["", "## B3 - all 2017 + 2018 subset -> CICDDoS2019 Portmap", "", hdr + " v5 recall | v5 FPR |", sep + "---:|---:|",
              row("Portmap", ev, f" {p(v['recall'])} | {p(v['fpr'])} |")]
    L += ["", "## Per-label recall", "", "| Experiment | Test set | Label | Rows | Supervised | + IF (per-day) | + IF (reference) |", "|---|---|---|---:|---:|---:|---:|"]
    for exp in ("A", "B2", "B1"):
        for k, ev in results[exp].items():
            for lab, r in ev["supervised"]["family_recall"].items():
                fr = ev.get("fusion_family_recall", {}).get(lab, {}).get("recall")
                fr2 = ev.get("fusion_ref_family_recall", {}).get(lab, {}).get("recall")
                L.append(f"| {exp} | {k} | {lab} | {r['rows']:,} | {p(r['recall'])} | {p(fr)} | {p(fr2)} |")
    L += ["", "## Design", ""] + [f"- **{k}:** {v}" for k, v in protocol.items() if k in (
        "normalisation", "sampling_2018", "validation_grouping", "supervised", "anomaly", "anomaly_secondary", "experiments", "not_in_2018_csv",
        "unseen_definition")]
    (RUN / "REPORT.md").write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
