"""Phase 2 generalisation study v6 (RESEARCH ONLY - nothing here is deployed).

Question: how well does the Sentinel-AI Hybrid (RF + XGB + DNN, fixed weights) plus a benign-only anomaly layer detect
attack FAMILIES IT NEVER SAW IN TRAINING, on the two scoped datasets (CICIDS2017, UNSW-NB15), and does anything
transfer between the two datasets?

Sub-commands (run in this order; `protocol` must run before any model is trained):
    protocol   freeze the design to runs/generalisation_v6/protocol.json and hash the frozen production models
    unsw       leave-one-attack-family-out (LOFO) on UNSW-NB15 part 4 (+ a no-TTL feature ablation)
    cicids     LOFO on CICIDS2017 (corrected CICFlowMeter release, all five days)
    cross      CICIDS2017 <-> UNSW-NB15 on a small common flow-feature set
    report     write runs/generalisation_v6/REPORT.md from the result JSONs (numbers are copied, never typed)

Frozen production artefacts (runs/cicids_hybrid_v4, models/, runs/unsw_hybrid_v3, phase-4 models) are only hashed,
never opened for writing. Every sub-command re-hashes them at the end and aborts if anything changed.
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

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
RUN = Path(os.environ.get("GEN_V6_RUN", ROOT / "runs" / "generalisation_v6"))
SMOKE = float(os.environ.get("GEN_V6_SMOKE", "0"))  # >0: keep this fraction of rows (code test only)
SEED = 20261207

FROZEN_DIRS = [ROOT / "runs" / "cicids_hybrid_v4", ROOT / "models", ROOT / "runs" / "unsw_hybrid_v3",
               ROOT.parent.parent / "phase-4" / "models"]

# ---------------------------------------------------------------------------------------------- design (frozen)
WEIGHTS = {"cicids": {"random_forest": 0.5, "xgboost": 0.25, "dnn": 0.25},
           "unsw": {"random_forest": 0.4, "xgboost": 0.4, "dnn": 0.2}}
# operating points: total benign-VALIDATION FPR budget of the fused decision, and the share given to the anomaly path
OPERATING_POINTS = {"op1": {"total_fpr": 0.01, "anomaly_fpr": 0.005}, "op5": {"total_fpr": 0.05, "anomaly_fpr": 0.01}}
PRIMARY = "op1 fused (supervised OR anomaly), reference normalisation from benign TRAINING rows"
SPLIT = {"train_buckets": list(range(0, 6)), "val_buckets": [6, 7], "test_buckets": [8, 9]}  # hash % 10
CAPS = {"cicids": {"benign_train": 300_000, "attack_train_per_label": 40_000, "benign_val": 150_000,
                   "benign_test": 150_000, "attack_test_per_family": 60_000},
        "unsw": {"benign_train": 150_000, "attack_train_per_label": 40_000, "benign_val": 80_000,
                 "benign_test": 80_000, "attack_test_per_family": 60_000}}
ANOMALY = {"fit_rows": 100_000, "iforest_trees": 200, "knn_k": 5, "knn_reference_rows": 20_000,
           "combine": "max of the two detectors' benign-validation percentiles"}
MIN_FAMILY_ROWS_FOR_CLAIM = 100

CICIDS_DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]
CICIDS_FAMILY = {
    "FTP-Patator": "Patator", "SSH-Patator": "Patator",
    "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS Slowloris": "DoS", "DoS Slowhttptest": "DoS", "Heartbleed": "DoS",
    "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack", "Web Attack - SQL Injection": "WebAttack",
    "Infiltration": "Infiltration",
    # the Thursday "Infiltration - Portscan" flows are a port scan run from the infiltrated host: scanning behaviour,
    # so it is grouped with Friday's Portscan (otherwise "unseen PortScan" would still have 72k scan flows in training)
    "Infiltration - Portscan": "PortScan", "Portscan": "PortScan",
    "DDoS": "DDoS", "Botnet": "Botnet",
}
CICIDS_CAPTURE_SPECIFIC = ["Source Port", "Destination Port", "Fwd Header Length", "Bwd Header Length",
                           "Init_Win_bytes_forward", "Init_Win_bytes_backward", "min_seg_size_forward"]

UNSW_RAW_COLUMNS = ("srcip sport dstip dsport proto state dur sbytes dbytes sttl dttl sloss dloss service Sload Dload "
                    "Spkts Dpkts swin dwin stcpb dtcpb smeansz dmeansz trans_depth res_bdy_len Sjit Djit Stime Ltime "
                    "Sintpkt Dintpkt tcprtt synack ackdat is_sm_ips_ports ct_state_ttl ct_flw_http_mthd is_ftp_login "
                    "ct_ftp_cmd ct_srv_src ct_srv_dst ct_dst_ltm ct_src_ltm ct_src_dport_ltm ct_dst_sport_ltm "
                    "ct_dst_src_ltm attack_cat label").split()
UNSW_IDENTIFIERS = ["srcip", "sport", "dstip", "dsport", "Stime", "Ltime", "attack_cat", "label"]
UNSW_CATEGORICAL = ["proto", "state", "service"]
UNSW_TTL = ["sttl", "dttl", "ct_state_ttl"]  # known UNSW-NB15 labelling artefact; dropped in the ablation
UNSW_CATEGORY_TOP = 12

COMMON = ["log_duration_s", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "fwd_mean_size", "bwd_mean_size",
          "is_tcp", "is_udp", "pkt_share_fwd", "byte_share_fwd", "no_bwd_pkts"]

log = logging.getLogger("gen_v6")


# ---------------------------------------------------------------------------------------------- utilities
def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def frozen_hashes() -> dict:
    out = {}
    for d in FROZEN_DIRS:
        if not d.exists():
            continue
        for p in sorted(d.rglob("*")):
            if p.is_file():
                out[str(p.relative_to(ROOT.parent.parent)).replace("\\", "/")] = sha256(p)
    return out


def dump(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, default=float), encoding="utf-8")
    os.replace(tmp, path)


def check_frozen_unchanged():
    proto = json.loads((RUN / "protocol.json").read_text(encoding="utf-8"))
    now = frozen_hashes()
    if now != proto["frozen_model_sha256"]:
        diff = sorted(set(now.items()) ^ set(proto["frozen_model_sha256"].items()))
        raise SystemExit(f"FROZEN MODEL HASH CHANGED - aborting: {diff[:5]}")
    log.info("frozen production artefacts unchanged (%d files re-hashed)", len(now))


def bucket(keys: np.ndarray, salt: str) -> np.ndarray:
    return (pd.util.hash_array(np.asarray(keys, dtype=object), hash_key=salt.ljust(16, "0")[:16]) % 10).astype(int)


def signed_log1p(X):
    X = np.asarray(X, dtype="float64")
    return np.sign(X) * np.log1p(np.abs(X))


class RobustNorm:
    def fit(self, X):
        L = signed_log1p(X)
        self.med = np.median(L, axis=0)
        q75, q25 = np.percentile(L, [75, 25], axis=0)
        iqr = q75 - q25
        iqr[iqr <= 1e-9] = 1.0
        self.iqr = iqr
        return self

    def __call__(self, X):
        Z = (signed_log1p(X) - self.med) / self.iqr
        return np.clip(Z, -100, 100).astype("float32")


def threshold_at_fpr(benign_scores, max_fpr):
    """Smallest threshold t such that the fraction of benign scores >= t is at most max_fpr (alert = score >= t)."""
    s = np.sort(np.asarray(benign_scores, dtype="float64"))[::-1]
    k = int(np.floor(max_fpr * len(s)))
    if k >= len(s):
        return float(-np.inf)
    return float(np.nextafter(s[k], np.inf))


def fused_thresholds(sup_benign, anom_benign, total_fpr, anomaly_fpr):
    t_a = threshold_at_fpr(anom_benign, anomaly_fpr)
    rest = anom_benign < t_a
    used = 1.0 - rest.mean()
    rel = max(total_fpr - used, 0.0) / max(rest.mean(), 1e-12)
    t_s = threshold_at_fpr(sup_benign[rest], min(rel, 1 - 1e-12))
    return t_s, t_a


def wilson(k, n, z=1.96):
    if n <= 0:
        return [None, None]
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [float(max(0, c - h)), float(min(1, c + h))]


def auroc(pos, neg):
    from sklearn.metrics import roc_auc_score
    if len(pos) == 0 or len(neg) == 0:
        return None
    y = np.r_[np.ones(len(pos)), np.zeros(len(neg))]
    return float(roc_auc_score(y, np.r_[pos, neg]))


def p_at_prev(recall, fpr, prev=0.01):
    if recall is None or fpr is None:
        return None
    den = recall * prev + fpr * (1 - prev)
    return float(recall * prev / den) if den > 0 else None


def cap_idx(idx, n, rng):
    idx = np.asarray(idx)
    return np.sort(rng.choice(idx, size=n, replace=False)) if len(idx) > n else idx


# ---------------------------------------------------------------------------------------------- models
class Hybrid:
    def __init__(self, weights, seed):
        self.w, self.seed = weights, seed

    def fit(self, X, y):
        import tensorflow as tf
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.utils.class_weight import compute_class_weight
        from xgboost import XGBClassifier
        t0 = time.time()
        self.rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced",
                                         random_state=self.seed, n_jobs=-1).fit(X, y)
        spw = float((y == 0).sum()) / max(float((y == 1).sum()), 1.0)
        self.xgb = XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.08, subsample=0.9,
                                 colsample_bytree=0.9, objective="binary:logistic", eval_metric="logloss",
                                 tree_method="hist", n_jobs=-1, random_state=self.seed,
                                 scale_pos_weight=spw).fit(X, y)
        tf.keras.utils.set_random_seed(self.seed)
        cw = compute_class_weight("balanced", classes=np.array([0, 1]), y=y)
        self.dnn = tf.keras.Sequential([
            tf.keras.layers.Input(shape=(X.shape[1],)),
            tf.keras.layers.Dense(128, activation="relu"), tf.keras.layers.BatchNormalization(),
            tf.keras.layers.Dropout(0.30),
            tf.keras.layers.Dense(64, activation="relu"), tf.keras.layers.Dropout(0.20),
            tf.keras.layers.Dense(1, activation="sigmoid")])
        self.dnn.compile(optimizer=tf.keras.optimizers.Adam(1e-3), loss="binary_crossentropy")
        self.dnn.fit(X, y, validation_split=0.15, epochs=20, batch_size=1024,
                     class_weight={0: float(cw[0]), 1: float(cw[1])}, verbose=0,
                     callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=3,
                                                                 restore_best_weights=True)])
        self.fit_seconds = round(time.time() - t0, 1)
        return self

    def components(self, X):
        return {"random_forest": self.rf.predict_proba(X)[:, 1],
                "xgboost": self.xgb.predict_proba(X)[:, 1],
                "dnn": self.dnn.predict(X, batch_size=8192, verbose=0)[:, 0].astype("float64")}

    def score(self, X):
        c = self.components(X)
        return sum(self.w[k] * c[k] for k in self.w), c


class Anomaly:
    """Benign-only IsolationForest + kNN distance; each mapped to its benign-validation percentile, combined by max."""

    def __init__(self, seed):
        self.seed = seed

    def fit(self, Xb, Xb_val):
        from sklearn.ensemble import IsolationForest
        from sklearn.neighbors import NearestNeighbors
        rng = np.random.default_rng(self.seed)
        fit = Xb[cap_idx(np.arange(len(Xb)), ANOMALY["fit_rows"], rng)]
        self.iforest = IsolationForest(n_estimators=ANOMALY["iforest_trees"], random_state=self.seed,
                                       n_jobs=-1).fit(fit)
        ref = fit[cap_idx(np.arange(len(fit)), ANOMALY["knn_reference_rows"], rng)]
        self.knn = NearestNeighbors(n_neighbors=ANOMALY["knn_k"], algorithm="brute", n_jobs=-1).fit(ref)
        self.ref_iforest = np.sort(self._raw_if(Xb_val))
        self.ref_knn = np.sort(self._raw_knn(Xb_val))
        return self

    def _raw_if(self, X):
        return -self.iforest.score_samples(X)

    def _raw_knn(self, X, chunk=20_000):
        out = np.empty(len(X))
        for s in range(0, len(X), chunk):
            d, _ = self.knn.kneighbors(X[s:s + chunk])
            out[s:s + chunk] = d.mean(axis=1)
        return out

    def score(self, X):
        a = np.searchsorted(self.ref_iforest, self._raw_if(X), side="right") / len(self.ref_iforest)
        b = np.searchsorted(self.ref_knn, self._raw_knn(X), side="right") / len(self.ref_knn)
        return np.maximum(a, b), {"iforest": a, "knn": b}


# ---------------------------------------------------------------------------------------------- data
def load_unsw(drop_ttl: bool):
    raw = pd.read_csv(DATA / "raw_unsw_north" / "UNSW-NB15_4.csv", header=None, names=UNSW_RAW_COLUMNS,
                      low_memory=False)
    cat = raw["attack_cat"].fillna("Normal").astype(str).str.strip().replace({"": "Normal", "Backdoors": "Backdoor"})
    cat = np.where(raw["label"].astype(int).to_numpy() == 0, "Normal", cat)
    numeric = [c for c in UNSW_RAW_COLUMNS if c not in UNSW_IDENTIFIERS + UNSW_CATEGORICAL]
    if drop_ttl:
        numeric = [c for c in numeric if c not in UNSW_TTL]
    num = raw[numeric].apply(pd.to_numeric, errors="coerce").fillna(0.0).to_numpy(dtype="float64")
    cats = {c: raw[c].astype(str).str.strip().str.lower().to_numpy() for c in UNSW_CATEGORICAL}
    # group key for the split: exact duplicate model inputs share a key, so they never straddle train and test
    frame = pd.DataFrame(num)
    for c in UNSW_CATEGORICAL:
        frame[c] = cats[c]
    keys = pd.util.hash_pandas_object(frame, index=False).to_numpy()
    if SMOKE:
        keep = np.random.default_rng(0).random(len(keys)) < SMOKE
        num, keys, cat = num[keep], keys[keep], cat[keep]
        cats = {c: v[keep] for c, v in cats.items()}
    return num, numeric, cats, cat.astype(object), keys


def unsw_matrix(num, cats, train_idx, cols):
    """Numeric columns + one-hot of the top categories seen in the TRAINING rows (others -> '__other__')."""
    blocks, names = [num], list(cols)
    for c in UNSW_CATEGORICAL:
        top = pd.Series(cats[c][train_idx]).value_counts().index[:UNSW_CATEGORY_TOP].tolist()
        for v in top:
            blocks.append((cats[c] == v).astype("float64")[:, None])
            names.append(f"{c}={v}")
        blocks.append((~np.isin(cats[c], top)).astype("float64")[:, None])
        names.append(f"{c}=__other__")
    return np.hstack(blocks), names


def cicids_features():
    import joblib
    cols = list(joblib.load(ROOT / "runs" / "cicids_hybrid_v4" / "models" / "hybrid_config.pkl")["feature_columns"])
    return [c for c in cols if c not in CICIDS_CAPTURE_SPECIFIC]


def load_cicids(cols):
    import train_cicids_lodo_v5_candidate as V5
    Xs, labs, keys, days, info = [], [], [], [], {}
    for d in CICIDS_DAYS:
        X, y, lab, flow, inf = V5.load_day(d, cols)
        if SMOKE:
            keep = np.random.default_rng(1).random(len(lab)) < SMOKE
            X, lab, flow = X.loc[keep], lab[keep], flow[keep]
        Xs.append(X.to_numpy(dtype="float32"))
        labs.append(lab)
        keys.append(np.array([f"{d}|{f}" for f in flow], dtype=object))
        days.append(np.full(len(lab), d, dtype=object))
        info[d] = inf
        log.info("loaded %s: %d rows", d, len(lab))
    lab = np.concatenate(labs)
    fam = np.array(["Normal" if l == "BENIGN" else CICIDS_FAMILY.get(l, "UNMAPPED:" + l) for l in lab], dtype=object)
    if any(str(f).startswith("UNMAPPED") for f in set(fam)):
        raise SystemExit(f"unmapped CICIDS labels: {sorted(f for f in set(fam) if str(f).startswith('UNMAPPED'))}")
    return np.vstack(Xs), lab.astype(object), fam, np.concatenate(keys), np.concatenate(days), info


# ---------------------------------------------------------------------------------------------- one experiment
def evaluate(fold_name, X, fam, sublabel, buckets, held_out, weights, caps, seed, normalise=True, extra=None,
             alt_X=None):
    """Train on benign + every family except `held_out` (train buckets), thresholds on validation buckets, test on
    benign test buckets + every row of the held-out family + known-family test buckets."""
    rng = np.random.default_rng(seed)
    benign = fam == "Normal"
    is_held = np.zeros(len(fam), bool) if held_out is None else (fam == held_out)
    tr_b = np.isin(buckets, SPLIT["train_buckets"])
    va_b = np.isin(buckets, SPLIT["val_buckets"])
    te_b = np.isin(buckets, SPLIT["test_buckets"])

    tr = [cap_idx(np.flatnonzero(benign & tr_b), caps["benign_train"], rng)]
    for lab in sorted(set(sublabel[~benign & ~is_held & tr_b])):
        tr.append(cap_idx(np.flatnonzero((sublabel == lab) & ~is_held & tr_b), caps["attack_train_per_label"], rng))
    tr = np.sort(np.concatenate(tr))
    va_ben = cap_idx(np.flatnonzero(benign & va_b), caps["benign_val"], rng)
    va_att = cap_idx(np.flatnonzero(~benign & ~is_held & va_b), caps["benign_val"], rng)
    te_ben = cap_idx(np.flatnonzero(benign & te_b), caps["benign_test"], rng)
    te_fam = {}
    for f in sorted(set(fam[~benign])):
        m = (fam == f) if f == held_out else ((fam == f) & te_b)
        te_fam[f] = cap_idx(np.flatnonzero(m), caps["attack_test_per_family"], rng)

    if normalise:
        norm = RobustNorm().fit(X[tr][benign[tr]])
        Z = lambda idx: norm(X[idx])  # noqa: E731
    else:
        Z = lambda idx: X[idx].astype("float32")  # noqa: E731
    y_tr = (~benign[tr]).astype(int)
    log.info("[%s] training rows %d (attack %d), held out %s", fold_name, len(tr), y_tr.sum(), held_out)
    hyb = Hybrid(weights, seed).fit(Z(tr), y_tr)
    Ztr_b = Z(tr[benign[tr]])
    an = Anomaly(seed).fit(Ztr_b, Z(va_ben))

    s_vb, _ = hyb.score(Z(va_ben))
    a_vb, _ = an.score(Z(va_ben))
    s_va, _ = hyb.score(Z(va_att))
    ops = {}
    for op, cfg in OPERATING_POINTS.items():
        ts_only = threshold_at_fpr(s_vb, cfg["total_fpr"])
        ta_only = threshold_at_fpr(a_vb, cfg["total_fpr"])
        ts, ta = fused_thresholds(s_vb, a_vb, cfg["total_fpr"], cfg["anomaly_fpr"])
        ops[op] = {"supervised_only": {"t_s": ts_only}, "anomaly_only": {"t_a": ta_only},
                   "fused": {"t_s": ts, "t_a": ta},
                   "validation_known_attack_recall_supervised_only": float((s_va >= ts_only).mean())
                   if len(s_va) else None}

    def decide(s, a, op, path):
        t = ops[op][path]
        if path == "supervised_only":
            return s >= t["t_s"]
        if path == "anomaly_only":
            return a >= t["t_a"]
        return (s >= t["t_s"]) | (a >= t["t_a"])

    s_tb, comp_tb = hyb.score(Z(te_ben))
    a_tb, _ = an.score(Z(te_ben))
    out = {"held_out": held_out, "train_rows": int(len(tr)), "train_attack_rows": int(y_tr.sum()),
           "train_benign_rows": int((y_tr == 0).sum()), "val_benign_rows": int(len(va_ben)),
           "test_benign_rows": int(len(te_ben)), "fit_seconds": hyb.fit_seconds,
           "train_families": sorted(set(fam[tr][~benign[tr]])), "operating_points": {}, "families": {}}
    fam_scores = {}
    for f, idx in te_fam.items():
        s, comp = hyb.score(Z(idx)) if len(idx) else (np.array([]), {})
        a, acomp = an.score(Z(idx)) if len(idx) else (np.array([]), {})
        fam_scores[f] = (s, a, comp)
        out["families"][f] = {"rows": int(len(idx)), "seen_in_training": f != held_out,
                              "auroc_supervised_vs_benign": auroc(s, s_tb),
                              "auroc_anomaly_vs_benign": auroc(a, a_tb),
                              "auroc_component": {k: auroc(comp[k], comp_tb[k]) for k in comp} if len(idx) else {}}
    for op in OPERATING_POINTS:
        res = {}
        for path in ("supervised_only", "anomaly_only", "fused"):
            fp = int(decide(s_tb, a_tb, op, path).sum())
            fpr = fp / len(te_ben)
            fams = {}
            for f, (s, a, _) in fam_scores.items():
                if not len(s):
                    continue
                dec = decide(s, a, op, path)
                r = float(dec.mean())
                only_anom = int(((a >= ops[op]["fused"]["t_a"]) & ~(s >= ops[op]["fused"]["t_s"]) & dec).sum()) \
                    if path == "fused" else None
                fams[f] = {"recall": r, "tp": int(dec.sum()), "n": int(len(s)), "recall_ci95": wilson(int(dec.sum()), len(s)),
                           "p_at_1pct": p_at_prev(r, fpr), "anomaly_only_tp": only_anom}
            res[path] = {"fpr": fpr, "fp": fp, "fpr_ci95": wilson(fp, len(te_ben)), "families": fams}
        out["operating_points"][op] = {"thresholds": ops[op], **res}
    # optional: same trained models and thresholds, attack test rows re-featurised (e.g. spread over many sources).
    # thresholds stay those set on the original validation rows; benign test rows are re-scored on the variant too.
    if alt_X:
        out["alt"] = {}
        for variant, XA in alt_X.items():
            ZA = (lambda idx: norm(XA[idx])) if normalise else (lambda idx: XA[idx].astype("float32"))
            vres = {}
            alt_sc = {f: (hyb.score(ZA(idx))[0], an.score(ZA(idx))[0]) for f, idx in te_fam.items() if len(idx)}
            sb_alt, ab_alt = hyb.score(ZA(te_ben))[0], an.score(ZA(te_ben))[0]
            vres["benign_test_rows_changed"] = int((np.abs(XA[te_ben] - X[te_ben]) > 0).any(axis=1).sum())
            for op in OPERATING_POINTS:
                vres[op] = {}
                for path in ("supervised_only", "anomaly_only", "fused"):
                    vres[op][path] = {"fpr": float(decide(sb_alt, ab_alt, op, path).mean()),
                                      "families": {f: {"recall": float(decide(s, a, op, path).mean()), "n": int(len(s))}
                                                   for f, (s, a) in alt_sc.items()}}
            out["alt"][variant] = vres
    if extra:
        out.update(extra)
    return out


# ---------------------------------------------------------------------------------------------- sub-commands
def cmd_protocol(args):
    p = RUN / "protocol.json"
    if p.exists():
        raise SystemExit("protocol.json already frozen - refusing to overwrite (delete only by hand, never automatically)")
    proto = {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched",
        "question": "detection of attack families never seen in training (CICIDS2017, UNSW-NB15) and transfer between "
                    "the two datasets",
        "seed": SEED, "hybrid_weights": WEIGHTS, "operating_points": OPERATING_POINTS, "primary": PRIMARY,
        "split": {**SPLIT, "unit": "hash(group key) % 10; CICIDS key = day|Flow ID, UNSW key = exact model-input "
                  "vector (duplicates never straddle splits); ALL rows of the held-out family are test rows"},
        "caps": CAPS, "anomaly": ANOMALY, "min_family_rows_for_claim": MIN_FAMILY_ROWS_FOR_CLAIM,
        "cicids": {"source": "data/cicids2017_improved (corrected CICFlowMeter), 5 days", "family_map": CICIDS_FAMILY,
                   "features": "v4 feature list minus capture-specific ports/header/window fields (as v5)",
                   "excluded": "'Attempted' rows, non-finite rows"},
        "unsw": {"source": "data/raw_unsw_north/UNSW-NB15_4.csv (only UNSW file on disk; official train/test CSVs "
                           "are not on this machine)",
                 "features_primary": "all flow features except identifiers/time (v3-style)",
                 "ablation": "same minus sttl, dttl, ct_state_ttl (known TTL labelling artefact)",
                 "categorical": f"one-hot of top {UNSW_CATEGORY_TOP} training categories of proto/state/service"},
        "cross": {"features": COMMON, "directions": ["cicids->unsw", "unsw->cicids"],
                  "normalisation": {"unseen": "benign TRAINING rows of the source dataset",
                                    "adapted": "1% of the TARGET's benign rows (no attack labels), reported separately"}},
        "metrics": "per-family recall (Wilson 95% CI), benign test FPR (Wilson 95% CI), precision at 1% prevalence, "
                   "AUROC held-out family vs benign test",
        "frozen_model_sha256": frozen_hashes(),
    }
    dump(p, proto)
    log.info("protocol frozen: %d frozen-model files hashed", len(proto["frozen_model_sha256"]))


def cmd_unsw(args):
    results = {}
    for variant, drop in (("primary_all_features", False), ("ablation_no_ttl", True)):
        num, cols, cats, fam, keys = load_unsw(drop)
        buckets = bucket(keys, "unsw-v6")
        train_mask = np.isin(buckets, SPLIT["train_buckets"])
        X, names = unsw_matrix(num, cats, np.flatnonzero(train_mask), cols)
        counts = {k: int(v) for k, v in pd.Series(fam).value_counts().items()}
        log.info("UNSW %s: %d rows, %d features, families %s", variant, len(fam), X.shape[1], counts)
        folds = {}
        families = [f for f in counts if f != "Normal"]
        for held in [None] + families:
            name = "all_families_reference" if held is None else f"heldout_{held}"
            folds[name] = evaluate(name, X, fam, fam, buckets, held, WEIGHTS["unsw"], CAPS["unsw"], SEED)
            dump(RUN / f"unsw_{variant}.partial.json", folds)
        results[variant] = {"rows": int(len(fam)), "family_counts": counts, "features": names, "folds": folds}
        dump(RUN / "unsw_results.json", results)
    check_frozen_unchanged()


def cmd_cicids(args):
    cols = cicids_features()
    X, lab, fam, keys, days, info = load_cicids(cols)
    buckets = bucket(keys, "cicids-v6")
    counts = {k: int(v) for k, v in pd.Series(fam).value_counts().items()}
    log.info("CICIDS: %d rows, families %s", len(fam), counts)
    folds = {}
    for held in [None] + [f for f in counts if f != "Normal"]:
        name = "all_families_reference" if held is None else f"heldout_{held}"
        folds[name] = evaluate(name, X, fam, lab, buckets, held, WEIGHTS["cicids"], CAPS["cicids"], SEED)
        dump(RUN / "cicids_results.partial.json", folds)
    dump(RUN / "cicids_results.json", {"rows": int(len(fam)), "family_counts": counts, "load_info": info,
                                       "features": cols, "folds": folds})
    check_frozen_unchanged()


def common_from_cicids(X, cols):
    c = {n: X[:, cols.index(n)].astype("float64") for n in
         ["Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
          "Total Length of Bwd Packets", "Fwd Packet Length Mean", "Bwd Packet Length Mean", "Protocol"]}
    return _common(c["Flow Duration"] / 1e6, c["Total Fwd Packets"], c["Total Backward Packets"],
                   c["Total Length of Fwd Packets"], c["Total Length of Bwd Packets"], c["Fwd Packet Length Mean"],
                   c["Bwd Packet Length Mean"], c["Protocol"] == 6, c["Protocol"] == 17)


def common_from_unsw():
    raw = pd.read_csv(DATA / "raw_unsw_north" / "UNSW-NB15_4.csv", header=None, names=UNSW_RAW_COLUMNS,
                      low_memory=False)
    if SMOKE:
        raw = raw.loc[np.random.default_rng(0).random(len(raw)) < SMOKE].reset_index(drop=True)
    n = lambda c: pd.to_numeric(raw[c], errors="coerce").fillna(0).to_numpy(dtype="float64")  # noqa: E731
    proto = raw["proto"].astype(str).str.strip().str.lower().to_numpy()
    cat = raw["attack_cat"].fillna("Normal").astype(str).str.strip().replace({"": "Normal", "Backdoors": "Backdoor"})
    fam = np.where(raw["label"].astype(int).to_numpy() == 0, "Normal", cat).astype(object)
    Xc = _common(n("dur"), n("Spkts"), n("Dpkts"), n("sbytes"), n("dbytes"), n("smeansz"), n("dmeansz"),
                 proto == "tcp", proto == "udp")
    return Xc, fam


def _common(dur, fp, bp, fb, bb, fm, bm, tcp, udp):
    tot_p, tot_b = fp + bp, fb + bb
    with np.errstate(divide="ignore", invalid="ignore"):
        ps = np.where(tot_p > 0, fp / tot_p, 0.5)
        bs = np.where(tot_b > 0, fb / tot_b, 0.5)
    return np.column_stack([np.log1p(np.clip(dur, 0, None)), fp, bp, fb, bb, fm, bm, tcp.astype(float),
                            udp.astype(float), ps, bs, (bp == 0).astype(float)]).astype("float64")


def cmd_cross(args):
    from sklearn.metrics import roc_auc_score  # noqa: F401
    cols = cicids_features()
    Xc_raw, lab_c, fam_c, keys_c, _, _ = load_cicids(cols)
    Xc = common_from_cicids(Xc_raw, cols)
    del Xc_raw
    Xu, fam_u = common_from_unsw()
    rng = np.random.default_rng(SEED)
    data = {"cicids": (Xc, fam_c), "unsw": (Xu, fam_u)}
    results = {"features": COMMON, "note": "CICIDS packet lengths are payload bytes; UNSW sbytes/dbytes and "
               "smeansz/dmeansz include headers - a known definitional mismatch that no mapping can remove"}
    for src, dst in (("cicids", "unsw"), ("unsw", "cicids")):
        Xs, fs = data[src]
        Xt, ft = data[dst]
        caps = CAPS[src]
        ben_all = np.flatnonzero(fs == "Normal")
        is_val = rng.random(len(ben_all)) < 0.2  # source benign validation rows are never training rows
        ben_s = ben_all[~is_val]
        tr = [cap_idx(ben_s, caps["benign_train"], rng)]
        for f in sorted(set(fs[fs != "Normal"])):
            tr.append(cap_idx(np.flatnonzero(fs == f), caps["attack_train_per_label"], rng))
        tr = np.sort(np.concatenate(tr))
        val_ben = cap_idx(ben_all[is_val], caps["benign_val"], rng)
        norm = RobustNorm().fit(Xs[tr][fs[tr] == "Normal"])
        y = (fs[tr] != "Normal").astype(int)
        hyb = Hybrid(WEIGHTS[src], SEED).fit(norm(Xs[tr]), y)
        an = Anomaly(SEED).fit(norm(Xs[tr][y == 0]), norm(Xs[val_ben]))
        s_vb, _ = hyb.score(norm(Xs[val_ben]))
        a_vb, _ = an.score(norm(Xs[val_ben]))
        ben_t = np.flatnonzero(ft == "Normal")
        calib, rest = np.array([], int), ben_t
        n_cal = max(1, int(round(0.01 * len(ben_t))))
        calib = np.sort(rng.choice(ben_t, size=n_cal, replace=False))
        rest = np.setdiff1d(ben_t, calib)
        te_ben = cap_idx(rest, caps["benign_test"], rng)
        te = {f: cap_idx(np.flatnonzero(ft == f), caps["attack_test_per_family"], rng)
              for f in sorted(set(ft[ft != "Normal"]))}
        direction = {}
        for mode in ("unseen", "adapted_1pct_target_benign"):
            if mode == "unseen":
                nz, sb, ab = norm, s_vb, a_vb
            else:
                nz = RobustNorm().fit(Xt[calib])
                sb, _ = hyb.score(nz(Xt[calib]))
                ab, _ = an.score(nz(Xt[calib]))
            s_tb, _ = hyb.score(nz(Xt[te_ben]))
            a_tb, _ = an.score(nz(Xt[te_ben]))
            fam_sc = {f: (hyb.score(nz(Xt[i]))[0], an.score(nz(Xt[i]))[0]) for f, i in te.items() if len(i)}
            mres = {"calibration_benign_rows": int(len(sb)), "test_benign_rows": int(len(te_ben)), "ops": {}}
            all_s = np.concatenate([v[0] for v in fam_sc.values()])
            all_a = np.concatenate([v[1] for v in fam_sc.values()])
            mres["auroc_supervised_all_attacks"] = auroc(all_s, s_tb)
            mres["auroc_anomaly_all_attacks"] = auroc(all_a, a_tb)
            for op, cfg in OPERATING_POINTS.items():
                ts_only = threshold_at_fpr(sb, cfg["total_fpr"])
                ts, ta = fused_thresholds(sb, ab, cfg["total_fpr"], cfg["anomaly_fpr"])
                res = {}
                for path in ("supervised_only", "fused"):
                    dec_b = (s_tb >= ts_only) if path == "supervised_only" else ((s_tb >= ts) | (a_tb >= ta))
                    fpr = float(dec_b.mean())
                    fams = {}
                    for f, (s, a) in fam_sc.items():
                        dec = (s >= ts_only) if path == "supervised_only" else ((s >= ts) | (a >= ta))
                        fams[f] = {"recall": float(dec.mean()), "n": int(len(s)), "p_at_1pct": p_at_prev(float(dec.mean()), fpr)}
                    tot = sum(v["recall"] * v["n"] for v in fams.values()) / max(sum(v["n"] for v in fams.values()), 1)
                    res[path] = {"fpr": fpr, "fpr_ci95": wilson(int(dec_b.sum()), len(dec_b)),
                                 "pooled_attack_recall": tot, "families": fams}
                mres["ops"][op] = res
            direction[mode] = mres
        results[f"{src}->{dst}"] = {"train_rows": int(len(tr)), "train_attack_rows": int(y.sum()), **direction}
        dump(RUN / "cross_results.json", results)
    check_frozen_unchanged()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "unsw", "cicids", "cross", "report"])
    ap.add_argument("--full-ablation", action="store_true")
    args = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if args.command != "protocol" and not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    if args.command == "report":
        import generalisation_v6_report as R
        R.write(RUN)
        return
    {"protocol": cmd_protocol, "unsw": cmd_unsw, "cicids": cmd_cicids, "cross": cmd_cross}[args.command](args)


if __name__ == "__main__":
    main()
