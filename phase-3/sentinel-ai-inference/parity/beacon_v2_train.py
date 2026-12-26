"""Train beacon v2 (zero-day R2). New output folder phase-2/sentinel-ai-ml/runs/beacon_v2/; frozen models untouched.

Positives (bot command-and-control flows, both SEEN families): CICIDS2017 Friday "Botnet" (Ares) and CSE-CIC-IDS2018
02-03 flows to/from the Bot controller.
Negatives (benign): CICIDS2017 BENIGN flows of all five days, CSE-2018 non-C2 flows, and the TRAIN halves of the owner's
21 Dec lab and 23 Dec home captures. Other attack flows (DDoS, PortScan, ...) are left out (not what this check is for).
Split: by channel (source, destination) hash, 80% train / 20% validation, so no channel is in both.
Thresholds op1 / op5: for each benign validation source (CICIDS, CSE-2018 benign, owner), the score above which 1% / 5%
of its benign flows fall; the highest of these is used. CTU-13 (R2 final test) is never read here.
Usage (Phase 2 venv): python beacon_v2_train.py
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
ML = HERE.parents[2] / "phase-2" / "sentinel-ai-ml"
sys.path.insert(0, str(ML))
import beacon_v2 as B2  # noqa: E402
import zero_day_sets as Z  # noqa: E402
import generalisation_v6 as G  # noqa: E402

OUT = ML / "runs" / "beacon_v2"
SETS = ["cicids_monday", "cicids_tuesday", "cicids_wednesday", "cicids_thursday", "cicids_friday", "cse18", "lab21",
        "home23"]
COLS = ["Src IP", "Dst IP", "Dst Port", "Timestamp", "Total Length of Fwd Packet", "Total Length of Bwd Packet",
        "Total Fwd Packet", "Total Bwd packets", "Flow Duration", "Label"]
NEG_CAP, POS_CAP, SEED = 120_000, 150_000, 20261226
FPRS = {"op1": 0.01, "op5": 0.05}


def source_of(name):
    return "cicids" if name.startswith("cicids") else "cse18" if name == "cse18" else "owner"


def chan_val(src, dst):
    h = pd.util.hash_pandas_object(pd.DataFrame({"s": src, "d": dst}), index=False).to_numpy()
    return (h % 5) == 0


def main():
    before = G.frozen_hashes()
    OUT.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(SEED)
    Xs, ys, srcs, vals = [], [], [], []
    info = {}
    for name in SETS:
        t0 = time.time()
        df = Z.load(name, usecols=lambda c: c.strip() in COLS)
        nf = B2.normalise(df)
        if "_file" in df.columns:  # one capture per host pcap: channels/windows per file (as beacon_v2_score.py)
            F = pd.concat([B2.features(nf.iloc[np.flatnonzero(df["_file"].to_numpy() == f)].reset_index(drop=True))
                           .set_axis(np.flatnonzero(df["_file"].to_numpy() == f)) for f in df["_file"].unique()]
                          ).sort_index().astype("float32")
        else:
            F = B2.features(nf).astype("float32")
        lab = df["Label"].astype(str).str.strip() if "Label" in df.columns else pd.Series("", index=df.index)
        if name.startswith("cicids"):
            pos = lab.eq("Botnet").to_numpy()
            neg = lab.eq("BENIGN").to_numpy()
        elif name == "cse18":
            pos = df["attack"].to_numpy()
            neg = df["benign"].to_numpy()
        else:
            pos = np.zeros(len(df), bool)
            neg = df["benign"].to_numpy() & df["half"].eq("train").to_numpy()
        ok = np.isfinite(nf["t"].to_numpy())
        pi = np.flatnonzero(pos & ok)
        ni = np.flatnonzero(neg & ok)
        pi = rng.choice(pi, min(len(pi), POS_CAP), replace=False) if len(pi) else pi
        ni = rng.choice(ni, min(len(ni), NEG_CAP), replace=False) if len(ni) else ni
        idx = np.sort(np.r_[pi, ni])
        Xs.append(F.iloc[idx].to_numpy())
        ys.append(pos[idx].astype(int))
        srcs.append(np.full(len(idx), source_of(name), dtype=object))
        vals.append(chan_val(nf["src"].to_numpy()[idx], nf["dst"].to_numpy()[idx]))
        info[name] = {"flows": int(len(df)), "pos_used": int(len(pi)), "neg_used": int(len(ni)),
                      "seconds": round(time.time() - t0, 1)}
        print(name, info[name], flush=True)
        cols = list(F.columns)
        del df, nf, F
    X, y, src, va = np.vstack(Xs), np.concatenate(ys), np.concatenate(srcs), np.concatenate(vals)
    from sklearn.ensemble import HistGradientBoostingClassifier
    w = np.where(y == 1, (y == 0).sum() / max(1, (y == 1).sum()), 1.0)
    clf = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, max_leaf_nodes=31, l2_regularization=1.0,
                                         random_state=SEED)
    t0 = time.time()
    clf.fit(X[~va], y[~va], sample_weight=w[~va])
    print("fit", round(time.time() - t0), "s", flush=True)
    s = clf.predict_proba(X[va])[:, 1]
    thr_parts = {op: {} for op in FPRS}
    for so in ("cicids", "cse18", "owner"):
        b = s[(src[va] == so) & (y[va] == 0)]
        for op, r in FPRS.items():
            thr_parts[op][so] = float(np.quantile(b, 1 - r, method="higher"))
    thr = {op: max(v.values()) for op, v in thr_parts.items()}
    val = {}
    for so in ("cicids", "cse18"):
        p = s[(src[va] == so) & (y[va] == 1)]
        val[so] = {op: {"val_pos_recall": float((p > t).mean()) if len(p) else None, "n": int(len(p))}
                   for op, t in thr.items()}
    joblib.dump(clf, OUT / "beacon_v2_hgb.pkl")
    cfg = {"features": cols, "windows_s": list(B2.WINDOWS_S), "thresholds": thr, "threshold_parts": thr_parts,
           "alert_rule": "score > threshold", "validation_recall_seen_families": val, "sets": info,
           "train_rows": int((~va).sum()), "validation_rows": int(va.sum()), "seed": SEED,
           "model_sha256": hashlib.sha256((OUT / "beacon_v2_hgb.pkl").read_bytes()).hexdigest(),
           "status": "research (zero-day R2); not deployed"}
    (OUT / "beacon_v2_config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    if G.frozen_hashes() != before:
        raise SystemExit("frozen model hashes changed")
    print(json.dumps({k: cfg[k] for k in ("thresholds", "threshold_parts", "validation_recall_seen_families")}, indent=1))


if __name__ == "__main__":
    main()
