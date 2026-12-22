"""Phase 2 v11-live: build DEPLOYABLE copies of the v11 (= v10 fusion) recipe. New run folder only.

The frozen production models (runs/cicids_hybrid_v4, models/, runs/unsw_hybrid_v3, phase-4/models) are only hashed,
never opened for writing; the hashes are checked again at the end (abort on any change).

Recipe (unchanged from generalisation_v10.run_fold / v11 multi-split study, split_0 salt "cicids-v9"):
  A = 72 CICIDS flow features + 6 v7 source/destination context counts
  B = 72 flow features + ctx_dst, ctx_dst_sport + 5 destination-side context features (v9 d)
  score = mean(Hybrid_A, Hybrid_B); Hybrid = 0.5 RF + 0.25 XGB + 0.25 DNN on RobustNorm(signed log1p) inputs
  thresholds at 1% and 5% FPR on benign VALIDATION rows only.

Bundles (sub-commands):
  all      trained on all five CICIDS2017 days, ALL families (no held-out family) -> the model the live path loads.
           Test = held-out hash buckets 8-9 (rows never used in training). Seen-family numbers, not zero-day.
  monthu   trained on Monday-Thursday only. Friday is then an unseen DAY. Only DDoS and Botnet are
           unseen FAMILIES: Thursday's "Infiltration - Portscan" rows are mapped to PortScan, so PortScan is a seen
           family on an unseen day. DDoS and Botnet are the zero-day check for the live recipe.
Usage (Phase 2 venv): python train_v11_live.py protocol | all | monthu
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

import generalisation_v6 as G
import generalisation_v7 as V7
import generalisation_v9 as V9

ROOT = G.ROOT
RUN = Path(os.environ.get("V11_LIVE_RUN", ROOT / "runs" / "cicids_v11_live"))
# Columns the live exporter (official Java CICFlowMeter 98a5eba) cannot reproduce by definition: set to 0 in every
# row (train, validation, test) so the models cannot use them; v11_shadow zeroes them at inference too.
ZERO_FEATURES = [c.strip() for c in os.environ.get("V11_ZERO_FEATURES", "").split(",") if c.strip()]
# Training rows: "csv" = corrected CICIDS2017 CSV (v11, v11j); "java" = the same captures re-exported by the official
# Java CICFlowMeter and labelled by build_cicids_java_days.py (v11n, exporter-native).
SOURCE = os.environ.get("V11_SOURCE", "csv")
SOURCE_DIR = {"csv": "cicids2017_improved", "java": "cicids2017_java"}[SOURCE]
G.RUN = RUN
V7.RUN = RUN
V9.RUN = RUN
FPRS = {"op1": 0.01, "op5": 0.05}
SALT = "cicids-v9"  # split_0 of the v11 study (= published v10 split)
COLS_A = list(range(78))                                     # 72 flow + 6 v7 context
COLS_B = list(range(72)) + [73, 75] + list(range(78, 83))   # 72 flow + ctx_dst, ctx_dst_sport + 5 dst context
log = logging.getLogger("v11_live")


def load_all():
    """Same rows, features, filters and de-duplication as generalisation_v9.load_v9('c'), without the multi-source
    copies, plus the day of every row."""
    import train_cicids_lodo_v5_candidate as V5
    cols = G.cicids_features()
    Xs, labs, days = [], [], []
    for day in G.CICIDS_DAYS:
        raw = pd.read_csv(G.DATA / SOURCE_DIR / f"{day}.csv", low_memory=False)
        raw.columns = raw.columns.str.strip()
        src = raw["Src IP"].astype(str).to_numpy()
        dst = raw["Dst IP"].astype(str).to_numpy()
        sp, dp, ts = raw["Src Port"].to_numpy(), raw["Dst Port"].to_numpy(), raw["Timestamp"].astype(str)
        ctx = np.hstack([V7.context_features(src, dst, sp, dp, ts), V9.dst_context(src, dst, dp, ts)])
        raw = raw.rename(columns=V5.IMPROVED_TO_V4)
        label = raw["Label"].astype(str).str.strip()
        X = raw[cols].apply(pd.to_numeric, errors="coerce").to_numpy(dtype="float64")
        keep = np.isfinite(X).all(axis=1) & ~label.str.contains("Attempted", case=False).to_numpy() & (label != "DROP").to_numpy()
        Xs.append(np.hstack([X[keep].astype("float32"), ctx[keep]]))
        labs.append(label.to_numpy()[keep])
        days.append(np.full(int(keep.sum()), day, dtype=object))
        log.info("loaded %s %d rows", day, int(keep.sum()))
        del raw
    X = np.vstack(Xs)
    lab = np.concatenate(labs).astype(object)
    day = np.concatenate(days)
    fam = np.array(["Normal" if l == "BENIGN" else G.CICIDS_FAMILY[l] for l in lab], dtype=object)
    vec = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    lab_code = pd.factorize(lab)[0].astype(np.uint64)
    first = ~pd.Series(vec ^ (lab_code * np.uint64(0x9E3779B97F4A7C15))).duplicated().to_numpy()
    names = cols + list(V7.CONTEXT) + list(V9.DCTX)
    info = {"rows_before_dedup": int(len(lab)), "rows_after_dedup": int(first.sum())}
    log.info("dedup: %s", info)
    for c in ZERO_FEATURES:
        X[:, names.index(c)] = 0.0
    if ZERO_FEATURES:
        log.info("zeroed features (exporter cannot reproduce them): %s", ZERO_FEATURES)
    return X[first], lab[first], fam[first], vec[first], day[first], names, info


def save_bundle(out_dir: Path, models, thr, names, meta):
    out_dir.mkdir(parents=True, exist_ok=True)
    parts = {}
    for key, (cols, norm, hyb) in models.items():
        hyb.dnn.save(out_dir / f"dnn_{key}.keras")
        joblib.dump(hyb.rf, out_dir / f"rf_{key}.pkl")
        joblib.dump(hyb.xgb, out_dir / f"xgb_{key}.pkl")
        parts[key] = {"features": [names[i] for i in cols], "norm_median": norm.med.tolist(),
                      "norm_iqr": norm.iqr.tolist(), "rf": f"rf_{key}.pkl", "xgb": f"xgb_{key}.pkl",
                      "dnn": f"dnn_{key}.keras", "fit_seconds": hyb.fit_seconds}
    cfg = {"recipe": "v11 (= v10 mean fusion of Hybrid A and Hybrid B)", "weights": G.WEIGHTS["cicids"],
           "fusion": "mean", "thresholds": thr, "default_operating_point": "op1",
           "zeroed_features": ZERO_FEATURES, "source": SOURCE_DIR,
           "exporter_adapter": "none (trained on Java CICFlowMeter flows)" if SOURCE == "java" else
           "subflow_downup (recompute Subflow Fwd/Bwd Bytes and Down/Up Ratio from totals)",
           "context_window_flows": V7.CONTEXT_WINDOW, "dst_window_flows": V9.W, "models": parts, **meta}
    G.dump(out_dir / "v11_config.json", cfg)
    hashes = {p.name: G.sha256(p) for p in sorted(out_dir.iterdir()) if p.is_file() and p.name != "SHA256SUMS.json"}
    G.dump(out_dir / "SHA256SUMS.json", hashes)
    return cfg


def train(name, X, fam, lab, train_mask, val_mask):
    caps, seed = G.CAPS["cicids"], G.SEED
    rng = np.random.default_rng(seed)
    benign = fam == "Normal"
    tr = [G.cap_idx(np.flatnonzero(benign & train_mask), caps["benign_train"], rng)]
    for l in sorted(set(lab[~benign & train_mask])):
        tr.append(G.cap_idx(np.flatnonzero((lab == l) & train_mask), caps["attack_train_per_label"], rng))
    tr = np.sort(np.concatenate(tr))
    va_ben = G.cap_idx(np.flatnonzero(benign & val_mask), caps["benign_val"], rng)
    y = (~benign[tr]).astype(int)
    log.info("[%s] training rows %d (attack %d), benign validation rows %d", name, len(tr), int(y.sum()), len(va_ben))
    models = {}
    for key, cols in (("A", COLS_A), ("B", COLS_B)):
        norm = G.RobustNorm().fit(X[tr][:, cols][benign[tr]])
        hyb = G.Hybrid(G.WEIGHTS["cicids"], seed).fit(norm(X[tr][:, cols]), y)
        models[key] = (cols, norm, hyb)
        log.info("[%s] model %s trained in %.0f s", name, key, hyb.fit_seconds)
    fv = fused(models, X[va_ben])
    thr = {op: G.threshold_at_fpr(fv, r) for op, r in FPRS.items()}
    meta = {"train_rows": int(len(tr)), "train_attack_rows": int(y.sum()), "benign_validation_rows": int(len(va_ben)),
            "train_families": sorted(set(fam[tr]) - {"Normal"})}
    return models, thr, meta, rng


def fused(models, XX, chunk=200_000):
    out = []
    for s in range(0, len(XX), chunk):
        part = XX[s:s + chunk]
        sa = models["A"][2].score(models["A"][1](part[:, models["A"][0]]))[0]
        sb = models["B"][2].score(models["B"][1](part[:, models["B"][0]]))[0]
        out.append((sa + sb) / 2)
    return np.concatenate(out) if out else np.zeros(0)


def measure(models, thr, X, ben_idx, fam_idx):
    sb = fused(models, X[ben_idx])
    res = {}
    for op, t in thr.items():
        fams = {}
        tp = n = 0
        for f, idx in fam_idx.items():
            s = fused(models, X[idx])
            k = int((s >= t).sum())
            fams[f] = {"recall": k / len(idx) if len(idx) else None, "tp": k, "n": int(len(idx)),
                       "wilson95": G.wilson(k, len(idx))}
            tp, n = tp + k, n + len(idx)
        fp = int((sb >= t).sum())
        res[op] = {"threshold": t, "benign_rows": int(len(ben_idx)), "fp": fp, "fpr": fp / max(len(ben_idx), 1),
                   "fpr_wilson95": G.wilson(fp, len(ben_idx)), "pooled_recall": tp / max(n, 1), "families": fams}
    return res


def cmd_bundle(which):
    X, lab, fam, vec, day, names, info = load_all()
    assert names[73] == "ctx_dst" and names[75] == "ctx_dst_sport" and names[78] == "dctx_n", names[72:]
    buckets = G.bucket(vec, SALT)
    tr_b, va_b, te_b = (np.isin(buckets, G.SPLIT[k]) for k in ("train_buckets", "val_buckets", "test_buckets"))
    benign = fam == "Normal"
    caps = G.CAPS["cicids"]
    if which == "all":
        models, thr, meta, rng = train("all", X, fam, lab, tr_b, va_b)
        te_ben = G.cap_idx(np.flatnonzero(benign & te_b), caps["benign_test"], rng)
        te_fam = {f: G.cap_idx(np.flatnonzero((fam == f) & te_b), caps["attack_test_per_family"], rng)
                  for f in sorted(set(fam[~benign]))}
        evaluation = {"what": "held-out hash buckets 8-9 of all five days (rows never used for training or "
                              "thresholds); every family was SEEN in training, so this is NOT a zero-day number",
                      "result": measure(models, thr, X, te_ben, te_fam)}
    else:
        early = day != "friday"
        models, thr, meta, rng = train("monthu", X, fam, lab, tr_b & early, va_b & early)
        fri = day == "friday"
        te_ben = G.cap_idx(np.flatnonzero(benign & fri), caps["benign_test"], rng)
        te_fam = {f: G.cap_idx(np.flatnonzero((fam == f) & fri), caps["attack_test_per_family"], rng)
                  for f in sorted(set(fam[fri & ~benign]))}
        seen = set(meta["train_families"])
        evaluation = {"what": "Friday rows of the corrected CICIDS2017 CSV (whole day unseen: no Friday row was used "
                              "for training or thresholds). Families marked unseen never appear in Mon-Thu training.",
                      "family_seen_in_training": {f: (f in seen) for f in te_fam},
                      "result": measure(models, thr, X, te_ben, te_fam)}
    meta.update({"bundle": which, "split_salt": SALT, "dedup": info, "created_utc": datetime.now(timezone.utc).isoformat(),
                 "status": "v11 recipe; v4 frozen model untouched"})
    cfg = save_bundle(RUN / f"bundle_{which}", models, thr, names, meta)
    G.dump(RUN / f"evaluation_{which}.json", {"bundle": which, "thresholds": thr, "train": meta,
                                               "evaluation": evaluation})
    for op, r in evaluation["result"].items():
        log.info("[%s] %s thr %.4f FPR %.4f pooled recall %.4f %s", which, op, r["threshold"], r["fpr"],
                 r["pooled_recall"], {f: round(v["recall"], 4) for f, v in r["families"].items()})
    G.check_frozen_unchanged()
    return cfg


def cmd_protocol():
    p = RUN / "protocol.json"
    if p.exists():
        raise SystemExit("protocol.json already frozen")
    G.dump(p, {"frozen_at_utc": datetime.now(timezone.utc).isoformat(),
               "purpose": "deployable bundles of the v11 recipe for a SHADOW score next to frozen v4 in Phase 3",
               "recipe": "generalisation_v10 mean fusion (A = v7 ctx, B = v9 d), split_0 salt cicids-v9",
               "bundles": {"all": "all days, all families; test = buckets 8-9",
                           "monthu": "Mon-Thu only; test = whole Friday (unseen day; DDoS/Botnet unseen families, PortScan seen on Thursday)"},
               "zeroed_features": ZERO_FEATURES, "source": SOURCE_DIR, "fpr_budgets": FPRS, "seed": G.SEED, "caps": G.CAPS["cicids"], "hybrid_weights": G.WEIGHTS["cicids"],
               "frozen_model_sha256": G.frozen_hashes()})
    log.info("protocol frozen")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "all", "monthu"])
    a = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if a.command == "protocol":
        return cmd_protocol()
    if not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    cmd_bundle(a.command)


if __name__ == "__main__":
    main()
