"""Phase 2 v11u ("local normal"): v11n recipe (Java CICFlowMeter flows, Mon-Thu) plus the owner's own BENIGN traffic.

Research run, new folder runs/cicids_v11u_live; frozen models are only hashed (checked again at the end).
Same as `train_v11_live.py monthu` with V11_SOURCE=java (v11n), except:
  * Only Monday-Thursday are loaded (Friday rows are not needed for the bundle; per-row hash buckets and the
    keep-first de-duplication make the Mon-Thu rows identical to v11n's).
  * Added BENIGN rows: the TRAIN half (by start time, zero_day_sets) of the 21 Dec lab capture (attacker<->victim
    flows removed) and of the 23 Dec home capture. Their context features are computed over the whole capture stream,
    as the live path does. Rows in validation hash buckets go to validation, the rest to training (all of them, no
    cap, on top of v11n's capped CICIDS rows; the CICIDS sample is drawn first with the same seed, so it equals v11n's).
  * Thresholds: op1/op5 = the HIGHER of the 1%/5%-FPR thresholds on (a) CICIDS benign validation rows and (b) the
    owner's benign validation rows, so both stay within the budget. The held-out halves and every attacker flow are
    never used for training or thresholds.
Usage (Phase 2 venv): python train_v11u_live.py
"""
from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("V11_SOURCE", "java")
os.environ.setdefault("V11_ZERO_FEATURES", "Bwd PSH Flags,Bwd URG Flags,Fwd Avg Bytes/Bulk,Fwd Avg Packets/Bulk,"
                                           "Fwd Avg Bulk Rate")
HERE = Path(__file__).resolve().parent
os.environ.setdefault("V11_LIVE_RUN", str(HERE / "runs" / "cicids_v11u_live"))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

import generalisation_v6 as G  # noqa: E402
import generalisation_v7 as V7  # noqa: E402
import generalisation_v9 as V9  # noqa: E402
import train_v11_live as T  # noqa: E402

sys.path.insert(0, str(HERE.parents[1] / "phase-3" / "sentinel-ai-inference" / "parity"))
import zero_day_sets as Z  # noqa: E402

USER_SETS = ["lab21", "home23"]
log = logging.getLogger("v11u")


def load_user(names_expected):
    import train_cicids_lodo_v5_candidate as V5
    cols = G.cicids_features()
    Xs, src = [], []
    info = {}
    for name in USER_SETS:
        df = Z.load(name)
        ts = df["_t"].dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str)
        s, d = df["Src IP"].astype(str).to_numpy(), df["Dst IP"].astype(str).to_numpy()
        sp = pd.to_numeric(df["Src Port"], errors="coerce").fillna(0).to_numpy()
        dp = pd.to_numeric(df["Dst Port"], errors="coerce").fillna(0).to_numpy()
        ctx = np.hstack([V7.context_features(s, d, sp, dp, ts), V9.dst_context(s, d, dp, ts)])
        raw = df.rename(columns=V5.IMPROVED_TO_V4)
        X = raw[cols].apply(pd.to_numeric, errors="coerce").to_numpy(dtype="float64")
        keep = np.isfinite(X).all(axis=1) & df["benign"].to_numpy() & df["half"].eq("train").to_numpy()
        Xs.append(np.hstack([X[keep].astype("float32"), ctx[keep]]))
        src += [name] * int(keep.sum())
        info[name] = {"flows": int(len(df)), "train_half_benign_rows": int(keep.sum()),
                      "train_half_end_utc": str(df.loc[df["half"].eq("train"), "_t"].max())}
        log.info("user %s: %s", name, info[name])
    X = np.vstack(Xs)
    for c in T.ZERO_FEATURES:
        X[:, names_expected.index(c)] = 0.0
    src = np.array(src, dtype=object)
    vec = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    first = ~pd.Series(vec).duplicated().to_numpy()
    info["after_dedup"] = int(first.sum())
    return X[first], src[first], vec[first], info


def main():
    T.RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(T.RUN / "run.log", encoding="utf-8")])
    before = G.frozen_hashes()
    if not (T.RUN / "protocol.json").exists():  # read by G.check_frozen_unchanged at the end
        G.dump(T.RUN / "protocol.json", {"frozen_at_utc": datetime.now(timezone.utc).isoformat(),
                                         "purpose": "v11u research bundle (v11n recipe + owner's benign train halves)",
                                         "source": T.SOURCE_DIR, "zeroed_features": T.ZERO_FEATURES,
                                         "fpr_budgets": T.FPRS, "seed": G.SEED, "caps": G.CAPS["cicids"],
                                         "owner_sets": USER_SETS, "frozen_model_sha256": before})
    G.CICIDS_DAYS = [d for d in G.CICIDS_DAYS if d != "friday"]
    X, lab, fam, vec, day, names, dinfo = T.load_all()
    assert set(day) == {"monday", "tuesday", "wednesday", "thursday"}
    Xu, usrc, uvec, uinfo = load_user(names)
    buckets = G.bucket(vec, T.SALT)
    tr_b, va_b = (np.isin(buckets, G.SPLIT[k]) for k in ("train_buckets", "val_buckets"))
    ub = G.bucket(uvec, T.SALT)
    u_va = np.isin(ub, G.SPLIT["val_buckets"])
    caps, seed = G.CAPS["cicids"], G.SEED
    rng = np.random.default_rng(seed)
    benign = fam == "Normal"
    tr = [G.cap_idx(np.flatnonzero(benign & tr_b), caps["benign_train"], rng)]
    for l in sorted(set(lab[~benign & tr_b])):
        tr.append(G.cap_idx(np.flatnonzero((lab == l) & tr_b), caps["attack_train_per_label"], rng))
    tr = np.sort(np.concatenate(tr))
    va_ben = G.cap_idx(np.flatnonzero(benign & va_b), caps["benign_val"], rng)
    Xtr = np.vstack([X[tr], Xu[~u_va]])
    ytr = np.r_[(~benign[tr]).astype(int), np.zeros(int((~u_va).sum()), dtype=int)]
    btr = ytr == 0
    log.info("training rows %d (attack %d; CICIDS benign %d, owner benign %d); validation CICIDS %d, owner %d",
             len(ytr), int(ytr.sum()), int(benign[tr].sum()), int((~u_va).sum()), len(va_ben), int(u_va.sum()))
    models = {}
    for key, cols in (("A", T.COLS_A), ("B", T.COLS_B)):
        norm = G.RobustNorm().fit(Xtr[:, cols][btr])
        hyb = G.Hybrid(G.WEIGHTS["cicids"], seed).fit(norm(Xtr[:, cols]), ytr)
        models[key] = (cols, norm, hyb)
        log.info("model %s trained in %.0f s", key, hyb.fit_seconds)
    fc = T.fused(models, X[va_ben])
    fu = T.fused(models, Xu[u_va])
    thr_parts = {op: {"cicids_val": G.threshold_at_fpr(fc, r), "owner_val": G.threshold_at_fpr(fu, r)}
                 for op, r in T.FPRS.items()}
    thr = {op: max(p.values()) for op, p in thr_parts.items()}
    log.info("thresholds %s from %s", thr, thr_parts)
    meta = {"bundle": "monthu_local", "train_rows": int(len(ytr)), "train_attack_rows": int(ytr.sum()),
            "owner_benign_train_rows": int((~u_va).sum()), "owner_benign_validation_rows": int(u_va.sum()),
            "benign_validation_rows": int(len(va_ben)), "threshold_parts": thr_parts, "owner_data": uinfo,
            "train_families": sorted(set(fam[tr]) - {"Normal"}), "split_salt": T.SALT, "dedup": dinfo,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "status": "research (v11u local-normal); not deployed; v4 frozen model untouched"}
    cfg = T.save_bundle(T.RUN / "bundle_monthu_local", models, thr, names, meta)
    G.dump(T.RUN / "training_summary.json", {"thresholds": thr, **meta})
    after = G.frozen_hashes()
    if after != before:
        raise SystemExit("frozen model hashes changed")
    G.check_frozen_unchanged()
    log.info("done; frozen models unchanged; bundle %s", T.RUN / "bundle_monthu_local")
    return cfg


if __name__ == "__main__":
    main()
