"""Phase 2 v8 experiment 2: JOINT training on CICIDS2017 + UNSW-NB15 (RESEARCH ONLY).

Common feature set (17, same meaning in both, see generalisation_v7.CROSS_V7): duration, packets and header-inclusive
bytes per direction, mean sizes, TCP/UDP, direction shares, no-reply flag, and 5 connection-context counts over the
last 100 flows (UNSW ct_*_ltm vs v7 ctx_*).

Each dataset is normalised by its OWN benign training rows (a per-site normal baseline, no attack labels), then the
two are pooled. No dataset identifier is given to the model.

Folds:
  joint   - one Hybrid trained on both datasets; each attack family of each dataset held out in turn (16 folds),
            plus a strict DoS fold (DoS held out of BOTH datasets) and an all-families reference.
  single  - the same 17 features, trained on one dataset only (in-dataset baseline for the same folds).
Thresholds from pooled benign VALIDATION rows (equal rows per dataset); FPR reported separately per dataset.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

import generalisation_v6 as G
import generalisation_v7 as V7

log = G.logging.getLogger("gen_v8_joint")
CAPS = {"benign_train_per_ds": 150_000, "attack_train_per_label": 40_000, "benign_val_per_ds": 60_000,
        "benign_test_per_ds": 80_000, "attack_test_per_family": 60_000}
WEIGHTS = {"random_forest": 0.45, "xgboost": 0.35, "dnn": 0.2}  # mean of the two user-stated weightings


def load_joint():
    Xc, fc = V7.cross_cicids()
    Xu, fu = V7.cross_unsw()
    parts = []
    for ds, X, f in (("CIC", Xc, fc), ("UNSW", Xu, fu)):
        lab = np.array([f"{ds}:{v}" for v in f], dtype=object)
        vec = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
        lc = pd.factorize(lab)[0].astype(np.uint64)
        first = ~pd.Series(vec ^ (lc * np.uint64(0x9E3779B97F4A7C15))).duplicated().to_numpy()
        keys = np.array([f"{ds}|{v}" for v in vec[first]], dtype=object)
        parts.append((ds, X[first], lab[first], keys))
        log.info("joint: %s %d -> %d unique rows", ds, len(lab), int(first.sum()))
    ds = np.concatenate([np.full(len(p[2]), p[0], dtype=object) for p in parts])
    X = np.vstack([p[1] for p in parts])
    lab = np.concatenate([p[2] for p in parts])
    keys = np.concatenate([p[3] for p in parts])
    return X, lab, ds, keys


def run_fold(name, X, lab, ds, buckets, train_ds, held, rng_seed):
    rng = np.random.default_rng(rng_seed)
    held = set(held or [])
    benign = np.char.endswith(lab.astype(str), ":Normal")
    tr_b = np.isin(buckets, G.SPLIT["train_buckets"])
    va_b = np.isin(buckets, G.SPLIT["val_buckets"])
    te_b = np.isin(buckets, G.SPLIT["test_buckets"])
    in_train_ds = np.isin(ds, train_ds)
    is_held = np.isin(lab, list(held))
    tr, va_ben, te_ben = [], [], {}
    for d in ("CIC", "UNSW"):
        m = ds == d
        if d in train_ds:
            tr.append(G.cap_idx(np.flatnonzero(benign & m & tr_b), CAPS["benign_train_per_ds"], rng))
            va_ben.append(G.cap_idx(np.flatnonzero(benign & m & va_b), CAPS["benign_val_per_ds"], rng))
        te_ben[d] = G.cap_idx(np.flatnonzero(benign & m & te_b), CAPS["benign_test_per_ds"], rng)
    for l in sorted(set(lab[~benign & ~is_held & in_train_ds])):
        tr.append(G.cap_idx(np.flatnonzero((lab == l) & tr_b), CAPS["attack_train_per_label"], rng))
    tr = np.sort(np.concatenate(tr))
    va_ben = np.concatenate(va_ben)
    # per-site normalisation from each dataset's own benign TRAIN-bucket rows
    Z = np.empty_like(X, dtype="float32")
    for d in ("CIC", "UNSW"):
        m = ds == d
        Z[m] = G.RobustNorm().fit(X[G.cap_idx(np.flatnonzero(benign & m & tr_b), 200_000, rng)])(X[m])
    y = (~benign[tr]).astype(int)
    hyb = G.Hybrid(WEIGHTS, rng_seed).fit(Z[tr], y)
    an = G.Anomaly(rng_seed).fit(Z[tr[y == 0]], Z[va_ben])
    s_vb, _ = hyb.score(Z[va_ben])
    a_vb, _ = an.score(Z[va_ben])
    out = {"name": name, "train_datasets": list(train_ds), "held_out": sorted(held), "train_rows": int(len(tr)),
           "train_attack_rows": int(y.sum()), "fit_seconds": hyb.fit_seconds, "ops": {}}
    sc_b = {d: (hyb.score(Z[i])[0], an.score(Z[i])[0]) for d, i in te_ben.items()}
    fams = {}
    for l in sorted(set(lab[~benign])):
        m = (lab == l) if l in held else ((lab == l) & te_b)
        idx = G.cap_idx(np.flatnonzero(m), CAPS["attack_test_per_family"], rng)
        if len(idx):
            fams[l] = (hyb.score(Z[idx])[0], an.score(Z[idx])[0])
    for op, cfg in G.OPERATING_POINTS.items():
        ts_only = G.threshold_at_fpr(s_vb, cfg["total_fpr"])
        ts, ta = G.fused_thresholds(s_vb, a_vb, cfg["total_fpr"], cfg["anomaly_fpr"])
        res = {}
        for path in ("supervised_only", "fused"):
            dec = (lambda s, a: s >= ts_only) if path == "supervised_only" else (lambda s, a: (s >= ts) | (a >= ta))
            fpr = {d: float(dec(*v).mean()) for d, v in sc_b.items()}
            res[path] = {"fpr_by_dataset": fpr,
                         "families": {l: {"recall": float(dec(s, a).mean()), "tp": int(dec(s, a).sum()), "n": int(len(s)),
                                          "held_out": l in held} for l, (s, a) in fams.items()}}
        out["ops"][op] = res
    # per-site thresholds (v8 step 3): each dataset's own benign validation rows set its own threshold
    vb_ds = ds[va_ben]
    out["ops_site"] = {}
    for op, cfg in G.OPERATING_POINTS.items():
        thr = {}
        for d in train_ds:
            m = vb_ds == d
            thr[d] = (G.threshold_at_fpr(s_vb[m], cfg["total_fpr"]),
                      G.fused_thresholds(s_vb[m], a_vb[m], cfg["total_fpr"], cfg["anomaly_fpr"]))
        res = {}
        for path in ("supervised_only", "fused"):
            def dec(s, a, d):
                t_only, (ts, ta) = thr[d]
                return s >= t_only if path == "supervised_only" else (s >= ts) | (a >= ta)
            res[path] = {"fpr_by_dataset": {d: float(dec(*v, d).mean()) for d, v in sc_b.items() if d in thr},
                         "families": {l: {"recall": float(dec(s, a, l.split(":")[0]).mean()),
                                          "tp": int(dec(s, a, l.split(":")[0]).sum()), "n": int(len(s)),
                                          "held_out": l in held}
                                      for l, (s, a) in fams.items() if l.split(":")[0] in thr}}
        out["ops_site"][op] = res
    out["auroc_heldout_vs_own_benign"] = {l: G.auroc(fams[l][0], sc_b[l.split(":")[0]][0]) for l in held if l in fams}
    return out


def cmd_joint_site(args):
    """v8 step 3: re-run only the JOINT folds (same seed, so identical training) and also report per-site thresholds."""
    X, lab, ds, keys = load_joint()
    buckets = G.bucket(keys, "joint-v8")
    counts = {k: int(v) for k, v in pd.Series(lab).value_counts().items()}
    attack_labels = [l for l in counts if not l.endswith(":Normal")]
    plan = [(None, "all_families_reference")] + [([l], f"heldout_{l}") for l in attack_labels]
    plan += [(["CIC:DoS", "UNSW:DoS"], "heldout_DoS_both_datasets")]
    results = {"rows": int(len(lab)), "label_counts": counts, "threshold_modes": ["pooled (ops)", "per-site (ops_site)"],
               "folds": {}}
    out = G.RUN / "joint_sitethr_results.json"
    for held, name in plan:
        log.info("[joint site-thr] %s", name)
        results["folds"][name] = {"kind": "joint", **run_fold(name, X, lab, ds, buckets, ("CIC", "UNSW"), held, G.SEED)}
        G.dump(out, results)
    results["complete"] = True
    G.dump(out, results)
    G.check_frozen_unchanged()


def cmd_joint(args):
    p = G.RUN / "protocol_joint.json"
    if not p.exists():
        G.dump(p, {"frozen_at_utc": G.datetime.now(G.timezone.utc).isoformat(), "features": V7.CROSS_V7,
                   "weights": WEIGHTS, "weights_note": "single joint model: mean of the CICIDS (0.5/0.25/0.25) and UNSW "
                   "(0.4/0.4/0.2) weightings", "caps": CAPS, "normalisation": "per dataset, from its own benign "
                   "training-bucket rows", "split": "hash(dataset|17-feature vector) % 10 after per-dataset de-duplication",
                   "folds": "joint: reference, each family of each dataset held out, DoS held out of both; single: "
                   "same features, one dataset only", "operating_points": G.OPERATING_POINTS,
                   "threshold_rows": "pooled benign validation, equal rows per training dataset"})
    X, lab, ds, keys = load_joint()
    buckets = G.bucket(keys, "joint-v8")
    counts = {k: int(v) for k, v in pd.Series(lab).value_counts().items()}
    log.info("joint: %d rows, labels %s", len(lab), counts)
    attack_labels = [l for l in counts if not l.endswith(":Normal")]
    plan = [("joint", ("CIC", "UNSW"), None, "all_families_reference")]
    plan += [("joint", ("CIC", "UNSW"), [l], f"heldout_{l}") for l in attack_labels]
    plan += [("joint", ("CIC", "UNSW"), ["CIC:DoS", "UNSW:DoS"], "heldout_DoS_both_datasets")]
    for d in ("CIC", "UNSW"):
        plan += [("single", (d,), None, f"{d}_only_reference")]
        plan += [("single", (d,), [l], f"{d}_only_heldout_{l}") for l in attack_labels if l.startswith(d + ":")]
    results = {"rows": int(len(lab)), "label_counts": counts, "features": V7.CROSS_V7, "weights": WEIGHTS,
               "caps": CAPS, "folds": {}}
    out = G.RUN / "joint_results.json"
    for kind, train_ds, held, name in plan:
        log.info("[joint %s] %s", kind, name)
        results["folds"][name] = {"kind": kind, **run_fold(name, X, lab, ds, buckets, train_ds, held, G.SEED)}
        G.dump(out, results)
    G.check_frozen_unchanged()
