"""Phase 2 v8 (RESEARCH ONLY - nothing deployed).

Experiment 1 `multisource`: robustness of the v7 step-2 model (leakage-fixed split + connection-context features) when
attack traffic is spread over many source IPs. Training is exactly v7 step 2. At TEST time only, each attack flow's
source IP is replaced by one of K fake sources (198.18.0.0/15, a benchmarking range absent from the data), drawn
uniformly per flow, and the context features of the whole day are recomputed. Benign rows keep their features, so FPR
and thresholds are unchanged; recall is reported for K in {1 (original), 10, 100, 1000, unique per flow}.

Experiment 2 `joint` (see cmd_joint): one Hybrid trained on CICIDS2017 + UNSW-NB15 together on a common feature set.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

import generalisation_v6 as G
import generalisation_v7 as V7

ROOT = G.ROOT
RUN = Path(os.environ.get("GEN_V8_RUN", ROOT / "runs" / "generalisation_v8"))
G.RUN = RUN
V7.RUN = RUN
G.OPERATING_POINTS = V7.G.OPERATING_POINTS  # same three operating points as v7
SOURCES_K = [10, 100, 1000, "unique"]
log = logging.getLogger("gen_v8")


def fake_sources(n, k, rng):
    if k == "unique":
        ids = np.arange(n)
    else:
        ids = rng.integers(0, k, size=n)
    return np.array([f"198.18.{(i // 256) % 256}.{i % 256}" if k != "unique" else f"198.{18 + i // 65536}.{(i // 256) % 256}.{i % 256}"
                     for i in ids], dtype=object)


def load_multisource():
    import train_cicids_lodo_v5_candidate as V5
    cols = G.cicids_features()
    rng = np.random.default_rng(G.SEED + 8)
    Xs, labs = [], []
    alts = {k: [] for k in SOURCES_K}
    for day in G.CICIDS_DAYS:
        raw = pd.read_csv(G.DATA / "cicids2017_improved" / f"{day}.csv", low_memory=False)
        raw.columns = raw.columns.str.strip()
        src = raw["Src IP"].astype(str).to_numpy()
        dst = raw["Dst IP"].astype(str).to_numpy()
        sp, dp, ts = raw["Src Port"].to_numpy(), raw["Dst Port"].to_numpy(), raw["Timestamp"].astype(str)
        is_att = raw["Label"].astype(str).str.strip().to_numpy() != "BENIGN"
        ctx = V7.context_features(src, dst, sp, dp, ts)
        ctx_alt = {}
        for k in SOURCES_K:
            s2 = src.copy()
            s2[is_att] = fake_sources(int(is_att.sum()), k, rng)
            ctx_alt[k] = V7.context_features(s2, dst, sp, dp, ts)
        raw = raw.rename(columns=V5.IMPROVED_TO_V4)
        label = raw["Label"].astype(str).str.strip()
        X = raw[cols].apply(pd.to_numeric, errors="coerce").to_numpy(dtype="float64")
        keep = np.isfinite(X).all(axis=1) & ~label.str.contains("Attempted", case=False).to_numpy()
        X = X[keep].astype("float32")
        Xs.append(np.hstack([X, ctx[keep]]))
        for k in SOURCES_K:
            alts[k].append(np.hstack([X, ctx_alt[k][keep]]))
        labs.append(label.to_numpy()[keep])
        log.info("multisource: loaded %s %d rows", day, int(keep.sum()))
        del raw
    X = np.vstack(Xs)
    lab = np.concatenate(labs).astype(object)
    fam = np.array(["Normal" if l == "BENIGN" else G.CICIDS_FAMILY[l] for l in lab], dtype=object)
    # identical de-duplication and split key to v7 step 2 (computed on the ORIGINAL features)
    vec = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    lab_code = pd.factorize(lab)[0].astype(np.uint64)
    first = ~pd.Series(vec ^ (lab_code * np.uint64(0x9E3779B97F4A7C15))).duplicated().to_numpy()
    alt = {f"sources_{k}": np.vstack(v)[first] for k, v in alts.items()}
    return X[first], lab[first], fam[first], vec[first], alt


def cmd_multisource(args):
    X, lab, fam, vec, alt = load_multisource()
    # benign rows can change too: a benign flow from/to a host that also carried attack traffic loses those attack
    # flows from its context counts. Count them; their FPR is re-measured per variant (thresholds unchanged).
    ben = fam == "Normal"
    changed = {k: int((XA[ben] != X[ben]).any(axis=1).sum()) for k, XA in alt.items()}
    log.info("multisource: benign rows whose context changed: %s of %d", changed, int(ben.sum()))
    buckets = G.bucket(vec, "cicids-v7")
    counts = {k: int(v) for k, v in pd.Series(fam).value_counts().items()}
    log.info("multisource: %d rows, families %s", len(fam), counts)
    folds = {}
    out = RUN / "multisource_results.json"
    for held in [None] + [f for f in counts if f != "Normal"]:
        name = "all_families_reference" if held is None else f"heldout_{held}"
        folds[name] = G.evaluate(name, X, fam, lab, buckets, held, G.WEIGHTS["cicids"], G.CAPS["cicids"], G.SEED,
                                 alt_X=alt)
        G.dump(out.with_suffix(".partial.json"), folds)
    G.dump(out, {"rows": int(len(fam)), "family_counts": counts, "sources_k": [str(k) for k in SOURCES_K], "folds": folds})
    G.check_frozen_unchanged()


def cmd_protocol(args):
    p = RUN / "protocol.json"
    if p.exists():
        raise SystemExit("protocol.json already frozen")
    G.dump(p, {"frozen_at_utc": datetime.now(timezone.utc).isoformat(),
               "status": "RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched",
               "informed_by": "v7 results (not blind)",
               "multisource": {"training": "identical to v7 step 2 (same seed, split salt, caps, features)",
                               "test_perturbation": "attack flows' Src IP replaced per flow by one of K fake sources "
                                                    "(198.18.0.0/15); day context recomputed; benign rows unchanged",
                               "k": [str(k) for k in SOURCES_K],
                               "amendment_2026-12-08": "benign rows that shared a host with attack flows also change; "
                                                       "benign test FPR is re-measured per variant with the original "
                                                       "thresholds (first run aborted on a too-strict sanity check)"},
               "seed": G.SEED, "operating_points": G.OPERATING_POINTS, "hybrid_weights": G.WEIGHTS,
               "frozen_model_sha256": G.frozen_hashes()})
    log.info("v8 protocol frozen")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "multisource", "joint", "joint_site"])
    args = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if args.command != "protocol" and not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    {"protocol": cmd_protocol, "multisource": cmd_multisource,
     "joint": lambda a: __import__("generalisation_v8_joint").cmd_joint(a),
     "joint_site": lambda a: __import__("generalisation_v8_joint").cmd_joint_site(a)}[args.command](args)


if __name__ == "__main__":
    main()
