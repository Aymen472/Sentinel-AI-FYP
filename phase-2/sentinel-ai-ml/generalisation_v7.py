"""Phase 2 improvements v7 (RESEARCH ONLY - nothing deployed). Builds on generalisation_v6.py.

Changes against v6, each motivated by a measured v6 finding (so v7 is informed by v6, not blind to it):
  a) leakage fix  - CICIDS rows de-duplicated on (model-input vector, label) and split by hash of the model-input
                    vector instead of day|Flow ID (v6 audit: 97.5% of seen-PortScan test rows had a training twin).
  b) context      - + six UNSW-style connection-context features computed from the flow stream itself (last 100
                    flows of the same day, ordered by timestamp): same src IP, same dst IP, same src IP & dst port,
                    same dst IP & src port, same src&dst pair, and the dst-port concentration ratio. Motivation: 31.8%
                    of unseen PortScan flows are identical to benign flows in the 72 per-flow features.
  c) fusion       - extra operating point op1_a02: 1% total budget with only 0.2% for the anomaly path (v6: a 0.5%
                    anomaly share cost supervised recall).
Sub-commands: protocol | cicids_a | cicids_b | report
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

ROOT = G.ROOT
RUN = Path(os.environ.get("GEN_V7_RUN", ROOT / "runs" / "generalisation_v7"))
G.RUN = RUN  # check_frozen_unchanged() reads RUN/protocol.json
G.OPERATING_POINTS = {"op1": {"total_fpr": 0.01, "anomaly_fpr": 0.005},
                      "op1_a02": {"total_fpr": 0.01, "anomaly_fpr": 0.002},
                      "op5": {"total_fpr": 0.05, "anomaly_fpr": 0.01}}
CONTEXT_WINDOW = 100
CONTEXT = ["ctx_src", "ctx_dst", "ctx_src_dport", "ctx_dst_sport", "ctx_src_dst", "ctx_src_dport_ratio"]
log = logging.getLogger("gen_v7")


def last_n_count(codes: np.ndarray, n: int) -> np.ndarray:
    """For each position i (stream order), number of j in [i-n, i-1] with codes[j] == codes[i]."""
    N = len(codes)
    pos = np.arange(N, dtype=np.int64)
    comb = codes.astype(np.int64) * (N + 1) + pos
    srt = np.sort(comb)
    rank = np.searchsorted(srt, comb)  # unique values -> exact index
    lo = np.searchsorted(srt, codes.astype(np.int64) * (N + 1) + np.maximum(pos - n, 0), side="left")
    return (rank - lo).astype("float32")


def context_features(src, dst, sport, dport, ts):
    order = np.argsort(pd.to_datetime(ts, format="ISO8601", errors="coerce").to_numpy(), kind="stable")
    inv = np.empty_like(order)
    inv[order] = np.arange(len(order))
    code = lambda *a: pd.factorize(pd.Series(list(zip(*a))) if len(a) > 1 else pd.Series(a[0]))[0]  # noqa: E731
    s, d, sp, dp = (np.asarray(x)[order] for x in (src, dst, sport, dport))
    c_src = last_n_count(code(s), CONTEXT_WINDOW)
    c_dst = last_n_count(code(d), CONTEXT_WINDOW)
    c_sdp = last_n_count(code(s, dp), CONTEXT_WINDOW)
    c_dsp = last_n_count(code(d, sp), CONTEXT_WINDOW)
    c_sd = last_n_count(code(s, d), CONTEXT_WINDOW)
    ratio = (c_sdp + 1) / (c_src + 1)
    M = np.column_stack([c_src, c_dst, c_sdp, c_dsp, c_sd, ratio]).astype("float32")
    return M[inv]


def load_cicids_v7(with_context: bool):
    import train_cicids_lodo_v5_candidate as V5
    cols = G.cicids_features()
    Xs, labs, days = [], [], []
    for day in G.CICIDS_DAYS:
        raw = pd.read_csv(G.DATA / "cicids2017_improved" / f"{day}.csv", low_memory=False)
        raw.columns = raw.columns.str.strip()
        ctx = context_features(raw["Src IP"].astype(str).to_numpy(), raw["Dst IP"].astype(str).to_numpy(),
                               raw["Src Port"].to_numpy(), raw["Dst Port"].to_numpy(),
                               raw["Timestamp"].astype(str)) if with_context else None
        raw = raw.rename(columns=V5.IMPROVED_TO_V4)  # identical filters to v5/v6 load_day
        label = raw["Label"].astype(str).str.strip()
        X = raw[cols].apply(pd.to_numeric, errors="coerce").to_numpy(dtype="float64")
        keep = np.isfinite(X).all(axis=1) & ~label.str.contains("Attempted", case=False).to_numpy()
        X = X[keep].astype("float32")
        if with_context:
            X = np.hstack([X, ctx[keep]])
        Xs.append(X)
        labs.append(label.to_numpy()[keep])
        days.append(np.full(int(keep.sum()), day, dtype=object))
        log.info("loaded %s: %d rows", day, int(keep.sum()))
        del raw
    X = np.vstack(Xs)
    lab = np.concatenate(labs).astype(object)
    fam = np.array(["Normal" if l == "BENIGN" else G.CICIDS_FAMILY[l] for l in lab], dtype=object)
    names = cols + (CONTEXT if with_context else [])
    # de-duplicate on (model-input vector, label); split key = model-input vector only
    vec = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    lab_code = pd.factorize(lab)[0].astype(np.uint64)
    first = ~pd.Series(vec ^ (lab_code * np.uint64(0x9E3779B97F4A7C15))).duplicated().to_numpy()
    info = {"rows_before_dedup": int(len(lab)), "rows_after_dedup": int(first.sum()),
            "rows_in_vector_groups_with_more_than_one_label": int(
                pd.Series(lab[first]).groupby(vec[first]).transform("nunique").gt(1).sum())}
    log.info("dedup: %s", info)
    return X[first], lab[first], fam[first], vec[first], np.concatenate(days)[first], names, info


def cmd_protocol(args):
    p = RUN / "protocol.json"
    if p.exists():
        raise SystemExit("protocol.json already frozen - refusing to overwrite")
    proto = {"frozen_at_utc": datetime.now(timezone.utc).isoformat(),
             "status": "RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched",
             "informed_by": "generalisation_v6 results and duplicate audit (this is NOT a blind study)",
             "seed": G.SEED, "hybrid_weights": G.WEIGHTS, "operating_points": G.OPERATING_POINTS,
             "split": {**G.SPLIT, "unit": "hash(model-input vector) % 10 after de-duplication on (vector, label)"},
             "caps": G.CAPS, "anomaly": G.ANOMALY, "context_window_flows": CONTEXT_WINDOW,
             "context_features": CONTEXT, "variants": {"cicids_a": "72 v6 features, leakage fix",
                                                        "cicids_b": "72 + 6 context features, leakage fix"},
             "primary": G.PRIMARY, "min_family_rows_for_claim": G.MIN_FAMILY_ROWS_FOR_CLAIM,
             "frozen_model_sha256": G.frozen_hashes()}
    G.dump(p, proto)
    log.info("protocol frozen (%d frozen files hashed)", len(proto["frozen_model_sha256"]))


def cmd_cicids(variant: str):
    X, lab, fam, vec, days, names, info = load_cicids_v7(with_context=(variant == "b"))
    buckets = G.bucket(vec, "cicids-v7")
    counts = {k: int(v) for k, v in pd.Series(fam).value_counts().items()}
    log.info("CICIDS v7%s: %d rows, %d features, families %s", variant, len(fam), X.shape[1], counts)
    out = RUN / f"cicids_{variant}_results.json"
    folds = {}
    for held in [None] + [f for f in counts if f != "Normal"]:
        name = "all_families_reference" if held is None else f"heldout_{held}"
        folds[name] = G.evaluate(name, X, fam, lab, buckets, held, G.WEIGHTS["cicids"], G.CAPS["cicids"], G.SEED)
        G.dump(out.with_suffix(".partial.json"), folds)
    G.dump(out, {"rows": int(len(fam)), "family_counts": counts, "dedup": info, "features": names, "folds": folds})
    G.check_frozen_unchanged()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "cicids_a", "cicids_b"])
    args = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if args.command != "protocol" and not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    if args.command == "protocol":
        cmd_protocol(args)
    else:
        cmd_cicids(args.command[-1])


if __name__ == "__main__":
    main()
