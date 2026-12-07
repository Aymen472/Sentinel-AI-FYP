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


# ---------------------------------------------------------------------------------------------- step 4: cross-dataset
CROSS_V7 = ["log_duration_s", "fwd_pkts", "bwd_pkts", "fwd_bytes_hdr", "bwd_bytes_hdr", "fwd_mean_size_hdr",
            "bwd_mean_size_hdr", "is_tcp", "is_udp", "pkt_share_fwd", "byte_share_fwd", "no_bwd_pkts",
            "ct_src", "ct_dst", "ct_src_dport", "ct_dst_sport", "ct_src_dst"]
CALIB_FRACS = [0.01, 0.05]


def _cross_block(dur_s, fp, bp, fb, bb, tcp, udp, ctx5):
    tot_p, tot_b = fp + bp, fb + bb
    with np.errstate(divide="ignore", invalid="ignore"):
        ps = np.where(tot_p > 0, fp / tot_p, 0.5)
        bs = np.where(tot_b > 0, fb / tot_b, 0.5)
        fm = np.where(fp > 0, fb / fp, 0.0)
        bm = np.where(bp > 0, bb / bp, 0.0)
    return np.column_stack([np.log1p(np.clip(dur_s, 0, None)), fp, bp, fb, bb, fm, bm, tcp.astype(float),
                            udp.astype(float), ps, bs, (bp == 0).astype(float), ctx5]).astype("float64")


def cross_cicids():
    Xs, fams = [], []
    for day in G.CICIDS_DAYS:
        raw = pd.read_csv(G.DATA / "cicids2017_improved" / f"{day}.csv", low_memory=False)
        raw.columns = raw.columns.str.strip()
        ctx = context_features(raw["Src IP"].astype(str).to_numpy(), raw["Dst IP"].astype(str).to_numpy(),
                               raw["Src Port"].to_numpy(), raw["Dst Port"].to_numpy(), raw["Timestamp"].astype(str))
        n = lambda c: pd.to_numeric(raw[c], errors="coerce").to_numpy(dtype="float64")  # noqa: E731
        fp, bp = n("Total Fwd Packet"), n("Total Bwd packets")
        # header-inclusive bytes, to match UNSW-NB15 (Argus) sbytes/dbytes
        fb = n("Total Length of Fwd Packet") + n("Fwd Header Length")
        bb = n("Total Length of Bwd Packet") + n("Bwd Header Length")
        proto = n("Protocol")
        X = _cross_block(n("Flow Duration") / 1e6, fp, bp, fb, bb, proto == 6, proto == 17, ctx[:, :5])
        lab = raw["Label"].astype(str).str.strip()
        keep = np.isfinite(X).all(axis=1) & ~lab.str.contains("Attempted", case=False).to_numpy()
        Xs.append(X[keep])
        fams.append(np.array(["Normal" if l == "BENIGN" else G.CICIDS_FAMILY[l] for l in lab.to_numpy()[keep]],
                             dtype=object))
        log.info("cross: loaded %s %d rows", day, int(keep.sum()))
        del raw
    return np.vstack(Xs), np.concatenate(fams)


def cross_unsw():
    raw = pd.read_csv(G.DATA / "raw_unsw_north" / "UNSW-NB15_4.csv", header=None, names=G.UNSW_RAW_COLUMNS,
                      low_memory=False)
    n = lambda c: pd.to_numeric(raw[c], errors="coerce").fillna(0).to_numpy(dtype="float64")  # noqa: E731
    proto = raw["proto"].astype(str).str.strip().str.lower().to_numpy()
    cat = raw["attack_cat"].fillna("Normal").astype(str).str.strip().replace({"": "Normal", "Backdoors": "Backdoor"})
    fam = np.where(raw["label"].astype(int).to_numpy() == 0, "Normal", cat).astype(object)
    ctx5 = np.column_stack([n("ct_src_ltm"), n("ct_dst_ltm"), n("ct_src_dport_ltm"), n("ct_dst_sport_ltm"),
                            n("ct_dst_src_ltm")])
    return _cross_block(n("dur"), n("Spkts"), n("Dpkts"), n("sbytes"), n("dbytes"), proto == "tcp", proto == "udp",
                        ctx5), fam


def cmd_cross(args):
    p = RUN / "protocol_step4.json"
    if not p.exists():
        G.dump(p, {"frozen_at_utc": datetime.now(timezone.utc).isoformat(), "features": CROSS_V7,
                   "changes_vs_v6_cross": ["header-inclusive byte counts on CICIDS (payload + header length) to match "
                                           "UNSW Argus bytes", "5 connection-context counts (UNSW ct_*_ltm vs v7 "
                                           "ctx_* over the last 100 flows)", "calibration on 1% and 5% of target benign"],
                   "unchanged": "hybrid weights, caps, anomaly layer, operating points, seed"})
    rng = np.random.default_rng(G.SEED)
    Xc, fc = cross_cicids()
    Xu, fu = cross_unsw()
    data = {"cicids": (Xc, fc), "unsw": (Xu, fu)}
    results = {"features": CROSS_V7}
    for src, dst in (("cicids", "unsw"), ("unsw", "cicids")):
        Xs, fs = data[src]
        Xt, ft = data[dst]
        caps = G.CAPS[src]
        ben_all = np.flatnonzero(fs == "Normal")
        is_val = rng.random(len(ben_all)) < 0.2
        tr = [G.cap_idx(ben_all[~is_val], caps["benign_train"], rng)]
        for f in sorted(set(fs[fs != "Normal"])):
            tr.append(G.cap_idx(np.flatnonzero(fs == f), caps["attack_train_per_label"], rng))
        tr = np.sort(np.concatenate(tr))
        val_ben = G.cap_idx(ben_all[is_val], caps["benign_val"], rng)
        norm = G.RobustNorm().fit(Xs[tr][fs[tr] == "Normal"])
        y = (fs[tr] != "Normal").astype(int)
        hyb = G.Hybrid(G.WEIGHTS[src], G.SEED).fit(norm(Xs[tr]), y)
        an = G.Anomaly(G.SEED).fit(norm(Xs[tr][y == 0]), norm(Xs[val_ben]))
        ben_t = np.flatnonzero(ft == "Normal")
        # one fixed evaluation pool: 5% of target benign reserved for calibration (1% is a subset), rest for test
        perm = rng.permutation(ben_t)
        n5 = int(round(0.05 * len(ben_t)))
        cal_pool, test_pool = perm[:n5], perm[n5:]
        te_ben = G.cap_idx(test_pool, caps["benign_test"], rng)
        te = {f: G.cap_idx(np.flatnonzero(ft == f), caps["attack_test_per_family"], rng)
              for f in sorted(set(ft[ft != "Normal"]))}
        direction = {}
        modes = [("unseen", None)] + [(f"adapted_{int(fr * 100)}pct_target_benign", fr) for fr in CALIB_FRACS]
        for mode, fr in modes:
            if fr is None:
                nz, cal_rows = norm, None
                sb, _ = hyb.score(norm(Xs[val_ben]))
                ab, _ = an.score(norm(Xs[val_ben]))
            else:
                cal_rows = cal_pool[: int(round(fr * len(ben_t)))]
                nz = G.RobustNorm().fit(Xt[cal_rows])
                sb, _ = hyb.score(nz(Xt[cal_rows]))
                ab, _ = an.score(nz(Xt[cal_rows]))
            s_tb, _ = hyb.score(nz(Xt[te_ben]))
            a_tb, _ = an.score(nz(Xt[te_ben]))
            fam_sc = {f: (hyb.score(nz(Xt[i]))[0], an.score(nz(Xt[i]))[0]) for f, i in te.items() if len(i)}
            all_s = np.concatenate([v[0] for v in fam_sc.values()])
            all_a = np.concatenate([v[1] for v in fam_sc.values()])
            mres = {"threshold_rows": int(len(sb)), "test_benign_rows": int(len(te_ben)),
                    "auroc_supervised_all_attacks": G.auroc(all_s, s_tb), "auroc_anomaly_all_attacks": G.auroc(all_a, a_tb),
                    "ops": {}}
            for op, cfg in G.OPERATING_POINTS.items():
                ts_only = G.threshold_at_fpr(sb, cfg["total_fpr"])
                ts, ta = G.fused_thresholds(sb, ab, cfg["total_fpr"], cfg["anomaly_fpr"])
                res = {}
                for path in ("supervised_only", "fused"):
                    dec_b = (s_tb >= ts_only) if path == "supervised_only" else ((s_tb >= ts) | (a_tb >= ta))
                    fpr = float(dec_b.mean())
                    fams = {}
                    for f, (s, a) in fam_sc.items():
                        dec = (s >= ts_only) if path == "supervised_only" else ((s >= ts) | (a >= ta))
                        fams[f] = {"recall": float(dec.mean()), "n": int(len(s)), "tp": int(dec.sum())}
                    tp = sum(v["tp"] for v in fams.values())
                    n_att = sum(v["n"] for v in fams.values())
                    res[path] = {"fpr": fpr, "fp": int(dec_b.sum()), "fpr_ci95": G.wilson(int(dec_b.sum()), len(dec_b)),
                                 "pooled_attack_recall": tp / max(n_att, 1), "families": fams}
                mres["ops"][op] = res
            direction[mode] = mres
        results[f"{src}->{dst}"] = {"train_rows": int(len(tr)), "train_attack_rows": int(y.sum()), **direction}
        G.dump(RUN / "cross_results.json", results)
    G.check_frozen_unchanged()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "cicids_a", "cicids_b", "cross"])
    args = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if args.command != "protocol" and not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    if args.command == "protocol":
        cmd_protocol(args)
    elif args.command == "cross":
        cmd_cross(args)
    else:
        cmd_cicids(args.command[-1])


if __name__ == "__main__":
    main()
