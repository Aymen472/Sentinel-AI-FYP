"""Phase 2 v9 (RESEARCH ONLY - nothing deployed; frozen v4 / UNSW v3 / Phase 4 models untouched).

Goal: make unseen-family detection (PortScan above all) robust to attacks spread over many source IPs.

v8 showed the v7 step-2 context features lean on "one attacker host": spreading attack flows over 10..unique fake
sources dropped unseen PortScan from 84% to 17-44% at 1% FPR. v9 adds DESTINATION-side context, computed per target
host over its own last W=100 flows (time order, same day):
  dctx_n            flows seen to this dst in the window (<= W)
  dctx_dports       distinct destination ports among them     (a scan touches many ports, whatever the source)
  dctx_srcs         distinct source IPs among them
  dctx_same_dport   share of them that hit this flow's dst port
  dctx_log_span_s   log1p(seconds covered by the window)       (rate of traffic to this host)

Variants (each: LOFO over CICIDS2017 families + the v8 multi-source perturbation scored with the SAME thresholds):
  c  = v7 step 2 features (72 flow + 6 v7 context) + 5 dst-context
  d  = 72 flow + dst-side v7 counts only (ctx_dst, ctx_dst_sport) + 5 dst-context  (no source-keyed counts)
Split/dedup exactly as v7 (hash of the model-input vector after de-duplication on (vector, label)).
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

import generalisation_v6 as G
import generalisation_v7 as V7
from generalisation_v8 import SOURCES_K, fake_sources

ROOT = G.ROOT
RUN = Path(os.environ.get("GEN_V9_RUN", ROOT / "runs" / "generalisation_v9"))
G.RUN = RUN
V7.RUN = RUN
G.OPERATING_POINTS = V7.G.OPERATING_POINTS
W = 100
DCTX = ["dctx_n", "dctx_dports", "dctx_srcs", "dctx_same_dport", "dctx_log_span_s"]
V7_KEEP = {"c": [0, 1, 2, 3, 4, 5], "d": [1, 3]}  # indices into V7.CONTEXT
log = logging.getLogger("gen_v9")


def _codes(*a):
    return pd.factorize(pd.Series(list(zip(*a))) if len(a) > 1 else pd.Series(a[0]))[0].astype(np.int64)


def dst_context(src, dst, dport, ts):
    """Per-destination sliding window (its own last W flows, inclusive of the current one)."""
    t = pd.to_datetime(pd.Series(ts), format="ISO8601", errors="coerce")
    tn = t.astype("int64").to_numpy() / 1e9
    tn = np.where(t.isna().to_numpy(), np.nan, tn)
    order = np.lexsort((np.arange(len(dst)), np.nan_to_num(tn, nan=np.inf), _codes(dst)))  # by dst, then time
    g = _codes(dst)[order]
    p = np.arange(len(order))
    gstart = np.r_[0, np.flatnonzero(np.diff(g)) + 1]
    gpos = p - np.repeat(gstart, np.diff(np.r_[gstart, len(g)]))
    wcnt = np.minimum(gpos + 1, W)
    lo = p - (wcnt - 1)
    out = {}
    for name, item in (("dports", _codes(dst, dport)[order]), ("srcs", _codes(dst, src)[order])):
        prev = pd.Series(p).groupby(item).shift(1).fillna(-1).to_numpy().astype(np.int64)
        distinct = np.zeros(len(p), np.float32)
        same = np.zeros(len(p), np.float32)
        for k in range(W):
            ok = gpos >= k
            j = np.where(ok, p - k, 0)
            distinct += ok & (prev[j] < lo)
            if name == "dports":
                same += ok & (item[j] == item)
        out[name] = distinct
        if name == "dports":
            out["same"] = same / wcnt
    tt = tn[order]
    span = np.nan_to_num(tt - tt[lo], nan=0.0)
    M = np.column_stack([wcnt, out["dports"], out["srcs"], out["same"], np.log1p(np.maximum(span, 0))]).astype("float32")
    res = np.empty_like(M)
    res[order] = M
    return res


def load_v9(variant):
    import train_cicids_lodo_v5_candidate as V5
    cols = G.cicids_features()
    rng = np.random.default_rng(G.SEED + 9)
    keep_ctx = V7_KEEP[variant]
    Xs, labs = [], []
    alts = {k: [] for k in SOURCES_K}
    for day in G.CICIDS_DAYS:
        raw = pd.read_csv(G.DATA / "cicids2017_improved" / f"{day}.csv", low_memory=False)
        raw.columns = raw.columns.str.strip()
        src = raw["Src IP"].astype(str).to_numpy()
        dst = raw["Dst IP"].astype(str).to_numpy()
        sp, dp, ts = raw["Src Port"].to_numpy(), raw["Dst Port"].to_numpy(), raw["Timestamp"].astype(str)
        is_att = raw["Label"].astype(str).str.strip().to_numpy() != "BENIGN"

        def ctx_of(s):
            return np.hstack([V7.context_features(s, dst, sp, dp, ts)[:, keep_ctx], dst_context(s, dst, dp, ts)])
        ctx = ctx_of(src)
        ctx_alt = {}
        for k in SOURCES_K:
            s2 = src.copy()
            s2[is_att] = fake_sources(int(is_att.sum()), k, rng)
            ctx_alt[k] = ctx_of(s2)
        raw = raw.rename(columns=V5.IMPROVED_TO_V4)
        label = raw["Label"].astype(str).str.strip()
        X = raw[cols].apply(pd.to_numeric, errors="coerce").to_numpy(dtype="float64")
        keep = np.isfinite(X).all(axis=1) & ~label.str.contains("Attempted", case=False).to_numpy()
        X = X[keep].astype("float32")
        Xs.append(np.hstack([X, ctx[keep]]))
        for k in SOURCES_K:
            alts[k].append(np.hstack([X, ctx_alt[k][keep]]))
        labs.append(label.to_numpy()[keep])
        log.info("v9%s: loaded %s %d rows", variant, day, int(keep.sum()))
        del raw
    X = np.vstack(Xs)
    lab = np.concatenate(labs).astype(object)
    fam = np.array(["Normal" if l == "BENIGN" else G.CICIDS_FAMILY[l] for l in lab], dtype=object)
    vec = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    lab_code = pd.factorize(lab)[0].astype(np.uint64)
    first = ~pd.Series(vec ^ (lab_code * np.uint64(0x9E3779B97F4A7C15))).duplicated().to_numpy()
    alt = {f"sources_{k}": np.vstack(v)[first] for k, v in alts.items()}
    names = cols + [V7.CONTEXT[i] for i in keep_ctx] + DCTX
    info = {"rows_before_dedup": int(len(lab)), "rows_after_dedup": int(first.sum())}
    log.info("v9%s dedup: %s", variant, info)
    return X[first], lab[first], fam[first], vec[first], alt, names, info


def cmd_variant(variant):
    X, lab, fam, vec, alt, names, info = load_v9(variant)
    ben = fam == "Normal"
    changed = {k: int((XA[ben] != X[ben]).any(axis=1).sum()) for k, XA in alt.items()}
    log.info("v9%s: benign rows whose context changed under multi-source: %s of %d", variant, changed, int(ben.sum()))
    buckets = G.bucket(vec, "cicids-v9")
    counts = {k: int(v) for k, v in pd.Series(fam).value_counts().items()}
    log.info("v9%s: %d rows, %d features, families %s", variant, len(fam), X.shape[1], counts)
    out = RUN / f"cicids_{variant}_results.json"
    folds = {}
    for held in [None] + [f for f in counts if f != "Normal"]:
        name = "all_families_reference" if held is None else f"heldout_{held}"
        folds[name] = G.evaluate(name, X, fam, lab, buckets, held, G.WEIGHTS["cicids"], G.CAPS["cicids"], G.SEED,
                                 alt_X=alt)
        G.dump(out.with_suffix(".partial.json"), folds)
    G.dump(out, {"rows": int(len(fam)), "family_counts": counts, "dedup": info, "features": names,
                 "benign_rows_changed_multisource": changed, "sources_k": [str(k) for k in SOURCES_K],
                 "folds": folds, "complete": True})
    G.check_frozen_unchanged()


def cmd_protocol(args):
    p = RUN / "protocol.json"
    if p.exists():
        raise SystemExit("protocol.json already frozen")
    G.dump(p, {"frozen_at_utc": datetime.now(timezone.utc).isoformat(),
               "status": "RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched",
               "informed_by": "v8 multi-source result (not blind)", "window_flows_per_dst": W,
               "dst_context_features": DCTX,
               "variants": {"c": "72 flow + 6 v7 context + 5 dst-context",
                            "d": "72 flow + v7 ctx_dst, ctx_dst_sport + 5 dst-context (no source-keyed counts)"},
               "multisource": "attack Src IP replaced per flow by one of K fake sources (198.18.0.0/15) at test time; "
                              "all context recomputed; benign FPR re-measured per variant with unchanged thresholds",
               "k": [str(k) for k in SOURCES_K], "split": "hash(model-input vector) % 10 after dedup on (vector, label)",
               "seed": G.SEED, "operating_points": G.OPERATING_POINTS, "hybrid_weights": G.WEIGHTS,
               "frozen_model_sha256": G.frozen_hashes()})
    log.info("v9 protocol frozen")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["protocol", "selftest", "c", "d"])
    args = ap.parse_args()
    RUN.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(RUN / "run.log", encoding="utf-8")])
    if args.command == "protocol":
        return cmd_protocol(args)
    if args.command == "selftest":
        return selftest()
    if not (RUN / "protocol.json").exists():
        raise SystemExit("run `protocol` first")
    cmd_variant(args.command)


def selftest():
    """Brute-force check of dst_context on a small random stream."""
    rng = np.random.default_rng(0)
    n = 3000
    dst = rng.choice(["a", "b", "c"], n)
    src = rng.choice([f"s{i}" for i in range(40)], n)
    dport = rng.integers(0, 300, n)
    ts = pd.Series(pd.Timestamp("2017-07-03") + pd.to_timedelta(np.sort(rng.integers(0, 10_000, n)), unit="s"))
    ts = ts.dt.strftime("%Y-%m-%dT%H:%M:%S").to_numpy()
    perm = rng.permutation(n)  # rows not in time order, like the CSVs
    M = dst_context(src[perm], dst[perm], dport[perm], ts[perm])
    t = pd.to_datetime(pd.Series(ts[perm])).astype("int64").to_numpy() / 1e9
    for i in rng.choice(n, 200, replace=False):
        same = np.flatnonzero(dst[perm] == dst[perm][i])
        same = same[np.lexsort((same, t[same]))]
        k = int(np.flatnonzero(same == i)[0])
        win = same[max(0, k - W + 1):k + 1]
        exp = [len(win), len(set(dport[perm][win])), len(set(src[perm][win])),
               float(np.mean(dport[perm][win] == dport[perm][i])), np.log1p(t[i] - t[win[0]])]
        assert np.allclose(M[i], exp, atol=1e-4), (i, M[i], exp)
    log.info("selftest ok")


if __name__ == "__main__":
    main()
