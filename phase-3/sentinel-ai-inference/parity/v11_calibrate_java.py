"""Exporter-native thresholds for v11j: choose them on benign Java CICFlowMeter flows, then test them unchanged on Friday.

Why: the v11j thresholds were set on CSV rows, and on Java flows the 1% setting gave 9-10% FPR.
Calibration sources (each is optional; a missing one is reported as missing):
  monday    CICIDS2017 Monday-WorkingHours.pcap via the Java exporter. Same network as Friday, another day, benign only
            according to CIC. A fixed half of the flows (hash of Flow ID) sets the threshold, the other half checks it.
  cse2018   benign flows of one CSE-CIC-IDS2018 host (15-02-2018). ANOTHER NETWORK: cross-network sanity check only.
Test: the labelled Friday Java flows (same labels and context as v11_friday_java_eval.py). Friday scores are never used
to choose a threshold. Friday was used earlier to diagnose the exporter, so it is not a fully independent test day.
The primary result is bundle_monthu (Friday not in training). bundle_all saw all five days in training, Monday included,
so its Monday and Friday numbers are optimistic. bundle_monthu also saw Monday CSV rows in training.
Frozen v4 is not used. Output: parity/v11_calibrate_java.json; scores are cached in parity/_cal_cache (local only).
Run: phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe phase-3\\sentinel-ai-inference\\parity\\v11_calibrate_java.py
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

import v11_friday_java_eval as E
import java_cicflowmeter_parity_v3_cse2018 as C18
from exporter_parity import IMPROVED_TO_V4
from v11_shadow import V11Shadow

G, V7, V9, HERE, ML = E.G, E.V7, E.V9, E.HERE, E.ML
# Interim runs on a partial download: V11_MONDAY_CSV = Java CSV of a capture prefix, V11_MONDAY_END = its last packet
# time (UTC). Flows that start less than 150 s before the end may be cut off and are left out.
MONDAY_CSV = Path(os.environ.get("V11_MONDAY_CSV",
                                 HERE / "java_cfm_out_monday_full" / "Monday-WorkingHours.merged_Flow.csv"))
MONDAY_END = os.environ.get("V11_MONDAY_END", "")
CACHE = HERE / "_cal_cache"
OUT = HERE / ("v11_calibrate_java_interim.json" if MONDAY_END else "v11_calibrate_java.json")
RUN = "cicids_v11j_live"
BUNDLES = ("bundle_monthu", "bundle_all")
RATES = {"java1": 0.01, "java2": 0.02, "java5": 0.05}
SALT = np.uint64(20261220)


def load(csv):
    j = pd.read_csv(csv, low_memory=False)
    j.columns = [c.strip() for c in j.columns]
    j = j.rename(columns=IMPROVED_TO_V4)
    j["_t"] = pd.to_datetime(j["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    j = j.dropna(subset=["_t"]).reset_index(drop=True)
    j["_min"] = j["_t"].dt.floor("min")
    return j


def matrix(j):
    """Adapter + stream context on the WHOLE stream, exactly as in v11_friday_java_eval.py."""
    ts = j["_t"].dt.strftime("%Y-%m-%dT%H:%M:%S").astype(str)
    src, dst = j["Src IP"].astype(str).to_numpy(), j["Dst IP"].astype(str).to_numpy()
    num = lambda c: pd.to_numeric(j[c], errors="coerce").fillna(0.0).astype("float64")  # noqa: E731
    sp, dp = num("Source Port").to_numpy(), num("Destination Port").to_numpy()
    ctx = np.hstack([V7.context_features(src, dst, sp, dp, ts), V9.dst_context(src, dst, dp, ts)])
    f, b = num("Total Fwd Packets"), num("Total Backward Packets")
    tot = (f + b).replace(0, np.nan)
    a = j[G.cicids_features()].apply(pd.to_numeric, errors="coerce").astype("float64")
    a["Subflow Fwd Bytes"] = (num("Total Length of Fwd Packets") / tot).fillna(0.0)
    a["Subflow Bwd Bytes"] = (num("Total Length of Bwd Packets") / tot).fillna(0.0)
    a["Down/Up Ratio"] = (b / f.replace(0, np.nan)).fillna(0.0)
    X = a.to_numpy()
    return np.hstack([X, ctx]), np.isfinite(X).all(axis=1)


def split_half(flow_id):
    h = pd.util.hash_pandas_object(pd.Series(flow_id).astype(str), index=False).to_numpy()
    return ((h ^ SALT) * np.uint64(0x9E3779B97F4A7C15) >> np.uint64(63)).astype(int)


def day(name, csv, labeller):
    """Scores, labels and Flow IDs of one stream (cached per input file and bundle version)."""
    sums = [json.loads((ML / "runs" / RUN / b / "SHA256SUMS.json").read_text(encoding="utf-8")) for b in BUNDLES]
    st = csv.stat()
    key = json.dumps([st.st_size, int(st.st_mtime), sums], sort_keys=True)
    f = CACHE / f"{name}.npz"
    if f.exists():
        z = np.load(f, allow_pickle=False)
        if str(z["key"]) == key:
            return {k: z[k] for k in z.files}
    j = load(csv)
    fam = labeller(j)
    M, ok = matrix(j)
    keep = ok & (fam != "")
    d = {"key": np.array(key), "fam": fam[keep].astype("U16"), "fid": j["Flow ID"].astype(str).to_numpy()[keep].astype("U64"),
         "java_flows": np.array(len(j)), "non_finite": np.array(int((~ok).sum()))}
    for b in BUNDLES:
        d[b] = V11Shadow(ML / "runs" / RUN / b).score_matrix(M[keep])["score"]
        print(name, b, "scored", int(keep.sum()), flush=True)
    CACHE.mkdir(exist_ok=True)
    np.savez_compressed(f, **d)
    return d


def friday_labels(j):
    fam = E.label_java(j)
    return np.where(np.isin(fam, ["Normal", "PortScan", "DDoS", "Botnet"]), fam, "").astype(object)


def cse_labels(j):
    """Benign flows only, labels via the v3 parity matching (official 2018 CSV); attacks and unmatched flows left out."""
    ref = C18.load_ref()
    jj = j.assign(_row=np.arange(len(j)))
    ju = set(C18.keyed_unique(jj)["_k"])
    shift = max((len(set(C18.keyed_unique(ref, h)["_k"]) & ju), h) for h in range(-12, 13))[1]
    m = C18.rank_pairs(jj, ref, shift)
    lab = m["Label_r" if "Label_r" in m else "Label"].astype(str).str.strip().str.upper()
    fam = np.full(len(j), "", dtype=object)
    fam[m["_row"].to_numpy()[(lab == "BENIGN").to_numpy()]] = "Normal"
    return fam


def monday_labels(j):
    fam = np.full(len(j), "Normal", dtype=object)  # CIC: Monday is benign only
    if MONDAY_END:
        fam[(j["_t"] > pd.Timestamp(MONDAY_END) - pd.Timedelta(seconds=150)).to_numpy()] = ""
    return fam


def fpr(score, t):
    k, n = int((score >= t).sum()), len(score)
    return {"fp": k, "n": n, "fpr": k / max(n, 1), "wilson95": G.wilson(k, n)}


def main():
    fri = day("friday", E.JAVA_CSV, friday_labels)
    sources = {"monday": (MONDAY_CSV, monday_labels),
               "cse2018": (C18.JAVA_CSV, cse_labels)}
    rep = {"generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "run": RUN,
           "rule": "threshold = benign quantile on the calibration half only; Friday never used to choose it",
           "primary": "bundle_monthu calibrated on monday",
           "monday_prefix_end_utc": MONDAY_END or None, "friday_flows": len(fri["fam"]),
           "csv_thresholds": {}, "calibration": {}}
    for b in BUNDLES:
        cfg = json.loads((ML / "runs" / RUN / b / "v11_config.json").read_text(encoding="utf-8"))
        rep["csv_thresholds"][b] = {op: E.rates(fri[b], t, fri["fam"]) for op, t in cfg["thresholds"].items()}
    for name, (csv, lab) in sources.items():
        if not csv.is_file():
            rep["calibration"][name] = {"missing": str(csv.name)}
            continue
        d = day(name, csv, lab)
        half = split_half(d["fid"])
        res = {"java_flows": int(d["java_flows"]), "benign_flows_used": len(half),
               "calibration_flows": int((half == 0).sum()), "check_flows": int((half == 1).sum())}
        for b in BUNDLES:
            cal, chk = d[b][half == 0], d[b][half == 1]
            res[b] = {}
            for op, r in RATES.items():
                t = float(G.threshold_at_fpr(cal, r))
                res[b][op] = {"threshold": t, "calibration_half": fpr(cal, t), "check_half": fpr(chk, t),
                              "friday": E.rates(fri[b], t, fri["fam"])}
                q = res[b][op]
                print(name, b, op, "thr %.5f" % t, "check FPR %.3f%%" % (100 * q["check_half"]["fpr"]),
                      "| Friday FPR %.3f%%" % (100 * q["friday"]["fpr"]),
                      {f: round(v["recall"], 4) for f, v in q["friday"]["families"].items()}, flush=True)
        rep["calibration"][name] = res
    OUT.write_text(json.dumps(rep, indent=2, default=float), encoding="utf-8")
    print("wrote", OUT)


if __name__ == "__main__":
    sys.exit(main())
