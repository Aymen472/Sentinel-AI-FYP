"""Live-path check of the "v11m_combo" decider: a slice of real Java CICFlowMeter flows is sent through the Phase 3 API
(POST /predict/batch, no Elasticsearch write) in start-time order, and the API's combo decisions are compared with the
same combo computed offline on the same slice (v11m scores with context from the slice, beacon v2 on whole time bins,
host escalation E2). Restart the API before each run: the combo state must start empty, as offline.

  python combo_live_check.py lab   [--api http://127.0.0.1:8000] [--start ...] [--end ...]
  python combo_live_check.py friday [--n 3000]
Writes combo_live_check_<name>.json.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import requests

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
ML = P3.parents[1] / "phase-2" / "sentinel-ai-ml"
for p in (P3, HERE, ML):
    sys.path.insert(0, str(p))
import beacon_v2 as B2  # noqa: E402
import host_escalation as E  # noqa: E402
import zero_day_sets as Z  # noqa: E402
from exporter_parity import IMPROVED_TO_V4  # noqa: E402
from lab_rescore import v11_scores  # noqa: E402
from score_sets_v11 import context  # noqa: E402
from v11_shadow import V11Shadow  # noqa: E402
from zero_day_r2_table import rate  # noqa: E402

CAL = json.loads((P3 / "combo_site_calibration.json").read_text(encoding="utf-8"))
META = {"Flow ID", "Src IP", "Dst IP", "Timestamp", "Label", "_t", "attack", "benign", "half", "set", "_file"}


def offline(df):
    thr = CAL["thresholds"]
    v4n = df.rename(columns=IMPROVED_TO_V4)
    sh = V11Shadow(ML / CAL["v11m_bundle"])
    sm = v11_scores(v4n, context(v4n), sh)
    nf = B2.normalise(df)
    cfg = json.loads((ML / CAL["beacon_v2_run"] / "beacon_v2_config.json").read_text(encoding="utf-8"))
    clf = joblib.load(ML / CAL["beacon_v2_run"] / "beacon_v2_hgb.pkl")
    sb = clf.predict_proba(B2.features(nf)[cfg["features"]].to_numpy(dtype="float32"))[:, 1]
    base = (sm >= thr["v11m"]) | (sb > thr["beacon2"])
    low = (sm >= thr["v11m_low"]) | (sb > thr["beacon2_low"])
    al, hosts = E.escalate(df["Src IP"].astype(str).to_numpy(), nf["t"].to_numpy(), base, low, 20, min_frac=0.3)
    return {"v11m": sm, "beacon2": sb, "base": base, "alert": al, "hosts": hosts}


def live(df, api):
    v4n = df.rename(columns=IMPROVED_TO_V4)
    num = [c for c in v4n.columns if c not in META]
    vals = v4n[num].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    ts = df["_t"].dt.strftime("%Y-%m-%dT%H:%M:%S").to_numpy()
    out, lat, wall = [], [], 0.0
    for i in range(0, len(df), 2000):
        flows = [{"features": dict(zip(num, map(float, row))),
                  "flow_meta": {"src_ip": str(s), "dst_ip": str(d), "timestamp": t, "test_run": False}}
                 for row, s, d, t in zip(vals.iloc[i:i + 2000].to_numpy(), df["Src IP"].iloc[i:i + 2000],
                                         df["Dst IP"].iloc[i:i + 2000], ts[i:i + 2000])]
        t0 = time.perf_counter()
        r = requests.post(api + "/predict/batch", json={"flows": flows}, timeout=1800)
        wall += time.perf_counter() - t0
        r.raise_for_status()
        res = r.json()["results"] if "results" in r.json() else r.json()["predictions"]
        out += res
        lat += [x.get("inference_ms", 0.0) for x in res]
    return out, np.asarray(lat), wall


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("which", choices=["lab", "friday"])
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--start", default="2026-12-21T07:50:00")
    ap.add_argument("--end", default="2026-12-21T08:40:00")
    ap.add_argument("--n", type=int, default=3000)
    a = ap.parse_args()
    if a.which == "lab":
        df = Z.load("lab21", usecols=None)
        df = df[(df["_t"] >= pd.Timestamp(a.start)) & (df["_t"] <= pd.Timestamp(a.end))]
    else:
        df = Z.load("cicids_friday", usecols=None)
        df = df[df["_t"].notna()].sort_values("_t", kind="stable").iloc[:a.n]
    df = df[df["_t"].notna()].sort_values("_t", kind="stable").reset_index(drop=True)
    print(a.which, len(df), "flows", df["_t"].min(), df["_t"].max(), flush=True)
    off = offline(df)
    res, lat, wall = live(df, a.api)
    dec = pd.Series([r.get("decided_by") for r in res]).value_counts().to_dict()
    combo = [r.get("combo") or {} for r in res]
    ok = np.array([c.get("status") == "scored" for c in combo])
    lv = np.array([c.get("v11m_score", np.nan) for c in combo], dtype=float)
    lb = np.array([c.get("beacon_v2_score", np.nan) for c in combo], dtype=float)
    la = np.array([bool(r.get("alert")) for r in res])
    lesc = np.array([bool(r.get("escalated")) for r in res])
    ben = df["benign"].to_numpy()
    rep = {"set": a.which, "flows": int(len(df)), "window": [str(df["_t"].min()), str(df["_t"].max())],
           "decided_by": dec, "combo_scored": int(ok.sum()),
           "v11m_score_max_abs_diff": float(np.nanmax(np.abs(lv[ok] - off["v11m"][ok]))) if ok.any() else None,
           "v11m_alert_agreement": float(np.mean((lv[ok] >= CAL["thresholds"]["v11m"]) ==
                                                 (off["v11m"][ok] >= CAL["thresholds"]["v11m"]))),
           "beacon2_alert_agreement": float(np.mean((lb[ok] > CAL["thresholds"]["beacon2"]) ==
                                                    (off["beacon2"][ok] > CAL["thresholds"]["beacon2"]))),
           "combo_alert_agreement": float(np.mean(la[ok] == off["alert"][ok])),
           "alerts_live": int(la.sum()), "alerts_offline": int(off["alert"].sum()), "escalated_live": int(lesc.sum()),
           "benign_fpr_live": rate((la & ben).sum(), ben.sum()), "benign_fpr_offline": rate((off["alert"] & ben).sum(), ben.sum()),
           "latency_ms": {"inference_ms_median": float(np.median(lat)), "inference_ms_p95": float(np.percentile(lat, 95)),
                          "wall_s": round(wall, 1), "flows_per_s": round(len(df) / wall, 1)}}
    if a.which == "lab":
        att = df["attack"].to_numpy()
        rep["attack_flow_recall_live"] = rate((la & att).sum(), att.sum())
        rep["attack_flow_recall_offline"] = rate((off["alert"] & att).sum(), att.sum())
        _, _, ws = Z.lab21_windows()
        for tag, al in (("live", la), ("offline", off["alert"])):
            caught = set()
            for w in ws:
                if w["attack"]:
                    inw = ((df["_t"] >= pd.Timestamp(w["start_utc"])) & (df["_t"] <= pd.Timestamp(w["end_utc"]))).to_numpy()
                    if (inw & att & al).any():
                        caught.add(w["name"].split()[0])
            rep[f"lab_steps_{tag}"] = sorted(caught)
    else:
        rep["attack_flows_in_slice"] = int(df["attack"].sum())
    (HERE / f"combo_live_check_{a.which}.json").write_text(json.dumps(rep, indent=2, default=str), encoding="utf-8")
    print(json.dumps(rep, indent=1, default=str))


if __name__ == "__main__":
    main()
