"""Check that the running Phase 3 API (port 8000) decides network alerts exactly as offline v11j scoring does.

Sends consecutive Java CICFlowMeter flows (renamed to v4 column names) through /predict/batch in time order and
compares, per flow, the API decision (alert, score, decided_by) with V11Shadow scoring of the same rows offline, with
the context features computed over the same slice. Restart the API first: its stream context starts empty then.
Flows are sent in start order. Flows with a 0.0.0.0 address (DHCP) get no v11 score in the API (v4 fallback); offline
they still count in the context, so a few context values near them can differ.
Slices: 3,000 labelled Friday flows (13:38-13:47) and 3,000 flows of the 21 Dec lab capture starting at A1.
Usage (Phase 2 venv): python decider_api_check.py OUT_JSON
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import requests

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
ML = P3.parents[1] / "phase-2" / "sentinel-ai-ml"
for p in (P3, HERE, ML):
    sys.path.insert(0, str(p))
from exporter_parity import IMPROVED_TO_V4  # noqa: E402
from v11_shadow import V11Shadow, default_bundle_dir  # noqa: E402
import generalisation_v7 as V7  # noqa: E402
import generalisation_v9 as V9  # noqa: E402

API = "http://127.0.0.1:8000"
META = {"Flow ID", "Src IP", "Dst IP", "Timestamp", "Label", "_min"}


def friday_slice():
    df = pd.read_csv(ML / "data" / "cicids2017_java" / "friday.csv", skiprows=range(1, 60001), nrows=3000, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    return df.rename(columns=IMPROVED_TO_V4), "ISO"


def lab_slice():
    df = pd.read_csv("D:/lab_20261221/scored/lab_eth.pcap_Flow.csv", low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df = df.rename(columns=IMPROVED_TO_V4)
    t = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    df["Timestamp"] = t.dt.strftime("%Y-%m-%dT%H:%M:%S")
    start = int(np.argmax((t >= "2026-12-21T06:38:01").to_numpy()))
    # Java writes a flow when it ends; the API context, like training, expects flows in start order
    return (df.iloc[start:start + 3000].sort_values("Timestamp", kind="stable").reset_index(drop=True), "ISO")


def check(name, df, sh):
    num = [c for c in df.columns if c not in META]
    flows = []
    for _, r in df.iterrows():
        f = {c: float(r[c]) for c in num if pd.notna(r[c]) and np.isfinite(float(r[c]))}
        flows.append({"features": f, "flow_meta": {"src_ip": r["Src IP"], "dst_ip": r["Dst IP"], "timestamp": r["Timestamp"]}})
    api = []
    for i in range(0, len(flows), 250):
        api += requests.post(API + "/predict/batch", json={"flows": flows[i:i + 250]}, timeout=600).json()["predictions"]
    src, dst = df["Src IP"].astype(str).values, df["Dst IP"].astype(str).values
    sp, dp = df["Source Port"].astype(float).values, df["Destination Port"].astype(float).values
    ts = df["Timestamp"].astype(str).values
    ctx = np.hstack([V7.context_features(src, dst, sp, dp, ts), V9.dst_context(src, dst, dp, ts)])
    recs = [sh.adapt(r) for r in df[list(dict.fromkeys(sh.flow_features + ["Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets"]))].astype(float)
            .replace([np.inf, -np.inf], 0).fillna(0).to_dict("records")]
    M = np.hstack([np.array([[r[c] for c in sh.flow_features] for r in recs]), ctx])
    off = sh.score_matrix(M)["score"]
    a_score = np.array([p["attack_score"] for p in api])
    a_alert = np.array([p["alert"] for p in api])
    dec = Counter(p["decided_by"] for p in api)
    v4_alert = np.array([p["v4_second_opinion"]["alert"] for p in api])
    out = {"flows": len(api), "decided_by": dict(dec), "max_abs_score_diff_vs_offline_v11j": float(np.max(np.abs(a_score - off))),
           "decisions_equal_offline": int((a_alert == (off >= sh.threshold)).sum()),
           "api_alerts": int(a_alert.sum()), "v4_second_opinion_alerts": int(v4_alert.sum())}
    if "Label" in df.columns:
        b = (df["Label"].astype(str) == "BENIGN").to_numpy()
        out["benign_n"] = int(b.sum())
        out["benign_alert_rate_pct"] = {"decision (v11j)": round(100 * a_alert[b].mean(), 3),
                                        "v4 second opinion": round(100 * v4_alert[b].mean(), 3)}
    print(name, out)
    return out


def main():
    sh = V11Shadow(default_bundle_dir(ML))
    health = requests.get(API + "/health", timeout=30).json()
    res = {"network_decider": health.get("network_decider"), "bundle": health.get("v11_shadow", {}).get("bundle"),
           "threshold": sh.threshold, "operating_point": sh.op}
    res["friday_3000"] = check("friday", friday_slice()[0], sh)
    res["lab_20261221_from_A1_3000"] = check("lab", lab_slice()[0], sh)
    Path(sys.argv[1]).write_text(json.dumps(res, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
