"""Send a real capture of this network, turned into flows by the Java CICFlowMeter, through the LIVE path.

pcap (pktmon) -> pcap_wifi_to_eth.py -> Java CICFlowMeter (score_pcap_java.py or Docker) -> this script ->
live_flow_receiver (port 8001) -> Phase 3 API (decider: v11j java5, v4 second opinion) -> ES sentinel-ml-alerts.
Flows are sent in start-time order (the v11 stream context expects that) with their real start time as @timestamp,
test_run=false and dataset "live_wifi_java_cicflowmeter", so the dashboard counts them as live traffic.
Usage (Phase 2 venv): python post_java_flows_live.py FLOW_CSV CAPTURE_NAME [--receiver http://127.0.0.1:8001]
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path

import pandas as pd
import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "parity"))
from exporter_parity import IMPROVED_TO_V4  # noqa: E402

DATASET = "live_wifi_java_cicflowmeter"
META = {"Flow ID", "Src IP", "Dst IP", "Timestamp", "Label"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("flow_csv")
    ap.add_argument("capture_name")
    ap.add_argument("--receiver", default="http://127.0.0.1:8001")
    ap.add_argument("--batch", type=int, default=500)
    a = ap.parse_args()

    df = pd.read_csv(a.flow_csv, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df = df.rename(columns=IMPROVED_TO_V4)
    t = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")  # Java: capture clock, UTC
    df = df.assign(_t=t).dropna(subset=["_t"]).sort_values("_t", kind="stable").reset_index(drop=True)
    num = [c for c in df.columns if c not in META and c != "_t"]
    decided, alerts, sent = Counter(), Counter(), 0
    for i in range(0, len(df), a.batch):
        chunk = df.iloc[i:i + a.batch]
        flows = []
        for _, r in chunk.iterrows():
            feats = {}
            for c in num:
                v = pd.to_numeric(r[c], errors="coerce")
                feats[c] = float(v) if v is not None and not (isinstance(v, float) and not math.isfinite(v)) and pd.notna(v) else 0.0
            ts = r["_t"].strftime("%Y-%m-%dT%H:%M:%S") + "Z"
            flows.append({"source_ip": str(r["Src IP"]), "destination_ip": str(r["Dst IP"]), "flow_start": ts,
                          "timestamp": ts, "dataset_timestamp": ts, "flow_id": str(r["Flow ID"]) + "@" + ts,
                          "capture_file": a.capture_name, "dataset": DATASET, "test_run": False, "features": feats})
        resp = requests.post(a.receiver + "/flows", json={"flows": flows}, timeout=900)
        resp.raise_for_status()
        for item in resp.json().get("results", []):
            decided[str(item.get("status"))] += 1
            alerts[bool(item.get("alert"))] += 1
        sent += len(flows)
        print(f"sent {sent}/{len(df)}", flush=True)
    print(json.dumps({"capture": a.capture_name, "flows_sent": sent, "alerts": alerts.get(True, 0), "status": dict(decided),
                      "first_flow_utc": str(df["_t"].min()), "last_flow_utc": str(df["_t"].max())}, indent=2))


if __name__ == "__main__":
    main()
