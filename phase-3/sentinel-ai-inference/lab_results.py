"""Score a lab attack test: match scored flows (score_pcap_java.py output) to the attack timeline.

timeline.json: {"attacker_ip": "192.168.1.20", "victim_ip": "192.168.1.4",
                "windows": [{"name": "baseline", "start_utc": "2026-12-17T09:00:00", "end_utc": "...", "attack": false},
                            {"name": "A1 nmap SYN scan", "start_utc": "...", "end_utc": "...", "attack": true}, ...]}
Per attack window: flows attacker<->victim, alerts, detected yes/no, seconds from window start to first alerting flow start.
Benign windows: alerts among all flows (false-positive rate) and among attacker<->victim flows.
Usage: python lab_results.py <name>_scored.csv timeline.json out.json
Java CICFlowMeter writes flow start times in the capture's clock (UTC in the Docker container).
"""
import json
import sys

import pandas as pd

scored, tl_path, out = sys.argv[1], sys.argv[2], sys.argv[3]
tl = json.load(open(tl_path, encoding="utf-8-sig"))
df = pd.read_csv(scored, low_memory=False)
df["t"] = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
df["alert"] = df["alert"].astype(str).str.lower() == "true"
a, v = tl["attacker_ip"], tl["victim_ip"]
pair = ((df["Src IP"] == a) & (df["Dst IP"] == v)) | ((df["Src IP"] == v) & (df["Dst IP"] == a))
res = []
for w in tl["windows"]:
    s, e = pd.Timestamp(w["start_utc"]), pd.Timestamp(w["end_utc"])
    inw = (df["t"] >= s) & (df["t"] <= e)
    sub, subp = df[inw], df[inw & pair]
    r = {"name": w["name"], "attack": bool(w["attack"]), "flows_all": int(len(sub)), "alerts_all": int(sub["alert"].sum()),
         "flows_attacker_victim": int(len(subp)), "alerts_attacker_victim": int(subp["alert"].sum())}
    if w["attack"]:
        first = subp[subp["alert"]]["t"].min()
        r["detected"] = bool(subp["alert"].any())
        r["seconds_to_first_alert"] = None if pd.isna(first) else round((first - s).total_seconds(), 1)
    else:
        r["false_positive_rate_all"] = round(r["alerts_all"] / max(1, r["flows_all"]), 4)
    res.append(r)
summary = {"attacks_detected": sum(1 for r in res if r.get("detected")), "attacks_total": sum(1 for r in res if r["attack"]),
           "windows": res, "source": scored}
json.dump(summary, open(out, "w", encoding="utf-8"), indent=2)
print(json.dumps(summary, indent=2))
