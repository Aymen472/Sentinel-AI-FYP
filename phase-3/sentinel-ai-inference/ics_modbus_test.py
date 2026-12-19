"""Zero-shot check: does the frozen Phase 2 hybrid v4 notice attacks inside Modbus/TCP SCADA traffic?

Data: Lemay & Fernandez, CSET 2016 (github.com/antoine-lemay/Modbus_dataset), 8 captures with one label per packet.
Steps: official Java CICFlowMeter (Docker, offline) -> "subflow" exporter adapter -> frozen v4 score. A flow is
malicious if at least one of its packets is labelled 1. Nothing is trained or tuned on this data.

Run (Phase 2 team venv): python ics_modbus_test.py            (extract + score)
                         python ics_modbus_test.py --reuse    (score again from the saved flow CSVs)
"""
import argparse
import json
import struct
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DATA = ROOT / "phase-2" / "sentinel-ai-ml" / "data" / "ics_modbus_lemay2016"
ap = argparse.ArgumentParser()
ap.add_argument("--reuse", action="store_true")
args = ap.parse_args()
sys.path[:0] = [str(HERE), str(HERE / "parity")]
sys.argv = [sys.argv[0], "unused.csv", "unused.json"]  # the parity module reads argv at import

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import java_cicflowmeter_parity_v2 as p2  # noqa: E402
from cicflowmeter_adapter import adapt  # noqa: E402
from exporter_parity import IMPROVED_TO_V4  # noqa: E402

IP = "{0[0]}.{0[1]}.{0[2]}.{0[3]}".format


def packets(pcap: Path):
    """(number, time, key, forward 5-tuple) for TCP/UDP over IPv4; number counts every packet, as the labels do."""
    b = pcap.read_bytes()
    assert b[:4] == b"\xd4\xc3\xb2\xa1" and struct.unpack("<I", b[20:24])[0] == 1, "expected little-endian Ethernet pcap"
    o, n = 24, 0
    while o + 16 <= len(b):
        s, us, cap, _ = struct.unpack("<4I", b[o:o + 16])
        f = b[o + 16:o + 16 + cap]
        o, n = o + 16 + cap, n + 1
        t = None
        if len(f) >= 34 and f[12:14] == b"\x08\x00" and f[23] in (6, 17):
            h = 14 + (f[14] & 15) * 4
            if len(f) >= h + 4 and not struct.unpack(">H", f[20:22])[0] & 0x1FFF:
                sp, dp = struct.unpack(">HH", f[h:h + 4])
                t = (IP(f[26:30]), sp, IP(f[30:34]), dp, f[23])
        yield n, s + us / 1e6, t


def rate(a, b):
    return round(a / b, 4) if b else None


def wilson(k, n, z=1.96):
    if not n:
        return None
    p, d = k / n, 1 + z * z / n
    c, w = p + z * z / (2 * n), z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5
    return [round(max(0.0, (c - w) / d), 4), round(min(1.0, (c + w) / d), 4)]


out = DATA / "flows"
out.mkdir(exist_ok=True)
caps = sorted(DATA.glob("*.pcap"))
if not args.reuse:
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--memory", "1200m", "-e", "JAVA_TOOL_OPTIONS=-Xmx800m",
                    "-v", f"{DATA}:/in:ro", "-v", f"{out}:/out", "sentinel-cicflowmeter:98a5eba", "/in", "/out"], check=True)
before = {p.name: p2.sha256(p) for p in sorted(p2.MODEL_DIR.iterdir()) if p.is_file()}
eng = p2.BatchHybrid()
frames, per = [], {}
for pcap in caps:
    lab = pd.read_csv(DATA / f"{pcap.stem}_labeled.csv", sep=";", header=None, names=["n", "y"])
    pk = list(packets(pcap))
    assert len(pk) == len(lab) and (lab["n"].to_numpy() == np.arange(1, len(lab) + 1)).all(), pcap.name
    y = lab["y"].to_numpy()
    df = pd.read_csv(out / f"{pcap.name}_Flow.csv", low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df = df.rename(columns=IMPROVED_TO_V4)
    byconv = defaultdict(list)
    for n, t, k in pk:
        if k:
            byconv[frozenset([(k[0], k[1]), (k[2], k[3])]), k[4]].append((t, y[n - 1]))
    # Flow start time has no time zone; take the whole-hour offset that lines up best with the packets.
    ts = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p")
    start = (ts - pd.Timestamp("1970-01-01")).dt.total_seconds().to_numpy()
    off = round((start.min() - pk[0][1]) / 3600) * 3600
    keys = [(frozenset([(str(a), int(b)), (str(c), int(d))]), int(e)) for a, b, c, d, e in
            zip(df["Src IP"], df["Source Port"], df["Dst IP"], df["Destination Port"], df["Protocol"])]
    starts = defaultdict(list)
    for i, k in enumerate(keys):
        starts[k].append((start[i] - off, i))
    npk, nbad, unmatched = np.zeros(len(df), int), np.zeros(len(df), int), 0
    for k, plist in byconv.items():
        fl = sorted(starts.get(k, []))
        if not fl:
            unmatched += sum(v for _, v in plist)
            continue
        edges = np.array([f[0] for f in fl])
        for t, v in plist:  # packet belongs to the latest flow of its conversation that had started
            i = fl[max(0, int(np.searchsorted(edges, t + 0.001, side="right")) - 1)][1]
            npk[i] += 1
            nbad[i] += v
    df["capture"], df["packets_matched"], df["y"] = pcap.stem, npk, nbad > 0
    df["score"] = eng.scores(adapt(df, ("subflow",)))
    df["alert"] = df["score"] >= eng.threshold
    exported = pd.to_numeric(df["Total Fwd Packets"]) + pd.to_numeric(df["Total Backward Packets"])
    m, a = df["y"], df["alert"]
    per[pcap.stem] = {"packets": len(pk), "malicious_packets": int(y.sum()),
                      "malicious_packets_without_a_flow": int(y.sum() - nbad.sum()),
                      "flows": len(df), "flows_packet_count_within_1": rate(int((abs(exported - npk) <= 1).sum()), len(df)),  # the exporter drops the last ACK
                      "malicious_flows": int(m.sum()), "detected": int((m & a).sum()),
                      "benign_flows": int((~m).sum()), "false_alerts": int((~m & a).sum())}
    frames.append(df)
al = pd.concat(frames, ignore_index=True)
al["modbus"] = (al["Source Port"] == 502) | (al["Destination Port"] == 502)


def block(d):
    m, a = d["y"], d["alert"]
    tp, fp, p, n = int((m & a).sum()), int((~m & a).sum()), int(m.sum()), int((~m).sum())
    auc = None
    if p and n:
        from sklearn.metrics import roc_auc_score
        auc = round(float(roc_auc_score(m, d["score"])), 4)
    return {"flows": len(d), "malicious": p, "detected": tp, "recall": rate(tp, p), "recall_ci95_wilson": wilson(tp, p),
            "benign": n, "false_alerts": fp, "fpr": rate(fp, n), "fpr_ci95_wilson": wilson(fp, n), "roc_auc": auc}


# Follow-up, decided after seeing the zero-shot result: site threshold = 99th percentile of the scores in the three
# attack-free captures, then applied to the five captures that contain attacks. The model itself is unchanged.
clean = al["capture"].isin(["run8", "run11", "Modbus_polling_only_6RTU"])
site_thr = float(np.quantile(al.loc[clean, "score"], 0.99))
zero = al["alert"].copy()
al["alert"] = al["score"] > site_thr
site = {"threshold": site_thr, "calibrated_on_benign_flows": int(clean.sum()), "attack_captures": block(al[~clean]),
        "attack_captures_port_502": block(al[~clean & al["modbus"]]),
        "per_capture": {k: block(g) for k, g in al[~clean].groupby("capture")}}
al["alert"] = zero

rep = {"site_calibrated_threshold": site, "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
       "dataset": "Lemay & Fernandez, CSET 2016 Modbus dataset (8 of the published captures)",
       "model": "frozen cicids_hybrid_v4, zero-shot", "threshold": eng.threshold, "adapter_rules": ["subflow"],
       "flow_label": "malicious if any packet of the flow is labelled 1",
       "all_flows": block(al), "modbus_port_502_flows": block(al[al["modbus"]]), "other_flows": block(al[~al["modbus"]]),
       "by_destination_port": {str(k): block(g) for k, g in al.groupby("Destination Port") if len(g) >= 20 or g["y"].any()},
       "per_capture": per,
       "frozen_models_unchanged": before == {p.name: p2.sha256(p) for p in sorted(p2.MODEL_DIR.iterdir()) if p.is_file()},
       "limits": ["Small simulated SCADA lab; few attack types; flows of one capture are not independent, so the intervals are rough.",
                  "Flow statistics only: Modbus function codes and register values are not read."]}
al[["capture", "Src IP", "Source Port", "Dst IP", "Destination Port", "Protocol", "Flow Duration", "packets_matched", "y", "score",
    "alert", "modbus"]].to_csv(out / "scored.csv", index=False)
dest = HERE / "reports" / "ics_modbus_zero_shot.json"
dest.write_text(json.dumps(rep, indent=2), encoding="utf-8")
print(json.dumps(rep, indent=2))
