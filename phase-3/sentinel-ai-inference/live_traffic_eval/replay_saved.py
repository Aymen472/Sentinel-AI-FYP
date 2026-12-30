"""Send a saved recording through the same steps as live_traffic.py, or score its whole-file flow CSV, for comparison.

  python replay_saved.py slices CAPTURE.pcap[ng] OUT.json     grouped into one-minute hand-overs, as live
  python replay_saved.py whole  FLOWS.csv OUT.json            CICFlowMeter run once over the whole recording

Both score through the AI service (8000) with the live decider. Nothing is written to the database (dry run). Restart the AI
service before each run: its memory of earlier flows would otherwise mix the two runs. Alert rates are only comparable on
the same recording. In a normal recording every alert is a false alert.
"""
import json
import struct
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent / "network_rules_eval")]
import live_traffic as lt  # noqa: E402
import replay  # noqa: E402

SECONDS = 60


def slices(path):
    replay.SNAP = 65535
    c, start = lt.Connections(), None
    for ts, frame in replay.packets(path):
        start = ts if start is None else start
        if ts - start >= SECONDS:
            data = c.release(ts)
            if data:
                yield start, data
            start = ts
        c.add(struct.pack("<IIII", int(ts), int(round(ts % 1 * 1e6)) % 1000000, len(frame), len(frame)), frame)
    data = c.release(0, everything=True)
    if data:
        yield start, data


def main():
    mode, src, out = sys.argv[1:4]
    state = lt.ReceiverState("http://127.0.0.1:8000", "https://127.0.0.1:9200", "none", None, None, dry_run=True)
    parts = slices(src) if mode == "slices" else [(0.0, None)]
    docs, summarise_s, score_s, n_slices = [], [], [], 0
    for start, data in parts:
        t0 = time.time()
        df = lt.pd.read_csv(src, low_memory=False) if data is None else lt.summarise(data)
        t1 = time.time()
        payloads = lt.to_payloads(df, f"replay_{int(start)}")
        for i in range(0, len(payloads), lt.BATCH):
            docs += [r["es_doc"]["sentinel"] for r in state.process_flows(payloads[i:i + lt.BATCH])]
        summarise_s.append(t1 - t0)
        score_s.append(time.time() - t1)
        n_slices += 1
    alerts = [d for d in docs if d["alert"]]
    low = lambda p: p < 1024  # noqa: E731
    reverse = [d for d in docs if low(d["source_port"]) and not low(d["destination_port"])]
    res = {"mode": mode, "source": Path(src).name, "slices": n_slices, "flows": len(docs), "alerts": len(alerts),
           "alert_pct": round(100 * len(alerts) / max(1, len(docs)), 2),
           "v4_would_alert_pct": round(100 * sum(bool((d.get("v4_second_opinion") or {}).get("alert")) for d in docs) / max(1, len(docs)), 2),
           "decided_by": dict(Counter(d["decided_by"] for d in docs)), "severity": dict(Counter(d["severity"] for d in alerts)),
           "reasons": dict(Counter(r for d in alerts for r in (d.get("combo") or {}).get("reasons", []))),
           "server_to_client_flows": len(reverse), "server_to_client_alerts": sum(d["alert"] for d in reverse),
           "max_summarise_s": round(max(summarise_s), 1), "max_score_s": round(max(score_s), 1), "ms_per_flow_scored": round(1000 * sum(score_s) / max(1, len(docs)), 1),
           "alert_pairs": Counter(f"{d['source_ip']}:{d['source_port'] if low(d['source_port']) else '*'} -> {d['destination_ip']}:"
                                  f"{d['destination_port'] if low(d['destination_port']) else '*'}" for d in alerts).most_common(15)}
    Path(out).write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
