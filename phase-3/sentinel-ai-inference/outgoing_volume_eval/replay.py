"""Replay saved recordings through outgoing_volume.py, checked once per minute of recording time. Reads the file only.

  python replay.py NAME CAPTURE.pcap[ng]     writes out/NAME.json (kept local: it holds addresses)
  python replay.py summary                   writes results.json without addresses
Each recording starts without history, so only the fixed limits work (the "usual" comparison needs 24 hours).
"""
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent / "network_rules_eval")]
import outgoing_volume as ov  # noqa: E402
import replay as rp  # noqa: E402


def run(name, path):
    v, found, n, first, tick, best, t0 = ov.OutgoingVolume(ov.load_config()), [], 0, None, None, {}, time.time()

    def check(now):
        for f in v.check(now):
            found.append(f)
        this, per = int(now // 60), {}
        for m, pairs in v.minutes.items():
            if m < this:
                for (s, d), c in pairs.items():
                    x = per.setdefault((s, d), [0, 0])
                    x[0] += c[0]
                    x[1] += c[1]
        by = {}
        for (s, _), (o, i) in per.items():
            if o > i:
                a, b = by.get(s, (0, 0))
                by[s] = (max(a, o), b + o)
        for s, (a, b) in by.items():
            old = best.get(s, (0, 0))
            best[s] = (max(old[0], a), max(old[1], b))

    ts = 0.0
    for ts, frame, size in rp.sized_packets(path):
        if tick is None:
            first, tick = ts, ts
        while ts >= tick + 60:
            tick = tick + 60 if ts - tick < 7200 else ts
            check(tick)
        v.add(ts, size, frame)
        n += 1
    check(ts + 61)
    out = {"recording": name, "packets": n, "hours": round((ts - first) / 3600, 2), "computers_that_uploaded": len(best),
           "most_mb_to_one_address_in_an_hour": round(max((a for a, _ in best.values()), default=0) / ov.MB, 1),
           "most_mb_to_all_addresses_in_an_hour": round(max((b for _, b in best.values()), default=0) / ov.MB, 1),
           "alerts": found, "replay_seconds": round(time.time() - t0)}
    (HERE / "out" / f"{name}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print({**out, "alerts": len(found)}, flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "summary":
        rows = [json.loads((HERE / "out" / f"{n}.json").read_text(encoding="utf-8"))
                for n in ("home", "monday", "tuesday", "wednesday", "thursday", "friday", "lab")]
        for r in rows:
            r["alerts"] = [{"mb": round(f["bytes"] / ov.MB)} for f in r["alerts"]]
        (HERE / "results.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
        print(json.dumps(rows))
    else:
        run(sys.argv[1], sys.argv[2])
