"""Measure real-time alert delivery to the SOC dashboard over its SSE stream (no secrets written).

1. Subscribe to http://127.0.0.1:8080/api/stream (loopback break-glass path, the same one verify uses).
2. Run the standard Phase 3 replay (replay_e2e_test.py --standalone --count N, test_run=true).
3. For every new (non-replay) alert event of that replay, record:
   * server_lag_ms  = event.lag_ms = dashboard detection time - alert @timestamp (set by the Phase 3 receiver)
   * client_lag_ms  = time this client received the SSE event - alert @timestamp
   * via            = "push" (receiver pushed it right after indexing) or "poll" (found by the 2 s ES poll)
Output: phase-7/reports/sse_latency_<UTC>.json
Run: phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe phase-7\\src\\measure_sse_latency.py --count 20
Single host; client and server share the same clock.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
P2_PY = ROOT / "phase-2" / "sentinel-ai-ml" / ".venv-team" / "Scripts" / "python.exe"
REPLAY = ROOT / "phase-3" / "sentinel-ai-inference" / "replay_e2e_test.py"
OUT_DIR = ROOT / "phase-7" / "reports"


def parse_ts(s):
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def listen(url, events, stop):
    with requests.get(url, stream=True, timeout=(5, 60)) as r:
        r.raise_for_status()
        data = []
        for line in r.iter_lines(chunk_size=1, decode_unicode=True):
            if stop.is_set():
                break
            if line is None:
                continue
            if line.startswith("data: "):
                data.append(line[6:])
            elif line == "" and data:
                recv = datetime.now(timezone.utc)
                try:
                    ev = json.loads("\n".join(data))
                    if ev.get("type") == "alert" and not ev.get("replay"):
                        events.append((recv, ev))
                except json.JSONDecodeError:
                    pass
                data = []


def pct(xs, q):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))], 1) if xs else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--url", default="http://127.0.0.1:8080/api/stream")
    a = ap.parse_args()
    events, stop = [], threading.Event()
    th = threading.Thread(target=listen, args=(a.url, events, stop), daemon=True)
    th.start()
    time.sleep(3)  # hello + backlog replay
    started = datetime.now(timezone.utc)
    rp = subprocess.run([str(P2_PY), str(REPLAY), "--standalone", "--count", str(a.count)],
                        capture_output=True, text=True, timeout=900)
    time.sleep(10)  # let the slowest poll-path events arrive
    stop.set()
    rows = []
    for recv, ev in events:
        t = parse_ts(ev.get("timestamp"))
        if not t or t < started or not ev.get("test_run"):
            continue
        rows.append({"via": ev.get("via"), "server_lag_ms": ev.get("lag_ms"),
                     "client_lag_ms": round((recv - t).total_seconds() * 1000.0, 1), "source": ev.get("source")})
    def stats(sel):
        s = [r["server_lag_ms"] for r in sel if r["server_lag_ms"] is not None]
        c = [r["client_lag_ms"] for r in sel]
        return {"n": len(sel), "server_lag_ms": {"median": round(statistics.median(s), 1) if s else None, "p95": pct(s, 0.95), "max": max(s) if s else None},
                "client_lag_ms": {"median": round(statistics.median(c), 1) if c else None, "p95": pct(c, 0.95), "max": max(c) if c else None}}
    out = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": "SSE client on loopback 8080 + replay_e2e_test.py --standalone; lag measured from the alert @timestamp set by the Phase 3 receiver",
        "replay_exit_code": rp.returncode,
        "replay_summary_tail": rp.stdout.strip().splitlines()[-3:] if rp.stdout else [],
        "alerts_received": len(rows),
        "all": stats(rows),
        "push": stats([r for r in rows if r["via"] == "push"]),
        "poll": stats([r for r in rows if r["via"] == "poll"]),
        "rows": rows,
        "caveat": "single Windows host; the dashboard runs in Docker (WSL2 VM clock) while the receiver and this client use the Windows clock, so a small clock offset can shift server_lag_ms; @timestamp is taken when the receiver builds the alert document, so the lag covers ES indexing + push/poll + SSE delivery.",
    }
    path = OUT_DIR / f"sse_latency_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("alerts_received", "all", "push", "poll", "replay_exit_code")}, indent=1))
    print("wrote", path)
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
