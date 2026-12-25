"""Announced live test of the slow day rule: fake files only, in a new subfolder of the protected folder.

  live_test.py --day 2026-12-26     45 fake files are made, then 15 different ones are read in each of 3 clock hours of that
                                    local day (no hour reaches the hourly limit of 20)
After batch 1 (15) and batch 2 (30) the normal scheduled job has scored the day several times: no day alert may exist
(control). After batch 3 (45, limit 40) the script waits for the alert of the normal job and measures the delay.
It writes nothing to Elasticsearch. State is kept in live_test.json, so a stopped run continues. The user's own files are not read.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FOLDER, OUT = Path(r"D:\Sentinel_Confidential\slow_theft_test"), HERE / "live_test.json"
BATCHES, PER_BATCH, MINUTE = 3, 15, 8


def day_doc(day: str):
    """Asked in a short child process: the libraries need memory that this waiting script should not hold for hours."""
    p = subprocess.run([sys.executable, __file__, "--day", day, "--ask"], capture_output=True, text=True, timeout=120, creationflags=0x08004000)
    if p.returncode:
        raise ConnectionError(p.stderr[-300:])
    return json.loads(p.stdout)


def ask(day: str):
    import requests
    sys.path.insert(0, str(HERE.parents[1] / "src"))
    import run_elk_pipeline as pipe
    import slow_theft as st
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    ids = [st.doc_id("day", f"{socket.gethostname()}\\{os.environ['USERNAME']}", day.replace("-", ""))]
    r = requests.post("https://127.0.0.1:9200/sentinel-insider-alerts/_mget", json={"ids": ids}, auth=auth, verify=str(ca), timeout=30)
    r.raise_for_status()
    d = r.json()["docs"][0]
    return d.get("_source") if d.get("found") else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--day", required=True)
    ap.add_argument("--ask", action="store_true", help="print the day document of this user and end")
    a = ap.parse_args()
    if a.ask:
        return print(json.dumps(ask(a.day)))
    day = a.day
    state = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {"day": day, "batches": []}

    def save():
        OUT.write_text(json.dumps(state, indent=1), encoding="utf-8")

    files = [FOLDER / f"FAKE_SLOW_TEST_{i:02d}.txt" for i in range(1, BATCHES * PER_BATCH + 1)]
    while len(state["batches"]) < BATCHES:
        now = datetime.now()
        if now.date().isoformat() > day:
            state["result"] = "not finished: the day ended"
            return save()
        hours = {b["local_hour"] for b in state["batches"]}
        if now.date().isoformat() < day or now.hour in hours or now.minute < MINUTE:
            time.sleep(20)
            continue
        try:
            alert_before = day_doc(day) is not None
        except (OSError, ValueError, subprocess.TimeoutExpired):  # Elasticsearch is busy: the control needs its answer first
            time.sleep(30)
            continue
        if not state["batches"]:
            FOLDER.mkdir(exist_ok=True)
            for f in files:
                f.write_text("FAKE TEST DATA - Sentinel-AI slow theft test, not real information\n" * 20, encoding="utf-8")
        n = len(state["batches"])
        first = datetime.now(timezone.utc)
        for f in files[n * PER_BATCH:(n + 1) * PER_BATCH]:
            f.read_bytes()
            time.sleep(4)
        state["batches"].append({"local_hour": now.hour, "files": PER_BATCH, "first_read_utc": first.isoformat(timespec="seconds"),
                                 "last_read_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "day_alert_before_this_batch": alert_before})
        save()
    end = time.monotonic() + 3600
    while time.monotonic() < end and not state.get("alert"):
        try:
            d = day_doc(day)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            d = None
        if d:
            s, t = d["sentinel"], datetime.fromisoformat(d["event"]["ingested"])
            state["alert"] = {"first_seen_ingested_utc": t.isoformat(timespec="seconds"), "risk_score": s["risk_score"], "severity": s["severity"],
                              "reasons": s["reasons"], "attack_ids": (d.get("threat") or {}).get("technique", {}).get("id"),
                              "seconds_after_last_read": round((t - datetime.fromisoformat(state["batches"][-1]["last_read_utc"])).total_seconds())}
        else:
            time.sleep(20)
    state["result"] = "alert" if state.get("alert") else "no alert within one hour"
    save()


if __name__ == "__main__":
    main()
