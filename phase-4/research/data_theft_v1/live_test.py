"""Safe live test of the data-theft rules on this PC. Fake files only; the upload goes to a listener on 127.0.0.1.

Needs scripts/enable_data_theft_audit.ps1 to have been run. Steps, each with its own UTC window:
  create   30 dummy files marked FAKE TEST DATA in the watched folder   (must not count as reads)
  control  5 files are read                                             (must stay quiet)
  copy     all 30 are copied to a temp folder with Copy-Item            (must alert)
  upload   curl.exe -T sends one file to 127.0.0.1                      (must alert)
Every window is scored with run_elk_pipeline.py --dry-run, so this script writes nothing to Elasticsearch. The real alert
comes from the normal scheduled job (live_insider_job.py). Results go to results.json under "live_test" (counts only).
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
import run_elk_pipeline as pipe  # noqa: E402

FOLDER, N, N_CONTROL = Path(r"D:\Sentinel_Confidential"), 30, 5
FILES = [FOLDER / f"FAKE_TEST_DATA_{i:02d}.txt" for i in range(1, N + 1)]
ES = "https://127.0.0.1:9200"


class Sink(BaseHTTPRequestHandler):
    received = 0

    def do_PUT(self):  # noqa: N802
        Sink.received += len(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


def create():
    for f in FILES:
        f.write_text("FAKE TEST DATA - Sentinel-AI live test, not real information\n" * 20, encoding="utf-8")


def control():
    for f in FILES[:N_CONTROL]:
        f.read_text(encoding="utf-8")


def copy():
    tmp = Path(tempfile.mkdtemp(prefix="sentinel_fake_copy_"))
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", f"Copy-Item '{FOLDER}\\FAKE_TEST_DATA_*.txt' '{tmp}'"], check=True)
        if len(list(tmp.iterdir())) != N:
            raise RuntimeError("not all test files were copied")
    finally:
        shutil.rmtree(tmp)  # made three lines above, holds only the fake copies


def upload():
    srv = HTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        subprocess.run(["curl.exe", "-s", "-T", str(FILES[0]), f"http://127.0.0.1:{srv.server_port}/"], check=True, timeout=20)
    finally:
        srv.shutdown()
    if not Sink.received:
        raise RuntimeError("the local listener received nothing")


def count(auth, ca, start, end, event_id):
    q = {"query": {"bool": {"filter": [{"term": {"winlog.event_id": event_id}},
                                       {"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}}]}}}
    r = requests.post(f"{ES}/sentinel-windows-*/_count", json=q, auth=auth, verify=str(ca), timeout=20)
    r.raise_for_status()
    return r.json()["count"]


def settle(auth, ca, start, end, event_id):
    """Wait until the number of stored events of this window has stopped growing (90 s at most)."""
    last, same, t0 = -1, 0, time.monotonic()
    while time.monotonic() - t0 < 90 and same < 3:
        time.sleep(3)
        try:
            n = count(auth, ca, start, end, event_id)
        except requests.exceptions.RequestException:  # a busy PC: the stored events do not depend on this query, ask again
            continue
        same = same + 1 if n == last and n > 0 else 0
        last = n
    return last


def score(start, end, name):
    out = Path(tempfile.gettempdir()) / f"sentinel_theft_{name}.jsonl"
    subprocess.run([sys.executable, str(pipe.PHASE4_ROOT / "src" / "run_elk_pipeline.py"), "--mode", "live-windows", "--dry-run",
                    "--dry-run-out", str(out), "--window-start", start.isoformat(), "--window-end", end.isoformat()],
                   check=True, capture_output=True, timeout=120)
    docs = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()] if out.exists() else []
    out.unlink(missing_ok=True)
    keys = ("protected_files_read", "exfil_commands", "usb_files_written", "usb_connected")
    return [{"group": "SYSTEM" if str(d["user"]["name"]).endswith("SYSTEM") else "operator",
             "risk_score": d["sentinel"]["risk_score"], "severity": d["sentinel"]["severity"], "alert": d["sentinel"]["alert"],
             "model_risk_score": d["sentinel"]["model_risk_score"], "reasons": d["sentinel"].get("reasons"),
             "signals": {k: d["sentinel"]["windows_signals"].get(k, 0) for k in keys},
             "attack_ids": [t["id"] for t in _techniques(d)]} for d in docs]


def _techniques(doc):
    tech = (doc.get("threat") or {}).get("technique") or []
    if isinstance(tech, dict):
        ids = tech.get("id") or []
        return [{"id": i} for i in (ids if isinstance(ids, list) else [ids])]
    return tech


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.parse_args()
    if not FOLDER.is_dir():
        sys.exit("The watched folder does not exist; run scripts/enable_data_theft_audit.ps1 as administrator first.")
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    steps = []
    for fn, event_id in ((create, "4663"), (control, "4663"), (copy, "4663"), (upload, "4688")):
        start = datetime.now(timezone.utc)
        fn()
        action_end = datetime.now(timezone.utc)
        time.sleep(1)
        end = datetime.now(timezone.utc)
        if fn is not create:
            settle(auth, ca, start, end, event_id)
        else:
            time.sleep(12)  # zero events is the expected result here, so there is nothing to wait for
        steps.append({"step": fn.__name__, "start_utc": start.isoformat(), "action_end_utc": action_end.isoformat(),
                      "window_end_utc": end.isoformat(), "events_4663": count(auth, ca, start, end, "4663"),
                      "scored": score(start, end, fn.__name__)})
        print(json.dumps(steps[-1], indent=1), flush=True)
    path = HERE / "results.json"
    res = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    res["live_test"] = {"files": N, "control_reads": N_CONTROL, "steps": steps}
    path.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
