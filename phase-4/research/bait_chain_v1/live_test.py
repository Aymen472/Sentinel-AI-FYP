"""Announced live test of rules 2.6: fake files, one bait file, one upload to a listener on 127.0.0.1.   python live_test.py

  control   3 normal fake files are opened; after a full scheduled run there must be no bait and no chain alert
  bait      one bait file is opened; the high alert must come from the normal 10-minute job
  chain     60 minutes after all earlier reads, 3 fake files are opened and one is sent with curl; a high chain alert must follow
It writes nothing to Elasticsearch, prints no bait name, and keeps its state in live_test.json, so a stopped run continues.
"""
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT, LOG = HERE / "live_test.json", HERE.parents[1] / "logs" / "live_insider_job.log"
FAKE = Path(r"D:\Sentinel_Confidential\slow_theft_test")
sys.path.insert(0, str(HERE.parents[1] / "src"))
utc = lambda: datetime.now(timezone.utc)  # noqa: E731
stamp = lambda t: t.isoformat(timespec="seconds")  # noqa: E731


def ask(ids):
    """Runs in a short child process, so this waiting script stays small."""
    import run_elk_pipeline as pipe
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    r = pipe.requests.post("https://127.0.0.1:9200/sentinel-insider-alerts/_mget", json={"ids": ids}, auth=auth, verify=str(ca), timeout=30)
    r.raise_for_status()
    return {d["_id"]: d["_source"] for d in r.json()["docs"] if d.get("found")}


def docs(kind, times):
    from slow_theft import doc_id
    user = f"{socket.gethostname()}\\{os.environ['USERNAME']}"
    ids = sorted({doc_id(kind, user, t.strftime("%Y%m%d%H")) for t in times})
    p = subprocess.run([sys.executable, __file__, "--ask", *ids], capture_output=True, text=True, timeout=120, creationflags=0x08004000)
    if p.returncode:
        raise ConnectionError(p.stderr[-200:])
    return list(json.loads(p.stdout).values())


def job_ran_after(t):
    """End time of the first scheduled slow-theft step that began at least 60 s after t"""
    for line in LOG.read_text(encoding="utf-8").splitlines():
        part = line.split()
        if " slow theft rc=0 " in line and datetime.fromisoformat(part[0]) - timedelta(seconds=float(part[4][:-1])) > t + timedelta(seconds=60):
            return part[0]
    return None


def wait_for(kind, t, minutes=40):
    while utc() < t + timedelta(minutes=minutes):
        try:
            found = docs(kind, [t])
        except (OSError, ValueError, subprocess.TimeoutExpired):
            found = []
        if found:
            s, at = found[0]["sentinel"], datetime.fromisoformat(found[0]["event"]["ingested"])
            return {"alert_ingested_utc": stamp(at), "seconds_after_last_action": round((at - t).total_seconds()), "risk_score": s["risk_score"], "severity": s["severity"],
                    "reasons": s["reasons"], "rules_version": s["rules_version"], "attack_ids": (found[0].get("threat") or {}).get("technique", {}).get("id")}
        time.sleep(15)
    return {"alert_ingested_utc": None}


def read(files):
    first = utc()
    for f in files:
        f.read_bytes()
        time.sleep(2)
    return first, utc()


class Listener(http.server.BaseHTTPRequestHandler):
    got = 0

    def do_PUT(self):
        Listener.got = len(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


def main():
    import bait_files as bf
    s = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {"announced_utc": stamp(utc())}
    save = lambda: OUT.write_text(json.dumps(s, indent=1) + "\n", encoding="utf-8")  # noqa: E731
    fake = sorted(FAKE.iterdir())
    if "control" not in s:
        a, b = read(fake[:3])
        while not job_ran_after(b):
            time.sleep(15)
        s["control"] = {"files": 3, "first_read_utc": stamp(a), "last_read_utc": stamp(b), "scheduled_run_after_utc": job_ran_after(b),
                        "bait_alerts": len(docs("bait", [a, b])), "chain_alerts": len(docs("chain", [a, b]))}
        save()
    if "bait" not in s:
        active = [f for f in bf.load_baits() if not f["to"]]
        a, _ = read([Path(active[0]["path"])])
        s["bait"] = {"files": 1, "read_utc": stamp(a), **wait_for("bait", a)}
        save()
    if "chain" not in s:
        while utc() < datetime.fromisoformat(s["bait"]["read_utc"]) + timedelta(minutes=62) or utc().minute > 55:
            time.sleep(15)
        server = http.server.HTTPServer(("127.0.0.1", 0), Listener)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        a, b = read(fake[10:13])
        p = subprocess.run(["curl.exe", "-s", "--upload-file", str(fake[10]), f"http://127.0.0.1:{server.server_port}/"], timeout=60)
        t = utc()
        s["chain"] = {"files": 3, "first_read_utc": stamp(a), "last_read_utc": stamp(b), "upload_utc": stamp(t), "curl_exit": p.returncode, "bytes_received_locally": Listener.got,
                      **wait_for("chain", t)}
        s["ended_utc"] = stamp(utc())
        save()


if __name__ == "__main__":
    print(json.dumps(ask(sys.argv[2:]))) if sys.argv[1:2] == ["--ask"] else main()
