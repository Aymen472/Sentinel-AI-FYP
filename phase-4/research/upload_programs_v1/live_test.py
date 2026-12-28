"""Announced live test of rules 2.7 with fake files and a temporary browser profile.   python live_test.py

  control   PowerShell reads one fake docx                          -> no alert of this rule after a full scheduled run
  view      a fake pdf is shown in the browser                      -> medium expected
  upload    a fake docx goes through a file input to 127.0.0.1      -> high expected
  normal    a later clock hour: folder listing, then the browser saves a fake docx from 127.0.0.1 into the folder -> no alert expected
Alerts must come from the normal 10-minute job; this script writes nothing to Elasticsearch. The browser can reach 127.0.0.1 only.
State is kept in live_test.json, so a stopped run continues.
"""
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT, LOG = HERE / "live_test.json", HERE.parents[1] / "logs" / "live_insider_job.log"
FAKE = Path(r"D:\Sentinel_Confidential\upload_test")
CHROME = Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")
sys.path.insert(0, str(HERE.parents[1] / "src"))
utc = lambda: datetime.now(timezone.utc)  # noqa: E731
stamp = lambda t: t.isoformat(timespec="seconds")  # noqa: E731
QUIET = 0x08004000  # no window, low priority
PDF = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
       b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 200]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n")


def child(*args):
    """Elasticsearch questions run in short child processes, so this waiting script stays small."""
    p = subprocess.run([sys.executable, __file__, *args], capture_output=True, text=True, timeout=150, creationflags=QUIET)
    if p.returncode:
        raise ConnectionError(p.stderr[-300:])
    return json.loads(p.stdout)


def ask_docs(times):
    import run_elk_pipeline as pipe
    from slow_theft import doc_id
    user = f"{socket.gethostname()}\\{os.environ['USERNAME']}"
    ids = sorted({doc_id("upload", user, datetime.fromisoformat(t).strftime("%Y%m%d%H")) for t in times})
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    r = pipe.requests.post("https://127.0.0.1:9200/sentinel-insider-alerts/_mget", json={"ids": ids}, auth=auth, verify=str(ca), timeout=30)
    r.raise_for_status()
    return [d["_source"] for d in r.json()["docs"] if d.get("found")]


def ask_events(start, end):
    """Every protected read between two times: program, file type and number of events; no file names"""
    import slow_theft_job as job
    from upload_programs import file_type
    auth, ca = job.pipe.resolve_es_auth_and_ca(job.pipe.find_phase1_dir(None))
    hits, _ = job.pipe.fetch_all_events(job.ES, job._file_filters(socket.gethostname(), job.watched_folders()), start, end, auth, ca, fields=job.CMD_FIELDS)
    c = Counter()
    for h in hits:
        d = h["_source"]["winlog"]["event_data"]
        name = d["ObjectName"]
        what = "folder" if os.path.isdir(name) else "." + file_type(name.lower())
        c[f"{d['ProcessName'].rsplit(chr(92), 1)[-1].lower()} {what} {d['AccessMask']}"] += 1
    return dict(sorted(c.items()))


def job_ran_after(t):
    """End of the first scheduled slow-theft step that began at least 60 s after t"""
    for line in LOG.read_text(encoding="utf-8").splitlines():
        part = line.split()
        if " slow theft rc=0 " in line and datetime.fromisoformat(part[0]) - timedelta(seconds=float(part[4][:-1])) > t + timedelta(seconds=60):
            return part[0]
    return None


def after_job(a, b):
    while not job_ran_after(b):
        time.sleep(15)
    return {"first_utc": stamp(a), "last_utc": stamp(b), "scheduled_run_after_utc": job_ran_after(b)}


def finish(a, b):
    """What the scheduled job wrote for this step"""
    r = after_job(a, b)
    r["events"] = child("--events", (a - timedelta(seconds=2)).isoformat(), (b + timedelta(seconds=5)).isoformat())
    found = child("--docs", a.isoformat(), b.isoformat())
    r["alerts"] = [{"seconds_after_last_action": round((datetime.fromisoformat(d["event"]["ingested"]) - b).total_seconds()), "risk_score": d["sentinel"]["risk_score"],
                    "severity": d["sentinel"]["severity"], "reasons": d["sentinel"]["reasons"], "rules_version": d["sentinel"]["rules_version"],
                    "attack_ids": (d.get("threat") or {}).get("technique", {}).get("id")} for d in found]
    return r


class Site(http.server.BaseHTTPRequestHandler):
    got = 0
    docx = b""

    def answer(self, body, **headers):
        self.send_response(200)
        for k, v in {"Content-Type": "text/html", "Content-Length": str(len(body)), **{k.replace("_", "-"): v for k, v in headers.items()}}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/file":
            return self.answer(Site.docx, Content_Type="application/octet-stream", Content_Disposition='attachment; filename="FAKE_saved.docx"')
        self.answer(b"<title>form</title><form method=post enctype=multipart/form-data action=/up><input type=file name=f></form>")

    def do_POST(self):
        Site.got = self.rfile.read(int(self.headers["Content-Length"])).count(Site.docx)
        self.answer(b"<title>received</title>")

    def log_message(self, *a):
        pass


def browser(steps):
    """Runs [(step, url, path)] in a new browser with an empty profile and closes it. Returns (start, end, what the pages said)."""
    profile = Path(tempfile.mkdtemp(prefix="sentinel_upload_test_"))
    p = subprocess.Popen([str(CHROME), f"--user-data-dir={profile}", "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check",
                          "--disable-sync", "--disable-background-networking", "--disable-component-update", "--disable-extensions",
                          "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "--window-size=700,500", "about:blank"])
    try:
        port = profile / "DevToolsActivePort"
        for _ in range(60):
            if port.exists() and port.read_text().strip():
                break
            time.sleep(1)
        number = port.read_text().split()[0]
        time.sleep(3)
        a, said = utc(), []
        for step in steps:
            r = subprocess.run(["node", str(HERE / "browser_step.mjs"), number, *map(str, step)], capture_output=True, text=True, timeout=90, creationflags=QUIET)
            if r.returncode:
                raise RuntimeError(r.stderr[-400:])
            said.append(json.loads(r.stdout))
        return a, utc(), said
    finally:
        subprocess.run(["taskkill", "/T", "/PID", str(p.pid)], capture_output=True, creationflags=QUIET)
        try:
            p.wait(20)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True, creationflags=QUIET)
        time.sleep(2)
        shutil.rmtree(profile, ignore_errors=True)


def main():
    s = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {"announced_utc": stamp(utc())}
    save = lambda: OUT.write_text(json.dumps(s, indent=1) + "\n", encoding="utf-8")  # noqa: E731
    save()
    FAKE.mkdir(exist_ok=True)
    docx, pdf = FAKE / "FAKE_upload.docx", FAKE / "FAKE_view.pdf"
    tmp = Path(tempfile.mkdtemp()) / "x.docx"
    with zipfile.ZipFile(tmp, "w") as z:
        z.writestr(zipfile.ZipInfo("word/document.xml", (2026, 1, 1, 0, 0, 0)), "<w:document>FAKE TEST FILE</w:document>")
    Site.docx = tmp.read_bytes()
    shutil.rmtree(tmp.parent)
    if not docx.exists():  # written only, never read, by this script
        docx.write_bytes(Site.docx)
        pdf.write_bytes(PDF)
        time.sleep(5)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{server.server_port}"

    if "control" not in s:
        a = utc()
        subprocess.run(["powershell.exe", "-NoProfile", "-Command", f"[void][IO.File]::ReadAllBytes('{docx}')"], check=True, timeout=60, creationflags=QUIET)
        s["control"] = finish(a, utc())
        save()
    if "view" not in s:
        a, b, said = browser([("view", pdf.as_uri())])
        s["view"] = {"browser_said": said, **finish(a, b)}
        save()
    if "upload" not in s:
        a, b, said = browser([("upload", site + "/", docx)])
        s["upload"] = {"browser_said": said, "complete_copies_received_on_127.0.0.1": Site.got, **finish(a, b)}
        save()
    if "normal" not in s:
        while utc().strftime("%H") == s["upload"]["last_utc"][11:13] or utc().minute > 50:
            time.sleep(10)
        a, b, said = browser([("listing", FAKE.as_uri() + "/"), ("listing", FAKE.parent.as_uri() + "/"), ("download", site + "/file", FAKE)])
        s["normal"] = {"browser_said": said, "file_saved": (FAKE / "FAKE_saved.docx").exists(), **finish(a, b)}
        s["ended_utc"] = stamp(utc())
        save()


if __name__ == "__main__":
    mode = sys.argv[1:2]
    if mode == ["--docs"]:
        print(json.dumps(ask_docs(sys.argv[2:])))
    elif mode == ["--events"]:
        print(json.dumps(ask_events(*sys.argv[2:4])))
    else:
        main()
