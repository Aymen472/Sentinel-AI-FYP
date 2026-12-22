"""CICIDS2017 Monday capture -> official Java CICFlowMeter flows -> v11j calibration, while the download still runs.

The capture is cut into parts of about 1.8 GB (Docker has too little free memory for the whole file). Each part starts
180 s before its window and ends 150 s after it; only flows that START inside the window are kept, so every flow comes
from exactly one part. Edge effect: a connection already open 180 s earlier can be split into flows at another point.
At the end the SHA-256 of the capture must equal the value published by the mirror, otherwise nothing is calibrated.
Restartable: finished parts are kept in java_cfm_out_monday_full/state.json. Log: monday_pipeline.log
Run (Phase 2 venv): python monday_pipeline.py
"""
import bisect
import ctypes
import hashlib
import json
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
DATA = HERE.parents[2] / "phase-2" / "sentinel-ai-ml" / "data" / "cicids2017_pcap"
SRC = DATA / "Monday-WorkingHours.hf.pcap"
OUT = HERE / "java_cfm_out_monday_full"
STATE = OUT / "state.json"
MERGED = OUT / "Monday-WorkingHours.merged_Flow.csv"
SIZE = 10822507416
SHA = "f6eac599358f216b074338813a1cf7be3cc4e91d116e13efc0dc71f2cca11972"
PART, WARM, TAIL = 1_800_000_000, 180.0, 150.0
IMAGE = "sentinel-cicflowmeter:98a5eba"


def log(m):
    with open(HERE / "monday_pipeline.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {m}\n")


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).replace(tzinfo=None)


class Index:
    """(offset, time) of every packet block group, extended as the file grows. Reads whole blocks only."""

    def __init__(self):
        self.pos, self.off, self.t, self.head = 0, [], [], []

    def extend(self):
        size = SRC.stat().st_size
        with open(SRC, "rb") as f:
            f.seek(self.pos)
            buf, base = b"", self.pos
            while True:
                more = f.read(16 << 20)
                if not more:
                    break
                buf += more
                p, n = 0, len(buf)
                while p + 28 <= n:
                    typ, ln = struct.unpack_from("<II", buf, p)
                    if ln < 12 or ln % 4:
                        raise ValueError(f"bad block length {ln} at {base + p}")
                    if p + ln > n:
                        break
                    if typ == 6:
                        hi, lo = struct.unpack_from("<II", buf, p + 12)
                        t = ((hi << 32) | lo) / 1e6
                        if not self.t or t >= self.t[-1] + 0.5:  # one entry per 0.5 s of capture is enough
                            self.off.append(base + p)
                            self.t.append(t)
                    elif base + p < 1 << 20:
                        self.head.append(bytes(buf[p:p + ln]))
                    p += ln
                buf, base = buf[p:], base + p
            self.pos = base
        return size

    def offset_at(self, t):
        i = bisect.bisect_left(self.t, t)
        return self.off[i] if i < len(self.off) else self.pos


def ensure_download():
    if SRC.stat().st_size >= SIZE:
        return
    q = subprocess.run(["powershell", "-NoProfile", "-Command",
                        "(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
                        "? { $_.ProcessId -ne $PID -and $_.CommandLine -like '*-File*download_monday_hf.ps1*' } | measure).Count"],
                       capture_output=True, text=True)
    c = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-Process curl -EA SilentlyContinue | measure).Count"],
                       capture_output=True, text=True)
    if q.returncode == 0 and q.stdout.strip() == "0" and c.stdout.strip() == "0":
        log("downloader not running: restarted")
        subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                          str(HERE / "download_monday_hf.ps1")], creationflags=0x08000000)


def convert(i, ix, b0, b1, last, prefix="monday", copy=True):
    name = f"{prefix}_part{i}"
    pc = DATA / f"{name}.pcap"
    a, z = ix.offset_at(b0 - WARM), (ix.pos if last else ix.offset_at(b1 + TAIL))
    with open(SRC, "rb") as f, open(pc, "wb") as o:
        for h in ix.head:
            o.write(h)
        f.seek(max(a, sum(map(len, ix.head))))
        left = z - f.tell()
        while left > 0:
            d = f.read(min(left, 16 << 20))
            if not d:
                raise IOError("source shorter than expected")
            o.write(d)
            left -= len(d)
    log(f"part {i}: window {utc(b0)} .. {utc(b1)}, {pc.stat().st_size} B, java start")
    # Java reads the pcap in small pieces, which is slow over Docker's Windows file sharing (about 1.5 capture minutes per
    # minute). The part is first copied in bulk into a container volume, and the CSV is written there and copied out.
    # copy=False only links it (slow, but Docker's disk on C: does not grow), used when C: is nearly full.
    subprocess.run(["docker", "rm", "-f", "-v", f"cfm-{name}"], capture_output=True)
    r = subprocess.run(["docker", "run", "--name", f"cfm-{name}", "--network", "none", "--memory", "2600m",
                        "--oom-score-adj", "1000", "-e", "JAVA_TOOL_OPTIONS=-Xmx2g", "-v", f"{pc}:/in/{name}.pcap:ro",
                        "-v", "/fout", "--entrypoint", "sh", IMAGE, "-c",
                        f"{'cp' if copy else 'ln -s'} /in/{name}.pcap /fout/in.pcap && java -Djava.library.path=/opt/cfm/lib/native "
                        f"-cp '/opt/cfm/lib/*' cic.cs.unb.ca.ifm.Cmd /fout/in.pcap /fout; s=$?; rm -f /fout/in.pcap; exit $s"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    tail = [x for x in r.stdout.replace("\r", "\n").split("\n") if "is done" in x or "Packet stats" in x or "rror" in x]
    log(f"part {i}: java exit {r.returncode} {tail[-3:]}")
    if r.returncode or not any("is done" in x for x in tail):
        raise RuntimeError(f"java failed on part {i}")
    subprocess.run(["docker", "cp", f"cfm-{name}:/fout/in.pcap_Flow.csv", str(OUT / f"{name}.pcap_Flow.csv")], check=True, capture_output=True)
    subprocess.run(["docker", "rm", "-v", f"cfm-{name}"], capture_output=True)
    d = pd.read_csv(OUT / f"{name}.pcap_Flow.csv", low_memory=False)
    d.columns = [c.strip() for c in d.columns]
    t = pd.to_datetime(d["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
    d = d[(t >= pd.Timestamp(utc(b0)).floor("s")) & ((t < pd.Timestamp(utc(b1)).floor("s")) | last)]
    d.to_csv(OUT / f"{name}.kept.csv", index=False)
    pc.unlink()  # the part was cut from the full capture above and can be rebuilt
    return len(d)


def main():
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)  # keep awake while this process lives
    OUT.mkdir(exist_ok=True)
    st = json.loads(STATE.read_text()) if STATE.exists() else {"parts": [], "done": False}
    log(f"start, {len(st['parts'])} parts already done")
    ix = Index()
    while not st["done"]:
        ensure_download()
        complete = ix.extend() >= SIZE and ix.pos >= SIZE
        b0 = st["parts"][-1]["end"] if st["parts"] else ix.t[0]
        want = ix.offset_at(b0) + PART
        k = bisect.bisect_left(ix.off, want)
        rest_small = complete and SIZE - want < PART // 3
        if k < len(ix.t) and not rest_small and (complete or ix.t[-1] > ix.t[k] + TAIL + 1):
            b1, last = ix.t[k], False
        elif complete:
            b1, last = ix.t[-1], True
        else:
            time.sleep(60)
            continue
        n = convert(len(st["parts"]), ix, b0, b1, last)
        st["parts"].append({"start": b0, "end": b1, "flows_kept": n})
        st["done"] = last
        STATE.write_text(json.dumps(st, indent=1))
        log(f"part {len(st['parts']) - 1}: {n} flows kept; download {SRC.stat().st_size}/{SIZE}")
    h = hashlib.sha256()
    with open(SRC, "rb") as f:
        for d in iter(lambda: f.read(16 << 20), b""):
            h.update(d)
    log(f"sha256 {h.hexdigest()} {'OK' if h.hexdigest() == SHA else 'MISMATCH'}")
    if h.hexdigest() != SHA:
        return 2
    m = pd.concat([pd.read_csv(OUT / f"monday_part{i}.kept.csv", low_memory=False) for i in range(len(st["parts"]))])
    m.to_csv(MERGED, index=False)
    log(f"merged {len(m)} flows; calibration start")
    with open(HERE / "v11_calibrate_stdout.txt", "w") as f:
        r = subprocess.run([sys.executable, str(HERE / "v11_calibrate_java.py")], stdout=f, stderr=subprocess.STDOUT, cwd=HERE)
    log(f"calibration exit {r.returncode}")
    log("PIPELINE_DONE" if r.returncode == 0 else "PIPELINE_FAILED")
    return r.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        log(f"PIPELINE_FAILED {type(exc).__name__}: {exc}")
        raise
