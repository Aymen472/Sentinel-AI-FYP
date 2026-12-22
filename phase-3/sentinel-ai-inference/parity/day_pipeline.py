"""CICIDS2017 Tuesday/Wednesday/Thursday captures -> official Java CICFlowMeter flows, while the downloads still run.

Same method as monday_pipeline.py (parts of about 1.8 GB, 180 s warm-up before and 150 s after each window, only flows
that START inside the window are kept, the part is copied into a container volume before Java reads it). The three
days are handled in turn: whichever day has a full part downloaded is converted next, one Java container at a time.
At the end of each day the SHA-256 of the capture must equal the mirror's published value, otherwise that day is not
merged. Pause: create the file java_cfm_out_days.PAUSE (no new Java part starts while it exists; downloads go on).
Restartable: finished parts are kept in java_cfm_out_<day>_full/state.json. Log: day_pipeline.log
Run (Phase 2 venv): python day_pipeline.py
"""
import bisect
import ctypes
import hashlib
import json
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pandas as pd

import monday_pipeline as M

HERE = Path(__file__).resolve().parent
DATA = M.DATA
PAUSE = HERE / "java_cfm_out_days.PAUSE"
DAYS = {
    "Tuesday": (11048283608, "080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57"),
    "Wednesday": (13420789612, "cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186"),
    "Thursday": (8302500180, "38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01"),
}


def log(m):
    with open(HERE / "day_pipeline.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {m}\n")


class Day:
    def __init__(self, name):
        self.name, (self.size, self.sha) = name, DAYS[name]
        self.src = DATA / f"{name}-WorkingHours.hf.pcap"
        self.out = HERE / f"java_cfm_out_{name.lower()}_full"
        self.out.mkdir(exist_ok=True)
        self.state_f = self.out / "state.json"
        self.st = json.loads(self.state_f.read_text()) if self.state_f.exists() else {"parts": [], "done": False, "merged": False}
        self.ix = None

    def ensure_download(self):
        if self.src.exists() and self.src.stat().st_size >= self.size:
            return
        q = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | ? { $_.ProcessId -ne $PID -and "
                            f"$_.CommandLine -like '*download_day_hf.ps1*-Day {self.name}*' }} | measure).Count"],
                           capture_output=True, text=True)
        if q.returncode == 0 and q.stdout.strip() == "0":
            log(f"{self.name}: downloader not running: restarted")
            subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                              str(HERE / "download_day_hf.ps1"), "-Day", self.name], creationflags=0x08000000)

    def next_part(self):
        """(b0, b1, last) of the next part if its data is on disk, else None."""
        if self.st["done"] or not self.src.exists():
            return None
        if self.ix is None:
            M.SRC = self.src
            self.ix = M.Index()
        M.SRC = self.src
        size = self.ix.extend()
        if not self.ix.t:
            return None
        complete = size >= self.size and self.ix.pos >= self.size
        b0 = self.st["parts"][-1]["end"] if self.st["parts"] else self.ix.t[0]
        want = self.ix.offset_at(b0) + M.PART
        k = bisect.bisect_left(self.ix.off, want)
        rest_small = complete and self.size - want < M.PART // 3
        if k < len(self.ix.t) and not rest_small and (complete or self.ix.t[-1] > self.ix.t[k] + M.TAIL + 1):
            return b0, self.ix.t[k], False
        if complete:
            return b0, self.ix.t[-1], True
        return None

    def run_part(self, b0, b1, last):
        i = len(self.st["parts"])
        M.SRC, M.OUT = self.src, self.out
        M.log = lambda m: log(f"{self.name} {m}")
        copy = shutil.disk_usage("C:\\").free >= 3.5e9  # Docker keeps its disk on C:; nearly full -> slow linked read
        if not copy:
            log(f"{self.name} part {i}: C: under 3.5 GB free, Java reads the part over the file share (slow)")
        n = M.convert(i, self.ix, b0, b1, last, prefix=self.name.lower(), copy=copy)
        self.st["parts"].append({"start": b0, "end": b1, "flows_kept": n})
        self.st["done"] = last
        self.state_f.write_text(json.dumps(self.st, indent=1))
        log(f"{self.name} part {i}: {n} flows kept; download {self.src.stat().st_size}/{self.size}")

    def finish(self):
        h = hashlib.sha256()
        with open(self.src, "rb") as f:
            for d in iter(lambda: f.read(16 << 20), b""):
                h.update(d)
        ok = h.hexdigest() == self.sha
        log(f"{self.name} sha256 {h.hexdigest()} {'OK' if ok else 'MISMATCH'}")
        if not ok:
            raise RuntimeError(f"{self.name}: capture hash mismatch")
        parts = [pd.read_csv(self.out / f"{self.name.lower()}_part{i}.kept.csv", low_memory=False)
                 for i in range(len(self.st["parts"]))]
        m = pd.concat(parts)
        m.to_csv(self.out / f"{self.name}-WorkingHours.merged_Flow.csv", index=False)
        self.st["merged"] = True
        self.state_f.write_text(json.dumps(self.st, indent=1))
        log(f"{self.name} merged {len(m)} flows: DAY_DONE")


def main():
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)  # keep awake while this process lives
    days = [Day(d) for d in DAYS]
    log("start " + ", ".join(f"{d.name}: {len(d.st['parts'])} parts done" for d in days))
    while not all(d.st["merged"] for d in days):
        worked = False
        for d in days:
            if d.st["merged"]:
                continue
            d.ensure_download()
            if d.st["done"]:
                d.finish()
                worked = True
                continue
            if PAUSE.exists():
                continue
            nxt = d.next_part()
            if nxt:
                d.run_part(*nxt)
                worked = True
        if not worked:
            time.sleep(60)
    log("PIPELINE_DONE")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        log(f"PIPELINE_FAILED {type(exc).__name__}: {exc}")
        raise
