"""Runs the R6 design steps (prep per SEEN set, then design) only while the laptop is on AC power, at least
MIN_MB of RAM is available and no CNI lab test is running (no Docker container outside the core Sentinel stack, no
process mentioning Sentinel_CNI_Lab). Checks before every step and waits otherwise. Never reads an R6 test capture.
Log: zero_day_r6_gate.log; last line "ZERO_DAY_R6_DESIGN_DONE" or "STOP: ...".
"""
from __future__ import annotations

import ctypes
import subprocess
import os
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = HERE / "zero_day_r6_gate.log"
PY = sys.executable.replace("pythonw.exe", "python.exe")
MIN_MB = int(os.environ.get("ZD_MIN_MB", "2500"))
HOLD = HERE / "zero_day_r6_gate.HOLD"  # while this file exists, no step starts (coordination with the CNI test)
CORE = {"sentinel-dashboard", "sentinel-compliance", "sentinel-elasticsearch", "sentinel-kibana", "sentinel-authelia",
        "sentinel-mfa-proxy", "sentinel-logstash"}
STEPS = ["ctu_r2b", "ctu_r3", "ctu_r4", "ctu_r5", "lab21", "home23", "cse18", "cicids_monday"]
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def log(msg):
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}\n")


class _PS(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte), ("BatteryLifePercent", ctypes.c_byte),
                ("SystemStatusFlag", ctypes.c_byte), ("BatteryLifeTime", ctypes.c_ulong),
                ("BatteryFullLifeTime", ctypes.c_ulong)]


class _MS(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]


def on_ac():
    s = _PS()
    ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s))
    return s.ACLineStatus == 1


def avail_mb():
    m = _MS()
    m.dwLength = ctypes.sizeof(_MS)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return m.ullAvailPhys // (1024 * 1024)


def cni_running():
    r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, creationflags=NO_WINDOW)
    extra = [n for n in r.stdout.split() if n not in CORE and not n.startswith("zd6-")]  # own R6 Java containers
    p = subprocess.run(["powershell", "-NoProfile", "-Command",
                        "(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'Sentinel_CNI_Lab' -and "
                        "$_.CommandLine -notmatch 'Get-CimInstance' }).Count"],
                       capture_output=True, text=True, creationflags=NO_WINDOW)
    n = int((p.stdout.strip() or "0").splitlines()[-1] or 0)
    return extra, n


def wait_ok(step):
    last = ""
    while True:
        ac, mb = on_ac(), avail_mb()
        extra, n = cni_running()
        why = []
        if HOLD.exists():
            why.append("held (zero_day_r6_gate.HOLD present)")
        if not ac:
            why.append("not on AC")
        if mb < MIN_MB:
            why.append(f"only {mb} MB available")
        if extra or n:
            why.append(f"CNI/other test running (containers {extra}, processes {n})")
        if not why:
            log(f"{step}: conditions OK (AC, {mb} MB available)")
            return
        msg = "; ".join(why)
        if msg != last:
            log(f"{step}: waiting: {msg}")
            last = msg
        time.sleep(60)


def run(step, args):
    wait_ok(step)
    log(f"{step}: start")
    with open(HERE / f"zero_day_r6_{step}.log", "w", encoding="utf-8") as fh:
        r = subprocess.run([PY, str(HERE / "zero_day_r6_table.py")] + args, stdout=fh, stderr=subprocess.STDOUT,
                           cwd=HERE, creationflags=NO_WINDOW)
    log(f"{step}: exit {r.returncode}")
    return r.returncode == 0


def main():
    log("gate started")
    for s in STEPS:
        if (HERE / "_r6_cache" / f"{s}.pkl").exists():
            log(f"prep_{s}: cached")
            continue
        if not run(f"prep_{s}", ["prep", s]):
            log(f"STOP: prep {s} failed")
            return
    if not run("design", ["design"]):
        log("STOP: design failed")
        return
    log("ZERO_DAY_R6_DESIGN_DONE")


if __name__ == "__main__":
    main()
