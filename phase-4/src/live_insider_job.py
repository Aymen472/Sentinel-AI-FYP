"""Scheduled live insider scoring (Phase 4 UEBA on live Windows events), meant to run every 10 minutes.

Each run scores ALIGNED clock-hour windows with run_elk_pipeline.py --mode live-windows:
  - the current hour so far   [HH:00, now)
  - the previous full hour    [HH-1:00, HH:00)   only during the first 15 minutes of an hour, so events from
                                                   the last minutes of an hour are still scored once complete.
Document ids are user + hour, so a re-run inside the same hour updates that user's document instead of creating a
new alert; the dashboard watcher dedupes by index/_id and posts an alert once. A re-run sees more events, so its result
normally replaces the earlier one, but a stored alert is never replaced by a lower score (run_elk_pipeline.index_live_docs).

After the hours, slow_theft_job.py adds up the file events of the local day and the last 7 days (rules 2.3). new_program_job.py
looks for unsigned programs that are new to this PC (rules 3.0, alert only). Once a day after
midnight slow_theft_job.py refreshes the user's own baseline; it works in short steps and its failure never stops the scoring.

- Frozen model only (read); nothing is trained or changed.
- A lock file stops overlapping runs; output goes to phase-4/logs/live_insider_job.log (kept under 2 MB).
- Runs as the current user without admin rights. Remove the schedule with:
    Unregister-ScheduledTask -TaskName "Sentinel-AI Live Insider Scoring" -Confirm:$false

Usage:  phase-4\\.venv-phase4\\Scripts\\python.exe phase-4\\src\\live_insider_job.py [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PHASE4 = Path(__file__).resolve().parents[1]
PIPELINE = PHASE4 / "src" / "run_elk_pipeline.py"
SLOW = PHASE4 / "src" / "slow_theft_job.py"
NEW_PROGRAMS = PHASE4 / "src" / "new_program_job.py"
LOG = PHASE4 / "logs" / "live_insider_job.log"
LOCK = PHASE4 / "logs" / "live_insider_job.lock"
DAILY_STATE = PHASE4 / "logs" / "live_insider_daily.json"
LOG_MAX = 2 * 1024 * 1024
LOCK_STALE_SECONDS = 30 * 60
PREVIOUS_HOUR_GRACE_MIN = 15
DAILY_MAX_FAILURES = 3
# The scheduled task is ended after 10 minutes, which would leave the lock behind, so all steps together stay below that. A step
# that is cut off (Elasticsearch overloaded) is simply repeated by the next run, and it does not hold up the steps after it.
WINDOW_SECONDS, SLOW_SECONDS, NEW_SECONDS, DAILY_SECONDS = 180, 110, 110, 200
DAILY_START_WITHIN = 240  # no daily refresh when the scoring itself was slow


def windows_for(now: datetime) -> List[Tuple[datetime, datetime]]:
    """Aligned windows to score at `now` (UTC): previous full hour (first 15 min only), then current hour so far."""
    now = now.astimezone(timezone.utc)
    hour = now.replace(minute=0, second=0, microsecond=0)
    out = []
    if now.minute < PREVIOUS_HOUR_GRACE_MIN:
        out.append((hour - timedelta(hours=1), hour))
    if now > hour:
        out.append((hour, now))
    return out


def _log(msg: str) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    if LOG.exists() and LOG.stat().st_size > LOG_MAX:
        LOG.replace(LOG.with_suffix(".log.1"))
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}\n")


def _owner_gone() -> bool:
    """True when the process that wrote the lock no longer runs (Task Scheduler ended it, or the PC went down)."""
    try:
        pid = int(LOCK.read_text())
    except (OSError, ValueError):
        return False
    if os.name != "nt":
        return False
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ctypes.get_last_error() == 87  # no such process; any other error: assume it runs
    code = ctypes.c_ulong()
    ok = k32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(code))
    k32.CloseHandle(ctypes.c_void_p(handle))
    return bool(ok) and code.value != 259  # STILL_ACTIVE


def _acquire_lock() -> bool:
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(LOCK), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        return True
    except FileExistsError:
        if time.time() - LOCK.stat().st_mtime > LOCK_STALE_SECONDS or _owner_gone():  # a crashed run left it behind
            LOCK.unlink(missing_ok=True)
            return _acquire_lock()
        return False


def daily_due(state: Dict[str, Any], now: datetime) -> bool:
    """The daily refresh: once per local day, after the last events of yesterday have arrived, at most 3 failed tries."""
    local = now.astimezone()
    if local.hour == 0 and local.minute < PREVIOUS_HOUR_GRACE_MIN:
        return False
    if state.get("date") != local.date().isoformat():
        return True
    return not state.get("done") and state.get("failures", 0) < DAILY_MAX_FAILURES


def _start(name: str, args: List[str], timeout: int) -> int:
    """Run one script at low priority and log its result line. Never raises."""
    t0 = time.monotonic()
    try:
        p = subprocess.Popen([sys.executable, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             creationflags=getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            out, errors = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:  # python.exe of a venv is only a launcher: end the real process below it too
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            raise
        rc, summary = p.returncode, " ".join((out or "").split())[-400:]
        err = " ".join((errors or "").strip().splitlines()[-1:])[:300] if rc else ""
    except (subprocess.TimeoutExpired, OSError) as exc:
        rc, summary, err = 1, "", type(exc).__name__
    _log(f"{name} rc={rc} {time.monotonic() - t0:.1f}s {summary} {err}".rstrip())
    return rc


def daily(now: datetime) -> None:
    try:
        state = json.loads(DAILY_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    if not daily_due(state, now):
        return
    today = now.astimezone().date().isoformat()
    failures = state.get("failures", 0) if state.get("date") == today else 0
    rc = _start("daily refresh", [str(SLOW), "--daily", "--max-seconds", str(DAILY_SECONDS)], DAILY_SECONDS + 120)
    DAILY_STATE.write_text(json.dumps({"date": today, "done": rc == 0, "failures": failures + (rc not in (0, 3))}), encoding="utf-8")


def run(now: Optional[datetime] = None, dry_run: bool = False) -> int:
    if not _acquire_lock():
        _log("skip: previous run still active")
        return 0
    rc_all, began = 0, time.monotonic()
    try:
        for start, end in windows_for(now or datetime.now(timezone.utc)):
            cmd = [sys.executable, str(PIPELINE), "--mode", "live-windows",
                   "--window-start", start.isoformat(), "--window-end", end.isoformat()]
            if dry_run:
                cmd += ["--dry-run", "--dry-run-out", str(LOG.parent / "live_insider_job_dryrun.jsonl")]
            rc_all = _start(f"window {start:%Y-%m-%dT%H:%M}..{end:%H:%M}Z", cmd[1:], WINDOW_SECONDS) or rc_all
        rc_all = _start("slow theft", [str(SLOW)] + (["--dry-run"] if dry_run else []), SLOW_SECONDS) or rc_all
        rc_all = _start("new programs", [str(NEW_PROGRAMS)] + (["--dry-run"] if dry_run else []), NEW_SECONDS) or rc_all
        if not dry_run and time.monotonic() - began < DAILY_START_WITHIN:
            daily(now or datetime.now(timezone.utc))
    finally:
        LOCK.unlink(missing_ok=True)
    return rc_all


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true")
    sys.exit(run(dry_run=ap.parse_args().dry_run))
