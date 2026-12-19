"""Scheduled live insider scoring (Phase 4 UEBA on live Windows events), meant to run every 10 minutes.

Each run scores ALIGNED clock-hour windows with run_elk_pipeline.py --mode live-windows:
  - the current hour so far   [HH:00, now)
  - the previous full hour    [HH-1:00, HH:00)   only during the first 15 minutes of an hour, so events from
                                                   the last minutes of an hour are still scored once complete.
Document ids are user + hour, so a re-run inside the same hour updates that user's document instead of creating a
new alert; the dashboard watcher dedupes by index/_id and posts an alert once. A re-run sees more events, so its result
normally replaces the earlier one, but a stored alert is never replaced by a lower score (run_elk_pipeline.index_live_docs).

- Frozen model only (read); nothing is trained or changed.
- A lock file stops overlapping runs; output goes to phase-4/logs/live_insider_job.log (kept under 2 MB).
- Runs as the current user without admin rights. Remove the schedule with:
    Unregister-ScheduledTask -TaskName "Sentinel-AI Live Insider Scoring" -Confirm:$false

Usage:  phase-4\\.venv-phase4\\Scripts\\python.exe phase-4\\src\\live_insider_job.py [--dry-run]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional, Tuple

PHASE4 = Path(__file__).resolve().parents[1]
PIPELINE = PHASE4 / "src" / "run_elk_pipeline.py"
LOG = PHASE4 / "logs" / "live_insider_job.log"
LOCK = PHASE4 / "logs" / "live_insider_job.lock"
LOG_MAX = 2 * 1024 * 1024
LOCK_STALE_SECONDS = 30 * 60
PREVIOUS_HOUR_GRACE_MIN = 15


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


def _acquire_lock() -> bool:
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(LOCK), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        return True
    except FileExistsError:
        if time.time() - LOCK.stat().st_mtime > LOCK_STALE_SECONDS:  # a crashed run left it behind
            LOCK.unlink(missing_ok=True)
            return _acquire_lock()
        return False


def run(now: Optional[datetime] = None, dry_run: bool = False) -> int:
    if not _acquire_lock():
        _log("skip: previous run still active")
        return 0
    rc_all = 0
    try:
        for start, end in windows_for(now or datetime.now(timezone.utc)):
            cmd = [sys.executable, str(PIPELINE), "--mode", "live-windows",
                   "--window-start", start.isoformat(), "--window-end", end.isoformat()]
            if dry_run:
                cmd += ["--dry-run", "--dry-run-out", str(LOG.parent / "live_insider_job_dryrun.jsonl")]
            t0 = time.monotonic()
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600,
                               creationflags=getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))
            summary = " ".join((p.stdout or "").split())[:400]
            err = " ".join((p.stderr or "").strip().splitlines()[-1:])[:300] if p.returncode else ""
            _log(f"window {start:%Y-%m-%dT%H:%M}..{end:%H:%M}Z rc={p.returncode} {time.monotonic() - t0:.1f}s {summary} {err}".rstrip())
            rc_all = rc_all or p.returncode
    finally:
        LOCK.unlink(missing_ok=True)
    return rc_all


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true")
    sys.exit(run(dry_run=ap.parse_args().dry_run))
