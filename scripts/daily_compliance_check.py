"""Daily compliance check: waits until the database has loaded, then runs the Phase 5 audit and stores the result.

After a restart the database needs up to about 40 minutes to load. An audit in that time would record a wrong, low result, so
nothing is run or written until the cluster is healthy. Exit code 1 = not ready in time; the task then tries again the next day.
Started by scripts/register_rule_check_task.ps1. Log: phase-5/reports/daily_check.log (git-ignored)
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "phase-5" / "reports" / "daily_check.log"
SNAPSHOT = "http://127.0.0.1:8080/api/snapshot?refresh=1"
WAIT_SECONDS, EVERY_SECONDS = 90 * 60, 300


def database_ready() -> bool:
    try:
        with urllib.request.urlopen(SNAPSHOT, timeout=150) as r:
            p = json.load(r).get("platform_health") or {}
    except (OSError, ValueError):
        return False
    return bool(p.get("es_reachable") and p.get("kibana_reachable") and p.get("es_cluster_status") in ("green", "yellow"))


def wait(ready: Callable[[], bool] = database_ready, sleep: Callable[[float], None] = time.sleep) -> bool:
    for _ in range(WAIT_SECONDS // EVERY_SECONDS):
        if ready():
            return True
        sleep(EVERY_SECONDS)
    return ready()


def log(msg: str) -> None:
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}\n")


def main() -> int:
    if not wait():
        log("skipped: the database was not ready")
        return 1
    r = subprocess.run([sys.executable, str(ROOT / "phase-5" / "src" / "run_compliance_audit.py"), "--push-es"], cwd=str(ROOT),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    log(f"audit exit code {r.returncode}" + ("" if r.returncode == 0 else ": " + r.stderr.strip()[-300:]))
    return r.returncode


if __name__ == "__main__":
    raise SystemExit(main())
