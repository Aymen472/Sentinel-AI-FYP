"""Keeps the network attack AI (port 8000) and the flow receiver (8001) running.

Started by the scheduled task "Sentinel-AI Network AI" (scripts/register_network_ai_task.ps1), or by hand with the Phase 2
Python (.venv-team). It never starts the live capture. Every CHECK_SECONDS it looks at both services and starts one that does not answer. A copy that somebody already started by hand is left alone.
The receiver waits until the AI has loaded its models.

Logs: live_spool/service_api.log, service_receiver.log (what the services print) and service_supervisor.log (starts and stops)
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

HERE = Path(__file__).resolve().parent
SPOOL = HERE / "live_spool"
LOCK_PORT = 48002      # bound on loopback while running, so a second supervisor exits at once
CHECK_SECONDS = 15
LOG_MAX = 2 * 1024 * 1024
SERVICES: Dict[str, Dict[str, Any]] = {
    "api": {"script": "app.py", "port": 8000, "needs": None},
    "receiver": {"script": "live_flow_receiver.py", "port": 8001, "needs": "api"},
}


def open_log(name: str) -> Any:
    path = SPOOL / f"service_{name}.log"
    if path.exists() and path.stat().st_size > LOG_MAX:
        path.replace(path.with_suffix(".log.1"))
    return path.open("a", encoding="utf-8")


def log(msg: str) -> None:
    with open_log("supervisor") as fh:
        fh.write(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}\n")


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(2)
        return s.connect_ex(("127.0.0.1", port)) == 0


def ready(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
            return json.load(r).get("status") == "ready"
    except (OSError, ValueError):
        return False


def start(name: str) -> subprocess.Popen:
    env = {"PHASE2_ML_DIR": str(HERE.parents[1] / "phase-2" / "sentinel-ai-ml"), **os.environ,
           "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"}
    with open_log(name) as out:  # the child keeps its own copy of the handle
        return subprocess.Popen([sys.executable, str(HERE / SERVICES[name]["script"])], cwd=str(HERE), env=env,
                                stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, creationflags=0x08000000)


def check(children: Dict[str, Optional[subprocess.Popen]]) -> None:
    """One round: start every service that is neither running as our child nor answering on its port."""
    for name, svc in SERVICES.items():
        child = children.get(name)
        if child is not None:
            if child.poll() is None:
                continue
            log(f"{name} stopped (exit code {child.returncode})")
            children[name] = None
        if port_open(svc["port"]):
            continue
        if svc["needs"] and not ready(SERVICES[svc["needs"]]["port"]):
            continue
        children[name] = start(name)
        log(f"{name} started (process {children[name].pid})")


def main() -> int:
    SPOOL.mkdir(exist_ok=True)
    guard = socket.socket()
    try:
        guard.bind(("127.0.0.1", LOCK_PORT))
    except OSError:
        return 0
    log("supervisor started")
    children: Dict[str, Optional[subprocess.Popen]] = {}
    while True:
        try:
            check(children)
        except Exception as exc:  # for example disk full or not enough memory: try again next round
            try:
                log(f"error: {exc}")
            except OSError:
                pass
        time.sleep(CHECK_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())
