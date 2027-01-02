"""Reads and writes for new_programs.py (rules 3.0). Started by live_insider_job.py every 10 minutes. Alert only: nothing is blocked.

  new_program_job.py [--dry-run]    startup entries of this PC compared with the last run; Sysmon Event 3 since the last run
  new_program_job.py --learn FILE   once: take the unsigned programs in FILE (JSON list of paths, from the 4688 history) as known

Each run starts with the rules for Windows' own tools (system_tools.py, rules 3.1); an error there does not stop the rest.

The first run only records the startup entries that exist. Connections are judged once Sysmon is installed and this account may read
sentinel-sysmon-*; until then the result line says "sysmon": "no data".
Local files in data/live_baseline (git-ignored): new_programs.json (known contents, startup entries, signature cache, last event time).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_elk_pipeline as pipe  # noqa: E402
import new_programs as np_  # noqa: E402
import system_tools_job as tools_job  # noqa: E402
from live_rules import BASELINE_PATH  # noqa: E402

ES, INDEX, ROLE, SYSMON = "https://127.0.0.1:9200", "sentinel-insider-alerts", "analyst", "sentinel-sysmon-*"
STATE = BASELINE_PATH.parent / "new_programs.json"
HELPER = Path(__file__).resolve().parent / "host_programs.ps1"
OVERLAP, MAX_BACK = timedelta(minutes=15), timedelta(hours=48)  # events arrive late; after a long pause at most this far back
MAX_CHECKS = 40  # new files checked per run; the rest waits for the next run
FIELDS = ["@timestamp", *(f"winlog.event_data.{k}" for k in ("Image", "ProcessGuid", "User", "Initiated", "DestinationIp", "DestinationPort", "Hashes"))]
RUN_KEYS = [("HKCU", r"Software\Microsoft\Windows\CurrentVersion"), ("HKLM", r"Software\Microsoft\Windows\CurrentVersion"),
            ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion")]


def helper(mode: str, paths: List[str] = (), timeout: int = 90) -> List[Dict[str, str]]:
    with tempfile.TemporaryDirectory() as t:
        src, out = Path(t) / "in.json", Path(t) / "out.json"
        src.write_text(json.dumps(list(paths)), encoding="utf-8")
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(HELPER), "-Mode", mode,
                        "-InFile", str(src), "-OutFile", str(out)], check=True, capture_output=True, timeout=timeout,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return json.loads(out.read_text(encoding="utf-8-sig"))


def registry_entries() -> List[np_.Entry]:
    import winreg
    hives, out = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}, []
    for hive, key in RUN_KEYS:
        for sub in ("Run", "RunOnce"):
            try:
                with winreg.OpenKey(hives[hive], f"{key}\\{sub}") as k:
                    values = [winreg.EnumValue(k, i) for i in range(winreg.QueryInfoKey(k)[1])]
            except FileNotFoundError:
                continue
            out += [{"place": "startup", "name": n, "command": str(v)} for n, v, _ in values if str(v).strip()]
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") as k:
        for i in range(winreg.QueryInfoKey(k)[0]):
            name = winreg.EnumKey(k, i)
            try:
                with winreg.OpenKey(k, name) as s:
                    command = str(winreg.QueryValueEx(s, "ImagePath")[0])
            except OSError:  # no program of its own, or not readable without admin rights
                continue
            out.append({"place": "service", "name": name, "command": command})
    return out


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def stamp(path: str) -> str:
    try:
        s = os.stat(path)
    except OSError:
        return ""
    return f"{s.st_size}-{s.st_mtime_ns}"


def check(paths: List[str], cache: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, str]]:
    """path (lower case) -> status and sha256. Results are kept until size or change time differ. Paths over the limit are left out."""
    out, todo = {}, []
    for p in dict.fromkeys(paths):
        st, old = stamp(p), cache.get(p.lower())
        if old and st and old["stamp"] == st:
            out[p.lower()] = old
        elif not st and not os.path.exists(p):
            out[p.lower()] = {"stamp": "", "status": "Missing", "sha256": ""}
        else:
            todo.append((p, st))
    todo = sorted(todo, key=lambda x: int(x[1].split("-")[0] or 0))[:MAX_CHECKS]  # small first: one 300 MB file takes as long as 50 small ones
    if todo:
        stamps = dict(todo)
        for r in helper("signatures", list(stamps)):  # may be shorter than asked: see MaxSeconds there
            p, st = r["path"], stamps[r["path"]]
            try:
                digest = "" if r["status"] == "Valid" else sha256(p)
            except OSError:
                digest = ""
            out[p.lower()] = {"stamp": st, "status": r["status"], "sha256": digest}
            if st and r["status"] not in ("Missing", "Unreadable"):
                cache[p.lower()] = out[p.lower()]
    return out


def read_sysmon(since: datetime, now: datetime, host: str, auth, ca) -> Tuple[List[Dict[str, Any]], str]:
    get = lambda event: pipe.fetch_all_events(  # noqa: E731
        ES, [{"term": {"winlog.event_id": event}}, {"term": {"host.name.keyword": host}}], since.isoformat(), now.isoformat(), auth, ca, fields=FIELDS, index=SYSMON)
    try:
        hits, complete = get("3")
    except pipe.requests.HTTPError as exc:
        if exc.response is not None and exc.response.status_code in (403, 404):
            return [], "no data"
        raise
    return [h["_source"] for h in hits], ("ok" if complete else "incomplete") if hits else "no data"


def started_hash(guids: set, host: str, auth, ca) -> str:
    """SHA-256 from Sysmon Event 1, for a program whose file is already gone."""
    q = {"size": 1, "_source": ["winlog.event_data.Hashes"], "query": {"bool": {"filter": [
        {"term": {"winlog.event_id": "1"}}, {"term": {"host.name.keyword": host}}, {"terms": {"winlog.event_data.ProcessGuid.keyword": sorted(guids)[:100]}}]}}}
    r = pipe.requests.post(f"{ES}/{SYSMON}/_search", json=q, auth=auth, verify=str(ca), timeout=30)
    r.raise_for_status()
    for h in r.json()["hits"]["hits"]:
        for part in str(h["_source"]["winlog"]["event_data"].get("Hashes", "")).split(","):
            if part.upper().startswith("SHA256="):
                return part[7:].lower()
    return ""


def load() -> Dict[str, Any]:
    empty = {"known": {}, "startup": None, "signatures": {}, "found": {}, "since": None, "tools_since": None}
    return {**empty, **(json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {})}


def save(state: Dict[str, Any]) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    tmp.replace(STATE)


def learn(paths: List[str], state: Dict[str, Any]) -> List[str]:
    """Contents of the given files that carry no valid signature become known. Returns their paths."""
    got = []
    for i in range(0, len(paths), MAX_CHECKS):
        part, done = [p for p in paths[i:i + MAX_CHECKS] if os.path.exists(p)], {}
        while len(done) < len({p.lower() for p in part}):
            done.update(check([p for p in part if p.lower() not in done], state["signatures"]))
        for p, r in done.items():
            if r["sha256"] and np_.verdict(p, r["status"]) in ("unsigned", "damaged"):
                state["known"][r["sha256"]] = p
                got.append(p)
    return got


def run(now: datetime, host: str, state: Dict[str, Any], auth, ca) -> Tuple[List[Tuple[str, Dict[str, Any]]], Dict[str, Any]]:
    user = os.environ.get("USERNAME", "local-operator")
    touched: Dict[str, Dict[str, Any]] = {}

    def note(key: str, kind: str, reason: str, path: str, sha: str, who: str, when: datetime, place: str = "") -> None:
        f = state["found"].setdefault(key, {"reasons": {}, "places": [], "path": path, "sha256": sha, "user": who})
        f["reasons"][kind] = reason
        f["places"] += [place] if place and place not in f["places"] else []
        touched[key] = {"when": max(when, touched.get(key, {"when": when})["when"])}

    # 1. startup entries
    entries = registry_entries() + helper("tasks")
    seen, first = {np_.entry_key(e): e for e in entries}, state["startup"] is None
    fresh = [] if first else [(k, e) for k, e in seen.items() if k not in state["startup"]]
    paths = {k: np_.program_of(e["command"], os.path.isfile, dict(os.environ), shutil.which) for k, e in fresh}
    checked = check([p for p in paths.values() if "\\" in p], state["signatures"])
    later = set()
    for k, e in fresh:
        p = paths[k]
        if "\\" not in p:
            r = {"status": "Unreadable", "sha256": ""}  # a bare name that is not on the search path
        elif p.lower() in checked:
            r = checked[p.lower()]
        else:  # over the limit of this run: still new next time
            later.add(k)
            continue
        hit = np_.startup_finding(e, p, r["status"])
        if hit:
            key = r["sha256"][:16] if r["sha256"] else hashlib.sha256(k.encode()).hexdigest()[:16]
            note(key, *hit, p, r["sha256"], user, now, e["place"])
    state["startup"] = sorted(({*seen} if first else {*state["startup"], *seen}) - later)

    # 2. connections
    since = max(datetime.fromisoformat(state["since"]) - OVERLAP if state["since"] else now - OVERLAP, now - MAX_BACK)
    events, sysmon = read_sysmon(since, now, host, auth, ca)
    conns = np_.connections(events)
    checked = check([c["path"] for c in conns.values()], state["signatures"])
    unknown = 0
    for p, c in conns.items():
        r = checked.get(p)
        why = np_.verdict(p, r["status"]) if r else "unknown"
        if why == "ok":
            continue
        if why == "unknown":
            unknown += 1
            continue
        sha = r["sha256"] or started_hash(c["guids"], host, auth, ca)
        if sha in state["known"] and why != "damaged":
            continue
        key = sha[:16] if sha else hashlib.sha256(p.encode()).hexdigest()[:16]
        if "connect" in state["found"].get(key, {"reasons": {}})["reasons"]:  # one alert per program content
            continue
        note(key, "connect", np_.connect_reason(c["path"], why, c), c["path"], sha, max(c["users"], key=c["users"].get), c["last"])
        if why == "damaged":
            state["found"][key]["reasons"]["damaged"] = state["found"][key]["reasons"].pop("connect")
    left = len(conns) - len([p for p in conns if p in checked])
    if sysmon != "no data" and not left:  # otherwise the same events are read again
        state["since"] = now.isoformat()
    elif sysmon == "no data" and not state["since"]:
        state["since"] = now.isoformat()

    alerts = []
    for key, t in touched.items():
        f = state["found"][key]
        alerts.append(np_.alert(host, ROLE, f["user"], key, f["path"], f["sha256"], f["reasons"], f["places"], t["when"]))
    return alerts, {"mode": "new-programs", "first_run": first, "startup_entries": len(seen), "new_entries": len(fresh), "sysmon": sysmon, "connecting_programs": len(conns),
                    "not_judged": unknown - left, "waiting": left + len(later), "known_unsigned": len(state["known"])}


def write(alerts: List[Tuple[str, Dict[str, Any]]], now: datetime, auth, ca) -> int:
    if not alerts:
        return 0
    for _, d in alerts:
        d["event"]["ingested"] = now.isoformat()
    res = pipe.index_live_docs(ES, INDEX, [d for _, d in alerts], [i for i, _ in alerts], auth, ca)
    if res["errors"]:
        raise RuntimeError("an alert was not written; the next run repeats it")  # the state is not saved
    return res["indexed"]


def system_tools(now: datetime, host: str, state: Dict[str, Any], auth, ca, dry_run: bool) -> Tuple[List[Tuple[str, Dict[str, Any]]], Dict[str, Any]]:
    try:
        alerts, test, out = tools_job.run(now, host, state["tools_since"], auth, ca)
        if not dry_run:
            write(alerts, now, auth, ca)
            tools_job.log_test(test)
            state["tools_since"] = now.isoformat()
        return alerts, {**out, "system_tool_alerts": len(alerts)}
    except Exception as exc:  # noqa: BLE001  the same hours are read again next time
        return [], {"system_tools_error": type(exc).__name__}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--learn", type=Path)
    a = ap.parse_args()
    state = load()
    if a.learn:
        got = learn(json.loads(a.learn.read_text(encoding="utf-8-sig")), state)
        if not a.dry_run:
            latest = load()  # a scheduled run may have saved in the meantime
            latest["known"].update(state["known"])
            latest["signatures"].update(state["signatures"])
            save(latest)
        print("\n".join(sorted(got)))
        return 0
    auth, ca = pipe.resolve_es_auth_and_ca(pipe.find_phase1_dir(None))
    now = datetime.now(timezone.utc)
    tool_alerts, tools = system_tools(now, socket.gethostname(), state, auth, ca, a.dry_run)
    alerts, out = run(now, socket.gethostname(), state, auth, ca)
    written = 0 if a.dry_run else write(alerts, now, auth, ca)
    if not a.dry_run:
        save(state)
    print(json.dumps({**out, "alerts": len(alerts), "written": written, **({"reasons": [d["sentinel"]["reasons"] for _, d in tool_alerts + alerts]} if a.dry_run else {}), **tools}))
    return 1 if "system_tools_error" in tools else 0


if __name__ == "__main__":
    sys.exit(main())
