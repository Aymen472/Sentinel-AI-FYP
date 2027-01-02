"""New programs without a valid signature (rules 3.0). Pure functions: no Elasticsearch, no model, nothing is blocked.

Network traffic alone did not show unknown malware well enough (phase-3 zero-day rounds R1-R14). These rules look at the PC instead:
  connect   a program without a valid digital signature, whose content was never seen before, connects to a public address (Sysmon Event 3)
  startup   a new startup entry (Run key, startup folder, scheduled task, service) starts a program without a valid signature, or a
            script host (powershell, wscript, rundll32, ...), which is signed itself but runs anything
No virus name or known-bad list is needed. What the rules cannot see is listed in research/new_programs_v1/REPORT.md.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from slow_theft import alert_doc

RULES_VERSION = "live-rules-3.0"
RISK = {"connect": 55.0, "startup": 55.0, "host": 50.0, "both": 85.0, "damaged": 85.0}
UNSIGNED = {"NotSigned", "UnknownError", "NotTrusted", "HashMismatch", "NotSupportedFileFormat", "Incompatible"}
ADMIN_ONLY = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")
STORE_APPS = "c:\\program files\\windowsapps\\"  # Windows signs the whole package, not the .exe, and only the system can write here
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe",
                "installutil.exe", "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe", "bash.exe", "wsl.exe"}
TECHNIQUES = {"connect": {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"},
              "startup": {"id": "T1547", "name": "Boot or Logon Autostart Execution", "tactic": "Persistence"},
              "scheduled task": {"id": "T1053.005", "name": "Scheduled Task/Job: Scheduled Task", "tactic": "Persistence"},
              "service": {"id": "T1543.003", "name": "Create or Modify System Process: Windows Service", "tactic": "Persistence"}}

Entry = Dict[str, str]  # place, name, command


def is_public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(address).split("%")[0])
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


def base(path: str) -> str:
    return path.rsplit("\\", 1)[-1].lower()


def program_of(command: str, exists: Callable[[str], bool], env: Dict[str, str], which: Callable[[str], Optional[str]] = lambda n: None) -> str:
    """The program a startup command runs. Unquoted paths with spaces are tried the way Windows does, shortest first."""
    low = {k.lower(): v for k, v in env.items()}
    cmd = re.sub(r"%([^%]+)%", lambda m: low.get(m[1].lower(), m[0]), command.strip())
    root = low.get("systemroot", r"C:\Windows")
    cmd = re.sub(r'^("?)\\\?\?\\', r"\1", cmd)
    cmd = re.sub(r'^("?)\\?systemroot\\', lambda m: m[1] + root + "\\", cmd, flags=re.I)
    cmd = re.sub(r'^("?)(system32|syswow64)\\', lambda m: m[1] + root + "\\" + m[2] + "\\", cmd, flags=re.I)
    if cmd.startswith('"'):
        words = [cmd[1:].split('"', 1)[0]]
    else:
        parts = cmd.split(" ")
        words = [" ".join(parts[:i]) for i in range(1, len(parts) + 1)]
    for w in words:
        for c in (w, w + ".exe"):
            if "\\" in c and exists(c):
                return c
    first = words[0]
    if "\\" not in first and first:
        return which(first) or first
    return first


def entry_key(e: Entry) -> str:
    """Same command at the same kind of place = same entry. The name is left out: some programs make a new one each time."""
    return f"{e['place']}|{' '.join(e['command'].lower().split())}"


def connections(events: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Sysmon Event 3 documents -> per program path (lower case): public addresses, ports, accounts, first and last time, process ids"""
    out: Dict[str, Dict[str, Any]] = {}
    for src in events:
        d = (src.get("winlog") or {}).get("event_data") or {}
        path, ip = str(d.get("Image") or ""), str(d.get("DestinationIp") or "")
        if str(d.get("Initiated", "true")).lower() != "true" or "\\" not in path or not is_public(ip):
            continue
        when = datetime.fromisoformat(src["@timestamp"].replace("Z", "+00:00"))
        r = out.setdefault(path.lower(), {"path": path, "addresses": set(), "ports": set(), "users": {}, "first": when, "last": when, "guids": set()})
        r["addresses"].add(ip)
        r["ports"].add(str(d.get("DestinationPort") or "?"))
        user = str(d.get("User") or "").strip()
        r["users"][user] = r["users"].get(user, 0) + 1
        r["guids"].add(str(d.get("ProcessGuid") or ""))
        r["first"], r["last"] = min(r["first"], when), max(r["last"], when)
    return out


def verdict(path: str, status: str) -> str:
    """ok | unsigned | damaged | gone | unknown. A file that is gone is only judged outside folders that need admin rights to write."""
    if status == "Valid":
        return "ok"
    if status == "HashMismatch":
        return "damaged"
    if status == "NotSigned" and path.lower().startswith(STORE_APPS):
        return "ok"
    if status in UNSIGNED:
        return "unsigned"
    if status == "Missing":
        return "unknown" if path.lower().startswith(ADMIN_ONLY) else "gone"
    return "unknown"


_WHY = {"unsigned": "without a valid digital signature", "damaged": "whose digital signature no longer fits the file",
        "gone": "that was already deleted, so its signature could not be checked"}


def connect_reason(path: str, why: str, r: Dict[str, Any]) -> str:
    return (f"New program {_WHY[why]} connected to the internet (Sysmon Event 3: {base(path)}, {len(r['addresses'])} public address(es), "
            f"port {', '.join(sorted(r['ports'])[:5])})")


def startup_finding(e: Entry, path: str, status: str) -> Optional[Tuple[str, str]]:
    """(kind, reason) for one NEW startup entry, or None."""
    why = verdict(path, status)
    where = {"startup": "the startup list"}.get(e["place"], "a " + e["place"])
    if why in _WHY:
        return ("damaged" if why == "damaged" else "startup"), f"Program {_WHY[why]} was added to {where} ({base(path)}, entry {e['name'][:60]})"
    if base(path) in SCRIPT_HOSTS:
        return "host", f"New startup entry runs a script or library through {base(path)} ({where}, entry {e['name'][:60]})"
    return None


def risk(kinds: Iterable[str]) -> float:
    k = set(kinds)
    if "damaged" in k:
        return RISK["damaged"]
    return RISK["both"] if "connect" in k and k & {"startup", "host"} else max(RISK[x] for x in k)


def alert(host: str, role: str, user: str, key: str, path: str, sha: str, found: Dict[str, str], places: List[str], when: datetime) -> Tuple[str, Dict[str, Any]]:
    """One document per program content (or per startup command). found: kind -> reason."""
    name = user if "\\" in user else f"{host}\\{user or 'SYSTEM'}"
    doc = alert_doc(name, role, when, [found[k] for k in sorted(found)], risk(found), {f"new_program_{k}": 1 for k in sorted(found)},
                    "programs new to this PC")
    doc["host"] = {"name": host}
    doc["sentinel"]["rules_version"] = RULES_VERSION
    doc["process"] = {"executable": path, "name": base(path), **({"hash": {"sha256": sha}} if sha else {})}
    tech = ([TECHNIQUES["connect"]] if "connect" in found else []) + [TECHNIQUES.get(p, TECHNIQUES["startup"]) for p in sorted(set(places))]
    doc["threat"] = {"framework": "MITRE ATT&CK", "technique": {"id": [t["id"] for t in tech], "name": [t["name"] for t in tech]},
                     "tactic": {"name": sorted({t["tactic"] for t in tech})},
                     "sentinel_tags": [{**t, "confidence": "approximate"} for t in tech]}
    return f"live-newprogram-{host}-{key}".replace(" ", "_").replace("\\", "-"), doc
