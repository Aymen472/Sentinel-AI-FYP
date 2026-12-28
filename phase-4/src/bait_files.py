"""Bait files and read-then-send chain for live Windows scoring (rules 2.6). Pure functions: no Elasticsearch, no model.

  bait   ONE read of a decoy file in a protected folder by a person account. Nobody needs these files, so no count is used.
  chain  at least CHAIN_FILES protected files read, then an upload or packing command or a USB copy by the same user.
Fixed in phase-4/research/bait_chain_v1/protocol.json before any event was replayed.

The names of the decoys are only in config/bait_files.local.json (git-ignored, the repository is public). Alerts never name them.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Tuple

from data_theft_signals import _files_only, is_exfil_command
from live_rules import is_service_identity
from slow_theft import alert_doc, doc_id, file_kind
from windows_cmdline_signals import _cmdline

RULES_VERSION = "live-rules-2.6"
CONFIG = Path(__file__).resolve().parents[1] / "config" / "bait_files.local.json"
RISK_BAIT, RISK_CHAIN, HIGH = 85.0, 80.0, 75.0
CHAIN_FILES, CHAIN_BEFORE, CHAIN_AFTER = 3, timedelta(minutes=60), timedelta(minutes=5)
# Windows Search runs partly in the user's name. Full paths: a copy elsewhere with the same name still counts.
_INDEXER = {r"c:\windows\system32\searchprotocolhost.exe", r"c:\windows\system32\searchfilterhost.exe", r"c:\windows\system32\searchindexer.exe"}


class Access(NamedTuple):
    user: str   # HOST\name
    when: datetime
    kind: str   # read | usb | command
    name: str   # file, empty for a command
    program: str = ""  # full path of the program, lower case


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def load_baits(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Every decoy that exists or existed: path, from, to (None = still there). Raises on a damaged file: a silent [] would
    switch the rule off unnoticed. No file at all means no decoys were made on this PC."""
    p = path or CONFIG
    return json.loads(p.read_text(encoding="utf-8"))["files"] if p.exists() else []


def is_bait(name: str, when: datetime, baits: Iterable[Dict[str, Any]]) -> bool:
    return any(name == b["path"].lower() and _time(b["from"]) <= when and (not b["to"] or when < _time(b["to"])) for b in baits)


def accesses(events: Iterable[Dict[str, Any]], folders: List[str], actor: Callable[[Dict[str, Any]], str]) -> List[Access]:
    """Reads of protected files, USB writes and send/pack commands of person accounts, oldest first."""
    out, seen = [], set()
    for ev in events:
        wl = ev.get("winlog") or {}
        host, rec = str((ev.get("host") or {}).get("name") or ""), wl.get("record_id")
        if rec is not None and (host, str(rec)) in seen:  # some events are stored twice
            continue
        seen.add((host, str(rec)))
        hit = file_kind(ev, folders)
        program = str((wl.get("event_data") or {}).get("ProcessName") or "").lower()
        if hit and program in _INDEXER:
            continue
        if not hit and str(wl.get("event_id") or "") == "4688" and is_exfil_command(_cmdline(ev), folders):
            hit = ("command", "")
        if hit:
            name = actor(ev)
            if not is_service_identity(name):
                out.append(Access(f"{host}\\{name}", _time(ev["@timestamp"]), *hit, program))
    return sorted(out, key=lambda a: a.when)


def _hour(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y%m%d%H")


def judge_bait(acc: Iterable[Access], baits: List[Dict[str, Any]]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """(user, UTC hour) -> number of different bait files opened and the last time"""
    names: Dict[Tuple[str, str], Dict[str, datetime]] = {}
    for a in acc:
        if a.kind == "read" and is_bait(a.name, a.when, baits):
            names.setdefault((a.user, _hour(a.when)), {})[a.name] = a.when
    return {k: {"files": len(v), "when": max(v.values())} for k, v in names.items()}


def judge_chain(acc: List[Access]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """(user, UTC hour of the action) -> most files read around one action, kinds of action, last time"""
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for act in acc:
        if act.kind == "read":
            continue
        near = {a.name for a in acc if a.kind == "read" and a.user == act.user and act.when - CHAIN_BEFORE <= a.when <= act.when + CHAIN_AFTER}
        n = len(_files_only(near))
        if n >= CHAIN_FILES:
            r = out.setdefault((act.user, _hour(act.when)), {"files": 0, "kinds": set(), "when": act.when})
            r["files"], r["when"] = max(r["files"], n), max(r["when"], act.when)
            r["kinds"].add(act.kind)
    return out


def hourly_id(user: str, hour: str) -> str:
    """Document of the hourly scoring for the same user and hour (run_elk_pipeline.fetch_windows_events_as_sessions)."""
    host, name = user.split("\\", 1)
    return f"live-win-{host}-{name}".replace(" ", "_").replace("\\", "_") + f"-{hour}"


def covers_chain(doc: Optional[Dict[str, Any]]) -> bool:
    """The hourly alert is already high and already tells both halves of the chain."""
    s = (doc or {}).get("sentinel") or {}
    text = " ".join(s.get("reasons") or []).lower()
    return bool(s.get("alert")) and float(s.get("risk_score") or 0) >= HIGH and "mass read of protected files" in text and \
        ("data upload or protected-folder" in text or "bulk copy to usb" in text)


def alerts(role: str, bait: Dict[Tuple[str, str], Dict[str, Any]], chain: Dict[Tuple[str, str], Dict[str, Any]]) -> List[Tuple[str, Dict[str, Any]]]:
    """(document id, document); ids are per user and hour, so a repeated run updates its own document only"""
    out = []
    for (user, hour), r in sorted(bait.items()):
        doc = alert_doc(user, role, r["when"], [f"Bait file opened (Event 4663: {r['files']} decoy file(s) that nobody needs)"], RISK_BAIT,
                        {"bait_files_opened": r["files"]}, "decoy files in the protected folder")
        out.append((doc_id("bait", user, hour), doc))
    for (user, hour), r in sorted(chain.items()):
        what = [t for k, t in (("command", "Protected files read, then sent or packed by a command (Events 4663, 4688)"),
                               ("usb", "Protected files read, then written to USB storage (Event 4663)")) if k in r["kinds"]]
        what.append(f"Protected files opened around it: {r['files']} different files")
        doc = alert_doc(user, role, r["when"], what, RISK_CHAIN, {"chain_files_read": r["files"]}, "reads from 60 minutes before the action")
        out.append((doc_id("chain", user, hour), doc))
    for _, doc in out:
        doc["sentinel"]["rules_version"] = RULES_VERSION
    return out
