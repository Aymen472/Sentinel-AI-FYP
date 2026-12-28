"""Protected files read by programs that send files out (rules 2.7). Pure functions: no Elasticsearch, no model.

When somebody attaches or uploads a file, the browser, messenger, mail or cloud sync program reads it itself, and Event 4663 names
that program. ONE read is an alert. A type the program also displays (a pdf in a browser) may only have been viewed: medium at most.
Programs and types are in config/upload_programs.json; fixed in phase-4/research/upload_programs_v1/protocol.json before any test.
"""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from bait_files import Access, _hour, is_bait
from slow_theft import alert_doc, doc_id

RULES_VERSION = "live-rules-2.7"
CONFIG = Path(__file__).resolve().parents[1] / "config" / "upload_programs.json"
RISK = {"sent": (80.0, 90.0), "shown": (50.0, 65.0)}  # one file, SEVERAL files within WINDOW
SEVERAL, WINDOW = 3, timedelta(minutes=10)
_UNFINISHED = {"crdownload", "part", "partial", "tmp", "download"}
_TEXT = {"sent": "Protected file attached or uploaded by a {} (Event 4663: {} file(s), {}, read by {})",
         "shown": "Protected file opened or uploaded in a {} (Event 4663: {} file(s), {}, read by {}; this type can also just be viewed there)"}

Groups = Dict[str, Tuple[str, frozenset]]  # program -> (group, types it can display)


def load_groups(path: Optional[Path] = None) -> Groups:
    """Raises on a missing or damaged file: a silent {} would switch the rule off unnoticed."""
    raw = json.loads((path or CONFIG).read_text(encoding="utf-8-sig"))["groups"]
    return {p.lower(): (name, frozenset(g["shows"])) for name, g in raw.items() for p in g["programs"]}


def file_type(name: str) -> str:
    stem, dot, ext = name.rsplit("\\", 1)[-1].rpartition(".")
    return ext.lower() if dot and stem else ""


def judge(acc: Iterable[Access], groups: Groups, baits: List[Dict[str, Any]] = (),
          is_folder: Callable[[str], bool] = lambda name: False) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """(user, UTC hour) -> highest risk, last time, and files, types and programs per (kind, group)"""
    reads = []
    for a in acc:
        program = a.program.rsplit("\\", 1)[-1]
        if a.kind != "read" or program not in groups:
            continue
        group, shows = groups[program]
        ext = file_type(a.name)
        if ext in _UNFINISHED or is_bait(a.name, a.when, baits) or is_folder(a.name):
            continue
        reads.append((a, "shown" if ext in shows else "sent", group, program, ext))
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for a, kind, group, program, ext in reads:
        near = {b.name for b, k, *_ in reads if k == kind and b.user == a.user and a.when - WINDOW <= b.when <= a.when}
        r = out.setdefault((a.user, _hour(a.when)), {"risk": 0.0, "when": a.when, "parts": {}})
        r["risk"], r["when"] = max(r["risk"], RISK[kind][len(near) >= SEVERAL]), max(r["when"], a.when)
        files, types, programs = r["parts"].setdefault((kind, group), (set(), set(), set()))
        files.add(a.name)
        types.add("." + ext if ext else "no extension")
        programs.add(program)
    return out


def alerts(role: str, found: Dict[Tuple[str, str], Dict[str, Any]]) -> List[Tuple[str, Dict[str, Any]]]:
    """(document id, document), one per user and hour; file names are not repeated in the alert"""
    out = []
    for (user, hour), r in sorted(found.items()):
        parts = sorted(r["parts"].items())  # "sent" sorts before "shown"
        reasons = [_TEXT[kind].format(group, len(files), ", ".join(sorted(types)), ", ".join(sorted(programs)))
                   for (kind, group), (files, types, programs) in parts]
        count = lambda kind: len(set().union(*(p[0] for k, p in parts if k[0] == kind)))  # noqa: E731
        doc = alert_doc(user, role, r["when"], reasons, r["risk"], {"upload_program_files": count("sent"), "upload_or_view_files": count("shown")},
                        "programs that send files out")
        doc["sentinel"]["rules_version"] = RULES_VERSION
        out.append((doc_id("upload", user, hour), doc))
    return out
