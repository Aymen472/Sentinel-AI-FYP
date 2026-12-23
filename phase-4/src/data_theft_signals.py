"""Data-theft signals for live Windows scoring: protected folders, USB storage, and upload or archive commands.

Input is what Winlogbeat already ships from the Security log once scripts/enable_data_theft_audit.ps1 has been run:
  4663  File System        a file in a watched folder was opened for reading (only folders with an audit entry log this)
  4663  Removable Storage  any access to a file on a USB drive (Windows logs every removable drive, no audit entry needed)
  6416                     a new external device was recognised
  4688                     process command lines (already collected)
Rule layer only; the frozen Phase 4 model is not touched. 4663 gives file names, not sizes, so no data volume is claimed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from windows_cmdline_signals import _SEARCH_ARGS, _cmdline

CONFIG = Path(__file__).resolve().parents[1] / "config" / "watched_folders.json"
READ, WRITE = 0x1, 0x2 | 0x4  # FILE_READ_DATA; FILE_WRITE_DATA | FILE_APPEND_DATA
_DEVICE = re.compile(r"^\\device\\harddiskvolume\d+(?=\\|$)", re.I)
# Written by Windows itself when a drive is plugged in or a folder is viewed.
_OS_FILES = re.compile(r"\\(?:system volume information|\$recycle\.bin)(?:\\|$)|\\(?:desktop\.ini|thumbs\.db)$", re.I)
_USB_STORAGE = re.compile(r"usbstor|\\wpdbusenum|\bdiskdrive\b|\bwpd\b", re.I)

# Commands that send a local file out.
_UPLOAD = re.compile(
    r"\bcurl(?:\.exe)?[\"']?\s[^|;&\n]*?(?<=\s)(?:(?-i:-T)\s*\S|--upload-file\b|(?-i:-F)\s*[\"']?[\w.-]+=@|--form\s+[\"']?[\w.-]+=@"
    r"|--data-binary\s+[\"']?@)"
    r"|\brclone(?:\.exe)?[\"']?\s+(?:copy|copyto|sync|move|moveto)\s"
    r"|\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b[^|;\n]*\s-infile\b"
    r"|\.uploadfile\s*\(", re.I)
# Archive and copy tools. They count only together with a watched folder in the same command line.
_PACK = re.compile(r"\bcompress-archive\b|\b(?:7z[ag]?|rar|winrar)(?:\.exe)?[\"']?\s+a\s|\btar(?:\.exe)?[\"']?\s+-?\w*c\w*\s"
                   r"|\b(?:robocopy|xcopy)(?:\.exe)?\b|\bcopy-item\b", re.I)

# Body of a bash here-document (<<'EOF' ... EOF): text handed to another program, not commands. Nothing external is lost: a
# program started from it (curl, rclone, 7z, robocopy) writes its own 4688 event with its own command line.
_HEREDOC = re.compile(r"<<-?[ \t]*[\\\"'$]*([A-Za-z_]\w*)[\\\"'$]*[^\n]*\n.*?(?:\n[ \t]*\1(?!\w)|\Z)", re.S)


def watched_folders(path: Optional[Path] = None) -> List[str]:
    """Lower-case folder paths without a trailing backslash; empty when there is no usable config."""
    try:
        raw = json.loads((path or CONFIG).read_text(encoding="utf-8-sig")).get("folders", [])
    except (OSError, ValueError):
        return []
    return [f for f in (str(x).replace("/", "\\").rstrip("\\").lower() for x in raw) if f]


def _files_only(names: Set[str]) -> Set[str]:
    """Drop folders: opening a folder is logged with the same access bits as reading a file."""
    parents = {n.rsplit("\\", 1)[0] for n in names if "\\" in n}
    return {n for n in names if n not in parents and _DEVICE.sub("", n).strip("\\")}


def _mask(value: Any) -> int:
    try:
        return int(str(value or "0").strip(), 16)
    except ValueError:
        return 0


def is_usb_connect(ev: Dict[str, Any]) -> bool:
    wl = ev.get("winlog") or {}
    if str(wl.get("event_id") or "") != "6416":
        return False
    ed = wl.get("event_data") or {}
    return bool(_USB_STORAGE.search(" ".join(str(ed.get(k) or "") for k in ("DeviceId", "ClassName", "CompatibleIds", "VendorIds"))))


def _runnable(cl: str) -> str:
    """The command line without here-document bodies and without what a search tool looks for: neither is run."""
    return _SEARCH_ARGS.sub(" ", _HEREDOC.sub(" ", cl) if "<<" in cl else cl)


def is_exfil_command(cl: str, folders: List[str]) -> bool:
    text = _runnable(cl)
    if _UPLOAD.search(text):
        return True
    low = text.replace("/", "\\").lower()
    return any(f in low for f in folders) and bool(_PACK.search(text))


def summarize_data_theft(events: Iterable[Dict[str, Any]], folders: Optional[List[str]] = None) -> Dict[str, int]:
    """Counts of DISTINCT files, so one program reopening a file many times is still one file."""
    folders = watched_folders() if folders is None else folders
    read: Set[str] = set()
    usb: Set[str] = set()
    connects = commands = 0
    for ev in events:
        wl = ev.get("winlog") or {}
        ed = wl.get("event_data") or {}
        code = str(wl.get("event_id") or (ev.get("event") or {}).get("code") or "")
        if code == "4663":
            name, mask = str(ed.get("ObjectName") or "").lower(), _mask(ed.get("AccessMask"))
            if not name or _OS_FILES.search(name):
                continue
            if str(wl.get("task") or "").lower() == "removable storage":
                if mask & WRITE:
                    usb.add(name)
            elif mask & READ and any(name.startswith(f + "\\") for f in folders):
                read.add(name)
        elif code == "6416":
            connects += is_usb_connect(ev)
        elif code == "4688":
            commands += is_exfil_command(_cmdline(ev), folders)
    return {"protected_files_read": len(_files_only(read)), "usb_files_written": len(_files_only(usb)),
            "usb_connected": connects, "exfil_commands": commands}
