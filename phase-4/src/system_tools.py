"""Windows' own tools used the way attackers use them (rules 3.1). Pure functions: no Elasticsearch, no model, nothing is blocked.

Closes a gap of new_programs.py: these programs are signed by Microsoft, so a signature says nothing. Judged is what they do:
  child     an Office program, PDF reader, browser, messenger or archive program starts a script tool
  command   a tool is called in a way that fetches or runs foreign code (STRONG and WEAK below)
TEST stage, counted in a local file, no alert, because Sysmon has only run here since 2 January 2027:
  connect   a tool that has no reason to do so connects to a public address (Sysmon Event 3)
  renamed   a script tool runs under another file name (Sysmon Event 1, OriginalFileName)
  ps_net    PowerShell connects to a public address
Only the tool's own process is judged, never a text that mentions it. What windows_cmdline_signals.py already scores is left to it.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple

from new_programs import base, is_public
from slow_theft import alert_doc, doc_id
from windows_cmdline_signals import has_attack_signature, strong_signals

RULES_VERSION = "live-rules-3.1"
TEST_STAGE = {"connect", "renamed", "ps_net"}
RISK = {"child_office": 80.0, "child_other": 55.0, "command_strong": 80.0, "command_weak": 50.0, "connect": 60.0, "renamed": 60.0, "ps_net": 50.0}
SEVERAL = 85.0  # two different kinds in the same hour

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "olk.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe",
          "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe", "foxitreader.exe", "sumatrapdf.exe", "eqnedt32.exe"}
OTHER_APPS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "ms-teams.exe", "telegram.exe", "whatsapp.exe", "whatsapp.root.exe",
              "discord.exe", "slack.exe", "zoom.exe", "winrar.exe", "7zfm.exe", "7zg.exe"}
POWERSHELL = {"powershell.exe", "pwsh.exe"}
# no normal reason to reach the internet; msiexec is left out (installers do)
QUIET = {"wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe",
         "regasm.exe", "regsvcs.exe", "cmstp.exe", "odbcconf.exe", "hh.exe", "wmic.exe", "cmd.exe", "forfiles.exe", "notepad.exe", "calc.exe"}
CHILDREN = POWERSHELL | {"cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe",
                         "installutil.exe", "wmic.exe", "schtasks.exe", "bash.exe", "curl.exe"}
# OriginalFileName in the file's own version data -> names it normally runs under
ORIGINAL = {"powershell.exe": POWERSHELL, "pwsh.dll": POWERSHELL, "cmd.exe": {"cmd.exe"}, "wscript.exe": {"wscript.exe"}, "cscript.exe": {"cscript.exe"},
            "mshta.exe": {"mshta.exe"}, "rundll32.exe": {"rundll32.exe"}, "regsvr32.exe": {"regsvr32.exe"}, "certutil.exe": {"certutil.exe"},
            "bitsadmin.exe": {"bitsadmin.exe"}, "wmic.exe": {"wmic.exe"}, "msbuild.exe": {"msbuild.exe"}, "installutil.exe": {"installutil.exe"}}

# AppData\Local\Programs is left out: programs installed for one user live there (Docker Desktop runs its own .wsf from it)
_USER_DIR = r"\\(?:downloads|temp|tmp|appdata(?!\\local\\programs\\)|public|desktop)\\"
_WEB = r"(?:\b(?:https?|ftp)://|\\\\[\w.-]+@(?:ssl|\d+)\\)"


def _rx(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.I | re.S)


STRONG = {
    "certutil.exe": (_rx(r"[-/](?:urlcache|verifyctl)\b.*" + _WEB), "downloads a file"),
    "bitsadmin.exe": (_rx(r"/(?:transfer|addfile)\b.*" + _WEB), "downloads a file"),
    "mshta.exe": (_rx(_WEB + r"|(?:java|vb)script:"), "runs a script from the web or its command line"),
    "regsvr32.exe": (_rx(_WEB + r"|\bscrobj(?:\.dll)?\b"), "runs a script through scrobj or the web"),
    "rundll32.exe": (_rx(r"javascript:|\b(?:https?|ftp)://[^/\s]*\."), "runs a script from the web or its command line"),
    "wmic.exe": (_rx(r"/format:\s*[\"']?" + _WEB), "runs a style sheet from the web"),
    "cmstp.exe": (_rx(r"/s\b.*" + _USER_DIR + r".*\.inf\b"), "installs a profile from a user folder"),
    # rundll32 also carries Windows' own WebDAV client: an address without a dot is a PC in the local network
    "hh.exe": (_rx(_WEB), "opens a help file from the web"),
}
WEAK = {
    "certutil.exe": (_rx(r"[-/]decode(?:hex)?\b"), "decodes a file"),
    "mshta.exe": (_rx(_USER_DIR), "runs a file from a user folder"),
    "regsvr32.exe": (_rx(_USER_DIR), "loads a library from a user folder"),
    "rundll32.exe": (_rx(r"rundll32(?:\.exe)?\"?\s+\"?[^,]*" + _USER_DIR + r"[^,]*,"), "loads a library from a user folder"),
    "wscript.exe": (_rx(_USER_DIR + r".*\.(?:js|jse|vbs|vbe|wsf|wsh|hta)\b"), "runs a script from a user folder"),
    "cscript.exe": (_rx(_USER_DIR + r".*\.(?:js|jse|vbs|vbe|wsf|wsh|hta)\b"), "runs a script from a user folder"),
    "msbuild.exe": (_rx(_USER_DIR + r"[^\"]*\.(?:csproj|proj|xml|targets|txt)\b"), "builds a project from a user folder"),
    "installutil.exe": (_rx(_USER_DIR), "loads a program from a user folder"),
    "regasm.exe": (_rx(_USER_DIR), "loads a library from a user folder"),
    "regsvcs.exe": (_rx(_USER_DIR), "loads a library from a user folder"),
    "odbcconf.exe": (_rx(r"regsvr|[-/]f\b"), "loads a library"),
    "wmic.exe": (_rx(r"\bprocess\b.*\bcall\b.*\bcreate\b"), "starts a program"),
}
TECH = {"child": ("T1204.002", "User Execution: Malicious File", "Execution"), "command": ("T1218", "System Binary Proxy Execution", "Defense Evasion"),
        "connect": ("T1105", "Ingress Tool Transfer", "Command and Control"), "renamed": ("T1036.003", "Masquerading: Rename Legitimate Utilities", "Defense Evasion"),
        "ps_net": ("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution")}


class Hit(NamedTuple):
    user: str
    when: datetime
    kind: str
    risk: float
    reason: str


def data(ev: Dict[str, Any]) -> Dict[str, Any]:
    return (ev.get("winlog") or {}).get("event_data") or {}


def _when(ev: Dict[str, Any]) -> datetime:
    return datetime.fromisoformat(ev["@timestamp"].replace("Z", "+00:00")).astimezone(timezone.utc)


def command(tool: str, cmd: str) -> Optional[Tuple[float, str]]:
    for table, risk in ((STRONG, "command_strong"), (WEAK, "command_weak")):
        if tool in table and table[tool][0].search(cmd):
            return RISK[risk], table[tool][1]
    return None


def _normal_child(tool: str, cmd: str) -> bool:
    """Browser extensions talk to their helper through cmd.exe; rundll32 with a Windows library shows dialogs (open with, print)."""
    return (tool == "cmd.exe" and "chrome-extension://" in cmd.lower()) or (tool == "rundll32.exe" and command(tool, cmd) is None)


def start_hits(ev: Dict[str, Any], user: str) -> List[Hit]:
    """One process start: Security 4688, or Sysmon Event 1 (only 'renamed' is taken from it, 4688 already has the rest)."""
    d, when = data(ev), _when(ev)
    if str((ev.get("winlog") or {}).get("event_id") or "") == "1":
        name, original = base(str(d.get("Image") or "")), str(d.get("OriginalFileName") or "").lower()
        if original in ORIGINAL and name not in ORIGINAL[original]:
            return [Hit(user, when, "renamed", RISK["renamed"], f"Windows tool under another name (Sysmon Event 1: {original} runs as {name})")]
        return []
    tool, parent, cmd = base(str(d.get("NewProcessName") or "")), base(str(d.get("ParentProcessName") or "")), str(d.get("CommandLine") or "")
    out = []
    found = command(tool, cmd)
    if found and not strong_signals(ev):
        out.append(Hit(user, when, "command", found[0], f"Windows tool {found[1]} (Event 4688: {tool})"))
    if tool in CHILDREN and (parent in OFFICE or parent in OTHER_APPS) and not _normal_child(tool, cmd):
        if not (tool in POWERSHELL and has_attack_signature(cmd)):  # that start is already an alert of the hourly rules
            out.append(Hit(user, when, "child", RISK["child_office" if parent in OFFICE else "child_other"], f"Script tool started by {parent} (Event 4688: {tool})"))
    return out


def connect_hit(ev: Dict[str, Any], user: str) -> Optional[Hit]:
    """Sysmon Event 3"""
    d = data(ev)
    tool = base(str(d.get("Image") or ""))
    kind = "connect" if tool in QUIET else "ps_net" if tool in POWERSHELL else ""
    if not kind or str(d.get("Initiated", "")).lower() != "true" or not is_public(str(d.get("DestinationIp") or "")):
        return None
    return Hit(user, _when(ev), kind, RISK[kind], f"{'PowerShell' if kind == 'ps_net' else 'Windows tool'} connected to the internet (Sysmon Event 3: {tool}, port {d.get('DestinationPort')})")


def split(hits: Iterable[Hit]) -> Tuple[List[Hit], List[Hit]]:
    live: List[Hit] = []
    test: List[Hit] = []
    for h in hits:
        (test if h.kind in TEST_STAGE else live).append(h)
    return live, test


def alerts(role: str, hits: Iterable[Hit]) -> List[Tuple[str, Dict[str, Any]]]:
    """(document id, document), one per user and UTC hour; equal reasons are counted, not repeated"""
    groups: Dict[Tuple[str, str], List[Hit]] = {}
    for h in hits:
        groups.setdefault((h.user, h.when.strftime("%Y%m%d%H")), []).append(h)
    out = []
    for (user, hour), hs in sorted(groups.items()):
        kinds = sorted({h.kind for h in hs})
        count: Dict[str, int] = {}
        for h in sorted(hs, key=lambda h: (-h.risk, h.reason)):
            count[h.reason] = count.get(h.reason, 0) + 1
        doc = alert_doc(user, role, max(h.when for h in hs), [f"{r}, {n} time(s)" for r, n in list(count.items())[:10]],
                        SEVERAL if len(kinds) > 1 else max(h.risk for h in hs), {f"system_tool_{k}": sum(h.kind == k for h in hs) for k in kinds},
                        "Windows' own tools")
        doc["sentinel"]["rules_version"] = RULES_VERSION
        tech = [dict(zip(("id", "name", "tactic"), TECH[k]), confidence="approximate") for k in kinds]
        doc["threat"] = {"framework": "MITRE ATT&CK", "technique": {"id": [t["id"] for t in tech], "name": [t["name"] for t in tech]},
                         "tactic": {"name": sorted({t["tactic"] for t in tech})}, "sentinel_tags": tech}
        out.append((doc_id("systemtool", user, hour), doc))
    return out
