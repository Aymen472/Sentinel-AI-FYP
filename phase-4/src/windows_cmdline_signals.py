"""Signals from Windows process-creation events (Security 4688) for the live UEBA path.

Added 2026-12-16 after the live insider session: encoded PowerShell, recon commands and UAC elevation reached
Elasticsearch as 4688 events but were not scored (the PowerShell check only read the Windows PowerShell channel,
which is not arriving). Rule layer only; the frozen Phase 4 model is not touched.
"""
from __future__ import annotations

import base64
import os
import re
from typing import Any, Dict, Iterable

# -e / -en / -enc / ... / -EncodedCommand followed by a base64 payload (>= 16 chars). "-Encoding utf8" does not match.
_ENC_FLAG = "e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?"
ENCODED_PS = re.compile(r"(?:^|\s)[-/]" + _ENC_FLAG + r"\s+['\"]?([A-Za-z0-9+/=]{16,})", re.I)
# Checked in the command line AND in the decoded -EncodedCommand payload. Encoding alone, and Invoke-Expression alone,
# are common in legitimate automation (on this PC, 3 days: ~570 encoded PowerShell launches and ~160 Invoke-Expression
# per 2 h, all from the Claude Code agent), so only attack signatures count: a strong marker, or download + execute.
PS_STRONG = ("sentinel_demo_alert", "add-mppreference -exclusion", "amsiutils", "amsiinitfailed")
# A hidden window is normal for scheduled jobs (this project's own daily collect_windows_policy.ps1 uses it), so it
# only counts together with an encoded payload.
PS_HIDDEN = ("-windowstyle hidden", "-w hidden", "-win hidden", "-w 1 ")
PS_DOWNLOAD = ("downloadstring", "downloadfile", "downloaddata", "net.webclient", "invoke-webrequest", "iwr ", "start-bitstransfer")
PS_EXEC = ("invoke-expression", "iex(", "iex ", "| iex")
PS_MARKERS = PS_STRONG + PS_DOWNLOAD + PS_EXEC  # kept for reference
# Mimikatz counts when it is used, not when its name is mentioned (until 2026-12-19 the bare word was enough, so a search for it
# raised an alert): its PowerShell function, its module commands, a path or URL to the tool, or the tool called as a command.
# A function name that is only a quoted word ("invoke-mimikatz" in a rule or a list) does not count unless it is called.
_MIMIKATZ = re.compile(
    r"(?<![\"'*])invoke-mimikatz|invoke-mimikatz(?!\\?[\"'*])|(?:\s-c\w*|[&.]|iex|invoke-expression)\s*\\?[\"']invoke-mimikatz"
    r"|\b(?:sekurlsa|lsadump)::\w|\bprivilege::debug|\btoken::elevate|\bkerberos::(?:golden|ptt|list)|\bvault::cred|\bdpapi::\w"
    r"|(?<!\*)(?<!\*\\)[\\/]mimikatz[\w-]*\.(?:exe|ps1|psm1|dll|zip|7z)\b"
    r"|(?:\A|[;&{]|\|\s|\$\(|\bstart(?:-process)?\s(?:\s*-filepath\s)?|\s-(?:file|f|command|c)\s)\s*(?:[&.]\s*)?\\?[\"']?"
    r"mimikatz(?:\.exe|\.ps1)?(?=[\s\"';)&|]|$)", re.I)
_MIMI_WORDS = ("mimikatz", "sekurlsa::", "lsadump::", "privilege::debug", "token::elevate", "kerberos::", "vault::cred", "dpapi::")
# Arguments of a text-search tool (grep, findstr, rg, Select-String): what is searched for is not run. They end at the next
# command (; & newline, a pipe, or a $( ) / backtick substitution, also inside double quotes), so a command after a search is
# still judged. A tool only NAMED like a search tool but called with procdump's dump options (-ma, -mp, -mm) is not skipped.
_SEARCH_ARGS = re.compile(
    r"(?<![\w-])(?:[efz]?grep|findstr|rg|select-string|sls)(?:\.exe)?[\\\"']*(?=\s)(?!\s+(?:[-/]\w+\s+)*[-/]m[apm]\b)"
    r"(?:\\\"(?:(?!\\\"|\|\s|\$\()[^&;\n`])*\\\""
    r"|\"(?:(?!\|\s|\$\()[^\"&;\n`])*\""
    r"|'(?:(?!\|\s)[^'&;\n])*'"
    r"|[^;|&\n\"'`(])*", re.I)
ELEVATED_SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wt.exe", "mmc.exe", "regedit.exe"}
RECON = {
    "whoami": re.compile(r"\bwhoami(?:\.exe)?\"?\s+/(?:priv|groups|all)", re.I),
    "net_user": re.compile(r"\bnet1?(?:\.exe)?\"?\s+user\b", re.I),
    "net_group": re.compile(r"\bnet1?(?:\.exe)?\"?\s+(?:localgroup|group)\b", re.I),
    "systeminfo": re.compile(r"\bsysteminfo(?:\.exe)?\b", re.I),
    "ipconfig_all": re.compile(r"\bipconfig(?:\.exe)?\"?\s+/all", re.I),
    "nltest": re.compile(r"\bnltest(?:\.exe)?\b", re.I),
    "quser": re.compile(r"\b(?:quser|query\s+user)\b", re.I),
}


def _cmdline(ev: Dict[str, Any]) -> str:
    ed = ((ev.get("winlog") or {}).get("event_data") or {})
    return str(((ev.get("process") or {}).get("command_line")) or ed.get("CommandLine") or "")


def _downloads_and_runs(text: str) -> bool:
    return any(k in text for k in PS_DOWNLOAD) and any(k in text for k in PS_EXEC)


def has_attack_signature(cl: str) -> bool:
    """PowerShell text (command line, script block or engine event) with an attack signature, payload decoded."""
    parts = [cl]
    m = ENCODED_PS.search(cl)
    if m:
        try:
            parts.append(base64.b64decode(m.group(1) + "===").decode("utf-16-le", "ignore"))
        except (ValueError, UnicodeDecodeError):
            pass
        if any(k in cl.lower() for k in PS_HIDDEN):
            return True
    text = "\n".join(parts).lower()
    if not (any(k in text for k in PS_STRONG + _MIMI_WORDS) or _downloads_and_runs(text)):
        return False  # cheap check first: almost every event ends here
    parts = [_SEARCH_ARGS.sub(" ", p).lower() for p in parts]  # what is searched for is not run
    text = "\n".join(parts)
    return any(k in text for k in PS_STRONG) or any(_MIMIKATZ.search(p) for p in parts) or _downloads_and_runs(text)


def is_encoded_powershell(ev: Dict[str, Any]) -> bool:
    ed = ((ev.get("winlog") or {}).get("event_data") or {})
    cl = _cmdline(ev)
    proc = (str(ed.get("NewProcessName") or "") + " " + cl).lower()
    if "powershell" not in proc and "pwsh" not in proc:
        return False
    return has_attack_signature(cl)


# Strong single-event rules. Command text comes from 4688, Sysmon 1, 4698 (task XML) or 7045 (service path).
# procdump must be called on lsass ("procdump -ma lsass.exe", or a dump option and lsass in the same command). Until 2026-12-19
# both words anywhere near each other were enough, so searches and notes about the rule raised HIGH alerts.
_PROCDUMP = (r"procdump[\w.-]*[\\\"']*\s+(?:(?:[-/]\w+(?:\s+\d+)?\s+)*[\\\"']*lsass\b"
             r"|(?=[^|;&\n]{0,60}[-/]m[apm]?\b)[^|;&\n]{0,100}\blsass\b)")
_CRED = re.compile(r"comsvcs(?:\.dll)?\W+.{0,40}minidump|" + _PROCDUMP + r"|lsass.{0,80}\.dmp"
                   r"|reg(?:\.exe)?\"?\s+save\s+\"?hk(?:lm|ey_local_machine)\\(?:sam|security|system)\b"
                   r"|(?:esentutl|copy|ntdsutil).{0,200}(?:config[\\/]sam\b|ntds\.dit)", re.I | re.S)
_TASK_NEW = re.compile(r"schtasks(?:\.exe)?\"?\s.*?/create", re.I | re.S)
_REMOTE_SYSTEM = re.compile(r"(?=.*\s/s\s+\S)(?=.*\s/ru\s+\"?(?:nt authority\\)?system\b)", re.I | re.S)  # task on another PC as SYSTEM
_SCRIPT_PAYLOAD = re.compile(r"(?:powershell|pwsh).{0,400}?(?:\s[-/]e(?:n|nc|ncodedcommand)?\s|frombase64string|iex\b|invoke-expression"
                             r"|downloadstring|get-itemproperty|\bgp\s+hk)|mshta|regsvr32.{0,80}(?:http|scrobj)", re.I | re.S)
_SHELL_SERVICE = re.compile(r"%comspec%|cmd(?:\.exe)?\"?\s+/c|powershell|pwsh|mshta|rundll32", re.I)


def is_credential_dump(cl: str) -> bool:
    """A command that dumps LSASS or copies SAM/NTDS; text that only searches for such commands does not count."""
    return bool(_CRED.search(cl)) and bool(_CRED.search(_SEARCH_ARGS.sub(" ", cl)))


def strong_signals(ev: Dict[str, Any]) -> set:
    wl = ev.get("winlog") or {}
    ed = wl.get("event_data") or {}
    code = str(wl.get("event_id") or (ev.get("event") or {}).get("code") or "")
    chan = str(wl.get("channel") or "")
    out = set()
    if chan == "Security" or not chan:
        if code == "4720":
            out.add("account_created")
        elif code == "1102":
            out.add("log_cleared")
        elif code == "4698" and _SCRIPT_PAYLOAD.search(str(ed.get("TaskContent") or ev.get("message") or "")):
            out.add("suspicious_task")
    if chan == "System" and code == "7045" and _SHELL_SERVICE.search(str(ed.get("ImagePath") or "")):
        out.add("suspicious_service")
    if code == "4688" or (code == "1" and "sysmon" in chan.lower()):
        cl = _cmdline(ev)
        if is_credential_dump(cl):
            out.add("credential_dump")
        if _TASK_NEW.search(cl) and (_SCRIPT_PAYLOAD.search(cl) or _REMOTE_SYSTEM.search(cl)):
            out.add("suspicious_task")
    return out


def recon_kinds(ev: Dict[str, Any]) -> set:
    cl = _cmdline(ev)
    return {k for k, rx in RECON.items() if rx.search(cl)}


def is_user_elevation(ev: Dict[str, Any]) -> bool:
    """4688 with a full (elevated) token and high integrity, run for a user account (not a machine account).
    A UAC "Run as administrator" is logged with Subject = the machine account and Target = the user."""
    ed = ((ev.get("winlog") or {}).get("event_data") or {})
    target = str(ed.get("TargetUserName") or "").strip()
    actor = target if target and target != "-" else str(ed.get("SubjectUserName") or "").strip()
    full = "1937" in str(ed.get("TokenElevationType") or "") or "Full" in str(ed.get("TokenElevationType") or "")
    high = str(ed.get("MandatoryLabel") or "") == "S-1-16-12288"
    shell = os.path.basename(str(ed.get("NewProcessName") or "").replace("\\", "/")).lower() in ELEVATED_SHELLS
    return full and high and shell and bool(actor) and not actor.endswith("$") and actor.lower() != "system"


_HOST_APP = re.compile(r"HostApplication=(.*?)(?:\r?\n\s*EngineVersion=|\Z)", re.S)
PS_REPEAT_CAP = 24  # events counted per identical PowerShell command in one window (one start writes about 8)


def ps_volume(messages: Iterable[str]) -> int:
    """PowerShell events in a window, counting an IDENTICAL host command at most PS_REPEAT_CAP times.

    A script that polls every minute with one unchanged command is not a burst of activity; many different commands are.
    Any difference in the text makes it another command, and a message without a host command always counts. Only the
    volume rule uses this: every single event is still checked for attack signatures.
    """
    seen: Dict[str, int] = {}
    total = 0
    for msg in messages:
        m = _HOST_APP.search(msg)
        if not m or not m.group(1).strip():
            total += 1
            continue
        cmd = m.group(1).strip()
        seen[cmd] = seen.get(cmd, 0) + 1
        total += seen[cmd] <= PS_REPEAT_CAP
    return total


def summarize_4688(events: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    enc, kinds, elev = 0, set(), 0
    for ev in events:
        code = str((ev.get("winlog") or {}).get("event_id") or (ev.get("event") or {}).get("code") or "")
        if code != "4688":
            continue
        enc += int(is_encoded_powershell(ev))
        kinds |= recon_kinds(ev)
        elev += int(is_user_elevation(ev))
    return {"encoded_ps_4688": enc, "recon_kinds": sorted(kinds), "elevation_4688": elev}
