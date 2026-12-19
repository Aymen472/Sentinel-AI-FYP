"""Sentinel-AI Kibana detection rules r11-r15 (added 2026-12-19). Used by manage_rules.py."""

WINDOWS = ["sentinel-windows-*"]
SECURITY = 'winlog.channel.keyword : "Security" and event.code.keyword : '


def _threat(tactic_id, tactic, tech_id, tech, subs):
    base = "https://attack.mitre.org"
    return [{
        "framework": "MITRE ATT&CK",
        "tactic": {"id": tactic_id, "name": tactic, "reference": f"{base}/tactics/{tactic_id}/"},
        "technique": [{
            "id": tech_id, "name": tech, "reference": f"{base}/techniques/{tech_id}/",
            "subtechnique": [{"id": s, "name": n, "reference": f"{base}/techniques/{s.replace('.', '/')}/"}
                             for s, n in subs],
        }],
    }]


def _rule(rule_id, name, description, severity, risk, tags, threat, query, false_positives, **extra):
    rule = {
        "rule_id": "sentinel-ai-" + rule_id, "name": "Sentinel-AI - " + name, "description": description,
        "severity": severity, "risk_score": risk, "type": "query", "language": "kuery", "index": WINDOWS,
        "query": query, "tags": ["Sentinel-AI", "Windows"] + tags, "threat": threat,
        "false_positives": [false_positives], "interval": "5m", "from": "now-15m", "to": "now",
        "max_signals": 100, "author": ["Sentinel-AI"], "enabled": True,
    }
    rule.update(extra)
    if rule["type"] == "esql":
        rule.pop("index")
    return rule


RULES = [
    _rule(
        "r11-attack-tool", "Known attack tool or credential dump",
        "A known credential-theft tool started, or a command tried to read LSASS memory or save the SAM/SECURITY "
        "registry hives. It matches tool names and arguments, so a renamed or custom tool can be missed.",
        "critical", 95, ["Credential Access", "Attack Tool"],
        _threat("TA0006", "Credential Access", "T1003", "OS Credential Dumping",
                [("T1003.001", "LSASS Memory"), ("T1003.002", "Security Account Manager")]),
        "(" + SECURITY + '"4688" and ('
        'winlog.event_data.NewProcessName : ("mimikatz.exe" or "mimilove.exe" or "rubeus.exe" or "lazagne.exe" or '
        '"nanodump.exe" or "pypykatz.exe" or "sharpkatz.exe" or "safetykatz.exe" or "gsecdump.exe" or "pwdump.exe" or "wce.exe") '
        'or winlog.event_data.CommandLine : ("sekurlsa" or "lsadump") '
        'or (winlog.event_data.NewProcessName : ("procdump.exe" or "procdump64.exe") and winlog.event_data.CommandLine : ("lsass" or "lsass.exe")) '
        'or (winlog.event_data.NewProcessName : "rundll32.exe" and winlog.event_data.CommandLine : "comsvcs.dll" and winlog.event_data.CommandLine : "minidump") '
        'or (winlog.event_data.NewProcessName : "reg.exe" and winlog.event_data.CommandLine : "save" and winlog.event_data.CommandLine : ("sam" or "security"))'
        ')) or (winlog.channel.keyword : "Windows PowerShell" and event.code.keyword : ("400" or "800") '
        'and message : ("invoke-mimikatz" or "sekurlsa" or "lsadump"))',
        "Authorised penetration testing, or developer commands that contain these words."),
    _rule(
        "r12-audit-log-cleared", "Audit log cleared",
        "The Security log was cleared (Event 1102) or another Windows event log was cleared (Event 104). "
        "Attackers do this to hide their tracks.",
        "high", 80, ["Defense Evasion"],
        _threat("TA0005", "Defense Evasion", "T1070", "Indicator Removal", [("T1070.001", "Clear Windows Event Logs")]),
        "(" + SECURITY + '"1102") or (winlog.channel.keyword : "System" and event.code.keyword : "104" '
        'and winlog.provider_name.keyword : "Microsoft-Windows-Eventlog")',
        "An administrator clearing logs on purpose during maintenance."),
    _rule(
        "r13-audit-policy-changed", "Audit policy changed",
        "The Windows system audit policy was changed (Event 4719). This can switch off the logging that the other "
        "rules depend on.",
        "high", 73, ["Defense Evasion"],
        _threat("TA0005", "Defense Evasion", "T1562", "Impair Defenses", [("T1562.002", "Disable Windows Event Logging")]),
        SECURITY + '"4719"',
        "An administrator or Group Policy changing audit settings on purpose."),
    _rule(
        "r14-new-service", "New service installed",
        "A new Windows service or driver was installed (Event 7045, or 4697 where that audit setting is on). "
        "Services are a common way to stay on a machine after a restart.",
        "medium", 47, ["Persistence", "Privilege Escalation"],
        _threat("TA0003", "Persistence", "T1543", "Create or Modify System Process", [("T1543.003", "Windows Service")]),
        '(winlog.channel.keyword : "System" and event.code.keyword : "7045" '
        'and winlog.provider_name.keyword : "Service Control Manager") or (' + SECURITY + '"4697")',
        "Normal software updates (Claude, ChatGPT, Google Updater, Gaming Services) also install services."),
    _rule(
        "r15-offhours-logon", "Insider off-hours activity",
        "A real user signed in to or unlocked a Windows PC between 00:00 and 05:59 Pakistan time (UTC+5). "
        "Someone who stays signed in without locking the PC is not seen by this rule.",
        "medium", 47, ["Insider Threat"],
        _threat("TA0001", "Initial Access", "T1078", "Valid Accounts", []),
        # A UAC administrator logon writes two 4624 events; the NOT(...) line keeps only one of them.
        'FROM sentinel-windows-* METADATA _id, _index, _version\n'
        '| WHERE winlog.channel.keyword == "Security" AND event.code.keyword == "4624"\n'
        '    AND winlog.event_data.LogonType.keyword IN ("2", "7", "10", "11")\n'
        '    AND winlog.event_data.TargetUserSid.keyword LIKE "S-1-5-21-*"\n'
        '    AND NOT (winlog.event_data.ElevatedToken.keyword == "Yes" AND winlog.event_data.TargetLinkedLogonId.keyword != "0x0")\n'
        '| EVAL local_hour = DATE_EXTRACT("hour_of_day", @timestamp + 5 hours)\n'
        '| WHERE local_hour < 6\n'
        '| KEEP _id, _index, _version, @timestamp, local_hour, host.name, winlog.event_data.TargetUserName, '
        'winlog.event_data.LogonType, winlog.record_id',
        "Late-night work by the owner of the PC.", type="esql", language="esql"),
]
