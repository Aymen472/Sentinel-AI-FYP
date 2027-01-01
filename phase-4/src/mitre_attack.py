"""MITRE ATT&CK tagging for Sentinel-AI alerts (metadata only; no model or score is changed).

Identical copies live in:
  phase-3/sentinel-ai-inference/mitre_attack.py  (network alerts -> sentinel-ml-alerts)
  phase-4/src/mitre_attack.py                     (insider UEBA alerts -> sentinel-insider-alerts)
  phase-6/src/mitre_attack.py                     (dashboard: tags old docs at read time + coverage panel)
Keep the three copies identical.

Mappings are analyst judgements made by the project team, not vendor-validated detections.
Each tag carries "confidence": "approximate" where the dataset label only loosely matches a technique.
ICS analogues (ATT&CK for ICS) are given as CNI context only; the models never saw OT/ICS traffic.

Reference: MITRE ATT&CK Enterprise and ATT&CK for ICS matrices (https://attack.mitre.org).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

MAPPING_VERSION = "sentinel-attack-map-1.0"

# --- Network (CICIDS2017 family hypothesis from the Phase 3 multiclass model) -------------------
NETWORK_FAMILY_MAP: Dict[str, Dict[str, str]] = {
    "DDoS": {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact", "confidence": "direct", "ics": "T0814 Denial of Service"},
    "DoS Hulk": {"id": "T1499.002", "name": "Endpoint Denial of Service: Service Exhaustion Flood", "tactic": "Impact", "confidence": "direct", "ics": "T0814 Denial of Service"},
    "DoS GoldenEye": {"id": "T1499.002", "name": "Endpoint Denial of Service: Service Exhaustion Flood", "tactic": "Impact", "confidence": "direct", "ics": "T0814 Denial of Service"},
    "DoS slowloris": {"id": "T1499.002", "name": "Endpoint Denial of Service: Service Exhaustion Flood", "tactic": "Impact", "confidence": "direct", "ics": "T0814 Denial of Service"},
    "DoS Slowhttptest": {"id": "T1499.002", "name": "Endpoint Denial of Service: Service Exhaustion Flood", "tactic": "Impact", "confidence": "direct", "ics": "T0814 Denial of Service"},
    "PortScan": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "confidence": "direct", "ics": "T0846 Remote System Discovery"},
    "FTP-Patator": {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access", "confidence": "direct", "ics": "T0859 Valid Accounts (follow-on)"},
    "SSH-Patator": {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access", "confidence": "direct", "ics": "T0859 Valid Accounts (follow-on)"},
    "Web Attack - Brute Force": {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access", "confidence": "direct", "ics": ""},
    "Web Attack - Sql Injection": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "confidence": "direct", "ics": "T0819 Exploit Public-Facing Application"},
    "Web Attack - XSS": {"id": "T1189", "name": "Drive-by Compromise", "tactic": "Initial Access", "confidence": "approximate", "ics": ""},
    "Heartbleed": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "confidence": "direct", "ics": "T0819 Exploit Public-Facing Application"},
    "Bot": {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols (C2)", "tactic": "Command and Control", "confidence": "approximate", "ics": "T0869 Standard Application Layer Protocol"},
    "Infiltration": {"id": "T1204.002", "name": "User Execution: Malicious File", "tactic": "Execution", "confidence": "approximate", "ics": "T0863 User Execution"},
    # Counting rules (phase-3 network_rules.py)
    "Ping sweep": {"id": "T1018", "name": "Remote System Discovery", "tactic": "Discovery", "confidence": "direct", "ics": "T0846 Remote System Discovery"},
    "Network sweep": {"id": "T1018", "name": "Remote System Discovery", "tactic": "Discovery", "confidence": "direct", "ics": "T0846 Remote System Discovery"},
    "DoS Ping flood": {"id": "T1498.001", "name": "Network Denial of Service: Direct Network Flood", "tactic": "Impact", "confidence": "direct", "ics": "T0814 Denial of Service"},
    "DoS SYN flood": {"id": "T1499.001", "name": "Endpoint Denial of Service: OS Exhaustion Flood", "tactic": "Impact", "confidence": "direct", "ics": "T0814 Denial of Service"},
    "Brute force login": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "confidence": "approximate", "ics": "T0859 Valid Accounts (follow-on)"},
    "Lateral movement": {"id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement", "confidence": "approximate", "ics": "T0886 Remote Services"},
}



def _norm(label: Any) -> str:
    """Normalise CICIDS label spellings (en-dash / cp1252 0x96 / spacing / case)."""
    txt = str(label or "")
    for ch in ("\u2013", "\x96", "\ufffd"):
        txt = txt.replace(ch, "-")
    return " ".join(txt.replace(" - ", "-").replace("-", " - ").split()).lower()


_NETWORK_LOOKUP: Dict[str, Dict[str, str]] = {_norm(k): v for k, v in NETWORK_FAMILY_MAP.items()}

# --- Insider UEBA (reason keywords produced by Phase 4 rules and live-Windows signals) ----------
# Order matters: first matching keyword wins for each reason string.
INSIDER_REASON_MAP: List[Dict[str, Any]] = [
    {"keywords": ["usb drive used by a visiting account"], "id": "T1091", "name": "Replication Through Removable Media", "tactic": "Lateral Movement", "confidence": "approximate"},
    {"keywords": ["bulk copy to usb", "usb storage used", "slow copy to usb"], "id": "T1052.001", "name": "Exfiltration Over Physical Medium: Exfiltration over USB", "tactic": "Exfiltration", "confidence": "direct"},
    {"keywords": ["mass read of protected files", "slow read of protected files"], "id": "T1005", "name": "Data from Local System", "tactic": "Collection", "confidence": "direct"},
    {"keywords": ["data upload or protected-folder packing"], "id": "T1567", "name": "Exfiltration Over Web Service (or T1560 Archive Collected Data)", "tactic": "Exfiltration", "confidence": "approximate"},
    {"keywords": ["protected files read, then sent or packed"], "id": "T1567", "name": "Exfiltration Over Web Service (or T1560 Archive Collected Data)", "tactic": "Exfiltration", "confidence": "approximate"},
    {"keywords": ["protected files read, then written to usb"], "id": "T1052.001", "name": "Exfiltration Over Physical Medium: Exfiltration over USB", "tactic": "Exfiltration", "confidence": "approximate"},
    {"keywords": ["protected file attached or uploaded", "protected file opened or uploaded"], "id": "T1567", "name": "Exfiltration Over Web Service", "tactic": "Exfiltration", "confidence": "approximate"},
    {"keywords": ["bait file opened", "protected files opened around it"], "id": "T1005", "name": "Data from Local System", "tactic": "Collection", "confidence": "approximate"},
    {"keywords": ["unusual commands against own past"], "id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution", "confidence": "approximate"},
    {"keywords": ["unusual time against own past"], "id": "T1078", "name": "Valid Accounts (off-hours use)", "tactic": "Defense Evasion", "confidence": "approximate"},
    {"keywords": ["unusual privilege against own past"], "id": "T1078", "name": "Valid Accounts (privileged use)", "tactic": "Privilege Escalation", "confidence": "approximate"},
    {"keywords": ["unusual failed logons against own past"], "id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "confidence": "approximate"},
    {"keywords": ["powershell"], "id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell", "tactic": "Execution", "confidence": "direct"},
    {"keywords": ["discovery commands"], "id": "T1033", "name": "System Owner/User Discovery (+ T1082 System Information Discovery)", "tactic": "Discovery", "confidence": "direct"},
    {"keywords": ["elevated (uac)"], "id": "T1548.002", "name": "Abuse Elevation Control Mechanism: Bypass/Use of UAC", "tactic": "Privilege Escalation", "confidence": "approximate"},
    {"keywords": ["4625", "failed_login", "logon failures"], "id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "confidence": "direct"},
    {"keywords": ["4672", "special-privilege"], "id": "T1078", "name": "Valid Accounts (privileged use)", "tactic": "Privilege Escalation", "confidence": "approximate"},
    {"keywords": ["unusual_login_hour", "off_pattern_activity_hour"], "id": "T1078", "name": "Valid Accounts (off-hours use)", "tactic": "Defense Evasion", "confidence": "approximate"},
    {"keywords": ["multi_ip_session"], "id": "T1078", "name": "Valid Accounts (multi-source use)", "tactic": "Initial Access", "confidence": "approximate"},
    {"keywords": ["excessive_systems_accessed", "multi_host_activity"], "id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement", "confidence": "approximate"},
    {"keywords": ["db_queries_above"], "id": "T1213", "name": "Data from Information Repositories", "tactic": "Collection", "confidence": "approximate"},
    {"keywords": ["files_downloaded_above"], "id": "T1005", "name": "Data from Local System", "tactic": "Collection", "confidence": "approximate"},
    {"keywords": ["data_volume_above"], "id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration", "confidence": "approximate"},
    {"keywords": ["command_burst", "command_diversity"], "id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution", "confidence": "approximate"},
    {"keywords": ["file_modification_burst"], "id": "T1565.001", "name": "Data Manipulation: Stored Data Manipulation", "tactic": "Impact", "confidence": "approximate"},
    {"keywords": ["pcs of other people for the first time"], "id": "T1078", "name": "Valid Accounts (use on other people's PCs)", "tactic": "Defense Evasion", "confidence": "approximate"},
    {"keywords": ["after a visiting account with a usb drive"], "id": "T1078", "name": "Valid Accounts (another person's account)", "tactic": "Defense Evasion", "confidence": "approximate"},
]


def _tag(entry: Dict[str, Any], evidence: str) -> Dict[str, str]:
    return {
        "id": entry["id"],
        "name": entry["name"],
        "tactic": entry["tactic"],
        "confidence": entry.get("confidence", "approximate"),
        "ics_analogue": entry.get("ics", ""),
        "evidence": evidence,
        "reference": f"https://attack.mitre.org/techniques/{entry['id'].replace('.', '/')}/",
    }


def tags_for_network(threat_type: str) -> List[Dict[str, str]]:
    """ATT&CK tag(s) for a Phase 3 network alert's family hypothesis (empty for benign/unclassified)."""
    entry = _NETWORK_LOOKUP.get(_norm(threat_type))
    return [_tag(entry, f"family_hypothesis={threat_type}")] if entry else []


def tags_for_insider(reasons: Iterable[str]) -> List[Dict[str, str]]:
    """De-duplicated ATT&CK tags for a Phase 4 alert's explainable reasons."""
    out: Dict[str, Dict[str, str]] = {}
    for reason in reasons or []:
        low = str(reason).lower()
        for entry in INSIDER_REASON_MAP:
            if any(k.lower() in low for k in entry["keywords"]):
                key = f"{entry['id']}|{entry['name']}"
                if key not in out:
                    out[key] = _tag(entry, str(reason)[:120])
                break
    return list(out.values())


def ecs_threat_block(tags: List[Dict[str, str]]) -> Dict[str, Any]:
    """ECS-style `threat` object (framework, technique ids/names, tactic names) for Elasticsearch docs."""
    return {
        "framework": "MITRE ATT&CK",
        "mapping_version": MAPPING_VERSION,
        "technique": {"id": [t["id"] for t in tags], "name": [t["name"] for t in tags]},
        "tactic": {"name": sorted({t["tactic"] for t in tags})},
        "sentinel_tags": tags,
    }
