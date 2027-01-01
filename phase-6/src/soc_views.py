"""Read-only data for the console parts Settings, Activity log, Report history and Evidence from each computer.

Nothing here writes, changes an alert or a case, or changes the posture or compliance score. Based on soc_views.py of our group
member (repository Umair1103/Sentinel-AI, commit b0b8500). Ours asks the database which events each computer really sent, and
leaves out their Incidents, Suricata/Zeek and data-theft parts.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


def _time(v: Any) -> Optional[datetime]:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------- evidence from each computer
def _codes(*c: str) -> Dict[str, Any]:
    return {"terms": {"event.code.keyword": list(c)}}


def _channel(pattern: str) -> Dict[str, Any]:
    return {"wildcard": {"winlog.channel.keyword": pattern}}


# key, name, references, database filter (None = nothing is collected), what it means when no such event came in 24 hours.
# A log that always writes something is a gap when it is silent. An event that is only written when something happens is not.
SILENT, QUIET = "gap", "not_assessed"
EVIDENCE = [
    ("logs", "Activity is logged centrally", "NIST CSF PR.PS-04, ISO 27001 A.8.15", {"terms": {"winlog.channel.keyword": ["Security", "System"]}}, SILENT, "No Security or System log arrives"),
    ("logins", "Logins are recorded", "NIST CSF DE.CM-03, ISO 27001 A.8.16", _codes("4624", "4625"), SILENT, "No login event arrives"),
    ("programs", "Programs that start are recorded", "NIST CSF DE.CM-09, ISO 27001 A.8.16", _codes("4688"), SILENT, "No program start event (4688) arrives"),
    ("scripts", "PowerShell use is recorded", "NIST CSF DE.CM-09, ISO 27001 A.8.16", _channel("*PowerShell*"), QUIET, "No PowerShell event in the last 24 hours"),
    ("files", "Access to protected files is recorded", "NIST CSF PR.DS-01, ISO 27001 A.8.12", _codes("4663"), QUIET, "No protected file event (4663) in the last 24 hours"),
    ("virus", "Virus protection reports its state", "NIST CSF DE.CM-09, ISO 27001 A.8.7", _channel("*Defender*"), QUIET, "No virus protection log in the last 24 hours. It is not set up for collection"),
    ("firewall", "Firewall changes are recorded", "NIST CSF PR.IR-01, ISO 27001 A.8.20", _channel("*Firewall*"), QUIET, "No firewall log in the last 24 hours. It is not set up for collection"),
    ("disk", "Disk encryption", "NIST CSF PR.DS-01, ISO 27001 A.8.24", None, QUIET, "Not collected per computer. This PC is checked in the NIST and ISO score"),
    ("updates", "Security updates", "NIST CSF ID.RA-01, ISO 27001 A.8.8", None, QUIET, "Not collected per computer. scripts/windows_patch_check.ps1 checks this PC by hand"),
]
EVIDENCE_QUERY = {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
                  "aggs": {"hosts": {"terms": {"field": "host.name.keyword", "size": 20},
                                     "aggs": {k: {"filter": f} for k, _, _, f, _, _ in EVIDENCE if f}}}}
STANDARD_SIZE = {"ISO/IEC 27001:2022": 93, "NIST CSF 2.0": 106}  # Annex A controls; CSF subcategories


def coverage(compliance: Dict[str, Any]) -> List[Dict[str, Any]]:
    """How much of each full standard this project checks, so that the score is not read as covering all of it."""
    rows = []
    for name, size in STANDARD_SIZE.items():
        f = (compliance.get("framework_scores") or {}).get(name)
        if f:
            checked = min(int(f.get("assessed_controls") or 0), size)
            rows.append({"name": name, "size": size, "checked": checked, "not_assessed": size - checked,
                         "reason": "Outside this project's list of controls. Many need a person: policies, staff, buildings and suppliers."})
    return rows


def endpoint_evidence(hosts: List[Dict[str, Any]], counts: Dict[str, Dict[str, int]], now: Optional[datetime] = None) -> Dict[str, Any]:
    """Each control per computer: met only with events of the last 24 hours; everything else says why it is not."""
    now = now or datetime.now(timezone.utc)
    controls = []
    for key, name, refs, query, silent, missing in EVIDENCE:
        results = []
        for h in hosts:
            last, n = _time(h.get("latest_timestamp")), (counts.get(str(h["host"])) or {}).get(key, 0)
            if query is None:
                results.append({"status": "not_assessed", "reason": missing})
            elif last is None or now - last > timedelta(hours=24):
                ago = (now - last).days if last else None
                results.append({"status": "not_assessed", "reason": f"No logs received for {ago} day{'' if ago == 1 else 's'}" if last else "No logs received yet"})
            elif not n:
                results.append({"status": silent, "reason": missing})
            elif now - last > timedelta(minutes=15):
                results.append({"status": "partial", "reason": f"{n:,} events in 24 hours, but the computer sends nothing now"})
            else:
                results.append({"status": "met", "reason": f"{n:,} events in 24 hours"})
        controls.append({"name": name, "refs": refs, "results": results})
    return {"hosts": [h["host"] for h in hosts], "controls": controls,
            "note": "For information only. It does not change the NIST and ISO score, which is measured for the project as a whole."}


def evidence_counts(search: Callable[[str, Dict[str, Any]], Optional[Dict[str, Any]]]) -> Dict[str, Dict[str, int]]:
    resp = search("sentinel-windows-*/_search?ignore_unavailable=true", EVIDENCE_QUERY)
    if not resp or "aggregations" not in resp:
        raise RuntimeError("The database did not answer.")
    return {b["key"]: {k: int(b[k]["doc_count"]) for k, _, _, f, _, _ in EVIDENCE if f} for b in resp["aggregations"]["hosts"]["buckets"]}


# ---------------------------------------------------------------- settings
NET_RULES = {"ping_sweep": ("Search for devices with pings", "addresses pinged"), "arp_sweep": ("Search of the local network", "local addresses asked for"),
             "ping_flood": ("Ping flood", "pings"), "port_scan": ("Port scan", "ports tried"), "service_sweep": ("Same service tried on many computers", "computers"),
             "lateral_movement": ("Remote access tried on many computers", "computers"), "syn_flood": ("Connection flood", "connection attempts"),
             "repeated_logins": ("Repeated logins", "new connections to a login service")}


def network_rules(path: Path) -> List[Dict[str, Any]]:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [{"name": NET_RULES.get(k, (k, ""))[0], "limit": f"{r.get('count')} {NET_RULES.get(k, ('', 'events'))[1]} in {r.get('seconds')} seconds",
             "on": bool(d.get("enabled", True) and r.get("enabled", True))} for k, r in (d.get("rules") or {}).items()]


def settings(rules_file: Path, snapshot: Dict[str, Any], *, analysts: int, notifier: Dict[str, Any], playbooks: int, ai: Dict[str, Any],
             now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    ph, nd = snapshot.get("platform_health") or {}, snapshot.get("network_detection") or {}
    probes, src = ph.get("service_probes") or {}, []
    for h in ph.get("monitored_cni_hosts") or []:
        last = _time(h.get("latest_timestamp"))
        on = last is not None and now - last < timedelta(minutes=15)
        src.append({"name": f"Windows logs of {h['host']}", "state": "ok" if on else "bad", "status": "Receiving" if on else "No recent logs",
                    "count": h.get("events") or 0, "last_utc": h.get("latest_timestamp")})
    flow = nd.get("latest_live_flow_utc")
    src.append({"name": "Live network connections", "state": "na", "status": "Only during a capture started by hand" if flow else "No capture yet",
                "count": nd.get("live_flow_count") or 0, "last_utc": flow})
    for name, up in (("Database", ph.get("es_reachable")), ("Kibana", ph.get("kibana_reachable")), *(
            (n, (probes.get(k) or {}).get("reachable")) for n, k in (("Network AI service", "phase3_inference_api"),
                                                                     ("Flow receiver", "phase3_flow_receiver"), ("Audit service", "phase5_compliance_api")))):
        src.append({"name": name, "state": "ok" if up else "bad", "status": "Running" if up else "Stopped", "count": None, "last_utc": None})
    misc = [{"name": "Email alerts", "value": "Sending" if notifier.get("mode") == "live" else "Test mode: written to a file, not sent", "how": "scripts/set_gmail_alerts.ps1"},
            {"name": "Analysts with a token", "value": str(analysts), "how": "scripts/create_analyst_token.py"},
            {"name": "Response playbooks", "value": f"{playbooks}, text only, never executed", "how": "phase-6/config/playbooks.json"},
            {"name": "Ask Sentinel", "value": f"{ai['cloud_label']} (cloud), local model as fallback" if ai.get("cloud_label") else "Local only: nothing leaves this PC", "how": "scripts/set_gemini_key.ps1"}]
    return {"read_only": True, "sources": src, "rules": network_rules(rules_file), "misc": misc}


# ---------------------------------------------------------------- activity log
def _tail(path: Path, limit: int) -> List[Dict[str, Any]]:
    """Last lines of an append-only log without reading a large file completely."""
    try:
        with path.open("rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - 512 * 1024))
            lines = fh.read().decode("utf-8", "replace").splitlines()
        if size > 512 * 1024:
            lines = lines[1:]
    except OSError:
        return []
    out = []
    for line in lines[-limit:]:
        try:
            row = json.loads(line)
            if isinstance(row, dict):
                out.append(row)
        except ValueError:
            continue
    return out


ACTIONS = {"triage_change": "Alert review saved", "triage_attempt": "Alert review", "case_created": "Case opened", "case_appended": "Alert added to case",
           "case_change_attempt": "Case change", "case_investigating": "Case under review", "case_containment_approved_dry_run": "Containment approved (dry run, nothing executed)",
           "case_closed": "Case closed", "policy_upload": "Policy uploaded", "policy_rule_review": "Policy rule reviewed", "policy_evaluate": "Policy checked",
           "policy_load_sample": "Sample policy loaded"}


def activity(reports_dir: Path, policy_dir: Optional[Path], limit: int = 300) -> Dict[str, Any]:
    """The audit logs as one list, newest first. Client addresses and token numbers stay in the files."""
    files = [("alert", reports_dir / "alert_triage_audit.jsonl"), ("case", reports_dir / "cases_audit.jsonl")]
    if policy_dir:
        files.append(("policy", policy_dir / "policy_audit.jsonl"))
    out = []
    for kind, path in files:
        for r in _tail(path, limit):
            event, code = str(r.get("event") or "change"), r.get("http_status")
            who = str(r.get("analyst") or r.get("by") or "")
            ok = str(r.get("result") or "success") == "success" and not (isinstance(code, int) and code >= 400)
            detail = str(r.get("status") or "").replace("_", " ") if event == "triage_change" else ""
            out.append({"ts": str(r.get("ts_utc") or r.get("updated_utc") or ""), "kind": kind, "ok": ok, "auto": who == "sentinel-ai",
                        "who": "Sentinel-AI" if who == "sentinel-ai" else who, "what": ACTIONS.get(event, event.replace("_", " ").capitalize()) + (f": {detail}" if detail else ""),
                        "about": str(r.get("case_id") or r.get("rule_id") or r.get("document_id") or r.get("alert_id") or "")[:80], "note": str(r.get("note") or r.get("reason") or "")[:200]})
    out.sort(key=lambda r: r["ts"], reverse=True)
    people, auto = [r for r in out if not r["auto"]][:limit], [r for r in out if r["auto"]][:50]
    return {"entries": sorted(people + auto, key=lambda r: r["ts"], reverse=True)}


# ---------------------------------------------------------------- report history
REPORT_ID = re.compile(r"SAI-AR-[A-Za-z0-9-]{1,60}")


def report_history(folder: Path) -> Dict[str, Any]:
    rows = []
    for p in sorted(folder.glob("SAI-AR-*.pdf"), key=lambda p: p.stat().st_mtime, reverse=True)[:50] if folder.is_dir() else []:
        m, st = re.match(r"SAI-AR-\d{8}-\d{6}-(\w+)-", p.name), p.stat()
        n = re.match(r"(\d+)([MHD])$", m.group(1)) if m else None
        unit = {"M": "minute", "H": "hour", "D": "day"}
        rows.append({"id": p.stem, "range": f"Last {n.group(1)} {unit[n.group(2)]}{'' if n.group(1) == '1' else 's'}" if n else "Custom", "bytes": st.st_size,
                     "created_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()})
    return {"reports": rows}


def report_file(folder: Path, report_id: str) -> Optional[Path]:
    """Only a plain report name inside the folder: no path parts, no links to somewhere else."""
    if not REPORT_ID.fullmatch(report_id):
        return None
    p = folder / f"{report_id}.pdf"
    return p if p.is_file() and p.resolve().parent == folder.resolve() else None
