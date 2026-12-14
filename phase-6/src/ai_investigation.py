"""Pluggable AI investigation hook for Section 5 of the assessment report.

Two layers, kept apart on purpose:

1. build_incidents(): deterministic, rule-based correlation over the real report data (no AI). It
   groups detections into incidents and records which checks were run and what they found, e.g.
   "was a brute-force burst followed by a successful logon on the same account?".
2. Investigator: an optional LLM layer that writes a plain-language explanation of an incident from
   that evidence. The default provider is DisabledInvestigator ("LLM module not yet enabled").
   A local provider (Ollama) can be registered later without changing the PDF code. An LLM never
   decides compliance status, risk level or metrics; it only explains evidence it is given.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

LLM_NOT_ENABLED = "LLM module not yet enabled"

# Deterministic potential-impact text per MITRE ATT&CK tactic (analyst-written, not AI-generated).
TACTIC_IMPACT = {
    "Impact": "Service disruption of the targeted host/service (availability of CNI operations).",
    "Command and Control": "A compromised host could be remotely controlled and used for further attacks.",
    "Credential Access": "Account takeover if a guessed password works; attacker gains the account's rights.",
    "Initial Access": "Attacker foothold through an exposed application.",
    "Execution": "Malicious code running on an endpoint.",
    "Discovery": "Reconnaissance; usually a precursor that maps services for a later attack.",
    "Collection": "Sensitive data gathered for possible exfiltration.",
    "Exfiltration": "Loss of confidential data.",
    "Lateral Movement": "Spread from one system to others in the network.",
    "Defense Evasion": "Activity hidden from normal monitoring.",
}


class Investigator:
    name = "base"
    enabled = False
    model = None

    def status(self) -> Dict[str, Any]:
        return {"enabled": self.enabled, "provider": self.name, "model": self.model}

    def explain(self, incident: Dict[str, Any]) -> Dict[str, Any]:  # pragma: no cover - interface
        raise NotImplementedError


class DisabledInvestigator(Investigator):
    name = "none"

    def __init__(self, reason: str = "") -> None:
        self.reason = reason

    def status(self) -> Dict[str, Any]:
        msg = LLM_NOT_ENABLED + (f" ({self.reason})" if self.reason else "")
        return {"enabled": False, "provider": "none", "model": None, "message": msg,
                "planned": "Local LLM via Ollama (small model, e.g. Qwen2.5 1.5B/3B) on the SOC host; no cloud API."}

    def explain(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        return {"status": "disabled", "text": LLM_NOT_ENABLED}


_PROVIDERS: Dict[str, Any] = {"none": DisabledInvestigator}


def register_provider(name: str, factory: Any) -> None:
    _PROVIDERS[name] = factory


def get_investigator() -> Investigator:
    name = (os.environ.get("SENTINEL_LLM_PROVIDER") or "none").strip().lower()
    if name == "ollama" and "ollama" not in _PROVIDERS:
        try:
            import llm_ollama  # noqa: F401  (registers itself)
        except Exception as exc:
            return DisabledInvestigator(f"Ollama provider failed to load: {type(exc).__name__}")
    factory = _PROVIDERS.get(name)
    if factory is None:
        return DisabledInvestigator()
    try:
        return factory()
    except Exception as exc:
        why = "server not reachable" if "Connection" in type(exc).__name__ or "Max retries" in str(exc) else str(exc)[:100]
        return DisabledInvestigator(f"{name}: {why}")


# ------------------------------------------------------------------------------------------ incidents
def _f(v: Any, digits: int = 4) -> str:
    return f"{v:.{digits}f}" if isinstance(v, (int, float)) and not isinstance(v, bool) else str(v)


def _case_index(cases: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    idx: Dict[str, Dict[str, Any]] = {}
    for c in cases:
        for a in c.get("alerts", []) or []:
            if a.get("id"):
                idx[a["id"]] = c
    return idx


def _analyst_decision(case: Optional[Dict[str, Any]], triage: Dict[str, Any], doc_id: Optional[str]) -> str:
    if case:
        st = case.get("status") or "open"
        human = [t for t in case.get("timeline") or [] if t.get("by") and t.get("by") != "sentinel-ai"]
        if human:
            last = human[-1]
            return f"Case {case.get('id')}: {st} - last analyst action '{last.get('event')}' by {last.get('by')}"
        return f"Case {case.get('id')}: {st} - awaiting analyst review/approval"
    t = triage.get(doc_id or "") if doc_id else None
    if t:
        return f"Triage: {t.get('status')}" + (f" by {t.get('analyst')}" if t.get("analyst") else "")
    return "No analyst decision recorded yet (pending review)"


def build_incidents(d: Dict[str, Any], limit: int = 6) -> List[Dict[str, Any]]:
    """Group the period's detections into incidents with deterministic correlation checks."""
    cases = d.get("cases", [])
    cidx = _case_index(cases)
    triage = d["sources"].get("triage") or {}
    incidents: List[Dict[str, Any]] = []

    # Brute force (Windows 4625 -> 4624)
    for b in d.get("brute_force", []):
        if not b.get("burst"):
            continue
        checks = [
            f"Counted failed logons (Event 4625, Security channel) for account '{b['user']}': {b['count']} between {b.get('first')} and {b.get('last')}.",
            f"Source addresses of the failures: {', '.join(b.get('ips') or ['-'])}; host(s): {', '.join(b.get('hosts') or ['-'])}.",
            ("Searched for a successful logon (Event 4624) on the same account after the first failure: "
             + (f"FOUND {b['success_count_after']} (first at {b.get('first_success')}, logon type {b.get('first_success_logon_type')}, record {b.get('first_success_record')})."
                if b.get("success_after") else "none found in the period.")),
        ]
        incidents.append({
            "kind": "bruteforce",
            "entities": {"users": [b["user"]], "ips": [i for i in b.get("ips") or [] if i and i != "-"], "hosts": list(b.get("hosts") or [])},
            "id": f"INC-BF-{b['user'][:24]}", "type": "Possible brute-force / password guessing",
            "severity": "high" if b.get("success_after") else "medium", "live": True,
            "summary": f"{b['count']} failed logons on account '{b['user']}'" + (" followed by a successful logon." if b.get("success_after") else "."),
            "evidence": checks, "tactic": "Credential Access",
            "impact": TACTIC_IMPACT["Credential Access"],
            "actions": ["Confirm with the account owner whether the failures and the later logon were theirs.",
                        "If not explained: reset the password, review the session started by the successful logon, enable lockout/MFA."],
            "decision": "No analyst decision recorded yet (pending review)",
        })

    # Network alerts: group by (source IP, threat type), live first
    groups: Dict[Any, List[Dict[str, Any]]] = {}
    for a in d.get("network", {}).get("alerts", []):
        groups.setdefault((a.get("src_ip"), a.get("threat_type"), a.get("test_run")), []).append(a)
    for (src, ttype, is_test), al in sorted(groups.items(), key=lambda kv: (kv[0][2], -len(kv[1])))[:3]:
        top = al[0]
        case = next((cidx[x["doc_id"]] for x in al if x.get("doc_id") in cidx), None)
        feats = ", ".join(f"{f} ({c:+.3f})" for f, c in (top.get("top_features") or []) if f is not None) or "not recorded"
        ms = top.get("model_scores") or {}
        checks = [
            f"{len(al)} alert(s) in the report sample from {src} classified '{ttype}' (prediction {top.get('prediction')}).",
            f"Hybrid attack score {_f(top.get('attack_score'))} vs threshold {_f(top.get('threshold'))}; model scores RF={_f(ms.get('random_forest'))}, XGB={_f(ms.get('xgboost'))}, DNN={_f(ms.get('dnn'))}.",
            f"Top contributing flow features ({top.get('explain_method') or 'explainer'}): {feats}.",
            f"Destination(s): {', '.join(sorted({str(x.get('dst_ip')) + ':' + str(x.get('dst_port')) for x in al}))[:160]}.",
            ("Data origin: replay/test traffic (sentinel.test_run=true or offline CICIDS2017 rows) - not a live incident."
             if is_test else "Data origin: live (non-test) traffic."),
        ]
        if case:
            checks.append(f"Linked SOAR-lite case {case.get('id')} (playbook {((case.get('playbook') or {}).get('name'))}).")
        mitre = ", ".join(f"{i} {n}" for i, n in top.get("mitre") or []) or "-"
        actions = []
        for ra in ((case or {}).get("recommended_actions") or [])[:3]:
            actions.append(f"{ra.get('title')} (dry-run; analyst approval required)")
        if not actions:
            actions = ["Validate the alert against host logs for the destination system.",
                       "If confirmed, block the source at the firewall (SOAR-lite playbook, dry-run) and review the exposed service."]
        ips = [str(src)] + sorted({str(x.get("dst_ip")) for x in al if x.get("dst_ip")})
        incidents.append({
            "kind": "network", "entities": {"ips": [i for i in dict.fromkeys(ips) if i and i != "None"]},
            "id": f"INC-NET-{str(src)}-{str(ttype)}"[:48], "type": f"Network detection: {ttype}",
            "severity": top.get("severity") or "-", "live": not is_test,
            "summary": f"{ttype} pattern from {src} (MITRE {mitre}).", "evidence": checks,
            "tactic": top.get("tactic"), "impact": TACTIC_IMPACT.get(top.get("tactic") or "", "Depends on the targeted asset."),
            "actions": actions, "decision": _analyst_decision(case, triage, top.get("doc_id")),
        })

    # Insider UEBA
    seen_users = set()
    for ia in (d.get("insider", {}).get("top_alerts") or []):
        if ia.get("user") in seen_users or len(seen_users) >= 2:
            continue  # one incident per user (highest-risk session); the agent covers the rest of that user's history
        seen_users.add(ia.get("user"))
        sig = ia.get("signals") or {}
        checks = [f"Session risk {ia.get('risk_score')} (threshold {ia.get('threshold')}): ML anomaly {ia.get('ml_score')}, user-baseline deviation {ia.get('baseline_score')}."]
        checks += [f"Reason: {r}" for r in (ia.get("reasons") or [])[:4]]
        if sig:
            checks.append("Windows signals in the window: " + ", ".join(f"{k}={v}" for k, v in sig.items()))
        incidents.append({
            "kind": "ueba",
            "entities": {"ueba_users": [str(ia.get("user"))], "users": [str(ia.get("user")).split("\\")[-1]],
                         "hosts": [ia["host"]] if ia.get("host") else []},
            "id": f"INC-UEBA-{str(ia.get('user'))[:24]}", "type": "Insider behaviour anomaly (UEBA)",
            "severity": ia.get("severity") or "-", "live": "live" in str(ia.get("dataset") or ""),
            "summary": f"Unusual session for user {ia.get('user')} on {ia.get('host') or '-'} ({ia.get('dataset')}).",
            "evidence": checks, "tactic": "Defense Evasion" if any("hour" in str(r) for r in ia.get("reasons") or []) else None,
            "impact": "Misuse of legitimate access (privileged or off-hours activity) that ordinary controls allow.",
            "actions": ["Ask the user/manager to confirm the session was authorised.",
                        "Review privileged (4672) and PowerShell activity in the same window."],
            "decision": _analyst_decision(None, triage, ia.get("doc_id")),
        })
    # Live first, then severity
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    incidents.sort(key=lambda x: (not x["live"], sev.get(str(x["severity"]).lower(), 4)))
    return incidents[:limit]


def _run_agents(d: Dict[str, Any], incidents: List[Dict[str, Any]], inv: Investigator) -> None:
    """Read-only investigation agent per incident (rule-based planner, or LLM-planned when enabled)."""
    if os.environ.get("SENTINEL_AGENT_ENABLED", "1") != "1" or not incidents:
        return
    try:
        from assessment_data import ES
        from investigation_agent import Toolbox, run_agent
        tb = Toolbox(ES(), d["range"]["start"], d["range"]["end"], d.get("cases") or [])
    except Exception as exc:
        for inc in incidents:
            inc["agent"] = {"planner": "unavailable", "steps": [], "error": type(exc).__name__}
        return
    # LLM tool planning is opt-in (SENTINEL_AGENT_LLM_PLAN=1): on a CPU-only host each planner call costs ~15-20 s,
    # and the deterministic rule plan already covers the whitelisted tools. The LLM still writes the explanations.
    llm_plan_on = os.environ.get("SENTINEL_AGENT_LLM_PLAN", "0") == "1"
    ask = getattr(inv, "ask", None) if (inv.enabled and llm_plan_on) else None
    max_ai = int(os.environ.get("SENTINEL_LLM_MAX_INCIDENTS", "2"))
    for i, inc in enumerate(incidents):
        try:
            inc["agent"] = run_agent(inc, tb, ask if i < max_ai else None)
        except Exception as exc:
            inc["agent"] = {"planner": "error", "steps": [], "error": type(exc).__name__}


def investigate(d: Dict[str, Any], investigator: Optional[Investigator] = None) -> Dict[str, Any]:
    if investigator is None and d.get("ai_enabled") is False:
        investigator = DisabledInvestigator("AI explanations were switched off for this report (fast mode)")
    inv = investigator or get_investigator()
    incidents = build_incidents(d)
    _run_agents(d, incidents, inv)
    max_ai = int(os.environ.get("SENTINEL_LLM_MAX_INCIDENTS", "2"))
    for i, inc in enumerate(incidents):
        if inv.enabled and i >= max_ai:
            inc["ai"] = {"status": "skipped", "text": f"Not sent to the LLM (only the top {max_ai} incidents are explained per report to keep generation time low)."}
            continue
        try:
            inc["ai"] = inv.explain(inc)
        except Exception as exc:
            inc["ai"] = {"status": "error", "text": f"LLM call failed ({type(exc).__name__}); deterministic evidence shown only."}
    return {"status": inv.status(), "incidents": incidents}
