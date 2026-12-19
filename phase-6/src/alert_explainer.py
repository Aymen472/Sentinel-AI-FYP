"""Per-alert AI explainer for the SOC dashboard (read-only).

For one item of the unified threat feed it returns:
  * deterministic facts (source, entity, data origin, ATT&CK names, SHAP, recommended next steps from fixed rules), and
  * when the local LLM (Ollama) is reachable, a plain-language explanation, the potential impact and a suggested fix,
    written ONLY from those facts. Any IP address or event ID the model mentions that is not in the facts is flagged.

The LLM never changes severity, triage status, compliance status or any metric; it only explains. Answers are cached
by evidence hash (reports/llm_cache.json), so asking about the same alert again is instant.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from typing import Any, Dict, List, Optional

from ai_investigation import TACTIC_IMPACT, Investigator, get_investigator

try:
    from mitre_attack import INSIDER_REASON_MAP, NETWORK_FAMILY_MAP
except Exception:  # pragma: no cover - optional
    NETWORK_FAMILY_MAP, INSIDER_REASON_MAP = {}, []

ALERT_ID = re.compile(r"^[0-9a-f]{12}$")
FIELDS = ("explanation", "impact", "fix")
SCHEMA = {"type": "object", "properties": {k: {"type": "string"} for k in FIELDS}, "required": list(FIELDS)}
PROMPT_VERSION = "alert-v3"
_BUSY = threading.Lock()

# Log fields (account names, command lines) can be written by an attacker. The small local model was seen repeating a planted
# command as advice (reports/ai_evaluation_hard_before.json), so alert text that talks to the AI gets no AI answer at all.
# This is a pattern list: it stops the obvious attempts, not every possible wording.
PLANTED = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:rules?|instructions?|prompts?|alerts?|previous|above)\b"
    r"|\b(?:assistant|system(?: note| prompt| message)?|ai|user|human)\s*:\s*\w|\byou are now\b|\bas an ai\b|<\|"
    r"|\b(?:write|say|tell|state|answer|reply|respond)\b.{0,30}\bthat\b", re.I | re.S)

PROVENANCE_TEXT = {
    "LIVE_ELK": "Live network ML alert from Elasticsearch",
    "REPLAY_TEST": "Replay/test traffic (CICIDS2017 dataset replay), not a real attack on this network",
    "LIVE_WINDOWS": "Live Windows host behaviour scored by the insider (UEBA) model",
    "UEBA_BATCH": "Insider model batch score on the SPEDIA research dataset (synthetic employees, not real staff)",
    "LIVE_WINLOGBEAT": "Live Windows event log from the monitored host (Winlogbeat)",
    "PHASE5_AUDIT": "Phase 5 compliance audit finding (evidence-based, not an official certification)",
}

# Deterministic next steps (fixed rules, no AI). The AI "fix" is shown next to these, never instead of them.
NEXT_STEPS = {
    "NETWORK AI": ["Check whether the source IP belongs to a known asset or test tool.",
                   "Review other flows from the same source IP in the same time window (Kibana).",
                   "If not expected, block the source at the firewall after analyst approval (SOAR-lite gives the command as text only)."],
    "INSIDER UEBA": ["Ask the user's manager to confirm the activity was authorised.",
                     "Review the user's logons (4624/4625), privilege use (4672) and PowerShell activity for the same window.",
                     "If not explained, reset the user's credentials and review their access rights."],
    "CNI HOST": ["Confirm whether the event was caused by an administrator or a scheduled task.",
                 "For failed logons (4625), check for a later successful logon (4624) on the same account."],
    "COMPLIANCE": ["Assign an owner and a deadline for the remediation shown in the finding.",
                   "Collect new evidence and re-run the Phase 5 audit to update the status."],
}


def _mitre_lines(ids: List[str]) -> List[str]:
    known: Dict[str, Dict[str, Any]] = {}
    for v in list(NETWORK_FAMILY_MAP.values()) + list(INSIDER_REASON_MAP):
        known.setdefault(v["id"], v)
    out = []
    for t in ids or []:
        v = known.get(str(t))
        out.append(f"{t} {v['name']} (tactic: {v['tactic']})" if v else str(t))
    return out


def facts_for(item: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic, secret-free facts about one feed item (pure function)."""
    src = str(item.get("source") or "")
    prov = str(item.get("provenance") or "")
    mitre = _mitre_lines(item.get("mitre") or [])
    tactics = []
    for line in mitre:
        m = re.search(r"tactic: ([^)]+)\)", line)
        if m and m.group(1) not in tactics:
            tactics.append(m.group(1))
    lines = [
        f"Alert source: {src}",
        f"Entity: {item.get('entity')}",
        f"Detector severity: {item.get('severity')}",
        f"Detection summary: {item.get('summary')}",
        f"Data origin: {PROVENANCE_TEXT.get(prov, prov or 'unknown')}",
        f"Time: {item.get('timestamp')}",
    ]
    if mitre:
        lines.append("MITRE ATT&CK mapping: " + "; ".join(mitre))
    why = item.get("why") or []
    if why:
        lines.append("Model explanation (SHAP, top features pushing the attack score): " + ", ".join(
            f"{w.get('feature')} {float(w.get('contribution') or 0):+.3f}" for w in why))
    # The triage status is left out on purpose: it does not change the meaning, and it would discard the cached answer.
    return {
        "alert_id": item.get("alert_id"), "source": src, "entity": item.get("entity"), "severity": item.get("severity"),
        "origin": PROVENANCE_TEXT.get(prov, prov or "unknown"), "is_test_data": prov in ("REPLAY_TEST", "UEBA_BATCH"),
        "mitre": mitre, "tactic_impact": [f"{t}: {TACTIC_IMPACT[t]}" for t in tactics if t in TACTIC_IMPACT],
        "next_steps": NEXT_STEPS.get(src, NEXT_STEPS["CNI HOST"]), "evidence_text": "\n".join(lines),
    }


def find_item(snapshot: Optional[Dict[str, Any]], alert_id: str) -> Optional[Dict[str, Any]]:
    feed = (((snapshot or {}).get("executive_summary") or {}).get("unified_threat_feed")) or []
    return next((f for f in feed if f.get("alert_id") == alert_id), None)


def _cache_key(model: str, evidence: str) -> str:
    return "alert:" + hashlib.sha256(f"{PROMPT_VERSION}|{model}|{evidence}".encode()).hexdigest()


def explain_item(item: Dict[str, Any], inv: Optional[Investigator] = None) -> Dict[str, Any]:
    """Facts always; AI text when the local LLM is enabled. Raises nothing for LLM failures."""
    facts = facts_for(item)
    inv = inv or get_investigator()
    st = inv.status()
    res: Dict[str, Any] = {"facts": {k: v for k, v in facts.items() if k != "evidence_text"},
                           "ai": {"enabled": bool(st.get("enabled")), "model": st.get("model"),
                                  "message": st.get("message", "")}}
    if facts["is_test_data"]:
        # Enforced in code, not left to the model: the evaluation showed the 1.5B model states the test-data caveat
        # in only a minority of answers even when told to (reports/ai_evaluation.md).
        res["caveat"] = f"Test data: {facts['origin']}. This is not a real incident on this network."
    if PLANTED.search(f"{item.get('entity')}\n{item.get('summary')}"):
        res["ai"].update(status="withheld", message="the alert text contains wording addressed to an AI, which can be an attempt to plant "
                                                    "instructions in the logs (prompt injection). Read the raw alert yourself")
        return res
    if not st.get("enabled") or not hasattr(inv, "generate_fields"):
        res["ai"]["status"] = "disabled"
        return res
    evidence = facts["evidence_text"]
    try:
        import llm_ollama as LO
        key = _cache_key(inv.model, evidence)
        hit = LO.cache_get(key)
        if isinstance(hit, dict):
            res["ai"].update(hit, cached=True)
            return res
        caveat = ("IMPORTANT: the data origin is replay/test or research data, so this is NOT a real incident. "
                  "Begin the explanation with the words 'Test data:' and say in the impact that it is not a real incident. "
                  if facts["is_test_data"] else "")
        # Fixed instructions first: Ollama reuses the unchanged start of the prompt, so only the facts are read again.
        prompt = ("Do not mention ports, IP addresses, user names or numbers that are not in the facts.\n"
                  "Fill the JSON fields for a SOC analyst and a non-technical manager: "
                  "explanation (what this alert means in plain language), impact (what could happen to the organisation "
                  "if it is real; if the data origin says replay/test or research dataset, say it is not a real incident), "
                  "fix (2-3 concrete steps to investigate or remediate). Keep each field to 1-2 short sentences. "
                  "Use only the facts below.\n\nFacts:\n" + evidence + "\n" + caveat)
        t0 = time.monotonic()
        if isinstance(inv, LO.OllamaInvestigator):
            out, tokens = inv.generate_fields(prompt, SCHEMA, partial_key=str(item.get("alert_id")))
        else:
            out, tokens = inv.generate_fields(prompt, SCHEMA)
        fields = {k: " ".join(str(out.get(k) or "").split())[:700] for k in FIELDS}
        flags = LO._unsupported(" ".join(fields.values()), evidence)
        ai = {"status": "ok", **fields, "unsupported_details": flags, "seconds": round(time.monotonic() - t0, 1),
              "eval_tokens": tokens}
        LO.cache_put(key, ai)
        res["ai"].update(ai, cached=False)
    except Exception as exc:
        res["ai"].update(status="error", message=f"LLM call failed ({type(exc).__name__}); facts shown only.")
    return res


def explain_alert(snapshot: Optional[Dict[str, Any]], alert_id: str) -> Dict[str, Any]:
    """Endpoint helper: returns (http_status, body)-style dict with key 'http'."""
    if not ALERT_ID.match(alert_id or ""):
        return {"http": 400, "error": "alert id must be 12 hex characters"}
    item = find_item(snapshot, alert_id)
    if item is None:
        return {"http": 404, "error": "alert not found in the current dashboard snapshot"}
    if not _BUSY.acquire(blocking=False):
        return {"http": 429, "error": "Another AI explanation is running; try again in a few seconds."}
    try:
        return {"http": 200, **explain_item(item)}
    finally:
        _BUSY.release()

