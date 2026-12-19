"""Read-only AI security chatbot for the SOC dashboard.

Flow:  question -> intent + time window (keyword rules; the local LLM only picks from a fixed list when no rule
matches) -> one whitelisted read-only query (Elasticsearch via the dashboard's read-only account, or the Phase 5/6
report files) -> deterministic facts -> optional AI wording of those facts.

Guard rails
  * The user's text is never turned into an Elasticsearch query: only fixed tools with a fixed time window run.
  * Facts (numbers) always come from the tool output and are shown next to the AI text.
  * AI text is checked: any number, IP address or event ID that is not in the facts is flagged.
  * Nothing is written to Elasticsearch, cases or triage. Answers are cached by question + facts.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ai_investigation import Investigator, get_investigator

MAX_QUESTION = 300
MAX_WINDOW = timedelta(days=90)
PROMPT_VERSION = "chat-v4"
_BUSY = threading.Lock()

# intent -> keywords (English + Roman Urdu). First intent with the most keyword hits wins.
INTENTS: Dict[str, Tuple[str, List[str]]] = {
    "compliance_knowledge": ("Compliance knowledge search (Phase 5 audit, policies, evidence; cited sources)",
                             ["policy", "policies", "evidence", "why", "kyun", "kyon", "remediat", "how to fix", "responsible",
                              "raci", "backup", "rto", "rpo", "encryption", "password", "mfa", "incident response",
                              "procedure", "roster", "explain control", "what does", "matlab"]),
    "failed_logons": ("Failed Windows logons (Event 4625) and brute-force check",
                      ["failed", "fail", "4625", "brute", "password guess", "galat password", "wrong password", "lockout"]),
    "logons": ("Successful Windows logons (Event 4624)",
               ["successful logon", "successful login", "4624", "logged in", "sign in", "signin", "logon", "login"]),
    "network": ("Network ML alerts (live vs replay/test)",
                ["network", "attack", "ddos", "dos", "portscan", "port scan", "flow", "traffic", "botnet", "intrusion"]),
    "insider": ("Insider-threat (UEBA) sessions and alerts",
                ["insider", "ueba", "behaviour", "behavior", "employee", "anomal"]),
    "host_events": ("Windows host events on the monitored host",
                    ["event", "windows", "host", "powershell", "4688", "process", "4672", "privilege", "winlogbeat"]),
    "compliance": ("NIST CSF 2.0 / ISO 27001:2022 compliance status (Phase 5 audit)",
                   ["compliance", "compliant", "nist", "iso", "27001", "control", "audit", "gap", "readiness"]),
    "posture": ("Security posture score (Phase 6)",
                ["posture", "score", "grade", "health", "risk level", "overall"]),
    "summary": ("Overall summary for the period",
                ["summary", "kya hua", "what happened", "status", "overview", "report", "everything", "sab", "safe", "secure", "hacker", "mehfooz", "threat"]),
}
TOOLS_HELP = "; ".join(f"{k}: {v[0]}" for k, v in INTENTS.items())

UNIT_SECONDS = {"m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60, "mint": 60,
                "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600, "ghanta": 3600, "ghante": 3600, "ghanton": 3600,
                "d": 86400, "day": 86400, "days": 86400, "din": 86400,
                "w": 604800, "week": 604800, "weeks": 604800, "hafta": 604800, "hafte": 604800,
                "month": 2592000, "months": 2592000, "mahina": 2592000, "mahine": 2592000}
WINDOW_RE = re.compile(r"(\d{1,3})\s*(" + "|".join(sorted(UNIT_SECONDS, key=len, reverse=True)) + r")\b", re.I)
NUM_RE = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?!\w|\.\d)")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


# ------------------------------------------------------------------------------------------------ parsing
def parse_window(q: str, now: Optional[datetime] = None) -> Tuple[datetime, datetime, str]:
    """Time window from the question; default last 24 hours; capped at 90 days."""
    now = now or datetime.now(timezone.utc)
    ql = q.lower()
    m = WINDOW_RE.search(ql)
    if m:
        secs = int(m.group(1)) * UNIT_SECONDS[m.group(2).lower()]
        label = f"last {m.group(1)} {m.group(2)}"
    elif any(w in ql for w in ("today", "aaj")):
        secs, label = 86400, "last 24 hours"
    elif any(w in ql for w in ("week", "hafta", "hafte")):
        secs, label = 604800, "last 7 days"
    elif any(w in ql for w in ("month", "mahina", "mahine")):
        secs, label = 2592000, "last 30 days"
    elif any(w in ql for w in ("hour", "ghanta", "ghante")):
        secs, label = 3600, "last 1 hour"
    else:
        secs, label = 86400, "last 24 hours (default)"
    secs = max(60, min(secs, int(MAX_WINDOW.total_seconds())))
    if secs == int(MAX_WINDOW.total_seconds()) and "90" not in label:
        label += " (capped at 90 days)"
    return now - timedelta(seconds=secs), now, label


def match_intent(q: str) -> Optional[str]:
    from compliance_rag import CONTROL_RE
    if CONTROL_RE.search(q.upper()):
        return "compliance_knowledge"
    ql = q.lower()
    best, hits = None, 0
    for name, (_, kws) in INTENTS.items():
        n = sum(1 for k in kws if re.search(r"\b" + re.escape(k), ql))
        if n > hits:
            best, hits = name, n
    return best


# ------------------------------------------------------------------------------------------------ tools
def _top(items: List[Any], n: int = 5) -> str:
    out = []
    for it in items[:n]:
        if isinstance(it, (list, tuple)) and len(it) == 2:
            out.append(f"{it[0]} ({it[1]})")
        elif isinstance(it, dict):
            k = it.get("user") or it.get("key") or it.get("name")
            out.append(f"{k} ({it.get('count')})")
    return ", ".join(out) or "none"


class Tools:
    """Whitelisted read-only queries. Each returns a list of fact lines (plain text)."""

    def __init__(self, es: Any, start: datetime, end: datetime, snapshot: Optional[Dict[str, Any]] = None,
                 static: Optional[Callable[[], Dict[str, Any]]] = None) -> None:
        self.es, self.start, self.end, self.snapshot = es, start, end, snapshot or {}
        self._static = static

    def _A(self):  # lazy: keeps unit tests free of ES imports
        import assessment_data as A
        return A

    def _unavailable(self, what: str) -> List[str]:
        errs = "; ".join(getattr(self.es, "errors", [])[-2:])
        return [f"{what}: data not available from Elasticsearch right now ({errs or 'no response'}). No number is guessed."]

    def failed_logons(self) -> List[str]:
        A = self._A()
        w = A.collect_windows(self.es, self.start, self.end, light=True)
        if not w.get("available"):
            return self._unavailable("Failed logons")
        lines = [f"Failed logons (Event 4625, Security channel): {w.get('failed_logons', 0)}.",
                 f"Accounts with failures: {_top(w.get('failed_by_user') or [])}."]
        bf = A.correlate_brute_force(self.es, self.start, self.end, w.get("failed_by_user") or [])
        bursts = [b for b in bf if b.get("burst")]
        if bursts:
            for b in bursts[:3]:
                lines.append(f"Brute-force pattern on '{b['user']}': {b['count']} failures"
                             + (f", then a successful logon (4624) at {b.get('first_success')}." if b.get("success_after")
                                else ", no successful logon after them."))
        else:
            lines.append("No account reached the brute-force threshold (5 or more failures).")
        return lines

    def logons(self) -> List[str]:
        A = self._A()
        w = A.collect_windows(self.es, self.start, self.end, light=True)
        if not w.get("available"):
            return self._unavailable("Logons")
        ids = w.get("security_ids") or {}
        return [f"Successful logons (Event 4624): {ids.get('4624', 0)}.",
                f"Special-privilege logons (Event 4672): {ids.get('4672', 0)}.",
                f"Failed logons (Event 4625): {w.get('failed_logons', 0)}."]

    def network(self) -> List[str]:
        A = self._A()
        n = A.collect_network(self.es, self.start, self.end, light=True)
        if not n.get("available"):
            return self._unavailable("Network alerts")
        lv, ts = n.get("live") or {}, n.get("test") or {}
        lines = [f"Network flows scored: {n.get('total', 0)} in total.",
                 f"Live traffic: {lv.get('flows', 0)} flows, {lv.get('attack', 0)} predicted ATTACK, {lv.get('benign', 0)} BENIGN.",
                 f"Replay/test traffic (CICIDS2017 dataset, not real attacks): {ts.get('flows', 0)} flows, {ts.get('attack', 0)} ATTACK."]
        if lv.get("types"):
            lines.append("Live attack types: " + _top(sorted(lv["types"].items(), key=lambda kv: -kv[1])) + ".")
        if ts.get("types"):
            lines.append("Test attack types: " + _top(sorted(ts["types"].items(), key=lambda kv: -kv[1]), 6) + ".")
        return lines

    def insider(self) -> List[str]:
        A = self._A()
        i = A.collect_insider(self.es, self.start, self.end, light=True)
        if not i.get("available"):
            return self._unavailable("Insider alerts")
        sev = i.get("alert_severity") or {}
        return [f"Insider (UEBA) sessions scored: {i.get('sessions', 0)}.",
                f"Insider alerts: {i.get('alerts', 0)}" + (f" (by severity: {', '.join(f'{k} {v}' for k, v in sev.items())})." if sev else ".")]

    def host_events(self) -> List[str]:
        A = self._A()
        w = A.collect_windows(self.es, self.start, self.end, light=True)
        if not w.get("available"):
            return self._unavailable("Host events")
        sec = sorted((w.get("security_ids") or {}).items(), key=lambda kv: -kv[1])
        sysi = sorted((w.get("system_ids") or {}).items(), key=lambda kv: -kv[1])
        names = {"4688": "process created", "4624": "logon", "4625": "failed logon", "4672": "special privileges",
                 "4720": "user created", "4732": "added to admin group", "1102": "audit log cleared", "4104": "PowerShell script block"}
        fmt = lambda xs: ", ".join(f"{k}{' ' + names[k] if k in names else ''} ({v})" for k, v in xs[:6]) or "none"
        return [f"Windows events collected from the monitored host: {w.get('total', 0)}.",
                f"Top Security events: {fmt(sec)}.", f"Top System events: {fmt(sysi)}."]

    def compliance(self) -> List[str]:
        src = self._static() if self._static else self._A().load_static_sources()
        cs = (src or {}).get("compliance_summary") or {}
        if not cs:
            return ["Compliance summary file (Phase 5) not found."]
        o, sc = cs.get("overall") or {}, cs.get("status_counts") or {}
        lines = [f"Phase 5 audit (generated {cs.get('generated_utc', '?')}): evidence coverage {o.get('evidence_coverage_pct')}%, "
                 f"conservative readiness {o.get('conservative_readiness_pct')}% over {o.get('applicable_controls')} applicable controls.",
                 "Status counts: " + ", ".join(f"{k} {v}" for k, v in sc.items()) + "."]
        for fw, v in (cs.get("framework_scores") or {}).items():
            lines.append(f"{fw}: readiness {v.get('conservative_readiness_pct')}%.")
        gaps = [g for g in cs.get("prioritized_gaps") or [] if g.get("status") != "Compliant"][:3]
        if gaps:
            lines.append("Top gaps: " + "; ".join(f"{g.get('control_id')} {g.get('control')} ({g.get('status')}, {g.get('severity')})" for g in gaps) + ".")
        lines.append("This is an automated prototype assessment, not an official NIST/ISO certification.")
        return lines

    question = ""

    def compliance_knowledge(self) -> List[str]:
        import compliance_rag as R
        hits = R.index().search(self.question, k=3)
        if not hits:
            return ["No matching passage in the Phase 5 audit results, policies or evidence files."]
        return [f"[S{i + 1}] {h['title']} (file {h['source']}, BM25 score {h['score']}): {R.snippet(h['text'], self.question, 340)}"
                for i, h in enumerate(hits)] + [
            "Note: sources are the official NIST CSF 2.0 Core (NIST CSWP 29) and this project's Phase 5 audit, policies and "
            "evidence. ISO/IEC 27001:2022 text is copyrighted and not included (only Annex A numbers and titles). "
            "This is not an official certification."]

    def posture(self) -> List[str]:
        up = ((self.snapshot.get("executive_summary") or {}).get("unified_posture")) or {}
        if not up:
            return ["Posture score not available in the current dashboard snapshot."]
        lines = [f"Security posture score: {up.get('overall_score')}/100, grade {up.get('grade')}, "
                 f"active threat risk {up.get('active_threat_risk_level')}.",
                 f"Operational health: {up.get('operational_health_score')}/100.",
                 "Pillars: " + "; ".join(f"{p.get('name')} {p.get('score')}" for p in up.get("pillar_scores") or []) + "."]
        if up.get("penalties"):
            lines.append("Penalties: " + "; ".join(str(p.get("reason") or p) for p in up["penalties"]) + ".")
        tc = up.get("triage_counts") or {}
        lines.append("Alert triage: " + ", ".join(f"{k} {v}" for k, v in tc.items()) + ".")
        return lines

    def summary(self) -> List[str]:
        return self.failed_logons()[:2] + self.network()[:3] + self.insider() + self.posture()[:1]


# ------------------------------------------------------------------------------------------------ answer
def unsupported(text: str, facts: str) -> List[str]:
    """Numbers / IPs in the AI text that do not appear in the facts (ignores 1-digit counts and the window)."""
    facts = re.sub(r"(?<=\d)[TZ](?=\d|\b)", " ", facts)  # "18T06:34:12Z": the day and the time are facts too
    fact_nums = {n.rstrip(",").replace(",", "") for n in NUM_RE.findall(facts)}
    fact_nums |= {v.rstrip("0").rstrip(".") for v in list(fact_nums) if "." in v}  # 72.0 in the facts allows 72
    bad = [ip for ip in set(IPV4.findall(text)) if ip not in facts]
    no_ip = IPV4.sub(" ", text)
    for n in {x.rstrip(",") for x in NUM_RE.findall(no_ip)}:
        v = n.replace(",", "")
        if len(v.split(".")[0]) >= 2 and v not in fact_nums and not ("." in v and v.rstrip("0").rstrip(".") in fact_nums):
            bad.append(n)
    return sorted(set(bad))


def source_support(answer_text: str, facts_text: str) -> Dict[str, float]:
    """Share of the answer's content words found in each [S#] source (deterministic attribution check)."""
    from compliance_rag import tokens
    words = set(tokens(answer_text))
    if not words:
        return {}
    out = {}
    for m in re.finditer(r"\[S(\d)\] (.*)", facts_text):
        src = set(tokens(m.group(2)))
        out[f"S{m.group(1)}"] = round(len(words & src) / len(words), 2)
    return out


def attribute_sources(text: str, facts_text: str, threshold: float = 0.5) -> str:
    """Append [S#] to each sentence whose content words are mostly found in one source; other sentences stay unmarked."""
    out = []
    for sent in re.split(r"(?<=[.!?])\s+", text.strip()):
        sup = source_support(sent, facts_text)
        best = max(sup, key=lambda k: sup[k]) if sup else None
        out.append(f"{sent} [{best}]" if best and sup[best] >= threshold else sent)
    return " ".join(out)


RAG_RULES = ("The facts are numbered sources [S1], [S2]... Cite the source number after each claim, e.g. [S1]. "
             "If sources disagree, the Phase 5 audit result ('audit result') is the current status; say that the policy "
             "document is older. ")


def _ai_answer(inv: Investigator, question: str, facts_text: str, intent: str = "") -> Dict[str, Any]:
    import llm_ollama as LO
    key = "chat:" + hashlib.sha256(f"{PROMPT_VERSION}|{inv.model}|{intent}|{question.lower().strip()}|{facts_text}".encode()).hexdigest()
    hit = LO.cache_get(key)
    if isinstance(hit, dict):
        return {**hit, "cached": True}
    prompt = (f"Question from a SOC user: {question}\n\nFacts from Sentinel-AI (read-only query results):\n{facts_text}\n\n"
              + (RAG_RULES if intent == "compliance_knowledge" else "") +
              "Answer the question in 2-4 plain sentences using ONLY these facts. Copy numbers exactly. "
              "If the facts do not answer the question, say so. If data is replay/test, say it is not a real attack. "
              "Do not claim the organisation is safe or secure, and do not give advice beyond the facts; only describe what the data shows.")
    t0 = time.monotonic()
    out, tokens = inv.generate_fields(prompt, {"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"]})
    text = " ".join(str(out.get("answer") or "").split())[:900]
    flags = unsupported(text, facts_text + "\n" + question)  # numbers the user typed (e.g. "24 hours") are allowed
    if intent == "compliance_knowledge":
        from compliance_rag import CONTROL_RE
        flags += sorted({c for c in CONTROL_RE.findall(text) if c not in facts_text})
        if not re.search(r"\[S\d\]", text):
            text = attribute_sources(text, facts_text)  # the small model rarely cites, so the match is done in code
        cited = set(re.findall(r"\[S(\d)\]", text))
        if text and not cited:
            flags.append("a source (no sentence matches one)")
        flags += [f"[S{n}] (no such source)" for n in sorted(cited) if f"[S{n}]" not in facts_text]
    support = source_support(text, facts_text) if intent == "compliance_knowledge" else {}
    res = {"status": "ok" if text else "empty", "answer": text, "unsupported_details": flags, "source_support": support,
           "seconds": round(time.monotonic() - t0, 1), "eval_tokens": tokens}
    LO.cache_put(key, res)
    return {**res, "cached": False}


def _llm_route(inv: Investigator, question: str) -> Optional[str]:
    """Only when no keyword matches: the LLM picks ONE intent from the fixed list (schema enum)."""
    try:
        out, _ = inv.generate_fields(
            f"A SOC user asked: {question}\nWhich ONE of these read-only data sources answers it? {TOOLS_HELP}. "
            "Answer 'none' if none fits.",
            {"type": "object", "properties": {"intent": {"type": "string", "enum": list(INTENTS) + ["none"]}}, "required": ["intent"]})
        it = str(out.get("intent") or "")
        return it if it in INTENTS else None
    except Exception:
        return None


def answer(question: str, snapshot: Optional[Dict[str, Any]] = None, use_ai: bool = True,
           inv: Optional[Investigator] = None, tools_factory: Optional[Callable[..., Tools]] = None,
           now: Optional[datetime] = None) -> Dict[str, Any]:
    q = " ".join(str(question or "").split())[:MAX_QUESTION]
    if len(q) < 3:
        return {"http": 400, "error": "Please type a question (at least 3 characters)."}
    start, end, label = parse_window(q, now)
    intent, routed_by = match_intent(q), "keyword rules"
    inv = inv or (get_investigator() if use_ai else None)
    ai_on = bool(use_ai and inv is not None and inv.status().get("enabled") and hasattr(inv, "generate_fields"))
    if intent is None and ai_on:
        intent, routed_by = _llm_route(inv, q), "local LLM (fixed list)"
    res: Dict[str, Any] = {"http": 200, "question": q, "window": {"label": label, "start": start.isoformat(), "end": end.isoformat()}}
    if intent is None:
        res.update(intent=None, facts=["I can answer questions about: " + TOOLS_HELP + ".",
                                       "Example: 'How many failed logins in the last 24 hours?'"],
                   ai={"status": "skipped", "message": "Question did not match a read-only data source."})
        return res
    if tools_factory is None:
        from assessment_data import ES
        tools = Tools(ES(), start, end, snapshot)
    else:
        tools = tools_factory(start, end, snapshot)
    tools.question = q
    facts = getattr(tools, intent)()
    if routed_by != "keyword rules" and intent == "compliance_knowledge" and facts and facts[0].startswith("No matching passage"):
        res.update(intent=None, facts=["I can answer questions about: " + TOOLS_HELP + "."],
                   ai={"status": "skipped", "message": "Question did not match a read-only data source."})
        return res
    res.update(intent=intent, source=INTENTS[intent][0], routed_by=routed_by, facts=facts,
               ai={"status": "disabled", "message": "AI wording off" if not use_ai else (inv.status().get("message") if inv else "")})
    if ai_on:
        try:
            res["ai"] = {**_ai_answer(inv, q, "\n".join(facts), intent), "model": inv.model}
        except Exception as exc:
            res["ai"] = {"status": "error", "message": f"LLM call failed ({type(exc).__name__}); facts shown only."}
    return res


def chat(question: str, snapshot: Optional[Dict[str, Any]], use_ai: bool = True,
         history: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    """Claude with tool use when an API key is set (claude_chat.py); otherwise, or on any API failure, the local path above."""
    if not _BUSY.acquire(blocking=False):
        return {"http": 429, "error": "The assistant is answering another question; try again in a few seconds."}
    try:
        q = " ".join(str(question or "").split())[:MAX_QUESTION]
        note = ""
        if use_ai and len(q) >= 3:
            import claude_chat as CC
            if CC.available():
                try:
                    return CC.chat_response(q, snapshot, history)
                except Exception as exc:
                    note = f"Claude was not available ({CC.describe_error(exc)}); the local assistant answered."
        res = answer(question, snapshot, use_ai)
        if note:
            res["note"] = note
        return res
    finally:
        _BUSY.release()
