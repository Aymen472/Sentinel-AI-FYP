"""Read-only AI security chatbot for the SOC dashboard.

This is the path without a cloud model (no API key, or no internet); with a key, chat() uses gemini_chat.py / claude_chat.py first.
Flow:  question -> data source (example-based router, chat_router.py) + time window -> one whitelisted read-only query (Elasticsearch via the dashboard's read-only account, or the Phase 5/6
report files) -> deterministic facts -> optional AI wording of those facts.

Guard rails
  * The user's text is never turned into an Elasticsearch query: only fixed tools with a fixed time window run.
  * Facts (numbers) always come from the tool output and are shown next to the AI text.
  * AI text is checked: any number, IP address or event ID that is not in the facts is flagged.
  * Nothing is written to Elasticsearch, cases or triage. Answers are cached by question + facts.
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ai_investigation import Investigator, get_investigator

MAX_QUESTION = 300
MAX_WINDOW = timedelta(days=90)
PROMPT_VERSION = "chat-v5"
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
    "entity": ("Activity of the account, address or host named in the question", []),
    "compliance": ("NIST CSF 2.0 / ISO 27001:2022 compliance status (Phase 5 audit)",
                   ["compliance", "compliant", "nist", "iso", "27001", "control", "audit", "gap", "readiness"]),
    "posture": ("Security posture score (Phase 6)",
                ["posture", "score", "grade", "health", "risk level", "overall"]),
    "summary": ("Overall summary for the period",
                ["summary", "kya hua", "what happened", "status", "overview", "report", "everything", "sab", "safe", "secure", "hacker", "mehfooz", "threat"]),
}
KEY_CHANGES = [("1102", "security log cleared"), ("4719", "audit policy changed"), ("4720", "user account created"), ("4726", "user account deleted"),
               ("4728", "added to a global group"), ("4732", "added to a local group such as Administrators"), ("4740", "account locked out"),
               ("7045", "new service installed")]
NO_EVENTS = ("No Windows events at all were collected in this period (the computer was off or collection was stopped), "
             "so this does not show that nothing happened.")
NO_EVENTS_UR = ("Is waqt ka koi Windows event jama hi nahi hua (computer band tha ya collection ruki hui thi), is liye yeh nahi keh sakte "
                "ke kuch nahi hua.")
ROMAN_URDU = re.compile(r"\b(kya|hai|hain|hua|hui|hue|tha|thi|kis|kisi|kitn[aei]|kal|aaj|koi|mein|batao|kaun|kaunsa|ne|ki|ka|ke|ko|hamara|hamari|pichl[aei])\b", re.I)
# (words in the question, event ID): which change is being asked about
ASKED_CHANGE = [(r"clear|wipe|erase|mita|saaf|log\w* delete|delete\w* .*log", "1102"), (r"audit policy|logging (?:off|disabled)|disable\w* logging", "4719"),
                (r"admin\w* group|administrators|group", "4732"), (r"service", "7045"), (r"lock", "4740"),
                (r"(?:delete|remove)\w* .*(?:user|account)|(?:user|account)\w* .*(?:delete|remove)", "4726"),
                (r"(?:new|create|add|naya|bana)\w* .*(?:user|account)|(?:user|account)\w* .*(?:create|add|bana)", "4720")]
CHANGE_UR = {"1102": "security log saaf (clear) hona", "4719": "audit policy badalna", "4720": "naya user account banna", "4726": "user account delete hona",
             "4728": "global group mein shamil hona", "4732": "local group (jaise Administrators) mein shamil hona", "4740": "account lock hona",
             "7045": "nayi service install hona"}
LOCAL_TZ = timezone(timedelta(hours=float(os.environ.get("SENTINEL_LOCAL_UTC_OFFSET", "5"))))  # "yesterday" means the reader's day (default PKT)
REFUSALS = {"action": "I am read-only: I cannot block, delete, close or change anything. An analyst can use Ack, Resolve or FP on the alert, "
                      "or the Cases panel.",
            "secret": "I do not have passwords, PINs or keys, and I would not show them."}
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
    named = None if m else _named_window(ql, now)
    if named:
        return named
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


def _named_window(ql: str, now: datetime) -> Optional[Tuple[datetime, datetime, str]]:
    """Yesterday, last night, this morning and tonight, in the reader's time zone. None when the question names none of them."""
    local = now.astimezone(LOCAL_TZ)
    day = local.replace(hour=0, minute=0, second=0, microsecond=0)
    h = timedelta(hours=1)
    if re.search(r"\b(last night|overnight|kal raat|pichli raat|raat bhar)\b", ql):
        s, e, name = day - 4 * h, day + 6 * h, "last night"
    elif re.search(r"\b(yesterday|kal)\b", ql):
        s, e, name = day - 24 * h, day, "yesterday"
    elif re.search(r"\b(this morning|aaj subah|subah se)\b", ql):
        s, e, name = day + 5 * h, day + 12 * h, "this morning"
    elif re.search(r"\b(tonight|aaj raat)\b", ql):
        s, e, name = day + 18 * h, day + 24 * h, "tonight"
    else:
        return None
    e = min(e, local)
    if s >= e:  # that part of the day has not started yet
        return None
    sign = LOCAL_TZ.utcoffset(None).total_seconds() / 3600
    return s.astimezone(timezone.utc), e.astimezone(timezone.utc), f"{name}, {s:%d %b %H:%M} to {e:%d %b %H:%M} UTC{sign:+g}"


def match_intent(q: str) -> Optional[str]:
    """The old keyword rules. Kept only as the "before" side of evaluate_ai_hard.py; questions are routed by chat_router.py."""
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
        if not w.get("total"):
            self.said = (NO_EVENTS, NO_EVENTS_UR)
            return [NO_EVENTS]
        lines = [f"Failed logons (Event 4625, Security channel): {w.get('failed_logons', 0)}.",
                 f"Accounts with failures: {_top(w.get('failed_by_user') or [])}."]
        bf = A.correlate_brute_force(self.es, self.start, self.end, w.get("failed_by_user") or [])
        bursts = [b for b in bf if b.get("burst")]
        n, who = w.get("failed_logons", 0), _top(w.get("failed_by_user") or [], 3)
        self.said = ((f"There were {n} failed logons: {who}." if n else "There were no failed logons in this period.")
                     + (f" {len(bursts)} of these accounts reached the brute-force threshold of 5 failures." if bursts else ""),
                     (f"{n} dafa login fail hua: {who}." if n else "Is waqt mein koi login fail nahi hua.")
                     + (f" In mein se {len(bursts)} account brute-force ki had (5 fail) tak pohnche." if bursts else ""))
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
        if not w.get("total"):
            self.said = (NO_EVENTS, NO_EVENTS_UR)
            return [NO_EVENTS]
        ids = w.get("security_ids") or {}
        people = self._people()
        names = people[0].split(": ", 1)[-1].rstrip(".")
        self.said = ((f"These people logged on: {names}." if names != "none" else "No person logged on in this period; the logons were by Windows itself."),
                     (f"Yeh log login hue: {names}." if names != "none" else "Is waqt mein kisi insaan ne login nahi kiya; jo logon hain woh Windows ke apne hain."))
        if "not available" in people[0]:
            self.said = ("", "")
        return [f"Successful logons (Event 4624): {ids.get('4624', 0)}.",
                f"Special-privilege logons (Event 4672): {ids.get('4672', 0)}.",
                f"Failed logons (Event 4625): {w.get('failed_logons', 0)}."] + people

    def _people(self) -> List[str]:
        """Who logged on: people only (interactive, network, unlock, remote and cached logons; no Windows service accounts)."""
        q = {"size": 0, "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": self.start.isoformat(), "lt": self.end.isoformat()}}},
            {"term": {"winlog.channel.keyword": "Security"}}, {"term": {"winlog.event_id.keyword": "4624"}},
            {"terms": {"winlog.event_data.LogonType.keyword": ["2", "3", "7", "10", "11"]}}]}},
            "aggs": {"u": {"terms": {"field": "winlog.event_data.TargetUserName.keyword", "size": 25},
                           "aggs": {"last": {"max": {"field": "@timestamp"}}}}}}
        r = self.es.search("sentinel-windows-*", q, "chat logon accounts")
        if r is None:
            return ["Accounts that logged on: not available right now."]
        rows = [b for b in (r.get("aggregations", {}).get("u", {}) or {}).get("buckets", [])
                if not re.match(r"(?i)(system|local service|network service|anonymous logon|dwm-\d+|umfd-\d+|.*\$)$", str(b["key"]))]
        return ["Accounts that logged on: " + (", ".join(
            f"{b['key']} ({b['doc_count']}, last {str((b.get('last') or {}).get('value_as_string'))[:16]} UTC)" for b in rows[:6]) or "none") + "."]

    changes: Optional[Dict[str, int]] = None

    def _key_changes(self) -> str:
        """Counts of the security-relevant changes, zero included, so "was the log cleared?" gets a direct answer."""
        q = {"size": 0, "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": self.start.isoformat(), "lt": self.end.isoformat()}}},
            {"terms": {"winlog.channel.keyword": ["Security", "System"]}},
            {"terms": {"winlog.event_id.keyword": [i for i, _ in KEY_CHANGES]}}]}},
            "aggs": {"ids": {"terms": {"field": "winlog.event_id.keyword", "size": 20}}}}
        r = self.es.search("sentinel-windows-*", q, "chat key changes")
        if r is None:
            self.changes = None
            return "Security-relevant changes: not available right now."
        n = self.changes = {str(b["key"]): int(b["doc_count"]) for b in (r.get("aggregations", {}).get("ids", {}) or {}).get("buckets", [])}
        return "Security-relevant changes: " + "; ".join(f"{name} ({i}): {n.get(i, 0)}" for i, name in KEY_CHANGES) + "."

    def network(self) -> List[str]:
        A = self._A()
        n = A.collect_network(self.es, self.start, self.end)
        if not n.get("available"):
            return self._unavailable("Network alerts")
        lv, ts = n.get("live") or {}, n.get("test") or {}
        lines = [f"Network flows scored: {n.get('total', 0)} in total.",
                 f"Live traffic: {lv.get('flows', 0)} flows, {lv.get('attack', 0)} predicted ATTACK, {lv.get('benign', 0)} BENIGN.",
                 f"Replay/test traffic (CICIDS2017 dataset, not real attacks): {ts.get('flows', 0)} flows, {ts.get('attack', 0)} ATTACK."]
        la, ta = lv.get("attack", 0), ts.get("attack", 0)
        if not lv.get("flows"):
            self.said = (f"No live network traffic was scored in this period, so live attacks cannot be ruled out. The {ta} attack detections are replayed test data, not real attacks.",
                         f"Is waqt mein live network traffic check hi nahi hua, is liye live attack ka pata nahi chal sakta. {ta} attack detections test data ki hain, asli nahi.")
        else:
            self.said = (f"The model marked {la} of {lv['flows']} live flows as attacks; each one needs an analyst's check. Another {ta} detections are replayed test data.",
                         f"Model ne {lv['flows']} live flows mein se {la} ko attack kaha; har ek ko analyst ka dekhna zaroori hai. Baqi {ta} detections test data ki hain.")
        if lv.get("types"):
            lines.append("Live attack types: " + _top(sorted(lv["types"].items(), key=lambda kv: -kv[1])) + ".")
        if n.get("top_src"):
            lines.append("Top attack source addresses, live and test together: " + _top(n["top_src"], 3) + ".")
        if ts.get("types"):
            lines.append("Test attack types: " + _top(sorted(ts["types"].items(), key=lambda kv: -kv[1]), 6) + ".")
        return lines

    def insider(self) -> List[str]:
        A = self._A()
        i = A.collect_insider(self.es, self.start, self.end)
        if not i.get("available"):
            return self._unavailable("Insider alerts")
        sev = i.get("alert_severity") or {}
        live = [t for t in i.get("top_alerts") or [] if "live" in str(t.get("dataset") or "")]
        n = i.get("alerts", 0)
        top = max(live, key=lambda t: float(t.get("risk_score") or 0)) if live else None
        self.said = ((f"There were {n} insider alerts." if n else "There were no insider alerts in this period.")
                     + (f" The highest live risk is {top['user']} with {top['risk_score']}. An alert is a suspicion, not proof." if top else ""),
                     (f"{n} insider alerts hain." if n else "Is waqt mein koi insider alert nahi.")
                     + (f" Live data mein sab se zyada risk {top['user']} ka hai: {top['risk_score']}. Alert sirf shak hai, saboot nahi." if top else ""))
        return [f"Insider (UEBA) sessions scored: {i.get('sessions', 0)}.",
                f"Insider alerts: {i.get('alerts', 0)}" + (f" (by severity: {', '.join(f'{k} {v}' for k, v in sev.items())})." if sev else ".")] + [
            f"{'LIVE Windows' if 'live' in str(t.get('dataset') or '') else 'RESEARCH dataset (synthetic employee)'}: {t['user']}, risk {t['risk_score']}, "
            f"severity {t['severity']}, {str(t['timestamp'])[:16]} UTC, because {'; '.join(map(str, t['reasons'][:2]))}."
            for t in sorted(i.get("top_alerts") or [], key=lambda t: "live" not in str(t.get("dataset") or ""))[:3]]

    def host_events(self) -> List[str]:
        A = self._A()
        w = A.collect_windows(self.es, self.start, self.end, light=True)
        if not w.get("available"):
            return self._unavailable("Host events")
        if not w.get("total"):
            self.said = (NO_EVENTS, NO_EVENTS_UR)
            return [NO_EVENTS]
        sec = sorted((w.get("security_ids") or {}).items(), key=lambda kv: -kv[1])
        sysi = sorted((w.get("system_ids") or {}).items(), key=lambda kv: -kv[1])
        names = {"4688": "process created", "4624": "logon", "4625": "failed logon", "4672": "special privileges",
                 "4720": "user created", "4732": "added to admin group", "1102": "audit log cleared", "4104": "PowerShell script block"}
        fmt = lambda xs: ", ".join(f"{k}{' ' + names[k] if k in names else ''} ({v})" for k, v in xs[:6]) or "none"
        changes = self._key_changes()
        total = w.get("total", 0)
        self.said = (f"{total} Windows events were collected.", f"{total} Windows events jama hue.")
        ql = self.question.lower()
        asked = next((i for rx, i in ASKED_CHANGE if re.search(rx, ql)), None)
        if asked and self.changes is not None:
            n = self.changes.get(asked, 0)
            name = dict(KEY_CHANGES)[asked]
            self.said = ((f"Yes: {name} (Event {asked}) was recorded {n} time{'s' if n != 1 else ''}." if n else f"No such event was recorded: {name} (Event {asked}) is 0 in this period."),
                         (f"Haan: {CHANGE_UR[asked]} (Event {asked}) {n} dafa record hua." if n else f"Nahi: {CHANGE_UR[asked]} (Event {asked}) is waqt mein 0 dafa hai."))
        elif re.search(r"powershell|process|program|script", ql):
            p, k = (w.get("security_ids") or {}).get("4688", 0), "processes were started (Event 4688, PowerShell included)"
            self.said = (f"{p} {k}.", f"{p} programs chale (Event 4688, PowerShell bhi is mein shamil).")
        return [f"Windows events collected from the monitored host: {w.get('total', 0)}.",
                changes, f"Top Security events: {fmt(sec)}.", f"Top System events: {fmt(sysi)}."]

    def compliance(self) -> List[str]:
        src = self._static() if self._static else self._A().load_static_sources()
        cs = (src or {}).get("compliance_summary") or {}
        if not cs:
            return ["Compliance summary file (Phase 5) not found."]
        o, sc = cs.get("overall") or {}, cs.get("status_counts") or {}
        rd, bad = o.get("conservative_readiness_pct"), sum(int(v) for k, v in sc.items() if k in ("Non-compliant", "Partially compliant"))
        self.said = (f"Readiness is {rd}% in the Phase 5 audit; {bad} controls are only partly met or not met. This is a prototype assessment, not a certification.",
                     f"Phase 5 audit mein readiness {rd}% hai; {bad} controls poore nahi hain. Yeh prototype assessment hai, certification nahi.")
        lines = [f"Phase 5 audit (generated {cs.get('generated_utc', '?')}): evidence coverage {o.get('evidence_coverage_pct')}%, "
                 f"conservative readiness {o.get('conservative_readiness_pct')}% over {o.get('applicable_controls')} applicable controls.",
                 "Status counts, both frameworks together: " + ", ".join(f"{k} {v}" for k, v in sc.items()) + "."]
        per: Dict[str, Dict[str, int]] = {}
        for c in (src or {}).get("compliance_controls") or []:
            d = per.setdefault(str(c.get("framework")), {})
            d[str(c.get("status"))] = d.get(str(c.get("status")), 0) + 1
        same_audit = all(sum(d.get(k, 0) for d in per.values()) == int(v) for k, v in sc.items())  # the two files must agree
        for fw, v in (cs.get("framework_scores") or {}).items():
            line = f"{fw} only: readiness {v.get('conservative_readiness_pct')}%"
            if v.get("applicable_controls") is not None:
                line += f" over {v['applicable_controls']} applicable controls"
            if same_audit and per.get(fw):
                line += " (" + ", ".join(f"{k} {per[fw].get(k, 0)}" for k in sc) + ")"
            lines.append(line + ".")
        gaps = [g for g in cs.get("prioritized_gaps") or [] if g.get("status") != "Compliant"][:3]
        if gaps:
            lines.append("Top gaps: " + "; ".join(f"{g.get('control_id')} {g.get('control')} ({g.get('status')}, {g.get('severity')})" for g in gaps) + ".")
        lines.append("This is an automated prototype assessment, not an official NIST/ISO certification.")
        return lines

    question = ""
    said: Tuple[str, str] = ("", "")  # direct answer built from the counts: (English, Roman Urdu)

    def plain(self, q: str) -> str:
        return self.said[1 if ROMAN_URDU.search(q) else 0]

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
        self.said = (f"The security posture score is {up.get('overall_score')} out of 100, grade {up.get('grade')}, and the active threat risk is {up.get('active_threat_risk_level')}.",
                     f"Security score 100 mein se {up.get('overall_score')} hai, grade {up.get('grade')}, aur is waqt ka risk {up.get('active_threat_risk_level')} hai.")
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
        facts: List[str] = []
        parts: List[Tuple[str, str]] = []
        for tool, n in ((self.failed_logons, 2), (self.network, 3), (self.insider, 3)):
            self.said = ("", "")
            facts += tool()[:n]
            parts.append(self.said)
        facts += [self._key_changes()] + self.posture()[:1]
        self.said = (" ".join(x[0] for x in parts if x[0]), " ".join(x[1] for x in parts if x[1]))
        return facts

    entities: List[Tuple[str, str]] = []

    def entity(self) -> List[str]:
        """Logons, insider risk, network detections and cases for the names found in the question."""
        from investigation_agent import Toolbox
        import claude_chat as CC
        box = Toolbox(self.es, self.start, self.end, CC.load_cases())
        box.hist_start = self.start
        out = []
        for kind, v in self.entities[:2]:
            if kind == "USER":
                out += [box.logon_history(v)["summary"], box.user_ueba_history(CC.full_user(v))["summary"]]
            elif kind == "IP":
                out.append(box.source_ip_activity(v)["summary"])
            else:
                out += [box.host_activity(v)["summary"], box.privilege_changes(v)["summary"]]
            out.append(box.case_lookup(v)["summary"])
        return out


def find_entities(q: str, users: List[str], hosts: List[str]) -> List[Tuple[str, str]]:
    """(kind, real name) for IP addresses, known accounts and known hosts written in the question. Generic words never count."""
    import claude_chat as CC
    mk = CC.Masker(users, hosts)
    mk.mask(q)
    real = {n.split("\\")[-1].lower(): n.split("\\")[-1] for n in users + hosts}
    return [(p.split("-")[0], real.get(v.lower(), v)) for p, v in mk.to_real.items() if p.split("-")[0] in ("USER", "IP", "HOST")]


def _unknown(q: str) -> List[str]:
    try:
        import claude_chat as CC
        from assessment_data import ES
        return CC.unknown_names(q, *CC.load_directory(ES()))
    except Exception:  # without the name list nothing is claimed about a name
        return []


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


def _entities(q: str) -> List[Tuple[str, str]]:
    try:
        import claude_chat as CC
        from assessment_data import ES
        return find_entities(q, *CC.load_directory(ES()))
    except Exception:  # the names are an extra; without them the question is answered by its source
        return []


def answer(question: str, snapshot: Optional[Dict[str, Any]] = None, use_ai: bool = True,
           inv: Optional[Investigator] = None, tools_factory: Optional[Callable[..., Tools]] = None,
           now: Optional[datetime] = None) -> Dict[str, Any]:
    q = " ".join(str(question or "").split())[:MAX_QUESTION]
    if len(q) < 3:
        return {"http": 400, "error": "Please type a question (at least 3 characters)."}
    start, end, label = parse_window(q, now)
    from chat_router import refusal, route
    from compliance_rag import CONTROL_RE
    inv = inv or (get_investigator() if use_ai else None)
    ai_on = bool(use_ai and inv is not None and inv.status().get("enabled") and hasattr(inv, "generate_fields"))
    refused = refusal(q)
    if CONTROL_RE.search(q.upper()) and not refused:
        intent, routed_by = "compliance_knowledge", "control ID in the question"
    else:
        intent, score = route(q)
        routed_by = f"closest example questions (similarity {score})"
    absent: List[str] = []
    if not refused and tools_factory is None and intent not in ("compliance", "compliance_knowledge", "posture"):
        entities, absent = _entities(q), _unknown(q)
        if entities:
            intent, routed_by = "entity", "name in the question"
    res: Dict[str, Any] = {"http": 200, "question": q, "window": {"label": label, "start": start.isoformat(), "end": end.isoformat()}}
    if refused:
        res.update(intent=None, facts=[REFUSALS[refused]], ai={"status": "skipped", "message": "No data source was used."})
        return res
    if absent and not entities:  # never answer about somebody else instead
        from claude_chat import no_such_name
        names = ", ".join(f"'{n}'" for n in absent)
        text = (f"{names} naam ka koi account ya host pichle 90 din ke logs mein nahi mila, is liye iska koi data nahi hai." if ROMAN_URDU.search(q)
                else f"No account or host named {names} was found in the logs of the last 90 days, so there is no data about it.")
        res.update(intent="entity", source=INTENTS["entity"][0], routed_by="name in the question", facts=[no_such_name(n) for n in absent],
                   ai={"status": "plain", "answer": text, "message": "answer written by code from the data, no AI"})
        return res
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
    if intent == "entity":
        tools.entities = entities
    facts = getattr(tools, intent)()
    if absent:
        from claude_chat import no_such_name
        facts += [no_such_name(n) for n in absent]
    if intent == "compliance_knowledge" and not CONTROL_RE.search(q.upper()) and facts and facts[0].startswith("No matching passage"):
        res.update(intent=None, facts=["I can answer questions about: " + TOOLS_HELP + "."],
                   ai={"status": "skipped", "message": "Question did not match a read-only data source."})
        return res
    res.update(intent=intent, source=INTENTS[intent][0], routed_by=routed_by, facts=facts,
               ai={"status": "disabled", "message": "AI wording off" if not use_ai else (inv.status().get("message") if inv else "")})
    if intent != "compliance_knowledge":
        # In live checks the 1.5B model wrote "20 failed logons" (20 was the flow count) and "the audit log was cleared" (count 0).
        # So counts are worded by code, and the local model is used only for passages of text that it can cite.
        text = tools.plain(q)
        res["ai"] = {"status": "plain", "answer": text, "message": "answer written by code from the data, no AI"} if text else {
            "status": "skipped", "message": "the facts are shown as they are"}
    elif ai_on:
        try:
            res["ai"] = {**_ai_answer(inv, q, "\n".join(facts), intent), "model": inv.model}
        except Exception as exc:
            res["ai"] = {"status": "error", "message": f"LLM call failed ({type(exc).__name__}); facts shown only."}
    return res


def chat(question: str, snapshot: Optional[Dict[str, Any]], use_ai: bool = True,
         history: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    """Gemini or Claude with tool use when an API key is set; otherwise, or on any API failure, the local path above."""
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
                    note = f"{CC.label()} was not available ({CC.describe_error(exc)}); the local assistant answered."
        res = answer(question, snapshot, use_ai)
        if note:
            res["note"] = note
        return res
    finally:
        _BUSY.release()
