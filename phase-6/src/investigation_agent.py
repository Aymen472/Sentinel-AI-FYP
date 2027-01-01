"""Read-only investigation agent for the assessment report (Section 5) and, later, the SOC chatbot.

The agent investigates one incident by calling a small set of whitelisted, READ-ONLY tools over the
Sentinel-AI Elasticsearch indices and the SOAR-lite case store:

  logon_history(user)        Windows logons/failures/privileged logons for an account
  source_ip_activity(ip)     network ML detections and Windows logons involving an IP address
  host_activity(host)        event volume, channels and notable events on a host
  privilege_changes(host)    privileged logons and account/group/audit-policy changes on a host
  user_ueba_history(user)    insider-UEBA sessions, alerts and reasons for a user
  case_lookup(entity)        SOAR-lite cases that mention the entity

Safety rules (enforced in code, not left to the model):
  * read-only: only _search on fixed index patterns through the read-only dashboard account (TLS verified);
  * an argument must be an entity that already appears in the incident's evidence, so neither a
    prompt-injected string nor the LLM can make the agent query arbitrary users, hosts or IPs;
  * at most MAX_STEPS tool calls per incident, small result sizes, fixed time window;
  * no tool can write, delete, block, isolate or notify. Containment stays a dry-run analyst decision.

Planning: by default a fixed per-incident-type plan (rule-based planner). When the local LLM is
enabled it may choose which tools to call (planner = "llm"); invalid choices are dropped and the
rule-based plan is used instead. Every step and its result is recorded for the report.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from assessment_data import ES, EVENT_WATCHLIST, _range_q, iso, replay_filter

MAX_STEPS = int(os.environ.get("SENTINEL_AGENT_MAX_STEPS", "4"))
HISTORY_LOOKBACK = timedelta(hours=int(os.environ.get("SENTINEL_AGENT_LOOKBACK_HOURS", "24")))
NOTABLE_IDS = {w["id"]: w for w in EVENT_WATCHLIST if w["notable"]}
CHANGE_IDS = ["4672", "4719", "4720", "4722", "4724", "4725", "4726", "4728", "4732", "4740"]


def _short_user(u: str) -> str:
    """'DESKTOP-839O98J\\IT STOCK' -> 'IT STOCK' (Windows TargetUserName form)."""
    return str(u).split("\\")[-1].strip()


def _ids(resp: Optional[Dict[str, Any]], agg: str) -> Dict[str, int]:
    return {str(b.get("key")): int(b.get("doc_count", 0)) for b in ((resp or {}).get("aggregations", {}).get(agg, {}) or {}).get("buckets", [])}


class Toolbox:
    """The agent's read-only tools. Each returns {"summary": str, "data": dict}."""

    def __init__(self, es: ES, start: datetime, end: datetime, cases: List[Dict[str, Any]]) -> None:
        self.es, self.start, self.end, self.cases = es, start, end, cases
        self.hist_start = start - HISTORY_LOOKBACK

    # ---------------------------------------------------------------- tools
    def logon_history(self, user: str) -> Dict[str, Any]:
        u = _short_user(user)
        q = {"size": 0, "query": {"bool": {"filter": [
            _range_q(self.hist_start, self.end), {"term": {"winlog.channel.keyword": "Security"}},
            {"terms": {"winlog.event_id.keyword": ["4624", "4625", "4648", "4672"]}}],
            # A 4624/4625 belongs to the target account; the subject is only the session that asked for the logon.
            "should": [{"term": {"winlog.event_data.TargetUserName.keyword": u}},
                       {"bool": {"filter": [{"term": {"winlog.event_data.SubjectUserName.keyword": u}},
                                            {"terms": {"winlog.event_id.keyword": ["4648", "4672"]}}]}}], "minimum_should_match": 1}},
            "aggs": {"ids": {"terms": {"field": "winlog.event_id.keyword", "size": 6},
                             "aggs": {"first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}}}},
                     "ips": {"terms": {"field": "winlog.event_data.IpAddress.keyword", "size": 5}},
                     "types": {"terms": {"field": "winlog.event_data.LogonType.keyword", "size": 6}}}}
        r = self.es.search("sentinel-windows-*", q, f"agent logon_history {u}")
        if r is None:
            return {"summary": "query failed", "data": {}}
        ids = _ids(r, "ids")
        last = {str(b["key"]): b.get("last", {}).get("value_as_string") for b in r["aggregations"]["ids"]["buckets"]}
        ips = _ids(r, "ips")
        s = (f"Account '{u}' from {iso(self.hist_start)[:16]} to {iso(self.end)[:16]}: {ids.get('4624', 0)} successful logons, "
             f"{ids.get('4625', 0)} failed logons, {ids.get('4648', 0)} explicit-credential logons, {ids.get('4672', 0)} privileged logons. "
             f"Logon source addresses: {', '.join(f'{k} ({v})' for k, v in ips.items()) or 'none recorded'}.")
        if ids.get("4625") and ids.get("4624") and last.get("4624") and last.get("4625") and last["4624"] > last["4625"]:
            s += f" The last successful logon ({last['4624']}) came after the last failure ({last['4625']})."
        return {"summary": s, "data": {"event_counts": ids, "ips": ips, "logon_types": _ids(r, "types"), "last": last}}

    def source_ip_activity(self, ip: str) -> Dict[str, Any]:
        q = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [_range_q(self.hist_start, self.end)],
             "should": [{"term": {"sentinel.source_ip.keyword": ip}}, {"term": {"sentinel.destination_ip.keyword": ip}}],
             "minimum_should_match": 1}},
             "aggs": {"pred": {"terms": {"field": "sentinel.prediction.keyword", "size": 4}},
                      "types": {"terms": {"field": "sentinel.threat_type.keyword", "size": 6}},
                      "test": {"filter": replay_filter()},
                      "as_src": {"filter": {"term": {"sentinel.source_ip.keyword": ip}}}}}
        r = self.es.search("sentinel-ml-alerts", q, f"agent ip {ip}")
        w = self.es.search("sentinel-windows-*", {"size": 0, "query": {"bool": {"filter": [
            _range_q(self.hist_start, self.end), {"term": {"winlog.event_data.IpAddress.keyword": ip}}]}},
            "aggs": {"ids": {"terms": {"field": "winlog.event_id.keyword", "size": 6}}}}, f"agent ip-logons {ip}")
        if r is None and w is None:
            return {"summary": "query failed", "data": {}}
        tot = int(((r or {}).get("hits", {}).get("total", {}) or {}).get("value", 0))
        aggs = (r or {}).get("aggregations", {})
        pred, types = _ids(r, "pred"), _ids(r, "types")
        test = int(aggs.get("test", {}).get("doc_count", 0))
        as_src = int(aggs.get("as_src", {}).get("doc_count", 0))
        wid = _ids(w, "ids")
        s = (f"IP {ip}: {tot} scored network flows ({as_src} as source), predictions {pred or 'none'}; "
             f"{test} of them replay/test data; attack families {types or 'none'}. "
             f"Windows events with this IP as logon source: {wid or 'none'}.")
        return {"summary": s, "data": {"flows": tot, "as_source": as_src, "predictions": pred, "types": types,
                                       "test_tagged": test, "windows_logons": wid}}

    def host_activity(self, host: str) -> Dict[str, Any]:
        q = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
            _range_q(self.start, self.end), {"term": {"host.name.keyword": host}}]}},
             "aggs": {"ch": {"terms": {"field": "winlog.channel.keyword", "size": 8}},
                      "notable": {"filter": {"terms": {"winlog.event_id.keyword": list(NOTABLE_IDS)}},
                                  "aggs": {"ids": {"terms": {"field": "winlog.event_id.keyword", "size": 12}}}},
                      "last": {"max": {"field": "@timestamp"}}}}
        r = self.es.search("sentinel-windows-*", q, f"agent host {host}")
        if r is None:
            return {"summary": "query failed", "data": {}}
        tot = int(r["hits"]["total"]["value"])
        ch = _ids(r, "ch")
        nb = {k: v for k, v in ({str(b["key"]): int(b["doc_count"]) for b in r["aggregations"]["notable"]["ids"]["buckets"]}).items()}
        last = r["aggregations"]["last"].get("value_as_string")
        nb_txt = ", ".join(f"{k} {NOTABLE_IDS[k]['name']} ({v})" for k, v in nb.items()) or "none"
        s = (f"Host {host} in the report period: {tot:,} events (channels {ch or 'none'}), last event {last or '-'}. "
             f"Notable events: {nb_txt}.")
        return {"summary": s, "data": {"events": tot, "channels": ch, "notable": nb, "last": last}}

    def privilege_changes(self, host: str) -> Dict[str, Any]:
        q = {"size": 0, "query": {"bool": {"filter": [
            _range_q(self.hist_start, self.end), {"term": {"host.name.keyword": host}},
            {"term": {"winlog.channel.keyword": "Security"}}, {"terms": {"winlog.event_id.keyword": CHANGE_IDS}}]}},
             "aggs": {"ids": {"terms": {"field": "winlog.event_id.keyword", "size": 12}},
                      "who": {"filter": {"term": {"winlog.event_id.keyword": "4672"}},
                              "aggs": {"u": {"terms": {"field": "winlog.event_data.SubjectUserName.keyword", "size": 5}}}}}}
        r = self.es.search("sentinel-windows-*", q, f"agent privilege {host}")
        if r is None:
            return {"summary": "query failed", "data": {}}
        ids = _ids(r, "ids")
        who = {str(b["key"]): int(b["doc_count"]) for b in r["aggregations"]["who"]["u"]["buckets"]}
        changes = {k: v for k, v in ids.items() if k != "4672"}
        s = (f"Host {host}: {ids.get('4672', 0)} privileged logons (top accounts {who or 'none'}); "
             f"account/group/policy changes: {changes or 'none'}.")
        return {"summary": s, "data": {"event_counts": ids, "privileged_accounts": who}}

    def user_ueba_history(self, user: str) -> Dict[str, Any]:
        q = {"size": 5, "sort": [{"sentinel.risk_score": {"order": "desc", "unmapped_type": "float"}}],
             "_source": ["@timestamp", "sentinel.risk_score", "sentinel.severity", "sentinel.reasons"],
             "query": {"bool": {"filter": [_range_q(self.start - timedelta(days=30), self.end), {"term": {"user.name.keyword": user}}]}},
             "aggs": {"alerts": {"filter": {"term": {"sentinel.alert": True}}}, "avg": {"avg": {"field": "sentinel.risk_score"}}}}
        r = self.es.search("sentinel-insider-alerts", q, f"agent ueba {user}")
        if r is None:
            return {"summary": "query failed", "data": {}}
        tot = int(r["hits"]["total"]["value"])
        al = int(r["aggregations"]["alerts"]["doc_count"])
        avg = r["aggregations"]["avg"].get("value")
        reasons: Dict[str, int] = {}
        for h in r["hits"]["hits"]:
            for rs in (h["_source"].get("sentinel", {}) or {}).get("reasons") or []:
                key = str(rs).split(" (")[0]
                reasons[key] = reasons.get(key, 0) + 1
        s = (f"User {user}, last 30 days up to the period end: {tot} UEBA sessions, {al} alerts, average risk "
             f"{avg:.1f}." if avg is not None else f"User {user}: no UEBA sessions in the last 30 days.")
        if reasons:
            s += f" Recurring reasons in the highest-risk sessions: {', '.join(f'{k} (x{v})' for k, v in reasons.items())}."
        return {"summary": s, "data": {"sessions": tot, "alerts": al, "avg_risk": avg, "reasons": reasons}}

    def case_lookup(self, entity: str) -> Dict[str, Any]:
        hits = []
        for c in self.cases:
            blob = json.dumps({k: c.get(k) for k in ("entity", "title", "key")}) + " ".join(
                f"{a.get('src_ip')} {a.get('dst_ip')} {a.get('user')}" for a in c.get("alerts") or [])
            if entity and entity in blob:
                hits.append(c)
        s = (f"{len(hits)} SOAR-lite case(s) mention {entity}: " + ", ".join(f"{c.get('id')} ({c.get('status')})" for c in hits[:5])
             if hits else f"No SOAR-lite case mentions {entity}.")
        return {"summary": s, "data": {"cases": [{"id": c.get("id"), "status": c.get("status"), "test_run": c.get("test_run")} for c in hits[:10]]}}


TOOL_SPECS: Dict[str, Tuple[str, str]] = {  # name -> (entity kind, description for the LLM)
    "logon_history": ("users", "Windows successful/failed/privileged logons for an account"),
    "source_ip_activity": ("ips", "network ML detections and Windows logons involving an IP address"),
    "host_activity": ("hosts", "event volume, channels and notable events on a host"),
    "privilege_changes": ("hosts", "privileged logons and account/group/audit-policy changes on a host"),
    "user_ueba_history": ("ueba_users", "insider-UEBA sessions, alerts and reasons for a user"),
    "case_lookup": ("any", "SOAR-lite cases that mention the entity"),
}


def rule_plan(inc: Dict[str, Any]) -> List[Tuple[str, str]]:
    ent = inc.get("entities") or {}
    kind = inc.get("kind")
    plan: List[Tuple[str, str]] = []
    if kind == "bruteforce":
        plan += [("logon_history", u) for u in ent.get("users", [])[:1]]
        plan += [("source_ip_activity", ip) for ip in ent.get("ips", [])[:1]]
        plan += [("privilege_changes", h) for h in ent.get("hosts", [])[:1]]
    elif kind == "network":
        plan += [("source_ip_activity", ip) for ip in ent.get("ips", [])[:2]]
        plan += [("case_lookup", ip) for ip in ent.get("ips", [])[:1]]
    elif kind == "ueba":
        plan += [("user_ueba_history", u) for u in ent.get("ueba_users", [])[:1]]
        plan += [("logon_history", u) for u in ent.get("users", [])[:1]]
        plan += [("privilege_changes", h) for h in ent.get("hosts", [])[:1]]
        plan += [("host_activity", h) for h in ent.get("hosts", [])[:1]]
    return plan[:MAX_STEPS]


def validate_call(inc: Dict[str, Any], tool: str, arg: str) -> bool:
    """A call is allowed only for a known tool and an entity already present in this incident."""
    if tool not in TOOL_SPECS or not isinstance(arg, str) or not arg or len(arg) > 128:
        return False
    ent = inc.get("entities") or {}
    kind = TOOL_SPECS[tool][0]
    allowed = {x for v in ent.values() for x in v} if kind == "any" else set(ent.get(kind, []))
    return arg in allowed


def llm_plan(inc: Dict[str, Any], ask: Callable[[str], str]) -> List[Tuple[str, str]]:
    ent = inc.get("entities") or {}
    tools = "\n".join(f"- {n}(<one of {k}>): {d}" for n, (k, d) in TOOL_SPECS.items())
    prompt = (f"Incident: {inc.get('type')} - {inc.get('summary')}\nEntities: {json.dumps(ent)}\nRead-only tools:\n{tools}\n"
              f"Choose up to {MAX_STEPS} tool calls that best confirm or rule out this incident. Use only the entities listed. "
              'Return JSON: {"calls": [{"tool": "<name>", "arg": "<entity>"}]}')
    try:
        calls = json.loads(ask(prompt) or "{}").get("calls") or []
    except Exception:
        return []
    out = []
    for c in calls:
        if isinstance(c, dict) and validate_call(inc, str(c.get("tool")), str(c.get("arg"))):
            out.append((str(c["tool"]), str(c["arg"])))
    return list(dict.fromkeys(out))[:MAX_STEPS]


def run_agent(inc: Dict[str, Any], toolbox: Toolbox, ask: Optional[Callable[[str], str]] = None) -> Dict[str, Any]:
    planner = "rule-based"
    plan: List[Tuple[str, str]] = []
    if ask is not None:
        plan = llm_plan(inc, ask)
        planner = "llm" if plan else "rule-based (LLM plan invalid or empty)"
    if not plan:
        plan = rule_plan(inc)
    steps = []
    for tool, arg in plan:
        if not validate_call(inc, tool, arg):
            steps.append({"tool": tool, "arg": arg, "summary": "refused: argument not an entity of this incident"})
            continue
        try:
            res = getattr(toolbox, tool)(arg)
        except Exception as exc:
            res = {"summary": f"tool error ({type(exc).__name__})", "data": {}}
        steps.append({"tool": tool, "arg": arg, **res})
    return {"planner": planner, "steps": steps, "window": {"start": iso(toolbox.hist_start), "end": iso(toolbox.end)}}
