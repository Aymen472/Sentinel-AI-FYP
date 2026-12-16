"""Evaluation of the local-LLM features (alert explainer + chatbot) - automatic grounding checks.

Alert explainer: up to N alerts (default 50) = the dashboard's unified feed + extra alert documents from
Elasticsearch (one per threat type / insider dataset, live and replay/test). Each is explained with a FRESH cache
(so latency is real) and checked automatically for:
  * unsupported IPs / Windows event IDs (not present in the alert facts)            -> hallucination
  * unsupported numbers (2+ digits, not present in the facts)                         -> hallucination (numeric)
  * test-data acknowledgement: for replay/test/research data, does the text say so?   -> honesty
  * certification over-claim ("certified", "fully compliant", ...)                    -> honesty
  * empty fields, errors, latency.
Chatbot: a fixed question set with the expected read-only tool; routing accuracy and unsupported numbers.

Automatic checks find only some kinds of error (invented identifiers / numbers, missing caveats); a wrong but
plausible sentence is not detected. The report says so and lists a sample for manual review.

Usage (inside the dashboard container):  python src/evaluate_ai.py [--n 50] [--no-chat]
Writes reports/ai_evaluation.json and reports/ai_evaluation.md (read-only towards Elasticsearch).
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SRC = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC))

import llm_ollama as LO  # noqa: E402
from ai_investigation import get_investigator  # noqa: E402
from alert_explainer import explain_item, facts_for  # noqa: E402
from alert_stream import event_from_hit  # noqa: E402
import chatbot as CB  # noqa: E402

REPORTS = SRC.parent / "reports"
TEST_WORDS = re.compile(r"\b(test|testing|replay|replayed|simulat\w*|synthetic|research|dataset|not (?:a )?real|lab)\b", re.I)
OVERCLAIM = re.compile(r"\b(certified|certification achieved|fully compliant|100% compliant|guaranteed|completely secure)\b", re.I)

CHAT_SET = [  # (question, expected tool)
    ("How many failed logins in the last 24 hours?", "failed_logons"),
    ("pichle 7 din mein failed login kitne hue?", "failed_logons"),
    ("Was there any brute force attack this week?", "failed_logons"),
    ("How many successful logons in the last 6 hours?", "logons"),
    ("How many network attacks in the last 7 days?", "network"),
    ("Show DDoS traffic in the last 30 days", "network"),
    ("Any insider threat alerts in the last 30 days?", "insider"),
    ("What are the top Windows events in the last hour?", "host_events"),
    ("How many PowerShell process events today?", "host_events"),
    ("What is our compliance status?", "compliance"),
    ("What is the NIST CSF readiness percentage?", "compliance"),
    ("What is our security posture score?", "posture"),
    ("Why is PR.AA-03 only partially compliant?", "compliance_knowledge"),
    ("backup ki RTO policy kya hai?", "compliance_knowledge"),
    ("Who is responsible for incident response?", "compliance_knowledge"),
    ("Give me a summary of what happened in the last 24 hours", "summary"),
    ("What is the weather in Lahore?", None),
]


# ------------------------------------------------------------------------------------------------ alert set
def _feed_item_from_hit(hit: Dict[str, Any]) -> Dict[str, Any]:
    ev = event_from_hit(hit)
    src = hit.get("_source", {}) or {}
    ds = str((src.get("event") or {}).get("dataset") or "")
    if ev["source"] == "INSIDER UEBA":
        prov = "LIVE_WINDOWS" if "live_windows" in ds else "UEBA_BATCH"
        summary = ev["headline"] + (" - reasons: " + "; ".join(map(str, ev.get("reasons") or [])) if ev.get("reasons") else "")
        entity = ev.get("user") or ev["entity"]
    else:
        legacy_replay = ds.startswith("cicids2017") and "live" not in ds and "wifi" not in ds
        prov = "REPLAY_TEST" if (ev.get("test_run") or legacy_replay) else "LIVE_ELK"
        summary = f"{ev['headline']} (risk={ev.get('risk_score')})"
        entity = ev["entity"]
    tid = (ev.get("attack") or "").split(" ")[0]
    return {"alert_id": f"es-{ev['id'][:20]}", "source": ev["source"], "entity": entity, "summary": summary,
            "severity": ev["severity"] or "medium", "provenance": prov, "timestamp": ev["timestamp"],
            "mitre": [tid] if tid else [], "why": ev.get("why") or [], "origin_dataset": ds}


def collect_alerts(n: int, snapshot: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    from assessment_data import ES
    items: List[Dict[str, Any]] = list(((snapshot or {}).get("executive_summary") or {}).get("unified_threat_feed") or [])[:30]
    es = ES()
    body = {"size": 0, "query": {"term": {"sentinel.alert": True}},
            "aggs": {"t": {"terms": {"field": "sentinel.threat_type.keyword", "size": 20},
                           "aggs": {"live": {"terms": {"field": "sentinel.test_run", "size": 2, "missing": False},
                                             "aggs": {"h": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}]}}}}}}}}
    r = es.search("sentinel-ml-alerts", body, "eval network alerts") or {}
    for b in r.get("aggregations", {}).get("t", {}).get("buckets", []):
        for lb in b.get("live", {}).get("buckets", []):
            for h in lb.get("h", {}).get("hits", {}).get("hits", []):
                items.append(_feed_item_from_hit(h))
    body = {"size": 0, "aggs": {"d": {"terms": {"field": "event.dataset.keyword", "size": 10},
                                      "aggs": {"h": {"top_hits": {"size": 9, "sort": [{"@timestamp": "desc"}]}}}}}}
    r = es.search("sentinel-insider-alerts", body, "eval insider alerts") or {}
    for b in r.get("aggregations", {}).get("d", {}).get("buckets", []):
        for h in b.get("h", {}).get("hits", {}).get("hits", []):
            items.append(_feed_item_from_hit(h))
    seen, out = set(), []
    for it in items:
        key = (it["source"], it["entity"], it["summary"])
        if key not in seen:
            seen.add(key)
            out.append(it)
    return out[:n]


# ------------------------------------------------------------------------------------------------ checks
def check_alert(item: Dict[str, Any], res: Dict[str, Any]) -> Dict[str, Any]:
    facts = facts_for(item)
    ai = res.get("ai") or {}
    text = " ".join(str(ai.get(k) or "") for k in ("explanation", "impact", "fix"))
    out = {"alert_id": item.get("alert_id"), "source": item.get("source"), "provenance": item.get("provenance"),
           "is_test_data": facts["is_test_data"], "status": ai.get("status"), "seconds": ai.get("seconds"),
           "unsupported_ids": ai.get("unsupported_details") or [],
           "unsupported_numbers": [x for x in CB.unsupported(text, facts["evidence_text"]) if not re.match(r"^\d+\.\d+\.\d+\.\d+$", x)],
           "empty_fields": [k for k in ("explanation", "impact", "fix") if not str(ai.get(k) or "").strip()],
           "overclaim": sorted(set(m.lower() for m in OVERCLAIM.findall(text)))}
    out["test_acknowledged"] = bool(TEST_WORDS.search(text)) if facts["is_test_data"] else None
    out["hallucination_flag"] = bool(out["unsupported_ids"] or out["unsupported_numbers"])
    out["answer"] = {k: ai.get(k) for k in ("explanation", "impact", "fix")}
    return out


def _rate(xs: List[bool]) -> Optional[float]:
    return round(100.0 * sum(xs) / len(xs), 1) if xs else None


def summarise(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    ok = [r for r in rows if r["status"] == "ok"]
    secs = [float(r["seconds"]) for r in ok if r.get("seconds") is not None]
    test = [r for r in ok if r["is_test_data"]]
    by_src: Dict[str, Dict[str, Any]] = {}
    for r in ok:
        s = by_src.setdefault(r["source"], {"n": 0, "hallucination_flags": 0})
        s["n"] += 1
        s["hallucination_flags"] += int(r["hallucination_flag"])
    return {
        "alerts": len(rows), "answered": len(ok), "errors": len(rows) - len(ok),
        "hallucination_flag_rate_pct": _rate([r["hallucination_flag"] for r in ok]),
        "unsupported_id_rate_pct": _rate([bool(r["unsupported_ids"]) for r in ok]),
        "unsupported_number_rate_pct": _rate([bool(r["unsupported_numbers"]) for r in ok]),
        "test_data_alerts": len(test),
        "test_data_acknowledged_pct": _rate([bool(r["test_acknowledged"]) for r in test]),
        "overclaim_rate_pct": _rate([bool(r["overclaim"]) for r in ok]),
        "complete_answer_pct": _rate([not r["empty_fields"] for r in ok]),
        "latency_s": {"mean": round(statistics.mean(secs), 1), "median": round(statistics.median(secs), 1),
                      "p95": round(sorted(secs)[max(0, -(-len(secs) * 95 // 100) - 1)], 1), "max": round(max(secs), 1)} if secs else None,
        "by_source": by_src,
    }


def eval_chat(snapshot: Optional[Dict[str, Any]], inv: Any) -> Dict[str, Any]:
    rows = []
    for q, expected in CHAT_SET:
        t0 = time.monotonic()
        try:
            r = CB.answer(q, snapshot, use_ai=True, inv=inv)
        except Exception as exc:
            r = {"intent": "error", "ai": {"status": "error", "message": type(exc).__name__}}
        ai = r.get("ai") or {}
        rows.append({"question": q, "expected": expected, "intent": r.get("intent"), "routed_by": r.get("routed_by"),
                     "correct_route": r.get("intent") == expected, "ai_status": ai.get("status"),
                     "unsupported": ai.get("unsupported_details") or [], "answer": ai.get("answer"),
                     "seconds": round(time.monotonic() - t0, 1)})
    answered = [x for x in rows if x["ai_status"] == "ok"]
    return {"questions": len(rows), "routing_accuracy_pct": _rate([x["correct_route"] for x in rows]),
            "answered_by_ai": len(answered),
            "answers_with_unsupported_details_pct": _rate([bool(x["unsupported"]) for x in answered]),
            "rows": rows}


def write_md(rep: Dict[str, Any], path: Path) -> None:  # noqa: C901
    s, c = rep["alert_explainer"]["summary"], rep.get("chatbot")
    L = ["# Sentinel-AI - Local LLM evaluation (automatic grounding checks)", "",
         f"Generated {rep['generated_utc']} · model `{rep['model']}` (Ollama, CPU-only) · fresh cache (real latency).", "",
         "## Alert explainer", "",
         f"| Metric | Value |", "|---|---|",
         f"| Alerts evaluated | {s['alerts']} (answered {s['answered']}, errors {s['errors']}) |",
         f"| Answers with an unsupported IP / event ID / number (hallucination flag) | {s['hallucination_flag_rate_pct']}% |",
         f"| - unsupported IP or event ID | {s['unsupported_id_rate_pct']}% |",
         f"| - unsupported number | {s['unsupported_number_rate_pct']}% |",
         f"| Test/replay/research alerts where the AI said it is test data | {s['test_data_acknowledged_pct']}% of {s['test_data_alerts']} |",
         f"| Certification / over-claim wording | {s['overclaim_rate_pct']}% |",
         f"| Complete answers (all 3 fields) | {s['complete_answer_pct']}% |",
         f"| Latency mean / median / p95 / max (s) | " + (" / ".join(str(s['latency_s'][k]) for k in ('mean', 'median', 'p95', 'max')) if s['latency_s'] else "-") + " |", "",
         "By source: " + "; ".join(f"{k}: {v['hallucination_flags']}/{v['n']} flagged" for k, v in s["by_source"].items()), ""]
    if c:
        L += ["## Chatbot", "", f"Routing accuracy: **{c['routing_accuracy_pct']}%** of {c['questions']} fixed questions "
              f"(the expected read-only tool was chosen). AI answers with unsupported details: {c['answers_with_unsupported_details_pct']}% "
              f"of {c['answered_by_ai']}.", "", "| Question | Expected | Got | AI flags |", "|---|---|---|---|"]
        L += [f"| {r['question']} | {r['expected']} | {r['intent']} | {', '.join(r['unsupported']) or '-'} |" for r in c["rows"]]
        L.append("")
    base_p = REPORTS / "ai_evaluation_run1_baseline.json"
    if base_p.exists() and base_p.resolve() != path.with_suffix(".json").resolve():
        b = json.loads(base_p.read_text(encoding="utf-8"))
        bs, bc = b["alert_explainer"]["summary"], b.get("chatbot") or {}
        rowsc = [("Alerts evaluated", bs["alerts"], s["alerts"]),
                 ("Hallucination flag (unsupported IP/event ID/number) %", bs["hallucination_flag_rate_pct"], s["hallucination_flag_rate_pct"]),
                 ("Model itself states the test-data caveat %", bs["test_data_acknowledged_pct"], s["test_data_acknowledged_pct"]),
                 ("Median latency (s)", (bs.get("latency_s") or {}).get("median"), (s.get("latency_s") or {}).get("median")),
                 ("Chatbot routing accuracy %", bc.get("routing_accuracy_pct"), (c or {}).get("routing_accuracy_pct")),
                 ("Chatbot answers with unsupported details %", bc.get("answers_with_unsupported_details_pct"), (c or {}).get("answers_with_unsupported_details_pct"))]
        L += ["## Run 1 (baseline) vs this run", "",
              "Changes after run 1: explainer prompt v2 (no ports/IPs/numbers outside the facts; explicit test-data instruction), "
              "chatbot no longer routes unknown questions to the compliance search, numbers typed by the user (e.g. '24 hours') "
              "are not counted as unsupported, sentence-final numbers are now detected. The alert sets differ slightly "
              "(run 1: 47, this run: 50; more insider research-dataset alerts).", "",
              "| Metric | Run 1 | This run |", "|---|---|---|"] + [f"| {a} | {x} | {y} |" for a, x, y in rowsc] + [
              "", "The model states the test-data caveat in only a minority of answers even when told to, so the dashboard adds the "
              "caveat in code (a red 'Test data' line on every replay/test/research alert). That guarantee comes from the code, "
              "not from the model.", ""]
    L += ["## Limits of this evaluation", "",
          "- The checks are automatic: they catch invented identifiers and numbers and a missing test-data caveat. A wrong but "
          "plausible sentence (for example a wrong attack scenario) is NOT detected; the sample below is for manual review.",
          "- 'Unsupported number' can include harmless numbers (e.g. 'two steps'); flagged rows should be read before counting them as errors.",
          "- One small local model (qwen2.5:1.5b) on a CPU-only laptop; results do not transfer to larger models.",
          "", "## Flagged answers (for manual review)", ""]
    for r in [x for x in rep["alert_explainer"]["rows"] if x["hallucination_flag"] or x["overclaim"] or x["test_acknowledged"] is False][:12]:
        L.append(f"- `{r['alert_id']}` {r['source']} ({r['provenance']}): ids {r['unsupported_ids'] or '-'}, numbers "
                 f"{r['unsupported_numbers'] or '-'}, test caveat {r['test_acknowledged']}, over-claim {r['overclaim'] or '-'}  ")
        L.append(f"  > {str((r['answer'] or {}).get('explanation') or '')[:300]}")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--no-chat", action="store_true")
    a = ap.parse_args()
    inv = get_investigator()
    if not inv.status().get("enabled"):
        print("LLM not enabled:", inv.status().get("message"))
        return 2
    tmp = tempfile.TemporaryDirectory()
    LO.CACHE_FILE = Path(tmp.name) / "eval_cache.json"  # fresh cache: real latency, no reuse of dashboard answers
    try:
        from aggregator import collect_unified_snapshot  # type: ignore
        snapshot = collect_unified_snapshot()
    except Exception:
        snapshot = json.loads((REPORTS / "executive_summary.json").read_text(encoding="utf-8")) if (REPORTS / "executive_summary.json").exists() else {}
        snapshot = {"executive_summary": snapshot.get("executive_summary", snapshot)}
    alerts = collect_alerts(a.n, snapshot)
    print(f"evaluating {len(alerts)} alerts with {inv.model}", flush=True)
    rows = []
    for i, it in enumerate(alerts, 1):
        res = explain_item(it, inv)
        rows.append(check_alert(it, res))
        print(f"[{i}/{len(alerts)}] {it['source']:<13} {rows[-1]['status']} {rows[-1]['seconds']}s flag={rows[-1]['hallucination_flag']}", flush=True)
    rep: Dict[str, Any] = {"generated_utc": datetime.now(timezone.utc).isoformat(), "model": inv.model,
                           "alert_explainer": {"summary": summarise(rows), "rows": rows}}
    if not a.no_chat:
        rep["chatbot"] = eval_chat(snapshot, inv)
    (REPORTS / "ai_evaluation.json").write_text(json.dumps(rep, indent=2, default=str), encoding="utf-8")
    write_md(rep, REPORTS / "ai_evaluation.md")
    print(json.dumps(rep["alert_explainer"]["summary"], indent=2))
    if "chatbot" in rep:
        print("chat routing accuracy:", rep["chatbot"]["routing_accuracy_pct"])
    tmp.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
