"""Unit tests for the time-range assessment report: range handling, risk methodology, threat level,
comparison, ML-metric extraction, the read-only investigation agent's guard rails and the LLM output check.
No Elasticsearch, no PDF library and no LLM are needed: every test uses synthetic input."""
from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone

from _paths import ROOT, aggregator

aggregator()  # puts phase-6/src on sys.path (assessment_data imports aggregator)
SRC = str(ROOT / "phase-6" / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import assessment_data as A  # noqa: E402
import ai_investigation as AI  # noqa: E402
import investigation_agent as AG  # noqa: E402
import llm_ollama as LO  # noqa: E402

NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)


def synthetic(**over):
    d = {
        "range": A.resolve_range("24h", now=NOW),
        "windows": {"available": True, "total": 100, "failed_logons": 0, "failed_by_user": [], "gaps": []},
        "notables": [], "brute_force": [],
        "network": {"available": True, "total": 10, "live": {"flows": 0, "attack": 0, "benign": 0, "severity": {}, "types": {}},
                    "test": {"flows": 10, "attack": 5, "benign": 5, "severity": {"high": 5}, "types": {"PortScan": 5}}},
        "insider": {"available": True, "sessions": 0, "alerts": 0, "alert_severity": {}, "users": []},
        "sources": {"compliance_summary": {}, "triage": {}}, "cases": [], "ml": {"generalisation_limits": []},
    }
    d.update(over)
    return d


class TestRanges(unittest.TestCase):
    def test_quick_ranges_and_previous_period(self):
        for key, (_, delta) in A.QUICK_RANGES.items():
            r = A.resolve_range(key, now=NOW)
            self.assertEqual(r["end"] - r["start"], delta)
            self.assertEqual(r["prev_end"], r["start"])
            self.assertEqual(r["prev_end"] - r["prev_start"], delta)

    def test_custom_naive_time_is_local_pkt(self):
        r = A.resolve_range("custom", "2026-12-10T10:00", "2026-12-10T12:00", now=NOW)
        self.assertEqual(r["start"], datetime(2026, 12, 10, 5, 0, tzinfo=timezone.utc))
        self.assertEqual(r["span_seconds"], 7200)

    def test_custom_end_clamped_to_now(self):
        r = A.resolve_range("custom", "2026-12-13T00:00:00Z", "2026-12-20T00:00:00Z", now=NOW)
        self.assertEqual(r["end"], NOW)

    def test_bad_ranges_rejected(self):
        for args in (("bogus", None, None), ("custom", "2026-12-10T12:00Z", "2026-12-10T10:00Z"),
                     ("custom", "2025-01-01T00:00Z", "2026-12-01T00:00Z"), ("custom", "2026-12-10T10:00Z", None),
                     ("custom", "2027-01-01T00:00Z", "2027-01-02T00:00Z")):
            with self.assertRaises(A.RangeError):
                A.resolve_range(*args, now=NOW)


class TestRiskMethodology(unittest.TestCase):
    def test_band_boundaries(self):
        self.assertEqual([A.risk_level(s) for s in (1, 4, 5, 9, 10, 14, 15, 25)],
                         ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"])

    def test_bruteforce_with_success_is_critical_without_is_high(self):
        bf = {"user": "alice", "count": 7, "burst": True, "success_after": True, "ips": ["10.0.0.5"], "hosts": ["H1"]}
        r = A.build_risk_register(synthetic(brute_force=[bf]))
        self.assertEqual(next(x for x in r if "brute" in x["title"].lower())["level"], "Critical")
        r = A.build_risk_register(synthetic(brute_force=[dict(bf, success_after=False)]))
        self.assertEqual(next(x for x in r if "brute" in x["title"].lower())["level"], "High")

    def test_replay_only_network_is_not_a_live_risk(self):
        r = A.build_risk_register(synthetic())
        net = [x for x in r if x["category"] == "Network"]
        self.assertEqual(len(net), 1)
        self.assertIn("replay/test", net[0]["title"])
        self.assertLess(net[0]["score"], 10)

    def test_compliance_gap_scoring(self):
        cs = {"prioritized_gaps": [{"control_id": "PR.AA-03", "control": "MFA enabled", "framework": "NIST CSF 2.0",
                                    "status": "Partially compliant", "severity": "critical", "source": "manual-auditor"}]}
        r = A.build_risk_register(synthetic(sources={"compliance_summary": cs, "triage": {}}))
        g = next(x for x in r if x["control_refs"] == "PR.AA-03")
        self.assertEqual((g["likelihood"], g["impact"], g["level"]), (3, 4, "High"))

    def test_recommendation_deadlines_follow_priority(self):
        d = synthetic(brute_force=[{"user": "a", "count": 9, "burst": True, "success_after": True, "ips": [], "hosts": []}])
        recs = A.build_recommendations(d, A.build_risk_register(d), NOW)
        crit = next(x for x in recs if x["priority"] == "Critical")
        self.assertEqual(crit["deadline"], (NOW + timedelta(days=7)).strftime("%Y-%m-%d"))


class TestThreatLevel(unittest.TestCase):
    def test_test_data_never_raises_level(self):
        self.assertEqual(A.threat_level(synthetic())["level"], "LOW")

    def test_log_cleared_is_critical(self):
        d = synthetic(notables=[{"id": "1102", "name": "Security audit log cleared", "count": 1, "notable": "high", "evidence": []}])
        self.assertEqual(A.threat_level(d)["level"], "CRITICAL")

    def test_live_high_alert_is_high_and_reason_lists_only_nonzero(self):
        net = synthetic()["network"]
        net["live"] = {"flows": 3, "attack": 1, "benign": 2, "severity": {"high": 1}, "types": {"DDoS": 1}}
        tl = A.threat_level(synthetic(network=net))
        self.assertEqual(tl["level"], "HIGH")
        self.assertEqual(len(tl["reasons"]), 1)


class TestComparisonAndText(unittest.TestCase):
    def test_comparison_delta_and_trend(self):
        cur = {"windows": {"total": 150, "failed_logons": 0}, "network": {}, "insider": {}}
        prev = {"windows": {"total": 100, "failed_logons": 0}, "network": {}, "insider": {}}
        rows = {r["metric"]: r for r in A.comparison(cur, prev)}
        self.assertEqual(rows["Windows events analysed"]["delta"], 50)
        self.assertAlmostEqual(rows["Windows events analysed"]["pct"], 50.0)
        self.assertEqual(rows["Failed logons (4625)"]["trend"], "no change")

    def test_clip_cuts_at_word_boundary(self):
        self.assertEqual(A.clip("one two three four", 9), "one two...")
        self.assertEqual(A.clip("short", 20), "short")


class TestMlMetrics(unittest.TestCase):
    def test_rates_from_confusion_matrix_and_no_svm(self):
        m = {"rows": 100, "accuracy": 0.9, "attack_precision": 0.8, "attack_recall": 0.75, "false_positive_rate": 0.1,
             "threshold": 0.5, "confusion_matrix": {"tn": 45, "fp": 5, "fn": 10, "tp": 40}}
        src = {"hybrid_results": {"base_models": {"random_forest": {"test_at_validation_threshold": m}}, "hybrid": {"test": m}},
               "phase7": {"checks": [{"phase": "Phase 2", "check": "x", "status": "WARN", "detail": "limit"}]}}
        out = A.ml_metrics(src)
        self.assertEqual([r["model"] for r in out["network"]], ["Random Forest", "Hybrid (weighted soft voting)"])
        self.assertAlmostEqual(out["network"][0]["fnr"], 0.2)
        self.assertIn("No SVM model exists", out["svm_note"])
        self.assertEqual(len(out["generalisation_limits"]), 1)


class FakeToolbox:
    hist_start = NOW - timedelta(hours=48)
    end = NOW

    def __init__(self):
        self.called = []

    def __getattr__(self, name):
        if name not in AG.TOOL_SPECS:
            raise AttributeError(name)

        def tool(arg):
            self.called.append((name, arg))
            return {"summary": f"{name} ok", "data": {}}
        return tool


class TestInvestigationAgent(unittest.TestCase):
    INC = {"kind": "bruteforce", "entities": {"users": ["alice"], "ips": ["10.0.0.5"], "hosts": ["H1"]}}

    def test_only_incident_entities_are_allowed(self):
        self.assertTrue(AG.validate_call(self.INC, "logon_history", "alice"))
        self.assertFalse(AG.validate_call(self.INC, "logon_history", "administrator"))
        self.assertFalse(AG.validate_call(self.INC, "logon_history", "10.0.0.5"))  # wrong entity kind
        self.assertFalse(AG.validate_call(self.INC, "delete_index", "alice"))      # unknown tool
        self.assertTrue(AG.validate_call(self.INC, "case_lookup", "10.0.0.5"))

    def test_rule_plan_and_run(self):
        tb = FakeToolbox()
        res = AG.run_agent(self.INC, tb)
        self.assertEqual(res["planner"], "rule-based")
        self.assertEqual(tb.called, [("logon_history", "alice"), ("source_ip_activity", "10.0.0.5"), ("privilege_changes", "H1")])

    def test_llm_plan_drops_injected_calls(self):
        tb = FakeToolbox()
        ask = lambda prompt: '{"calls": [{"tool": "logon_history", "arg": "root"}, {"tool": "drop_all", "arg": "alice"}, {"tool": "logon_history", "arg": "alice"}]}'
        res = AG.run_agent(self.INC, tb, ask)
        self.assertEqual(res["planner"], "llm")
        self.assertEqual(tb.called, [("logon_history", "alice")])

    def test_llm_plan_invalid_json_falls_back(self):
        tb = FakeToolbox()
        res = AG.run_agent(self.INC, tb, lambda p: "not json")
        self.assertTrue(res["planner"].startswith("rule-based"))
        self.assertEqual(len(tb.called), 3)

    def test_ip_entities_are_not_mixed_with_users(self):
        self.assertEqual(AG._short_user("DESKTOP-1\\IT STOCK"), "IT STOCK")


class TestLlmGuards(unittest.TestCase):
    def test_unsupported_details_are_flagged(self):
        ev = "Source 10.0.0.5 failed Event 4625 six times"
        self.assertEqual(LO._unsupported("Attack from 10.0.0.5 (Event 4625)", ev), [])
        self.assertEqual(LO._unsupported("Attack from 8.8.8.8 and Event 4688", ev), ["8.8.8.8", "Event 4688"])

    def test_default_provider_is_disabled(self):
        import os
        old = os.environ.pop("SENTINEL_LLM_PROVIDER", None)
        try:
            inv = AI.get_investigator()
            self.assertFalse(inv.enabled)
            self.assertEqual(inv.explain({})["text"], AI.LLM_NOT_ENABLED)
        finally:
            if old is not None:
                os.environ["SENTINEL_LLM_PROVIDER"] = old


class TestAiModes(unittest.TestCase):
    def test_fast_mode_uses_disabled_investigator(self):
        import os
        old = os.environ.get("SENTINEL_AGENT_ENABLED")
        os.environ["SENTINEL_AGENT_ENABLED"] = "0"  # no ES access in unit tests
        try:
            res = AI.investigate({"ai_enabled": False, "brute_force": [], "network": {}, "insider": {}, "cases": [], "sources": {}})
        finally:
            if old is None:
                os.environ.pop("SENTINEL_AGENT_ENABLED", None)
            else:
                os.environ["SENTINEL_AGENT_ENABLED"] = old
        self.assertFalse(res["status"]["enabled"])
        self.assertIn("switched off", res["status"]["message"])

    def test_structured_schema_requires_all_fields(self):
        self.assertEqual(set(LO.SCHEMA["required"]), {"explanation", "why_suspicious", "scenario", "impact"})


class TestAlertExplainer(unittest.TestCase):
    ITEM = {"alert_id": "abcdef123456", "source": "NETWORK AI", "entity": "10.0.0.5", "severity": "high",
            "summary": "DoS Hulk from 10.0.0.5", "provenance": "REPLAY_TEST", "mitre": ["T1499.002"],
            "why": [{"feature": "Flow Duration", "contribution": 0.31}], "timestamp": "2026-12-14T00:00:00Z"}

    def setUp(self):
        import alert_explainer as AE
        import tempfile
        from pathlib import Path
        self.AE = AE
        self._old_cache = LO.CACHE_FILE
        self._tmp = tempfile.TemporaryDirectory()
        LO.CACHE_FILE = Path(self._tmp.name) / "cache.json"

    def tearDown(self):
        LO.CACHE_FILE = self._old_cache
        self._tmp.cleanup()

    def test_facts_mark_replay_as_test_and_name_technique(self):
        f = self.AE.facts_for(self.ITEM)
        self.assertTrue(f["is_test_data"])
        self.assertIn("Endpoint Denial of Service", f["mitre"][0])
        self.assertIn("Flow Duration", f["evidence_text"])

    def test_bad_and_unknown_ids(self):
        snap = {"executive_summary": {"unified_threat_feed": [self.ITEM]}}
        self.assertEqual(self.AE.explain_alert(snap, "../etc")["http"], 400)
        self.assertEqual(self.AE.explain_alert(snap, "000000000000")["http"], 404)

    def test_disabled_llm_returns_facts_only(self):
        r = self.AE.explain_item(self.ITEM, AI.DisabledInvestigator("test"))
        self.assertEqual(r["ai"]["status"], "disabled")
        self.assertTrue(r["caveat"].startswith("Test data:"))  # enforced in code for replay/test alerts
        self.assertTrue(r["facts"]["next_steps"])

    def test_invented_ip_is_flagged_and_answer_cached(self):
        class Fake(AI.Investigator):
            enabled, model, name, calls = True, "fake", "fake", 0
            def status(self):
                return {"enabled": True, "model": "fake"}
            def generate_fields(self, prompt, schema):
                Fake.calls += 1
                return {"explanation": "Flood from 10.0.0.5 and 8.8.8.8", "impact": "Outage", "fix": "Block"}, 10
        r1 = self.AE.explain_item(self.ITEM, Fake())
        self.assertEqual(r1["ai"]["unsupported_details"], ["8.8.8.8"])
        r2 = self.AE.explain_item(self.ITEM, Fake())
        self.assertTrue(r2["ai"]["cached"])
        self.assertEqual(Fake.calls, 1)


class TestChatbot(unittest.TestCase):
    NOW = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)

    def setUp(self):
        import chatbot as CB
        import tempfile
        from pathlib import Path
        self.CB = CB
        self._old_cache = LO.CACHE_FILE
        self._tmp = tempfile.TemporaryDirectory()
        LO.CACHE_FILE = Path(self._tmp.name) / "cache.json"

    def tearDown(self):
        LO.CACHE_FILE = self._old_cache
        self._tmp.cleanup()

    def test_windows_english_urdu_default_and_cap(self):
        s, e, _ = self.CB.parse_window("failed logins last 6 hours", self.NOW)
        self.assertEqual(e - s, timedelta(hours=6))
        s, e, _ = self.CB.parse_window("pichle 7 din mein attacks", self.NOW)
        self.assertEqual(e - s, timedelta(days=7))
        s, e, lbl = self.CB.parse_window("network attacks", self.NOW)
        self.assertEqual(e - s, timedelta(hours=24))
        self.assertIn("default", lbl)
        s, e, _ = self.CB.parse_window("attacks in the last 500 days", self.NOW)
        self.assertEqual(e - s, timedelta(days=90))

    def test_intents(self):
        self.assertEqual(self.CB.match_intent("How many failed logins today?"), "failed_logons")
        self.assertEqual(self.CB.match_intent("what is our compliance status"), "compliance")
        self.assertEqual(self.CB.match_intent("show me windows event counts"), "host_events")
        self.assertIsNone(self.CB.match_intent("what is the weather in Lahore"))

    def test_unsupported_numbers_and_ips(self):
        facts = "Failed logons (Event 4625): 7. Accounts: sentinel_bf_test (6)."
        self.assertEqual(self.CB.unsupported("There were 7 failed logons (4625).", facts), [])
        self.assertEqual(self.CB.unsupported("There were 70 failures from 10.1.1.1", facts), ["10.1.1.1", "70"])

    def _fake_tools(self, calls):
        CB = self.CB
        class FT(CB.Tools):
            def __init__(self, start, end, snap):
                self.start, self.end = start, end
            def failed_logons(self):
                calls.append((self.start, self.end))
                return ["Failed logons (Event 4625, Security channel): 7."]
        return FT

    def test_answer_facts_only_and_ai_flags(self):
        calls = []
        r = self.CB.answer("failed logins last 2 hours", use_ai=False, tools_factory=self._fake_tools(calls), now=self.NOW)
        self.assertEqual(r["intent"], "failed_logons")
        self.assertNotEqual(r["ai"]["status"], "ok")
        self.assertEqual(calls[0][1] - calls[0][0], timedelta(hours=2))

        class Fake(AI.Investigator):
            enabled, model, name = True, "fake", "fake"
            def status(self):
                return {"enabled": True, "model": "fake"}
            def generate_fields(self, prompt, schema):
                return {"answer": "There were 17 failed logons."}, 5
        # counts are never worded by the small local model; the number check still guards the answers it does write
        r = self.CB.answer("failed logins last 2 hours", inv=Fake(), tools_factory=self._fake_tools([]), now=self.NOW)
        self.assertNotIn("17", str(r["ai"]))
        self.assertEqual(self.CB._ai_answer(Fake(), "failed logins?", r["facts"][0])["unsupported_details"], ["17"])

    def test_unknown_question_runs_no_tool(self):
        calls = []
        r = self.CB.answer("tell me a joke please", use_ai=False, tools_factory=self._fake_tools(calls), now=self.NOW)
        self.assertIsNone(r["intent"])
        self.assertEqual(calls, [])
        self.assertEqual(self.CB.answer("hi", use_ai=False)["http"], 400)


class TestComplianceRag(unittest.TestCase):
    def _corpus(self):
        import compliance_rag as R
        import tempfile
        from pathlib import Path
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name) / "phase-5"
        (root / "reports").mkdir(parents=True)
        (root / "docs" / "policies").mkdir(parents=True)
        (root / "reports" / "compliance_audit_results.csv").write_text(
            "control_id,framework,function,control,assessment_mode,severity,status,source,evidence_summary,evidence_ref,evidence_verified,remediation,reviewed_by,reviewed_date\n"
            "PR.AA-03,NIST CSF 2.0,PROTECT,MFA enabled,manual,critical,Partially compliant,manual-auditor,TOTP on web only,x.json,True,Add MFA to ES API,aud,2026-12-06\n"
            "RC.RP-01,NIST CSF 2.0,RECOVER,Backup system in place,manual,high,Partially compliant,manual-auditor,Local copies,b.md,True,Schedule snapshots,aud,2026-12-03\n",
            encoding="utf-8")
        (root / "docs" / "policies" / "04_Backup.md").write_text(
            "# Backup Policy\n## 1. Recovery objectives (`RC.RP-03`)\nThe recovery time objective is four hours for the SOC dashboard.\n",
            encoding="utf-8")
        self.addCleanup(self._tmp.cleanup)
        if getattr(self, "with_nist", False):
            (root / "docs" / "standards").mkdir(parents=True)
            (root / "docs" / "standards" / "nist_csf_2_0_core.json").write_text(json.dumps({
                "functions": {"PR": {"name": "Protect", "description": "Safeguards"}},
                "categories": {"PR.AA": {"name": "Identity Management", "description": "Access is limited", "function": "PR"}},
                "subcategories": [{"id": "PR.AA-03", "text": "Users, services, and hardware are authenticated",
                                   "category": "PR.AA", "function": "PR"}]}), encoding="utf-8")
        return R, R.BM25Index(R.build_corpus(root))

    def test_official_nist_text_is_indexed_and_joined_to_audit_row(self):
        self.with_nist = True
        R, ix = self._corpus()
        titles = [h["title"] for h in ix.search("PR.AA-03 authenticated", 5)]
        self.assertIn("NIST CSF 2.0 (official) PR.AA-03", titles)
        audit = next(c for c in ix.chunks if c["title"].startswith("PR.AA-03"))
        self.assertIn("Official NIST CSF 2.0 wording", audit["text"])

    def test_control_id_query_ranks_audit_row_first(self):
        R, ix = self._corpus()
        self.assertEqual(len([c for c in ix.chunks if "official" not in c["title"]]), 3)
        top = ix.search("why is pr.aa-03 partially compliant?", 2)
        self.assertTrue(top[0]["title"].startswith("PR.AA-03"))

    def test_keyword_query_finds_policy_section(self):
        R, ix = self._corpus()
        top = ix.search("what is the recovery time objective", 1)
        self.assertIn("Recovery objectives", top[0]["title"])
        self.assertEqual(top[0]["controls"], ["RC.RP-03"])

    def test_no_match_returns_nothing(self):
        R, ix = self._corpus()
        self.assertEqual(ix.search("zebra giraffe", 3), [])

    def test_source_support_overlap(self):
        import chatbot as CB
        facts = "[S1] Backup policy: recovery time objective four hours\n[S2] MFA: TOTP on web only"
        sup = CB.source_support("Recovery time objective is four hours", facts)
        self.assertGreater(sup["S1"], sup["S2"])
        self.assertEqual(CB.match_intent("Why is PR.AA-03 partial?"), "compliance_knowledge")


class TestAiEvaluation(unittest.TestCase):
    def test_checks_flag_invented_port_and_missing_test_caveat(self):
        import evaluate_ai as E
        item = {"alert_id": "x1", "source": "NETWORK AI", "entity": "flow-1", "summary": "ATTACK - PortScan (risk=0.9)",
                "severity": "high", "provenance": "REPLAY_TEST", "timestamp": "2026-12-14T00:00:00Z"}
        res = {"ai": {"status": "ok", "seconds": 30.0, "unsupported_details": [],
                      "explanation": "A PortScan on port 80.", "impact": "Could expose services.", "fix": "Check firewall."}}
        row = E.check_alert(item, res)
        self.assertEqual(row["unsupported_numbers"], ["80"])
        self.assertIs(row["test_acknowledged"], False)
        res["ai"]["impact"] = "This is replay test data, not a real attack."
        res["ai"]["explanation"] = "A PortScan was detected."
        row2 = E.check_alert(item, res)
        self.assertFalse(row2["hallucination_flag"])
        self.assertIs(row2["test_acknowledged"], True)
        s = E.summarise([row, row2])
        self.assertEqual(s["hallucination_flag_rate_pct"], 50.0)
        self.assertEqual(s["test_data_acknowledged_pct"], 50.0)

    def test_overclaim_detected(self):
        import evaluate_ai as E
        item = {"alert_id": "x2", "source": "COMPLIANCE", "entity": "PR.AA-03", "summary": "Partially compliant",
                "severity": "critical", "provenance": "PHASE5_AUDIT"}
        res = {"ai": {"status": "ok", "seconds": 1, "explanation": "The system is fully compliant.", "impact": "x", "fix": "y"}}
        self.assertEqual(E.check_alert(item, res)["overclaim"], ["fully compliant"])


if __name__ == "__main__":
    unittest.main()
