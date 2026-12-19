"""Gemini planner: request form, masking, tool loop, second model on a used-up limit, safe error texts, fallback. No network."""
import json
import os
import unittest
from types import SimpleNamespace as NS
from unittest import mock

import requests

from test_claude_agent import CC, HOSTS, INV, REPORT, USERS, Base, FakeES, time
import chatbot as CB
import gemini_chat as G

KEY = "AIzaTEST-not-a-real-key-000000000"


def reply(*steps, status="completed"):
    return NS(status_code=200, json=lambda: {"status": status, "steps": list(steps), "usage": {
        "total_input_tokens": 900, "total_cached_tokens": 100, "total_output_tokens": 40, "total_thought_tokens": 10}})


def error(code, status="", message=""):
    return NS(status_code=code, json=lambda: {"error": {"code": code, "status": status, "message": message}})


def says(t):
    return {"type": "model_output", "content": [{"type": "text", "text": t}]}


def call(name, args, i="c1"):
    return {"type": "function_call", "id": i, "name": name, "arguments": args}


THOUGHT = {"type": "thought", "signature": "SIG=="}


class FakePost:
    def __init__(self, *turns):
        self.turns, self.sent, self.headers = list(turns), [], []

    def post(self, url, json=None, timeout=None, headers=None):
        self.sent.append(globals()["json"].loads(globals()["json"].dumps(json)))
        self.headers.append(headers)
        t = self.turns.pop(0)
        if isinstance(t, Exception):
            raise t
        return t


class GeminiBase(Base):
    def setUp(self):
        super().setUp()
        self.env = mock.patch.dict(os.environ, {"GEMINI_API_KEY": KEY, "SENTINEL_CHAT_PROVIDER": "auto"})
        self.env.start()
        G._PAUSE["until"] = 0.0

    def tearDown(self):
        self.env.stop()
        super().tearDown()

    def ask(self, *turns, **kw):
        c = FakePost(*turns)
        return c, self.chat(c, provider="gemini", **kw)


class TestGemini(GeminiBase):
    def test_tool_loop_is_stateless_masked_and_keeps_thought_signatures(self):
        c, r = self.ask(reply(THOUGHT, call("account_activity", {"user": "USER-1", "hours_back": 24, "until_hours_ago": 0})),
                        reply(THOUGHT, says("USER-1 had 7 failures.")), history=[{"q": "About IT STOCK", "a": "IT STOCK is an account."}])
        self.assertTrue(r["answer"].startswith("IT STOCK had 7"))
        self.assertEqual((r["provider"], r["model"], len(r["steps"])), ("gemini", G.MODEL, 1))
        self.assertNotIn("IT STOCK", json.dumps(c.sent))
        self.assertNotIn(KEY, json.dumps(c.sent))
        self.assertTrue(all(b["store"] is False for b in c.sent))
        self.assertEqual([s["type"] for s in c.sent[0]["input"]], ["user_input", "model_output", "user_input"])
        second = c.sent[1]["input"]
        self.assertEqual(second[3], THOUGHT)
        self.assertEqual((second[5]["type"], second[5]["call_id"], second[5]["name"]), ("function_result", "c1", "account_activity"))
        self.assertEqual(r["usage"], {"input": 1600, "output": 100, "cache_write": 0, "cache_read": 200})

    def test_last_round_forbids_more_lookups(self):
        turns = [reply(call("security_posture", {}, f"c{i}")) for i in range(CC.MAX_ROUNDS - 1)] + [reply(says("Done."))]
        c, _ = self.ask(*turns)
        self.assertEqual([b["generation_config"]["tool_choice"] for b in c.sent], ["auto"] * (CC.MAX_ROUNDS - 1) + ["none"])

    def test_used_up_limit_moves_to_the_second_model(self):
        c, r = self.ask(error(429, "RESOURCE_EXHAUSTED"), reply(says("Hello.")))
        self.assertEqual([b["model"] for b in c.sent], [G.MODEL, G.FALLBACK])
        self.assertEqual(r["model"], G.FALLBACK)

    def test_errors_are_short_and_never_show_the_key(self):
        for turn, words in ((error(400, "INVALID_ARGUMENT", f"API key expired. Please renew the API key {KEY}"), "wrong or expired"),
                            (error(403, "PERMISSION_DENIED"), "refused"), (error(404, "NOT_FOUND"), "not available"),
                            (requests.ConnectionError(KEY), "no internet")):
            with self.assertRaises(RuntimeError) as e:
                self.ask(turn)
            msg = CC.describe_error(e.exception)
            self.assertIn(words, msg)
            self.assertNotIn(KEY, msg)
        # Form of the real reply to an invalid key, seen on 2026-12-19: the error object is inside a list.
        real = NS(status_code=400, json=lambda: [{"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": "API key not valid."}}])
        self.assertIn("wrong or expired", G._problem(real))
        with self.assertRaises(RuntimeError) as e:
            self.ask(error(429), error(429))
        self.assertIn("free limit", str(e.exception))

    def test_slow_or_overloaded_main_model_is_replaced_and_then_skipped(self):
        for first in (error(503), requests.ReadTimeout(KEY)):
            G._PAUSE["until"] = 0.0
            c, _ = self.ask(first, reply(says("Hello.")))
            self.assertEqual([b["model"] for b in c.sent], [G.MODEL, G.FALLBACK])
            c, _ = self.ask(reply(says("Hello.")))
            self.assertEqual(c.sent[0]["model"], G.FALLBACK)
        with mock.patch.object(G.time, "sleep"):  # the second model gets one more try after a server error
            self.assertEqual(self.ask(error(503), reply(says("Hello.")))[1]["answer"], "Hello.")
        with self.assertRaises(RuntimeError) as e:
            self.ask(requests.ReadTimeout(KEY))
        self.assertIn("in time", str(e.exception))

    def test_invented_number_is_flagged(self):
        _, r = self.ask(reply(says("There were 4821 failures.")))
        self.assertEqual(r["unsupported_details"], ["4821"])

    def test_provider_choice(self):
        self.assertEqual(CC.provider(), "gemini")
        self.assertEqual(CC.cloud_status()["cloud_model"], G.MODEL)
        self.assertNotIn(KEY, json.dumps(CC.cloud_status()))
        with mock.patch.dict(os.environ, {"SENTINEL_CHAT_PROVIDER": "local"}):
            self.assertIsNone(CC.provider())
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": " ", "ANTHROPIC_API_KEY": ""}):
            self.assertIsNone(CC.provider())

    def test_failed_call_falls_back_to_the_local_answer(self):
        with mock.patch.object(CC, "chat_response", side_effect=RuntimeError("the Gemini key is wrong or expired")), \
                mock.patch.object(CB, "answer", return_value={"http": 200}):
            r = CB.chat("How many failed logins?", {})
        self.assertIn("Gemini was not available (the Gemini key is wrong or expired)", r["note"])


class TestGeminiInvestigator(GeminiBase):
    def investigate(self, prov, *turns):
        item = {"alert_id": "abcdef123456", "source": "INSIDER UEBA", "entity": "DESKTOP-839O98J\\IT STOCK (analyst)", "severity": "high",
                "summary": "Risk 94.17/100", "provenance": prov, "timestamp": "2026-12-16T13:10:47.722000+00:00"}
        c = FakePost(*turns)
        with mock.patch.object(CC, "_DIR", {"at": time.monotonic(), "users": USERS, "hosts": HOSTS}):
            return c, INV.investigate_item(item, {}, es=FakeES(), use_cloud=True, provider="gemini", client=c, directory=lambda es: (USERS, HOSTS))

    def test_report_form_and_test_data_rule(self):
        c, r = self.investigate("LIVE_WINDOWS", reply(says(json.dumps(REPORT))))
        self.assertEqual((r["planner"], r["verdict"]), ("gemini", "likely_real"))
        self.assertEqual(c.sent[0]["response_format"]["schema"], INV.SCHEMA)
        self.assertEqual(self.investigate("UEBA_BATCH", reply(says(json.dumps(REPORT))))[1]["verdict"], "test_data")

    def test_incomplete_report_uses_the_fixed_checks(self):
        _, r = self.investigate("LIVE_WINDOWS", reply(says('{"verdict": "likely_real"}')))
        self.assertEqual(r["planner"], "rules")
        self.assertIn("Gemini was not available", r["note"])


class TestUnknownNamesAndFrameworkCounts(GeminiBase):
    def test_names_are_recognised_without_false_alarms(self):
        f = lambda q: CC.unknown_names(q, USERS, HOSTS)
        self.assertEqual(f("What did the user zara.khan do in the last 7 days?"), ["zara.khan"])
        self.assertEqual(f("zara.khan ne kya kiya?"), ["zara.khan"])
        self.assertEqual(f("Was account emp_77 used?"), ["emp_77"])
        self.assertEqual(f("What did user Sara do?"), ["Sara"])
        self.assertEqual(f("Logons of CORP\\bob9"), ["bob9"])
        for q in ("What did user IT STOCK do?", "Did account EMP_0063 log on?", "Pichle 30 din mein koi naya user account bana?",
                  "Which accounts had 5 or more failed logons?", "Is control PR.AA-03 (MFA) compliant?", "Did mimikatz.exe run?",
                  "Block IP 192.168.1.50 on the firewall now.", "Did the user log in today?", "Is account SYSTEM normal?", "NIST CSF 2.0 GV.OC-01"):
            self.assertEqual(f(q), [], q)

    def test_unknown_user_is_masked_and_the_lookup_says_no_data(self):
        c, r = self.ask(reply(call("account_activity", {"user": "USER-1", "hours_back": 168, "until_hours_ago": 0})),
                        reply(says("There is no data about USER-1.")), q="What did the user zara.khan do?")
        self.assertEqual(r["answer"], "There is no data about zara.khan.")
        self.assertNotIn("zara", json.dumps(c.sent))
        self.assertIn("No account or host named 'USER-1'", c.sent[0]["input"][-1]["content"][0]["text"])
        self.assertIn("No account or host named 'zara.khan'", r["steps"][0]["result"])
        self.assertFalse(r["steps"][0]["error"])

    def test_known_user_gets_no_such_note(self):
        c, _ = self.ask(reply(says("Ok.")), q="What did the user IT STOCK do?")
        self.assertNotIn("No account", json.dumps(c.sent[0]["input"]))

    def test_last_round_asks_for_an_answer(self):
        turns = [reply(call("security_posture", {}, f"c{i}")) for i in range(CC.MAX_ROUNDS - 1)] + [reply(says("Done."))]
        c, _ = self.ask(*turns)
        self.assertEqual(c.sent[-1]["input"][-1]["content"][0]["text"], G.LAST_ROUND)
        self.assertNotIn(G.LAST_ROUND, json.dumps(c.sent[-2]))

    def test_local_assistant_does_not_answer_about_somebody_else(self):
        import assessment_data as A
        with mock.patch.object(CC, "load_directory", return_value=(USERS, HOSTS)), mock.patch.object(A, "ES", FakeES):
            en = CB.answer("What did the user zara.khan do in the last 7 days?", {}, use_ai=False)
            ur = CB.answer("zara.khan ne pichle 7 din mein kya kiya?", {}, use_ai=False)
        self.assertIn("no data", en["ai"]["answer"])
        self.assertIn("nahi mila", ur["ai"]["answer"])
        self.assertNotIn("IT STOCK", json.dumps([en, ur]))

    def test_each_framework_has_its_own_counts(self):
        rows = [("NIST CSF 2.0", "Compliant")] * 14 + [("NIST CSF 2.0", "Partially compliant")] * 5 + \
               [("ISO/IEC 27001:2022", "Compliant")] * 6 + [("ISO/IEC 27001:2022", "Partially compliant")] * 4
        src = {"compliance_summary": {"overall": {"applicable_controls": 29}, "status_counts": {"Compliant": 20, "Partially compliant": 9},
                                      "framework_scores": {"NIST CSF 2.0": {"conservative_readiness_pct": 86.2, "applicable_controls": 19},
                                                           "ISO/IEC 27001:2022": {"conservative_readiness_pct": 88.2, "applicable_controls": 10}}},
               "compliance_controls": [{"framework": f, "status": s} for f, s in rows]}
        now = CC.datetime.now(CC.timezone.utc)
        out = "\n".join(CB.Tools(None, now, now, {}, static=lambda: src).compliance())
        self.assertIn("both frameworks together: Compliant 20, Partially compliant 9", out)
        self.assertIn("ISO/IEC 27001:2022 only: readiness 88.2% over 10 applicable controls (Compliant 6, Partially compliant 4)", out)
        self.assertIn("NIST CSF 2.0 only: readiness 86.2% over 19 applicable controls (Compliant 14, Partially compliant 5)", out)
        src["compliance_controls"].pop()  # files from two different audits: counts per framework are left out
        self.assertNotIn("(Compliant 6", "\n".join(CB.Tools(None, now, now, {}, static=lambda: src).compliance()))


if __name__ == "__main__":
    unittest.main()
