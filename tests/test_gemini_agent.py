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


if __name__ == "__main__":
    unittest.main()
