"""Reuse of AI explanations between two assessment reports (phase-6 llm_ollama.py). No model is called."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase-6" / "src"))
import assessment_data  # noqa: E402
import investigation_agent  # noqa: E402
import llm_ollama as llm  # noqa: E402


def incident(flows=17577, benign=17773, attacks=431, alerts=8):
    agent = (f"IP 192.0.2.1: {flows + 700} scored network flows ({flows} as source), predictions {{'BENIGN': {benign}, 'ATTACK': {attacks}}}; "
             f"attack families {{'benign': {benign}, 'Bot': 3}}.")
    return {"type": "Network detection", "summary": "x", "live": True, "severity": "medium", "tactic": None,
            "evidence": [f"{alerts} alert(s) from 192.0.2.1."], "agent": {"steps": [{"tool": "source_ip_activity", "arg": "192.0.2.1", "summary": agent}]}}


class ReuseTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        p = mock.patch.object(llm, "CACHE_FILE", Path(folder.name) / "cache.json")
        p.start()
        self.addCleanup(p.stop)
        self.inv = llm.OllamaInvestigator.__new__(llm.OllamaInvestigator)
        self.inv.model, self.inv.calls, self.inv.cache_hits = "test", 0, 0

    def explain(self, inc, answer="Many alerts from one address."):
        body = {"response": '{"explanation": "%s", "why_suspicious": "", "scenario": "", "impact": ""}' % answer}
        with mock.patch.object(self.inv, "_generate", return_value=body):
            return self.inv.explain(inc)

    def test_more_normal_traffic_reuses_the_same_text(self):
        first, second = self.explain(incident()), self.explain(incident(flows=17619, benign=17817), "another text")
        self.assertEqual((self.inv.calls, self.inv.cache_hits, second["text"]), (1, 1, first["text"]))

    def test_a_new_alert_or_attack_is_explained_again(self):
        self.explain(incident())
        self.explain(incident(alerts=9))
        self.explain(incident(attacks=432))
        self.assertEqual((self.inv.calls, self.inv.cache_hits), (3, 0))

    def test_a_text_that_quotes_an_old_total_is_written_again(self):
        self.explain(incident(), "There were 17,577 connections.")
        self.assertIn("17619", self.explain(incident(flows=17619), "There were 17619 connections.")["text"])
        self.assertEqual(self.inv.calls, 2)


class QueryTests(unittest.TestCase):
    class ES:
        def __init__(self):
            self.bodies = []

        def search(self, index, body, label):
            self.bodies.append(body)
            return None

    def test_address_totals_are_not_capped_at_10000(self):
        box, es = investigation_agent.Toolbox.__new__(investigation_agent.Toolbox), self.ES()
        now = assessment_data.datetime.now(assessment_data.timezone.utc)
        box.es, box.hist_start, box.end = es, now, now
        box.source_ip_activity("192.0.2.1")
        self.assertTrue(es.bodies[0]["track_total_hits"])


if __name__ == "__main__":
    unittest.main()
