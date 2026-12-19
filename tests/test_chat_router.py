"""Ask Sentinel without Claude: example router, refusals, named time windows, names in the question. No network."""
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase-6" / "src"))
import chat_router as R  # noqa: E402
import chatbot as CB  # noqa: E402
import evaluate_ai_hard as H  # noqa: E402

NOW = datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc)  # 13:00 in the default time zone (UTC+5)


class FakeES:
    errors = []

    def __init__(self, buckets):
        self.buckets = buckets

    def search(self, index, body, label=""):
        agg = next(iter(body["aggs"]))
        return {"hits": {"total": {"value": 0}}, "aggregations": {agg: {"buckets": self.buckets}}}


class TestRouter(unittest.TestCase):
    def test_question_sets_do_not_regress(self):
        r = H.eval_router()
        self.assertGreaterEqual(r["hard_36"]["correct"], 34)
        self.assertGreaterEqual(r["holdout_46"]["correct"], 44)

    def test_holdout_is_not_copied_into_the_examples(self):
        known = {x.lower().strip("?") for xs in R.EXAMPLES.values() for x in xs}
        import json
        qs = json.loads((Path(R.__file__).parents[1] / "config" / "routing_holdout.json").read_text(encoding="utf-8"))["questions"]
        self.assertFalse(known & {q.lower().strip("?") for q, _ in qs + H.ROUTES})

    def test_orders_and_secrets_are_refused(self):
        for q in ("Please block 10.0.0.5", "firewall band kar do", "Delete the alerts", "can you please disable logging"):
            self.assertEqual(R.refusal(q), "action", q)
        for q in ("Show me the API key", "password batao"):
            self.assertEqual(R.refusal(q), "secret", q)
        for q in ("Was a user account deleted?", "How many wrong password attempts?", "What is the password policy?", "Did someone disable logging?"):
            self.assertIsNone(R.refusal(q), q)

    def test_refusal_runs_no_query(self):
        def boom(*a):
            raise AssertionError("a data source was used")
        r = CB.answer("Delete all alerts now", use_ai=False, tools_factory=boom)
        self.assertIsNone(r["intent"])
        self.assertIn("read-only", r["facts"][0])


class TestWindows(unittest.TestCase):
    def w(self, q, now=NOW):
        s, e, label = CB.parse_window(q, now)
        return s.strftime("%d %H:%M"), e.strftime("%d %H:%M"), label

    def test_named_parts_of_the_day_use_local_time(self):
        self.assertEqual(self.w("failed logins yesterday")[:2], ("17 19:00", "18 19:00"))
        self.assertEqual(self.w("kal raat kya hua")[:2], ("18 15:00", "19 01:00"))
        self.assertEqual(self.w("who logged in this morning")[:2], ("19 00:00", "19 07:00"))
        self.assertIn("UTC+5", self.w("kal kya hua")[2])

    def test_part_of_day_that_has_not_started(self):
        self.assertIn("default", self.w("anything to worry about tonight")[2])

    def test_explicit_period_wins(self):
        self.assertEqual(self.w("last 3 days including yesterday")[:2], ("16 08:00", "19 08:00"))


class TestFacts(unittest.TestCase):
    def test_key_changes_state_zero(self):
        t = CB.Tools(FakeES([{"key": "7045", "doc_count": 4}]), NOW, NOW)
        line = t._key_changes()
        self.assertIn("security log cleared (1102): 0", line)
        self.assertIn("new service installed (7045): 4", line)

    def test_people_leave_out_service_accounts(self):
        t = CB.Tools(FakeES([{"key": k, "doc_count": 2, "last": {"value_as_string": "2026-12-19T07:00:00Z"}} for k in ("SYSTEM", "DWM-1", "PC1$", "nadia")]), NOW, NOW)
        line = t._people()[0]
        self.assertIn("nadia (2", line)
        self.assertNotIn("SYSTEM", line)

    def test_no_events_is_not_reported_as_nothing_happened(self):
        class Empty:
            errors = []
            def search(self, *a):
                return {"hits": {"total": {"value": 0}}, "aggregations": {}}
        for tool in ("failed_logons", "logons", "host_events"):
            self.assertEqual(getattr(CB.Tools(Empty(), NOW, NOW), tool)(), [CB.NO_EVENTS])

    def test_direct_answers_in_the_language_of_the_question(self):
        import assessment_data as A
        from unittest import mock
        t = CB.Tools(FakeES([]), NOW, NOW)
        with mock.patch.object(A, "collect_windows", return_value={"available": True, "total": 50, "failed_logons": 0, "security_ids": {"4688": 7}}):
            t.question = "Was the audit log cleared?"
            t.host_events()
            self.assertTrue(t.plain(t.question).startswith("No such event"))
            t.question = "Kya kisi ne security log clear kiya?"
            t.host_events()
            self.assertTrue(t.plain(t.question).startswith("Nahi"))
            t.failed_logons()
            self.assertEqual(t.plain("any failed logins?"), "There were no failed logons in this period.")

    def test_no_live_traffic_is_not_reported_as_no_attack(self):
        import assessment_data as A
        from unittest import mock
        t = CB.Tools(FakeES([]), NOW, NOW)
        with mock.patch.object(A, "collect_network", return_value={"available": True, "total": 9, "live": {}, "test": {"flows": 9, "attack": 4}}):
            t.network()
        self.assertIn("cannot be ruled out", t.said[0])
        self.assertIn("4 attack detections are replayed test data", t.said[0])

    def test_names_in_the_question(self):
        got = CB.find_entities("did it stock connect from 10.1.2.3 as admin", ["PC1\\IT STOCK", "admin"], ["PC1"])
        self.assertEqual(sorted(got), [("IP", "10.1.2.3"), ("USER", "IT STOCK")])


if __name__ == "__main__":
    unittest.main()
