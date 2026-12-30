"""Dashboard view of the citizen database demo: labelled, never scored, only known fields, never raises."""
import re
import sys
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "phase-6" / "src"
sys.path.insert(0, str(SRC))
import db_demo_client as d  # noqa: E402


def alerts(demo=True):
    return {"hits": {"total": {"value": 1}, "hits": [{"_source": {
        "@timestamp": "2026-12-30T13:00:00+00:00", "user": {"name": "demo_clerk"}, "secret": "x",
        "database": {"statement": "SELECT * FROM citizens"},
        "sentinel": {"demo_database": demo, "threat_type": "bulk_read", "severity": "high", "reasons": ["<b>5000</b> records"]}}}]},
        "aggregations": {"rules": {"buckets": [{"key": "bulk_read"}, {"key": "unknown"}]}}}


ACCESS = {"hits": {"total": {"value": 7}, "hits": [{"_source": {"@timestamp": "2026-12-30T13:01:00+00:00"}}]}}


class DbDemoClient(unittest.TestCase):
    def test_labelled_and_never_scored(self):
        s = d.summarise(alerts(), ACCESS)
        self.assertEqual((s["available"], s["demo"], s["in_posture_score"], s["events"], s["rules_fired"]), (True, True, False, 7, ["bulk_read"]))
        self.assertIn("made-up", s["note"])
        self.assertNotIn("secret", str(s))

    def test_documents_without_the_demo_mark_are_left_out(self):
        self.assertEqual(d.summarise(alerts(demo=False), ACCESS)["alerts"], [])

    def test_never_raises(self):
        def broken(path, body):
            raise OSError("down")
        for search in (broken, lambda p, b: None, lambda p, b: {"hits": None}):
            s = d.status(search)
            self.assertEqual((s["alerts"], s["demo"]), ([], True))
        self.assertFalse(d.status(broken)["available"])

    def test_score_feed_cases_and_notifications_do_not_read_it(self):
        for name in ("aggregator.py", "alert_stream.py", "notifier.py", "playbooks.py", "assessment_data.py"):
            self.assertIsNone(re.search(r"sentinel-db-|db_demo", (SRC / name).read_text(encoding="utf-8")), name)


if __name__ == "__main__":
    unittest.main()
