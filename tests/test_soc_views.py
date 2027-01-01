"""Settings, activity log, report history and evidence per computer (phase-6 soc_views.py). Read-only, no database needed."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase-6" / "src"))
import soc_views as sv  # noqa: E402

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ALL = {k: 5 for k, _, _, f, _, _ in sv.EVIDENCE if f}


class TestEvidence(unittest.TestCase):
    def results(self, counts=ALL, minutes=1):
        host = {"host": "PC-ONE", "latest_timestamp": (NOW - timedelta(minutes=minutes)).isoformat()}
        got = sv.endpoint_evidence([host], {"PC-ONE": counts}, NOW)["controls"]
        return {e[0]: c["results"][0] for e, c in zip(sv.EVIDENCE, got)}

    def test_only_real_events_count_as_met(self):
        got = self.results()
        self.assertEqual({k for k, r in got.items() if r["status"] == "met"}, set(ALL))
        self.assertEqual((got["disk"]["status"], got["updates"]["status"]), ("not_assessed", "not_assessed"))

    def test_silent_log_is_a_gap_but_a_rare_event_is_not(self):
        got = self.results({**ALL, "programs": 0, "files": 0})
        self.assertEqual((got["programs"]["status"], got["files"]["status"]), ("gap", "not_assessed"))

    def test_old_computer_is_not_assessed_and_says_why(self):
        got = self.results(minutes=36 * 24 * 60)
        self.assertEqual({r["status"] for r in got.values()}, {"not_assessed"})
        self.assertIn("36 days", got["logs"]["reason"])
        self.assertEqual(self.results(minutes=60)["logs"]["status"], "partial")

    def test_no_answer_is_an_error_not_a_gap(self):
        for answer in (None, {}):
            with self.assertRaises(RuntimeError):
                sv.evidence_counts(lambda p, b, a=answer: a)

    def test_coverage_counts_what_is_not_assessed(self):
        got = sv.coverage({"framework_scores": {"ISO/IEC 27001:2022": {"assessed_controls": 10}, "NIST CSF 2.0": {"assessed_controls": 19}}})
        self.assertEqual([(c["size"], c["checked"], c["not_assessed"]) for c in got], [(93, 10, 83), (106, 19, 87)])


class TestFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_activity_leaves_out_addresses_and_marks_refusals(self):
        rows = [{"updated_utc": "2026-12-26T10:00:00+00:00", "event": "triage_change", "result": "success", "http_status": 200, "status": "resolved", "analyst": "Ali",
                 "client_ip": "10.9.8.7", "client": "10.9.8.7", "alert_id": "x", "note": "checked"},
                {"ts_utc": "2026-12-26T11:00:00+00:00", "event": "triage_attempt", "result": "rejected_invalid_token", "http_status": 401, "client_ip": "10.9.8.7"}]
        (self.dir / "alert_triage_audit.jsonl").write_text("\n".join(map(json.dumps, rows)) + "\nnot json\n")
        got = sv.activity(self.dir, None)["entries"]
        self.assertEqual([(e["ok"], e["who"], e["what"]) for e in got], [(False, "", "Alert review"), (True, "Ali", "Alert review saved: resolved")])
        self.assertNotIn("10.9.8.7", json.dumps(got))

    def test_automatic_entries_do_not_push_people_out(self):
        (self.dir / "cases_audit.jsonl").write_text("\n".join(json.dumps({"ts_utc": f"2026-12-26T12:00:{i:02d}", "event": "case_appended", "by": "sentinel-ai"}) for i in range(60)))
        (self.dir / "alert_triage_audit.jsonl").write_text(json.dumps({"updated_utc": "2026-12-01", "event": "triage_change", "status": "open", "analyst": "Ali"}))
        got = sv.activity(self.dir, None, limit=60)["entries"]
        self.assertEqual((sum(e["auto"] for e in got), sum(not e["auto"] for e in got)), (50, 1))

    def test_only_report_files_can_be_downloaded(self):
        reports, name = self.dir / "r", "SAI-AR-20261226-151810-24H-753C5F"
        reports.mkdir()
        (reports / f"{name}.pdf").write_bytes(b"%PDF")
        (reports / "secret.pdf").write_bytes(b"x")
        (self.dir / "SAI-AR-1.pdf").write_bytes(b"x")
        self.assertIsNotNone(sv.report_file(reports, name))
        for bad in ("secret", "../secret", "../SAI-AR-1", "SAI-AR-../secret", "SAI-AR-1/../../secret", "SAI-AR-1%2f..", name + "\n", name + "\x00", "", name + ".pdf"):
            self.assertIsNone(sv.report_file(reports, bad), bad)
        try:
            os.symlink(self.dir / "SAI-AR-1.pdf", reports / "SAI-AR-2.pdf")
        except OSError:
            pass  # Windows allows links only with extra rights
        self.assertIsNone(sv.report_file(reports, "SAI-AR-2"))
        self.assertEqual([r["range"] for r in sv.report_history(reports)["reports"] if r["id"] == name], ["Last 24 hours"])

    def test_settings_hold_no_secret_and_show_rule_state(self):
        rules = self.dir / "network_rules.json"
        rules.write_text(json.dumps({"enabled": True, "rules": {"port_scan": {"count": 15, "seconds": 60}, "arp_sweep": {"enabled": False, "count": 30, "seconds": 60}}}))
        got = sv.settings(rules, {}, analysts=1, notifier={"mode": "dry-run", "password": "hunter2"}, playbooks=5, ai={"cloud_label": None, "key": "abc123"}, now=NOW)
        self.assertEqual([r["on"] for r in got["rules"]], [True, False])
        self.assertNotIn("hunter2", json.dumps(got))
        self.assertNotIn("abc123", json.dumps(got))


if __name__ == "__main__":
    unittest.main()
