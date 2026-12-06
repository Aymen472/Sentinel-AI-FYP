"""L1: per-analyst triage tokens (hash-only storage, constant-time auth, fail-closed, full audit)."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from _paths import ROOT, load

auth = load("sentinel_p6_analyst_auth", ROOT / "phase-6" / "src" / "analyst_auth.py", add_dir_to_path=True)


class TestAnalystTokens(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.file = Path(self.tmp.name) / "analysts.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_stores_only_salted_hash(self):
        token, rec = auth.create_analyst("Test Analyst", self.file)
        raw = self.file.read_text(encoding="utf-8")
        self.assertNotIn(token, raw)
        self.assertNotIn(token.split("_", 2)[2], raw)
        self.assertTrue(token.startswith("sat_" + rec["token_id"] + "_"))
        self.assertEqual(len(bytes.fromhex(rec["salt"])), 16)
        token2, rec2 = auth.create_analyst("Second Analyst", self.file)
        self.assertNotEqual(rec["salt"], rec2["salt"])
        self.assertEqual(len(auth.load_analysts(self.file)), 2)

    def test_authenticate_valid_wrong_malformed(self):
        token, _ = auth.create_analyst("Alice SOC", self.file)
        rows = auth.load_analysts(self.file)
        self.assertEqual(auth.authenticate(token, rows), "Alice SOC")
        self.assertEqual(auth.authenticate("  " + token + " ", rows), "Alice SOC")
        self.assertIsNone(auth.authenticate(token[:-1] + ("A" if token[-1] != "A" else "B"), rows))
        self.assertIsNone(auth.authenticate("", rows))
        self.assertIsNone(auth.authenticate(None, rows))
        self.assertIsNone(auth.authenticate("not-a-token", rows))
        self.assertIsNone(auth.authenticate("sat_000000000000_" + "x" * 43, rows))

    def test_token_of_one_analyst_cannot_impersonate_another(self):
        t1, _ = auth.create_analyst("Alice SOC", self.file)
        _t2, r2 = auth.create_analyst("Bob SOC", self.file)
        rows = auth.load_analysts(self.file)
        forged = "sat_" + r2["token_id"] + "_" + t1.split("_", 2)[2]
        self.assertIsNone(auth.authenticate(forged, rows))

    def test_revoked_token_rejected(self):
        token, rec = auth.create_analyst("Alice SOC", self.file)
        self.assertTrue(auth.revoke_analyst(rec["token_id"], self.file))
        self.assertIsNone(auth.authenticate(token, auth.load_analysts(self.file)))
        self.assertEqual(auth.active_analysts(self.file), [])

    def test_fail_closed_when_missing_or_corrupt(self):
        self.assertEqual(auth.active_analysts(self.file), [])
        self.file.write_text("{not json", encoding="utf-8")
        self.assertEqual(auth.active_analysts(self.file), [])

    def test_name_validation(self):
        for bad in ("", "x", "<script>", "a" * 70, "name\nnewline"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    auth.create_analyst(bad, self.file)

    def test_audit_attempt_appends_and_never_logs_token(self):
        d = Path(self.tmp.name)
        auth.audit_attempt(d, result="rejected_invalid_token", http_status=401, analyst="", client_ip="10.0.0.5")
        auth.audit_attempt(d, result="success", http_status=200, analyst="Alice", client_ip="10.0.0.5")
        lines = [json.loads(x) for x in (d / "alert_triage_audit.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([x["result"] for x in lines], ["rejected_invalid_token", "success"])
        self.assertTrue(all("client_ip" in x and "analyst" in x for x in lines))


class TestTriageEndpoint(unittest.TestCase):
    """Drives the real DashboardHandler over HTTP with a stubbed snapshot refresh (no ES needed)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.analysts = cls.dir / "analysts.json"
        os.environ["SENTINEL_ANALYSTS_FILE"] = str(cls.analysts)
        cls.app = load("sentinel_p6_app", ROOT / "phase-6" / "src" / "app.py", add_dir_to_path=True)
        cls.app.REPORTS_DIR = cls.dir / "reports"
        cls._stub = {"executive_summary": {"unified_posture": {"overall_score": 1.0}},
                     "platform_health": {"es_reachable": True, "kibana_reachable": True},
                     "metadata": {"generated_utc": "stub"}}
        cls._orig_refresh = cls.app.refresh_and_generate
        cls.app.refresh_and_generate = lambda: cls._stub
        if hasattr(cls.app, "_REFRESHER"):
            cls.app._REFRESHER._build = lambda: cls._stub
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.app.DashboardHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.app.refresh_and_generate = cls._orig_refresh
        os.environ.pop("SENTINEL_ANALYSTS_FILE", None)
        cls.tmp.cleanup()

    def post(self, body, token=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/alerts/triage",
                                     data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        if token is not None:
            req.add_header("X-Sentinel-Token", token)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def audit(self):
        p = self.app.REPORTS_DIR / "alert_triage_audit.jsonl"
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []

    def test_endpoint_flow(self):
        body = {"alert_id": "unit-test-alert", "status": "resolved", "note": "lab replay traffic verified", "analyst": "Spoofed Name"}
        # 1. no analysts configured -> fail-closed
        code, js = self.post(body, token="anything")
        self.assertEqual(code, 503)
        self.assertIn("no analyst tokens", js["error"])
        token, _ = auth.create_analyst("Unit Tester", self.analysts)
        # 2. missing / wrong token -> 401
        self.assertEqual(self.post(body)[0], 401)
        self.assertEqual(self.post(body, token="sat_000000000000_" + "y" * 43)[0], 401)
        # 3. valid token, short note -> 400
        code, js = self.post(dict(body, note="short"), token=token)
        self.assertEqual(code, 400)
        # 4. valid token, good note -> 200; analyst comes from the token, not from the body
        code, js = self.post(body, token=token)
        self.assertEqual(code, 200)
        self.assertEqual(js["analyst"], "Unit Tester")
        state = json.loads((self.app.REPORTS_DIR / "alert_triage_state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["unit-test-alert"]["analyst"], "Unit Tester")
        results = [(a.get("result"), a.get("http_status")) for a in self.audit()]
        self.assertEqual(results, [
            ("refused_no_analysts_configured", 503),
            ("rejected_missing_token", 401),
            ("rejected_invalid_token", 401),
            ("rejected_validation", 400),
            ("success", 200),
        ])
        self.assertTrue(all(a.get("client_ip") == "127.0.0.1" for a in self.audit()))
        self.assertNotIn(token, (self.app.REPORTS_DIR / "alert_triage_audit.jsonl").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
