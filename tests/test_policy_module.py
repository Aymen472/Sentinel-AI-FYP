"""Unit tests for the Organisation Policy Compliance Module (policy-module/src). No network, temp dirs only."""

import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "policy-module" / "src"))

import evaluator as E  # noqa: E402
import extractor as X  # noqa: E402
from rules import PolicyStore  # noqa: E402

try:
    import docx  # python-docx
    HAVE_DOCX = True
except Exception:  # pragma: no cover
    HAVE_DOCX = False

NOW = datetime(2026, 12, 12, 4, 0, tzinfo=timezone.utc)


def S(text, loc="paragraph 1"):
    return X.Sentence(text, loc, 0)


def make_docx(paragraphs):
    d = docx.Document()
    d.add_heading("Multi-Factor Authentication", level=1)
    for p in paragraphs:
        d.add_paragraph(p)
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def win_snapshot(**over):
    snap = {
        "collected_utc": (NOW - timedelta(days=1)).isoformat(), "host": "TESTHOST",
        "accounts": {"source": "net accounts", "min_password_length": 0, "max_password_age_days": 42,
                     "max_password_age_raw": "42", "lockout_threshold": 10, "lockout_threshold_raw": "10"},
        "antivirus": {"available": True, "antivirus_enabled": True, "realtime_protection_enabled": True,
                      "signature_last_updated": (NOW - timedelta(days=1)).isoformat()},
        "removable_media": {"start_value": 3, "usb_storage_blocked": False, "removable_storage_deny_all": None},
        "patching": {"pending_count": 1, "pending_critical_count": 0, "pending_important_count": 0,
                     "wu_last_search_success_utc": (NOW - timedelta(days=1)).isoformat(), "pending_updates": [],
                     "days_since_latest": 10},
        "screen_lock": {"screensaver_secure": False, "screensaver_timeout_seconds": None,
                        "machine_inactivity_limit_seconds": None},
        "backups": {"latest_snapshot_utc": (NOW - timedelta(days=5)).isoformat(), "scheduled_tasks": []},
    }
    for k, v in over.items():
        snap[k].update(v) if isinstance(v, dict) else snap.__setitem__(k, v)
    return snap


class ExtractorTests(unittest.TestCase):
    def one(self, text):
        rules = [r for r in X.extract_rules([S(text)])]
        self.assertTrue(rules, text)
        return rules[0]

    def test_measurable_patterns(self):
        cases = [
            ("Passwords must be at least 12 characters long.", "password.min_length", ">=", 12),
            ("User passwords shall expire every 90 days.", "password.max_age_days", "<=", 90),
            ("Passwords must be changed every 3 months.", "password.max_age_days", "<=", 90),
            ("Accounts must be locked after 5 consecutive failed login attempts.", "account.lockout_threshold", "<=", 5),
            ("Security logs must be retained for at least 1 year.", "logs.retention_days", ">=", 365),
            ("Daily backups of the SIEM data must be performed.", "backup.frequency_days", "<=", 1),
            ("Backup copies must be kept off-site.", "backup.offsite", "==", True),
            ("Data in transit must be encrypted using TLS 1.2 or higher.", "encryption.in_transit", ">=", 1.2),
            ("Workstations shall lock automatically after 15 minutes of inactivity.", "session.idle_timeout_minutes", "<=", 15),
            ("Privileged access rights must be reviewed quarterly.", "access_review.period_days", "<=", 90),
            ("Critical security patches must be installed within 14 days of release.", "patching.critical_days", "<=", 14),
            ("The use of USB removable storage devices is prohibited.", "removable_media.blocked", "==", True),
            ("Anti-malware software must be installed on all endpoints.", "antivirus.enabled", "==", True),
        ]
        for text, param, op, val in cases:
            r = self.one(text)
            self.assertEqual((r["parameter"], r["operator"], r["value"]), (param, op, val), text)
            self.assertTrue(r["mapping"]["nist_csf"] and r["mapping"]["iso27001"], text)
            self.assertEqual(r["source_text"], text)

    def test_mfa_scope(self):
        self.assertEqual(self.one("MFA is required for all remote access to SOC web applications.")["scope"], "remote")
        self.assertEqual(self.one("MFA must be enabled for all administrator accounts.")["scope"], "admin")
        r = self.one("Multi-factor authentication must be used.")
        self.assertEqual(r["scope"], "all")
        self.assertLess(r["confidence"], 0.9)  # scope was assumed

    def test_vague_requirement_becomes_manual_and_prose_is_ignored(self):
        r = self.one("Security incidents must be reported promptly to the SOC.")
        self.assertEqual(r["parameter"], "manual")
        self.assertEqual(X.extract_rules([S("This policy describes how Sentinel Lab works today.")]), [])

    @unittest.skipUnless(HAVE_DOCX, "python-docx not installed")
    def test_docx_roundtrip_skips_headings(self):
        data = make_docx(["Passwords must be at least 12 characters long.", "Incidents must be reported."])
        self.assertEqual(X.check_upload("p.docx", data), "docx")
        sents, meta = X.extract_sentences("docx", data)
        rules = X.extract_rules(sents)
        self.assertEqual([r["parameter"] for r in rules], ["password.min_length", "manual"])
        self.assertEqual(rules[0]["location"], "paragraph 2")  # heading is paragraph 1

    def test_upload_validation(self):
        with self.assertRaises(X.PolicyInputError):
            X.check_upload("p.exe", b"MZ....")
        with self.assertRaises(X.PolicyInputError):
            X.check_upload("p.pdf", b"PK\x03\x04 not a pdf")
        with self.assertRaises(X.PolicyInputError):
            X.check_upload("p.docx", b"%PDF-1.7 not a docx")
        with self.assertRaises(X.PolicyInputError):
            X.check_upload("p.pdf", b"%PDF-" + b"0" * X.MAX_BYTES)
        with self.assertRaises(X.PolicyInputError):
            X.check_upload("p.docx", b"")


class StoreTests(unittest.TestCase):
    @unittest.skipUnless(HAVE_DOCX, "python-docx not installed")
    def test_lifecycle_history_and_audit(self):
        with tempfile.TemporaryDirectory() as d:
            st = PolicyStore(Path(d))
            data = make_docx(["Passwords must be at least 12 characters long.",
                              "Accounts must be locked after 5 failed login attempts."])
            out = st.ingest("policy.docx", data, "alice")
            self.assertFalse(out["duplicate"])
            ids = [r["id"] for r in out["rules"]]
            self.assertTrue(all(r["status"] == "proposed" for r in out["rules"]))
            self.assertTrue(st.ingest("policy.docx", data, "alice")["duplicate"])
            st.review(ids[0], "confirm", "alice")
            r = st.review(ids[1], "edit", "bob", {"value": "3"}, note="stricter")
            self.assertEqual((r["status"], r["value"]), ("edited", 3))
            self.assertEqual(r["history"][-1]["by"], "bob")
            with self.assertRaises(ValueError):
                st.review(ids[1], "edit", "bob", {"operator": "!="})
            with self.assertRaises(KeyError):
                st.review("nope", "confirm", "bob")
            act = st.active()
            self.assertEqual(act["counts"]["confirmed"], 1)
            self.assertEqual(act["counts"]["edited"], 1)
            audit = [json.loads(l) for l in (Path(d) / "policy_audit.jsonl").read_text().splitlines()]
            self.assertEqual([a["event"] for a in audit].count("policy_rule_review"), 2)
            self.assertTrue((Path(d) / "uploads").is_dir())


class SampleFlagTests(unittest.TestCase):
    def test_empty_store_shows_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            st = PolicyStore(Path(d))
            act = st.active()
            self.assertIsNone(act["document"])
            self.assertEqual(act["rules"], [])
            self.assertFalse(act["sample"])
            self.assertIsNone(st.results_for_active())

    @unittest.skipUnless(HAVE_DOCX, "python-docx not installed")
    def test_sample_flag_and_results_follow_active_document(self):
        with tempfile.TemporaryDirectory() as d:
            st = PolicyStore(Path(d))
            demo = st.ingest("sample.docx", make_docx(["Passwords must be at least 12 characters long."]), "alice", sample=True)
            self.assertTrue(demo["document"]["sample"])
            self.assertTrue(st.active()["sample"])
            st.save_results({"document": {"id": demo["document"]["id"]}, "results": [], "counts": {},
                             "evaluated_utc": "2026-12-16T00:00:00Z"})
            self.assertTrue(st.results_for_active()["sample"])
            real = st.ingest("ours.docx", make_docx(["Accounts must be locked after 5 failed login attempts."]), "alice")
            self.assertFalse(real["document"]["sample"])
            self.assertFalse(st.active()["sample"])
            self.assertIsNone(st.results_for_active())  # demo results are never shown for the real policy
            audit = [json.loads(l) for l in (Path(d) / "policy_audit.jsonl").read_text().splitlines()]
            self.assertEqual([a.get("sample") for a in audit if a["event"] == "policy_upload"], [True, False])


class EvaluatorTests(unittest.TestCase):
    def ctx(self, d, snap=None, es=None, **files):
        d = Path(d)
        (d / "p7").mkdir()
        (d / "p5").mkdir()
        if snap is not None:
            (d / "win.json").write_text(json.dumps(snap))
        for name, obj in files.items():
            (d / "p7" / f"{name}.json").write_text(json.dumps(obj))
        (d / "authelia.yml").write_text(
            "access_control:\n  default_policy: 'deny'\n  rules:\n    - domain:\n        - 'soc.sentinel.lab'\n"
            "      policy: 'two_factor'\n\nsession:\n  name: 'x'\n  inactivity: '15m'\n\nregulation:\n  max_retries: 5\n")
        return E.EvidenceContext(windows_policy=d / "win.json", authelia_config=d / "authelia.yml",
                                 phase7_reports=d / "p7", phase5_reports=d / "p5", es_get=es, now=NOW)

    def rule(self, param, op, val, scope=None, status="confirmed"):
        return {"id": f"R-{param}", "parameter": param, "operator": op, "value": val, "unit": "", "scope": scope,
                "status": status, "category": "x", "mapping": {}}

    def test_windows_checks_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot())
            self.assertEqual(E.evaluate_rule(c, self.rule("password.min_length", ">=", 12))["status"], "Fail")
            self.assertEqual(E.evaluate_rule(c, self.rule("password.max_age_days", "<=", 90))["status"], "Pass")
            self.assertEqual(E.evaluate_rule(c, self.rule("account.lockout_threshold", "<=", 5))["status"], "Fail")
            self.assertEqual(E.evaluate_rule(c, self.rule("antivirus.enabled", "==", True))["status"], "Pass")
            self.assertEqual(E.evaluate_rule(c, self.rule("removable_media.blocked", "==", True))["status"], "Fail")
            self.assertEqual(E.evaluate_rule(c, self.rule("patching.critical_days", "<=", 14))["status"], "Pass")
            self.assertEqual(E.evaluate_rule(c, self.rule("backup.frequency_days", "<=", 1))["status"], "Fail")
            s = E.evaluate_rule(c, self.rule("session.idle_timeout_minutes", "<=", 15))
            self.assertEqual(s["status"], "Fail")  # web OK, workstation has no lock
            self.assertIn("meets 15 min", s["evidence"])

    def test_lockout_zero_means_never_and_unlimited_age(self):
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(accounts={"lockout_threshold": 0, "lockout_threshold_raw": "Never",
                                                   "max_password_age_raw": "Unlimited", "max_password_age_days": None}))
            self.assertEqual(E.evaluate_rule(c, self.rule("account.lockout_threshold", "<=", 10))["status"], "Fail")
            self.assertEqual(E.evaluate_rule(c, self.rule("password.max_age_days", "<=", 365))["status"], "Fail")

    def test_missing_or_stale_evidence_is_not_evidenced(self):
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, None)
            for p, op, v in (("password.min_length", ">=", 8), ("mfa.required", "==", True),
                             ("backup.offsite", "==", True), ("logs.retention_days", ">=", 90)):
                self.assertEqual(E.evaluate_rule(c, self.rule(p, op, v, "remote"))["status"], "Not evidenced", p)
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(collected_utc=(NOW - timedelta(days=40)).isoformat()))
            self.assertEqual(E.evaluate_rule(c, self.rule("password.min_length", ">=", 8))["status"], "Not evidenced")

    def test_mfa_scope_and_reports(self):
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(),
                         mfa_web_access_test_20261206T000000Z={"verdict": "PASS", "generated_utc": "2026-12-06T00:00:00+00:00",
                                                               "not_covered": ["Windows logon"]},
                         offhost_backup_20261206T000000Z={"verdict": "VERIFIED", "mismatch_count": 0, "missing_count": 0,
                                                          "generated_utc": "2026-12-06T00:00:00Z"})
            self.assertEqual(E.evaluate_rule(c, self.rule("mfa.required", "==", True, "remote"))["status"], "Pass")
            adm = E.evaluate_rule(c, self.rule("mfa.required", "==", True, "admin"))
            self.assertEqual(adm["status"], "Fail")
            self.assertIn("Windows logon", adm["evidence"])
            self.assertEqual(E.evaluate_rule(c, self.rule("backup.offsite", "==", True))["status"], "Pass")

    def test_log_retention_from_es_settings(self):
        old = int((NOW - timedelta(days=100)).timestamp() * 1000)
        new = int((NOW - timedelta(days=2)).timestamp() * 1000)
        body = {"sentinel-a": {"settings": {"index.creation_date": str(old)}},
                "sentinel-b": {"settings": {"index.creation_date": str(new)}}}
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(), es=lambda p: (200, body))
            self.assertEqual(E.evaluate_rule(c, self.rule("logs.retention_days", ">=", 90))["status"], "Pass")
            self.assertEqual(E.evaluate_rule(c, self.rule("logs.retention_days", ">=", 365))["status"], "Not evidenced")

    def test_log_retention_reads_live_ilm_policy(self):
        old = int((NOW - timedelta(days=100)).timestamp() * 1000)
        settings = {"sentinel-a": {"settings": {"index.creation_date": str(old), "index.lifecycle.name": "keep"}}}

        def es_factory(phases, code=200):
            def es(p):
                if p.startswith("_ilm/policy/"):
                    return code, {"keep": {"policy": {"phases": phases}}}
                return 200, settings
            return es
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(), es=es_factory({"hot": {"actions": {}}}))
            r = E.evaluate_rule(c, self.rule("logs.retention_days", ">=", 90))
            self.assertEqual(r["status"], "Pass")
            self.assertIn("no delete phase", r["evidence"])
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(), es=es_factory({"hot": {}, "delete": {"min_age": "30d", "actions": {"delete": {}}}}))
            self.assertEqual(E.evaluate_rule(c, self.rule("logs.retention_days", ">=", 90))["status"], "Fail")
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(), es=es_factory({"hot": {}, "delete": {"min_age": "365d"}}))
            self.assertEqual(E.evaluate_rule(c, self.rule("logs.retention_days", ">=", 90))["status"], "Pass")
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot(), es=es_factory({}, code=403))
            self.assertEqual(E.evaluate_rule(c, self.rule("logs.retention_days", ">=", 90))["status"], "Not evidenced")

    def test_only_confirmed_rules_are_evaluated(self):
        with tempfile.TemporaryDirectory() as d:
            c = self.ctx(d, win_snapshot())
            rules = [self.rule("password.min_length", ">=", 8, status="proposed"),
                     self.rule("antivirus.enabled", "==", True, status="rejected"),
                     dict(self.rule("manual", "manual", None), id="R-m"),
                     self.rule("password.max_age_days", "<=", 90, status="edited")]
            res = E.evaluate(c, None, rules)
            self.assertEqual(res["rules_evaluated"], 2)
            self.assertEqual(res["rules_not_evaluated"], {"proposed": 1, "rejected": 1})
            self.assertEqual(res["counts"], {"Pass": 1, "Fail": 0, "Not evidenced": 0, "Manual": 1})
            self.assertIn("separate from the Phase 5", res["label"])

    def test_check_error_never_passes(self):
        with tempfile.TemporaryDirectory() as d:
            def boom(p):
                raise RuntimeError("es down")
            c = self.ctx(d, win_snapshot(), es=boom)
            self.assertEqual(E.evaluate_rule(c, self.rule("logs.retention_days", ">=", 1))["status"], "Not evidenced")


if __name__ == "__main__":
    unittest.main()
