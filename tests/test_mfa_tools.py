"""Unit tests for the L5 MFA helpers (no Docker needed: hashing is stubbed)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mfa"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import manage_users  # noqa: E402

try:
    import test_mfa as mfa_test  # needs urllib3
except ImportError:  # pragma: no cover
    mfa_test = None


class TotpTests(unittest.TestCase):
    @unittest.skipIf(mfa_test is None, "urllib3 not installed")
    def test_rfc6238_sha1_vectors(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32 of "12345678901234567890"
        self.assertEqual(mfa_test.totp(secret, 59), "287082")
        self.assertEqual(mfa_test.totp(secret, 1111111109), "081804")
        self.assertEqual(mfa_test.totp(secret, 1234567890), "005924")

    @unittest.skipIf(mfa_test is None, "urllib3 not installed")
    def test_denied_only_redirects_to_portal(self):
        class R:
            def __init__(self, status, loc=""):
                self.status, self.headers = status, {"Location": loc}
        self.assertTrue(mfa_test.denied(R(302, "https://auth.sentinel.lab/?rd=x")))
        self.assertTrue(mfa_test.denied(R(401)))
        self.assertFalse(mfa_test.denied(R(302, "https://soc.sentinel.lab/next")))
        self.assertFalse(mfa_test.denied(R(200)))


class ManageUsersTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.users = Path(self.tmp.name) / "users_database.yml"
        self.p1 = mock.patch.object(manage_users, "USERS", self.users)
        self.p2 = mock.patch.object(manage_users, "hash_password", side_effect=lambda pw: "$argon2id$v=19$stub")
        self.p1.start(); self.p2.start()

    def tearDown(self):
        self.p2.stop(); self.p1.stop(); self.tmp.cleanup()

    def test_placeholder_is_disabled_and_protected(self):
        manage_users.save_users(manage_users.ensure_placeholder(manage_users.load_users()))
        u = manage_users.load_users()["users"][manage_users.PLACEHOLDER]
        self.assertTrue(u["disabled"])
        self.assertFalse(manage_users.remove_user(manage_users.PLACEHOLDER))
        with self.assertRaises(ValueError):
            manage_users.add_user(manage_users.PLACEHOLDER, "x", "x@sentinel.lab", "a" * 16)

    def test_add_and_remove_store_hash_only(self):
        manage_users.add_user("analyst1", "Analyst", "a@sentinel.lab", "correct horse battery")
        raw = self.users.read_text(encoding="utf-8")
        self.assertNotIn("correct horse battery", raw)
        self.assertIn("$argon2id$", raw)
        self.assertTrue(manage_users.remove_user("analyst1"))
        users = json.loads(self.users.read_text(encoding="utf-8"))["users"]
        self.assertNotIn("analyst1", users)
        self.assertIn(manage_users.PLACEHOLDER, users)  # never left empty (Authelia refuses empty lists)

    def test_rejects_short_password_and_bad_name(self):
        with self.assertRaises(ValueError):
            manage_users.add_user("analyst1", "", "", "short")
        with self.assertRaises(ValueError):
            manage_users.add_user("Bad Name", "", "", "a" * 16)


class PosturePenaltyTextTests(unittest.TestCase):
    def test_penalty_reason_names_actual_controls(self):
        from _paths import aggregator
        from test_posture_and_triage import BASE
        agg = aggregator()
        p = agg.compute_posture(dict(BASE, non_comp_cnt=1, non_comp_ids=["X.TEST-01"]))
        self.assertEqual(p["total_penalty_points"], 5.0)
        self.assertIn("X.TEST-01", p["penalties"][0]["reason"])
        self.assertNotIn("PR.AA-03", p["penalties"][0]["reason"])
        self.assertEqual(agg.compute_posture(dict(BASE, non_comp_cnt=0))["penalties"], [])


if __name__ == "__main__":
    unittest.main()
