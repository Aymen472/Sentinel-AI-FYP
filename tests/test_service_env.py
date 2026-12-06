"""L3: per-service env files carry only the service's own account, never elastic's password."""
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from _paths import ROOT, load

mse = load("sentinel_make_service_env", ROOT / "scripts" / "make_service_env.py")

FAKE_MAIN = """ELASTIC_PASSWORD=superSecretElastic1
KIBANA_SYSTEM_PASSWORD=kbSecret2
KIBANA_ENCRYPTION_KEY=encKey3
SENTINEL_DASHBOARD_ES_USER=sentinel_dashboard
SENTINEL_DASHBOARD_ES_PASSWORD=dashSecret4
SENTINEL_COMPLIANCE_ES_USER=sentinel_compliance
SENTINEL_COMPLIANCE_ES_PASSWORD=compSecret5
SENTINEL_ML_ES_PASSWORD=mlSecret6
"""


class TestServiceEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.main = d / "main.env"
        self.main.write_text(FAKE_MAIN, encoding="utf-8")
        self.services = {
            "sentinel-dashboard": {"path": d / ".env.dashboard", "keys": list(mse.SERVICES["sentinel-dashboard"]["keys"])},
            "sentinel-compliance": {"path": d / ".env.compliance", "keys": list(mse.SERVICES["sentinel-compliance"]["keys"])},
        }
        self.patches = [mock.patch.object(mse, "MAIN_ENV", self.main), mock.patch.object(mse, "SERVICES", self.services),
                        mock.patch.object(mse, "ROOT", d)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def run_main(self, *argv):
        buf = io.StringIO()
        with mock.patch("sys.argv", ["make_service_env.py", *argv]), redirect_stdout(buf):
            rc = mse.main()
        return rc, buf.getvalue()

    def test_files_contain_only_own_account(self):
        rc, out = self.run_main()
        self.assertEqual(rc, 0)
        dash = self.services["sentinel-dashboard"]["path"].read_text(encoding="utf-8")
        comp = self.services["sentinel-compliance"]["path"].read_text(encoding="utf-8")
        for secret in ("superSecretElastic1", "kbSecret2", "encKey3", "mlSecret6"):
            self.assertNotIn(secret, dash)
            self.assertNotIn(secret, comp)
        self.assertIn("SENTINEL_DASHBOARD_ES_PASSWORD=dashSecret4", dash)
        self.assertNotIn("compSecret5", dash)
        self.assertIn("SENTINEL_COMPLIANCE_ES_PASSWORD=compSecret5", comp)
        self.assertNotIn("dashSecret4", comp)

    def test_values_never_printed(self):
        _rc, out = self.run_main()
        for secret in ("superSecretElastic1", "dashSecret4", "compSecret5"):
            self.assertNotIn(secret, out)
        self.assertIn("SENTINEL_DASHBOARD_ES_PASSWORD", out)

    def test_forbidden_keys_filtered_even_if_listed(self):
        self.services["sentinel-dashboard"]["keys"].append("ELASTIC_PASSWORD")
        self.run_main()
        self.assertNotIn("ELASTIC_PASSWORD", self.services["sentinel-dashboard"]["path"].read_text(encoding="utf-8"))

    def test_check_mode_detects_stale(self):
        self.assertEqual(self.run_main("--check")[0], 1)
        self.run_main()
        self.assertEqual(self.run_main("--check")[0], 0)

    def test_missing_account_is_an_error(self):
        self.main.write_text("ELASTIC_PASSWORD=x\n", encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.run_main()


if __name__ == "__main__":
    unittest.main()
