"""The daily compliance check must not record a result while the database is still loading."""
import io
import json
import unittest
from unittest import mock

from _paths import ROOT, load

dc = load("sentinel_daily_compliance_check", ROOT / "scripts" / "daily_compliance_check.py")


class DailyCheckTest(unittest.TestCase):
    def ready(self, **health):
        body = {"platform_health": {"es_reachable": True, "kibana_reachable": True, "es_cluster_status": "green", **health}}
        with mock.patch.object(dc.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(body).encode())):
            return dc.database_ready()

    def test_ready_only_when_healthy(self):
        self.assertTrue(self.ready())
        self.assertFalse(self.ready(es_cluster_status="red"))
        self.assertFalse(self.ready(es_reachable=False))
        with mock.patch.object(dc.urllib.request, "urlopen", side_effect=OSError):
            self.assertFalse(dc.database_ready())

    def test_waits_then_runs(self):
        answers, slept = iter([False, False, True]), []
        self.assertTrue(dc.wait(lambda: next(answers), slept.append))
        self.assertEqual(len(slept), 2)

    def test_audit_is_not_started_when_never_ready(self):
        with mock.patch.object(dc, "wait", return_value=False), mock.patch.object(dc, "log"), mock.patch.object(dc.subprocess, "run") as run:
            self.assertEqual(dc.main(), 1)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
