"""Keep-alive runner for the Phase 3 services (no real service is started)."""
import unittest
from unittest import mock

from _paths import ROOT, load

rs = load("sentinel_p3_run_services", ROOT / "phase-3" / "sentinel-ai-inference" / "run_services.py")


class Child:
    def __init__(self, code=None):
        self.returncode, self.pid = code, 1

    def poll(self):
        return self.returncode


class RunServicesTest(unittest.TestCase):
    def round(self, children, open_ports=(), api_ready=False):
        with mock.patch.object(rs, "port_open", lambda p: p in open_ports), \
                mock.patch.object(rs, "ready", lambda p: api_ready), mock.patch.object(rs, "log"), \
                mock.patch.object(rs, "start", side_effect=lambda n: Child()) as start:
            rs.check(children)
        return [c.args[0] for c in start.call_args_list]

    def test_receiver_waits_for_the_ai(self):
        self.assertEqual(self.round({}), ["api"])
        self.assertEqual(self.round({"api": Child()}, api_ready=True), ["receiver"])

    def test_stopped_service_is_started_again(self):
        self.assertEqual(self.round({"api": Child(1), "receiver": Child()}), ["api"])

    def test_copy_started_by_hand_is_left_alone(self):
        self.assertEqual(self.round({}, open_ports=(8000, 8001), api_ready=True), [])


if __name__ == "__main__":
    unittest.main()
