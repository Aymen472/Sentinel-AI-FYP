"""Unit tests for host_escalation (synthetic data only)."""
import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import host_escalation as E  # noqa: E402


class Escalation(unittest.TestCase):
    def test_needs_k_alerts_in_window(self):
        src = ["a"] * 6
        t = [0, 100, 200, 300, 400, 500]
        base = [1, 0, 1, 0, 0, 0]
        low = [1, 1, 1, 1, 1, 1]
        out, hosts = E.escalate(src, t, base, low, k=3)
        self.assertEqual(out.tolist(), [True, False, True, False, False, False])
        self.assertEqual(hosts, set())
        out, hosts = E.escalate(src, t, base, low, k=2)
        self.assertEqual(out.tolist(), [True, False, True, True, True, True])  # causal: t=100 stays unflagged
        self.assertEqual(hosts, {"a"})

    def test_low_threshold_and_hold(self):
        src = ["a"] * 5
        t = [0, 10, 20, 10 + E.HOLD_S - 1, 10 + E.HOLD_S + 5]  # escalated at t=10 until 10 + HOLD_S
        out, _ = E.escalate(src, t, [1, 1, 0, 0, 0], [1, 1, 0, 1, 1], k=2)
        self.assertEqual(out.tolist(), [True, True, False, True, False])

    def test_hosts_independent_and_order_free(self):
        src = np.array(["a", "b", "a", "b", "b"])
        t = np.array([0, 5, 10, 15, 20.0])
        base = np.array([1, 1, 1, 0, 0], bool)
        low = np.ones(5, bool)
        out, hosts = E.escalate(src, t, base, low, k=2)
        self.assertEqual(hosts, {"a"})
        self.assertEqual(out.tolist(), [True, True, True, False, False])
        p = np.array([4, 2, 0, 3, 1])
        out2, _ = E.escalate(src[p], t[p], base[p], low[p], k=2)
        self.assertEqual(out2.tolist(), out[p].tolist())

    def test_min_frac(self):
        src = ["a"] * 10
        t = list(range(0, 100, 10))
        base = [1, 1] + [0] * 8
        out, hosts = E.escalate(src, t, base, [1] * 10, k=2, min_frac=0.5)
        self.assertEqual(hosts, {"a"})  # 2 of 2 flows so far
        base = [0] * 8 + [1, 1]
        out, hosts = E.escalate(src, t, base, [1] * 10, k=2, min_frac=0.5)
        self.assertEqual(hosts, set())  # 2 of 10 flows

    def test_alt_evidence(self):
        src, t = ["a"] * 4, [0, 10, 20, 30]
        base, low = [1, 1, 0, 0], [1, 1, 1, 1]
        _, hosts = E.escalate(src, t, base, low, k=20)
        self.assertEqual(hosts, set())
        out, hosts = E.escalate(src, t, base, low, k=20, alt=[0, 1, 0, 0], k_alt=2)
        self.assertEqual(hosts, {"a"})
        self.assertEqual(out.tolist(), [True, True, True, True])


if __name__ == "__main__":
    unittest.main()
