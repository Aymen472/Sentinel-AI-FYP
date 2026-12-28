"""Tests for host_window (R6 host-window features)."""
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import host_window as H  # noqa: E402


def _rows(flows):
    f = pd.DataFrame(flows, columns=["src", "dst", "dport", "proto", "t", "fb", "bb"])
    return H.endpoint_rows(f["src"], f["dst"], f["dport"], f["proto"], f["t"], f["fb"], f["bb"],
                           np.ones(len(f)), np.ones(len(f)), np.full(len(f), 1e6))


class HostWindowTest(unittest.TestCase):
    def test_local_endpoints_only_and_protocol0_dropped(self):
        r = _rows([("10.0.0.5", "8.8.8.8", 53, 17, 10, 50, 80),
                   ("10.0.0.5", "10.0.0.9", 445, 6, 20, 10, 10),
                   ("8.6.0.1", "8.0.6.4", 0, 0, 30, 0, 0)])
        self.assertEqual(sorted(r["host"]), ["10.0.0.5", "10.0.0.5", "10.0.0.9"])
        self.assertNotIn(2, set(r["flow"]))

    def test_extra_local_public_host(self):
        f = pd.DataFrame([("147.32.84.165", "8.8.8.8", 53, 17, 10, 50, 80)],
                         columns=["src", "dst", "dport", "proto", "t", "fb", "bb"])
        args = (f["src"], f["dst"], f["dport"], f["proto"], f["t"], f["fb"], f["bb"], np.ones(1), np.ones(1),
                np.full(1, 1e6))
        self.assertTrue(H.endpoint_rows(*args).empty)
        r = H.endpoint_rows(*args, extra_local={"147.32.84.165"})
        self.assertEqual(list(r["host"]), ["147.32.84.165"])
        self.assertEqual(float(r["out"].iloc[0]), 50.0)

    def test_shares_and_direction(self):
        r = _rows([("10.0.0.5", "8.8.8.8", 53, 17, 10, 50, 80), ("10.0.0.5", "1.1.1.1", 4444, 6, 20, 100, 0)])
        f = H.window_features(r).loc[("10.0.0.5", 0)]
        self.assertAlmostEqual(f["udp_share"], 0.5)
        self.assertAlmostEqual(f["dns_share"], 0.5)
        self.assertAlmostEqual(f["nonstd_share"], 0.5)
        self.assertAlmostEqual(f["public_share"], 1.0)
        self.assertAlmostEqual(f["log_out_in"], np.log1p(150) - np.log1p(80))

    def test_persistence_is_causal(self):
        flows = [("10.0.0.5", "1.2.3.4", 4444, 6, b * H.BIN_S + 1, 10, 10) for b in range(30)]
        f = H.window_features(_rows(flows))
        self.assertAlmostEqual(f.loc[("10.0.0.5", 0), "persist_max"], 1 / 24)
        self.assertAlmostEqual(f.loc[("10.0.0.5", 23), "persist_max"], 1.0)
        self.assertAlmostEqual(f.loc[("10.0.0.5", 0), "new_peer_share"], 1.0)
        self.assertAlmostEqual(f.loc[("10.0.0.5", 5), "new_peer_share"], 0.0)

    def test_flow_windows_takes_max_over_endpoints(self):
        r = _rows([("10.0.0.5", "10.0.0.9", 445, 6, 20, 10, 10)])
        score = pd.Series([0.2, 0.7], index=pd.MultiIndex.from_tuples([("10.0.0.5", 0), ("10.0.0.9", 0)]))
        self.assertAlmostEqual(H.flow_windows(r, 1, score)[0], 0.7)


if __name__ == "__main__":
    unittest.main()
