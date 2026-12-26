"""Unit tests for beacon_v2 features (synthetic flows only; no trained model, no network)."""
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import beacon_v2 as B2  # noqa: E402

T0 = pd.Timestamp("2026-12-26T10:00:00")


def flows(rows):
    return pd.DataFrame([{"Src IP": s, "Dst IP": d, "Dst Port": p, "Protocol": 6,
                          "Timestamp": (T0 + pd.Timedelta(seconds=float(t))).strftime("%d/%m/%Y %I:%M:%S %p"),
                          "Total Length of Fwd Packet": fb, "Total Length of Bwd Packet": bb,
                          "Total Fwd Packet": 2, "Total Bwd packets": 1, "Flow Duration": 1000}
                         for s, d, p, t, fb, bb in rows])


def chatty(n=200):  # sub-second contact to one controller, empty payload
    return [("10.0.0.5", "18.0.0.1", 8080, i * 0.5, 0, 0) for i in range(n)]


def browsing(n=60, seed=2):
    r = np.random.default_rng(seed)
    t = np.cumsum(r.exponential(25, n))
    return [("10.0.0.7", "93.0.0.%d" % (i % 7), 443, t[i], int(r.lognormal(7, 1.5)), int(r.lognormal(10, 2)))
            for i in range(n)]


class BeaconV2Features(unittest.TestCase):
    def feats(self, rows):
        return B2.features(B2.normalise(flows(rows)))

    def test_shape_and_names(self):
        F = self.feats(chatty(30) + browsing(30))
        self.assertEqual(len(F), 60)
        self.assertEqual(F.shape[1], 13 * len(B2.WINDOWS_S) + 1)
        for w in ("w5_", "w30_", "w120_"):
            self.assertTrue(any(c.startswith(w) for c in F.columns))
        self.assertIn("w120_persist", F.columns)

    def test_row_order_does_not_matter(self):
        rows = chatty(50) + browsing(40)
        a = self.feats(rows)
        perm = np.random.default_rng(7).permutation(len(rows))
        b = self.feats([rows[i] for i in perm])
        pd.testing.assert_frame_equal(a.iloc[perm].reset_index(drop=True), b.reset_index(drop=True), check_dtype=False)

    def test_chatty_channel_stands_out(self):
        F = self.feats(chatty(200) + browsing(60))
        bot, web = F.iloc[:200], F.iloc[200:]
        self.assertGreater(bot["w5_n"].median(), web["w5_n"].median())
        self.assertGreater(bot["w5_gap_le1"].median(), web["w5_gap_le1"].median())
        self.assertGreater(bot["w5_b_zero"].median(), web["w5_b_zero"].median())
        self.assertGreater(bot["w30_share"].median(), web["w30_share"].median())

    def test_host_max(self):
        nf = B2.normalise(flows(chatty(10) + browsing(10)))
        hm = B2.host_max(nf, np.r_[np.full(10, 0.9), np.full(10, 0.1)])
        self.assertAlmostEqual(float(hm["10.0.0.5"]), 0.9)
        self.assertAlmostEqual(float(hm["10.0.0.7"]), 0.1)


if __name__ == "__main__":
    unittest.main()
