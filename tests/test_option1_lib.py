"""Phase 2 research (Option 1): robust features, balanced weights, fused thresholds, normaliser, Wilson interval."""
import unittest

import numpy as np

from _paths import ROOT, load

L = load("sentinel_p2_option1_lib", ROOT / "phase-2" / "sentinel-ai-ml" / "option1_lib.py")


class TestFeatures(unittest.TestCase):
    def test_safe_ratio_zero_denominator(self):
        np.testing.assert_array_equal(L.safe_ratio([1, 2, 3], [0, 4, np.inf]), [0.0, 0.5, 0.0])

    def test_compute_features_derived_and_indicator(self):
        raw = {"Total Fwd Packets": np.array([3.0, 0.0]), "Total Backward Packets": np.array([1.0, 0.0]),
               "Total Length of Fwd Packets": np.array([300.0, 0.0])}
        X = L.compute_features(raw, ["r_fwd_pkt_share", "r_fwd_bytes_per_pkt", "i_fwd_zero_payload",
                                     "Total Fwd Packets"])
        np.testing.assert_allclose(X, [[0.75, 100.0, 0.0, 3.0], [0.0, 0.0, 1.0, 0.0]])
        self.assertEqual(X.dtype, np.float32)

    def test_no_excluded_feature_is_a_candidate(self):
        excluded = {f for v in L.EXCLUDED_CATEGORIES.values() for f in v}
        cands = L.RAW_CANDIDATES + list(L.DERIVED) + list(L.INDICATORS)
        self.assertFalse(excluded & set(L.raw_columns_needed(cands)))

    def test_ks_distance(self):
        a = np.arange(100.0)
        self.assertEqual(L.ks_distance(a, a), 0.0)
        self.assertEqual(L.ks_distance(a, a + 1000), 1.0)
        self.assertAlmostEqual(L.ks_distance([0, 0, 1, 1], [0, 1, 1, 1]), 0.25)

    def test_select_robust_rule_and_top_up(self):
        stats = {"a": {"ks_extractor": 0.1, "ks_year": 0.1}, "b": {"ks_extractor": 0.5, "ks_year": 0.1},
                 "c": {"ks_extractor": 0.1, "ks_year": 0.9}, "d": {"ks_extractor": 0.0, "ks_year": 0.0, "degenerate": True}}
        sel, why = L.select_robust(stats, 0.25, 0.3, min_features=1)
        self.assertEqual(sel, ["a"])
        self.assertTrue(why["b"].startswith("dropped"))
        self.assertIn("constant", why["d"])
        sel2, _ = L.select_robust(stats, 0.25, 0.3, min_features=2)
        self.assertEqual(sel2, ["a", "b"])  # b has the smaller max(ks); degenerate d is never used


class TestWeights(unittest.TestCase):
    def test_balanced_weights_equal_shares(self):
        ds = np.array(["17"] * 6 + ["18"] * 4)
        day = np.array(["m", "m", "m", "t", "t", "t", "x", "x", "x", "x"])
        y = np.array([0, 0, 0, 0, 1, 1, 0, 1, 1, 1])
        lab = np.array(["B", "B", "B", "B", "P", "Q", "B", "H", "H", "L"])
        w = L.balanced_weights(ds, day, y, lab)
        self.assertAlmostEqual(w.mean(), 1.0)
        self.assertAlmostEqual(w[y == 0].sum(), w[y == 1].sum())
        # dataset 18's single day holds half of all attack weight; its two labels H and L are equal in total
        self.assertAlmostEqual(w[(ds == "18") & (y == 1)].sum(), w[y == 1].sum() / 2)
        self.assertAlmostEqual(w[lab == "H"].sum(), w[lab == "L"].sum())
        self.assertAlmostEqual(w[lab == "P"].sum(), w[lab == "Q"].sum())

    def test_day_equal_weights(self):
        w = L.day_equal_weights(["a", "a", "a", "b"])
        self.assertAlmostEqual(w[:3].sum(), w[3])


class TestThresholds(unittest.TestCase):
    def test_weighted_threshold_matches_unweighted_rule(self):
        s = np.arange(1000.0)
        for fpr in (0.0, 0.01, 0.05):
            t = L.weighted_threshold_at_fpr(s, np.ones_like(s), fpr)
            self.assertLessEqual((s >= t).mean(), fpr)
            self.assertGreater((s >= t - 1).mean(), fpr)  # tight

    def test_weighted_threshold_uses_weights(self):
        s = np.array([1.0, 2.0, 3.0])
        # top row carries 60% of the weight -> at 50% FPR nothing may fire
        t = L.weighted_threshold_at_fpr(s, np.array([0.2, 0.2, 0.6]), 0.5)
        self.assertGreater(t, 3.0)
        t = L.weighted_threshold_at_fpr(s, np.array([0.6, 0.2, 0.2]), 0.5)
        self.assertTrue(2.0 < t <= 2.0 + 1e-9 or (s >= t).sum() == 2)

    def test_ties_never_exceed_budget(self):
        s = np.array([5.0] * 10 + list(range(90)))
        t = L.weighted_threshold_at_fpr(s, np.ones_like(s), 0.05)
        self.assertLessEqual((s >= t).mean(), 0.05)

    def test_fused_budget_respected(self):
        rng = np.random.default_rng(0)
        sup, anom = rng.random(5000), rng.random(5000)
        w = rng.random(5000) + 0.1
        ts, ta = L.fused_thresholds(sup, anom, w, 0.05, 0.01)
        wn = w / w.sum()
        self.assertLessEqual(wn[anom >= ta].sum(), 0.01 + 1e-12)
        self.assertLessEqual(wn[(sup >= ts) | (anom >= ta)].sum(), 0.05 + 1e-12)
        self.assertGreater(wn[(sup >= ts - 1e-3) | (anom >= ta)].sum(), 0.04)

    def test_fused_without_anomaly(self):
        s = np.arange(100.0)
        ts, ta = L.fused_thresholds(s, None, np.ones(100), 0.05)
        self.assertIsNone(ta)
        self.assertEqual((s >= ts).sum(), 5)


class TestNormAndStats(unittest.TestCase):
    def test_robust_norm_fits_given_rows_only(self):
        ben = np.array([[0.0], [np.e - 1], [np.e ** 2 - 1]])
        n = L.RobustNorm().fit(ben)
        self.assertAlmostEqual(float(n.med[0]), 1.0)
        z = n(np.array([[np.e - 1]]))
        self.assertAlmostEqual(float(z[0, 0]), 0.0, places=6)

    def test_wilson(self):
        lo, hi = L.wilson_interval(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertTrue(0.25 < hi < 0.35)
        self.assertEqual(L.wilson_interval(0, 0), (None, None))

    def test_adaptation_split_benign_only_and_disjoint(self):
        ben = np.arange(10, 110)
        c, r = L.adaptation_split(ben, 0.05, np.random.default_rng(1))
        self.assertEqual(len(c), 5)
        self.assertFalse(set(c) & set(r))
        self.assertEqual(set(c) | set(r), set(ben))
        c1, _ = L.adaptation_split(np.arange(7), 0.01, np.random.default_rng(1))
        self.assertEqual(len(c1), 1)


if __name__ == "__main__":
    unittest.main()
