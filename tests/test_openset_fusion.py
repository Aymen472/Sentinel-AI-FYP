"""Phase 2 research: open-set fusion logic (supervised OR anomaly, routed as known / unknown-suspicious)."""
import unittest

import numpy as np

from _paths import ROOT, load

fusion = load("sentinel_p2_openset_fusion", ROOT / "phase-2" / "sentinel-ai-ml" / "openset_fusion.py")


class TestThreshold(unittest.TestCase):
    def test_threshold_respects_fpr_budget(self):
        benign = np.arange(1000, dtype=float)
        for budget in (0.0, 0.01, 0.02, 0.1):
            thr = fusion.threshold_at_fpr(benign, budget)
            self.assertLessEqual((benign >= thr).mean(), budget)
            # one step lower would exceed the budget (threshold is tight)
            self.assertGreater((benign >= np.nextafter(thr, -np.inf) - 1).mean(), budget)

    def test_zero_budget_flags_no_benign(self):
        benign = np.array([0.1, 0.5, 0.9])
        thr = fusion.threshold_at_fpr(benign, 0.0)
        self.assertFalse((benign >= thr).any())

    def test_empty_or_invalid_input_rejected(self):
        with self.assertRaises(ValueError):
            fusion.threshold_at_fpr([], 0.01)
        with self.assertRaises(ValueError):
            fusion.threshold_at_fpr([1.0], 1.0)


class TestRouting(unittest.TestCase):
    def test_route_codes(self):
        sup = np.array([0.9, 0.9, 0.1, 0.1])
        anom = np.array([5.0, 0.0, 5.0, 0.0])
        r = fusion.route(sup, 0.5, anom, 1.0)
        self.assertEqual(r.tolist(), [fusion.ROUTE_KNOWN, fusion.ROUTE_KNOWN, fusion.ROUTE_UNKNOWN, fusion.ROUTE_NONE])

    def test_fusion_is_superset_of_each_path(self):
        rng = np.random.default_rng(0)
        sup, anom = rng.random(500), rng.random(500)
        alert = fusion.route(sup, 0.7, anom, 0.8) != fusion.ROUTE_NONE
        self.assertTrue(np.all(alert[sup >= 0.7]))
        self.assertTrue(np.all(alert[anom >= 0.8]))
        self.assertEqual(int(alert.sum()), int(((sup >= 0.7) | (anom >= 0.8)).sum()))

    def test_single_path_modes(self):
        anom = np.array([0.0, 2.0])
        self.assertEqual(fusion.route(None, 0.5, anom, 1.0).tolist(), [fusion.ROUTE_NONE, fusion.ROUTE_UNKNOWN])
        self.assertEqual(fusion.route(anom, 1.0, None, 0.0).tolist(), [fusion.ROUTE_NONE, fusion.ROUTE_KNOWN])
        with self.assertRaises(ValueError):
            fusion.route(None, 0.5, None, 0.5)
        with self.assertRaises(ValueError):
            fusion.route(np.zeros(3), 0.5, np.zeros(2), 0.5)


class TestMetrics(unittest.TestCase):
    def test_fused_metrics_counts_anomaly_only_hits(self):
        y = np.array([1, 1, 1, 0, 0, 0])
        labels = np.array(["DDoS", "Portscan", "DDoS", "BENIGN", "BENIGN", "BENIGN"])
        routes = np.array([fusion.ROUTE_KNOWN, fusion.ROUTE_UNKNOWN, fusion.ROUTE_NONE,
                           fusion.ROUTE_UNKNOWN, fusion.ROUTE_NONE, fusion.ROUTE_NONE])
        m = fusion.fused_metrics(y, routes, labels, unseen_labels={"Portscan"})
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"]), (2, 1, 1, 2))
        self.assertEqual(m["tp_anomaly_only"], 1)
        self.assertEqual(m["fp_anomaly_only"], 1)
        self.assertAlmostEqual(m["share_of_tp_from_anomaly_only"], 0.5)
        self.assertEqual(m["unseen_attack_rows"], 1)
        self.assertEqual(m["unseen_recall"], 1.0)
        self.assertAlmostEqual(m["recall"], 2 / 3)
        self.assertAlmostEqual(m["fpr"], 1 / 3)

    def test_precision_at_prevalence_base_rate(self):
        # 100% recall at 1% FPR with 1% attacks -> precision ~ 0.5
        self.assertAlmostEqual(fusion.precision_at_prevalence(1.0, 0.01, 0.01), 0.01 / (0.01 + 0.99 * 0.01))
        self.assertIsNone(fusion.precision_at_prevalence(None, 0.01))
        self.assertIsNone(fusion.precision_at_prevalence(0.0, 0.0))

    def test_benign_only_day_has_no_recall(self):
        m = fusion.confusion_metrics(np.zeros(4), np.array([1, 0, 0, 0]))
        self.assertIsNone(m["recall"])
        self.assertIsNone(m["f1"])
        self.assertAlmostEqual(m["fpr"], 0.25)

    def test_family_grouping(self):
        self.assertEqual(fusion.family_group("DoS Slowloris"), "DoS")
        self.assertEqual(fusion.family_group("SSH-Bruteforce"), "Patator")
        self.assertEqual(fusion.family_group("Something New"), "Something New")
        rec = fusion.per_label_recall(["DoS Hulk", "DoS Slowloris", "BENIGN"], [1, 1, 0], [1, 0, 1], group=True)
        self.assertEqual(rec, {"DoS": {"rows": 2, "recall": 0.5}})


if __name__ == "__main__":
    unittest.main()
