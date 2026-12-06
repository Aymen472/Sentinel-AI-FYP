import json
import tempfile
import unittest
from pathlib import Path

from _paths import aggregator

BASE = {
    "es_reachable": True,
    "ca_ok": True,
    "kibana_reachable": True,
    "local_live_win": True,
    "network_total_docs": 2257,
    "live_attack_count": 0,
    "live_flow_count": 95,
    "open_net_alerts": 9,
    "insider_total_docs": 50,
    "effective_high_in": 13,
    "effective_med_in": 0,
    "comp_score": 78.9,
    "non_comp_cnt": 1,
    "cluster_red": False,
}


class TestComputePosture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agg = aggregator()

    def test_formula_and_penalty(self):
        p = self.agg.compute_posture(dict(BASE))
        pill = {x["key"]: x["score"] for x in p["pillars"]}
        self.assertEqual(pill["platform"], 100.0)
        self.assertEqual(pill["network"], 75.0)    # 100 - 0 (rate) - min(25, 3*9=27)
        self.assertEqual(pill["insider"], 45.0)    # 100 - min(55, 5.5*13)
        self.assertEqual(pill["compliance"], 78.9)
        raw = 0.20 * 100 + 0.25 * 75 + 0.25 * 45 + 0.30 * 78.9
        self.assertAlmostEqual(p["raw_weighted_score"], round(raw, 1), places=1)
        self.assertEqual(p["total_penalty_points"], 5.0)
        self.assertAlmostEqual(p["overall_score"], round(raw - 5.0, 1), places=1)
        self.assertEqual(p["grade"], "C")

    def test_unknown_pillars_excluded_and_weights_renormalised(self):
        inp = dict(BASE, es_reachable=False, kibana_reachable=False)
        p = self.agg.compute_posture(inp)
        known = {x["key"]: x for x in p["pillars"] if x["known"]}
        self.assertEqual(set(known), {"platform", "compliance"})
        for x in p["pillars"]:
            if not x["known"]:
                self.assertIsNone(x["score"])
                self.assertEqual(x["effective_weight"], 0.0)
        self.assertAlmostEqual(p["known_weight_share"], 0.5)
        self.assertAlmostEqual(known["platform"]["effective_weight"], 0.4)
        self.assertAlmostEqual(known["compliance"]["effective_weight"], 0.6)
        # platform: only local_live_win (25) counts without ES/Kibana
        expected_raw = (0.2 * 25.0 + 0.3 * 78.9) / 0.5
        self.assertAlmostEqual(p["raw_weighted_score"], round(expected_raw, 1), places=1)

    def test_missing_compliance_is_unknown_not_zero(self):
        p = self.agg.compute_posture(dict(BASE, comp_score=None))
        comp = next(x for x in p["pillars"] if x["key"] == "compliance")
        self.assertFalse(comp["known"])
        self.assertAlmostEqual(p["known_weight_share"], 0.7)

    def test_cluster_red_penalty(self):
        p = self.agg.compute_posture(dict(BASE, cluster_red=True))
        self.assertEqual(p["total_penalty_points"], 15.0)

    def test_pillar_floor_and_ceiling(self):
        p = self.agg.compute_posture(dict(BASE, live_attack_count=95, open_net_alerts=100))
        net = next(x for x in p["pillars"] if x["key"] == "network")
        self.assertEqual(net["score"], 15.0)  # 100 - 60 - 25
        p2 = self.agg.compute_posture(dict(BASE, effective_high_in=100, effective_med_in=100))
        ins = next(x for x in p2["pillars"] if x["key"] == "insider")
        self.assertEqual(ins["score"], 25.0)  # 100 - 55 - 20

    def test_params_override(self):
        p = self.agg.compute_posture(dict(BASE), {"pen_per_noncompliant": 0.0})
        self.assertEqual(p["total_penalty_points"], 0.0)

    def test_grade_bands(self):
        g = self.agg._grade
        self.assertEqual([g(90), g(80), g(70), g(55), g(10), g(None)], ["A", "B", "C", "D", "F", "?"])


class TestPostureSensitivity(unittest.TestCase):
    def test_sensitivity_shape_and_bounds(self):
        agg = aggregator()
        s = agg.posture_sensitivity(dict(BASE))
        base = agg.compute_posture(dict(BASE))["overall_score"]
        self.assertEqual(s["delta_pct"], 20)
        self.assertEqual(s["base_score"], base)
        self.assertLessEqual(s["min_score"], base)
        self.assertGreaterEqual(s["max_score"], base)
        self.assertEqual(len(s["rows"]), len(agg.DEFAULT_POSTURE_PARAMS))
        changes = [r["max_abs_change"] for r in s["rows"]]
        self.assertEqual(changes, sorted(changes, reverse=True))
        self.assertEqual(s["grade_stable"], len(s["grades_observed"]) == 1)
        self.assertEqual(s["most_influential"], s["rows"][:5])

    def test_sensitivity_does_not_mutate_defaults(self):
        agg = aggregator()
        before = dict(agg.DEFAULT_POSTURE_PARAMS)
        agg.posture_sensitivity(dict(BASE))
        self.assertEqual(agg.DEFAULT_POSTURE_PARAMS, before)


class TestTriage(unittest.TestCase):
    def setUp(self):
        self.agg = aggregator()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_justified_rule(self):
        j = self.agg._triage_justified
        self.assertTrue(j({"analyst": "Umair", "note": "verified benign scan"}))
        self.assertFalse(j({"analyst": "", "note": "verified benign scan"}))
        self.assertFalse(j({"analyst": "Umair", "note": "too short"}))
        self.assertFalse(j({"analyst": "   ", "note": "          x"}))

    def test_closing_without_justification_rejected(self):
        for status in ("resolved", "false_positive"):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    self.agg.save_triage_entry(self.dir, "alert-1", status, note="ok", analyst="A")
                with self.assertRaises(ValueError):
                    self.agg.save_triage_entry(self.dir, "alert-1", status, note="long enough note", analyst="")
        self.assertFalse((self.dir / "alert_triage_audit.jsonl").exists())

    def test_invalid_status_and_missing_id_rejected(self):
        with self.assertRaises(ValueError):
            self.agg.save_triage_entry(self.dir, "alert-1", "deleted")
        with self.assertRaises(ValueError):
            self.agg.save_triage_entry(self.dir, "  ", "open")

    def test_non_closing_status_needs_no_justification(self):
        e = self.agg.save_triage_entry(self.dir, "alert-2", "Investigating")
        self.assertEqual(e["status"], "investigating")

    def test_audit_log_is_append_only(self):
        self.agg.save_triage_entry(self.dir, "alert-3", "investigating", analyst="A")
        self.agg.save_triage_entry(self.dir, "alert-3", "resolved", note="confirmed lab test traffic", analyst="A")
        lines = (self.dir / "alert_triage_audit.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        last = json.loads(lines[-1])
        self.assertEqual((last["from"], last["to"]), ("investigating", "resolved"))
        state = json.loads((self.dir / "alert_triage_state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["alert-3"]["status"], "resolved")


if __name__ == "__main__":
    unittest.main()
