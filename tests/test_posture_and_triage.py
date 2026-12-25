import hashlib
import json
import tempfile
import threading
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

    def test_parallel_changes_keep_every_decision(self):
        """Quick repeated clicks arrive in parallel; on 2026-12-25 they wiped the earlier decisions."""
        for i in range(30):
            self.agg.save_triage_entry(self.dir, f"old-{i}", "resolved", note="confirmed lab test traffic " * 10, analyst="A")
        errors = []

        def change(i):
            try:
                self.agg.save_triage_entry(self.dir, f"new-{i % 3}", "open", analyst="A")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=change, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(self.agg._load_triage_state(self.dir)), 33)
        lines = (self.dir / "alert_triage_audit.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len([json.loads(x) for x in lines]), 46)

    def test_unreadable_state_is_never_overwritten(self):
        path = self.dir / "alert_triage_state.json"
        path.write_text('{"alert-1": {"status": "reso', encoding="utf-8")
        with self.assertRaises(self.agg.TriageStateError):
            self.agg.save_triage_entry(self.dir, "alert-2", "open", analyst="A")
        self.assertEqual(path.read_text(encoding="utf-8"), '{"alert-1": {"status": "reso')
        self.assertFalse((self.dir / "alert_triage_audit.jsonl").exists())


class TestStableInsiderIds(unittest.TestCase):
    """The insider job re-scores the same document every 10 minutes; a decision must survive that, new evidence must not hide."""
    NOTE = "own announced lab test"

    def setUp(self):
        self.agg = aggregator()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def item(self, risk=45.0, count=197, time="2026-12-22T13:49:00Z", extra=(), source="INSIDER UEBA"):
        reasons = ["isolation_forest_anomaly (score=68.9/100)", f"Elevated PowerShell activity ({count} events, usual 165)", *extra]
        i = {"source": source, "entity": "PC\\user (analyst)", "timestamp": time, "summary": f"Risk {risk}/100 - {', '.join(reasons[:2])}"}
        if source == "INSIDER UEBA":
            i.update(evidence=self.agg.insider_evidence(risk, reasons), _doc=("sentinel-insider-alerts", "live-win-PC-user-2026122213"))
        return i

    def show(self, item):
        self.agg.apply_triage(item, self.agg._load_triage_state(self.dir))
        return item

    def save(self, item, status="false_positive", evidence=True):
        ev = item["evidence"] if evidence else None
        self.agg.save_triage_entry(self.dir, item["alert_id"], status, note=self.NOTE, analyst="A", evidence=ev)

    def old_key(self, item):
        raw = f"{item['source']}|{item['entity']}|{item['timestamp']}|{item['summary']}"
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]

    def test_id_is_stable_and_12_hex(self):
        a, b = self.show(self.item()), self.show(self.item(count=300, time="2026-12-22T13:59:00Z"))
        self.assertEqual(a["alert_id"], b["alert_id"])
        self.assertRegex(a["alert_id"], r"^[0-9a-f]{12}$")
        self.assertEqual(a["alert_id"], hashlib.sha1(
            b"INSIDER UEBA|sentinel-insider-alerts|live-win-PC-user-2026122213").hexdigest()[:12])
        self.assertNotIn("_doc", a)

    def test_rescored_document_keeps_its_closure(self):
        self.save(self.show(self.item()))
        for risk in (45.0, 40.0):
            i = self.show(self.item(risk=risk, count=300, time="2026-12-22T13:59:00Z"))
            self.assertEqual((i["triage_status"], i["triage_justified"], i["triage_reopened"]), ("false_positive", True, ""))

    def test_higher_risk_reopens(self):
        self.save(self.show(self.item()))
        i = self.show(self.item(risk=60.0))
        self.assertEqual((i["triage_status"], i["triage_justified"]), ("open", None))
        self.assertIn("Reopened: new evidence after closure (risk 45 -> 60)", i["triage_reopened"])

    def test_new_reason_kind_reopens_and_can_be_closed_again(self):
        self.save(self.show(self.item()))
        more = ("Mass read of protected files (Event 4663: 30 different files)",)
        i = self.show(self.item(extra=more))
        self.assertEqual(i["triage_status"], "open")
        self.assertIn("Mass read of protected files", i["triage_reopened"])
        self.save(i, "resolved")
        self.assertEqual(self.show(self.item(extra=more))["triage_status"], "resolved")

    def test_closure_without_recorded_evidence_does_not_hide_the_alert(self):
        self.save(self.show(self.item()), evidence=False)
        i = self.show(self.item())
        self.assertEqual(i["triage_status"], "open")
        self.assertIn("not recorded", i["triage_reopened"])

    def test_old_key_closure_is_honoured_and_can_be_reopened(self):
        i = self.item()
        self.agg.save_triage_entry(self.dir, self.old_key(i), "resolved", note=self.NOTE, analyst="A")
        i = self.show(i)
        self.assertEqual((i["triage_status"], i["triage_justified"], i["triage_reopened"]), ("resolved", True, ""))
        self.save(i, "open")
        self.assertEqual(self.show(self.item())["triage_status"], "open")

    def test_other_sources_keep_the_text_based_id(self):
        i = self.show(self.item(source="NETWORK AI"))
        self.assertEqual(i["alert_id"], self.old_key(i))
        self.save(i, "resolved", evidence=False)
        self.assertEqual(self.show(self.item(source="NETWORK AI"))["triage_status"], "resolved")

    def test_evidence_comes_from_the_server_snapshot(self):
        i = self.show(self.item())
        snap = {"insider_ueba": {"recent_alerts": [{"doc_index": "sentinel-insider-alerts", "doc_id": "live-win-PC-user-2026122213",
                                                     "risk_score": 72.5, "reasons": ["Process elevated (UAC) to full admin token"]}]}}
        self.assertEqual(self.agg.evidence_for(snap, i["alert_id"]), {"risk_score": 72.5, "reason_kinds": ["Process elevated"]})
        self.assertIsNone(self.agg.evidence_for(snap, "0" * 12))
        self.assertIsNone(self.agg.evidence_for(None, i["alert_id"]))


if __name__ == "__main__":
    unittest.main()
