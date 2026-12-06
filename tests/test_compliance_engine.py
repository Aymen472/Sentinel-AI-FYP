import csv
import json
import tempfile
import unittest
from pathlib import Path

from _paths import compliance_engine

POLICY_REF = "docs/policies/01_Information_Security_Policy_and_RACI.md"  # real file, names GV.PO-01


class TestVerifyEvidenceRef(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ce = compliance_engine()

    def test_valid_reference_is_verified_and_hashed(self):
        r = self.ce.verify_evidence_ref("GV.PO-01", POLICY_REF)
        self.assertTrue(r["verified"], r["reason"])
        self.assertRegex(r["sha256"], r"^[0-9a-f]{64}$")

    def test_empty_reference(self):
        r = self.ce.verify_evidence_ref("GV.PO-01", "")
        self.assertFalse(r["verified"])
        self.assertIn("no evidence_ref", r["reason"])

    def test_missing_file(self):
        r = self.ce.verify_evidence_ref("GV.PO-01", "docs/policies/does_not_exist.md")
        self.assertFalse(r["verified"])
        self.assertIn("not found", r["reason"])

    def test_path_traversal_outside_phase5_rejected(self):
        r = self.ce.verify_evidence_ref("GV.PO-01", "../README.md")
        self.assertFalse(r["verified"])
        self.assertIn("outside phase-5", r["reason"])

    def test_file_must_name_the_control(self):
        r = self.ce.verify_evidence_ref("ZZ.TEST-99", POLICY_REF)
        self.assertFalse(r["verified"])
        self.assertIn("does not reference ZZ.TEST-99", r["reason"])
        self.assertTrue(r["sha256"])  # hashed even though it does not count


class TestNormalizeStatus(unittest.TestCase):
    def test_aliases(self):
        ce = compliance_engine()
        self.assertEqual(ce.normalize_status("yes"), "Compliant")
        self.assertEqual(ce.normalize_status("partial"), "Partially compliant")
        self.assertEqual(ce.normalize_status("no"), "Non-compliant")
        self.assertEqual(ce.normalize_status("n/a"), "Not applicable")
        self.assertEqual(ce.normalize_status(None), "Insufficient evidence")
        self.assertEqual(ce.normalize_status("something odd"), "Insufficient evidence")


def _control(cid, mode="automated", probe_key=None, weight=1):
    return {"control_id": cid, "framework": "NIST CSF 2.0", "function": "PROTECT", "control": f"Test {cid}",
            "assessment_mode": mode, "probe_key": probe_key, "severity": "high", "weight": weight,
            "remediation": "n/a"}


class TestPrecedenceAndCapping(unittest.TestCase):
    """Manual rows count only with verified evidence (or as a recorded gap) and never beat a probe."""

    @classmethod
    def setUpClass(cls):
        cls.ce = compliance_engine()
        catalog = [
            _control("GV.PO-01", "hybrid", "probe_partial"),  # manual Compliant + evidence, probe Partial -> capped
            _control("A.5.1", "hybrid", "probe_ok"),          # manual Compliant, NO evidence -> probe used
            _control("PR.AA-03", "manual"),                    # manual Non-compliant, no evidence -> recorded gap
            _control("GV.RR-02", "manual"),                    # manual Compliant + evidence, no probe -> manual
            _control("A.5.9", "hybrid", "probe_ok"),          # manual N/A + evidence, probe present -> probe
            _control("ID.AM-99", "automated"),                 # nothing -> Insufficient evidence
        ]
        manual = [
            ("GV.PO-01", "Compliant", POLICY_REF),
            ("A.5.1", "Compliant", ""),
            ("PR.AA-03", "Non-compliant", ""),
            ("GV.RR-02", "Compliant", POLICY_REF),
            ("A.5.9", "Not applicable", POLICY_REF),
        ]
        probes = {
            "probe_partial": {"status": "Partially compliant", "source": "automated-live", "evidence": "probe says partial"},
            "probe_ok": {"status": "Compliant", "source": "automated-live", "evidence": "probe says ok"},
        }
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        (d / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
        with (d / "manual.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["control_id", "framework", "function", "control", "status", "auditor_notes",
                        "evidence_ref", "reviewed_by", "reviewed_date"])
            for cid, st, ref in manual:
                w.writerow([cid, "x", "x", "x", st, f"note {cid}", ref, "tester", "2026-12-06"])
        out = cls.ce.evaluate_compliance(d / "catalog.json", d / "manual.csv", {"control_probes": probes})
        cls.df = out["results_df"].set_index("control_id")
        cls.summary = out["summary"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def row(self, cid):
        return self.df.loc[cid]

    def test_manual_claim_capped_by_worse_probe(self):
        r = self.row("GV.PO-01")
        self.assertEqual(r["status"], "Partially compliant")
        self.assertTrue(r["manual_capped_by_probe"])
        self.assertIn("capped by automated probe", r["evidence_summary"])

    def test_unverified_manual_claim_ignored(self):
        r = self.row("A.5.1")
        self.assertEqual(r["status"], "Compliant")
        self.assertEqual(r["source"], "automated-live")
        self.assertIn("Manual claim ignored", r["evidence_summary"])

    def test_recorded_gap_needs_no_evidence(self):
        r = self.row("PR.AA-03")
        self.assertEqual(r["status"], "Non-compliant")
        self.assertEqual(r["source"], "manual-auditor")

    def test_verified_manual_without_probe(self):
        r = self.row("GV.RR-02")
        self.assertEqual(r["status"], "Compliant")
        self.assertEqual(r["source"], "manual-auditor")
        self.assertTrue(r["evidence_verified"])
        self.assertRegex(r["evidence_sha256"], r"^[0-9a-f]{64}$")

    def test_not_applicable_cannot_hide_a_probe(self):
        r = self.row("A.5.9")
        self.assertEqual(r["status"], "Compliant")
        self.assertTrue(r["manual_capped_by_probe"])

    def test_no_evidence_is_insufficient(self):
        r = self.row("ID.AM-99")
        self.assertEqual(r["status"], "Insufficient evidence")
        self.assertEqual(r["source"], "unassessed")

    def test_scores(self):
        # Applicable 6, assessed 5 (one Insufficient). Weights all 1:
        # points = 0.5 + 1 + 0 + 1 + 1 = 3.5 of 5 assessed -> 70.0 %; conservative counts the gap as 0 -> 58.3 %.
        ov = self.summary["overall"]
        self.assertEqual(ov["assessed_compliance_pct"], 70.0)
        self.assertEqual(ov["conservative_readiness_pct"], 58.3)
        self.assertEqual(self.summary["status_counts"]["Insufficient evidence"], 1)
        self.assertEqual(self.summary["evidence_integrity"]["manual_rows_capped_by_probe"], 2)


if __name__ == "__main__":
    unittest.main()
