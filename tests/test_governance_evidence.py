"""ID.RA-01, A.5.19, A.6.3 and A.7.13 probes: Compliant only on fresh evidence that meets every condition."""
import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _paths import ROOT, load


def collector():
    return load("sentinel_p5_evidence_collector_gov", ROOT / "phase-5" / "src" / "evidence_collector.py")


def iso(days_ago=0.0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()


def good_files():
    return {
        "host_maintenance.json": {"generated_utc": iso(), "os": {"display_version": "25H2", "build": "26200.1", "in_servicing": True,
                                                                "end_of_servicing": "2027-10-12"},
                                  "patching": {"days_since_os_security_update": 10, "pending_critical_count": 0,
                                               "pending_important_count": 0, "pending_driver_or_firmware": []},
                                  "antivirus": {"signature_last_updated": iso(1)},
                                  "hardware_health": {"disks": [{"model": "SSD", "health": "Healthy"}]}},
        "vulnerability_scan.json": {"generated_utc": iso(2), "ok": True, "targets": 3, "scheduled_task_registered": True,
                                    "severity_totals": {"CRITICAL": 1, "HIGH": 2},
                                    "results": [{"critical": [{"id": "CVE-2026-1111"}]}]},
        "supplier_register.json": {"generated_utc": iso(3), "reviewed": iso(3)[:10], "suppliers": [{"id": "x"}],
                                   "checks": {"a": True, "b": True}},
        "awareness_training_records.json": {"generated_utc": iso(), "roster": ["AB", "CD"],
                                            "records": [{"member": "AB", "completed_utc": iso(5), "passed": True},
                                                        {"member": "CD", "completed_utc": iso(5), "passed": True}]},
    }


@unittest.skipUnless(importlib.util.find_spec("yaml") and importlib.util.find_spec("requests"), "PyYAML/requests missing")
class TestGovernanceEvidence(unittest.TestCase):
    def run_with(self, files, triage="CVE-2026-1111 not affected", log_date=None):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            for n, v in files.items():
                (d / n).write_text(json.dumps(v), encoding="utf-8")
            (d / "vulnerability_triage.md").write_text(triage, encoding="utf-8")
            day = log_date or iso(5)[:10]
            (d / "maintenance_log.md").write_text(f"A.7.13\n| {day} | disk | checked | x | me |\n", encoding="utf-8")
            return {k: v["status"] for k, v in collector().evaluate_governance_evidence(d).items()}

    def test_all_good_is_compliant(self):
        self.assertEqual(set(self.run_with(good_files()).values()), {"Compliant"})

    def test_unsupported_os_blocks_vuln_and_maintenance(self):
        f = good_files()
        f["host_maintenance.json"]["os"]["in_servicing"] = False
        s = self.run_with(f)
        self.assertEqual(s["vulnerability_management"], "Partially compliant")
        self.assertEqual(s["equipment_maintenance"], "Partially compliant")
        self.assertEqual(s["supplier_register"], "Compliant")

    def test_untriaged_critical_or_unscheduled_scan(self):
        self.assertEqual(self.run_with(good_files(), triage="nothing")["vulnerability_management"], "Partially compliant")
        f = good_files()
        f["vulnerability_scan.json"]["scheduled_task_registered"] = False
        self.assertEqual(self.run_with(f)["vulnerability_management"], "Partially compliant")

    def test_stale_or_failed_evidence(self):
        f = good_files()
        f["supplier_register.json"]["checks"]["b"] = False
        f["host_maintenance.json"]["generated_utc"] = iso(10)
        s = self.run_with(f)
        self.assertEqual(s["supplier_register"], "Partially compliant")
        self.assertEqual(s["equipment_maintenance"], "Partially compliant")

    def test_training_needs_every_roster_member(self):
        f = good_files()
        f["awareness_training_records.json"]["records"].pop()
        self.assertEqual(self.run_with(f)["awareness_training"], "Partially compliant")
        f["awareness_training_records.json"]["roster"] = []
        self.assertEqual(self.run_with(f)["awareness_training"], "Partially compliant")

    def test_old_maintenance_log(self):
        self.assertEqual(self.run_with(good_files(), log_date="2020-01-01")["equipment_maintenance"], "Partially compliant")


@unittest.skipUnless(importlib.util.find_spec("yaml") and importlib.util.find_spec("requests"), "PyYAML/requests missing")
class TimestampTests(unittest.TestCase):
    def test_powershell_timestamp_is_read_on_every_python(self):
        made = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S") + ".1892574Z"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "disk_encryption.json").write_text(json.dumps({"generated_utc": made}), encoding="utf-8")
            data, age = collector().load_evidence("disk_encryption.json", Path(tmp))
        self.assertIsNotNone(data)
        self.assertLess(age, 1)


if __name__ == "__main__":
    unittest.main()
