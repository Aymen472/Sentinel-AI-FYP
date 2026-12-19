import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from _paths import ROOT, load

TASKS = {"Sentinel-AI Daily Backup": True, "Sentinel-AI Weekly Restore Drill": True}


def job():
    return load("sentinel_es_backup_job", ROOT / "scripts" / "es_backup_job.py")


def collector():
    return load("sentinel_p5_evidence_collector", ROOT / "phase-5" / "src" / "evidence_collector.py")


class TestIntegrityHelpers(unittest.TestCase):
    def test_tampered_and_missing_files_fail_the_gate(self):
        j = job()
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            for n in ("a", "b", "c"):
                (root / n).write_text(n, encoding="utf-8")
            manifest = j.hash_tree(root)
            self.assertTrue(j.compare(manifest, j.hash_tree(root, list(manifest)))["ok"])
            (root / "a").write_text("x", encoding="utf-8")
            (root / "b").unlink()
            r = j.compare(manifest, j.hash_tree(root, list(manifest)))
            self.assertFalse(r["ok"])
            self.assertEqual((r["changed"], r["missing"]), (["a"], ["b"]))

    def test_empty_manifest_never_passes(self):
        self.assertFalse(job().compare({}, {})["ok"])

    def test_restored_count_must_lie_between_live_counts(self):
        j = job()
        self.assertTrue(j.count_ok(10, 12, 11))
        self.assertFalse(j.count_ok(10, 12, 9))
        self.assertFalse(j.count_ok(10, 10, -1))


@unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML not installed in this environment")
class TestJobEvidence(unittest.TestCase):
    def status(self, age_days=0.0, services=("kibana",), **change):
        utc = (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat()
        files = {
            "backup_status.json": {"ok": True, "offhost_copy": {"frozen_models": {"copy_check": {"ok": True}}},
                                   "scheduled_tasks_registered": dict(TASKS)},
            "restore_drill.json": {"ok": True, "scheduled_tasks_registered": dict(TASKS),
                                   "integrity_gate_before_restore": {"ok": True}},
            "asset_register.json": {"hardware": [1], "data": [1], "models": [1], "services": [{"compose_service": "kibana"}],
                                    "software": {"all_installed_count": 5}},
        }
        for name, patch in change.items():
            files[name + ".json"].update(patch)
        with tempfile.TemporaryDirectory() as t:
            for n, d in files.items():
                (Path(t) / n).write_text(json.dumps({"generated_utc": utc, **d}), encoding="utf-8")
            r = collector().evaluate_job_evidence(list(services), Path(t))
        return {k: v["status"] == "Compliant" for k, v in r.items()}

    def test_fresh_success_is_compliant(self):
        self.assertTrue(all(self.status().values()))

    def test_stale_evidence_drops_back_to_partial(self):
        self.assertFalse(any(self.status(age_days=40).values()))
        s = self.status(age_days=5)
        self.assertFalse(s["artifact_integrity_and_backup"])
        self.assertTrue(s["restore_drill"])

    def test_failed_or_unscheduled_jobs_are_partial(self):
        s = self.status(backup_status={"ok": False}, restore_drill={"ok": False, "integrity_gate_before_restore": {"ok": False}})
        self.assertFalse(s["artifact_integrity_and_backup"] or s["restore_drill"] or s["backup_integrity_gate"])
        off = {"scheduled_tasks_registered": {k: False for k in TASKS}}
        self.assertFalse(self.status(backup_status=off, restore_drill=off)["artifact_integrity_and_backup"])

    def test_backup_control_needs_models_and_drill(self):
        self.assertFalse(self.status(backup_status={"offhost_copy": {}})["backup_protected_tested"])
        self.assertFalse(self.status(restore_drill={"ok": False})["backup_protected_tested"])

    def test_register_must_list_every_compose_service(self):
        self.assertFalse(self.status(services=("kibana", "logstash"))["asset_and_index_inventory"])

    def test_missing_files_are_partial(self):
        with tempfile.TemporaryDirectory() as t:
            r = collector().evaluate_job_evidence(["kibana"], Path(t))
        self.assertTrue(all(v["status"] == "Partially compliant" for v in r.values()))


if __name__ == "__main__":
    unittest.main()
