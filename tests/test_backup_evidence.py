import importlib.util
import json
import tempfile
import unittest
from collections import defaultdict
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


class TestDailyRetry(unittest.TestCase):
    """23 Dec 2026: Docker was down at 13:00 and the only attempt of the day failed."""

    def test_due_until_a_verified_backup_exists_since_13_00(self):
        due, tz = job().backup_due, timezone(timedelta(hours=5))
        at = datetime(2026, 12, 23, 16, 0, tzinfo=tz)
        row = lambda utc, ok=True: {"utc": utc, "ok": ok}  # noqa: E731
        self.assertTrue(due([], at))
        self.assertTrue(due([row("2026-12-23T07:59:00+00:00")], at))         # 12:59 local, before the slot
        self.assertTrue(due([row("2026-12-23T08:05:00+00:00", False)], at))  # failed run
        self.assertFalse(due([row("2026-12-23T08:05:00+00:00")], at))
        self.assertFalse(due([row("2026-12-23T08:05:00+00:00")], at.replace(day=24, hour=12)))
        self.assertTrue(due([row("2026-12-23T08:05:00+00:00")], at.replace(day=24, hour=13)))

    def test_wait_ready_waits_for_recovery_and_gives_up(self):
        j = job()
        answers = [j.requests.ConnectionError(), {"status": "red"}, {"status": "yellow"}]

        def call(*_a, **_k):
            r = answers.pop(0)
            if isinstance(r, Exception):
                raise r
            return r
        j.call = call
        j.wait_ready(5, 0)
        self.assertEqual(answers, [])
        answers.append({"status": "red"})
        with self.assertRaises(RuntimeError):
            j.wait_ready(0, 0)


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


@unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML not installed in this environment")
class TestDiskEncryption(unittest.TestCase):
    def status(self, c=True, d=True, age_days=0.0, es="green", drives=("C:", "D:"), write=True):
        on = {"C:": c, "D:": d}
        utc = (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat()
        vols = [{"drive": x, "protection_on": on[x], "state": "on" if on[x] else "off"} for x in drives]
        disk = dict.fromkeys(("es_security_enabled", "gitignore_secret_hygiene", "logstash_es_output_tls", "logstash_beats_tls",
                              "kibana_https", "logstash_auth_input", "logstash_beats_input", "logstash_ssl_enabled",
                              "phase4_bundle_exists", "phase4_sample_alerts_exists", "phase3_app_exists"), False)
        disk.update(phase1_found=True, es_http_ssl_enabled=True, es_http_p12_exists=True, es_ca_exists=True,
                    compose_services=[], compose_healthchecks=0, phase4_manifest=None)
        live = {"es_reachable": bool(es), "cluster_status": es, "unauth_rejected_401": False, "indices": defaultdict(int)}
        m = collector()
        with tempfile.TemporaryDirectory() as t:
            if write:
                (Path(t) / "disk_encryption.json").write_text(json.dumps({"generated_utc": utc, "volumes": vols}), encoding="utf-8")
            live = defaultdict(lambda: None, live)
            return m.evaluate_technical_probes(defaultdict(lambda: None, disk), live, Path(t))["encryption_tls_and_rest"]

    def test_both_drives_on_and_live_tls_is_compliant(self):
        self.assertEqual(self.status()["status"], "Compliant")

    def test_one_drive_off_is_partial_and_named(self):
        r = self.status(d=False)
        self.assertEqual(r["status"], "Partially compliant")
        self.assertIn("C: on, D: off", r["evidence"])

    def test_stale_missing_or_incomplete_evidence_is_partial(self):
        for r in (self.status(age_days=4), self.status(write=False), self.status(drives=("C:",)), self.status(es=None)):
            self.assertEqual(r["status"], "Partially compliant")


if __name__ == "__main__":
    unittest.main()
