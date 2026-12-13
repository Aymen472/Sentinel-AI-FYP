"""SOAR-lite tests: playbook matching, case dedupe/append, dry-run guarantee, workflow + audit."""

import ast
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "phase-6" / "src"))

import playbooks as P  # noqa: E402

PB = P.load_playbooks(ROOT / "phase-6" / "config" / "playbooks.json")
T0 = datetime(2026, 12, 12, 8, 0, tzinfo=timezone.utc)


def net(i, threat="PortScan", ip="172.16.0.1", sev="high"):
    return {"type": "alert", "id": f"sentinel-ml-alerts/{i}", "source": "NETWORK AI", "severity": sev,
            "threat_type": threat, "entity": ip, "src_ip": ip, "dst_ip": "192.168.10.50", "dst_port": 80,
            "risk_score": 80, "test_run": True, "why": [{"feature": "Flow Duration", "contribution": 0.2}],
            "attack": "T1046 Network Service Discovery (Discovery)", "tactic": "Discovery"}


def insider(i, user="LAB\\alice", sev="critical"):
    return {"type": "alert", "id": f"sentinel-insider-alerts/{i}", "source": "INSIDER UEBA", "severity": sev,
            "threat_type": "Insider Threat", "entity": user, "user": user, "risk_score": 95}


class PlaybookMatching(unittest.TestCase):
    def test_matching(self):
        self.assertEqual(P.match_playbook(PB, net(1))["id"], "PB-RECON-FLOOD")
        self.assertEqual(P.match_playbook(PB, net(1, "DoS Hulk"))["id"], "PB-RECON-FLOOD")
        self.assertEqual(P.match_playbook(PB, net(1, "FTP-Patator"))["id"], "PB-BRUTEFORCE")
        self.assertEqual(P.match_playbook(PB, net(1, "Bot"))["id"], "PB-COMPROMISED-HOST")
        self.assertEqual(P.match_playbook(PB, net(1, "Something new"))["id"], "PB-DEFAULT")
        self.assertEqual(P.match_playbook(PB, insider(1))["id"], "PB-INSIDER")
        self.assertIsNone(P.match_playbook(PB, net(1, sev="medium")))
        self.assertIsNone(P.match_playbook(PB, net(1, sev="low")))

    def test_command_text_is_rendered_and_sanitised(self):
        acts = P.render_actions(P.match_playbook(PB, net(1)), net(1), "CASE-X")
        self.assertIn("-RemoteAddress 172.16.0.1", acts[0]["command_text"])
        self.assertTrue(all(a["mode"] == "dry-run" and a["executed"] is False for a in acts))
        evil = net(1, ip="1.2.3.4; Remove-Item C:\\ -Recurse")
        txt = " ".join(a["command_text"] for a in P.render_actions(P.match_playbook(PB, evil), evil, "CASE-X"))
        self.assertNotIn("Remove-Item", txt)
        self.assertIn("<invalid-ip>", txt)
        u = insider(1, user='bob"; Stop-Computer')
        txt = " ".join(a["command_text"] for a in P.render_actions(P.match_playbook(PB, u), u, "CASE-X"))
        self.assertNotIn("Stop-Computer", txt)


class CaseLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = P.CaseStore(Path(self.tmp.name), PB)

    def tearDown(self):
        self.tmp.cleanup()

    def test_dedupe_append_and_window(self):
        r1, c1 = self.store.handle_alert(net(1), now=T0)
        r2, c2 = self.store.handle_alert(net(2), now=T0 + timedelta(minutes=10))
        r3, _ = self.store.handle_alert(net(2), now=T0 + timedelta(minutes=11))  # same alert again (push + poll)
        r4, c4 = self.store.handle_alert(net(3, "DoS Hulk"), now=T0 + timedelta(minutes=12))  # other threat type
        r5, c5 = self.store.handle_alert(net(4), now=T0 + timedelta(minutes=45))  # 35 min after last -> new case
        r6, _ = self.store.handle_alert(net(5, sev="medium"), now=T0)
        self.assertEqual((r1, r2, r3, r4, r5, r6), ("created", "appended", "duplicate", "created", "created", "ignored"))
        self.assertEqual(c1["id"], c2["id"])
        self.assertEqual(c2["alert_count"], 2)
        self.assertNotEqual(c4["id"], c1["id"])
        self.assertNotEqual(c5["id"], c1["id"])
        self.assertEqual(self.store.case_for_alert("sentinel-ml-alerts/2"), c1["id"])
        # persisted and reloaded
        again = P.CaseStore(Path(self.tmp.name), PB)
        self.assertEqual(again.get(c1["id"])["alert_count"], 2)
        self.assertEqual(again.case_for_alert("sentinel-ml-alerts/1"), c1["id"])

    def test_closed_case_is_not_reused(self):
        _, c1 = self.store.handle_alert(insider(1), now=T0)
        self.store.transition(c1["id"], "close", "analyst-a", note="benign replay test data", resolution="benign_test")
        _, c2 = self.store.handle_alert(insider(2), now=T0 + timedelta(minutes=1))
        self.assertNotEqual(c1["id"], c2["id"])

    def test_workflow_rules_and_audit(self):
        _, c = self.store.handle_alert(net(1, "FTP-Patator"))
        cid = c["id"]
        with self.assertRaises(ValueError):
            self.store.transition(cid, "approve_containment", "a", note="short", action_id="block_src_ip")
        with self.assertRaises(ValueError):
            self.store.transition(cid, "approve_containment", "a", note="long enough note", action_id="nope")
        with self.assertRaises(ValueError):
            self.store.transition(cid, "close", "a", note="long enough note", resolution="whatever")
        with self.assertRaises(KeyError):
            self.store.transition("CASE-NOPE", "investigate", "a")
        self.store.transition(cid, "investigate", "analyst-a", note="looking")
        with self.assertRaises(ValueError):
            self.store.transition(cid, "investigate", "analyst-a")
        c = self.store.transition(cid, "approve_containment", "analyst-a", note="confirmed brute force from lab IP",
                                  action_id="block_src_ip")
        act = next(a for a in c["recommended_actions"] if a["id"] == "block_src_ip")
        self.assertEqual(act["status"], "approved_dry_run")
        self.assertIs(act["executed"], False)
        self.assertEqual(c["status"], "containment_approved")
        c = self.store.transition(cid, "close", "analyst-a", note="contained in lab (dry-run)",
                                  resolution="true_positive_contained")
        self.assertEqual(c["status"], "closed")
        self.assertEqual([t["event"] for t in c["timeline"]],
                         ["created", "investigating", "containment_approved_dry_run", "closed"])
        rows = [json.loads(l) for l in (Path(self.tmp.name) / "cases_audit.jsonl").read_text().splitlines()]
        self.assertEqual([r["event"] for r in rows],
                         ["case_created", "case_investigating", "case_containment_approved_dry_run", "case_closed"])
        self.assertTrue(all(r.get("executed") is False for r in rows[1:]))

    def test_enrichment_and_why(self):
        _, c = self.store.handle_alert(net(1), enrich=lambda ev: {"related_alerts_same_entity": 7, "shap_top": []})
        self.assertEqual(self.store.get(c["id"])["enrichment"]["related_alerts_same_entity"], 7)
        self.assertTrue(self.store.attach_why("sentinel-ml-alerts/1", [{"feature": "x", "contribution": 0.5}]))
        self.assertEqual(self.store.get(c["id"])["enrichment"]["shap_top"][0]["feature"], "x")
        _, c2 = self.store.handle_alert(net(9, ip="10.0.0.9"), enrich=lambda ev: 1 / 0)
        self.assertEqual(self.store.get(c2["id"])["enrichment"]["status"], "error")

    def test_mapping_listed(self):
        _, c = self.store.handle_alert(net(1))
        self.assertIn("RS.MI-01", c["mapping"]["nist_csf"])
        self.assertIn("A.5.26", c["mapping"]["iso27001"])


class DryRunGuarantee(unittest.TestCase):
    """There is no code path in the SOAR-lite module that executes a command."""

    def test_no_execution_primitives_in_source(self):
        src = (ROOT / "phase-6" / "src" / "playbooks.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported = {n.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                    for n in (node.names if isinstance(node, ast.Import) else [ast.alias(node.module or "")])}
        self.assertFalse(imported & {"subprocess", "pty", "ctypes", "socket", "requests", "urllib", "http", "winreg",
                                     "multiprocessing", "asyncio"})
        banned_calls = {"system", "popen", "spawnl", "spawnv", "execv", "execl", "startfile", "eval", "exec",
                        "compile", "__import__", "run", "call", "check_output", "Popen"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                f = node.func
                if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "re":
                    continue  # regex compile is not code execution
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                self.assertNotIn(name, banned_calls, f"execution primitive '{name}' found in playbooks.py")
        self.assertTrue(P.DRY_RUN_ONLY)

    def test_dashboard_case_route_executes_nothing(self):
        src = (ROOT / "phase-6" / "src" / "app.py").read_text(encoding="utf-8")
        start = src.index("def _case_post(")
        body = src[start:src.index("def do_POST(", start)]
        for bad in ("subprocess", "os.system", "Popen", "eval(", "exec("):
            self.assertNotIn(bad, body)


if __name__ == "__main__":
    unittest.main()
