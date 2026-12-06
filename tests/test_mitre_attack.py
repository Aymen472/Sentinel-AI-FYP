import hashlib
import unittest

from _paths import MITRE_COPIES, load


class TestMitreMappingCopies(unittest.TestCase):
    def test_three_copies_are_byte_identical(self):
        digests = {k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in MITRE_COPIES.items()}
        self.assertEqual(len(set(digests.values())), 1, f"mitre_attack.py copies differ: {digests}")


class TestMitreMappings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load("sentinel_mitre_p6", MITRE_COPIES["phase6"])

    def ids(self, tags):
        return [t["id"] for t in tags]

    def test_mapping_version(self):
        self.assertEqual(self.m.MAPPING_VERSION, "sentinel-attack-map-1.0")

    def test_network_key_families(self):
        cases = {
            "DDoS": "T1498",
            "DoS Hulk": "T1499.002",
            "PortScan": "T1046",
            "SSH-Patator": "T1110.001",
            "Web Attack - Sql Injection": "T1190",
            "Bot": "T1071.001",
            "Infiltration": "T1204.002",
        }
        for label, tid in cases.items():
            with self.subTest(label=label):
                self.assertEqual(self.ids(self.m.tags_for_network(label)), [tid])

    def test_network_label_spelling_variants(self):
        # CICIDS files use en-dash / cp1252 0x96 in "Web Attack – Brute Force".
        for label in ("Web Attack – Brute Force", "Web Attack \x96 Brute Force", "web attack - brute force"):
            with self.subTest(label=repr(label)):
                self.assertEqual(self.ids(self.m.tags_for_network(label)), ["T1110.001"])

    def test_network_benign_and_unknown_untagged(self):
        self.assertEqual(self.m.tags_for_network("BENIGN"), [])
        self.assertEqual(self.m.tags_for_network(""), [])
        self.assertEqual(self.m.tags_for_network(None), [])

    def test_network_confidence_flags(self):
        self.assertEqual(self.m.tags_for_network("DDoS")[0]["confidence"], "direct")
        self.assertEqual(self.m.tags_for_network("Bot")[0]["confidence"], "approximate")

    def test_insider_reasons(self):
        cases = {
            "PowerShell script block executed (4104)": "T1059.001",
            "4625 logon failures above baseline": "T1110",
            "4672 special-privilege logon": "T1078",
            "db_queries_above_role_baseline": "T1213",
            "files_downloaded_above_user_baseline": "T1005",
            "data_volume_above_role_baseline": "T1048",
            "excessive_systems_accessed": "T1021",
        }
        for reason, tid in cases.items():
            with self.subTest(reason=reason):
                self.assertEqual(self.ids(self.m.tags_for_insider([reason])), [tid])

    def test_insider_dedup_and_first_match_wins(self):
        tags = self.m.tags_for_insider(["unusual_login_hour", "unusual_login_hour again", "powershell + 4625"])
        # Same technique+name de-duplicated; "powershell" matches before "4625" in the ordered map.
        self.assertEqual(self.ids(tags), ["T1078", "T1059.001"])

    def test_insider_no_reasons(self):
        self.assertEqual(self.m.tags_for_insider([]), [])
        self.assertEqual(self.m.tags_for_insider(None), [])

    def test_ecs_threat_block(self):
        tags = self.m.tags_for_network("DDoS") + self.m.tags_for_network("PortScan")
        block = self.m.ecs_threat_block(tags)
        self.assertEqual(block["framework"], "MITRE ATT&CK")
        self.assertEqual(block["technique"]["id"], ["T1498", "T1046"])
        self.assertEqual(block["tactic"]["name"], ["Discovery", "Impact"])
        self.assertTrue(tags[0]["reference"].startswith("https://attack.mitre.org/techniques/T1498/"))

    def test_subtechnique_reference_url(self):
        tag = self.m.tags_for_network("DoS Hulk")[0]
        self.assertEqual(tag["reference"], "https://attack.mitre.org/techniques/T1499/002/")


if __name__ == "__main__":
    unittest.main()
