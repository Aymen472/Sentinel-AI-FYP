"""Packages for other computers (endpoints/): no secrets, no fixed addresses, certificate always checked."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "endpoints"
FILES = [p for p in ROOT.rglob("*") if p.is_file() and "dist" not in p.parts]


class TestEndpointPackages(unittest.TestCase):
    def test_no_secret_and_no_real_address(self):
        self.assertGreater(len(FILES), 8)
        for p in FILES:
            t = p.read_text(encoding="utf-8")
            self.assertNotIn("BEGIN ", t.replace("BEGIN CERTIFICATE", ""), p.name)
            self.assertNotRegex(t.lower(), r"password\s*[:=]\s*\S", p.name)
            self.assertLessEqual(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", t)), {"192.168.1.20", "127.0.0.1", "2.5.29.17"}, p.name)  # the last one is a certificate field, not an address

    def test_certificate_is_always_checked(self):
        for p in ROOT.rglob("*.template.yml"):
            t = p.read_text(encoding="utf-8")
            self.assertIn("certificate_authorities", t, p.name)
            self.assertNotRegex(t, r"verification_mode:\s*(none|certificate)\b", p.name)
        self.assertIn("-verify_hostname", (ROOT / "linux" / "install.sh").read_text(encoding="utf-8"))
        self.assertIn("RemoteCertificateNameMismatch", (ROOT / "windows" / "install_endpoint.ps1").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
