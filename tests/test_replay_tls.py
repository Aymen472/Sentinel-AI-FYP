"""The Phase 2 replay script must check the Elasticsearch certificate. No database and no model is used."""
import ast
import os
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "phase-2" / "sentinel-ai-ml" / "replay_to_elasticsearch.py"
SOURCE = SCRIPT.read_text(encoding="utf-8")


def load_ca_file():
    """Only the path constant and ca_file(): importing the whole script would need the training packages."""
    tree = ast.parse(SOURCE)
    keep = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name == "ca_file")
            or (isinstance(n, ast.Assign) and n.targets[0].id == "DEFAULT_CA_FILE")]
    names = {"os": os, "Path": Path, "__file__": str(SCRIPT)}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(SCRIPT), "exec"), names)
    return names


class ReplayTls(unittest.TestCase):
    def test_certificate_check_is_never_switched_off(self):
        self.assertNotIn("verify = False", SOURCE)
        self.assertNotIn("disable_warnings", SOURCE)
        self.assertIn("session.verify = ca_path", SOURCE)

    def test_address_is_one_the_certificate_is_valid_for(self):
        self.assertIn('ELASTICSEARCH_URL = "https://127.0.0.1:9200"', SOURCE)  # the certificate does not name localhost

    def test_missing_ca_stops_with_a_clear_message(self):
        with mock.patch.dict(os.environ, {"ES_CA_PATH": str(SCRIPT.parent / "no-such-ca.pem")}):
            with self.assertRaisesRegex(FileNotFoundError, "CA certificate was not found"):
                load_ca_file()["ca_file"]()

    def test_default_is_the_project_ca(self):
        self.assertTrue(load_ca_file()["DEFAULT_CA_FILE"].as_posix().endswith(
            "phase-1/Sentinel AI/elasticsearch/config/certs/kibana/elasticsearch-ca.pem"))


if __name__ == "__main__":
    unittest.main()
