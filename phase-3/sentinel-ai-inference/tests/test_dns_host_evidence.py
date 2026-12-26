"""Unit tests for dns_host_evidence (synthetic data; tshark is not called)."""
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dns_host_evidence as D  # noqa: E402


def dns(rows):
    return pd.DataFrame(rows, columns=["t", "client", "rcode", "qname", "answers"])


class Evidence(unittest.TestCase):
    def test_unresolved_share(self):
        d = dns([[700.0, "10.0.0.5", 0, "a.example", "93.184.216.34"]])
        src = ["10.0.0.5"] * 4
        dst = ["93.184.216.34", "93.184.216.34", "8.8.4.4", "93.184.216.34"]
        t = [0.0, 800.0, 900.0, 650.0]  # t=0 is warm-up; t=650 is before the answer
        e = D.evidence(src, dst, [443] * 4, t, d)
        # at t=900: counted flows 650 (unresolved), 800 (resolved), 900 (unresolved) -> 2/3
        self.assertAlmostEqual(e.loc[2, "unresolved_share"], 2 / 3)
        self.assertAlmostEqual(e.loc[3, "unresolved_share"], 1.0)

    def test_private_and_dns_ports_skipped(self):
        e = D.evidence(["10.0.0.5"] * 2, ["10.0.0.1", "1.1.1.1"], [445, 53], [700.0, 800.0], dns([]))
        self.assertEqual(e["unresolved_share"].tolist(), [0.0, 0.0])

    def test_nxdomain_and_domains(self):
        rows = [[100.0 + i, "10.0.0.5", 3 if i < 6 else 0, f"x{i}.example", ""] for i in range(10)]
        e = D.evidence(["10.0.0.5"], ["1.2.3.4"], [80], [200.0], dns(rows))
        self.assertAlmostEqual(e.loc[0, "nx_share"], 0.6)
        self.assertEqual(e.loc[0, "n_domains"], 10)
        e = D.evidence(["10.0.0.5"], ["1.2.3.4"], [80], [104.0], dns(rows))
        self.assertEqual(e.loc[0, "nx_share"], 1.0)  # 5 responses, all NXDOMAIN


if __name__ == "__main__":
    unittest.main()
