"""r7_shadow: the live shadow gives the same window scores as the offline R7 code (parity/zero_day_r7_table.py) when
flows arrive in time order; it never scores a host before L windows; late flows are left out; state survives a
restart. Synthetic flows; no model is loaded."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "parity"))
import host_window as H  # noqa: E402
import r7_shadow as R  # noqa: E402


def flows(hours=7.0, seed=5, change_at=None):
    r = np.random.default_rng(seed)
    n = int(hours * 120)
    t = np.sort(r.uniform(0, hours * 3600, n)) + 1.8e9
    peers = np.array(["8.8.8.8", "1.1.1.1", "93.184.216.34", "142.250.0.1"])
    d = pd.DataFrame({"src": r.choice(["192.168.5.10", "192.168.5.11"], n), "dst": r.choice(peers, n),
                      "dport": r.choice([53, 443, 80], n), "proto": r.choice([6, 17], n, p=[0.8, 0.2]), "t": t,
                      "fb": r.choice([60.0, 900.0, 4000.0], n), "bb": r.choice([0.0, 1500.0, 30000.0], n),
                      "fp": r.integers(1, 9, n).astype(float), "bp": r.integers(0, 9, n).astype(float),
                      "dur": r.uniform(0, 3e6, n)})
    if change_at is not None:  # the host starts beaconing to one new peer on an odd port
        m = (d["t"] > d["t"].min() + change_at * 3600) & (d["src"] == "192.168.5.10")
        d.loc[m, ["dst", "dport", "proto", "fb", "bb"]] = ["203.0.113.7", 4444, 6, 0.0, 0.0]
    return d


def _payload(d):
    rows = [{"Destination Port": float(x.dport), "Total Length of Fwd Packets": x.fb, "Total Length of Bwd Packets": x.bb,
             "Total Fwd Packets": x.fp, "Total Backward Packets": x.bp, "Flow Duration": x.dur} for x in d.itertuples()]
    metas = [{"src_ip": x.src, "dst_ip": x.dst, "protocol": x.proto} for x in d.itertuples()]
    return rows, metas, d["t"].tolist()


def offline(d, cfg):
    import zero_day_r7_table as T
    er = H.endpoint_rows(d["src"], d["dst"], d["dport"], d["proto"], d["t"], d["fb"], d["bb"], d["fp"], d["bp"], d["dur"])
    W = H.window_features(er)
    floor = np.array([cfg["floor"][f] for f in H.FEATURES])
    return T.sb_scores(W, cfg["L"], floor)


class R7Shadow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = json.loads(R.CONFIG.read_text(encoding="utf-8"))

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, d, batches=7, shadow=None):
        s = shadow or R.R7Shadow(reports=Path(self.tmp.name), load_state=False)
        rows, metas, ts = _payload(d)
        for idx in np.array_split(np.arange(len(rows)), batches):
            s.observe([rows[i] for i in idx], [metas[i] for i in idx], [ts[i] for i in idx])
        return s

    def _log(self):
        p = Path(self.tmp.name) / "r7_shadow_log.jsonl"
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []

    def test_live_equals_offline(self):
        d = flows(change_at=5.0)
        self._run(d)
        off = offline(d, self.cfg)
        live = self._log()
        self.assertTrue(live, "no window scored")
        for e in live:
            key = (e["host"], e["window_start_epoch"] // H.BIN_S)
            self.assertAlmostEqual(e["score"], round(float(off.loc[key]), 3), places=3)
        self.assertTrue(any(e["would_alert"] for e in live if e["host"] == "192.168.5.10"))

    def test_nothing_scored_before_baseline(self):
        self._run(flows(hours=3.5))
        self.assertEqual(self._log(), [])

    def test_late_flow_left_out(self):
        d = flows(hours=1.0)
        s = self._run(d.sort_values("t"), batches=1)
        late = d.iloc[[0]].copy()
        rows, metas, ts = _payload(late)
        s.observe(rows, metas, ts)
        self.assertGreaterEqual(s.counts["late_flows"], 1)

    def test_no_protocol_counted(self):
        s = R.R7Shadow(reports=Path(self.tmp.name), load_state=False)
        s.observe([{"Destination Port": 443.0}], [{"src_ip": "192.168.5.10", "dst_ip": "8.8.8.8"}], [1.8e9])
        self.assertEqual(s.counts["no_protocol"], 1)

    def test_state_survives_restart(self):
        d = flows(change_at=5.0)
        half = d["t"] < d["t"].min() + 4.5 * 3600
        self._run(d[half])
        s2 = R.R7Shadow(reports=Path(self.tmp.name), load_state=True)
        self._run(d[~half], shadow=s2)
        off = offline(d, self.cfg)
        live = self._log()
        self.assertTrue(live)
        for e in live:
            key = (e["host"], e["window_start_epoch"] // H.BIN_S)
            self.assertAlmostEqual(e["score"], round(float(off.loc[key]), 3), places=3)


if __name__ == "__main__":
    unittest.main()
