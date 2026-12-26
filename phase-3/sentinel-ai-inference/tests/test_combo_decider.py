"""combo_decider: live beacon v2 features equal the offline ones at the last flow of each channel (host) in a bin (the
offline features use the whole bin; earlier flows see only part of it), and live escalation follows host_escalation. Synthetic flows; no model is loaded."""
import math
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import beacon_v2 as B2  # noqa: E402
import combo_decider as C  # noqa: E402
import host_escalation as E  # noqa: E402


def flows(n=400, seed=3):
    r = np.random.default_rng(seed)
    t = np.sort(r.uniform(0, 3 * 7200, n)) + 1.7e9
    return pd.DataFrame({"src": r.choice(["10.0.0.5", "10.0.0.6"], n), "dst": r.choice(["a", "b", "c", "d"], n),
                         "dport": r.choice([80, 443, 8080], n), "t": t,
                         "bytes": r.choice([0.0, 120.0, 5000.0], n), "pkts": r.integers(1, 9, n).astype(float),
                         "dur": r.uniform(0, 3, n)})


class LiveBeaconFeatures(unittest.TestCase):
    def test_last_flow_of_each_bin_matches_offline(self):
        nf = flows()
        off = B2.features(nf)
        states, live = {}, []
        for r in nf.itertuples():
            st = states.setdefault(r.src, C.BeaconHostState())
            live.append(st.add(r.dst, r.dport, r.t, r.bytes, r.pkts, r.dur))
        live = pd.DataFrame(live)[off.columns]
        checked = 0
        for w in B2.WINDOWS_S:
            cols = [c for c in off.columns if c.startswith(f"w{w // 60}_")]
            win = np.floor(nf["t"] / w).astype("int64").astype(str)
            # channel features are complete at the channel's last flow in the bin; the host features (h_dsts, share)
            # only at the host's last flow in the bin
            host_cols = [c for c in cols if c.endswith(("_h_dsts", "_share"))]
            chan_cols = [c for c in cols if c not in host_cols]
            for cs, key in ((chan_cols, nf["src"] + "|" + nf["dst"] + "|" + win), (cols, nf["src"] + "|" + win)):
                last = ~key.duplicated(keep="last").to_numpy()
                np.testing.assert_allclose(live.loc[last, cs].to_numpy(float), off.loc[last, cs].to_numpy(float),
                                           rtol=1e-9, atol=1e-12, equal_nan=True)
                checked += int(last.sum())
        self.assertGreater(checked, 20)


class LiveEscalation(unittest.TestCase):
    def test_same_as_offline_rule(self):
        r = np.random.default_rng(5)
        n = 600
        src = r.choice(["h1", "h2", "h3"], n)
        t = np.sort(r.uniform(0, 4 * 3600, n))
        base = r.random(n) < np.where(src == "h1", 0.6, 0.03)
        low = base | (r.random(n) < 0.5)
        off, hosts = E.escalate(src, t, base, low, C.ESC_K, min_frac=C.ESC_FRAC)
        dec = C.ComboDecider.__new__(C.ComboDecider)
        dec.esc, dec.counts = C.OrderedDict(), {"hosts_escalated": 0}
        live = np.array([C.ComboDecider._escalate(dec, s, ti, b, lo)["escalated"] or b
                         for s, ti, b, lo in zip(src, t, base, low)])
        np.testing.assert_array_equal(live, off)
        self.assertIn("h1", hosts)


if __name__ == "__main__":
    unittest.main()
