"""Unit tests for beacon_detector (synthetic flows only; no model, no network)."""
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import beacon_detector as B  # noqa: E402

T0 = pd.Timestamp("2026-12-25T10:00:00")


def flows(rows):
    return pd.DataFrame([{"Src IP": s, "Dst IP": d, "Dst Port": p, "Protocol": 6,
                          "Timestamp": (T0 + pd.Timedelta(seconds=float(t))).strftime("%d/%m/%Y %I:%M:%S %p"),
                          "Total Length of Fwd Packet": fb, "Total Length of Bwd Packet": bb}
                         for s, d, p, t, fb, bb in rows])


def beacon(src="10.0.0.5", dst="18.0.0.1", port=8080, every=60, n=30, jitter=0.0, seed=1):
    r = np.random.default_rng(seed)
    return [(src, dst, port, i * every + r.uniform(-jitter, jitter), 220, 180) for i in range(n)]


def browsing(src="10.0.0.7", n=60, seed=2):
    r = np.random.default_rng(seed)
    t = np.cumsum(r.exponential(25, n))
    return [(src, "93.0.0.%d" % (i % 3), 443, t[i], int(r.lognormal(7, 1.5)), int(r.lognormal(10, 2))) for i in range(n)]


class BeaconDetectorTest(unittest.TestCase):
    def test_regular_beacon_scores_higher_than_browsing(self):
        nf = B.normalise(flows(beacon() + browsing()))
        hs = B.host_scores(B.channel_scores(nf))
        top = hs.groupby("src")["score"].max()
        assert top["10.0.0.5"] > 0.9
        assert top["10.0.0.5"] - top.get("10.0.0.7", 0) > 0.2

    def test_jitter_lowers_but_keeps_beacon_visible(self):
        a = B.host_scores(B.channel_scores(B.normalise(flows(beacon(jitter=0))))).score.max()
        b = B.host_scores(B.channel_scores(B.normalise(flows(beacon(jitter=20))))).score.max()
        assert a >= b > 0.6

    def test_too_few_connections_are_not_scored(self):
        ch = B.channel_scores(B.normalise(flows(beacon(n=B.MIN_CONN - 1))))
        assert ch.empty

    def test_flow_flags_mark_only_the_hot_channel(self):
        df = flows(beacon() + browsing())
        nf = B.normalise(df)
        ch = B.channel_scores(nf)
        f = B.flow_flags(nf, ch, 0.9)
        assert f[:30].all()
        assert not f[30:].any()

    def test_infra_exclusion_drops_multicast_and_router_dns(self):
        rows = beacon(dst="224.0.0.251", port=5353) + beacon(src="10.0.0.6", dst="192.168.1.1", port=53, seed=3)
        nf = B.normalise(flows(rows))
        assert not B.channel_scores(nf).empty
        cfg = B.BeaconConfig(exclude_infra=True)
        assert B.channel_scores(nf, cfg).empty
        assert not B.flow_flags(nf, B.channel_scores(nf), 0.0, cfg).any()

    def test_row_order_does_not_change_scores(self):
        df = flows(beacon() + browsing())
        a = B.host_scores(B.channel_scores(B.normalise(df))).sort_values(["src", "win"]).score.to_numpy()
        b = B.host_scores(B.channel_scores(B.normalise(df.sample(frac=1, random_state=0)))).sort_values(["src", "win"]).score.to_numpy()
        assert np.allclose(a, b)


if __name__ == "__main__":
    unittest.main()
