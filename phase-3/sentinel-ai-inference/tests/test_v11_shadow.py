"""StreamContext (live, one flow at a time) must equal the training-time context code on a time-ordered stream.

Run (Phase 2 venv): python -m pytest phase-3/sentinel-ai-inference/tests/test_v11_shadow.py -q
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
P3 = HERE.parent
ML = P3.parents[1] / "phase-2" / "sentinel-ai-ml"
for p in (str(P3), str(ML)):
    if p not in sys.path:
        sys.path.insert(0, p)

from v11_shadow import StreamContext, _ts_seconds, adapt_exporter, choose_threshold  # noqa: E402


def _stream(n=2500, seed=0):
    rng = np.random.default_rng(seed)
    src = rng.choice([f"10.0.0.{i}" for i in range(30)], n)
    dst = rng.choice([f"192.168.1.{i}" for i in range(6)], n)
    sport = rng.integers(1000, 1100, n)
    dport = rng.choice([22, 80, 443, 445, 3389] + list(range(1, 60)), n)
    t = pd.Timestamp("2017-07-07") + pd.to_timedelta(np.sort(rng.integers(0, 20_000, n)), unit="s")
    ts = pd.Series(t).dt.strftime("%Y-%m-%dT%H:%M:%S").to_numpy()
    return src, dst, sport, dport, ts


def test_stream_context_matches_training_code():
    import generalisation_v7 as V7
    import generalisation_v9 as V9
    src, dst, sport, dport, ts = _stream()
    ref = np.hstack([V7.context_features(src, dst, sport, dport, pd.Series(ts)), V9.dst_context(src, dst, dport, ts)])
    sc = StreamContext()
    live = np.array([sc.update(s, d, float(a), float(b), _ts_seconds(t))
                     for s, d, a, b, t in zip(src, dst, sport, dport, ts)])
    assert live.shape == ref.shape == (len(src), 11)
    assert np.allclose(live, ref, atol=1e-4), np.abs(live - ref).max(axis=0)


def test_timestamp_parsing():
    assert _ts_seconds(None) is None
    assert _ts_seconds("") is None
    a = _ts_seconds("2017-07-07T12:00:00")
    b = _ts_seconds("2017-07-07 12:00:05")
    assert a is not None and b is not None and abs((b - a) - 5.0) < 1e-6
    assert abs(_ts_seconds(1_500_000_000_000) - 1_500_000_000.0) < 1e-6
    # Java CICFlowMeter writes day first, also for days 1-12
    assert _ts_seconds("07/12/2026 01:02:03 PM") == _ts_seconds("2026-12-07T13:02:03")


def test_exporter_adapter():
    r = {"Total Fwd Packets": 4, "Total Backward Packets": 2, "Total Length of Fwd Packets": 600,
         "Total Length of Bwd Packets": 60, "Subflow Fwd Bytes": 0, "Down/Up Ratio": 0, "Flow Duration": 9}
    out = adapt_exporter(r)
    assert (out["Subflow Fwd Bytes"], out["Subflow Bwd Bytes"], out["Down/Up Ratio"]) == (100.0, 10.0, 0.5)
    assert out["Flow Duration"] == 9 and r["Subflow Fwd Bytes"] == 0  # others untouched, input not modified
    assert adapt_exporter({})["Down/Up Ratio"] == 0.0


def test_calibrated_threshold_choice():
    import json
    import os
    import tempfile
    saved = os.environ.pop("SENTINEL_V11_OP", None)
    cfg = {"thresholds": {"op1": 0.01, "op5": 0.001}, "default_operating_point": "op1"}
    try:
        with tempfile.TemporaryDirectory() as d:
            assert choose_threshold(Path(d), cfg) == ("op1", 0.01, None)
            f = Path(d) / "java_calibration.json"
            f.write_text(json.dumps({"thresholds": {"java5": 0.04}, "default_operating_point": "java5", "source": "x"}))
            assert choose_threshold(Path(d), cfg) == ("java5", 0.04, "x")
            assert choose_threshold(Path(d), cfg, "op5")[:2] == ("op5", 0.001)
            os.environ["SENTINEL_V11_OP"] = "op1"
            assert choose_threshold(Path(d), cfg)[:2] == ("op1", 0.01)
            del os.environ["SENTINEL_V11_OP"]
            f.write_text("{broken")
            assert choose_threshold(Path(d), cfg)[:2] == ("op1", 0.01)
    finally:
        os.environ.pop("SENTINEL_V11_OP", None)
        if saved is not None:
            os.environ["SENTINEL_V11_OP"] = saved


def test_native_bundle_skips_adapter():
    from v11_shadow import V11Shadow
    r = {"Total Fwd Packets": 4, "Total Backward Packets": 2, "Total Length of Fwd Packets": 600,
         "Total Length of Bwd Packets": 60, "Subflow Fwd Bytes": 7, "Down/Up Ratio": 3}
    sh = V11Shadow.__new__(V11Shadow)
    sh.native = True
    assert sh.adapt(r) == r
    sh.native = False
    assert sh.adapt(r)["Subflow Fwd Bytes"] == 100.0 and sh.adapt(r)["Down/Up Ratio"] == 0.5


if __name__ == "__main__":
    for _name, _fn in list(globals().items()):
        if _name.startswith("test_"):
            _fn()
            print(_name, "passed")
