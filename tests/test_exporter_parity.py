"""L6a: exporter parity harness + opt-in live unit adapter (synthetic self-tests, no real data)."""
import os
import unittest

import numpy as np
import pandas as pd

from _paths import ROOT, load

P3 = ROOT / "phase-3" / "sentinel-ai-inference"
ffm = load("flow_feature_map", P3 / "flow_feature_map.py", add_dir_to_path=True)
parity = load("sentinel_p3_exporter_parity", P3 / "parity" / "exporter_parity.py")
adapter_mod = load("sentinel_p3_live_unit_adapter", P3 / "live_unit_adapter.py")

FEATS = list(ffm.CICIDS_FEATURES)
TIME = set(ffm.TIME_UNIT_FEATURES)


def synthetic_pairs(n=400, seed=1):
    rng = np.random.default_rng(seed)
    ref = pd.DataFrame(rng.lognormal(3, 2, size=(n, len(FEATS))), columns=FEATS)
    cand = ref.copy()
    for f in TIME:
        cand[f] = ref[f] / 1_000_000.0  # exporter that emits seconds instead of microseconds
    return ref, cand


class TestParityHarness(unittest.TestCase):
    def test_detects_pure_unit_mismatch_and_adapter_fixes_it(self):
        ref, cand = synthetic_pairs()
        summary, per, scales, accepted = parity.evaluate_pairs(ref, cand, FEATS, source_time_unit="s")
        self.assertEqual(summary["features_differing_before"], len(TIME))  # 23 time features differ
        self.assertEqual(summary["features_differing_after_adapter"], 0)
        self.assertEqual(len(accepted), len(FEATS))

    def test_semantic_difference_is_not_hidden(self):
        ref, cand = synthetic_pairs()
        rng = np.random.default_rng(7)
        cand["SYN Flag Count"] = rng.integers(0, 3, len(cand))  # unrelated values: no scale can fix this
        summary, per, scales, accepted = parity.evaluate_pairs(ref, cand, FEATS, source_time_unit="s")
        self.assertNotIn("SYN Flag Count", accepted)
        self.assertFalse(per["SYN Flag Count"]["after"]["matches"])

    def test_scale_learned_on_calibration_half_only(self):
        ref, cand = synthetic_pairs()
        cand["Flow Bytes/s"] = ref["Flow Bytes/s"] / 8.0  # e.g. bits vs bytes
        _s, per, scales, accepted = parity.evaluate_pairs(ref, cand, FEATS, source_time_unit="s")
        self.assertAlmostEqual(scales["Flow Bytes/s"], 8.0, places=6)
        self.assertIn("Flow Bytes/s", accepted)

    def test_original_timestamp_to_utc_minute(self):
        s = pd.Series(["7/7/2017 4:14", "4/7/2017 9:05", "5/7/2017 12:30"])
        out = parity._orig_utc_minute(s).astype(str).tolist()
        self.assertEqual(out, ["2017-07-07 19:14:00", "2017-07-04 12:05:00", "2017-07-05 15:30:00"])


class TestLiveUnitAdapter(unittest.TestCase):
    def setUp(self):
        os.environ.pop(adapter_mod.ENV_FLAG, None)

    def test_default_off_is_noop(self):
        feats = {f: 1.0 for f in FEATS}
        out, meta = adapter_mod.maybe_adapt(feats, FEATS)
        self.assertIs(out, feats)
        self.assertIsNone(meta)

    def test_only_accepted_features_are_trusted(self):
        cfg = {"config_id": "t", "source_time_unit": "s", "scales": {"Flow Bytes/s": 8.0},
               "accepted_features": ["Flow Duration", "Flow Bytes/s"]}
        a = adapter_mod.LiveUnitAdapter(cfg)
        out, meta = a.transform({"Flow Duration": 2.0, "Flow Bytes/s": 10.0, "SYN Flag Count": 1.0}, FEATS)
        self.assertEqual(out["Flow Duration"], 2_000_000.0)
        self.assertEqual(out["Flow Bytes/s"], 80.0)
        self.assertEqual(out["SYN Flag Count"], 1.0)
        self.assertEqual(meta["trusted_feature_count"], 2)
        self.assertFalse(meta["contract_equivalent"])
        self.assertIn("SYN Flag Count", meta["untrusted_features"])

    def test_flag_on_without_config_reports_not_applied(self):
        os.environ[adapter_mod.ENV_FLAG] = "1"
        try:
            out, meta = adapter_mod.maybe_adapt({"Flow Duration": 1.0}, FEATS, config_path=P3 / "parity" / "does_not_exist.json")
            self.assertFalse(meta["applied"])
        finally:
            os.environ.pop(adapter_mod.ENV_FLAG, None)


if __name__ == "__main__":
    unittest.main()
