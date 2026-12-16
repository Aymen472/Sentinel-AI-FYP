"""Offline tests for phase-3 explain_hybrid.py with toy models (no frozen model is loaded)."""
import unittest

import numpy as np

from _paths import ROOT, load

E = load("sentinel_explain_hybrid", ROOT / "phase-3" / "sentinel-ai-inference" / "explain_hybrid.py")
F = [f"f{i}" for i in range(20)]
COEF = np.linspace(-1, 1, 20) / 10


class _Proba:
    def __init__(self, fn):
        self.fn = fn

    def predict_proba(self, df):
        p = self.fn(df.to_numpy())
        return np.c_[1 - p, p]


class _Dnn:
    def __init__(self, fn):
        self.fn = fn

    def predict(self, X, verbose=0, batch_size=0):
        return self.fn(X)[:, None]


class _Scaler:
    def transform(self, df):
        return df.to_numpy()


def _engine(fn):
    class Eng:
        pass
    e = Eng()
    e.features = F
    e.weights = {"random_forest": 0.1, "xgboost": 0.1, "dnn": 0.8}
    e.rf, e.xgb, e.dnn, e.scaler = _Proba(fn), _Proba(fn), _Dnn(fn), _Scaler()
    return e


def _linear(X):
    return 0.5 + X @ COEF


def _interaction(X):
    return 1 / (1 + np.exp(-(X[:, 0] * X[:, 1] + X[:, 2] - X[:, 3] * X[:, 4] + X @ COEF)))


REF = {"reference": {f: 0.0 for f in F}, "description": "zeros"}


class TestExplainHybrid(unittest.TestCase):
    def setUp(self):
        self.x = np.random.default_rng(1).normal(size=20)

    def test_exact_linear_matches_closed_form(self):
        ex = E.HybridExplainer(_engine(_linear), REF)
        out = ex.explain({f: (self.x[i] if i < 8 else 0.0) for i, f in enumerate(F)})
        self.assertEqual(out["method"], "exact_shapley")
        for i, f in enumerate(F[:8]):
            self.assertAlmostEqual(out["_all"][f], COEF[i] * self.x[i], places=7)

    def test_additivity_exact_and_kernel(self):
        ex = E.HybridExplainer(_engine(_interaction), REF)
        for n_feat in (6, 20):
            out = ex.explain({f: (self.x[i] if i < n_feat else 0.0) for i, f in enumerate(F)})
            self.assertLess(out["additivity_error"], 1e-9)
            self.assertEqual(out["method"], "exact_shapley" if n_feat <= E.EXACT_MAX_PLAYERS else "kernel_shap")

    def test_kernel_close_to_exact(self):
        ex = E.HybridExplainer(_engine(_interaction), REF)
        v = {f: (self.x[i] if i < 10 else 0.0) for i, f in enumerate(F)}
        exact = ex.explain(v)
        old = E.EXACT_MAX_PLAYERS
        E.EXACT_MAX_PLAYERS = 0
        try:
            kern = ex.explain(v, n_samples=2048)
        finally:
            E.EXACT_MAX_PLAYERS = old
        self.assertLess(max(abs(exact["_all"][k] - kern["_all"][k]) for k in exact["_all"]), 0.01)
        self.assertEqual(E.top_pairs(exact, 3), E.top_pairs(kern, 3))

    def test_reference_flow_has_no_players_and_public_drops_vector(self):
        ex = E.HybridExplainer(_engine(_linear), REF)
        out = ex.explain({f: 0.0 for f in F})
        self.assertEqual(out["players"], 0)
        self.assertNotIn("_all", E.public(out))
        self.assertEqual(out["reference"], "benign median, all protocols")

    def test_chunked_locked_scoring_matches_unchunked(self):
        import threading
        v = {f: float(self.x[i]) for i, f in enumerate(F)}
        plain = E.HybridExplainer(_engine(_interaction), REF).explain(v)
        old = E.SCORE_CHUNK
        E.SCORE_CHUNK = 64  # force many chunks, each taken under the shared lock
        try:
            lock = threading.Lock()
            locked = E.HybridExplainer(_engine(_interaction), REF, model_lock=lock).explain(v)
        finally:
            E.SCORE_CHUNK = old
        self.assertFalse(lock.locked())
        self.assertEqual(plain["method"], locked["method"])
        for k in plain["_all"]:
            self.assertAlmostEqual(plain["_all"][k], locked["_all"][k], places=12)
        self.assertLess(locked["additivity_error"], 1e-9)

    def test_protocol_matched_reference(self):
        fp = ["Protocol"] + F[1:]
        ref = {"reference": {f: 0.0 for f in fp}, "description": "zeros",
               "by_protocol": {"6": dict({f: 0.05 for f in fp}, Protocol=6.0),
                               "17": dict({f: -0.05 for f in fp}, Protocol=17.0)}}
        eng = _engine(_interaction)
        eng.features = fp
        ex = E.HybridExplainer(eng, ref)
        for proto in (6, 17):
            v = {f: float(self.x[i]) for i, f in enumerate(fp)}
            v["Protocol"] = float(proto)
            out = ex.explain(v)
            self.assertIn(f"protocol {proto}", out["reference"])
            self.assertEqual(out["_all"].get("Protocol", 0.0), 0.0)
            self.assertNotIn("Protocol", E.top_pairs(out, 20))
            self.assertLess(out["additivity_error"], 1e-9)
            self.assertAlmostEqual(out["reference_score"], float(ex.score_matrix(ex.r_by_proto[proto][None, :])[0]),
                                   places=6)
        # a protocol with no matched reference falls back to the global one, where Protocol is a player
        v = {f: float(self.x[i]) for i, f in enumerate(fp)}
        v["Protocol"] = 1.0
        out = ex.explain(v)
        self.assertEqual(out["reference"], "benign median, all protocols")
        self.assertIn("Protocol", out["_all"])
        self.assertLess(out["additivity_error"], 1e-9)


if __name__ == "__main__":
    unittest.main()
