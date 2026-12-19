"""Batch scoring must give the same answers as the frozen engine's predict_one. Read-only on the models.

Run (Phase 2 team venv): python tests/test_batch_scoring.py
"""
import os
import sys
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
os.environ["SENTINEL_EXPLAIN"] = "0"

import pandas as pd  # noqa: E402

import live_flow_receiver as recv  # noqa: E402
import throughput_test as T  # noqa: E402
from app import Phase3Predictor, discover_phase2_dir  # noqa: E402

N = int(os.environ.get("BATCH_TEST_FLOWS", "60"))


class BatchScoring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p2 = discover_phase2_dir()
        cls.p = Phase3Predictor(p2)
        cls.flows, _ = T.load_flows(p2, N)

    def test_same_scores_as_frozen_engine(self):
        new = self.p.predict_flows(self.flows)
        self.assertGreater(max(r["batch_size"] for r in new), 1)
        worst = 0.0
        mc = self.p.mc_model.predict_proba(pd.DataFrame(self.flows)[self.p.mc_features])
        for f, r, probs in zip(self.flows, new, mc):
            self.assertEqual(r["family_hypothesis"], str(self.p.mc_encoder.inverse_transform([probs.argmax()])[0]))
            self.assertAlmostEqual(r["family_hypothesis_score"], float(probs.max()), places=5)
            old = self.p.hybrid.predict_one(f)
            self.assertEqual(old["prediction"], r["prediction"])
            self.assertEqual(old["model"], r["model_name"])
            for k, v in old["model_scores"].items():
                worst = max(worst, abs(v - r["model_scores"][k]))
        print(f"\nflows={len(new)} largest model score difference={worst:.2e}")
        self.assertLess(worst, 1e-5)

    def test_concurrent_callers_get_their_own_answer(self):
        want = [r["attack_score"] for r in self.p.predict_flows(self.flows)]
        got = [None] * len(self.flows)

        def one(i):
            got[i] = self.p.predict_flow(self.flows[i])["attack_score"]
        ts = [threading.Thread(target=one, args=(i,)) for i in range(len(self.flows))]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        for a, b in zip(want, got):
            self.assertAlmostEqual(a, b, places=5)

    def test_explainer_scores_match_the_prediction(self):
        from explain_hybrid import HybridExplainer
        ex = HybridExplainer(self.p.hybrid, model_lock=self.p.lock)
        for f in self.flows[:4]:
            e = ex.explain(f)
            self.assertAlmostEqual(e["score"], self.p.hybrid.predict_one(f)["attack_score"], places=5)
            self.assertLess(e["additivity_error"], 1e-6)

    def test_error_reaches_every_caller(self):
        orig = self.p._score_rows
        self.p._score_rows = lambda rows: 1 / 0
        try:
            with self.assertRaises(RuntimeError):
                self.p.predict_flows(self.flows[:3])
        finally:
            self.p._score_rows = orig
        self.assertEqual(len(self.p.predict_flows(self.flows[:3])), 3)  # the scoring thread is still alive


class ReceiverBulk(unittest.TestCase):
    def test_refused_document_is_reported_and_others_kept(self):
        st = recv.ReceiverState("http://api", "https://es", "idx", ("u", "p"), Path("ca.pem"), False)
        st.push_secret = ""
        pred = dict(alert=False, prediction="BENIGN", attack_score=0.0, threshold=0.02, model_name="m", confidence=1.0,
                    risk_score=0.0, severity="none", threat_type="benign", score_note="", model_scores={},
                    model_weights={}, family_hypothesis="BENIGN", family_hypothesis_score=1.0, family_note="")
        sent = []

        class R:
            def __init__(self, b): self.b = b
            def raise_for_status(self): pass
            def json(self): return self.b

        def post(url, **kw):
            sent.append((url, kw))
            if url.endswith("/predict/batch"):
                return R({"predictions": [pred, pred]})
            return R({"items": [{"index": {"_id": "1", "_index": "idx", "result": "created"}},
                                {"index": {"error": {"reason": "bad"}}}]})
        st.http.post = post
        out = st.process_flows([{"flow_id": "a"}, {"flow_id": "b"}])
        self.assertEqual([o["status"] for o in out], ["ok", "error"])
        self.assertEqual((st.processed_flows, st.es_errors), (1, 1))
        self.assertEqual(sent[1][1]["verify"], "ca.pem")


if __name__ == "__main__":
    unittest.main()
