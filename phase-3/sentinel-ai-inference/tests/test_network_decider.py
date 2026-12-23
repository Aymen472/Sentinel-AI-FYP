"""SENTINEL_NETWORK_DECIDER: who decides a network alert (user decision 2026-12-23).

v11j decides when it scored the flow; v4 is kept as second opinion; flows v11 cannot score fall back to v4;
decider=v4 restores the earlier behaviour. Runs without loading any model (stub predictor).
Usage (Phase 2 venv): python tests/test_network_decider.py
"""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app  # noqa: E402

V4_THR = 0.0201


def predictor(decider):
    v11 = SimpleNamespace(dir=Path("runs/cicids_v11j_live/bundle_all"), op="java5")
    return SimpleNamespace(hybrid=SimpleNamespace(threshold=V4_THR, weights={"rf": 1.0}), explainer=None,
                           explain_mode="async", v11=v11, v11_error=None, decider=decider)


def response(decider, v4_score, v11, meta=None):
    res = {"score": v4_score, "model_scores": {"rf": v4_score}, "family": "PortScan", "family_score": 0.9,
           "batch_size": 1, "v11": v11}
    return app.Phase3Predictor._build_response(predictor(decider), {}, {}, res, 1.0, meta)


SCORED_LOW = {"status": "scored", "score": 0.05, "alert": False, "threshold": 0.331, "operating_point": "java5"}
SCORED_HIGH = {"status": "scored", "score": 0.95, "alert": True, "threshold": 0.331, "operating_point": "java5"}
NO_CONTEXT = {"status": "no_context", "note": "no source/destination IP"}


def test_v11j_decides_and_v4_is_second_opinion():
    r = response("v11j", 0.5, SCORED_LOW)  # v4 says ATTACK, v11j says BENIGN
    assert r["decided_by"] == "v11j" and r["prediction"] == "BENIGN" and r["alert"] is False
    assert r["threshold"] == 0.331 and r["attack_score"] == 0.05
    assert r["v4_second_opinion"] == {"prediction": "ATTACK", "attack_score": 0.5, "threshold": V4_THR,
                                      "alert": True, "role": "second opinion"}
    r = response("v11j", 0.001, SCORED_HIGH)  # v11j says ATTACK, v4 says BENIGN
    assert r["alert"] is True and r["severity"] == "high" and r["threat_type"] == "PortScan"
    assert "bundle_all" in r["model_name"] and r["v4_second_opinion"]["alert"] is False


def test_fallback_to_v4_when_v11_cannot_score():
    for v11 in (NO_CONTEXT, {"status": "error", "error": "x"}, None):
        r = response("v11j", 0.5, v11)
        assert r["decided_by"] == "v4_fallback" and r["alert"] is True and r["threshold"] == V4_THR
        assert r["model_name"] == app.MODEL_NAME and r["v4_second_opinion"]["role"] == "decision"


def test_replay_rows_are_decided_by_v4():
    r = response("v11j", 0.5, SCORED_LOW, {"src_ip": "a", "dst_ip": "b", "test_run": True})
    assert r["decided_by"] == "v4_replay" and r["alert"] is True and r["threshold"] == V4_THR
    r = response("v11j", 0.5, SCORED_LOW, {"src_ip": "a", "dst_ip": "b", "test_run": False})
    assert r["decided_by"] == "v11j" and r["alert"] is False


def test_decider_v4_is_the_old_behaviour():
    r = response("v4", 0.001, SCORED_HIGH)
    assert r["decided_by"] == "v4" and r["alert"] is False and r["attack_score"] == 0.001
    r = response("v4", 0.5, SCORED_LOW)
    assert r["alert"] is True and r["v4_second_opinion"]["role"] == "decision"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
