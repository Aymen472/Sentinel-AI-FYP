import shutil
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from modbus_detector import MODEL_DIR, ModbusDetector, PacketGuard  # noqa: E402
from site_baseline import FL, CX, MB  # noqa: E402

CLIENT, PLC = 10, 20


def traffic(n=400):
    rng = np.random.default_rng(0)
    flows = pd.DataFrame({c: rng.normal(10, 1, n) for c in dict.fromkeys(MB + FL + CX)})
    flows["mb_badlen"] = 0.0
    flows["mb_max_frames"] = 1.0
    flows["mb_unanswered"] = 0.0
    flows["t"] = np.arange(n, dtype=float)
    flows["cl"], flows["ot"] = CLIENT, PLC
    flows["Src Port"], flows["Dst Port"], flows["is502"] = 40000, 502, 1
    requests = pd.DataFrame({"i": np.arange(n), "cl": CLIENT, "sv": PLC, "fc": 3, "addr": 100})
    return flows, requests


@pytest.fixture(scope="module")
def detector():
    return ModbusDetector().learn(*traffic())


def one(**changes):
    flows, requests = traffic(1)
    for name, value in changes.items():
        (requests if name in ("fc", "addr") else flows)[name] = value
    return flows, requests


def test_known_traffic_passes_the_two_rule_layers(detector):
    result = detector.score(*one()).iloc[0]
    assert not result["allow"] and not result["protocol"]


@pytest.mark.parametrize("change", [{"cl": 99}, {"fc": 5}, {"addr": 7}, {"Dst Port": 22}])
def test_anything_new_at_the_site_is_flagged(detector, change):
    result = detector.score(*one(**change)).iloc[0]
    assert result["allow"] and result["alert"] and "allow" in result["reason"]


@pytest.mark.parametrize("change", [{"mb_badlen": 1.0}, {"mb_max_frames": 4.0}, {"mb_unanswered": -1.0}])
def test_broken_modbus_is_flagged(detector, change):
    assert detector.score(*one(**change)).iloc[0]["protocol"]


def test_short_learning_period_uses_the_global_threshold():
    short = ModbusDetector().learn(*traffic(20))
    assert short.threshold == short.config["global_threshold"]


def test_score_needs_a_learning_period():
    with pytest.raises(RuntimeError):
        ModbusDetector().score(*one())


def test_changed_model_file_is_rejected(tmp_path):
    shutil.copytree(MODEL_DIR, tmp_path / "model")
    with open(tmp_path / "model" / "modbus_ml.txt", "a") as handle:
        handle.write("\n")
    with pytest.raises(ValueError):
        ModbusDetector(tmp_path / "model")


def test_model_has_no_address_or_port_input():
    features = ModbusDetector().config["features"]
    assert not [f for f in features if any(w in f.lower() for w in ("src ip", "dst ip", "src port", "dst port", "ttl", "win"))]


def test_packet_guard():
    guard = PacketGuard().learn([1, 2], ["a", "b"])
    result = guard.check([1, 3, 1], ["a", "c", "z"])
    assert result["new_ip"].tolist() == [False, True, False]
    assert result["changed_mac"].tolist() == [False, False, True]
    assert result["alert"].tolist() == [False, True, True]
