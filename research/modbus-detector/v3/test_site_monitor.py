import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).parent))
from pk3io import R, V  # noqa: E402
from site_monitor import ALERTS, SiteMonitor, incidents  # noqa: E402

HMI, PLC, OTHER = 10, 20, 99
MAC = {HMI: 0xA1, PLC: 0xB2, OTHER: 0xEE}


def polls(start=0, count=4000, latency=0.002, **change):
    """One request and one answer per second between a control station and a PLC."""
    p = np.zeros(2 * count, R)
    q, a = p[0::2], p[1::2]
    q["ts"], a["ts"] = start + np.arange(count), start + np.arange(count) + latency
    q["src"], q["dst"], q["sp"], q["dp"] = HMI, PLC, 4000, 502
    a["src"], a["dst"], a["sp"], a["dp"] = PLC, HMI, 502, 4000
    p["proto"], p["flags"], p["ttl"], p["nfr"], p["fc"], p["plen"], p["lat"] = 6, 0x18, 64, 1, 3, 12, -1
    q["smac"], a["smac"], q["addr"], a["lat"] = MAC[HMI], MAC[PLC], 100, latency
    for name, value in change.items():
        p[name] = value
    return p


def bit(ts, value, first=0):
    v = np.zeros(1, V)
    v["ts"], v["cl"], v["sv"], v["fc"], v["addr"], v["prev"], v["val"], v["first"] = ts, HMI, PLC, 1, 5, 0, value, first
    return v


@pytest.fixture(scope="module")
def monitor():
    return SiteMonitor().learn([polls()], [bit(0, 0, first=1)])


def names(monitor, packets, values=np.zeros(0, V)):
    found = monitor.check(packets, values)
    return set(found.check[found.check.isin(ALERTS)])


def test_normal_polling_raises_no_alert(monitor):
    assert names(monitor, polls(9000, 300)) == set()


def test_unknown_sender(monitor):
    p = polls(9000, 300)
    p[10]["src"], p[10]["smac"] = OTHER, MAC[OTHER]
    assert "new_device" in names(monitor, p)


def test_spoofed_flood_is_one_alert_per_window(monitor):
    p = polls(9000, 5)
    flood = np.zeros(500, R)
    flood["ts"], flood["src"], flood["dst"], flood["proto"], flood["flags"], flood["dp"] = 9001, np.arange(1000, 1500), PLC, 6, 2, 502
    found = monitor.check(np.sort(np.concatenate([p, flood]), order="ts"), np.zeros(0, V))
    assert (found.check == "new_device").sum() == 1


def test_man_in_the_middle_is_a_conflict_not_a_replacement(monitor):
    p = polls(9000, 300)
    p["smac"][300:] = MAC[OTHER]  # one card now speaks for both addresses
    result = names(monitor, p)
    assert "mac_conflict" in result


def test_replaced_card_is_reported_once(monitor):
    p = polls(9000, 900)
    p["smac"][p["src"] == PLC] = 0xC3
    found = monitor.check(p, np.zeros(0, V))
    assert (found.check == "card_replaced").sum() == 1 and "mac_conflict" not in set(found.check)


def test_slow_and_late_answers(monitor):
    assert "slow_answers" in names(monitor, polls(9000, 300, latency=0.02))
    p = polls(9000, 300)
    p["lat"][101] = 6
    assert "late_answer" in names(monitor, p)


def test_new_function_and_register(monitor):
    assert {"new_function", "new_register"} <= names(monitor, polls(9000, 20, fc=5))


def test_status_bit_never_seen(monitor):
    assert "new_status" in names(monitor, polls(9000, 20), bit(9003, 1))


def test_ml_score_never_raises_an_alert():
    assert "ml_site" not in ALERTS


def test_repeated_alerts_become_one_incident(monitor):
    p = polls(9000, 300)
    p["src"][p["src"] == HMI] = OTHER
    found = monitor.check(p, np.zeros(0, V))
    new = found[found.check == "new_device"]
    assert len(new) == 30 and len(incidents(new)) == 1


def test_unknown_controller_is_urgent(monitor):
    from levels import level, unknown_controllers

    p = polls(9000, 30)
    assert len(unknown_controllers(monitor, p)) == 0
    p["src"][20] = OTHER
    assert unknown_controllers(monitor, p).tolist() == [1]
    assert level("mac_conflict") == "urgent" and level("new_service") == "review"
