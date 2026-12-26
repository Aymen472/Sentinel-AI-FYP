import sys
from pathlib import Path

import numpy as np
import pytest

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent / "v3")]
from site_monitor32 import SiteMonitor31  # noqa: E402
from test_site_monitor import HMI, MAC, OTHER, PLC, R, V, bit, polls  # noqa: E402

WEB = (142 << 24) | 5
PC = (192 << 24) | (168 << 16) | 7
NONE = np.zeros(0, V)


def packet(ts, src, dst, sp, dp, flags=0x18, mac=0xEE):
    p = np.zeros(1, R)
    p["ts"], p["src"], p["dst"], p["sp"], p["dp"], p["proto"] = ts, src, dst, sp, dp, 6
    p["flags"], p["ttl"], p["smac"], p["lat"] = flags, 64, mac, -1
    return p


def join(*parts):
    return np.sort(np.concatenate(parts), order="ts")


@pytest.fixture(scope="module")
def monitor():
    web = [packet(t + 0.5, PC, WEB, 50000 + t, 443, 2, 0xC3) for t in range(20)]
    return SiteMonitor31().learn([join(polls(), *web)], [bit(0, 0, first=1)])


def levels(monitor, packets, values=NONE):
    found = monitor.check(packets, values)
    return {(c, level) for c, level in zip(found.check, found.level)}


def test_normal_polling_raises_nothing(monitor):
    assert levels(monitor, polls(9000, 300)) == set()


def test_known_pc_opening_another_web_address_raises_nothing(monitor):
    p = join(polls(9000, 60), packet(9005.5, PC, WEB + 9, 50100, 443, 2, 0xC3))
    assert levels(monitor, p) == set()


def test_unknown_device_at_a_controller_is_urgent(monitor):
    p = join(polls(9000, 60), packet(9005.5, OTHER, PLC, 40000, 502))
    assert ("unknown_at_controller", "urgent") in levels(monitor, p)


def test_unknown_device_elsewhere_is_one_review_item(monitor):
    extra = [packet(9005.5 + 10 * i, OTHER, PC, 40000, 80) for i in range(5)]
    found = monitor.check(join(polls(9000, 60), *extra), NONE)
    assert (found.level == "urgent").sum() == 0
    assert (found.check == "new_device").sum() == 1


def test_port_scan_is_urgent(monitor):
    extra = [packet(9005 + i / 100, PC, HMI, 50000, 1000 + i, 2, 0xC3) for i in range(60)]
    assert ("scan", "urgent") in levels(monitor, join(polls(9000, 60), *extra))


def test_a_jump_of_a_measured_value_is_one_review_item():
    """Half of a 32 bit number jumps from 32753 to 65530 in normal work, as the factory recording showed."""
    history = [np.concatenate([register(t, 100 + t % 3, 100 + (t + 1) % 3) for t in range(2000)])]
    monitor = SiteMonitor31().learn([polls()], history)
    found = monitor.check(polls(9000, 60), np.concatenate([register(9001 + 10 * i, 100, 60000) for i in range(5)]))
    assert (found.level == "urgent").sum() == 0
    assert (found.check == "value_step").sum() == 1


def register(ts, before, value):
    v = bit(ts, value)
    v["fc"], v["prev"] = 3, before
    return v
