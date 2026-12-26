import sys
from pathlib import Path

import numpy as np
import pytest

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "v3_2"), str(HERE.parent / "v3")]
from site_monitor34 import S7, SiteMonitor34  # noqa: E402
from test_site_monitor import HMI, MAC, OTHER, PLC, R, V, polls  # noqa: E402

NONE = np.zeros(0, V)
LAN = (192 << 24) | (168 << 16)
SERVER, OFFICE, INTRUDER, SIEMENS = LAN + 10, LAN + 11, LAN + 66, LAN + 102
ROUTER = 0x5500AA0010


def packet(ts, src, dst, sp, dp, flags=2, card=None, **more):
    p = np.zeros(1, R)
    p["ts"], p["src"], p["dst"], p["sp"], p["dp"], p["proto"] = ts, src, dst, sp, dp, 6
    p["flags"], p["ttl"], p["smac"], p["lat"] = flags, 64, card or 0xF0000 + src % 256, -1
    for name, value in more.items():
        p[name] = value
    return p


def s7(ts, function=4, block=1, offset=0, src=SERVER):
    return packet(ts, src, SIEMENS, 3000, 102, 24, unit=S7, exc=1, txid=function, addr=block, qty=offset, plen=31)


def join(*parts):
    return np.sort(np.concatenate(parts), order="ts")


@pytest.fixture(scope="module")
def monitor():
    parts = [polls()]
    for t in range(0, 4000, 20):
        parts += [packet(t, OFFICE, SERVER, 40000, 445), s7(t), s7(t + 1, function=5, block=7, offset=20)]
        parts += [packet(t + 2, LAN + 200 + i, SERVER, 40000, 445, card=ROUTER) for i in range(6)]
        parts += [packet(t + 3, LAN + 200 + i, SERVER, 40000, 445, card=0xC0 + i) for i in range(6)]
    return SiteMonitor34().learn([join(*parts)], [NONE])


def urgent(monitor, *extra):
    found = monitor.check(join(polls(9000, 60), *extra), NONE)
    return set(found.check[found.level == "urgent"])


def test_learned_traffic_raises_nothing_urgent(monitor):
    assert urgent(monitor, packet(9005, OFFICE, SERVER, 41000, 445), s7(9006), s7(9007, function=5, block=7, offset=20)) == set()


def test_unknown_device_logs_in_and_stays(monitor):
    found = monitor.check(join(polls(9000, 60), packet(9005, INTRUDER, SERVER, 41000, 22), packet(9045, SERVER, INTRUDER, 22, 41000, 24)), NONE)
    assert found.w[found.check == "unknown_login"].tolist() == [0]
    assert found.w[found.check == "intruder_contact"].tolist() == [0, 4]


def test_slow_scan(monitor):
    scan = [packet(9000 + 9 * i, INTRUDER, OFFICE, 41000, 8000 + i) for i in range(6)]
    assert "slow_scan" not in urgent(monitor, *scan[:5])
    assert "slow_scan" in urgent(monitor, *scan)


def test_attacked_computer_calls_back(monitor):
    visit, back = packet(9005, INTRUDER, SERVER, 41000, 8080), packet(9030, SERVER, INTRUDER, 42000, 4444)
    assert "calls_back" not in urgent(monitor, visit)
    assert "calls_back" in urgent(monitor, visit, back)


def test_known_computer_uses_a_new_remote_login(monitor):
    assert "new_login" in urgent(monitor, packet(9005, OFFICE, SERVER, 41000, 3389))


def test_unknown_device_at_a_siemens_controller(monitor):
    assert "unknown_at_machine" in urgent(SiteMonitor34().learn([join(polls(), *[packet(t, SIEMENS, SERVER, 102, 3000, 24, plen=30) for t in range(9)])], [NONE]), packet(9005, INTRUDER, SIEMENS, 41000, 102))


def test_s7_stop_and_new_write_and_flood(monitor):
    assert "s7_new_function" in urgent(monitor, s7(9005, function=0x29))
    assert "s7_new_write" in urgent(monitor, s7(9005, function=5, block=7, offset=24))
    assert "s7_high_rate" in urgent(monitor, *[s7(9001 + i / 10) for i in range(20)])


def test_router_on_its_next_port_is_a_review_item(monitor):
    both = [packet(9004, LAN + 201, SERVER, 40000, 445, card=ROUTER)]  # the router is still active
    both += [packet(9005 + i, LAN + 200, SERVER, 40000, 445, card=c) for i, c in enumerate([0xC0, ROUTER + 1, 0xC0, ROUTER + 1])]
    found = monitor.check(join(polls(9000, 60), *both), NONE)
    assert found.level[found.check == "router_port_changed"].tolist() == ["review"]
    assert "mac_conflict" not in set(found.check)


def test_foreign_card_on_a_routed_address_stays_urgent(monitor):
    both = [packet(9004, LAN + 201, SERVER, 40000, 445, card=ROUTER)]  # the router is still active
    both += [packet(9005 + i, LAN + 200, SERVER, 40000, 445, card=c) for i, c in enumerate([0xC0, 0xBAD0000, 0xC0, 0xBAD0000])]
    assert "mac_conflict" in urgent(monitor, *both)
