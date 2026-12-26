import http.client
import json
import re
import sys
import threading
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

HERE = Path(__file__).resolve().parents[1]
for folder in ("lab", "../v3", "../v3_2", "../v3_4"):
    sys.path.insert(0, str(HERE / folder))

import modbus  # noqa: E402
import monitor  # noqa: E402
import scenarios  # noqa: E402
import viewer  # noqa: E402
from net import DEVICES  # noqa: E402
from pk3io import R, V  # noqa: E402

DEVICE = (10 << 24) + (77 << 16) + 50


class FakeModel:
    """Stands for the detector: reports what the test has put into `found`."""
    found = []
    learned = []

    def learn(self, packets, values):
        FakeModel.learned.append(len(packets[0]))
        return self

    def check(self, p, v):
        rows = [((t - p["ts"].min()) // 10, c, s, level) for t, c, s, level in FakeModel.found if p["ts"].min() <= t <= p["ts"].max()]
        return pd.DataFrame(rows, columns=["w", "check", "subject", "level"])


def traffic(begin, end, src=1):
    p = np.zeros(int(end - begin), R)
    p["ts"], p["src"] = np.arange(begin, end), src
    return p


@pytest.fixture
def live(monkeypatch):
    monkeypatch.setattr(monitor, "SiteMonitor34", FakeModel)
    FakeModel.found, FakeModel.learned = [], []
    m = monitor.LiveMonitor(60)
    m.add(traffic(1000, 1062), np.zeros(0, V))
    assert not m.step(1061)          # the late records of the learning period are still on their way
    assert m.step(1062.5)
    assert FakeModel.learned == [60]
    return m


def play(m, begin, end):
    for t in range(begin, end):
        m.add(traffic(t, t + 1), np.zeros(0, V))
        m.step(t + 1)


def test_quiet_traffic_raises_nothing(live):
    play(live, 1062, 1300)
    assert live.alerts == []


def test_one_attack_is_one_line_and_a_later_one_is_another(live):
    FakeModel.found = [(t, "flood", 0, "urgent") for t in (1105, 1115, 1125, 1305)]
    play(live, 1062, 1400)
    assert [(a["check"], a["first"] // 10, a["last"] // 10) for a in live.alerts] == [("flood", 110, 112), ("flood", 130, 130)]


@pytest.mark.parametrize("begin", [1060.0, 1060.4, 1060.9])
def test_no_moment_is_judged_twice_or_never(live, begin):
    """Every packet of a device, whatever its time in the ten seconds, ends up in exactly one alert."""
    live.packets = live.packets[:0]
    FakeModel.found = [(t + begin % 1, "new_device", t, "review") for t in range(1062, 1190)]
    for t in range(1062, 1200):
        live.add(traffic(t + begin % 1, t + 1 + begin % 1), np.zeros(0, V))
        live.step(t + 1 + begin % 1)
    assert sorted(a["address"] for a in live.alerts) == sorted(monitor.ip(t) for t in range(1062, 1190))
    assert live.late == 0


def test_old_windows_are_not_reported_again_after_an_hour(live):
    FakeModel.found = [(1105, "flood", 0, "urgent")]
    play(live, 1062, 1062 + 2 * monitor.KEEP)
    assert len(live.alerts) == 1
    assert live.packets["ts"].min() >= 1062 + monitor.KEEP - 30


def test_review_item_is_shown_once_and_can_be_approved(live):
    FakeModel.found = [(t, "new_device", DEVICE, "review") for t in range(1105, 1300, 10)]
    live.add(traffic(1100, 1110, DEVICE), np.zeros(0, V))
    play(live, 1062, 1300)
    assert len(live.alerts) == 1
    assert live.approve(1) and live.alerts[0]["approved"]
    assert FakeModel.learned == [60, 70]
    assert not live.approve(1) and not live.approve(99)


def test_stored_profile_starts_without_learning(live):
    m = monitor.LiveMonitor(60)
    m.load(*live.learned)
    FakeModel.found = [(2003, "flood", 0, "urgent")]
    play(m, 2000, 2060)
    assert [a["check"] for a in m.alerts] == ["flood"]


def test_urgent_alert_cannot_be_approved(live):
    FakeModel.found = [(1105, "flood", 0, "urgent")]
    play(live, 1062, 1200)
    assert not live.approve(1)


def test_every_check_has_a_plain_meaning():
    names = set()
    for f in ("v3/site_monitor.py", "v3_2/site_monitor32.py", "v3_4/site_monitor33.py", "v3_4/site_monitor34.py"):
        names |= set(re.findall(r'"([a-z]+(?:_[a-z]+)+|scan|flood)"', (HERE / ".." / f).read_text()))
    assert names - set(monitor.MEANING) == {"to_unknown", "lat_max", "lat_med", "ml_site"}  # helper columns, and a score that raises no alert
    assert set(monitor.MEANING) <= names


def test_controller_answers_and_refuses():
    r, lock = [0] * 20, threading.Lock()
    assert modbus.answer(r, lock, b"\x06\x00\x05\x00\x07") == b"\x06\x00\x05\x00\x07" and r[5] == 7
    assert modbus.answer(r, lock, b"\x10\x00\x01\x00\x02\x04\x00\x08\x00\x09") == b"\x10\x00\x01\x00\x02" and r[1:3] == [8, 9]
    assert modbus.answer(r, lock, b"\x03\x00\x01\x00\x02") == b"\x03\x04\x00\x08\x00\x09"
    assert modbus.answer(r, lock, b"\x03\x00\x13\x00\x02") == b"\x83\x02"
    assert modbus.answer(r, lock, b"\x2b\x00") == b"\xab\x01"


def test_scenarios_exist_and_use_known_devices():
    for name, (_, _, devices, _) in scenarios.SCENARIOS.items():
        assert callable(getattr(scenarios, name)) and set(devices) <= set(DEVICES)


@pytest.mark.parametrize("bad", [[], "run", {"do": "run", "name": "../x"}, {"do": "run", "name": 3}, {"do": "approve", "id": "1"}, {"do": "approve", "id": True}, {"do": "stop"}])
def test_screen_refuses_unknown_requests(bad):
    assert viewer.valid(bad) is None


def test_screen_passes_only_the_known_fields_and_only_to_its_own_page(tmp_path, monkeypatch):
    monkeypatch.setattr(viewer, "REQUESTS", tmp_path)
    server = viewer.http.server.ThreadingHTTPServer(("127.0.0.1", 0), viewer.Screen)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(host, kind, body=b'{"do": "run", "name": "flood", "extra": 1}'):
        c = http.client.HTTPConnection("127.0.0.1", server.server_port)
        c.request("POST", "/request", body, {"Host": host, "Content-Type": kind})
        return c.getresponse().status

    assert post("evil.example", "application/json") == 403
    assert post("127.0.0.1:8095", "text/plain") == 403
    assert post("127.0.0.1:8095", "application/json", b"{") == 400
    assert not list(tmp_path.iterdir())
    assert post("127.0.0.1:8095", "application/json") == 200
    server.shutdown()
    time.sleep(0.1)
    assert [json.loads(f.read_text()) for f in tmp_path.glob("*.json")] == [{"do": "run", "name": "flood"}]
