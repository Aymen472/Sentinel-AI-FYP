"""Prepared web signs (switched off). No Elasticsearch, no logging. Plain runner: python this_file.py"""

import importlib.util
import json
import random
import re
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import web_signals as W  # noqa: E402


def study(name):
    spec = importlib.util.spec_from_file_location("wm_" + name, ROOT / "research" / "web_mail_v1" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


D0 = date(2026, 1, 1)
day = lambda n: D0 + timedelta(days=n)  # noqa: E731


def test_it_is_off_and_nothing_live_uses_it():
    assert W.enabled() is False
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "c.json"
        assert W.enabled(p) is False
        for text, want in (("{", False), ("[]", False), ('{"enabled": "true"}', False), ('{"enabled": true}', True)):
            p.write_text(text)
            assert W.enabled(p) is want
    for f in (ROOT / "src").glob("*.py"):
        assert f.name == "web_signals.py" or "web_signals" not in f.read_text(encoding="utf-8"), f


def test_other_names_are_dropped_and_listed_ones_shortened():
    rows = W.day_rows([("w", day(1), n) for n in ("www.Monster.com.", "private-clinic.example", "monster.com.evil.net", "notmonster.com",
                                                  "secret-project.dropbox.com", "news.google.com", "", None)])
    assert rows == {"w": {day(1): {"monster.com", "dropbox.com"}}}
    assert W.day_rows([("w", day(1), "private-clinic.example")]) == {}


def test_the_winlogbeat_block_uses_the_same_list():
    block = W.winlogbeat_filter()
    rx = re.compile(re.search(r"QueryName: '(.*)'", block).group(1))
    assert all(rx.search(d) and rx.search("a." + d + ".") for d in W.KIND)
    assert not any(rx.search(x) for x in ("bank.example", "monster.com.evil.net", "xmonster.com", "monsterxcom"))
    assert "drop_event.when.not" in block and "message" in block and "QueryResults" in block


def test_list_and_limits_are_those_of_the_study():
    d = study("domains")
    assert (d.JOB, d.CLOUD, d.WEBMAIL) == (W.JOB, W.CLOUD, W.WEBMAIL)
    c = json.loads((ROOT / "research/web_mail_v1/protocol.json").read_text(encoding="utf-8"))["limits"]
    assert c == {"job_usb": {"sites": W.SITES, "window": W.WINDOW, "ratio": W.RATIO}, "away_mail": {"days": W.AWAY_DAYS, "past": W.AWAY_PAST}}


def test_same_decisions_as_the_study():
    R, rng, n, m = study("rules"), random.Random(9), 0, 0
    for _ in range(150):
        sites = {k: {rng.choice(W.JOB[:6]) for _ in range(rng.randint(1, 2))} for k in range(260) if rng.random() < 0.05}
        plugs = {k: rng.randint(1, 3) for k in range(260) if rng.random() < 0.5}
        want = R.job_usb(R.new_site_days(sites, 0, W.SITES), plugs, 0, W.WINDOW, W.RATIO)
        got = W.job_usb({day(k): v for k, v in sites.items()}, {day(k): v for k, v in plugs.items()}, D0)
        assert [g["date"] for g in got] == [day(k).isoformat() for k in want]
        away = [k for k in range(260) if rng.random() < 0.02]
        a = R.away_mail(away, W.AWAY_DAYS, W.AWAY_PAST)
        assert W.away([day(k) for k in away]) == [day(k) for k in a]
        n, m = n + len(got), m + len(a)
    assert n > 50 and m > 50


def test_one_sign_alone_is_quiet():
    plugs = {day(k): 1 for k in range(100)}
    assert W.job_usb({}, plugs, D0) == [] and W.job_usb({day(80): {"indeed.com", "monster.com"}}, {}, D0) == []
    assert W.job_usb({day(80): {"dropbox.com", "gmail.com"}}, plugs, D0) == []
    assert W.job_usb({day(80): {"indeed.com", "monster.com"}}, plugs, D0)[0]["new_sites"] == 2


def test_visitor_days():
    owner = [day(k) for k in range(30)]
    use = {day(40): {"gmail.com"}, day(41): {"indeed.com"}, day(42): {"box.com"}}
    assert W.visitor_days(use, [], [owner]) == [day(40), day(42)]
    assert W.visitor_days(use, [], [owner[:19]]) == [] and W.visitor_days(use, owner + [day(35)], [owner]) == [] and W.visitor_days(use, owner, []) == []


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
