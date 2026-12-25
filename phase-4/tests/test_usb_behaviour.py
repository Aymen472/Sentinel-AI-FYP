"""New-behaviour USB rules (rules 2.4). No Elasticsearch, no model. Plain runner: python this_file.py"""

import random
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "research" / "slow_theft_v1")]
import usb_behaviour as B  # noqa: E402
from mitre_attack import tags_for_insider  # noqa: E402

D0 = date(2026, 1, 5)
day = lambda n: D0 + timedelta(days=n)  # noqa: E731
OFFICE = {day(n): (9, 17) for n in range(100)}


def test_night_use_by_someone_who_never_used_usb():
    r = B.judge(day(40), OFFICE, {day(40): {23: 1}}, D0)
    assert r["fired"] == ["odd_hour"] and r["share"] == 0


def test_same_use_in_office_hours_is_quiet():
    assert B.judge(day(40), OFFICE, {day(40): {10: 1}}, D0)["fired"] == []


def test_a_regular_night_usb_user_is_quiet():
    connects = {day(n): {23: 1} for n in range(36, 41)}
    assert B.judge(day(40), OFFICE, connects, D0)["prior_usb_days"] == 4
    assert "odd_hour" not in B.judge(day(40), OFFICE, connects, D0)["fired"]


def test_minimum_history_before_any_alert():
    assert B.judge(day(9), OFFICE, {day(9): {23: 9}}, D0)["fired"] == []
    assert B.judge(day(10), OFFICE, {day(10): {23: 1}}, D0)["fired"] == ["odd_hour"]
    assert B.judge(day(33), OFFICE, {day(33): {10: 9}}, D0)["fired"] == []
    assert B.judge(day(34), OFFICE, {day(34): {10: 9}}, D0)["fired"] == ["rate"]


def test_days_before_recording_began_are_not_history():
    assert B.judge(day(40), OFFICE, {day(40): {23: 9}}, day(35))["fired"] == []


def test_rate_doubles():
    base = {day(n): {10: 1} for n in range(54)}  # 7 a week
    assert B.judge(day(60), OFFICE, {**base, **{day(n): {10: 2} for n in range(54, 61)}}, D0)["fired"] == ["rate"]
    assert B.judge(day(60), OFFICE, {**base, **{day(n): {10: 1} for n in range(54, 61)}}, D0)["fired"] == []


def test_one_plug_in_is_counted_once():
    t = datetime(2026, 1, 5, 10, tzinfo=timezone.utc)
    s = lambda x: t + timedelta(seconds=x)  # noqa: E731
    assert B.plug_ins([s(4), s(0), s(2), s(100), s(600), s(601)]) == [s(0), s(600)]


def test_no_connect_no_row_and_no_alert():
    assert B.judge(day(40), OFFICE, {}, D0) is None
    assert B.alert("PC\\w", "analyst", datetime.now(timezone.utc), None) is None


def test_alert_document():
    r = B.judge(day(40), OFFICE, {day(40): {23: 6}}, D0)
    i, doc = B.alert(r"PC\some one", "analyst", datetime.now(timezone.utc), r)
    assert i == "live-usb-PC-some_one-20260214" and r["fired"] == ["odd_hour", "rate"]
    assert doc["sentinel"]["severity"] == "medium" and doc["sentinel"]["rules_version"] == "live-rules-2.4"
    assert {t["id"] for t in tags_for_insider(doc["sentinel"]["reasons"])} == {"T1052.001"}


def test_same_decisions_as_the_study_code():
    import usb_new_behaviour as study
    rng, n = random.Random(7), 0
    for _ in range(60):
        table, spans, connects = {}, {}, {}
        quiet = rng.random() * 0.3
        for k in range(120):
            if rng.random() < 0.3 and k:
                continue
            a, b = rng.randint(6, 10), rng.randint(16, 23)
            row = {"log": {str(a): 1, str(b): 1}}
            if rng.random() < quiet:
                h = rng.randint(0, 23)
                row["usb"] = connects[day(k)] = {h: rng.randint(1, 4)}
                a, b = min(a, h), max(b, h)
            table[str(day(k))], spans[day(k)] = row, (a, b)
        table = {d: {k: {str(h): c for h, c in v.items()} for k, v in r.items()} for d, r in table.items()}
        for d, f in study.features(table).items():
            r = B.judge(date.fromisoformat(d), spans, connects, D0)
            want = [x for x, hit in (("odd_hour", study.odd_hour(f, B.SHARE, B.PRIOR)), ("rate", study.rate(f, B.FACTOR, B.FLOOR))) if hit]
            assert r["fired"] == want, (d, f, r)
            n += len(want)
    assert n > 50


def test_limits_are_the_ones_chosen_on_half_a():
    import json
    c = json.loads((ROOT / "research/slow_theft_v1/usb_new_behaviour.json").read_text(encoding="utf-8"))["tuning_half_A"]["chosen"]
    assert (c["odd_hour"]["share"], c["odd_hour"]["prior"], c["rate"]["factor"], c["rate"]["floor"]) == (B.SHARE, B.PRIOR, B.FACTOR, B.FLOOR)


def test_job_end_to_end_with_stored_days():
    import json
    import tempfile
    from unittest import mock
    import slow_theft_job as SJ
    now = SJ.midnight(day(40)) + timedelta(hours=23, minutes=30)
    ev = lambda t, dev: {"_source": {"@timestamp": t.astimezone(timezone.utc).isoformat(), "winlog": {"event_id": "6416", "event_data": {"DeviceId": dev}}}}  # noqa: E731
    hits = [ev(now, r"USBSTOR\Disk"), ev(now + timedelta(seconds=3), r"SWD\WPDBUSENUM"), ev(now, r"HID\MOUSE")]
    asked = []

    def fake(es, filters, start, end, auth, ca, fields=None):
        asked.append(filters[0]["term"]["winlog.event_id"])
        return (hits if asked[-1] == "6416" else []), True

    with tempfile.TemporaryDirectory() as t, mock.patch.dict("os.environ", {"USERNAME": "w"}):
        t = Path(t)
        (t / "h").write_text("".join(json.dumps({"user": r"PC\w", "date": str(day(n)), "hour": h}) + "\n" for n in range(40) for h in (9, 17)))
        (t / "s").write_text(json.dumps({"through": str(day(39)), "usb_since": str(D0)}))
        with mock.patch.multiple(SJ, HISTORY=t / "h", STATE=t / "s", USB_DAYS=t / "u", FILE_DAYS=t / "f"), \
                mock.patch.multiple(SJ.pipe, fetch_all_events=fake, resolve_es_auth_and_ca=lambda p: (None, None), find_phase1_dir=lambda p: None):
            out = SJ.score(now + timedelta(minutes=1), "PC", True)
            assert out["alerts"] == 1 and out["usb"][0]["fired"] == ["odd_hour"] and out["usb"][0]["last7"] == 1
            SJ.add_rows(t / "u", [{"user": r"PC\w", "date": str(day(n)), "hours": {"10": 1}} for n in range(20, 24)])
            assert SJ.score(now + timedelta(minutes=1), "PC", True)["alerts"] == 0  # four earlier USB days: known user
            (t / "s").write_text(json.dumps({"through": str(day(39))}))
            asked.clear()
            assert SJ.score(now + timedelta(minutes=1), "PC", True)["usb"] == [] and "6416" not in asked


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
