"""USB rules 2.5 (visiting account). No Elasticsearch, no model. Plain runner: python this_file.py"""

import json
import random
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "research" / "usb_change_v1")]
import usb_visitor as V  # noqa: E402
from mitre_attack import tags_for_insider  # noqa: E402

UTC = timezone.utc
at = lambda n, h=10, m=0: datetime(2026, 1, 5, h, m, tzinfo=UTC) + timedelta(days=n)  # noqa: E731
OWNER = [x for n in range(30) for x in ((at(n, 9), "owner", True), (at(n, 17), "owner", False))]
SPANS = {"owner": {at(n).date(): (9, 17) for n in range(30)}}
VISIT = [(at(30, 19), "admin", True), (at(30, 19, 20), "admin", False)]
kinds = lambda hits: [h["kind"] for h in hits]  # noqa: E731


def test_visitor_with_usb():
    hits = V.judge(OWNER + VISIT, [at(30, 19, 5)], SPANS, UTC)
    assert kinds(hits) == ["visitor"] and hits[0]["user"] == "admin" and hits[0]["main_logon_days"] == 30


def test_owner_and_a_single_account_are_quiet():
    assert V.judge(OWNER, [at(5, 10), at(29, 10)], SPANS, UTC) == []


def test_minimum_history_of_the_main_account():
    for days, want in ((19, []), (20, ["visitor"])):
        assert kinds(V.judge(OWNER[: 2 * days] + VISIT, [at(30, 19, 5)], SPANS, UTC)) == want


def test_someone_who_often_works_here_is_quiet():
    often = [x for n in (1, 2, 3) for x in ((at(n, 18), "admin", True), (at(n, 18, 30), "admin", False))]
    assert V.judge(OWNER + often + VISIT, [at(30, 19, 5)], SPANS, UTC) == []
    assert kinds(V.judge(OWNER + often[2:] + VISIT, [at(30, 19, 5)], SPANS, UTC)) == ["visitor"]


def test_second_usb_day_is_quiet():
    more = [(at(31, 19), "admin", True)]
    assert len(V.judge(OWNER + VISIT + more, [at(30, 19, 5), at(31, 19, 5)], SPANS, UTC)) == 1


def test_plug_in_with_nobody_signed_in():
    assert V.judge(OWNER + VISIT, [at(30, 23)], SPANS, UTC) == []


def test_handoff_next_evening():
    back = [(at(31, 19), "admin", True), (at(31, 19, 10), "admin", False)]
    run = lambda *t: kinds(V.judge(OWNER + VISIT + back + [(at(*t), "owner", True)], [at(30, 19, 5)], SPANS, UTC))  # noqa: E731
    assert run(31, 19, 20) == ["visitor", "handoff"]
    assert run(31, 19, 41) == ["visitor"]  # too late after the visitor left
    assert run(34, 19, 20) == ["visitor"]  # too many days
    office = {"owner": {d: (9, 20) for d in SPANS["owner"]}}
    assert kinds(V.judge(OWNER + VISIT + back + [(at(31, 19, 20), "owner", True)], [at(30, 19, 5)], office, UTC)) == ["visitor"]


def test_session_events():
    ev = lambda code, user, typ="2", proc="User32 ": {"@timestamp": "2026-01-05T10:00:00Z", "winlog": {"event_id": code, "event_data": {  # noqa: E731
        "TargetUserName": user, "LogonType": typ, "LogonProcessName": proc}}}
    assert V.session_event(ev("4624", "Ann"))[1:] == ("ann", True) and V.session_event(ev("4647", "Ann", None, None))[1:] == ("ann", False)
    for bad in (ev("4624", "Ann", "3"), ev("4624", "Ann", "2", "seclogo"), ev("4624", "DWM-1"), ev("4624", "PC$"), ev("4634", "Ann")):
        assert V.session_event(bad) is None


def test_alert_documents():
    back = [(at(31, 19), "admin", True), (at(31, 19, 10), "admin", False), (at(31, 19, 20), "owner", True)]
    hits = V.judge(OWNER + VISIT + back, [at(30, 19, 5)], SPANS, UTC)
    got = V.alerts("PC", "analyst", hits, [at(30).date(), at(31).date()])
    assert [i for i, _ in got] == ["live-usbvisitor-PC-admin-20260204", "live-usbhandoff-PC-admin-20260205"]
    assert [t["id"] for _, d in got for t in tags_for_insider(d["sentinel"]["reasons"])] == ["T1091", "T1078"]
    assert all(d["sentinel"]["rules_version"] == "live-rules-2.5" and d["sentinel"]["severity"] == "medium" for _, d in got)
    assert V.alerts("PC", "analyst", hits, [at(29).date()]) == []


def test_limits_are_the_frozen_ones():
    c = json.loads((ROOT / "research/usb_change_v1/protocol.json").read_text(encoding="utf-8"))["limits"]
    assert (c["visitor"]["max_own"], c["visitor"]["min_main"]) == (V.MAX_OWN, V.MIN_MAIN)
    assert (c["handoff"]["days"], c["handoff"]["minutes"], c["handoff"]["share"]) == (V.DAYS, V.MINUTES, V.SHARE)


def test_same_decisions_as_the_study_rules():
    import rules as R
    rng, seen = random.Random(11), {"visitor": 0, "handoff": 0}
    for _ in range(400):
        main, own, gap, after = rng.randint(17, 24), rng.randint(0, 4), rng.randint(1, 45), rng.randint(0, 5)
        inside = rng.randint(0, 6)  # days on which the owner was active at the hour of the handoff
        ses = [x for n in range(main) for x in ((at(n, 9), "owner", True), (at(n, 17), "owner", False))]
        ses += [x for n in range(own) for x in ((at(n, 18), "admin", True), (at(n, 18, 5), "admin", False))]
        spans = {"owner": {at(n).date(): (9, 21 if n < inside else 17) for n in range(main)}}
        ses += [(at(40, 18), "admin", True), (at(40, 18, 30), "admin", False)]
        if after:
            ses += [(at(40 + after, 20), "admin", True), (at(40 + after, 20, 1), "admin", False)]
        leave = at(40 + after, 20, 1) if after else at(40, 18, 30)
        back = leave + timedelta(minutes=gap)
        got = kinds(V.judge(ses + [(back, "owner", True)], [at(40, 18, 10)], spans, UTC))
        want = []
        if R.visitor(own, 0, main, 0, 2, 20, 0):
            want = ["visitor"]
            if R.handoff(after, gap * 60, R.span_share(back.hour, list(spans["owner"].values())), 3, 30, 0.1):
                want.append("handoff")
        assert got == want, (main, own, gap, after, inside, got, want)
        for k in got:
            seen[k] += 1
    assert min(seen.values()) > 20, seen


def test_job_end_to_end():
    import slow_theft_job as SJ
    day = lambda n: date(2026, 1, 5) + timedelta(days=n)  # noqa: E731
    now = SJ.midnight(day(30)) + timedelta(hours=20)
    iso = lambda t: t.astimezone(UTC).isoformat()  # noqa: E731
    sign = lambda t, code, user: {"_source": {"@timestamp": iso(t), "winlog": {"event_id": code, "event_data": {"TargetUserName": user, "LogonType": "2", "LogonProcessName": "User32 "}}}}  # noqa: E731
    signs = [sign(SJ.midnight(day(n)) + timedelta(hours=9), "4624", "owner") for n in range(25)] + [sign(now, "4624", "Admin")]
    usb = [{"_source": {"@timestamp": iso(now + timedelta(minutes=1)), "winlog": {"event_id": "6416", "event_data": {"DeviceId": r"USBSTOR\Disk"}}}}]

    def fake(es, filters, start, end, auth, ca, fields=None):
        text = json.dumps(filters)
        return (usb if "6416" in text else signs if "4624" in text else []), True

    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        with mock.patch.multiple(SJ, HISTORY=t / "h", STATE=t / "s", USB_DAYS=t / "u", FILE_DAYS=t / "f"), \
                mock.patch.multiple(SJ.pipe, fetch_all_events=fake, resolve_es_auth_and_ca=lambda p: (None, None), find_phase1_dir=lambda p: None):
            (t / "h").write_text(json.dumps({"user": None, "date": str(day(1)), "hour": 3}) + "\n")
            out = SJ.score(now + timedelta(minutes=5), "PC", True)
            assert out["usb_visitor"] == 1 and out["alerts"] == 1
            assert SJ.score(now + timedelta(days=1, minutes=5), "PC", True)["usb_visitor"] == 0  # already yesterday's alert


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
