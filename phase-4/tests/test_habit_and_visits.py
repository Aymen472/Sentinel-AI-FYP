"""Rules 2.8 (sign-ins on other people's PCs) and 2.9 (habit model). No Elasticsearch. Plain runner: python this_file.py"""

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import habit_live as L  # noqa: E402
import habit_model as H  # noqa: E402
import numpy as np  # noqa: E402
import pc_visits as P  # noqa: E402
import slow_theft_job as J  # noqa: E402
from mitre_attack import tags_for_insider  # noqa: E402

UTC = timezone.utc
at = lambda n, h=10, m=0: datetime(2026, 1, 5, h, m, tzinfo=UTC) + timedelta(days=n)  # noqa: E731
work = [n for n in range(150) if n % 7 < 5]


def sign(pc, user, when, code="4624"):
    return {"@timestamp": when.isoformat(), "host": {"name": pc}, "winlog": {"event_id": code, "event_data": {
        "TargetUserName": user, "LogonType": "2", "LogonProcessName": "User32 "}}}


def office(pc, user, days=work):
    return [e for n in days for e in (sign(pc, user, at(n, 9)), sign(pc, user, at(n, 17), "4647"))]


OWN = [e for p in "ABCD" for e in office("PC-" + p, "user" + p.lower())]


def test_first_visits_to_three_foreign_pcs():
    go = [sign("PC-" + p, "usera", at(n, 11)) for p, n in (("B", 100), ("C", 105), ("D", 110))]
    hits = P.judge(OWN + go, UTC)
    assert [(h["user"], h["new_pcs"], h["date"]) for h in hits] == [("usera", 3, at(110).date().isoformat())]
    assert P.judge(OWN + go[:2], UTC) == []                                     # two are not enough
    assert P.judge(OWN, UTC) == []


def test_visits_need_records_and_more_than_one_pc():
    early = [sign("PC-" + p, "usera", at(n, 11)) for p, n in (("B", 42), ("C", 43), ("D", 44))]
    assert P.judge(OWN + early, UTC) == []                                       # under 60 days of records
    assert P.judge([e for e in OWN if e["host"]["name"] == "PC-A"], UTC) == []


def test_visit_alert_document():
    go = [sign("PC-" + p, "usera", at(n, 11)) for p, n in (("B", 100), ("C", 105), ("D", 110))]
    (i, d), = P.alerts("analyst", P.judge(OWN + go, UTC), [at(110).date()])
    assert i == "live-pcvisits-usera-20260425" and d["sentinel"]["rules_version"] == "live-rules-2.8"
    assert [t["id"] for t in tags_for_insider(d["sentinel"]["reasons"])] == ["T1078"]


def test_habit_new_usb_user_fires_and_regular_user_does_not():
    new = [at(n, 11, m) for n in range(110, 124) if n % 7 < 5 for m in (0, 20, 40)]
    steady = [at(n, 11) for n in work]
    hits = L.judge(OWN, {"pc-a": new, "pc-b": steady}, UTC)
    assert hits and {h["user"] for h in hits} == {"usera"} and hits[0]["usual"] == 0
    (i, d), = L.alerts("analyst", hits[:1], [at(n).date() for n in range(150)])
    assert i.startswith("live-habit-PC-A-usera-") and [t["id"] for t in tags_for_insider(d["sentinel"]["reasons"])] == ["T1052.001"]


def test_habit_needs_thirty_days_and_a_signed_in_account():
    assert L.judge(OWN, {"pc-a": [at(n, 11, m) for n in range(1, 25) for m in (0, 20, 40)]}, UTC) == []
    assert L.judge(OWN, {"pc-a": [at(n, 22, m) for n in range(110, 124) for m in (0, 20)]}, UTC) == []


def test_features_never_look_ahead():
    rng = np.random.default_rng(0)
    d, h, k = np.sort(rng.integers(0, 120, 600)), rng.integers(0, 24, 600), rng.integers(0, 3, 600)
    act, f = H.features("u", d, h, np.zeros(600), k, {0: {"u": sorted(set(d.tolist()))}}, 0)
    m = d <= 80
    a2, f2 = H.features("u", d[m], h[m], np.zeros(m.sum()), k[m], {0: {"u": sorted(set(d.tolist()))}}, 0)
    assert np.allclose(f[: len(a2)], f2)


def test_files_are_the_frozen_ones():
    here = ROOT / "research" / "habit_model_v1"
    for line in (here / "protocol.sha256").read_text().splitlines():
        want, name = line.split()
        if "/src/" in name or "/config/" in name:
            assert hashlib.sha256((here / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest() == want, name


def test_job_reads_the_long_history_only_after_a_plug_in():
    asked = []

    def fake(es, filters, start, end, auth, ca, fields=None):
        asked.append(json.dumps(filters))
        return [], True
    with mock.patch.object(J.pipe, "fetch_all_events", fake):
        assert J.habit_alerts([at(100).date()], at(100, 12), None, None) == [] and len(asked) == 1
        assert J.visit_alerts([at(100).date()], at(100, 12), None, None) == [] and "4624" in asked[-1]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
