"""Slow data theft and own-past profile (rules 2.3). No Elasticsearch, no model. Plain runner: python this_file.py"""

import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import live_insider_job as J  # noqa: E402
import slow_theft as S  # noqa: E402
import slow_theft_job as SJ  # noqa: E402
from mitre_attack import tags_for_insider  # noqa: E402

PKT = timezone(timedelta(hours=5))
D0 = date(2026, 12, 1)
U = r"PC\worker"
FOLDER = [r"d:\secret"]


def files(plan, kind="read"):
    """plan: {(day number, hour): iterable of file numbers} -> by_day of one user"""
    out = {}
    for (d, h), names in plan.items():
        for n in names:
            S.add_file(out, U, kind, rf"d:\secret\f{n}.txt", datetime(2026, 12, 1 + d, h, 30, tzinfo=PKT), PKT)
    return out.get(U, {})


def fired(rows):
    return {(date.fromisoformat(r["date"]) - D0).days: r["fired"] for r in rows if r["fired"]}


def test_15_files_an_hour_for_3_hours_alerts():
    rows = S.judge_files(files({(0, 9 + i): range(15 * i, 15 * i + 15) for i in range(3)}))
    assert rows[0]["day"] == 45 and rows[0]["fired"] == "day" and not rows[0]["hour_rule"]
    i, doc = S.files_alert(U, "analyst", datetime(2026, 12, 1, 12, tzinfo=PKT), rows)
    assert i == "live-day-PC-worker-20261201" and doc["sentinel"]["risk_score"] == 60 and doc["sentinel"]["severity"] == "medium"
    assert doc["sentinel"]["reasons"] == ["Slow read of protected files (Event 4663: 45 different files in one day, limit 40)"]
    assert [t["id"] for t in tags_for_insider(doc["sentinel"]["reasons"])] == ["T1005"]


def test_39_files_in_a_day_stay_quiet():
    assert not fired(S.judge_files(files({(0, 9): range(19), (0, 10): range(19, 38), (0, 11): [38]})))


def test_10_new_files_a_day_for_7_days_alert_at_the_week_rule():
    rows = S.judge_files(files({(d, 10): range(10 * d, 10 * d + 10) for d in range(7)}))
    assert fired(rows) == {5: "week", 6: "week"} and rows[5]["week"] == 60  # 60 files are reached on the sixth day


def test_the_same_10_files_all_week_stay_quiet():
    rows = S.judge_files(files({(d, h): range(10) for d in range(7) for h in (9, 14)}))
    assert not fired(rows) and rows[-1]["week"] == 10


def test_a_bulk_hour_alone_does_not_raise_the_slow_rule_too():
    rows = S.judge_files(files({(0, 9): range(200)}))
    assert rows[0]["hour_rule"] and rows[0]["day"] == 0 and not fired(rows)


def test_a_week_over_the_limit_needs_new_files_today():
    plan = {(d, 10): range(15 * d, 15 * d + 15) for d in range(4)}
    rows = S.judge_files(files({**plan, (4, 10): range(4)}))
    assert fired(rows) == {3: "week"}
    rows = S.judge_files(files({**plan, (4, 10): range(100, 104)}))  # 4 new files are still too few
    assert fired(rows) == {3: "week"}


def test_a_day_that_alerted_is_left_out_of_the_week():
    plan = {(0, 9 + i): range(15 * i, 15 * i + 15) for i in range(3)}
    rows = S.judge_files(files({**plan, (1, 9): range(100, 118)}))
    assert fired(rows) == {0: "day"} and rows[1]["week"] == 18


def test_a_day_older_than_the_week_no_longer_counts():
    rows = S.judge_files(files({(0, 9): range(18), (0, 10): range(18, 36), (7, 9): range(100, 118), (7, 10): range(118, 136)}))
    assert rows[1]["week"] == 36 and not fired(rows)


def test_midnight_and_time_zone():
    out = {}
    for n, when in enumerate([datetime(2026, 12, 1, 18, 59, 59, tzinfo=timezone.utc), datetime(2026, 12, 1, 19, 0, tzinfo=timezone.utc)]):
        S.add_file(out, U, "read", f"f{n}", when, PKT)
    assert sorted(out[U]) == [date(2026, 12, 1), date(2026, 12, 2)]  # 19:00 UTC is midnight in Pakistan
    rows = S.judge_files(files({(0, 22): range(15), (0, 23): range(15, 30), (1, 0): range(30, 45)}))
    assert [r["day"] for r in rows] == [30, 15] and not fired(rows)


def test_yesterday_is_scored_only_in_the_first_minutes():
    m = SJ.midnight(date(2026, 12, 10))
    assert SJ.targets(m + timedelta(minutes=14)) == [date(2026, 12, 9), date(2026, 12, 10)]
    assert SJ.targets(m + timedelta(minutes=15)) == [date(2026, 12, 10)]
    assert SJ.targets(m - timedelta(seconds=1)) == [date(2026, 12, 9)]


def test_own_limit_its_cap_and_too_little_history():
    assert S.own_limit(40, [30] * 9, 9) == 40        # too little history
    assert S.own_limit(40, [30] * 10, 10) == 45      # 1.5 x 30
    assert S.own_limit(40, [5] * 10, 10) == 40       # never below the fixed limit
    assert S.own_limit(40, [1000] * 10, 10) == 120   # never above 3 x the fixed limit
    assert S.own_limit(15, [11] * 10, 10) == 17      # 16.5 is rounded up


def test_a_user_with_many_files_every_day_gets_an_own_limit_but_alert_days_do_not_raise_it():
    plan = {(d, 9 + i): range(19 * i, 19 * i + 19) for d in range(10) for i in range(2)}  # the same 38 files each day
    rows = S.judge_files(files({**plan, **{(10, 9 + i): range(200 + 19 * i, 219 + 19 * i) for i in range(4)}, (11, 9): [1]}))
    assert rows[10]["day_limit"] == 57 and rows[10]["fired"] == "day"
    assert rows[11]["day_limit"] == 57


def test_stored_days_are_used_and_not_judged_again():
    by_day = files({(d, 10): range(10 * d, 10 * d + 10) for d in range(7)})
    first = S.judge_files({d: v for d, v in by_day.items() if d < D0 + timedelta(days=6)})
    assert S.judge_files(by_day, first) == S.judge_files(by_day)[-1:]


def test_two_kinds_together_are_high():
    by_day = files({(0, 9 + i): range(15 * i, 15 * i + 15) for i in range(3)})
    by_day[D0]["usb"] = files({(0, 9 + i): range(8 * i, 8 * i + 8) for i in range(2)}, "usb")[D0]["usb"]
    _, doc = S.files_alert(U, "analyst", datetime(2026, 12, 1, 12, tzinfo=PKT), S.judge_files(by_day))
    assert doc["sentinel"]["severity"] == "high" and [t["id"] for t in tags_for_insider(doc["sentinel"]["reasons"])] == ["T1005", "T1052.001"]


def event(name, mask="0x1", user="worker", task="File System", rec=1, at="2026-12-01T05:00:00.000Z"):
    return {"@timestamp": at, "host": {"name": "PC"}, "winlog": {"event_id": "4663", "record_id": rec, "task": task, "channel": "Security",
            "event_data": {"ObjectName": name, "AccessMask": mask, "SubjectUserName": user}}}


def test_which_events_count():
    evs = [event(r"D:\Secret\a.txt", rec=1), event(r"D:\Secret\a.txt", rec=1), event(r"D:\Secret\b.txt", "0x2", rec=2),
           event(r"D:\Other\c.txt", rec=3), event(r"D:\Secret\d.txt", user="PC$", rec=4), event(r"D:\Secret\desktop.ini", rec=5),
           event(r"\Device\HarddiskVolume9\x.txt", "0x2", task="Removable Storage", rec=6),
           event(r"\Device\HarddiskVolume9\y.txt", "0x1", task="Removable Storage", rec=7),
           event(r"\Device\HarddiskVolume9\z.txt", "0x2", "PC$", "Removable Storage", 8)]
    out, _ = SJ.collect(evs, FOLDER)
    got = {u: {k: sorted(set().union(*h.values())) for day in days.values() for k, h in day.items()} for u, days in out.items()}
    assert got == {U: {"read": [r"d:\secret\a.txt"], "usb": [r"\device\harddiskvolume9\x.txt"]},
                   r"PC\SYSTEM": {"usb": [r"\device\harddiskvolume9\z.txt"]}}  # reads by SYSTEM are ignored, as in rules 2.2


def day(**kw):
    return {"active_hours": 8, "night_hours": 0, "ps_volume": 100, "proc_4688": 500, "priv_4672": 50, "failed_4625": 0, "strong": False, **kw}


def test_profile_needs_two_unusual_groups():
    past = {D0 + timedelta(days=i): day() for i in range(10)}
    d = D0 + timedelta(days=10)
    one = S.judge_profile_days({**past, d: day(ps_volume=1000, proc_4688=5000)})[0]
    assert list(one["groups"]) == ["commands"] and not one["alert"]  # two signals of one group are one group
    two = S.judge_profile_days({**past, d: day(ps_volume=1000, night_hours=4)})[0]
    assert two["alert"]
    i, doc = S.profile_alert(U, "analyst", datetime(2026, 12, 11, tzinfo=PKT), two)
    assert i == "live-profile-PC-worker-20261211" and doc["sentinel"]["risk_score"] == 50 and doc["sentinel"]["severity"] == "medium"
    assert {t["id"] for t in tags_for_insider(doc["sentinel"]["reasons"])} == {"T1059", "T1078"}


def test_profile_floors_history_and_bad_days():
    past = {D0 + timedelta(days=i): day() for i in range(10)}
    d = D0 + timedelta(days=10)
    assert not S.judge_profile_days({**past, d: day(ps_volume=300, night_hours=3, active_hours=12)})[0]["groups"]  # at the floor
    assert not S.judge_profile_days({k: v for k, v in past.items() if k > D0} | {d: day(ps_volume=1000)})  # only 9 earlier days
    noisy = {**past, D0 - timedelta(days=1): day(ps_volume=9000, strong=True), D0 - timedelta(days=2): day(night_hours=6)}
    late = {**noisy, d: day(ps_volume=1000, night_hours=4)}
    assert not S.judge_profile_days(late)[-1]["alert"]  # a normal day had 6 night hours
    assert S.judge_profile_days(late, theft_days=[D0 - timedelta(days=2)])[-1]["alert"]  # a theft day teaches nothing


def test_profile_weeks():
    monday = date(2026, 11, 30)
    days = {monday + timedelta(days=i): day() for i in range(21)} | {monday + timedelta(days=21 + i): day(ps_volume=600, proc_4688=5000, priv_4672=400) for i in range(5)}
    assert S.judge_profile_weeks(days, monday + timedelta(days=27)) == []  # the fourth week is not over
    w = S.judge_profile_weeks(days, monday + timedelta(days=28))
    assert len(w) == 1 and w[0]["period"] == "2026-W52" and list(w[0]["groups"]) == ["commands", "privilege"] and w[0]["alert"]


def test_day_values_from_history():
    r = {"user": U, "date": "2026-12-01", "hour": 3, "signals": {"ps_events": 9, "ps_volume": 4, "proc_4688": 2, "priv_4672": 1, "failed_4625": 0, "recon_kinds": []}}
    v = S.day_values([r, {**r, "hour": 11}, {**r, "user": r"PC\SYSTEM"}, {"user": None}])
    assert v == {U: {D0: {"ps_volume": 8, "proc_4688": 4, "priv_4672": 2, "failed_4625": 0, "strong": False, "active_hours": 2, "night_hours": 1}}}


def test_daily_refresh_is_due_once_a_day_and_gives_up_after_failures():
    m = SJ.midnight(date(2026, 12, 10))
    assert not J.daily_due({}, m + timedelta(minutes=5))
    assert J.daily_due({}, m + timedelta(minutes=20))
    assert not J.daily_due({"date": "2026-12-10", "done": True}, m + timedelta(hours=9))
    assert J.daily_due({"date": "2026-12-09", "done": True}, m + timedelta(hours=9))
    assert J.daily_due({"date": "2026-12-10", "failures": 2}, m + timedelta(hours=9))
    assert not J.daily_due({"date": "2026-12-10", "failures": 3}, m + timedelta(hours=9))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
