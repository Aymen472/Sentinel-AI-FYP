"""Bait files and the read-then-send chain (rules 2.6). No Elasticsearch, no model. Plain runner: python this_file.py"""
import json
import random
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import bait_files as B  # noqa: E402
import bait_files_admin as A  # noqa: E402
import slow_theft_job as SJ  # noqa: E402
from live_rules import is_service_identity  # noqa: E402
from mitre_attack import tags_for_insider  # noqa: E402

UTC = timezone.utc
T0 = datetime(2026, 1, 10, 10, 0, tzinfo=UTC)
FOLDERS = [r"d:\secret"]
BAITS = [{"path": r"D:\Secret\Plan.csv", "from": (T0 - timedelta(days=1)).isoformat(), "to": None}]
ids = iter(range(10**6))


def ev(minute, name="", user="anna", code="4663", mask="0x1", task="File System", process=r"C:\Windows\explorer.exe", command=""):
    return {"@timestamp": (T0 + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z"), "host": {"name": "PC"},
            "winlog": {"event_id": code, "task": task, "channel": "Security", "record_id": next(ids),
                       "event_data": {"ObjectName": name, "AccessMask": mask, "SubjectUserName": user, "ProcessName": process, "CommandLine": command}}}


def acc(events):
    return B.accesses(events, FOLDERS, lambda e: SJ.pipe.event_actor(e, "op"))


def reads(n, start=0, user="anna"):
    return [ev(start + i, rf"D:\Secret\f{i}.txt", user) for i in range(n)]


def curl(minute, user="anna"):
    return ev(minute, user=user, code="4688", command="curl.exe --upload-file x http://127.0.0.1:1/")


def test_one_read_of_a_bait_file_is_a_high_alert():
    got = B.judge_bait(acc([ev(0, r"D:\Secret\plan.csv"), ev(3, r"D:\Secret\plan.csv"), ev(1, r"D:\Secret\other.csv")]), BAITS)
    assert list(got) == [("PC\\anna", "2026011010")] and list(got.values())[0]["files"] == 1
    (i, doc), = B.alerts("analyst", got, {})
    s = doc["sentinel"]
    assert i == "live-bait-PC-anna-2026011010" and s["severity"] == "high" and s["rules_version"] == "live-rules-2.6"
    assert "plan" not in json.dumps(doc).lower().replace("plan.csv", "x") and "Bait file opened" in s["reasons"][0]
    assert [t["id"] for t in tags_for_insider(s["reasons"])] == ["T1005"]


def test_who_and_what_does_not_count():
    quiet = [ev(0, r"D:\Secret\plan.csv", "SYSTEM"), ev(0, r"D:\Secret\plan.csv", "PC$"), ev(0, r"D:\Secret\plan.csv", mask="0x2"),
             ev(0, r"D:\Secret\plan.csv", mask="0x10000"), ev(0, r"D:\Secret\plan.csv", process=r"C:\Windows\System32\SearchProtocolHost.exe"),
             ev(0, r"D:\Secret\plan.csv.txt"), ev(-2000, r"D:\Secret\plan.csv")]
    assert not B.judge_bait(acc(quiet), BAITS)
    assert B.judge_bait(acc([ev(0, r"D:\Secret\plan.csv", process=r"D:\x\SearchProtocolHost.exe")]), BAITS), "only the real Windows program is ignored"
    ended = [{**BAITS[0], "to": T0.isoformat()}]
    assert B.judge_bait(acc([ev(-1, r"D:\Secret\plan.csv")]), ended) and not B.judge_bait(acc([ev(0, r"D:\Secret\plan.csv")]), ended)


def test_chain_limits():
    for events, want in ((reads(3) + [curl(10)], 3), (reads(2) + [curl(10)], None), (reads(3) + [curl(60)], 3), (reads(3) + [curl(61)], None),
                         (reads(3) + [curl(10, "bob")], None), ([curl(0)] + reads(3, 1), 3), ([curl(0)] + reads(3, 4), None), (reads(5), None), ([curl(0)], None),
                         (reads(1) * 1 + [ev(1, r"D:\Secret\f0.txt"), ev(2, r"D:\Secret\f0.txt"), curl(3)], None),
                         (reads(4) + [ev(9, r"E:\a.txt", mask="0x2", task="Removable Storage")], 4)):
        got = B.judge_chain(acc(events))
        assert (list(got.values())[0]["files"] if got else None) == want, (len(events), want, got)
    doc = B.alerts("analyst", {}, B.judge_chain(acc(reads(3) + [curl(10)])))[0][1]
    assert doc["sentinel"]["severity"] == "high" and [t["id"] for t in tags_for_insider(doc["sentinel"]["reasons"])] == ["T1567", "T1005"]


def test_an_hourly_alert_that_tells_it_all_is_not_repeated():
    both = ["Mass read of protected files (Event 4663: 30 different files)", "Data upload or protected-folder packing command (Event 4688: 1)"]
    doc = lambda risk, reasons: {"sentinel": {"alert": True, "risk_score": risk, "reasons": reasons}}  # noqa: E731
    assert B.covers_chain(doc(90, both)) and not B.covers_chain(doc(70, both)) and not B.covers_chain(doc(90, both[1:])) and not B.covers_chain(None)
    assert B.hourly_id("PC\\IT STOCK", "2026011010") == "live-win-PC-IT_STOCK-2026011010"


def test_admin_makes_rotates_and_removes_without_reading():
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        mine = t / "mine.txt"
        mine.write_text("x")
        with mock.patch.object(B, "CONFIG", t / "bait_files.local.json"), mock.patch.object(A, "watched_folders", lambda: [str(t)]), \
                mock.patch.object(Path, "read_bytes", side_effect=AssertionError("a decoy was read")):
            run = lambda *a: mock.patch.object(sys, "argv", ["x", *a]).__enter__() and None or A.main()  # noqa: E731
            argv = sys.argv
            try:
                assert run("create") == 0 and run("create") == 1
                first = B.load_baits()
                assert len(first) == 5 and all(Path(f["path"]).exists() for f in first)
                assert run("rotate") == 0
                now = B.load_baits()
                assert len(now) == 10 and sum(not f["to"] for f in now) == 5 and not any(Path(f["path"]).exists() for f in now[:5])
                edited = Path(now[5]["path"])
                edited.write_text("somebody wrote here")
                assert run("remove") == 0 and edited.exists() and sum(not f["to"] for f in B.load_baits()) == 1
            finally:
                sys.argv = argv
        assert mine.read_text() == "x"


def test_decoys_hold_no_secret_and_the_list_is_ignored_by_git():
    for seed in range(50):
        text = A.content(random.Random(seed)).decode().lower()
        assert not any(w in text for w in ("password", "key", "token", "@"))
    root = Path(__file__).resolve().parents[2]
    assert subprocess.run(["git", "check-ignore", "-q", str(B.CONFIG)], cwd=root).returncode == 0


def test_damaged_list_is_an_error():
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "b.json"
        assert B.load_baits(p) == []
        p.write_text("{")
        try:
            B.load_baits(p)
        except ValueError:
            return
        raise AssertionError("a damaged list must not switch the rule off silently")


def test_job_end_to_end():
    now = SJ.midnight(T0.astimezone().date()) + timedelta(hours=20)
    shift = (now - T0).total_seconds() / 60 - 30
    files = [*reads(3, shift), ev(shift + 4, r"D:\Secret\plan.csv")]
    asked, stored = [], {}

    def fake(es, filters, start, end, auth, ca, fields=None):
        text = json.dumps(filters)
        asked.append(text)
        hits = files if "4663" in text else [curl(shift + 6)] if "4688" in text else []
        return [{"_source": h} for h in hits if start <= h["@timestamp"].replace("Z", "+00:00") < end], True

    class Answer:
        status_code = 200
        json = staticmethod(lambda: {"docs": [{"_id": i, "found": True, "_source": d} for i, d in stored.items()]})

    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "b").write_text(json.dumps({"files": BAITS}))
        with mock.patch.multiple(SJ, HISTORY=t / "h", STATE=t / "s", USB_DAYS=t / "u", FILE_DAYS=t / "f", watched_folders=lambda: FOLDERS), \
                mock.patch.object(B, "CONFIG", t / "b"), mock.patch.object(B, "load_baits", lambda path=None, f=B.load_baits: f(t / "b")), \
                mock.patch.object(SJ.pipe.requests, "post", lambda *a, **k: Answer), \
                mock.patch.multiple(SJ.pipe, fetch_all_events=fake, resolve_es_auth_and_ca=lambda p: (None, None), find_phase1_dir=lambda p: None):
            out = SJ.score(now, "PC", True)
            assert out["bait_or_chain"] == 2 and out["bait_files"] == 1, out
            hour = (now - timedelta(minutes=24)).astimezone(UTC).strftime("%Y%m%d%H")
            stored[B.hourly_id("PC\\anna", hour)] = {"sentinel": {"alert": True, "risk_score": 90, "reasons": ["Mass read of protected files", "Data upload or protected-folder"]}}
            assert SJ.score(now, "PC", True)["bait_or_chain"] == 1, "the chain is not repeated"
            files.clear()
            asked.clear()
            assert SJ.score(now, "PC", True)["bait_or_chain"] == 0 and not any("4688" in a for a in asked), "no reads: commands are not fetched"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
