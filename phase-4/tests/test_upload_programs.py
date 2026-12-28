"""Protected files read by programs that send files out (rules 2.7). No Elasticsearch, no model. Plain runner: python this_file.py"""
import json
import sys
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_bait_files import BAITS, FOLDERS, SJ, T0, UTC, acc, ev, tags_for_insider  # noqa: E402
import upload_programs as U  # noqa: E402

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
G = U.load_groups()


def read(minute, name, program=CHROME, **k):
    return ev(minute, "D:\\Secret\\" + name, process=program, **k)


def risks(events, **k):
    return [r["risk"] for r in U.judge(acc(events), G, BAITS, **k).values()]


def test_one_file_is_enough():
    for name, program, want in (("a.docx", CHROME, 80), ("a.zip", r"D:\portable\CHROME.EXE", 80), ("noextension", CHROME, 80), ("a.pdf", CHROME, 50),
                                ("A.PDF", CHROME, 50), ("a.pdf", r"C:\x\Telegram.exe", 80), ("a.pdf", r"C:\x\outlook.exe", 80), ("a.msg", r"C:\x\outlook.exe", 50),
                                ("a.txt", r"C:\x\OneDrive.exe", 80), ("a.docx.pdf", CHROME, 50), ("a.pdf.docx", CHROME, 80)):
        assert risks([read(0, name, program)]) == [want], (name, program)


def test_what_does_not_count():
    for e in (read(0, "a.docx", r"C:\Windows\explorer.exe"), read(0, "a.docx", r"C:\x\notchrome.exe"), read(0, "a.docx", r"C:\chrome.exe\word.exe"),
              read(0, "a.docx", user="SYSTEM"), read(0, "a.docx", user="PC$"), read(0, "a.docx", mask="0x2"), read(0, "a.docx.crdownload"), read(0, "x.tmp"),
              read(0, "plan.csv"), ev(0, r"D:\other\a.docx", process=CHROME), ev(0, r"E:\a.docx", process=CHROME, task="Removable Storage", mask="0x2")):
        assert risks([e]) == [], e
    assert risks([read(0, "sub")], is_folder=lambda n: n == r"d:\secret\sub") == []


def test_several_files_and_the_ceiling_for_types_that_can_be_shown():
    assert risks([read(i, f"{i}.docx") for i in range(3)]) == [90] and risks([read(i * 6, f"{i}.docx") for i in range(3)]) == [80]
    assert risks([read(0, "a.docx")] * 3) == [80] and risks([read(i, "a.docx") for i in range(5)]) == [80], "the same file again is one file"
    assert risks([read(i, f"{i}.pdf") for i in range(9)]) == [65], "views stay medium"
    assert risks([read(0, "a.docx"), read(1, "b.docx"), read(2, "c.pdf")]) == [80], "the two kinds are not added up"
    assert risks([read(0, "a.docx"), read(1, "b.docx"), read(2, "c.docx", user="bob")]) == [80, 80]


def test_alert_text():
    (i, doc), = U.alerts("analyst", U.judge(acc([read(0, "Budget.docx"), read(1, "x.pdf"), read(2, "y.pdf")]), G))
    s = doc["sentinel"]
    assert i == "live-upload-PC-anna-2026011010" and s["severity"] == "high" and s["rules_version"] == "live-rules-2.7"
    assert s["reasons"][0].startswith("Protected file attached or uploaded by a browser (Event 4663: 1 file(s), .docx") and "2 file(s), .pdf" in s["reasons"][1]
    assert "budget" not in json.dumps(doc).lower() and s["windows_signals"] == {"upload_program_files": 1, "upload_or_view_files": 2}
    (_, view), = U.alerts("analyst", U.judge(acc([read(0, "x.pdf")]), G))
    assert view["sentinel"]["severity"] == "medium" and "opened or uploaded" in view["sentinel"]["reasons"][0]
    for d in (doc, view):
        assert [t["id"] for t in tags_for_insider(d["sentinel"]["reasons"])] == ["T1567"]
    assert len(U.alerts("analyst", U.judge(acc([read(0, "a.docx"), read(60, "a.docx")]), G))) == 2, "one per clock hour"


def test_config_is_sane_and_a_damaged_one_is_an_error():
    raw = json.loads(U.CONFIG.read_text(encoding="utf-8"))["groups"]
    names = [p for g in raw.values() for p in g["programs"]]
    assert len(names) == len(set(names)) and all(p == p.lower() and p.endswith(".exe") for p in names)
    assert not {"docx", "xlsx", "pptx", "zip", "csv", "7z", "rar"} & set(raw["browser"]["shows"])
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "c.json"
        for text in (None, "{", "{}"):
            if text is not None:
                p.write_text(text)
            try:
                U.load_groups(p)
            except (OSError, ValueError, KeyError):
                continue
            raise AssertionError("must not switch the rule off silently")


def test_job_end_to_end():
    now = SJ.midnight(T0.astimezone().date()) + timedelta(hours=20)
    shift = (now - T0).total_seconds() / 60
    files = [read(shift - 30, "a.docx"), read(shift - 29, "plan.csv"), read(shift - 5000, "old.docx")]

    def fake(es, filters, start, end, auth, ca, fields=None):
        hits = files if "4663" in json.dumps(filters) else []
        return [{"_source": h} for h in hits if start <= h["@timestamp"].replace("Z", "+00:00") < end], True

    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "b").write_text(json.dumps({"files": BAITS}))
        with mock.patch.multiple(SJ, HISTORY=t / "h", STATE=t / "s", USB_DAYS=t / "u", FILE_DAYS=t / "f", watched_folders=lambda: FOLDERS), \
                mock.patch.object(SJ.bf, "load_baits", lambda: BAITS), \
                mock.patch.multiple(SJ.pipe, fetch_all_events=fake, resolve_es_auth_and_ca=lambda p: (None, None), find_phase1_dir=lambda p: None):
            out = SJ.score(now, "PC", True)
            assert out["upload_programs"] == 1 and out["bait_or_chain"] == 1, out
            got = SJ.bait_alerts(SJ.targets(now), now, "PC", None, None)
            assert [d["sentinel"]["rules_version"] for _, d in got] == ["live-rules-2.6", "live-rules-2.7"]
            assert got[1][0].endswith((now - timedelta(minutes=30)).astimezone(UTC).strftime("%Y%m%d%H"))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
