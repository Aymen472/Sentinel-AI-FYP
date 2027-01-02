"""New programs without a valid signature (rules 3.0). No Elasticsearch, no model. Plain runner: python this_file.py"""
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import new_program_job as J  # noqa: E402
import new_programs as N  # noqa: E402

T0 = datetime(2027, 1, 5, 10, 0, tzinfo=timezone.utc)
NEW, KNOWN, SIGNED = r"C:\Users\anna\Downloads\new.exe", r"C:\Tools\old.exe", r"C:\Program Files\App\app.exe"
ENV = {"SystemRoot": r"C:\Windows", "USERPROFILE": r"C:\Users\anna"}


def conn(path=NEW, ip="93.184.216.34", port="443", initiated="true", minute=0, guid="{1}"):
    return {"@timestamp": (T0 + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z"), "winlog": {"event_data": {
        "Image": path, "DestinationIp": ip, "DestinationPort": port, "Initiated": initiated, "User": "PC\\anna", "ProcessGuid": guid}}}


def test_public_addresses():
    for ip, want in (("93.184.216.34", True), ("2606:2800:220:1::1", True), ("192.168.1.5", False), ("10.0.0.1", False), ("172.20.0.3", False), ("127.0.0.1", False),
                     ("169.254.1.1", False), ("fe80::1%4", False), ("::ffff:192.168.1.5", False), ("::ffff:93.184.216.34", True), ("224.0.0.251", False),
                     ("239.255.255.250", False), ("255.255.255.255", False), ("", False), ("x", False)):
        assert N.is_public(ip) is want, ip


def test_program_of_a_command():
    files = {r"C:\Program Files\A B\x.exe", r"C:\Windows\system32\svchost.exe", r"C:\Windows\System32\drivers\d.sys", r"C:\Users\anna\a.exe"}
    exists = lambda p: p.lower() in {f.lower() for f in files}  # noqa: E731
    for cmd, want in ((r'"C:\Program Files\A B\x.exe" --run', r"C:\Program Files\A B\x.exe"), (r"C:\Program Files\A B\x.exe -s", r"C:\Program Files\A B\x.exe"),
                      (r"C:\Program Files\A B\x -s", r"C:\Program Files\A B\x.exe"), (r"%SystemRoot%\system32\svchost.exe -k a", r"C:\Windows\system32\svchost.exe"),
                      (r"\SystemRoot\System32\drivers\d.sys", r"C:\Windows\System32\drivers\d.sys"), (r"System32\drivers\d.sys", r"C:\Windows\System32\drivers\d.sys"),
                      (r"\??\C:\Users\anna\a.exe", r"C:\Users\anna\a.exe"), (r'"%USERPROFILE%\a.exe"', r"C:\Users\anna\a.exe"), ("powershell -enc x", r"C:\ps.exe"),
                      (r'"C:\gone\z.exe" /x', r"C:\gone\z.exe")):
        got = N.program_of(cmd, exists, ENV, lambda n: r"C:\ps.exe" if n == "powershell" else None)
        assert got.lower() == want.lower(), (cmd, got)


def test_connections():
    got = N.connections([conn(), conn(ip="1.1.1.1", port="80", minute=5, guid="{2}"), conn(ip="192.168.1.9"), conn(KNOWN, initiated="false"), conn("System")])
    assert list(got) == [NEW.lower()] and len(got[NEW.lower()]["addresses"]) == 2 and got[NEW.lower()]["ports"] == {"443", "80"}


def test_verdicts():
    for path, status, want in ((NEW, "Valid", "ok"), (NEW, "NotSigned", "unsigned"), (NEW, "UnknownError", "unsigned"), (NEW, "NotTrusted", "unsigned"),
                               (NEW, "HashMismatch", "damaged"), (r"C:\Program Files\WindowsApps\a_1\x.exe", "NotSigned", "ok"), (r"C:\Program Files\WindowsApps\a_1\x.exe", "HashMismatch", "damaged"), (NEW, "Missing", "gone"), (r"C:\Windows\Temp\x.exe", "Missing", "unknown"), (NEW, "Unreadable", "unknown")):
        assert N.verdict(path, status) == want, (path, status)


def run(state, events=(), entries=(), sigs=None, minute=10, sysmon="ok"):
    """One run of the job with a made-up PC: sigs = path -> (status, sha256)."""
    table = {k.lower(): v for k, v in (sigs or {}).items()}
    check = lambda paths, cache: {p.lower(): dict(zip(("status", "sha256"), table[p.lower()])) for p in paths if p.lower() in table}  # noqa: E731
    with mock.patch.multiple(J, registry_entries=lambda: list(entries), helper=lambda mode: [], check=check, started_hash=lambda *a: "",
                             read_sysmon=lambda *a: (list(events), sysmon)), mock.patch.object(J.os.path, "isfile", lambda p: p.lower() in table), \
            mock.patch.object(J.shutil, "which", lambda n: None):
        return J.run(T0 + timedelta(minutes=minute), "PC", state, None, None)


def fresh_state():
    with mock.patch.object(J, "STATE", Path(tempfile.gettempdir()) / "no-such-state.json"):
        return J.load()


SIGS = {NEW: ("NotSigned", "a" * 64), KNOWN: ("NotSigned", "b" * 64), SIGNED: ("Valid", ""), r"C:\Windows\System32\rundll32.exe": ("Valid", "")}


def entry(path, place="startup", name="x"):
    return {"place": place, "name": name, "command": f'"{path}"'}


def test_only_the_new_unsigned_program_raises_an_alert_and_only_once():
    s = fresh_state()
    s["known"]["b" * 64] = KNOWN
    alerts, out = run(s, [conn(), conn(KNOWN), conn(SIGNED)], sigs=SIGS)
    (i, d), = alerts
    assert out["connecting_programs"] == 3 and d["sentinel"]["severity"] == "medium" and d["user"]["name"] == "PC\\anna"
    assert "new.exe" in d["sentinel"]["reasons"][0] and i == "live-newprogram-PC-" + "a" * 16 and d["threat"]["technique"]["id"] == ["T1071"]
    assert run(s, [conn(minute=20)], sigs=SIGS, minute=30)[0] == []
    (j, _), = run(s, [conn(minute=40)], sigs={NEW: ("NotSigned", "c" * 64)}, minute=50)[0]
    assert j != i, "changed content at the same place is a new program"


def test_startup_entries():
    s = fresh_state()
    assert run(s, entries=[entry(NEW)], sigs=SIGS)[0] == [], "the first run only records"
    assert run(s, entries=[entry(NEW), entry(SIGNED)], sigs=SIGS)[0] == [], "a signed program is fine"
    (_, d), = run(s, entries=[entry(NEW), entry(KNOWN, "scheduled task")], sigs=SIGS)[0]
    assert d["sentinel"]["severity"] == "medium" and d["threat"]["technique"]["id"] == ["T1053.005"]
    assert run(s, entries=[entry(KNOWN, "scheduled task", "other name")], sigs=SIGS)[0] == []
    (_, d), = run(s, entries=[{"place": "startup", "name": "u", "command": r'C:\Windows\System32\rundll32.exe C:\Users\anna\a.dll,Run'}], sigs=SIGS)[0]
    assert "rundll32.exe" in d["sentinel"]["reasons"][0]


def test_both_signs_make_it_high():
    s = fresh_state()
    run(s, sigs=SIGS)
    run(s, [conn()], sigs=SIGS)
    (i, d), = run(s, entries=[entry(NEW)], sigs=SIGS)[0]
    assert d["sentinel"]["severity"] == "high" and len(d["sentinel"]["reasons"]) == 2 and i.endswith("a" * 16)


def test_damaged_signature_and_deleted_file():
    s = fresh_state()
    s["known"]["d" * 64] = SIGNED
    (_, d), = run(s, [conn(SIGNED)], sigs={SIGNED: ("HashMismatch", "d" * 64)})[0]
    assert d["sentinel"]["severity"] == "high"
    (_, d), = run(s, [conn()], sigs={NEW: ("Missing", "")})[0]
    assert "already deleted" in d["sentinel"]["reasons"][0]


def test_nothing_is_lost_when_the_check_limit_is_reached_or_sysmon_is_absent():
    s = fresh_state()
    run(s, sigs=SIGS)
    before = s["since"]
    alerts, out = run(s, [conn()], [entry(NEW)], sigs={}, minute=30)  # not checked in this run
    assert alerts == [] and out["waiting"] == 2 and s["since"] == before
    alerts, _ = run(s, [conn()], [entry(NEW)], sigs=SIGS, minute=40)
    assert len(alerts) == 1 and len(alerts[0][1]["sentinel"]["reasons"]) == 2 and s["since"] != before
    assert run(fresh_state(), sigs=SIGS, sysmon="no data")[1]["sysmon"] == "no data"
    json.dumps(s)


def test_the_real_helper_reads_signatures():
    """Runs Windows' own signature check on real files (also names with spaces, brackets and other letters)."""
    windows = str(Path(J.os.environ["SystemRoot"]) / "System32" / "notepad.exe")
    with tempfile.TemporaryDirectory() as t:
        plain, odd = Path(t) / "a b [1].exe", Path(t) / "\u0627\u0628.exe"
        for f in (plain, odd):
            f.write_bytes(b"MZ not a program")
        cache = {}
        got = J.check([windows, str(plain), str(odd), str(Path(t) / "none.exe")], cache)
        assert got[windows.lower()]["status"] == "Valid" and got[str(Path(t) / "none.exe").lower()]["status"] == "Missing"
        for f in (plain, odd):
            r = got[str(f).lower()]
            assert N.verdict(str(f), r["status"]) == "unsigned" and len(r["sha256"]) == 64, r
        with mock.patch.object(J, "helper", side_effect=AssertionError("the cache must answer")):
            assert J.check([windows, str(plain)], cache)[windows.lower()]["status"] == "Valid"
        assert len(J.check([windows], {})) == 1
        asked = []
        with mock.patch.object(J, "helper", side_effect=lambda mode, paths: asked.extend(paths) or []):
            assert J.check([windows, str(plain)], {}) == {}, "nothing answered in time: both wait for the next run"
        assert asked == [str(plain), windows], "small files first"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
