import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "db-monitor"))
import db_monitor as m  # noqa: E402

CFG = json.loads((m.HERE / "rules.json").read_text(encoding="utf-8"))
DAY = datetime(2026, 12, 23, 6, 0, tzinfo=timezone.utc)  # Wednesday 11:00 in Pakistan


def line(ts=DAY, user="demo_clerk", **kw):
    return json.dumps({"timestamp": ts.strftime("%Y-%m-%d %H:%M:%S.000 UTC"), "user": user, "dbname": "citizens_demo", "session_id": "s", "line_num": 1, **kw})


def query(sql, rows, **kw):
    plan = {"Query Text": sql, "Plan": {"Node Type": "Seq Scan", "Actual Rows": rows, "Actual Loops": 1}}
    return line(message="duration: 1.0 ms  plan:\n" + json.dumps(plan), error_severity="LOG", **kw)


def run(lines, recent=()):
    ev = [m.parse(x, CFG["protected_tables"]) for x in lines]
    return m.detect([e for e in ev if e], list(recent), CFG)


def rules(lines):
    return sorted(f["rule"] for f in run(lines)[0])


class DbMonitor(unittest.TestCase):
    def test_values_never_survive_masking(self):
        for sql in ("SELECT * FROM citizens WHERE cnic='99999-0000001-1' AND x=42", "ALTER ROLE a PASSWORD 'it''s secret'",
                    "SELECT $$secret$$, $t$secret$t$ -- secret", "SELECT 'secret unclosed"):
            out = m.mask(sql)
            assert "secret" not in out and "99999" not in out and "42" not in out
        assert "citizens" in m.mask("SELECT * FROM citizens WHERE cnic='1'")

    def test_normal_work_raises_nothing(self):
        assert rules([query("SELECT * FROM citizens WHERE cnic='1'", 1)] * 50) == []
        assert rules([query("SELECT * FROM pg_class", 5000)]) == []

    def test_bulk_read_in_one_query_and_over_several_runs(self):
        assert rules([query("SELECT * FROM citizens", 5000)]) == ["bulk_read"]
        part = [query("SELECT * FROM citizens LIMIT 1", 120)]
        found, recent = run(part)
        assert found == []
        assert run([query("SELECT * FROM citizens LIMIT 1", 120, ts=DAY + timedelta(minutes=5))], recent)[0][0]["amount"] == 240
        assert run([query("SELECT * FROM citizens LIMIT 1", 120, ts=DAY + timedelta(minutes=30))], recent)[0] == []

    def test_odd_hours_only_for_people(self):
        late = DAY + timedelta(hours=12)
        assert rules([query("SELECT * FROM citizens", 1, ts=late)]) == ["odd_hours"]
        assert rules([query("SELECT * FROM citizens", 1, ts=late, user="demo_service")]) == []
        assert rules([query("SELECT * FROM citizens", 1, ts=DAY + timedelta(days=3))]) == ["odd_hours"]

    def test_statement_rules(self):
        say = lambda s: rules([line(message="statement: " + s, error_severity="LOG")])  # noqa: E731
        assert say("COPY public.citizens (cnic) TO stdout;") == ["table_export"]
        assert say("COPY citizens FROM stdin") == []
        assert say("GRANT SELECT ON biometric_refs TO demo_clerk") == ["permission_change"]
        assert say("ALTER SYSTEM SET log_statement='none'") == ["log_settings"]
        assert say("SELECT 'GRANT all'") == []

    def test_logins_and_refusals(self):
        bad = line(message='password authentication failed for user "demo_clerk"', error_severity="FATAL", state_code="28P01")
        assert rules([bad] * 4) == [] and rules([bad] * 5) == ["failed_logins"]
        no = line(message="permission denied for table biometric_refs", error_severity="ERROR", state_code="42501", statement="SELECT * FROM biometric_refs")
        assert rules([no] * 2) == [] and rules([no] * 3) == ["denied_access"]

    def test_one_alert_id_per_user_rule_and_hour(self):
        f = run([query("SELECT * FROM citizens", 300), query("SELECT * FROM citizens", 300, ts=DAY + timedelta(minutes=1))])[0]
        assert len(f) == 1 and f[0]["amount"] == 600
        index, _id, doc = m.alert_doc(f[0], CFG)
        assert index == "sentinel-db-alerts" and _id == "db-bulk_read-demo_clerk-2026122306"
        assert doc["sentinel"]["recommended_action"] and doc["threat"]["technique"]["id"] == ["T1213"]

    def test_half_written_line_waits(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(m, "LOGS", Path(d)):
            self.check_half_line(Path(d))

    def check_half_line(self, tmp_path):
        (tmp_path / "db-1.json").write_bytes(b"one\ntw")
        lines, off = m.read_new({})
        assert lines == ["one"] and off == {"db-1.json": 4}
        (tmp_path / "db-1.json").write_bytes(b"one\ntwo\n")
        assert m.read_new(off)[0] == ["two"]

    def test_first_setup_is_not_reported_and_later_runs_change_nothing(self):
        import setup_db
        with tempfile.TemporaryDirectory() as d, mock.patch.object(m, "LOGS", Path(d)), mock.patch.object(m, "STATE", Path(d) / "s" / "state.json"):
            (Path(d) / "db-1.json").write_bytes(b"setup\n")
            setup_db.skip_setup_log()
            (Path(d) / "db-1.json").write_bytes(b"setup\nlater\n")
            setup_db.skip_setup_log()
            assert m.read_new(json.loads(m.STATE.read_text())["offsets"])[0] == ["later"]

    def test_broken_lines_are_skipped(self):
        assert m.parse("not json", []) is None and m.parse("{}", []) is None and m.parse(line(message="checkpoint starting"), []) is None


if __name__ == "__main__":
    unittest.main()
