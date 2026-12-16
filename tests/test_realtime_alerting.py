"""Offline tests for Phase 6 real-time alerting: alert_stream.py (event building, de-duplication, SHAP follow-up)
and notifier.py (grouping/dedupe, e-mail + digest text, downtime detection, dry-run outbox). No network, no ES."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from pathlib import Path

from _paths import ROOT, load

S = load("sentinel_p6_alert_stream", ROOT / "phase-6" / "src" / "alert_stream.py")
N = load("sentinel_p6_notifier", ROOT / "phase-6" / "src" / "notifier.py")

T0 = datetime(2026, 12, 12, 3, 0, 0, tzinfo=timezone.utc)  # 08:00 PKT


def net_hit(i, sev="high", threat="PortScan", ip="10.0.0.5", ts=None, why=True, test=True):
    sen = {"alert": True, "severity": sev, "threat_type": threat, "source_ip": ip, "destination_ip": "10.0.0.9",
           "destination_port": 80, "risk_score": 90 + i % 10, "test_run": test}
    if why:
        sen["explanation"] = {"top_features": [{"feature": "Source Port", "contribution": 0.3},
                                               {"feature": "PSH Flag Count", "contribution": 0.2}]}
        sen["explanation_status"] = "done"
    else:
        sen["explanation_status"] = "pending"
    return {"_index": "sentinel-ml-alerts", "_id": f"n{i}",
            "_source": {"@timestamp": (ts or T0).isoformat(), "sentinel": sen}}


def ins_hit(i, user="DESKTOP\\bob"):
    return {"_index": "sentinel-insider-alerts", "_id": f"u{i}",
            "_source": {"@timestamp": T0.isoformat(), "user": {"name": user},
                        "sentinel": {"alert": True, "severity": "high", "risk_score": 84.5, "reasons": ["4625 burst"]}}}


class _Resp:
    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self.body


class TestAlertStream(unittest.TestCase):
    def test_event_from_network_and_insider_hits(self):
        ev = S.event_from_hit(net_hit(1), detected_at=T0 + timedelta(seconds=1.5))
        self.assertEqual((ev["source"], ev["severity"], ev["threat_type"], ev["entity"]),
                         ("NETWORK AI", "high", "PortScan", "10.0.0.5"))
        self.assertEqual(ev["lag_ms"], 1500.0)
        self.assertEqual(ev["why"][0]["feature"], "Source Port")
        ins = S.event_from_hit(ins_hit(1))
        self.assertEqual((ins["source"], ins["threat_type"], ins["entity"]), ("INSIDER UEBA", "insider_risk",
                                                                              "DESKTOP\\bob"))
        self.assertNotIn("password", json.dumps(ev).lower())

    def test_query_filters_alert_severity_and_time(self):
        q = S.build_query(T0, ["high", "critical"])
        f = q["query"]["bool"]["filter"]
        self.assertIn({"term": {"sentinel.alert": True}}, f)
        self.assertIn({"terms": {"sentinel.severity.keyword": ["high", "critical"]}}, f)
        self.assertEqual(q["sort"][0]["@timestamp"]["order"], "asc")
        # late-indexed alerts (old event time, fresh ingest time) are matched too
        should = q["query"]["bool"]["should"]
        self.assertIn({"range": {"@timestamp": {"gte": T0.isoformat()}}}, should)
        self.assertIn({"range": {"event.ingested": {"gte": T0.isoformat()}}}, should)
        self.assertEqual(q["query"]["bool"]["minimum_should_match"], 1)

    def test_poll_dedupes_and_follows_pending_shap(self):
        calls = {"n": 0}
        pending = net_hit(7, why=False)
        done = net_hit(7, why=True)

        def http(url, json=None, **kw):
            calls["n"] += 1
            if "ids" in json.get("query", {}):
                return _Resp({"hits": {"hits": [done]}})
            if "sentinel-ml-alerts" in url:
                return _Resp({"hits": {"hits": [net_hit(1), pending]}})
            return _Resp({"hits": {"hits": [ins_hit(1)]}})

        w = S.AlertWatcher("https://es:9200", ("u", "p"), None, http=http)
        q = w.subscribe()
        first = w.poll_once()
        kinds = [(e["type"], e["id"]) for e in first]
        self.assertIn(("alert", "n1"), kinds)
        self.assertIn(("alert", "n7"), kinds)
        self.assertIn(("alert", "u1"), kinds)
        self.assertIn(("why", "n7"), kinds)  # explanation landed -> follow-up event
        second = w.poll_once()
        self.assertEqual([e for e in second if e["type"] == "alert"], [])  # same docs again -> not re-sent
        self.assertEqual(q.qsize(), len(first))
        self.assertEqual(w.status()["poll_errors"], 0)

    def test_push_ingest_then_poll_is_not_sent_twice(self):
        pushed = net_hit(9, why=False)
        pushed["_source"]["sentinel"]["alert"] = True

        def http(url, json=None, **kw):
            if "ids" in json.get("query", {}):
                return _Resp({"hits": {"hits": []}})
            if "sentinel-ml-alerts" in url:
                return _Resp({"hits": {"hits": [pushed]}})  # ES later returns the same doc
            return _Resp({"hits": {"hits": []}})

        w = S.AlertWatcher("https://es:9200", ("u", "p"), None, http=http)
        q = w.subscribe()
        result, ev = w.ingest_hit(pushed)
        self.assertEqual(result, "published")
        self.assertEqual((ev["via"], ev["id"]), ("push", "n9"))
        self.assertEqual(w.ingest_hit(pushed)[0], "duplicate")      # receiver retry
        self.assertEqual([e for e in w.poll_once() if e["type"] == "alert"], [])  # poller fallback dedupes
        self.assertEqual(q.qsize(), 1)
        self.assertEqual(w.status()["ingested_push"], 1)
        self.assertEqual(w.status()["pending_why"], 1)  # SHAP still followed for pushed alerts
        low = net_hit(10, sev="medium")
        self.assertEqual(w.ingest_hit(low)[0], "ignored")
        self.assertEqual(w.ingest_hit({"_index": "other-index", "_id": "x", "_source": pushed["_source"]})[0], "ignored")

    def test_ingest_auth_rules(self):
        ok = "s3cret-value"
        self.assertEqual(S.check_ingest("127.0.0.1", None, ok, ok)[0], 200)
        self.assertEqual(S.check_ingest("172.18.0.1", None, ok, ok)[0], 200)   # host via Docker port mapping
        self.assertEqual(S.check_ingest("172.18.0.1", None, None, ok)[0], 401)
        self.assertEqual(S.check_ingest("172.18.0.1", None, "wrong", ok)[0], 401)
        self.assertEqual(S.check_ingest("172.18.0.7", None, ok, ok)[0], 403)   # another container (e.g. Caddy)
        self.assertEqual(S.check_ingest("8.8.8.8", None, ok, ok)[0], 403)
        self.assertEqual(S.check_ingest("172.18.0.1", "203.0.113.9", ok, ok)[0], 403)  # came through a proxy
        self.assertEqual(S.check_ingest("127.0.0.1", None, ok, "")[0], 503)     # no secret configured


class TestNotifierPure(unittest.TestCase):
    def test_group_alerts_dedupes_and_counts(self):
        evs = [S.event_from_hit(net_hit(i)) for i in range(5)]
        evs += [S.event_from_hit(net_hit(9, ip="10.0.0.6")), S.event_from_hit(net_hit(10, sev="critical",
                                                                                    threat="DDoS"))]
        evs += [S.event_from_hit(ins_hit(1)), S.event_from_hit(ins_hit(2))]
        groups = N.group_alerts(evs)
        self.assertEqual(len(groups), 4)
        self.assertEqual(groups[0]["severity"], "critical")  # most severe first
        port = [g for g in groups if g["entity"] == "10.0.0.5" and g["threat_type"] == "PortScan"][0]
        self.assertEqual(port["count"], 5)
        self.assertEqual(port["max_risk"], 94)
        self.assertEqual([g for g in groups if g["source"] == "INSIDER UEBA"][0]["count"], 2)

    def test_window_email_text(self):
        groups = N.group_alerts([S.event_from_hit(net_hit(i)) for i in range(3)])
        subj, body = N.build_window_email(groups, T0, T0 + timedelta(minutes=5))
        self.assertIn("HIGH: 3 alerts in 1 group", subj)
        self.assertIn("08:00-08:05 PKT", subj)
        self.assertIn("[TEST DATA]", subj)
        self.assertIn("x3", body)
        self.assertIn("Source Port +0.300", body)

    def test_digest_text_and_schedule(self):
        counts = {"total": 12, "by_severity": {"high": 9, "medium": 3}, "by_source": {"NETWORK AI": 10,
                                                                                     "INSIDER UEBA": 2},
                  "top_threats": [("PortScan", 6), ("DDoS", 3)]}
        subj, body = N.build_digest(counts, {"score": 72.0, "grade": "C", "risk_level": "MODERATE",
                                             "operational_health": 100.0}, T0)
        self.assertIn("2026-12-12", subj)
        self.assertIn("12 alerts", subj)
        self.assertIn("high 9", body)
        self.assertIn("PortScan (6)", body)
        self.assertIn("72.0 / 100, grade C", body)
        before = T0 - timedelta(minutes=1)  # 07:59 PKT
        self.assertFalse(N.digest_due(before, None))
        self.assertTrue(N.digest_due(T0, None))
        self.assertFalse(N.digest_due(T0, "2026-12-12"))
        self.assertTrue(N.digest_due(T0 + timedelta(days=1), "2026-12-12"))

    def test_downtime_detection(self):
        self.assertIsNone(N.downtime_gap(None, T0))
        self.assertIsNone(N.downtime_gap((T0 - timedelta(minutes=6)).isoformat(), T0))
        gap = N.downtime_gap((T0 - timedelta(hours=2, minutes=47)).isoformat(), T0)
        self.assertIsNotNone(gap)
        self.assertEqual(N.fmt_gap(gap), "2 h 47 min")

    def test_smtp_settings_missing_means_dry_run_and_masking(self):
        st, missing = N.smtp_settings({"SMTP_HOST": "smtp.gmail.com"})
        self.assertIsNone(st)
        self.assertIn("SMTP_APP_PASSWORD", missing)
        full = {"SMTP_HOST": "smtp.gmail.com", "SMTP_PORT": "587", "SMTP_USER": "a@x.com",
                "SMTP_APP_PASSWORD": "abcd efgh", "ALERT_EMAIL_TO": "soc1@x.com, soc2@x.com"}
        st, missing = N.smtp_settings(full)
        self.assertEqual((st["port"], st["to"], missing), (587, ["soc1@x.com", "soc2@x.com"], []))
        self.assertEqual(N.mask_email("analyst@gmail.com"), "a***@gmail.com")


class TestNotifierDryRun(unittest.TestCase):
    def test_window_flush_writes_outbox_and_audit_without_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"SMTP_HOST": "smtp.gmail.com", "SMTP_APP_PASSWORD": "supersecretvalue",
                   "ALERT_EMAIL_TO": "analyst@gmail.com"}  # incomplete -> dry-run
            n = N.Notifier(Path(d), watcher=None, env=env)
            self.assertEqual(n.mode, "dry-run")
            n._buffer = [S.event_from_hit(net_hit(i)) for i in range(4)] + [S.event_from_hit(ins_hit(1))]
            n._window_start = T0
            self.assertIsNone(n.flush_window(T0 + timedelta(minutes=2)))  # window not over yet
            rec = n.flush_window(T0 + timedelta(minutes=5, seconds=1))
            self.assertEqual((rec["result"], rec["alert_count"], rec["groups"]), ("written_to_outbox", 5, 2))
            emls = list((Path(d) / "outbox").glob("*.eml"))
            self.assertEqual(len(emls), 1)
            msg = message_from_bytes(emls[0].read_bytes())
            self.assertIn("5 alerts in 2 groups", msg["Subject"])
            self.assertEqual(msg["To"], "analyst@gmail.com")
            audit = (Path(d) / "notifications_audit.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("supersecretvalue", audit)
            self.assertIn("a***@gmail.com", audit)
            self.assertNotIn("analyst@gmail.com", audit)

    def test_async_why_event_is_attached_to_buffered_alert(self):
        import queue
        with tempfile.TemporaryDirectory() as d:
            n = N.Notifier(Path(d), watcher=None, env={})
            n._q = queue.Queue()
            n._q.put(S.event_from_hit(net_hit(3, why=False)))
            n._q.put({"type": "why", "id": "n3", "why": [{"feature": "Source Port", "contribution": 0.31}]})
            n._drain(T0)
            self.assertEqual(n._buffer[0]["why"][0]["feature"], "Source Port")
            rec = n.flush_window(T0 + timedelta(minutes=6))
            body = message_from_bytes(next((Path(d) / "outbox").glob("*.eml")).read_bytes()).get_payload(decode=True)
            self.assertIn(b"Source Port +0.310", body)
            self.assertEqual(rec["alert_count"], 1)

    def test_back_online_message_after_gap(self):
        with tempfile.TemporaryDirectory() as d:
            n = N.Notifier(Path(d), watcher=None, env={})
            self.assertIsNone(n.startup_check(T0))  # first start: no previous heartbeat, no e-mail
            rec = n.startup_check(T0 + timedelta(hours=3, minutes=5))
            self.assertIn("was down 3 h 5 min", rec["subject"])
            self.assertIsNone(n.startup_check(T0 + timedelta(hours=3, minutes=9)))  # 4 min later: fine
            st = json.loads((Path(d) / "notifier_state.json").read_text(encoding="utf-8"))
            self.assertTrue(st["last_heartbeat_utc"].startswith("2026-12-12T06:09"))


if __name__ == "__main__":
    unittest.main()
