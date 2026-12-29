"""Dashboard client of the industrial detector: never raises, never scored, passes on only known fields."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase-6" / "src"))
import cni_client  # noqa: E402

NOW = 1_800_000_000.0


def raw(**kw):
    return {"simulation": True, "time": NOW - 1, "learning": False, "progress": 1.0, "judged_until": NOW - 8, "packets": 50, "late": 0,
            "running": None, "names": {"10.77.0.66": "intruder"}, "secret": "x",
            "alerts": [{"level": "review", "check": "new_service", "meaning": "m", "address": "10.77.0.40", "first": NOW - 90},
                       {"level": "urgent", "check": "unknown_at_controller", "meaning": "<b>", "address": "10.77.0.66", "first": NOW - 9}], **kw}


def test_watching():
    s = cni_client.summarise(raw(), NOW)
    assert (s["state"], s["available"], s["urgent"], s["review"]) == ("watching", True, 1, 1)
    assert s["alerts"][0]["device"] == "intruder" and s["simulated"] is True and s["in_posture_score"] is False
    assert "secret" not in s


def test_learning_and_stale():
    assert cni_client.summarise(raw(learning=True, judged_until=0.0, progress=0.4), NOW)["state"] == "learning"
    assert cni_client.summarise(raw(time=NOW - 300), NOW)["state"] == "stale"
    assert cni_client.summarise(raw(judged_until=NOW - 300), NOW)["available"] is False   # writes status but judges nothing


def test_unexpected_answers():
    for bad in (None, [], {}, raw(simulation=False), raw(time="now")):
        assert cni_client.summarise(bad, NOW)["state"] == "invalid"
    assert cni_client.summarise(raw(alerts="x", names=[], packets="many"), NOW)["alerts"] == []


def test_offline_and_live(monkeypatch):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers["Host"])
            body = json.dumps(raw(time=1.0)).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(cni_client, "URL", f"http://127.0.0.1:{srv.server_port}/status")
    monkeypatch.setattr(cni_client, "_cache", {"at": 0.0, "value": None})
    assert cni_client.status()["state"] == "stale" and seen == ["127.0.0.1:8095"]   # answered, with an old time stamp
    cni_client.status()
    assert len(seen) == 1                                                              # cached
    srv.shutdown()
    srv.server_close()
    monkeypatch.setattr(cni_client, "_cache", {"at": 0.0, "value": None})
    assert cni_client.status()["state"] == "offline"


def test_never_reaches_score_or_feed():
    src = Path(cni_client.__file__).parent
    for name in ("aggregator.py", "alert_stream.py", "playbooks.py", "notifier.py"):
        assert "cni_client" not in (src / name).read_text(encoding="utf-8")
