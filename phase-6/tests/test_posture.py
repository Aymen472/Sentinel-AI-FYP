"""Tests for posture scoring: only live alerts count, and nothing here can hide a live one. Plain runner."""
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from aggregator import (STALE_CAPTURE_DAYS, capture_age_days, compute_posture, is_network_replay,  # noqa: E402
                        is_synthetic_insider, trim_feed)

BASE = dict(es_reachable=True, ca_ok=True, kibana_reachable=True, local_live_win=True, network_total_docs=100,
            live_attack_count=0, live_flow_count=50, open_net_alerts=0, insider_total_docs=40, insider_live_docs=10,
            effective_high_in=0, effective_med_in=0, comp_score=80.0, non_comp_cnt=0, non_comp_ids=[], cluster_red=False,
            network_capture_stale=False)


def pillar(key, **kw):
    return next(p for p in compute_posture({**BASE, **kw})["pillars"] if p["key"] == key)


def test_replay_and_synthetic_classification():
    assert is_network_replay(True, "cicids2017_live_wifi_capture")
    assert is_network_replay(False, "cicids2017_replay") and is_network_replay(None, "cicids2017_api_batch")
    assert not is_network_replay(False, "cicids2017_live_wifi_capture") and not is_network_replay(False, None)
    assert is_synthetic_insider("sentinel.insider_threat", "EMP_0012")
    assert not is_synthetic_insider("sentinel.insider_threat_live_windows", "EMP_0012")  # a live account is never skipped
    assert not is_synthetic_insider("sentinel.insider_threat", "HOST\\user")


def test_live_network_attacks_still_cost_points():
    assert pillar("network")["score"] == 100.0
    assert pillar("network", live_attack_count=5, open_net_alerts=5)["score"] == 79.0   # -6 rate, -15 open
    assert pillar("network", live_attack_count=50, open_net_alerts=50)["score"] == 15.0


def test_stale_capture_cannot_score_100():
    assert pillar("network", network_capture_stale=True)["score"] == 85.0
    now = datetime(2026, 12, 19, tzinfo=timezone.utc)
    assert capture_age_days("2026-11-16T00:00:00Z", now) == 33.0 > STALE_CAPTURE_DAYS
    assert capture_age_days(None) is None


def test_no_live_data_is_unknown_not_perfect():
    assert not pillar("network", live_flow_count=0)["known"]
    assert not pillar("insider", insider_live_docs=0)["known"]


def test_live_insider_alerts_still_cost_points():
    assert pillar("insider", effective_high_in=5, effective_med_in=3)["score"] == 66.5


def feed_item(n, prov="LIVE_WINDOWS", status="open", justified=None):
    return {"alert_id": n, "source": "INSIDER UEBA", "provenance": prov, "triage_status": status, "triage_justified": justified}


def test_open_live_alerts_are_never_hidden_by_closed_ones():
    closed = [feed_item(f"c{i}", status="resolved", justified=True) for i in range(9)]
    opened = [feed_item(f"o{i}") for i in range(12)]
    demo = [feed_item(f"d{i}", prov="UEBA_BATCH") for i in range(6)]
    ids = [i["alert_id"] for i in trim_feed(closed + opened + demo)]
    assert [i for i in ids if i[0] == "o"] == [f"o{i}" for i in range(12)]
    assert len([i for i in ids if i[0] == "c"]) == 8 and len([i for i in ids if i[0] == "d"]) == 3
    unjustified = [feed_item("u", status="resolved", justified=False)]
    assert trim_feed(closed + unjustified)[-1]["alert_id"] == "u"  # still costs points, so still listed


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
