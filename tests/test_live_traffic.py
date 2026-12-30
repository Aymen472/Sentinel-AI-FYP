"""Continuous live path (phase-3 live_traffic.py): connection grouping, hand-over to our decider, dry run. No capture, Docker or ES."""
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase-3" / "sentinel-ai-inference"))
try:
    import live_traffic as lt
    import live_flow_receiver as lfr
    from v11_shadow import _ts_seconds
except ImportError as exc:  # joblib is not in every environment
    raise unittest.SkipTest(str(exc))

PC, WEB = bytes([192, 168, 1, 4]), bytes([93, 184, 216, 34])


def packet(ts, src, dst, sport, dport, flags):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 1000, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0x4000, 64, 6, 0, src, dst)
    frame = b"\0" * 12 + b"\x08\x00" + ip + tcp
    return struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(frame), len(frame)), frame


def count(pcap):
    n, pos = 0, 24
    while pos < len(pcap):
        pos += 16 + struct.unpack_from("<I", pcap, pos + 8)[0]
        n += 1
    return n


class TestConnections(unittest.TestCase):
    def test_open_connection_is_kept_whole_until_it_ends(self):
        c = lt.Connections()
        c.add(*packet(1000, PC, WEB, 50000, 443, 0x02))
        c.add(*packet(1000.1, WEB, PC, 443, 50000, 0x12))
        self.assertEqual(c.release(1005), b"")
        c.add(*packet(1010, PC, WEB, 50000, 443, 0x11))
        self.assertEqual(count(c.release(1013)), 3)
        self.assertEqual((c.bytes, c.open), (0, {}))

    def test_next_piece_of_a_long_connection_starts_with_the_client(self):
        c = lt.Connections()
        c.add(*packet(1000, PC, WEB, 50000, 443, 0x02))
        self.assertTrue(c.release(1116))
        c.add(*packet(1117, WEB, PC, 443, 50000, 0x10))
        self.assertEqual(c.open, {})
        c.add(*packet(1118, PC, WEB, 50000, 443, 0x10))
        self.assertEqual(len(c.open), 1)

    def test_udp_connection_already_running_starts_with_the_client(self):
        def udp(ts, src, dst, sport, dport):
            h, f = packet(ts, src, dst, sport, dport, 0)
            return h, f[:23] + b"\x11" + f[24:]
        c = lt.Connections()
        c.add(*udp(1000, WEB, PC, 443, 60323))       # QUIC answer, seen first
        self.assertEqual(c.open, {})
        c.add(*udp(1001, PC, WEB, 60323, 443))
        self.assertEqual(len(c.open), 1)
        c.add(*udp(1002, WEB, PC, 40000, 50000))     # no well-known port: the first sender is the client
        self.assertEqual(len(c.open), 2)

    def test_memory_limit_releases_the_largest(self):
        c = lt.Connections()
        for i in range(50):
            c.add(*packet(1000 + i / 100, PC, WEB, 50000, 443, 0x10))
        c.add(*packet(1000, PC, WEB, 50001, 443, 0x02))
        self.assertEqual(count(c.release(1001, max_bytes=1000)), 50)
        self.assertEqual(len(c.open), 1)


class RestartingServiceTests(unittest.TestCase):
    class State:
        def __init__(self, *errors):
            self.errors, self.calls = list(errors), 0

        def process_flows(self, payloads):
            self.calls += 1
            if self.errors:
                raise self.errors.pop(0)
            return [{"status": "ok"} for _ in payloads]

    REFUSED = lt.requests.exceptions.ConnectionError("Max retries exceeded (Caused by NewConnectionError('refused'))")

    def score(self, state, tries=3):
        with mock.patch.object(lt, "log"):
            return lt.score(state, [{}, {}], "slice", tries=tries, pause=0)

    def test_connections_survive_a_short_restart(self):
        state = self.State(self.REFUSED, self.REFUSED)
        self.assertEqual((len(self.score(state)), state.calls), (2, 3))

    def test_connection_dropped_while_the_database_starts(self):
        dropped = lt.requests.exceptions.SSLError("Max retries exceeded (Caused by SSLError(SSLEOFError(8, 'EOF occurred')))")
        state = self.State(dropped)
        self.assertEqual((len(self.score(state)), state.calls), (2, 2))

    def test_gives_up_when_the_service_stays_away(self):
        with self.assertRaises(lt.requests.exceptions.ConnectionError):
            self.score(self.State(*[self.REFUSED] * 5))

    def test_a_request_that_was_already_sent_is_not_repeated(self):  # it could store the same connections twice
        state = self.State(lt.requests.exceptions.ConnectionError("Connection aborted"))
        with self.assertRaises(lt.requests.exceptions.ConnectionError):
            self.score(state)
        self.assertEqual(state.calls, 1)


def rows():
    base = {"Protocol": 6, "Flow Duration": 5, "Flow Bytes/s": float("inf"), "Total Length of Fwd Packet": 10, "Label": "x", "Flow ID": "f"}
    return lt.pd.DataFrame([{**base, "Src IP": "192.168.1.4", "Dst IP": "1.1.1.1", "Src Port": 50001, "Dst Port": 443, "Timestamp": "30/12/2026 01:00:09 PM"},
                            {**base, "Src IP": "192.168.1.4", "Dst IP": "8.8.8.8", "Src Port": 50000, "Dst Port": 53, "Timestamp": "30/12/2026 01:00:02 PM"},
                            {**base, "Src IP": "192.168.1.4", "Dst IP": "9.9.9.9", "Src Port": 50002, "Dst Port": 53, "Timestamp": "broken"}])


class HandOver(unittest.TestCase):
    """v11m_combo needs both addresses and the real start time, in start order; a test_run flow would be decided by v4 instead."""

    def test_payloads_carry_what_the_live_decider_needs(self):
        p = lt.to_payloads(rows(), "live_20261230T130000")
        self.assertEqual([x["destination_ip"] for x in p], ["8.8.8.8", "1.1.1.1"])
        m = lfr.flow_meta(p[0])
        self.assertEqual((m["src_ip"], m["dst_ip"], m["test_run"], float(m["protocol"])), ("192.168.1.4", "8.8.8.8", False, 6.0))
        self.assertEqual(_ts_seconds(m["timestamp"]), 1798635602.0)
        self.assertEqual((p[0]["features"]["Destination Port"], p[0]["features"]["Flow Bytes/s"]), (53.0, 0.0))

    def test_column_names_are_the_ones_our_other_tools_use(self):
        text = (Path(lt.__file__).parent / "parity" / "exporter_parity.py").read_text(encoding="utf-8")
        for a, b in lt.COLUMNS.items():
            self.assertTrue(f'"{a}": "{b}"' in text, a)

    def test_dry_run_scores_but_never_writes(self):
        state = lfr.ReceiverState("http://127.0.0.1:1", "https://127.0.0.1:1", "x", ("u", "p"), Path("ca"), dry_run=True)
        pred = {k: 0 for k in ("attack_score", "threshold", "confidence", "risk_score", "model_scores", "model_weights", "family_hypothesis",
                               "family_hypothesis_score")}
        pred.update(alert=True, prediction="ATTACK", model_name="m", severity="high", threat_type="x", score_note="", family_note="",
                    decided_by="v11m_combo", combo={"status": "scored", "reasons": ["v11m"]}, v4_second_opinion={"alert": False})
        answer = mock.Mock(json=lambda: {"predictions": [pred, pred]})
        with mock.patch.object(state.http, "post", return_value=answer) as post:
            docs = [r["es_doc"] for r in state.process_flows(lt.to_payloads(rows(), "live_20261230T130000"))]
        self.assertEqual([c.args[0] for c in post.call_args_list], ["http://127.0.0.1:1/predict/batch"])
        v = lt.count_verdicts(docs)
        self.assertEqual((dict(v["decided_by"]), dict(v["reasons"]), v["v4"]), ({"v11m_combo": 2}, {"v11m": 2}, 0))


class ContainerRights(unittest.TestCase):
    """The summariser parses packets from strangers, so its container gets no network, no root and no way to write to the image."""

    def test_summariser_runs_with_the_least_rights(self):
        command = " ".join(lt.SUMMARISE)
        for part in ("--network none", "--user 65534:65534", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges"):
            self.assertIn(part, command)


if __name__ == "__main__":
    unittest.main()
