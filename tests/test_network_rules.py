"""Counting rules on made packets (phase-3 network_rules.py). No capture and no database."""
import ipaddress
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase-3" / "sentinel-ai-inference"))
import network_rules as nr  # noqa: E402

A, B = "192.168.1.50", "192.168.1.4"


def ip4(src, dst, proto, body):
    pack = lambda x: ipaddress.ip_address(x).packed  # noqa: E731
    return b"\0" * 12 + b"\x08\x00" + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0x4000, 64, proto, 0, pack(src), pack(dst)) + body


def tcp(src, dst, sport, dport, flags=0x02):
    return ip4(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 1000, 0, 0))


def tcp6(src, dst, sport, dport):
    pack = lambda x: ipaddress.ip_address(x).packed  # noqa: E731
    return b"\0" * 12 + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, 20, 6, 64) + pack(src) + pack(dst) + \
        struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, 2, 1000, 0, 0)


def ping(src, dst, kind=8):
    return ip4(src, dst, 1, bytes([kind, 0]) + b"\0" * 14)


def arp(src, dst):
    pack = lambda x: ipaddress.ip_address(x).packed  # noqa: E731
    return b"\xff" * 6 + b"\0" * 6 + b"\x08\x06" + b"\0\1\x08\0\6\4\0\1" + b"\0" * 6 + pack(src) + b"\0" * 6 + pack(dst)


def run(packets, rules=None, wait=11.0):
    """packets: [(time, frame)] -> findings"""
    r = rules or nr.NetworkRules(nr.load_config())
    for t, frame in packets:
        r.add(t, frame)
    return r.flush(packets[-1][0] + wait)


class TestNetworkRules(unittest.TestCase):
    def one(self, packets, rule):
        found = run(packets)
        self.assertEqual([f["rule"] for f in found], [rule])
        return found[0]

    def test_ping_sweep(self):
        f = self.one([(100 + i, ping(A, f"192.168.1.{i + 1}")) for i in range(12)], "ping_sweep")
        self.assertEqual((f["source_ip"], f["count"], f["seconds"], f["severity"]), (A, 12, 11, "medium"))

    def test_ordinary_ping_is_quiet(self):
        self.assertEqual(run([(100 + i, ping(A, B)) for i in range(200)]), [])

    def test_ping_flood(self):
        f = self.one([(100 + i / 50, ping(A, B)) for i in range(300)], "ping_flood")
        self.assertEqual((f["count"], f["destination_ip"], f["severity"]), (300, B, "high"))

    def test_ping_answers_do_not_count(self):
        self.assertEqual(run([(100 + i / 50, ping(A, B, kind=0)) for i in range(300)]), [])

    def test_arp_sweep_is_off_because_ordinary_wifi_devices_trigger_it(self):
        packets, c = [(100 + i / 10, arp(A, f"192.168.1.{i + 1}")) for i in range(40)], nr.load_config()
        self.assertEqual(run(packets), [])
        c["rules"]["arp_sweep"]["enabled"] = True
        self.assertEqual([f["rule"] for f in run(packets, nr.NetworkRules(c))], ["arp_sweep"])

    def test_port_scan(self):
        f = self.one([(100 + i / 10, tcp(A, B, 50000, 1000 + i)) for i in range(40)], "port_scan")
        self.assertEqual((f["count"], f["ports"][:2], f["severity"]), (40, [1000, 1001], "high"))

    def test_port_scan_over_ipv6(self):
        self.one([(100 + i / 10, tcp6("fe80::1", "fe80::2", 50000, 1000 + i)) for i in range(20)], "port_scan")

    def test_scan_slower_than_the_limit_is_not_found(self):
        self.assertEqual(run([(100 + i * 10, tcp(A, B, 50000, 1000 + i)) for i in range(40)]), [])

    def test_lateral_movement_and_service_sweep(self):
        f = self.one([(100 + i, tcp(A, f"192.168.1.{i + 1}", 50000, 445)) for i in range(6)], "lateral_movement")
        self.assertEqual((f["destination_port"], len(f["targets"])), (445, 6))
        self.one([(100 + i, tcp(A, f"192.168.1.{i + 1}", 50000, 8080)) for i in range(12)], "service_sweep")

    def test_browsing_many_web_servers_is_quiet(self):
        self.assertEqual(run([(100 + i / 10, tcp(B, f"93.184.{i}.34", 50000 + i, 443)) for i in range(200)]), [])

    def test_syn_flood_from_many_addresses(self):
        f = self.one([(100 + i / 100, tcp(f"10.0.{i % 200}.9", B, 1024 + i, 80)) for i in range(400)], "syn_flood")
        self.assertEqual((f["count"], len(f["sources"]), f["destination_ip"]), (400, 20, B))

    def test_busy_service_is_not_a_flood(self):
        packets = []
        for i in range(400):
            packets += [(100 + i / 100, tcp(A, B, 1024 + i, 80)), (100.001 + i / 100, tcp(A, B, 1024 + i, 80, 0x10))]
        self.assertEqual(run(packets), [])

    def test_repeated_logins(self):
        f = self.one([(100 + i, tcp(A, B, 50000 + i, 22)) for i in range(30)], "repeated_logins")
        self.assertIn("SSH", f["reason"])

    def test_one_attack_is_one_alert_and_repeats_after_ten_minutes(self):
        r = nr.NetworkRules(nr.load_config())
        found, packets = [], 0
        for s in range(700):
            for i in range(30):
                r.add(1000 + s + i / 30, ping(A, B))
                packets += 1
            found += r.flush(1001 + s)
        self.assertEqual([f["continuing"] for f in found], [False, True])

    def test_switches_and_trusted_sources(self):
        c, scan = nr.load_config(), [(100 + i / 10, tcp(A, B, 50000, 1000 + i)) for i in range(20)]
        self.assertEqual(run(scan, nr.NetworkRules({**c, "trusted_sources": [A]})), [])
        c["rules"]["port_scan"]["enabled"] = False
        self.assertEqual(run(scan, nr.NetworkRules(c)), [])
        self.assertEqual(run(scan, nr.NetworkRules({**c, "enabled": False})), [])

    def test_document_has_the_fields_the_dashboard_reads(self):
        d = nr.build_doc(run([(100 + i / 10, tcp(A, B, 50000, 1000 + i)) for i in range(20)])[0], "Wi-Fi")
        s = d["sentinel"]
        self.assertEqual((s["prediction"], s["alert"], s["threat_type"], s["severity"], s["test_run"]), ("ATTACK", True, "PortScan", "high", False))
        self.assertEqual(d["threat"]["technique"]["id"], ["T1046"])
        for rule, (threat, *_) in nr.KINDS.items():
            self.assertTrue(nr.tags_for_network(threat), rule)


if __name__ == "__main__":
    unittest.main()
