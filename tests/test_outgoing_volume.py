"""Large upload rule (phase-3 outgoing_volume.py)."""
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phase-3" / "sentinel-ai-inference"))
import outgoing_volume as ov  # noqa: E402

PC, WEB, WEB2, T = "192.168.1.4", "8.8.8.8", "1.1.1.1", 1_800_000_000 // 3600 * 3600


def frame(src, dst):
    return b"\0" * 12 + b"\x08\x00" + b"\0" * 12 + socket.inet_aton(src) + socket.inet_aton(dst)


class TestOutgoingVolume(unittest.TestCase):
    def setUp(self):
        self.v = ov.OutgoingVolume(ov.load_config())

    def send(self, mb, src=PC, dst=WEB, t=T):
        self.v.add(t, int(mb * ov.MB), frame(src, dst))

    def test_large_upload_once_per_hour(self):
        self.send(101)
        f = self.v.check(T + 60)
        self.assertEqual([(x["source_ip"], x["destination_ip"], x["bytes"]) for x in f], [(PC, WEB, 101_000_000)])
        self.assertEqual(self.v.check(T + 120), [])

    def test_below_limit_and_unfinished_minute(self):
        self.send(99)
        self.assertEqual(self.v.check(T + 60), [])
        self.send(5, t=T + 60)
        self.assertEqual(self.v.check(T + 90), [])
        self.assertEqual(len(self.v.check(T + 120)), 1)

    def test_older_than_an_hour_does_not_count(self):
        self.send(60)
        self.send(60, t=T + 3700)
        self.assertEqual(self.v.check(T + 3780), [])

    def test_download_is_quiet(self):
        self.send(150)
        self.send(5000, src=WEB, dst=PC)
        self.assertEqual(self.v.check(T + 60), [])

    def test_inside_traffic_and_other_protocols_are_quiet(self):
        self.send(900, dst="192.168.1.9")
        self.v.add(T, 900 * ov.MB, b"\0" * 12 + b"\x86\xdd" + b"\0" * 60)
        self.v.add(T, 900 * ov.MB, b"\0" * 20)
        self.assertEqual(self.v.check(T + 60), [])

    def test_many_addresses_together(self):
        for i in range(6):
            self.send(90, dst=f"8.8.4.{i + 1}")
        f = self.v.check(T + 60)
        self.assertEqual((len(f), f[0]["bytes"]), (1, 540_000_000))
        self.assertIn("6 internet addresses", f[0]["reason"])

    def test_trusted_destination(self):
        import ipaddress
        self.v.cfg["trusted_destinations"] = [ipaddress.ip_network("8.8.8.0/24")]
        self.send(300)
        self.assertEqual(self.v.check(T + 60), [])
        self.send(300, dst=WEB2)
        self.assertEqual(len(self.v.check(T + 61)), 1)

    def test_usual_amount(self):
        h = T // 3600
        self.v.hours = {PC: {h - i: 80 * ov.MB for i in range(1, 30)}}
        self.send(150)
        self.assertEqual(self.v.check(T + 60), [])  # not 3 x its usual 80 MB
        self.send(100)
        self.assertEqual(self.v.check(T + 60)[0]["usual_bytes"], 80 * ov.MB)

    def test_state_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            self.send(101)
            self.assertEqual(len(self.v.check(T + 60)), 1)
            self.v.save(p)
            w = ov.OutgoingVolume(ov.load_config())
            w.load(p)
            self.assertEqual((w.hours, w.told), (self.v.hours, self.v.told))
            w.add(T + 120, 101 * ov.MB, frame(PC, WEB))
            self.assertEqual(w.check(T + 180), [])

    def test_alert_file_says_test(self):
        self.send(101)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.jsonl"
            ov.write_alert(self.v.check(T + 60)[0], "Wi-Fi", True, p)
            row = json.loads(p.read_text(encoding="utf-8"))
        self.assertTrue(row["dry_run"])
        self.assertIn("not part of the security score", row["stage"])

    def test_bad_settings_turn_the_counter_off_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.json"
            p.write_text('{"mb_per_destination": 0, "mb_all_destinations": 5, "times_usual": 3}', encoding="utf-8")
            with self.assertRaises(ValueError):
                ov.load_config(p)


if __name__ == "__main__":
    unittest.main()
