"""Replay one saved recording through network_rules.py, exactly as live packets would arrive. Reads the file only.

  python replay.py CAPTURE.pcap[ng] OUT.json

Streams the file (small memory). rules.flush() is called once per second of recording time. Writes every finding, the packet
counts and the time per packet. Judging against the attack times is a separate step (judge.py), so a judging change needs no rerun.
"""
import argparse
import json
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import network_rules as nr  # noqa: E402

BUF = 4 * 1024 * 1024
SNAP = 128  # the rules read headers only


def packets(path):
    """(time, first bytes of the Ethernet frame)."""
    for ts, frame, _ in sized_packets(path):
        yield ts, frame


def sized_packets(path):
    """(time, first bytes of the Ethernet frame, length on the wire). Little-endian pcapng or pcap; other link types are refused."""
    with open(path, "rb", buffering=BUF) as f:
        magic = f.read(4)
        if magic == b"\xd4\xc3\xb2\xa1" or magic == b"\x4d\x3c\xb2\xa1":
            div = 1e6 if magic[0] == 0xD4 else 1e9
            link = struct.unpack("<I", f.read(20)[16:20])[0]
            if link != 1:
                raise SystemExit(f"link type {link}, not Ethernet")
            while True:
                h = f.read(16)
                if len(h) < 16:
                    return
                s, u, n, wire = struct.unpack("<IIII", h)
                d = f.read(n)
                yield s + u / div, d[:SNAP], wire
        if magic != b"\x0a\x0d\x0d\x0a":
            raise SystemExit("not a pcap or pcapng file")
        f.seek(0)
        res = []
        unpack, read = struct.unpack, f.read
        while True:
            h = read(8)
            if len(h) < 8:
                return
            kind, size = unpack("<II", h)
            body = read(size - 8)
            if len(body) < size - 8:
                return
            if kind == 6:  # enhanced packet block
                i, hi, lo, cap, wire = unpack("<IIIII", body[:20])
                yield ((hi << 32) | lo) * res[i], body[20:20 + min(cap, SNAP)], wire
            elif kind == 0x0A0D0D0A:
                if body[:4] != b"\x4d\x3c\x2b\x1a":
                    raise SystemExit("big-endian pcapng is not supported")
                res = []
            elif kind == 1:
                if unpack("<H", body[:2])[0] != 1:
                    raise SystemExit("not an Ethernet interface")
                r, at = 1e-6, 8
                while at + 4 <= len(body) - 4:
                    code, ln = unpack("<HH", body[at:at + 4])
                    if code == 0:
                        break
                    if code == 9:
                        v = body[at + 4]
                        r = 2.0 ** -(v & 127) if v & 128 else 10.0 ** -v
                    at += 4 + (ln + 3) // 4 * 4
                res.append(r)
            elif kind == 3:
                raise SystemExit("simple packet blocks carry no time")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture")
    ap.add_argument("out")
    a = ap.parse_args()
    rules, found, n, first, last, tick, t0 = nr.NetworkRules(nr.load_config()), [], 0, None, 0.0, None, time.time()
    add = rules.add
    for ts, frame in packets(a.capture):
        if tick is None:
            first = tick = ts
        while ts >= tick + 1:  # quiet seconds are flushed too, as live
            tick += 1
            if ts - tick > 700:  # a gap in the recording longer than every window
                found += rules.flush(tick + 11)
                tick = ts
            found += rules.flush(tick)
        add(ts, frame)
        n += 1
        last = max(last, ts)
    for s in range(1, 12):
        found += rules.flush(last + s)
    wall = time.time() - t0
    Path(a.out).write_text(json.dumps({"capture": Path(a.capture).name, "bytes": Path(a.capture).stat().st_size, "packets": n, "first": first,
                                       "last": last, "seconds": round(wall, 1), "limits": rules.limits, "findings": found}, indent=1), encoding="utf-8")
    print(f"{Path(a.capture).name}: {n} packets, {(last - first) / 3600:.2f} h recorded, {len(found)} findings, {wall:.0f} s")


if __name__ == "__main__":
    main()
