"""Copy the TAIL of a pcapng capture (read-only on the source): every non-packet block (section header, interface
descriptions, ...) plus every Enhanced Packet Block whose timestamp is >= --start-utc. Used to re-run CICFlowMeter on the
part of the full Friday capture that a first run did not reach, without re-processing the whole 8.8 GB file.
Timestamps assume the default if_tsresol (1e-6), as in pcap_prefix.py.
Usage: python -I pcap_suffix.py SRC DST --start-utc 2017-07-07T17:50:00
"""
import argparse
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("src")
ap.add_argument("dst")
ap.add_argument("--start-utc", required=True)
a = ap.parse_args()
start = datetime.fromisoformat(a.start_utc).replace(tzinfo=timezone.utc).timestamp()

with open(a.src, "rb") as src, open(a.dst, "wb") as dst:
    hdr = src.read(12)
    if hdr[:4] != b"\x0a\x0d\x0d\x0a":
        raise SystemExit(f"not pcapng (magic {hdr[:4].hex()})")
    end = "<" if hdr[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    src.seek(0)
    kept = skipped = other = 0
    first = last = None
    written = 0
    while True:
        bh = src.read(8)
        if len(bh) < 8:
            break
        btype, blen = struct.unpack(end + "II", bh)
        if blen < 12 or blen % 4 or blen > 64 * 1024 * 1024:
            raise SystemExit(f"corrupt block at offset {src.tell() - 8}")
        body = src.read(blen - 8)
        if len(body) < blen - 8:
            break
        if btype == 6:  # Enhanced Packet Block
            hi, lo = struct.unpack(end + "II", body[4:12])
            t = ((hi << 32) | lo) * 1e-6
            if t < start:
                skipped += 1
                continue
            kept += 1
            first = t if first is None else first
            last = t
        else:
            other += 1
        dst.write(bh + body)
        written += blen

iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat() if t else None  # noqa: E731
info = {"source": Path(a.src).name, "start_utc": a.start_utc, "packets_kept": kept, "packets_skipped": skipped,
        "non_packet_blocks": other, "bytes_written": written, "first_packet_utc": iso(first), "last_packet_utc": iso(last)}
Path(a.dst + ".json").write_text(json.dumps(info, indent=2), encoding="utf-8")
print(json.dumps(info, indent=2))
