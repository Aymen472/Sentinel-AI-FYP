"""Copy a valid pcap PREFIX out of a file that is still downloading (read-only on the source; never moves/locks/renames it).

Reads at most --max-bytes from SRC, validates the classic pcap global header, walks packet records and writes only
complete records to DST. Prints and saves JSON with packet count and first/last packet timestamps (UTC).
Usage: python -I pcap_prefix.py SRC DST --max-bytes 2000000000
"""
import argparse
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("src")
ap.add_argument("dst")
ap.add_argument("--max-bytes", type=int, default=2_000_000_000)
a = ap.parse_args()

MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
          b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
def pcapng_prefix(src, dst):
    """pcapng: copy whole blocks only; timestamps from Enhanced Packet Blocks (assumes the default if_tsresol 1e-6)."""
    hdr = src.read(12)
    bom = hdr[8:12]
    end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
    src.seek(0)
    done, n, first, last, bad = 0, 0, None, None, 0
    while done + 12 <= a.max_bytes:
        bh = src.read(8)
        if len(bh) < 8:
            break
        btype, blen = struct.unpack(end + "II", bh)
        if blen < 12 or blen % 4 or blen > 64 * 1024 * 1024:
            bad += 1
            break
        if done + blen > a.max_bytes:
            break
        body = src.read(blen - 8)
        if len(body) < blen - 8 or struct.unpack(end + "I", body[-4:])[0] != blen:
            break  # incomplete or corrupt tail
        dst.write(bh + body)
        done += blen
        if btype == 6:  # Enhanced Packet Block
            hi, lo = struct.unpack(end + "II", body[4:12])
            t = ((hi << 32) | lo) * 1e-6
            first = t if first is None else first
            last = t
            n += 1
    return done, n, first, last, bad, "pcapng"


with open(a.src, "rb") as src, open(a.dst, "wb") as dst:
    gh = src.read(24)
    if gh[:4] == b"\x0a\x0d\x0d\x0a":
        src.seek(0)
        done, n, first, last, bad, fmt = pcapng_prefix(src, dst)
        vmaj = vmin = linktype = snaplen = None
    elif gh[:4] not in MAGICS:
        raise SystemExit(f"unknown capture format (magic {gh[:4].hex()})")
    else:
        fmt = "pcap"
        end, unit = MAGICS[gh[:4]]
        _, vmaj, vmin, _, _, snaplen, linktype = struct.unpack(end + "IHHiIII", gh)
        dst.write(gh)
        done, n, first, last, bad = 24, 0, None, None, 0
        while done + 16 <= a.max_bytes:
            rh = src.read(16)
            if len(rh) < 16:
                break
            sec, frac, incl, orig = struct.unpack(end + "IIII", rh)
            if incl > max(snaplen, 262144) or incl > orig + 65535:
                bad += 1
                break  # corrupt record: stop at the last good one
            if done + 16 + incl > a.max_bytes:
                break
            data = src.read(incl)
            if len(data) < incl:
                break  # incomplete tail
            dst.write(rh)
            dst.write(data)
            done += 16 + incl
            n += 1
            t = sec + frac * unit
            first = t if first is None else first
            last = t
iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()  # noqa: E731
info = {"source": Path(a.src).name, "prefix_bytes": done, "packets": n, "format": fmt, "pcap_version": f"{vmaj}.{vmin}",
        "linktype": linktype, "snaplen": snaplen, "first_packet_utc": iso(first), "last_packet_utc": iso(last),
        "stopped_on_corrupt_record": bool(bad),
        "integrity_note": "prefix of an unfinished download; publisher MD5 cannot be checked on a prefix"}
Path(a.dst + ".json").write_text(json.dumps(info, indent=2), encoding="utf-8")
print(json.dumps(info, indent=2))
