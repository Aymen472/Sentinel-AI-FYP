"""Rewrite a pktmon Wi-Fi capture so CICFlowMeter can read it.

`pktmon etl2pcap` on a Wi-Fi adapter writes raw 802.11 data frames (802.11 header + LLC/SNAP) but labels the interface
as Ethernet (linktype 1). CICFlowMeter then parses garbage addresses (found 2026-12-16: 41,431 packets -> 4 bogus flows).
This tool converts each 802.11 data frame to an Ethernet II frame (DA, SA, EtherType + payload) and keeps every other
block unchanged. Frames that are not 802.11 data frames with LLC/SNAP are passed through untouched (real Ethernet).
Usage: python pcap_wifi_to_eth.py IN.pcapng OUT.pcapng
"""
import json
import struct
import sys

SNAP = b"\xaa\xaa\x03\x00\x00\x00"


def to_ethernet(frame: bytes):
    if len(frame) < 24:
        return None
    fc0, fc1 = frame[0], frame[1]
    if (fc0 >> 2) & 0x3 != 2:  # not a data frame
        return None
    # The Protected bit stays set on frames pktmon already decrypted; the LLC/SNAP check below decides.
    to_ds, from_ds = fc1 & 1, (fc1 >> 1) & 1
    a1, a2, a3 = frame[4:10], frame[10:16], frame[16:22]
    off = 24
    a4 = None
    if to_ds and from_ds:
        a4 = frame[24:30]
        off += 6
    if fc0 & 0x80:  # QoS data subtype
        off += 2
        if fc1 & 0x80:  # +HTC (order bit) on QoS frames
            off += 4
    if frame[off:off + 6] != SNAP:
        return None
    da, sa = {(0, 0): (a1, a2), (1, 0): (a3, a2), (0, 1): (a1, a3), (1, 1): (a3, a4)}[(to_ds, from_ds)]
    return da + sa + frame[off + 6:]


def main(src, dst):
    stats = {"converted": 0, "passed_through": 0, "dropped_non_data": 0}
    with open(src, "rb") as f, open(dst, "wb") as o:
        while True:
            h = f.read(8)
            if len(h) < 8:
                break
            btype, blen = struct.unpack("<II", h)
            body = f.read(blen - 8)
            if btype != 6:
                o.write(h + body)
                continue
            iid, hi, lo, cap, orig = struct.unpack("<IIIII", body[:20])
            frame = body[20:20 + cap]
            eth = to_ethernet(frame)
            if eth is None:
                if len(frame) >= 14 and frame[12:14] in (b"\x08\x00", b"\x86\xdd", b"\x08\x06"):
                    eth = frame
                    stats["passed_through"] += 1
                else:
                    stats["dropped_non_data"] += 1
                    continue
            else:
                stats["converted"] += 1
            pad = (-len(eth)) % 4
            nb = struct.pack("<IIIII", iid, hi, lo, len(eth), len(eth) + (orig - cap)) + eth + b"\x00" * pad
            nlen = 8 + len(nb) + 4
            o.write(struct.pack("<II", 6, nlen) + nb + struct.pack("<I", nlen))
    print(json.dumps(stats))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
