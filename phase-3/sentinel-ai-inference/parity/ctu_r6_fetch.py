"""Fetch the round-6 pre-registered final test set (ZERO_DAY_ROUNDS.md R6): full, untruncated pcaps.

Stratosphere malware captures 352, 353, 364, 371, 409 (picked by the rule in ZERO_DAY_ROUNDS.md R6) and
CTU-Normal-14, -18, -30.
Resumable HTTP download; nothing downloaded is executed. Checks that packets are NOT truncated (captured length =
original length; the R2 captures were truncated) and writes SHA-256s to sha256.json. Never tuned on.
Usage (Phase 2 venv): python -I ctu_r6_fetch.py OUT_DIR
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ctu13_fetch_lib import fetch  # noqa: E402

BASE = "https://mcfp.felk.cvut.cz/publicDatasets"
FILES = {
    "mal_352_coinstealer": ("CTU-Malware-Capture-Botnet-352-1", "2018-05-04_win19.pcap"),
    "mal_353_simda": ("CTU-Malware-Capture-Botnet-353-1", "2018-05-07_capture.pcap"),
    "mal_364_htbot": ("CTU-Malware-Capture-Botnet-364-1", "2018-05-08_capture-win-20.pcap"),
    "mal_371_dynamer": ("CTU-Malware-Capture-Botnet-371-1", "2017-2-20_win10.pcap"),
    "mal_409_hancitor": ("CTU-Malware-Capture-Botnet-409-1", "2021-11-15_win4.pcap"),
    "normal_14": ("CTU-Normal-14", "2017-07-23_capture-winFull.pcap"),
    "normal_18": ("CTU-Normal-18", "2017-09-05_capture-win4.pcap"),
    "normal_30": ("CTU-Normal-30", "2017-05-01_normal.pcap"),
}


def truncation(p, n=20000):
    """Share of the first n packets whose captured length < original length (pcap or pcapng)."""
    with open(p, "rb") as f:
        head = f.read(4)
        f.seek(0)
        short = tot = 0
        if head == b"\x0a\x0d\x0d\x0a":
            while tot < n:
                h = f.read(8)
                if len(h) < 8:
                    break
                bt, bl = struct.unpack("<II", h)
                body = f.read(bl - 8)
                if bt == 6:
                    cl, ol = struct.unpack("<II", body[12:20]); tot += 1; short += ol > cl
        else:
            end = "<" if head in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            f.read(24)
            while tot < n:
                h = f.read(16)
                if len(h) < 16:
                    break
                _, _, il, ol = struct.unpack(end + "IIII", h); f.seek(il, 1); tot += 1; short += ol > il
    return short / max(tot, 1), tot


out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
sums = {}
for key, (d, name) in FILES.items():
    dst = out / f"{key}.pcap"
    fetch(f"{BASE}/{d}/{name}", dst)
    tr, n = truncation(dst)
    h = hashlib.sha256()
    with open(dst, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    sums[key] = {"source": f"{BASE}/{d}/{name}", "bytes": dst.stat().st_size, "sha256": h.hexdigest(),
                 "truncated_packet_share_first_20k": tr, "packets_checked": n}
    print(key, sums[key], flush=True)
(out / "sha256.json").write_text(json.dumps(sums, indent=2), encoding="utf-8")
print("R4_FETCH_DONE", flush=True)
