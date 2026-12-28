"""Fetch the round-8 pre-registered final test set (ZERO_DAY_ROUNDS.md R8): full, untruncated pcaps.

Stratosphere malware captures 262, 264-1, 270, 274 (picked by the rule in ZERO_DAY_ROUNDS.md R8) and
CTU-Normal-22, -32.
Resumable HTTP download; nothing downloaded is executed. Checks that packets are NOT truncated (captured length =
original length; the R2 captures were truncated) and writes SHA-256s to sha256.json. Never tuned on.
Usage (Phase 2 venv): python -I ctu_r8_fetch.py OUT_DIR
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
    "mal_262_sennoma": ("CTU-Malware-Capture-Botnet-262-1", "2017-05-15_win16.pcap"),
    "mal_264_emotet": ("CTU-Malware-Capture-Botnet-264-1", "2017-06-24_win3.pcap"),
    "mal_270_wannacry": ("CTU-Malware-Capture-Botnet-270-1", "2017-06-24_win9.pcap"),
    "mal_274_razy": ("CTU-Malware-Capture-Botnet-274-1", "2017-04-24_win13.pcap"),
    "normal_22": ("CTU-Normal-22", "2017-05-02_kali-normal.pcap"),
    "normal_32": ("CTU-Normal-32", "2017-05-02_normal.pcap"),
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
