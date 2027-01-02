"""Fetch the round-13 pre-registered final test set (ZERO_DAY_R13_PREREG.md, amendment A): full, untruncated pcaps.

Stratosphere malware captures 162-2, 169-2, 189-2, 198-1, 67-3 (picked by the amended rule) and two CSE-CIC-IDS2018
Wednesday-14-02-2018 workstation pcaps (zip members, fetched by HTTP Range with fetch_zip_member.py, CRC-32 checked).
Resumable HTTP download; nothing downloaded is executed. Checks that packets are NOT truncated (captured length =
original length; the R2 captures were truncated) and writes SHA-256s to sha256.json. Never tuned on.
Usage (Phase 2 venv): python -I ctu_r11_fetch.py OUT_DIR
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
    "mal_162_upatre": ("CTU-Malware-Capture-Botnet-162-2", "2016-05-29_capture-win5.pcap"),
    "mal_169_miuref": ("CTU-Malware-Capture-Botnet-169-2", "2016-09-02_win3.pcap"),
    "mal_189_vawtrak": ("CTU-Malware-Capture-Botnet-189-2", "2017-06-07_win17.pcap"),
    "mal_198_allaple": ("CTU-Malware-Capture-Botnet-198-1", "2016-11-4_win11.pcap"),
    "mal_67_cridex": ("CTU-Malware-Capture-Botnet-67-3", "2014-06-30_capture-win14.pcap"),
}
CSE_ZIP = ("https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data/"
           "Wednesday-14-02-2018/pcap.zip")
CSE = {"normal_cse_64_111": "pcap/capDESKTOP-AN3U28N-172.31.64.111",
       "normal_cse_64_115": "pcap/capDESKTOP-AN3U28N-172.31.64.115"}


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
import subprocess  # noqa: E402
jobs = [(k, f"{BASE}/{d}/{n}") for k, (d, n) in FILES.items()] + [(k, CSE_ZIP + "#" + m) for k, m in CSE.items()]
for key, src in jobs:
    dst = out / f"{key}.pcap"
    if "#" in src:
        if not dst.exists():
            url, member = src.split("#")
            subprocess.run([sys.executable, "-I", str(Path(__file__).resolve().parent / "fetch_zip_member.py"), url,
                            member, str(dst)], check=True)
    else:
        fetch(src, dst)
    tr, n = truncation(dst)
    h = hashlib.sha256()
    with open(dst, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    sums[key] = {"source": src, "bytes": dst.stat().st_size, "sha256": h.hexdigest(),
                 "truncated_packet_share_first_20k": tr, "packets_checked": n}
    print(key, sums[key], flush=True)
(out / "sha256.json").write_text(json.dumps(sums, indent=2), encoding="utf-8")
print("R13_FETCH_DONE", flush=True)
