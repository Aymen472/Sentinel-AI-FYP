"""Build the round-14 test set (ZERO_DAY_R14_PREREG.md): hard links to the R13 pcaps (same drive, no copy) plus two
IoT-23 benign captures (Amazon Echo Dot 5-1, Philips Hue 4-1). The Hue pcap is .xz and is unpacked with Python's lzma;
nothing downloaded is executed. Checks truncation and writes SHA-256s to sha256.json. Never tuned on.
Usage (Phase 2 venv): python -I ctu_r14_fetch.py R13_DIR OUT_DIR
"""
import hashlib
import json
import lzma
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ctu13_fetch_lib import fetch  # noqa: E402
from ctu_r13_fetch_check import truncation  # noqa: E402

IOT = "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios"
FILES = {"normal_iot_echo": f"{IOT}/CTU-Honeypot-Capture-5-1/2018-09-21-capture.pcap",
         "normal_iot_hue": f"{IOT}/CTU-Honeypot-Capture-4-1/2018-10-25-14-06-32-192.168.1.132.pcap.xz"}
R13_KEYS = ["mal_162_upatre", "mal_169_miuref", "mal_189_vawtrak", "mal_198_allaple", "mal_67_cridex",
            "normal_cse_64_111", "normal_cse_64_115"]

r13, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
sums = json.loads((r13 / "sha256.json").read_text(encoding="utf-8"))
sums = {k: sums[k] for k in R13_KEYS}
for k in R13_KEYS:
    dst = out / f"{k}.pcap"
    if not dst.exists():
        os.link(r13 / f"{k}.pcap", dst)
for key, src in FILES.items():
    dst = out / f"{key}.pcap"
    if src.endswith(".xz"):
        xz = out / f"{key}.pcap.xz"
        fetch(src, xz)
        with lzma.open(xz) as fi, open(dst, "wb") as fo:
            shutil.copyfileobj(fi, fo)
    else:
        fetch(src, dst)
    tr, n = truncation(dst)
    h = hashlib.sha256()
    with open(dst, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    sums[key] = {"source": src, "bytes": dst.stat().st_size, "sha256": h.hexdigest(),
                 "truncated_packet_share_first_20k": tr, "packets_checked": n}
    print(key, sums[key], flush=True)
(out / "sha256.json").write_text(json.dumps(sums, indent=2), encoding="utf-8")
print("R14_FETCH_DONE", flush=True)
