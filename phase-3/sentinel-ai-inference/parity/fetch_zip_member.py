"""Download ONE member of a large remote zip by HTTP Range (resumable), then inflate it and check its CRC-32.

Used for the public CSE-CIC-IDS2018 AWS bucket (no login). The data is treated as untrusted bytes: it is only
inflated with zlib and written to disk; nothing is executed.
Usage: python -I fetch_zip_member.py <zip url> <member name> <out file>
"""
import json
import struct
import sys
import time
import zlib
from pathlib import Path

import requests

H = {"User-Agent": "sentinel-research"}
url, member, out = sys.argv[1], sys.argv[2], Path(sys.argv[3])
CHUNK = int(float(__import__("os").environ.get("FETCH_CHUNK_MB", "8")) * 1024 * 1024)  # smaller on a slow link


def get(rng, tries=20):
    for i in range(tries):
        try:
            r = requests.get(url, headers={**H, "Range": f"bytes={rng[0]}-{rng[1]}"}, timeout=int(__import__("os").environ.get("FETCH_TIMEOUT_S", "120")))
            if r.status_code == 206 and len(r.content) == rng[1] - rng[0] + 1:
                return r.content
        except requests.RequestException:
            pass
        time.sleep(min(60, 5 * (i + 1)))
    raise SystemExit(f"range {rng} failed after {tries} tries")


size = int(requests.head(url, headers=H, timeout=60).headers["Content-Length"])
tail = get((size - 131072, size - 1))
z64 = tail.rfind(b"PK\x06\x06")
if z64 >= 0:
    cd_size, cd_off = struct.unpack("<QQ", tail[z64 + 40:z64 + 56])
else:
    e = tail.rfind(b"PK\x05\x06")
    cd_size, cd_off = struct.unpack("<II", tail[e + 12:e + 20])
cd = get((cd_off, cd_off + cd_size - 1))
p, entry = 0, None
while cd[p:p + 4] == b"PK\x01\x02":
    method, = struct.unpack("<H", cd[p + 10:p + 12])
    crc, comp, usz = struct.unpack("<III", cd[p + 16:p + 28])
    nl, el, cl = struct.unpack("<HHH", cd[p + 28:p + 34])
    loff, = struct.unpack("<I", cd[p + 42:p + 46])
    name = cd[p + 46:p + 46 + nl].decode("utf-8", "replace")
    extra = cd[p + 46 + nl:p + 46 + nl + el]
    q = 0
    while q + 4 <= len(extra):
        hid, hl = struct.unpack("<HH", extra[q:q + 4])
        if hid == 1:
            vals = list(struct.unpack("<" + "Q" * (hl // 8), extra[q + 4:q + 4 + hl // 8 * 8]))
            if usz == 0xFFFFFFFF: usz = vals.pop(0)
            if comp == 0xFFFFFFFF: comp = vals.pop(0)
            if loff == 0xFFFFFFFF: loff = vals.pop(0)
        q += 4 + hl
    if name == member:
        entry = dict(method=method, crc=crc, comp=comp, usz=usz, loff=loff)
        break
    p += 46 + nl + el + cl
if not entry:
    raise SystemExit("member not found")
lh = get((entry["loff"], entry["loff"] + 29))
fnl, exl = struct.unpack("<HH", lh[26:30])
start = entry["loff"] + 30 + fnl + exl
part = out.with_suffix(out.suffix + ".compressed.part")
have = part.stat().st_size if part.exists() else 0
t0 = time.time()
with open(part, "ab") as fh:
    while have < entry["comp"]:
        end = min(start + entry["comp"] - 1, start + have + CHUNK - 1)
        fh.write(get((start + have, end)))
        fh.flush()
        have = fh.tell()
        print(f"{have/1e6:.1f}/{entry['comp']/1e6:.1f} MB  {have/1e6/max(1e-6, time.time()-t0):.2f} MB/s", flush=True)
if entry["method"] not in (0, 8):
    raise SystemExit(f"unsupported compression method {entry['method']}")
crc, n = 0, 0
d = zlib.decompressobj(-15) if entry["method"] == 8 else None
with open(part, "rb") as src, open(out, "wb") as dst:
    while True:
        b = src.read(CHUNK)
        if not b:
            break
        b = d.decompress(b) if d else b
        crc = zlib.crc32(b, crc); n += len(b); dst.write(b)
    if d:
        b = d.flush(); crc = zlib.crc32(b, crc); n += len(b); dst.write(b)
ok = (crc & 0xFFFFFFFF) == entry["crc"] and n == entry["usz"]
info = {"url": url, "member": member, "compressed_bytes": entry["comp"], "uncompressed_bytes": n,
        "crc32_expected": f"{entry['crc']:08x}", "crc32_actual": f"{crc & 0xFFFFFFFF:08x}", "crc_ok": ok}
Path(str(out) + ".json").write_text(json.dumps(info, indent=2), encoding="utf-8")
print(json.dumps(info, indent=2))
if ok:
    part.unlink()
sys.exit(0 if ok else 2)
