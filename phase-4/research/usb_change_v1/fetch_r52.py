"""CERT r5.2 from the official CMU KiltHub article 12841247 (CC BY 4.0), the needed parts first.

  fetch_r52.py probe     small range requests: which CSV lies where in the archive (prints column counts only, no content)
  fetch_r52.py need A B  download the 16 MB segments between byte A and B (resumable)
  fetch_r52.py rest      all other segments, then the published SHA-256 over the whole archive
  fetch_r52.py extract A B   decode the bzip2 blocks of [A, B) and write only the wanted members

bzip2 blocks can be decoded on their own; every block has a CRC-32 that is checked here. The segments used early are the
same bytes that the SHA-256 check covers later. The archive is untrusted data: nothing is executed, member paths are never
used as paths, only a fixed list of names is written.
"""
from __future__ import annotations

import bz2
import hashlib
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

URL = "https://ndownloader.figshare.com/files/24849938"
SIZE = 11137370937
SHA = "9a7fadba71482474e8a2a7dddbf3620d450796d0059526db3362d41096d0f5bf"
RAW = Path(__file__).resolve().parents[2] / "data" / "cert_r52" / "raw"
OUT = RAW.parent / "extracted"
SEG = 16 << 20
N = (SIZE + SEG - 1) // SEG
BLOCK, END = 0x314159265359, 0x177245385090
WANTED = re.compile(r"^r5\.2/((?:logon|device|file)\.csv|readme\.txt|LDAP/\d{4}-\d\d\.csv)$")


def get(a: int, b: int) -> bytes:
    for i in range(8):
        try:
            r = requests.get(URL, headers={"Range": f"bytes={a}-{b - 1}"}, timeout=60)
            if r.status_code == 206 and len(r.content) == b - a:
                return r.content
        except requests.RequestException:
            pass
        time.sleep(3 * (i + 1))
    raise IOError("range not readable")


def seg_path(i: int) -> Path:
    return RAW / "seg" / f"{i:05d}"


def seg_size(i: int) -> int:
    return min(SEG, SIZE - i * SEG)


def get_seg(i: int) -> None:
    p, want = seg_path(i), seg_size(i)
    for k in range(40):
        have = p.stat().st_size if p.exists() else 0
        if have >= want:
            return
        try:
            with requests.get(URL, headers={"Range": f"bytes={i * SEG + have}-{i * SEG + want - 1}"}, stream=True, timeout=60) as r:
                if r.status_code != 206:
                    raise IOError(r.status_code)
                with p.open("ab") as fh:
                    for c in r.iter_content(1 << 18):
                        fh.write(c)
        except (requests.RequestException, OSError):
            time.sleep(min(60, 3 * (k + 1)))
    raise IOError(f"segment {i} incomplete")


def get_many(ids, workers: int) -> None:
    ids = [i for i in ids if not (seg_path(i).exists() and seg_path(i).stat().st_size == seg_size(i))]
    t0, done = time.time(), 0
    print(len(ids), "segments to get", flush=True)
    with ThreadPoolExecutor(workers) as ex:
        for _ in ex.map(get_seg, ids):
            done += 1
            if done % 8 == 0 or done == len(ids):
                print(f"{done}/{len(ids)} {done * SEG / 1e6 / (time.time() - t0):.2f} MB/s", flush=True)


def marks(data: bytes):
    """sorted bit positions of block and end marks"""
    out = []
    big = int.from_bytes(data, "big")
    for s in range(8):
        shifted = ((big << s) & ((1 << (8 * len(data))) - 1)).to_bytes(len(data), "big") if s else data
        for magic in (BLOCK, END):
            m = magic.to_bytes(6, "big")
            at = shifted.find(m)
            while at >= 0:
                out.append((at * 8 + s, magic == BLOCK))
                at = shifted.find(m, at + 1)
    return sorted(out)


def decode(data: bytes, a: int, b: int) -> bytes:
    """one block, bits [a, b) of data, as a stream of its own; bz2 checks the block CRC"""
    first, last = a // 8, (b + 7) // 8
    v = int.from_bytes(data[first:last], "big") >> (last * 8 - b)
    v &= (1 << (b - a)) - 1
    crc = (v >> (b - a - 80)) & 0xFFFFFFFF
    v = (((v << 48) | END) << 32) | crc
    n = b - a + 80
    pad = -n % 8
    return bz2.decompress(b"BZh9" + (v << pad).to_bytes((n + pad) // 8, "big"))


def blocks(data: bytes):
    m = marks(data)
    i = 0
    while i < len(m) - 1:
        if not m[i][1]:
            i += 1
            continue
        for j in range(i + 1, min(i + 4, len(m))):  # a mark can also occur by chance inside a block
            try:
                yield m[i][0], m[j][0], decode(data, m[i][0], m[j][0])
                i = j
                break
            except (OSError, ValueError, EOFError):
                continue
        else:
            raise IOError(f"block at bit {m[i][0]} not decodable")


def kind(text: bytes) -> str:
    """file kind of a block from the shape of its lines, no values"""
    names = re.findall(rb"r5\.2/[\w./-]+", text)
    if names:
        return "header:" + ",".join(sorted({n.decode() for n in names}))
    lines = text.split(b"\n")[1:-1][:200]
    if not lines:
        return "?"
    if sum(b"http" in x for x in lines) > len(lines) / 2:
        return "http"
    if sum(b"@" in x for x in lines) > len(lines) / 2:
        return "email"
    if sum(x.rstrip().endswith((b"Logon", b"Logoff")) for x in lines) > len(lines) / 2:
        return "logon"
    if sum(x.rstrip().endswith((b"Connect", b"Disconnect")) for x in lines) > len(lines) / 2:
        return "device"
    return "other(file?)"


def probe_at(a: int, width: int = 1_600_000) -> str:
    a = max(0, min(a, SIZE - width))
    try:
        for _, _, t in blocks(get(a, a + width)):
            return kind(t)
    except IOError as e:
        return f"error {e}"
    return "none"


def probe() -> None:
    known = {}

    def run(points):
        points = [p for p in points if p not in known]
        with ThreadPoolExecutor(8) as ex:
            for p, k in zip(points, ex.map(probe_at, points)):
                known[p] = k
                print(f"{p:>12} {k}", flush=True)

    run([0, *range(10 ** 9, SIZE, 10 ** 9), SIZE - 2_000_000])
    while True:
        ps = sorted(known)
        mids = [(a + b) // 2 for a, b in zip(ps, ps[1:]) if known[a] != known[b] and b - a > 2 * SEG]
        if not mids:
            break
        run(mids)


def extract(a: int, b: int) -> None:
    """streams over the segments of [a, b); a member is written only if all of it lies in the range"""
    ids, carry, skip = list(range(a // SEG, (b + SEG - 1) // SEG)), b"", None
    buf, todo, out, name = bytearray(), 0, None, None
    first = True

    def feed(chunk: bytes):
        nonlocal todo, out, name, buf
        buf += chunk
        while buf:
            if out is not None or todo:
                take = min(todo, len(buf))
                if out:
                    out.write(buf[:take])
                del buf[:take]
                todo -= take
                if todo:
                    return
                if out:
                    out.close()
                    print("written", name, flush=True)
                    out = None
            m = re.search(rb"r5\.2/[\w./-]+\x00", buf)
            while m and bytes(buf[m.start() + 257:m.start() + 262]) != b"ustar":
                if len(buf) < m.start() + 512:
                    return
                m = re.search(rb"r5\.2/[\w./-]+\x00", buf[m.end():]) and re.compile(rb"r5\.2/[\w./-]+\x00").search(buf, m.end())
            if not m:
                del buf[:-1024]
                return
            if len(buf) < m.start() + 512:
                return
            head = bytes(buf[m.start():m.start() + 512])
            name = head[:100].split(b"\0")[0].decode()
            size = int(head[124:136].strip(b"\0 ") or b"0", 8) if not head[124] & 0x80 else int.from_bytes(head[125:136], "big")
            del buf[:m.start() + 512]
            todo = size
            hit = WANTED.match(name) if head[156:157] in (b"0", b"\0") else None
            print("member", name, size, "take" if hit else "skip", flush=True)
            if hit:
                p = OUT / hit.group(1)
                p.parent.mkdir(parents=True, exist_ok=True)
                out = p.open("wb")
            elif not size:
                todo = 0

    for i in ids:
        data = carry + seg_path(i).read_bytes()
        end = 0
        for x, y, t in blocks(data):
            if first and i == 0 and x > 32 + 7:
                raise IOError("first block missing")
            first = False
            feed(t)
            end = y
        carry = data[end // 8:]
        # keep bit position: re-found as a mark in the next round
    if out:
        out.close()
        print("INCOMPLETE", name, "missing", todo, flush=True)


def rest() -> None:
    get_many(range(N), 4)
    h = hashlib.sha256()
    for i in range(N):
        h.update(seg_path(i).read_bytes())
    print("sha256", "OK" if h.hexdigest() == SHA else "MISMATCH", h.hexdigest(), flush=True)


if __name__ == "__main__":
    c, *a = sys.argv[1:]
    if c == "need":
        get_many(range(int(a[0]) // SEG, (int(a[1]) + SEG - 1) // SEG), 8)
    elif c == "extract":
        extract(int(a[0]), int(a[1]))
    else:
        {"probe": probe, "rest": rest}[c]()
