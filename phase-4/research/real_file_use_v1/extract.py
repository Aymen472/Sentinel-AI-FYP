"""Stream clue.json out of the zip once and keep only file_accessed: user number, UTC second, hash of path and parent folder.

  python extract.py <clue.zip> <out dir>      no unpacking to disk, constant memory. Prints totals only, no per-user counts."""
import hashlib
import io
import json
import sys
import time
import zipfile
from array import array
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

PARTS = 16


def half(uid: str) -> str:
    return "AB"[hashlib.sha256(uid.encode()).digest()[0] & 1]


@lru_cache(maxsize=1 << 17)
def h64(path: str) -> int:
    return int.from_bytes(hashlib.blake2b(path.encode("utf-8", "surrogatepass"), digest_size=8).digest(), "little") >> 1


@lru_cache(maxsize=4096)
def day_second(day: str) -> int:
    return int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def main(src: str, out: str) -> None:
    outdir, t0 = Path(out), time.time()
    outdir.mkdir(parents=True, exist_ok=True)
    users, where = {}, []
    fh = {(h, p): open(outdir / f"{h}{p:02d}.bin", "wb") for h in "AB" for p in range(PARTS)}
    buf = {k: array("q") for k in fh}
    n = kept = visitors = nopath = bad = 0
    with zipfile.ZipFile(src) as z, z.open("clue.json") as raw:
        for line in io.BufferedReader(raw, 1 << 20):
            n += 1
            if b'"file_accessed"' not in line:
                continue
            try:
                o = json.loads(line.strip().rstrip(b","))
                kind, path, uid, ts = o["type"], (o.get("params") or {}).get("path"), o["uid"], o["time"]
            except (ValueError, KeyError):
                bad += 1
                continue
            if kind != "file_accessed":
                continue
            if o.get("uidType") != "name":
                visitors += 1
                continue
            path = str(path or "").lower().rstrip("/")
            if not path:
                nopath += 1
                continue
            if uid not in users:
                users[uid] = len(users)
                where.append((half(uid), users[uid] % PARTS))
            k = where[users[uid]]
            sec = day_second(ts[:10]) + int(ts[11:13]) * 3600 + int(ts[14:16]) * 60 + int(ts[17:19])
            b = buf[k]
            b.extend((users[uid], sec, h64(path), h64(path.rsplit("/", 1)[0])))
            kept += 1
            if len(b) >= 1 << 17:
                b.tofile(fh[k])
                del b[:]
    for k, f in fh.items():
        buf[k].tofile(f)
        f.close()
    (outdir / "users.json").write_text(json.dumps(list(users)), encoding="utf-8")
    info = {"events": n, "file_accessed_by_accounts": kept, "by_public_link_visitors": visitors, "without_path_or_root": nopath,
            "unreadable": bad, "accounts": len(users), "seconds": round(time.time() - t0)}
    (outdir / "extract.json").write_text(json.dumps(info), encoding="utf-8")
    print(json.dumps(info))


if __name__ == "__main__":
    main(*sys.argv[1:3])
