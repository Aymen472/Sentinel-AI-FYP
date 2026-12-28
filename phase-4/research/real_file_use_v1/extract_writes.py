"""Second pass for the "own files" idea (half A development): when an account created, wrote or renamed a path.

  python extract_writes.py <clue.zip> <work dir>     needs users.json of extract.py; same row format, files W_<half><part>.bin"""
import json
import re
import sys
import zipfile
import io
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from extract import PARTS, day_second, h64, half  # noqa: E402

KINDS = re.compile(rb'"type": ?"(?:file_created|file_written|file_updated|file_renamed|file_copied)"')


def main(src: str, work: str) -> None:
    work = Path(work)
    users = {u: i for i, u in enumerate(json.loads((work / "users.json").read_text(encoding="utf-8")))}
    fh = {(h, p): open(work / f"W_{h}{p:02d}.bin", "wb") for h in "AB" for p in range(PARTS)}
    buf, last, n = {k: array("q") for k in fh}, None, 0
    with zipfile.ZipFile(src) as z, z.open("clue.json") as raw:
        for line in io.BufferedReader(raw, 1 << 20):
            if not KINDS.search(line):
                continue
            o = json.loads(line.strip().rstrip(b","))
            p, i = o.get("params") or {}, users.get(o["uid"])
            path = str(p.get("newpath") or p.get("path") or "").lower().rstrip("/")
            if i is None or not path or (i, path) == last:
                continue
            last, ts = (i, path), o["time"]
            k = (half(o["uid"]), i % PARTS)
            buf[k].extend((i, day_second(ts[:10]) + int(ts[11:13]) * 3600 + int(ts[14:16]) * 60 + int(ts[17:19]), h64(path), 0))
            n += 1
            if len(buf[k]) >= 1 << 17:
                buf[k].tofile(fh[k])
                del buf[k][:]
    for k, f in fh.items():
        buf[k].tofile(f)
        f.close()
    print(n, "write events kept")


if __name__ == "__main__":
    main(*sys.argv[1:3])
