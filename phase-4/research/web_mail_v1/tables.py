"""http.csv and email.csv of a CERT release -> small tables, read line by line, at low priority.

  tables.py r4.2 web|mail    from the extracted CSV files
  tables.py r5.2 all         straight from the downloaded archive segments (nothing is unpacked to disk); only after the SHA-256 check
web.npz   user, day, domain (number in domains.LIST, -1 = all visits), visits
mail.npz  one row per mail SENT to an outside address: user, pc, t, attachments, size, own (an outside address this user has sent mail
          from before), outside recipients. No address, URL or text is kept.
Users and PCs are numbered as in events.npz of the same release."""
from __future__ import annotations

import bz2
import ctypes
import io
import sys
import tarfile
import time
from array import array
from datetime import datetime
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import domains as D  # noqa: E402

DATA = HERE.parents[1] / "data"
T0 = datetime(2009, 1, 1)
INSIDE = b"@dtaa.com"
if sys.platform == "win32":
    ctypes.windll.kernel32.SetPriorityClass(ctypes.c_void_p(-1), 0x4000)  # below normal


class Names(dict):
    def __missing__(self, k):
        self[k] = len(self)
        return self[k]


def day_of(cache, d):
    if d not in cache:
        cache[d] = (datetime.strptime(d.decode(), "%m/%d/%Y") - T0).days
    return cache[d]


def web(fh, users, out):
    head = next(fh).strip().lower().split(b",")
    assert head[:5] == [b"id", b"date", b"user", b"pc", b"url"], head
    days, known, count, n, t0 = {}, {}, {}, 0, time.time()
    for line in fh:
        r = line.split(b",", 5)
        if len(r) < 6:
            continue
        host = r[4].split(b"/", 3)[2] if r[4].count(b"/") > 1 else b""
        d = known.get(host)
        if d is None:
            name = D.match(host.decode("ascii", "replace"))
            d = known[host] = D.LIST.index(name) if name else -1
        base = (users[r[2]] * 1000 + day_of(days, r[1][:10])) * 64
        count[base] = count.get(base, 0) + 1
        if d >= 0:
            count[base + d + 1] = count.get(base + d + 1, 0) + 1
        n += 1
        if n % 5_000_000 == 0:
            print(f"web {n:,} rows {time.time() - t0:.0f}s", flush=True)
    k = np.array(sorted(count), dtype=np.int64)
    np.savez_compressed(out, user=(k // 64 // 1000).astype(np.int32), day=(k // 64 % 1000).astype(np.int32), domain=(k % 64 - 1).astype(np.int8),
                        visits=np.array([count[x] for x in k.tolist()], dtype=np.int32))
    print("web rows", n, "table", len(k), flush=True)


def mail(fh, users, pcs, out):
    ix = {c.decode(): i for i, c in enumerate(next(fh).strip().lower().split(b","))}
    print("mail columns", list(ix), flush=True)
    ia, last = ix["attachments"], ix["attachments"] + 1
    act = ix.get("activity")
    days, own, n = {}, {}, 0
    c = [array("i") for _ in range(7)]
    for line in fh:
        r = line.split(b",", last)
        if len(r) <= ia:
            continue
        n += 1
        if act is not None and r[act].strip().lower() != b"send":
            continue
        who, sender = r[ix["user"]], r[ix["from"]].strip().lower()
        mine = own.setdefault(who, set())
        if sender and not sender.endswith(INSIDE):
            mine.add(sender)
        to = [a for k in ("to", "cc", "bcc") for a in r[ix[k]].strip().lower().split(b";") if a and not a.endswith(INSIDE)]
        if not to:
            continue
        a, d = r[ia].strip().strip(b'"'), r[ix["date"]]
        c[0].append(users[who]); c[1].append(pcs[r[ix["pc"]]])  # noqa: E702
        c[2].append(day_of(days, d[:10]) * 86400 + int(d[11:13]) * 3600 + int(d[14:16]) * 60 + int(d[17:19]))
        c[3].append(int(a) if a.isdigit() else sum(1 for x in a.split(b";") if x))
        c[4].append(min(2 ** 31 - 1, int(r[ix["size"]] or 0))); c[5].append(any(x in mine for x in to)); c[6].append(len(to))  # noqa: E702
    np.savez_compressed(out, **{k: np.frombuffer(v, dtype=np.int32) for k, v in zip(("user", "pc", "t", "attachments", "size", "own", "outside"), c)})
    print("mail rows", n, "sent to outside", len(c[0]), flush=True)


class Segments(io.RawIOBase):
    """the downloaded 16 MB parts as one file"""

    def __init__(self, folder):
        self.files, self.fh = sorted(folder.iterdir()), None

    def readable(self):
        return True

    def readinto(self, b):
        while True:
            if self.fh is None:
                if not self.files:
                    return 0
                self.fh = open(self.files.pop(0), "rb")
            n = self.fh.readinto(b)
            if n:
                return n
            self.fh.close()
            self.fh = None


def check_archive(folder):
    """the published SHA-256 of the whole r5.2 archive, before anything in http.csv or email.csv is read"""
    import hashlib
    h = hashlib.sha256()
    for p in sorted(folder.iterdir()):
        with open(p, "rb") as fh:
            for b in iter(lambda: fh.read(8 << 20), b""):
                h.update(b)
    if h.hexdigest() != "9a7fadba71482474e8a2a7dddbf3620d450796d0059526db3362d41096d0f5bf":
        sys.exit("SHA-256 of the archive does not match (or the download is not finished): stop")
    print("archive sha256 OK", flush=True)


def main(release, what):
    home = DATA / ("cert_" + release.replace(".", ""))
    z = np.load(home / "events.npz")
    users, pcs = Names({str(u).encode(): i for i, u in enumerate(z["users"])}), Names({str(p).encode(): i for i, p in enumerate(z["pcs"])})
    before = len(users), len(pcs)
    if release == "r4.2":
        with open(home / "extracted" / "r4.2" / {"web": "http.csv", "mail": "email.csv"}[what], "rb", 1 << 20) as fh:
            web(fh, users, home / "web.npz") if what == "web" else mail(fh, users, pcs, home / "mail.npz")
    else:
        check_archive(home / "raw" / "seg")
        with tarfile.open(fileobj=bz2.BZ2File(io.BufferedReader(Segments(home / "raw" / "seg"), 1 << 20)), mode="r|") as tf:
            for m in tf:
                name = m.name.split("/")[-1]
                if m.isfile() and name in ("http.csv", "email.csv"):
                    fh = io.BufferedReader(tf.extractfile(m), 1 << 20)
                    web(fh, users, home / "web.npz") if name == "http.csv" else mail(fh, users, pcs, home / "mail.npz")
    print("names not in events.npz:", len(users) - before[0], "users", len(pcs) - before[1], "pcs")


if __name__ == "__main__":
    main(*sys.argv[1:])
