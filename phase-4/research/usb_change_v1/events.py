"""logon.csv, device.csv and file.csv of a CERT release -> one small table (events.npz), read line by line.

  events.py <release dir> <out.npz>
Row: user, pc (numbers into the name lists), t (seconds since 2009-01-01), kind. No file names or content are kept."""
from __future__ import annotations

import csv
import sys
from array import array
from datetime import datetime
from pathlib import Path

import numpy as np

T0 = datetime(2009, 1, 1)
LOGON, LOGOFF, CONNECT, DISCONNECT, COPY, COPY_EXE, FILE_OTHER = range(7)


def main(src: Path, dst: Path) -> None:
    users, pcs, days = {}, {}, {}
    cols = [array("i") for _ in range(4)]

    def kind_of(name, act, row, ix):
        if name == "logon.csv":
            return LOGON if act == "Logon" else LOGOFF
        if name == "device.csv":
            return CONNECT if act == "Connect" else DISCONNECT
        if "to_removable_media" in ix and row[ix["to_removable_media"]].strip().lower() != "true":
            return FILE_OTHER
        return COPY_EXE if row[ix["filename"]].lower().endswith(".exe") else COPY

    for name in ("logon.csv", "device.csv", "file.csv"):
        with open(src / name, encoding="utf-8", errors="replace", newline="") as fh:
            rd = csv.reader(fh)
            ix = {c.strip().lower(): i for i, c in enumerate(next(rd))}
            print(name, "columns", list(ix), flush=True)
            n = 0
            for r in rd:
                d = r[ix["date"]]
                if d[:10] not in days:
                    days[d[:10]] = (datetime.strptime(d[:10], "%m/%d/%Y") - T0).days * 86400
                cols[0].append(users.setdefault(r[ix["user"]], len(users)))
                cols[1].append(pcs.setdefault(r[ix["pc"]], len(pcs)))
                cols[2].append(days[d[:10]] + int(d[11:13]) * 3600 + int(d[14:16]) * 60 + int(d[17:19]))
                cols[3].append(kind_of(name, r[ix["activity"]] if "activity" in ix else "", r, ix))
                n += 1
            print(name, n, "rows", flush=True)
    a = [np.frombuffer(c, dtype=np.int32) for c in cols]
    o = np.lexsort((a[2], a[0]))
    np.savez_compressed(dst, user=a[0][o].astype(np.int16), pc=a[1][o].astype(np.int16), t=a[2][o], kind=a[3][o].astype(np.int8),
                        users=np.array(list(users)), pcs=np.array(list(pcs)))
    print("users", len(users), "pcs", len(pcs), "events", len(o))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
