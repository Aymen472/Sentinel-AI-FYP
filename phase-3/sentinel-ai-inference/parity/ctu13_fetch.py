"""Fetch the round-2 pre-registered final test set: CTU-13 scenarios 5, 7 and 11 (Stratosphere, CTU Prague).

Per scenario: the truncated full capture (botnet + labelled normal hosts + background; headers only) and the
labelled bidirectional NetFlow file. Resumable HTTP download, then bz2 is inflated with Python's bz2 module only;
nothing downloaded is executed. Writes SHA-256 of every file to sha256.json. Final check only: never tuned on.
Usage (Phase 2 venv): python -I ctu13_fetch.py OUT_DIR
"""
import bz2
import hashlib
import json
import sys
import time
from pathlib import Path

import requests

BASE = "https://mcfp.felk.cvut.cz/publicDatasets"
FILES = {
    "s05": ("CTU-Malware-Capture-Botnet-46", "capture20110815-2.truncated.pcap.bz2", "capture20110815-2.binetflow"),
    "s07": ("CTU-Malware-Capture-Botnet-48", "capture20110816-2.truncated.pcap.bz2", "capture20110816-2.binetflow"),
    "s11": ("CTU-Malware-Capture-Botnet-52", "capture20110818-2.truncated.pcap.bz2", "capture20110818-2.binetflow"),
}
H = {"User-Agent": "sentinel-research"}


def fetch(url, dst):
    for i in range(200):
        have = dst.stat().st_size if dst.exists() else 0
        try:
            r = requests.get(url, headers={**H, "Range": f"bytes={have}-"}, stream=True, timeout=300)
            if r.status_code == 416:
                return
            if r.status_code not in (200, 206):
                raise IOError(r.status_code)
            if r.status_code == 200 and have:
                have = 0
                dst.unlink()
            with open(dst, "ab") as f:
                for b in r.iter_content(1 << 20):
                    f.write(b)
            total = int(r.headers.get("Content-Range", "/0").split("/")[-1] or 0) or None
            if total is None or dst.stat().st_size >= total:
                return
        except Exception as e:  # network drop: resume
            print("retry", url, i, e, flush=True)
            time.sleep(min(120, 10 * (i + 1)))
    raise SystemExit("failed " + url)


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
sums = {}
for key, (d, pcap_bz2, flows) in FILES.items():
    sub = out / key
    sub.mkdir(exist_ok=True)
    for name in (flows, pcap_bz2):
        url = f"{BASE}/{d}/" + ("detailed-bidirectional-flow-labels/" if name == flows else "") + name
        fetch(url, sub / name)
        print("got", key, name, sub.joinpath(name).stat().st_size, flush=True)
    pcap = sub / pcap_bz2[:-4]
    if not pcap.exists():
        with bz2.open(sub / pcap_bz2, "rb") as src, open(str(pcap) + ".part", "wb") as dst:
            for b in iter(lambda: src.read(1 << 20), b""):
                dst.write(b)
        Path(str(pcap) + ".part").rename(pcap)
    for p in (sub / flows, sub / pcap_bz2, pcap):
        sums[f"{key}/{p.name}"] = {"bytes": p.stat().st_size, "sha256": sha(p), "source": f"{BASE}/{d}/"}
(out / "sha256.json").write_text(json.dumps(sums, indent=2), encoding="utf-8")
print("CTU_FETCH_DONE", flush=True)
