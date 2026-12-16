"""Download the pre-registered CICDDoS2019 reflection captures for Option 1 (RESEARCH ONLY; data stays gitignored).

Files (first capture day 01-12 of the HuggingFace mirror used for Portmap): DrDoS_DNS, DrDoS_LDAP, DrDoS_NTP, DrDoS_SSDP.
Chosen by attack type (reflection families named in the plan) before any scoring; nothing is scored here.
Each file is checked against the mirror's LFS SHA-256 and byte size; a manifest without local paths is written.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone

import requests

from option1_data import DDOS_DIR, DDOS_MIRROR

FILES = ["01-12/DrDoS_DNS.csv", "01-12/DrDoS_LDAP.csv", "01-12/DrDoS_NTP.csv", "01-12/DrDoS_SSDP.csv"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main() -> int:
    DDOS_DIR.mkdir(parents=True, exist_ok=True)
    rev = requests.get(f"https://huggingface.co/api/datasets/{DDOS_MIRROR}", timeout=45).json()["sha"]
    listing = requests.get(f"https://huggingface.co/api/datasets/{DDOS_MIRROR}/tree/{rev}/01-12", timeout=45).json()
    entries = {x["path"]: x for x in listing}
    need = sum(entries[f]["size"] for f in FILES)
    free = shutil.disk_usage(DDOS_DIR).free
    print(f"revision {rev}; need {need / 1e9:.2f} GB, free {free / 1e9:.1f} GB", flush=True)
    if free < need * 1.5:
        print("not enough free space", file=sys.stderr)
        return 2
    manifest = {"mirror": DDOS_MIRROR, "revision": rev, "dataset_origin": "https://www.unb.ca/cic/datasets/ddos-2019.html",
                "downloaded_utc": datetime.now(timezone.utc).isoformat(), "files": []}
    for f in FILES:
        e = entries[f]
        out = DDOS_DIR / f.split("/")[-1]
        if not (out.exists() and out.stat().st_size == e["size"]):
            tmp = out.with_suffix(".part")
            url = f"https://huggingface.co/datasets/{DDOS_MIRROR}/resolve/{rev}/{f}"
            with requests.get(url, stream=True, timeout=(30, 120)) as r, open(tmp, "wb") as fh:
                r.raise_for_status()
                n = 0
                for block in r.iter_content(1 << 20):
                    fh.write(block)
                    n += len(block)
                    if n % (200 << 20) < (1 << 20):
                        print(f"  {out.name}: {n >> 20} MB", flush=True)
            tmp.replace(out)
        digest = sha256(out)
        ok = digest == e["lfs"]["oid"] and out.stat().st_size == e["size"]
        print(f"{out.name}: {out.stat().st_size} bytes, sha256 match={ok}", flush=True)
        if not ok:
            return 3
        manifest["files"].append({"file": f, "bytes": e["size"], "sha256": digest, "mirror_lfs_sha256_matched": True})
    (DDOS_DIR / "download_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
