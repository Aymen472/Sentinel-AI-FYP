"""Fetch selected official CSE-CIC-IDS2018 processed daily CSVs by fixed split."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from hashlib import sha256
from pathlib import Path
from threading import Lock
from time import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent / "data" / "cse_cic_2018_domain_v1"
BASE = "https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/"
FILES = [
    ("validation", "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv", 375945899),
    ("untouched_test", "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv", 107842858),
]
LOCK = Lock()


def fetch(item):
    split, filename, expected = item
    folder = ROOT / split
    folder.mkdir(parents=True, exist_ok=True)
    destination = folder / filename
    if destination.exists() and destination.stat().st_size == expected:
        return {"split": split, "file": filename, "bytes": expected, "status": "already verified"}
    partial = destination.with_suffix(destination.suffix + ".partial")
    request = Request(BASE + filename, headers={"User-Agent": "SentinelAI-Phase2-domain-adaptation/1.0"})
    print(f"Starting {split}: {filename} ({expected:,} bytes)", flush=True)
    last_report = time()
    copied = 0
    with urlopen(request, timeout=120) as response, partial.open("wb") as stream:
        while True:
            block = response.read(1024 * 1024)
            if not block:
                break
            stream.write(block)
            copied += len(block)
            now = time()
            if now - last_report >= 20:
                with LOCK:
                    print(f"Progress {filename}: {copied:,}/{expected:,}", flush=True)
                last_report = now
    if partial.stat().st_size != expected:
        raise RuntimeError(f"{filename}: expected {expected:,} bytes, got {partial.stat().st_size:,}")
    digest = sha256()
    with partial.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    partial.replace(destination)
    result = {"split": split, "file": filename, "bytes": expected, "sha256": digest.hexdigest()}
    with LOCK:
        print("Verified:", result, flush=True)
    return result


def main():
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(fetch, item) for item in FILES]
        results = [future.result() for future in as_completed(futures)]
    print(f"Downloaded and size-verified {len(results)} files under {ROOT}", flush=True)


if __name__ == "__main__":
    main()
