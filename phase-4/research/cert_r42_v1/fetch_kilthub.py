"""Download CERT r4.2 + answers from the official CMU KiltHub article 12841247 (Insider Threat Test Dataset, CC BY 4.0).

Resumable (HTTP Range), verifies SHA-256 against the article's CHECKSUMS-sha256.txt. No token is used.
Files are data only; nothing downloaded is executed.
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

import requests

ARTICLE = "https://api.figshare.com/v2/articles/12841247"
WANTED = ["CHECKSUMS-sha256.txt", "SEI_Insider_README.txt", "answers.tar.bz2", "r4.2.tar.bz2"]
OUT = Path(__file__).resolve().parents[2] / "data" / "cert_r42" / "raw"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


SEG = 64 << 20  # 64 MB segments for the parallel download of large files


def _get_segment(url: str, seg_path: Path, start: int, end: int) -> None:
    """Download bytes [start, end] into seg_path, resuming a partial segment."""
    want = end - start + 1
    for attempt in range(1, 20):
        have = seg_path.stat().st_size if seg_path.exists() else 0
        if have >= want:
            return
        try:
            with requests.get(url, headers={"Range": f"bytes={start + have}-{end}"}, stream=True, timeout=60) as r:
                if r.status_code != 206:
                    raise IOError(f"HTTP {r.status_code} for range")
                with open(seg_path, "ab") as fh:
                    for chunk in r.iter_content(1 << 20):
                        fh.write(chunk)
        except Exception:
            time.sleep(min(30, 3 * attempt))
    if seg_path.stat().st_size != want:
        raise IOError(f"segment {seg_path.name} incomplete")


def fetch_parallel(url: str, dest: Path, size: int, workers: int = 8) -> None:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    seg_dir = dest.parent / (dest.name + ".segments")
    seg_dir.mkdir(exist_ok=True)
    jobs = [(seg_dir / f"{i:05d}", s, min(s + SEG, size) - 1) for i, s in enumerate(range(0, size, SEG))]
    done = 0
    t0 = time.time()
    with ThreadPoolExecutor(workers) as ex:
        futs = [ex.submit(_get_segment, url, p, s, e) for p, s, e in jobs]
        for f in as_completed(futs):
            f.result()
            done += 1
            if done % 5 == 0 or done == len(jobs):
                got = sum(p.stat().st_size for p, _, _ in jobs if p.exists())
                print(f"  {dest.name}: {done}/{len(jobs)} segments, {got/1e9:.2f}/{size/1e9:.2f} GB, "
                      f"{got/1e6/max(1, time.time()-t0):.1f} MB/s", flush=True)
    part = dest.with_suffix(dest.suffix + ".part")
    with open(part, "wb") as out:
        for p, _, _ in jobs:
            with open(p, "rb") as fh:
                while True:
                    b = fh.read(8 << 20)
                    if not b:
                        break
                    out.write(b)
    if part.stat().st_size != size:
        raise IOError(f"{dest.name}: assembled size {part.stat().st_size} != {size}")
    part.replace(dest)
    for p, _, _ in jobs:
        p.unlink()
    seg_dir.rmdir()


def fetch(url: str, dest: Path, size: int) -> None:
    if size > 256 << 20:
        old = dest.with_suffix(dest.suffix + ".part")
        if old.exists():
            old.unlink()  # leftover from the single-stream attempt
        return fetch_parallel(url, dest, size)
    part = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, 30):
        have = part.stat().st_size if part.exists() else 0
        if have >= size:
            break
        try:
            with requests.get(url, headers={"Range": f"bytes={have}-"}, stream=True, timeout=60) as r:
                if r.status_code in (401, 403):
                    raise PermissionError(f"{dest.name}: HTTP {r.status_code} (link not open)")
                if r.status_code == 200 and have:
                    have = 0  # server ignored Range: restart
                    part.unlink()
                r.raise_for_status()
                last = time.time()
                with open(part, "ab") as fh:
                    for chunk in r.iter_content(4 << 20):
                        fh.write(chunk)
                        have += len(chunk)
                        if time.time() - last > 30:
                            print(f"  {dest.name}: {have/1e9:.2f}/{size/1e9:.2f} GB", flush=True)
                            last = time.time()
        except PermissionError:
            raise
        except Exception as exc:
            print(f"  {dest.name}: attempt {attempt} interrupted ({type(exc).__name__}); resuming", flush=True)
            time.sleep(min(60, 5 * attempt))
    if part.stat().st_size != size:
        raise IOError(f"{dest.name}: size {part.stat().st_size} != {size}")
    part.replace(dest)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    files = {f["name"]: f for f in requests.get(ARTICLE, timeout=30).json()["files"]}
    for name in WANTED:
        f = files[name]
        dest = OUT / name
        if dest.exists() and dest.stat().st_size == f["size"]:
            print(f"[skip] {name} already complete")
            continue
        print(f"[get]  {name} {f['size']/1e9:.3f} GB", flush=True)
        fetch(f["download_url"], dest, f["size"])
    sums = {}
    for line in (OUT / "CHECKSUMS-sha256.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            sums[Path(parts[-1].lstrip("*")).name] = parts[0].lower()
    ok = True
    for name in ("answers.tar.bz2", "r4.2.tar.bz2"):
        got = sha256(OUT / name)
        exp = sums.get(name)
        status = "OK" if got == exp else ("NO-PUBLISHED-SUM" if exp is None else "MISMATCH")
        ok &= status == "OK"
        print(f"[sha256] {name} {status} {got}")
    print("DONE" if ok else "CHECKSUM PROBLEM")
    sys.exit(0 if ok else 2)


if __name__ == "__main__":
    main()
