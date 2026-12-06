"""Download the public SPEDIA insider threat dataset (Zenodo record 15495572, ~41 MB)."""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

import requests

SPEDIA_URL = "https://zenodo.org/api/records/15495572/files/logs_SPEDIA.csv/content"


def download_spedia(dest: Path, max_retries: int = 3) -> Path:
    """Stream-download logs_SPEDIA.csv with retries, skipping if already present."""
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[SKIP] {dest.name} already exists ({dest.stat().st_size / 1e6:.2f} MB)")
        return dest

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_suffix(dest.suffix + ".part")

    for attempt in range(1, max_retries + 1):
        try:
            with requests.get(SPEDIA_URL, stream=True, timeout=60, allow_redirects=True) as resp:
                resp.raise_for_status()
                total = int(resp.headers.get("content-length", 0) or 0)
                downloaded = 0
                with open(tmp_path, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=1024 * 1024):
                        if chunk:
                            fh.write(chunk)
                            downloaded += len(chunk)
                if total and downloaded < total:
                    raise IOError(f"Incomplete download: {downloaded}/{total} bytes")
            os.replace(tmp_path, dest)
            print(f"[OK]   {dest.name} ({dest.stat().st_size / 1e6:.2f} MB)")
            return dest
        except Exception as exc:
            print(f"[WARN] Attempt {attempt}/{max_retries} failed: {exc}")
            if tmp_path.exists():
                tmp_path.unlink()
            if attempt == max_retries:
                raise
            time.sleep(2 * attempt)
    return dest


def main() -> None:
    parser = argparse.ArgumentParser(description="Download SPEDIA insider threat CSV from Zenodo.")
    default_dest = Path(__file__).resolve().parents[1] / "data" / "spedia" / "logs_SPEDIA.csv"
    parser.add_argument("--out", type=Path, default=default_dest)
    args = parser.parse_args()
    download_spedia(args.out)


if __name__ == "__main__":
    main()
