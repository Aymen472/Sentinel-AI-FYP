"""Resumable HTTP download helper shared by the CTU fetch scripts."""
import time

import requests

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
