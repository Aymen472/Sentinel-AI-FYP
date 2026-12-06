"""Optional lightweight (~85 MB) CMU CERT r4.2 fetcher (requires HF_TOKEN for gated repo)."""

from __future__ import annotations

import argparse
import os
import tarfile
import time
from pathlib import Path
from typing import Dict, List

import requests

HF_REPO = "nguynn/cert-insider-threat-datasets"
HF_RESOLVE_BASE = f"https://huggingface.co/datasets/{HF_REPO}/resolve/main"
HF_TREE_API = f"https://huggingface.co/api/datasets/{HF_REPO}/tree/main"

CORE_FILES = [
    ("cmu_kilthub/r4.2/logon.csv", "logon.csv"),
    ("cmu_kilthub/r4.2/device.csv", "device.csv"),
    ("cmu_kilthub/answers/answers.tar.bz2", "answers.tar.bz2"),
]


def _auth_headers() -> Dict[str, str]:
    token = os.environ.get("HF_TOKEN", "").strip()
    return {"Authorization": f"Bearer {token}"} if token else {}


def download_file(url: str, dest: Path, max_retries: int = 3) -> None:
    """Stream-download a URL to dest with retries, skipping existing non-empty files."""
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[SKIP] {dest.name} already exists ({dest.stat().st_size / 1e6:.2f} MB)")
        return

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_suffix(dest.suffix + ".part")
    headers = _auth_headers()

    for attempt in range(1, max_retries + 1):
        try:
            with requests.get(url, stream=True, timeout=60, allow_redirects=True, headers=headers) as resp:
                if resp.status_code in (401, 403):
                    raise PermissionError(
                        "Hugging Face returned 401/403 (gated dataset). "
                        "Accept terms on nguynn/cert-insider-threat-datasets and set HF_TOKEN env var."
                    )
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
            return
        except PermissionError:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        except Exception as exc:
            print(f"[WARN] Attempt {attempt}/{max_retries} failed for {dest.name}: {exc}")
            if tmp_path.exists():
                tmp_path.unlink()
            if attempt == max_retries:
                raise
            time.sleep(2 * attempt)


def fetch_ldap_paths(max_retries: int = 3) -> List[str]:
    """Query Hugging Face tree API for r4.2 LDAP monthly CSV files."""
    url = f"{HF_TREE_API}/cmu_kilthub/r4.2/LDAP"
    headers = _auth_headers()
    for attempt in range(1, max_retries + 1):
        try:
            resp = requests.get(url, timeout=30, headers=headers)
            resp.raise_for_status()
            entries = resp.json()
            return [e["path"] for e in entries if e.get("path", "").endswith(".csv")]
        except Exception as exc:
            if attempt == max_retries:
                raise RuntimeError(f"Failed to list LDAP directory: {exc}") from exc
            time.sleep(2 * attempt)
    return []


def extract_r42_answers(archive_path: Path, answers_dir: Path) -> List[Path]:
    """Safely extract insiders.csv and r4.2-* label files from answers.tar.bz2."""
    answers_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[Path] = []
    answers_root = answers_dir.resolve()

    with tarfile.open(archive_path, "r:bz2") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            rel_parts = Path(member.name).parts
            if rel_parts and rel_parts[0] == "answers":
                rel_parts = rel_parts[1:]
            if not rel_parts:
                continue
            joined = Path(*rel_parts)
            name_lower = member.name.lower()
            if not (joined.name == "insiders.csv" or "r4.2" in name_lower):
                continue

            target = (answers_dir / joined).resolve()
            if not str(target).startswith(str(answers_root)):
                raise ValueError(f"Unsafe archive path blocked: {member.name}")

            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, open(target, "wb") as out_f:
                out_f.write(src.read())
            extracted.append(target)

    return extracted


def main() -> None:
    parser = argparse.ArgumentParser(description="Download selective CMU CERT r4.2 files (requires HF_TOKEN).")
    default_out = Path(__file__).resolve().parents[1] / "data" / "cert_r42"
    parser.add_argument("--out-dir", type=Path, default=default_out)
    args = parser.parse_args()

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    if not os.environ.get("HF_TOKEN", "").strip():
        print("[INFO] HF_TOKEN is not set. Gated Hugging Face downloads may return 401.")
    print(f"Downloading CMU CERT r4.2 selective files into: {out_dir}")

    for remote_path, local_name in CORE_FILES:
        download_file(f"{HF_RESOLVE_BASE}/{remote_path}", out_dir / local_name)

    ldap_paths = fetch_ldap_paths()
    print(f"Found {len(ldap_paths)} LDAP monthly CSV files.")
    for remote_path in ldap_paths:
        filename = Path(remote_path).name
        download_file(f"{HF_RESOLVE_BASE}/{remote_path}", out_dir / "LDAP" / filename)

    extracted = extract_r42_answers(out_dir / "answers.tar.bz2", out_dir / "answers")
    print(f"Extracted {len(extracted)} answer files into {out_dir / 'answers'}:")
    for p in extracted:
        print(f"  - {p.relative_to(out_dir)} ({p.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
