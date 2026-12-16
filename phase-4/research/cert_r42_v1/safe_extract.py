"""Safely extract the CERT archives (treated as untrusted data).

Only regular files and directories are extracted. Absolute paths, '..' components, drive letters, links and
device entries are refused. Nothing extracted is ever executed.
Usage: python safe_extract.py <archive.tar.bz2> <dest_dir>
"""

from __future__ import annotations

import sys
import tarfile
from pathlib import Path, PurePosixPath


def safe_extract(archive: Path, dest: Path) -> int:
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    n = 0
    with tarfile.open(archive, "r:*") as tf:
        for m in tf:
            p = PurePosixPath(m.name)
            if p.is_absolute() or ".." in p.parts or (p.parts and ":" in p.parts[0]):
                raise ValueError(f"unsafe path refused: {m.name}")
            if not (m.isfile() or m.isdir()):
                print(f"[skip non-regular] {m.name}")
                continue
            target = (dest / Path(*p.parts)).resolve()
            if dest not in target.parents and target != dest:
                raise ValueError(f"path escapes destination: {m.name}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            with src, open(target, "wb") as out:
                while True:
                    b = src.read(8 << 20)
                    if not b:
                        break
                    out.write(b)
            n += 1
            print(f"[ok] {m.name} {m.size/1e6:.1f} MB", flush=True)
    return n


if __name__ == "__main__":
    print("files extracted:", safe_extract(Path(sys.argv[1]), Path(sys.argv[2])))
