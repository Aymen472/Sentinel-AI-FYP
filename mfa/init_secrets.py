"""Create Authelia's three secrets once (random, 64 bytes each) in mfa/secrets/ (git-ignored).

Existing secrets are kept (re-running is safe); values are never printed.
Usage: phase-6\\.venv-phase6\\Scripts\\python.exe mfa\\init_secrets.py
"""
import secrets
import sys
from pathlib import Path

DIR = Path(__file__).resolve().parent / "secrets"
NAMES = ["jwt_secret", "session_secret", "storage_encryption_key"]


def main() -> int:
    DIR.mkdir(parents=True, exist_ok=True)
    for name in NAMES:
        p = DIR / name
        if p.exists() and p.stat().st_size >= 32:
            print(f"{name}: kept existing")
            continue
        p.write_text(secrets.token_urlsafe(64), encoding="ascii")
        print(f"{name}: created")
    return 0


if __name__ == "__main__":
    sys.exit(main())
