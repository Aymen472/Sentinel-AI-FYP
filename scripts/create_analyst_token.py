"""Create, list or revoke Sentinel-AI analyst triage tokens.

The token is printed ONCE to this console and is not stored anywhere in plaintext: only a salted
PBKDF2-HMAC-SHA256 hash goes into phase-6/config/analysts.json (gitignored, mounted read-only into
the sentinel-dashboard container). The dashboard re-reads that file on every triage request, so a new
or revoked token takes effect without restarting the container.

Usage (PowerShell, from D:\\Sentinel_AI_Project):
  phase-6\\.venv-phase6\\Scripts\\python.exe scripts\\create_analyst_token.py --name "Muhammad Umair"
  phase-6\\.venv-phase6\\Scripts\\python.exe scripts\\create_analyst_token.py --list
  phase-6\\.venv-phase6\\Scripts\\python.exe scripts\\create_analyst_token.py --revoke <token_id>
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "phase-6" / "src"))

import analyst_auth  # noqa: E402

DEFAULT_FILE = ROOT / "phase-6" / "config" / "analysts.json"


def main() -> int:
    ap = argparse.ArgumentParser(description="Manage Sentinel-AI analyst triage tokens.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--name", help="Analyst display name for a new token")
    g.add_argument("--list", action="store_true", help="List analysts (no secrets shown)")
    g.add_argument("--revoke", metavar="TOKEN_ID", help="Disable a token by its token_id")
    ap.add_argument("--file", type=Path, default=DEFAULT_FILE, help="Analyst registry (default: phase-6/config/analysts.json)")
    args = ap.parse_args()

    if args.list:
        rows = analyst_auth.load_analysts(args.file)
        if not rows:
            print("No analysts configured - triage writes are refused (fail-closed).")
        for r in rows:
            print(f"{r.get('token_id')}  {'DISABLED' if r.get('disabled') else 'active  '}  {r.get('created_utc')}  {r.get('name')}")
        return 0

    if args.revoke:
        ok = analyst_auth.revoke_analyst(args.revoke, args.file)
        print("Revoked." if ok else "No such token_id.")
        return 0 if ok else 1

    try:
        token, rec = analyst_auth.create_analyst(args.name, args.file)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"Analyst '{rec['name']}' created (token_id {rec['token_id']}). Stored: salted PBKDF2 hash only, in {args.file}.")
    print("Your token is shown ONCE below. Copy it into a password manager; it cannot be recovered.")
    print()
    print(token)
    print()
    print("Use it in the dashboard (http://127.0.0.1:8080) when asked, or as the X-Sentinel-Token header.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
