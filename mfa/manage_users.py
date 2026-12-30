"""Manage Sentinel-AI MFA (Authelia) users. Passwords are prompted, hashed with argon2id by Authelia's own
CLI inside Docker, and only the hash is stored in mfa/authelia/users_database.yml (git-ignored).

  python mfa\\manage_users.py add --user umair --name "Muhammad Umair" --email umair@sentinel.lab
  python mfa\\manage_users.py remove --user umair
  python mfa\\manage_users.py list

The password is read with getpass (not echoed, not on any host command line) and passed to the
container through an environment variable. The second factor (TOTP) is enrolled in the browser
on first login (see mfa/README.md). Works with any project Python (no third-party packages).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
USERS = HERE / "authelia" / "users_database.yml"
IMAGE = "authelia/authelia:4.39.28@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54"  # same as docker-compose.yml
CONTAINER = "sentinel-authelia"
_USER_RE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")


def load_users() -> dict:
    # The file is written as JSON, which is valid YAML for Authelia.
    if not USERS.exists() or not USERS.read_text(encoding="utf-8").strip():
        return {"users": {}}
    return json.loads(USERS.read_text(encoding="utf-8"))


def save_users(data: dict) -> None:
    USERS.parent.mkdir(parents=True, exist_ok=True)
    tmp = USERS.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, USERS)


PLACEHOLDER = "disabled-placeholder"  # Authelia refuses an empty user list; this account is disabled, random hash


def _running(name: str) -> bool:
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}|{{.State.Restarting}}", name],
                       capture_output=True, text=True)
    return r.stdout.strip() == "true|false"


def hash_password(password: str) -> str:
    env = dict(os.environ, SENTINEL_MFA_PW=password)
    inner = 'authelia crypto hash generate argon2 --password "$SENTINEL_MFA_PW"'
    cmds = [["docker", "run", "--rm", "-e", "SENTINEL_MFA_PW", "--entrypoint", "sh", IMAGE, "-c", inner]]
    if _running(CONTAINER):
        cmds.insert(0, ["docker", "exec", "-e", "SENTINEL_MFA_PW", CONTAINER, "sh", "-c", inner])
    for cmd in cmds:
        r = subprocess.run(cmd, capture_output=True, text=True, env=env)
        m = re.search(r"(\$argon2id\$\S+)", r.stdout)
        if r.returncode == 0 and m:
            return m.group(1)
    raise RuntimeError("Hashing with the Authelia CLI failed (is Docker running?).")


def reload_authelia(timeout: float = 60.0) -> bool:
    """Restart Authelia so it reads users_database.yml again (file watching does not work through
    Windows bind mounts). Logged-in browser sessions are cleared. Returns True once healthy."""
    if subprocess.run(["docker", "inspect", CONTAINER], capture_output=True).returncode != 0:
        return False  # not deployed yet: the file is read at first start
    subprocess.run(["docker", "restart", CONTAINER], capture_output=True)
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", CONTAINER],
                           capture_output=True, text=True)
        if r.stdout.strip() == "healthy":
            return True
        time.sleep(2)
    return False


def ensure_placeholder(data: dict) -> dict:
    """Authelia will not start with zero users: keep one DISABLED account with an unknowable password."""
    users = data.setdefault("users", {})
    if PLACEHOLDER not in users:
        users[PLACEHOLDER] = {"disabled": True, "displayname": "Disabled placeholder (no login)",
                              "password": hash_password(secrets.token_urlsafe(48)),
                              "email": "disabled@sentinel.lab", "groups": []}
    return data


def add_user(user: str, display: str, email: str, password: str, groups=("admins",)) -> None:
    if not _USER_RE.match(user) or user == PLACEHOLDER:
        raise ValueError("Username: 2-32 chars, lowercase letters, digits, . _ -, starting with a letter.")
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters.")
    data = load_users()
    data.setdefault("users", {})[user] = {
        "disabled": False, "displayname": display or user, "password": hash_password(password),
        "email": email or f"{user}@sentinel.lab", "groups": list(groups),
    }
    save_users(data)


def remove_user(user: str) -> bool:
    data = load_users()
    hit = user != PLACEHOLDER and data.get("users", {}).pop(user, None) is not None
    if hit or not USERS.exists():
        save_users(ensure_placeholder(data) if not data.get("users") else data)
    return hit


def main() -> int:
    ap = argparse.ArgumentParser(description="Manage Sentinel-AI MFA users")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add"); a.add_argument("--user", required=True); a.add_argument("--name", default="")
    a.add_argument("--email", default="")
    r = sub.add_parser("remove"); r.add_argument("--user", required=True)
    sub.add_parser("list")
    sub.add_parser("init")
    args = ap.parse_args()
    if args.cmd == "init":
        save_users(ensure_placeholder(load_users()))
        print(f"User file ready: {USERS}")
        return 0
    if args.cmd == "list":
        for u, v in load_users().get("users", {}).items():
            print(f"{u}  {'disabled' if v.get('disabled') else 'active'}  {v.get('displayname')}")
        return 0
    if args.cmd == "remove":
        hit = remove_user(args.user)
        print("Removed." if hit else "No such user.")
        if hit:
            print("Authelia reloaded." if reload_authelia() else "Note: Authelia not reloaded (not running?).")
        return 0
    pw = getpass.getpass("New password (min 12 chars, not shown): ")
    if pw != getpass.getpass("Repeat password: "):
        print("Passwords do not match.", file=sys.stderr)
        return 2
    try:
        add_user(args.user, args.name, args.email, pw)
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print("Authelia reloaded." if reload_authelia() else "Note: Authelia not reloaded (not running?).")
    print(f"User '{args.user}' saved (argon2id hash only). Next: open https://soc.sentinel.lab, log in, "
          "and register your authenticator app (see mfa/README.md).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
