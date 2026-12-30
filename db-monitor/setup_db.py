"""Start the test database and give its demo accounts random passwords (kept in db-monitor/secrets, never printed)."""
from __future__ import annotations

import json
import secrets
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCOUNTS = ("demo_service", "demo_clerk", "demo_admin")


def password(name: str) -> str:
    f = HERE / "secrets" / name
    f.parent.mkdir(exist_ok=True)
    if not f.exists():
        f.write_text(secrets.token_hex(20), encoding="ascii")
    return f.read_text(encoding="ascii").strip()


def psql(user: str, sql: str, pw: str = "", app: str = "setup") -> subprocess.CompletedProcess:
    """Run SQL inside the container over TCP. The password goes through standard input, not the command line."""
    script = f"read -r PGPASSWORD; export PGPASSWORD PGAPPNAME={app}; exec psql -X -q -At -h 127.0.0.1 -U {user} -d citizens_demo"
    # Bytes, because text mode on Windows would add a carriage return to the password.
    r = subprocess.run(["docker", "exec", "-i", "sentinel-testdb", "sh", "-c", script],
                       input=f"{pw or password(user)}\n{sql}\n".encode(), capture_output=True, timeout=60)
    r.stdout, r.stderr = r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    return r


def skip_setup_log() -> None:
    """Creating the accounts is not an attack: the monitor starts reading after the first setup. Later runs change nothing."""
    import db_monitor as m
    if not m.STATE.exists():
        m.STATE.parent.mkdir(exist_ok=True)
        m.STATE.write_text(json.dumps({"offsets": {p.name: p.stat().st_size for p in m.LOGS.glob("*.json")}, "recent": []}), encoding="utf-8")


def main() -> None:
    password("postgres_password")
    for d in ("logs", "state"):
        (HERE / d).mkdir(exist_ok=True)
    subprocess.run(["docker", "compose", "-f", str(HERE / "docker-compose.yml"), "-p", "sentinel-db", "up", "-d"], check=True)
    pw = password("postgres_password")
    for _ in range(40):
        if psql("postgres", "SELECT 1 FROM biometric_refs LIMIT 1;", pw).stdout.strip() == "1":
            break
        time.sleep(2)
    else:
        raise SystemExit("The database did not start. See: docker logs sentinel-testdb")
    if psql(ACCOUNTS[0], "SELECT 1;").stdout.strip() != "1":  # first start only
        # Logging is off for this one session, so the passwords are not written to the log.
        sql = "SET log_statement='none';" + "".join(f"ALTER ROLE {a} PASSWORD '{password(a)}';" for a in ACCOUNTS)
        r = psql("postgres", sql, pw)
        if r.returncode or r.stderr:
            raise SystemExit("Setting the account passwords failed.")
    skip_setup_log()
    print("Test database is ready on 127.0.0.1:55432 (made-up data).")


if __name__ == "__main__":
    main()
