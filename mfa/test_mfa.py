"""Automated MFA evidence test (L5) - web-access scope only.

Uses a throwaway user 'mfa-selftest' with a random password (never printed) and proves, through the
real Caddy -> Authelia chain on https://127.0.0.1:443 with SNI/Host set (works before the hosts-file entries exist):

  1. no session            -> soc/kibana redirect to the Authelia portal (access denied)
  2. password only (1FA)   -> soc/kibana still denied (second factor required)
  3. password + TOTP (2FA) -> soc returns the dashboard; kibana returns Kibana's own login/app
  4. port exposure         -> 5601, 8080, 9200 and 8002 are published on 127.0.0.1 only; 443 is the remote entry

The TOTP secret for the throwaway user is created with Authelia's storage CLI and deleted afterwards,
together with the user. Evidence JSON goes to phase-7/reports/ and phase-5/docs/evidence/.

Usage: phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe mfa\\test_mfa.py
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import urllib3

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import manage_users  # noqa: E402

CA = str(HERE / "certs" / "elasticsearch-ca.pem")
USER = "mfa-selftest"
CONTAINER = "sentinel-authelia"


def pool(host: str) -> urllib3.HTTPSConnectionPool:
    return urllib3.HTTPSConnectionPool("127.0.0.1", 443, server_hostname=host, assert_hostname=host,
                                       ca_certs=CA, cert_reqs="CERT_REQUIRED", timeout=15, retries=False)


def req(host: str, method: str, path: str = "/", cookie: str = "", body=None):
    headers = {"Host": host, "Accept": "text/html,application/json"}
    if cookie:
        headers["Cookie"] = cookie
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    r = pool(host).request(method, path, headers=headers, body=data, redirect=False)
    return r


def totp(secret_b32: str, t: float | None = None) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int((t or time.time()) // 30)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def authelia_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "exec", CONTAINER, "authelia", *args, "--config", "/config/configuration.yml"],
                          capture_output=True, text=True)


def session_cookie(resp) -> str:
    for v in resp.headers.getlist("Set-Cookie"):
        m = re.match(r"(sentinel_mfa_session=[^;]+)", v)
        if m:
            return m.group(1)
    return ""


def denied(resp) -> bool:
    loc = resp.headers.get("Location", "")
    return resp.status in (302, 303, 401, 403) and (resp.status != 302 or "auth.sentinel.lab" in loc)


def port_bindings() -> dict:
    out = {}
    for name, port in (("sentinel-kibana", "5601/tcp"), ("sentinel-dashboard", "8080/tcp"),
                       ("sentinel-elasticsearch", "9200/tcp"), ("sentinel-compliance", "8002/tcp"),
                       ("sentinel-mfa-proxy", "443/tcp")):
        r = subprocess.run(["docker", "inspect", "-f", "{{json .HostConfig.PortBindings}}", name], capture_output=True, text=True)
        try:
            binds = json.loads(r.stdout or "{}").get(port) or []
        except json.JSONDecodeError:
            binds = []
        out[name] = [f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')}" for b in binds]
    return out


def main() -> int:
    checks, ok_all = [], True

    def check(name, ok, detail):
        nonlocal ok_all
        ok_all &= bool(ok)
        checks.append({"check": name, "result": "PASS" if ok else "FAIL", "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    password = secrets.token_urlsafe(24)
    manage_users.add_user(USER, "MFA self-test (temporary)", "mfa-selftest@sentinel.lab", password, groups=("selftest",))
    try:
        # Windows bind mounts do not deliver file-change events, so reload Authelia explicitly
        check("Authelia reloaded with throwaway user", manage_users.reload_authelia(), "container restarted + healthy")
        for host in ("soc.sentinel.lab", "kibana.sentinel.lab"):
            r = req(host, "GET")
            check(f"{host}: no session -> denied", denied(r), f"HTTP {r.status} -> {r.headers.get('Location', '')[:80]}")

        r = req("auth.sentinel.lab", "POST", "/api/firstfactor",
                body={"username": USER, "password": password, "keepMeLoggedIn": False,
                      "targetURL": "https://soc.sentinel.lab/", "requestMethod": "GET"})
        cookie = session_cookie(r)
        check("first factor (password) accepted", r.status == 200 and bool(cookie), f"HTTP {r.status}")

        r = req("auth.sentinel.lab", "POST", "/api/firstfactor",
                body={"username": USER, "password": password + "x", "keepMeLoggedIn": False})
        check("wrong password rejected", r.status == 401, f"HTTP {r.status}")

        for host in ("soc.sentinel.lab", "kibana.sentinel.lab"):
            r = req(host, "GET", cookie=cookie)
            check(f"{host}: password only -> still denied (2FA required)", denied(r),
                  f"HTTP {r.status} -> {r.headers.get('Location', '')[:80]}")

        gen = authelia_cli("storage", "user", "totp", "generate", USER, "--force")
        m = re.search(r"otpauth://[^\s'\"]+", gen.stdout + gen.stderr)
        secret = parse_qs(urlparse(m.group(0)).query).get("secret", [""])[0] if m else ""
        check("TOTP device created for throwaway user (storage CLI)", bool(secret), "otpauth URI issued" if secret else (gen.stderr or gen.stdout)[:200])

        r = req("auth.sentinel.lab", "POST", "/api/secondfactor/totp", cookie=cookie,
                body={"token": "000000" if totp(secret) != "000000" else "111111", "targetURL": "https://soc.sentinel.lab/"})
        check("wrong TOTP code rejected", r.status in (401, 403), f"HTTP {r.status}")

        r = req("auth.sentinel.lab", "POST", "/api/secondfactor/totp", cookie=cookie,
                body={"token": totp(secret), "targetURL": "https://soc.sentinel.lab/"})
        cookie = session_cookie(r) or cookie
        check("second factor (TOTP) accepted", r.status == 200, f"HTTP {r.status}")

        r = req("soc.sentinel.lab", "GET", cookie=cookie)
        body = r.data.decode("utf-8", errors="ignore")
        check("soc.sentinel.lab: password + TOTP -> dashboard served", r.status == 200 and "Sentinel-AI" in body, f"HTTP {r.status}")
        r = req("kibana.sentinel.lab", "GET", "/api/status", cookie=cookie)
        check("kibana.sentinel.lab: password + TOTP -> reaches Kibana (its own login still applies)",
              r.status in (200, 401) and "auth.sentinel.lab" not in r.headers.get("Location", ""),
              f"HTTP {r.status} from Kibana")
    finally:
        authelia_cli("storage", "user", "totp", "delete", USER)
        manage_users.remove_user(USER)
        manage_users.reload_authelia()

    binds = port_bindings()
    local = ("sentinel-kibana", "sentinel-dashboard", "sentinel-elasticsearch", "sentinel-compliance")
    loopback_only = all(binds.get(n) and all(b.startswith("127.0.0.1:") for b in binds[n]) for n in local)
    check("5601/8080/9200/8002 published on 127.0.0.1 only (remote access only via 443 proxy)", loopback_only, json.dumps(binds))

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence = {
        "control_id": "PR.AA-03", "evidence": "Automated MFA web-access test (Authelia TOTP behind Caddy)",
        "generated_utc": datetime.now(timezone.utc).isoformat(), "verdict": "PASS" if ok_all else "FAIL",
        "scope": "Web access to the SOC dashboard (soc.sentinel.lab) and Kibana (kibana.sentinel.lab) through the 443 proxy.",
        "not_covered": ["Elasticsearch API on 9200 (this PC only; password / service accounts, no TOTP)",
                        "Windows logon and local admin accounts",
                        "local software on this PC can still reach 127.0.0.1:5601 / :8080 directly (break-glass)",
                        "Phase 5 API on 8002 (this PC only; no login)"],
        "throwaway_user_removed": True, "checks": checks,
    }
    for out in (ROOT / "phase-7" / "reports" / f"mfa_web_access_test_{stamp}.json",
                ROOT / "phase-5" / "docs" / "evidence" / "PR.AA-03_mfa_web_access_test.json"):
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        print(f"Evidence: {out}")
    print(f"VERDICT: {evidence['verdict']}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
