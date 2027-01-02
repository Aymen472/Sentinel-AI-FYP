"""Create least-privilege Elasticsearch roles + users for each Sentinel-AI component.

Idempotent: roles are PUT (overwritten) on every run; a user's password is generated once,
stored only in phase-1/Sentinel AI/.env, and re-applied on later runs. Runs as `elastic`
(read from .env, never printed). TLS is always verified against elasticsearch-ca.pem.

Usage:  python scripts/es_least_privilege.py [--es-url https://127.0.0.1:9200]
"""
from __future__ import annotations

import argparse
import secrets
from pathlib import Path
from typing import Dict

import requests

ROOT = Path(__file__).resolve().parents[1]
P1 = ROOT / "phase-1" / "Sentinel AI"
ENV = P1 / ".env"
CA = P1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"

# Privileges derived from the ES calls each component makes (see docs in README "Least privilege").
ROLES: Dict[str, dict] = {
    # Logstash output: index docs into sentinel-auth-* / sentinel-windows-* / sentinel-sysmon-*, install its template.
    "sentinel_logstash_writer": {
        "cluster": ["monitor", "manage_index_templates"],
        "indices": [{"names": ["sentinel-auth-*", "sentinel-windows-*", "sentinel-sysmon-*"],
                     "privileges": ["create_index", "index", "view_index_metadata", "auto_configure"]}],
    },
    # Phase 3 receiver: POST sentinel-ml-alerts/_doc; replay test: _refresh + _search of its batch.
    "sentinel_ml_writer": {
        "cluster": [],
        "indices": [{"names": ["sentinel-ml-alerts*"],
                     "privileges": ["create_index", "index", "read", "maintenance", "view_index_metadata", "auto_configure"]}],
    },
    # Phase 4 UEBA: read auth/windows/sysmon events, _bulk into sentinel-insider-alerts*, _count, cluster health.
    "sentinel_ueba_writer": {
        "cluster": ["monitor"],
        "indices": [
            {"names": ["sentinel-auth-*", "sentinel-windows-*", "sentinel-sysmon-*"], "privileges": ["read", "view_index_metadata"]},
            {"names": ["sentinel-insider-alerts*"],
             "privileges": ["create_index", "index", "read", "view_index_metadata", "auto_configure"]},
        ],
    },
    # Phase 5 compliance: cluster health + _count probes, _bulk into sentinel-compliance-*.
    "sentinel_compliance": {
        "cluster": ["monitor"],
        "indices": [
            {"names": ["sentinel-auth-*", "sentinel-windows-*", "sentinel-ml-alerts*", "sentinel-insider-alerts*"],
             "privileges": ["read", "view_index_metadata"]},
            {"names": ["sentinel-compliance-*"],
             "privileges": ["create_index", "index", "read", "view_index_metadata", "auto_configure"]},
        ],
    },
    # Phase 6 dashboard / aggregator: read-only on sentinel-* (+ GET / and _cluster/health).
    # read_ilm (read-only) lets the policy-compliance evaluator prove log retention from the live ILM policy.
    "sentinel_dashboard_reader": {
        "cluster": ["monitor", "read_ilm"],
        "indices": [{"names": ["sentinel-*"], "privileges": ["read", "view_index_metadata"]}],
    },
    # Phase 6 generate_executive_report --push-es: reader + write only sentinel-executive-reports*.
    "sentinel_report_writer": {
        "cluster": ["monitor"],
        "indices": [
            {"names": ["sentinel-*"], "privileges": ["read", "view_index_metadata"]},
            {"names": ["sentinel-executive-reports*"],
             "privileges": ["create_index", "index", "auto_configure"]},
        ],
    },
    # db-monitor/db_monitor.py (demo database): only its own two indices. "index" lets a repeated run overwrite its own document.
    "sentinel_db_monitor": {
        "cluster": [],
        "indices": [{"names": ["sentinel-db-access-*", "sentinel-db-alerts*"],
                     "privileges": ["create_index", "index", "read", "view_index_metadata", "auto_configure"]}],
    },
}

# user name -> (role, .env user var, .env password var)
USERS = {
    "sentinel_logstash_writer": ("sentinel_logstash_writer", "LOGSTASH_ES_USER", "LOGSTASH_ES_PASSWORD"),
    "sentinel_ml_writer": ("sentinel_ml_writer", "SENTINEL_ML_ES_USER", "SENTINEL_ML_ES_PASSWORD"),
    "sentinel_ueba_writer": ("sentinel_ueba_writer", "SENTINEL_UEBA_ES_USER", "SENTINEL_UEBA_ES_PASSWORD"),
    "sentinel_compliance": ("sentinel_compliance", "SENTINEL_COMPLIANCE_ES_USER", "SENTINEL_COMPLIANCE_ES_PASSWORD"),
    "sentinel_dashboard_reader": ("sentinel_dashboard_reader", "SENTINEL_DASHBOARD_ES_USER", "SENTINEL_DASHBOARD_ES_PASSWORD"),
    "sentinel_report_writer": ("sentinel_report_writer", "SENTINEL_REPORT_ES_USER", "SENTINEL_REPORT_ES_PASSWORD"),
    "sentinel_db_monitor": ("sentinel_db_monitor", "SENTINEL_DB_ES_USER", "SENTINEL_DB_ES_PASSWORD"),
}


def parse_env(path: Path) -> Dict[str, str]:
    vals: Dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--es-url", default="https://127.0.0.1:9200")
    ap.add_argument("--only", choices=sorted(USERS), help="create or update this one account and leave the others alone")
    args = ap.parse_args()
    env = parse_env(ENV)
    admin = ("elastic", env["ELASTIC_PASSWORD"])
    es = args.es_url.rstrip("/")

    users = {u: v for u, v in USERS.items() if args.only in (None, u)}
    new_lines = []
    for user, (_, uvar, pvar) in users.items():
        if uvar not in env:
            new_lines.append(f"{uvar}={user}")
            env[uvar] = user
        if pvar not in env:
            pw = secrets.token_urlsafe(24)
            new_lines.append(f"{pvar}={pw}")
            env[pvar] = pw
    if new_lines:
        text = ENV.read_text(encoding="utf-8")
        if not text.endswith("\n"):
            text += "\n"
        text += "# Least-privilege service accounts (scripts/es_least_privilege.py)\n" + "\n".join(new_lines) + "\n"
        ENV.write_text(text, encoding="utf-8")

    for role, body in ((r, b) for r, b in ROLES.items() if r in {v[0] for v in users.values()}):
        r = requests.put(f"{es}/_security/role/{role}", json=body, auth=admin, verify=str(CA), timeout=15)
        r.raise_for_status()
        print(f"role {role}: {r.json().get('role', {})}")
    for user, (role, uvar, pvar) in users.items():
        body = {"password": env[pvar], "roles": [role], "full_name": f"Sentinel-AI service account ({role})",
                "metadata": {"managed_by": "scripts/es_least_privilege.py"}}
        r = requests.put(f"{es}/_security/user/{env[uvar]}", json=body, auth=admin, verify=str(CA), timeout=15)
        r.raise_for_status()
        print(f"user {env[uvar]} -> role {role}: {r.json()}")
    print(f".env variables added: {[l.split('=')[0] for l in new_lines]}")


if __name__ == "__main__":
    main()
