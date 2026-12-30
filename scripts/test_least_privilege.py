"""Non-destructive check of the Sentinel-AI least-privilege ES accounts.

For each service account: authenticates (_security/_authenticate), confirms it is not a superuser,
and asks Elasticsearch (_security/user/_has_privileges) whether it holds exactly the privileges its
component needs and NOT the ones it must not have. One real negative test: the read-only dashboard
account tries to index a document and must get HTTP 403 (nothing is written). Prints no secrets.

Usage:  python scripts/test_least_privilege.py   -> writes phase-7/reports/least_privilege_check.json
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
P1 = ROOT / "phase-1" / "Sentinel AI"
CA = str(P1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem")
ES = "https://127.0.0.1:9200"

# account var prefix -> (must have, must NOT have); each entry: (index, privilege) or ("cluster", priv)
EXPECT = {
    "LOGSTASH_ES": (
        [("sentinel-windows-x", "index"), ("sentinel-auth-x", "create_index"), ("cluster", "monitor")],
        [("sentinel-ml-alerts", "index"), ("sentinel-windows-x", "delete_index"), ("cluster", "manage_security")],
    ),
    "SENTINEL_ML_ES": (
        [("sentinel-ml-alerts", "index"), ("sentinel-ml-alerts", "read"), ("sentinel-ml-alerts", "maintenance")],
        [("sentinel-windows-x", "read"), ("sentinel-insider-alerts", "index"), ("sentinel-ml-alerts", "delete_index")],
    ),
    "SENTINEL_UEBA_ES": (
        [("sentinel-auth-x", "read"), ("sentinel-windows-x", "read"), ("sentinel-insider-alerts", "index"), ("cluster", "monitor")],
        [("sentinel-windows-x", "index"), ("sentinel-ml-alerts", "index"), ("cluster", "manage_security")],
    ),
    "SENTINEL_COMPLIANCE_ES": (
        [("sentinel-compliance-controls", "index"), ("sentinel-compliance-summary", "index"),
         ("sentinel-ml-alerts", "read"), ("sentinel-insider-alerts", "read"), ("cluster", "monitor")],
        [("sentinel-ml-alerts", "index"), ("sentinel-windows-x", "index"), ("cluster", "manage_security")],
    ),
    "SENTINEL_DASHBOARD_ES": (
        [("sentinel-ml-alerts", "read"), ("sentinel-windows-x", "read"), ("cluster", "monitor")],
        [("sentinel-ml-alerts", "index"), ("sentinel-executive-reports", "index"), ("sentinel-ml-alerts", "delete")],
    ),
    "SENTINEL_REPORT_ES": (
        [("sentinel-executive-reports", "index"), ("sentinel-ml-alerts", "read")],
        [("sentinel-ml-alerts", "index"), ("sentinel-insider-alerts", "index")],
    ),
    "SENTINEL_DB_ES": (
        [("sentinel-db-alerts", "index"), ("sentinel-db-access-x", "index")],
        [("sentinel-ml-alerts", "index"), ("sentinel-ml-alerts", "read"), ("sentinel-insider-alerts", "index"),
         ("sentinel-db-alerts", "delete_index"), ("cluster", "monitor"), ("cluster", "manage_security")],
    ),
}


def parse_env(path: Path) -> dict:
    vals = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def has_privs(auth, checks):
    cluster = sorted({p for i, p in checks if i == "cluster"})
    idx = {}
    for i, p in checks:
        if i != "cluster":
            idx.setdefault(i, set()).add(p)
    body = {"cluster": cluster, "index": [{"names": [i], "privileges": sorted(ps)} for i, ps in idx.items()]}
    r = requests.post(f"{ES}/_security/user/_has_privileges", json=body, auth=auth, verify=CA, timeout=15)
    r.raise_for_status()
    j = r.json()
    out = {}
    for i, p in checks:
        out[f"{i}:{p}"] = j["cluster"][p] if i == "cluster" else j["index"][i][p]
    return out


def main() -> None:
    env = parse_env(P1 / ".env")
    results, ok_all = {}, True
    for prefix, (must, must_not) in EXPECT.items():
        user, pw = env.get(f"{prefix}_USER"), env.get(f"{prefix}_PASSWORD")
        if not (user and pw):
            results[prefix] = {"status": "MISSING", "detail": f"{prefix}_USER/_PASSWORD not in .env"}
            ok_all = False
            continue
        auth = (user, pw)
        who = requests.get(f"{ES}/_security/_authenticate", auth=auth, verify=CA, timeout=15)
        if who.status_code != 200:
            results[prefix] = {"user": user, "status": "FAIL", "detail": f"authenticate HTTP {who.status_code}"}
            ok_all = False
            continue
        roles = who.json().get("roles", [])
        have = has_privs(auth, must)
        lack = has_privs(auth, must_not)
        ok = all(have.values()) and not any(lack.values()) and "superuser" not in roles
        results[prefix] = {"user": user, "roles": roles, "status": "PASS" if ok else "FAIL",
                           "must_have": have, "must_not_have": lack}
        ok_all &= ok

    # Real negative test: read-only dashboard account attempts a write (expect 403, nothing written).
    d_user, d_pw = env.get("SENTINEL_DASHBOARD_ES_USER"), env.get("SENTINEL_DASHBOARD_ES_PASSWORD")
    if d_user and d_pw:
        w = requests.post(f"{ES}/sentinel-ml-alerts/_doc", json={"least_privilege_probe": True},
                          auth=(d_user, d_pw), verify=CA, timeout=15)
        c = requests.get(f"{ES}/sentinel-ml-alerts/_count", auth=(d_user, d_pw), verify=CA, timeout=15)
        neg_ok = w.status_code == 403 and c.status_code == 200
        results["dashboard_write_denied"] = {"status": "PASS" if neg_ok else "FAIL",
                                             "write_http": w.status_code, "read_http": c.status_code}
        ok_all &= neg_ok

    report = {"generated_utc": datetime.now(timezone.utc).isoformat(), "overall": "PASS" if ok_all else "FAIL",
              "results": results}
    out = ROOT / "phase-7" / "reports" / "least_privilege_check.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
