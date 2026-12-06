"""Helper for scripts/es_snapshot.ps1: register repo, snapshot sentinel-*, verify, optional renamed restore test.

Uses the elastic account from phase-1/Sentinel AI/.env (never printed) and verifies TLS against
elasticsearch-ca.pem. Writes phase-7/reports/es_snapshot_<snapshot>.json.
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
P1 = ROOT / "phase-1" / "Sentinel AI"
CA = str(P1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem")
REPO_PATH = "/usr/share/elasticsearch/snapshots"  # container side of the es-snapshots bind mount
RESTORE_INDEX = "sentinel-compliance-summary"
RESTORE_PREFIX = "restored-check-"


def env_password() -> str:
    for line in (P1 / ".env").read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("ELASTIC_PASSWORD="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise SystemExit("ELASTIC_PASSWORD not found in phase-1/Sentinel AI/.env")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--es-url", default="https://127.0.0.1:9200")
    ap.add_argument("--repo", default="sentinel_fs")
    ap.add_argument("--test-restore", action="store_true")
    a = ap.parse_args()
    es, auth = a.es_url.rstrip("/"), ("elastic", env_password())

    def call(method, path, **kw):
        r = requests.request(method, f"{es}/{path.lstrip('/')}", auth=auth, verify=CA, timeout=kw.pop("timeout", 60), **kw)
        if r.status_code >= 400:
            raise SystemExit(f"{method} {path} -> HTTP {r.status_code}: {r.text[:400]}")
        return r.json() if r.content else {}

    call("PUT", f"_snapshot/{a.repo}", json={"type": "fs", "settings": {"location": REPO_PATH, "compress": True}})
    verify_repo = call("POST", f"_snapshot/{a.repo}/_verify")

    name = "sentinel-" + datetime.now(timezone.utc).strftime("%Y%m%dt%H%M%Sz")
    call("PUT", f"_snapshot/{a.repo}/{name}?wait_for_completion=true", timeout=900,
         json={"indices": "sentinel-*", "include_global_state": False, "ignore_unavailable": True,
               "metadata": {"taken_by": "scripts/es_snapshot.ps1"}})
    status = call("GET", f"_snapshot/{a.repo}/{name}/_status")["snapshots"][0]
    info = call("GET", f"_snapshot/{a.repo}/{name}")["snapshots"][0]

    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "repository": a.repo,
        "repository_verified_nodes": list((verify_repo.get("nodes") or {}).keys()),
        "snapshot": name,
        "state": info.get("state"),
        "status_api_state": status.get("state"),
        "indices": len(info.get("indices", [])),
        "shards": info.get("shards"),
        "files_total": status.get("stats", {}).get("total", {}).get("file_count"),
        "size_total_bytes": status.get("stats", {}).get("total", {}).get("size_in_bytes"),
        "failures": info.get("failures", []),
    }

    if a.test_restore:
        restored = RESTORE_PREFIX + RESTORE_INDEX
        # Safety: the renamed target must not exist, and only that renamed copy is ever deleted.
        exists = requests.head(f"{es}/{restored}", auth=auth, verify=CA, timeout=30).status_code == 200
        if exists:
            raise SystemExit(f"{restored} already exists; refusing to overwrite. Delete it manually first.")
        call("POST", f"_snapshot/{a.repo}/{name}/_restore?wait_for_completion=true", timeout=600,
             json={"indices": RESTORE_INDEX, "include_global_state": False,
                   "rename_pattern": "(.+)", "rename_replacement": RESTORE_PREFIX + "$1",
                   "include_aliases": False})
        time.sleep(1)
        live_n = call("GET", f"{RESTORE_INDEX}/_count")["count"]
        restored_n = call("GET", f"{restored}/_count")["count"]
        call("DELETE", restored)  # the renamed copy only
        report["restore_test"] = {"index": RESTORE_INDEX, "restored_as": restored, "live_count": live_n,
                                  "restored_count": restored_n, "match": live_n == restored_n,
                                  "renamed_copy_deleted": True}

    out = ROOT / "phase-7" / "reports" / f"es_snapshot_{name}.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    ok = report["state"] == "SUCCESS" and not report["failures"] and report.get("restore_test", {}).get("match", True)
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
