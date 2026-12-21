"""Scan the running Sentinel-AI container images and Python dependency files with Trivy (NIST CSF 2.0 ID.RA-01).

Scanner: tools/trivy/bin/trivy.exe (v0.77.0, SHA-256 checked against the official release; git-ignored).
Writes the summary to phase-5/docs/evidence/vulnerability_scan.json; raw reports stay local in phase-5/data/local/trivy/.
A finding here means "known CVE in an installed package", not "exploitable in this setup".
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
T = ROOT / "tools" / "trivy"
RAW = ROOT / "phase-5" / "data" / "local" / "trivy"
OUT = ROOT / "phase-5" / "docs" / "evidence" / "vulnerability_scan.json"
ENV = {**os.environ, "TRIVY_CACHE_DIR": str(T / "cache"), "TMP": str(T / "tmp"), "TEMP": str(T / "tmp")}
HIDE = {"creationflags": 0x08000000} if os.name == "nt" else {}
SEV = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
TASK = "Sentinel-AI Weekly Vulnerability Scan"  # registered by scripts/register_vuln_scan_task.ps1


def task_registered() -> bool:
    if os.name != "nt":
        return False
    p = subprocess.run(["schtasks", "/Query", "/TN", TASK], capture_output=True, text=True, **HIDE)
    return p.returncode == 0


def summarize(report: dict) -> dict:
    seen = {}
    for res in report.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            seen[(v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion"))] = v
    vs = list(seen.values())
    c = Counter(v.get("Severity", "UNKNOWN") for v in vs)
    top = sorted((v for v in vs if v.get("Severity") in ("CRITICAL", "HIGH")),
                 key=lambda v: (SEV.index(v["Severity"]), not v.get("FixedVersion"), v["VulnerabilityID"]))
    return {"severity_counts": {s: c.get(s, 0) for s in SEV},
            "critical_high_with_fix": sum(1 for v in top if v.get("FixedVersion")),
            "critical_high": [{"id": v["VulnerabilityID"], "severity": v["Severity"], "package": v["PkgName"],
                               "installed": v.get("InstalledVersion"), "fixed_in": v.get("FixedVersion") or None} for v in top]}


def scan(job):
    name, args = job
    out = RAW / (name.replace("/", "_").replace(":", "_") + ".json")
    p = subprocess.run([str(T / "bin" / "trivy.exe"), *args, "--scanners", "vuln", "--format", "json", "--output", str(out),
                        "--skip-db-update", "--skip-java-db-update", "--timeout", "20m", "--quiet"],
                       env=ENV, capture_output=True, text=True, encoding="utf-8", errors="replace", **HIDE)
    if p.returncode != 0:
        return {"target": name, "ok": False, "error": p.stderr.strip()[-300:]}
    rep = json.loads(out.read_text(encoding="utf-8"))
    r = {"target": name, "ok": True, **summarize(rep)}
    if sys.stdout:
        print(name, r["severity_counts"], flush=True)
    return r


def main() -> int:
    RAW.mkdir(parents=True, exist_ok=True)
    images = sorted(set(subprocess.run(["docker", "ps", "--format", "{{.Image}}"], capture_output=True, text=True, **HIDE).stdout.split()))
    jobs = [(i, ["image", i]) for i in images]
    files = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*requirements*.txt"], capture_output=True, text=True, **HIDE).stdout.split()
    jobs += [(f, ["fs", str(ROOT / f)]) for f in files]
    if "--update-db" in sys.argv:  # the scheduled run refreshes both databases first
        for flag in ("--download-db-only", "--download-java-db-only"):
            subprocess.run([str(T / "bin" / "trivy.exe"), "image", flag, "--quiet", "--timeout", "60m"], env=ENV, check=True, **HIDE)
    results = [scan(j) for j in jobs]  # one at a time: Trivy locks its cache
    details = RAW / "critical_high_all_targets.json"
    details.write_text(json.dumps(results, indent=1), encoding="utf-8")
    for x in results:  # the shared summary lists only CRITICAL findings; the full list stays local
        x["critical"] = [v for v in x.pop("critical_high", []) if v["severity"] == "CRITICAL"]
    ver = json.loads(subprocess.run([str(T / "bin" / "trivy.exe"), "version", "--format", "json"], env=ENV, capture_output=True, text=True, **HIDE).stdout)
    total = Counter()
    for r in results:
        total.update(r.get("severity_counts", {}))
    ok = all(r["ok"] for r in results)
    OUT.write_text(json.dumps({
        "control": "ID.RA-01", "generated_utc": datetime.now(timezone.utc).isoformat(), "ok": ok,
        "scanner": f"Trivy {ver.get('Version')}", "vulnerability_db_updated": (ver.get("VulnerabilityDB") or {}).get("UpdatedAt"),
        "scheduled_task": TASK, "scheduled_task_registered": task_registered(),
        "targets": len(results), "severity_totals": {s: total.get(s, 0) for s in SEV},
        "note": "Totals count a package once per target. Findings are known CVEs in installed packages; exploitability was not tested. "
                "Windows itself is checked separately every day (host_maintenance.json: servicing, patch age); firmware and "
                "network devices are not covered.",
        "critical_high_details": {"file": "phase-5/data/local/trivy/critical_high_all_targets.json (kept local)",
                                   "sha256": hashlib.sha256(details.read_bytes()).hexdigest()},
        "results": results}, indent=2), encoding="utf-8")
    if sys.stdout:
        print("ok", ok, dict(total))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
