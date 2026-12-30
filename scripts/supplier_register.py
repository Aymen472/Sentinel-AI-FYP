"""Build the Sentinel-AI supplier register (ISO/IEC 27001:2022 A.5.19) from the project's own files. Read-only.

Every third party the lab depends on is listed with what it supplies, what data reaches it, how that is
protected, where its security terms / advisories are published, how to leave it, and a risk rating.
The facts that can drift are re-checked from the repository and Docker on every run:
  * every container image (compose files + Dockerfiles) names an explicit version, never "latest";
  * the image digest actually running (docker inspect RepoDigests) is recorded;
  * every Python requirements file used to build a container pins every package with "==";
  * every running image comes from a supplier listed here.
Writes phase-5/docs/evidence/supplier_register.json (no secrets, keys, user names or IPs).
Refreshed by the weekly restore drill task (scripts/es_backup_job.py drill), like the asset register.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "phase-5" / "docs" / "evidence" / "supplier_register.json"
NO_WINDOW = {"creationflags": 0x08000000} if os.name == "nt" else {}
REVIEWED = "2026-12-21"

# image prefix -> supplier id (first match wins)
IMAGE_SUPPLIER = (("docker.elastic.co/", "elastic"), ("authelia/", "authelia"), ("caddy", "caddy"),
                  ("python:", "docker-official"), ("eclipse-temurin:", "adoptium"),
                  ("phase-5-", "project-built"), ("phase-6-", "project-built"), ("sentinel-", "project-built"))

SUPPLIERS: List[Dict[str, Any]] = [
    {"id": "elastic", "name": "Elastic N.V.", "supplies": "Elasticsearch, Logstash, Kibana 9.5.2 images; Winlogbeat agent",
     "criticality": "critical", "data_shared": "None leaves the PC: images are pulled, all log data stays in the local cluster.",
     "security_terms": "https://www.elastic.co/community/security",
     "controls": "Exact version 9.5.2 in compose; TLS on every hop with the project CA; Trivy weekly scan; advisories checked before upgrade.",
     "exit_plan": "OpenSearch is the fallback SIEM; indices are snapshotted daily so data can be re-indexed.", "risk": "medium"},
    {"id": "authelia", "name": "Authelia project (open source)", "supplies": "Authelia 4.39.28 MFA portal image",
     "criticality": "high", "data_shared": "None leaves the PC; the user database and TOTP secrets stay in the local mfa folder (git-ignored).",
     "security_terms": "https://github.com/authelia/authelia/security",
     "controls": "Exact minor version in compose; Trivy weekly scan; MFA data backed up before any upgrade.",
     "exit_plan": "Any OIDC/forward-auth portal (e.g. Keycloak) can replace it behind the same Caddy proxy.", "risk": "medium"},
    {"id": "caddy", "name": "Caddy project (open source)", "supplies": "Caddy 2.11.9 reverse-proxy image (HTTPS front door)",
     "criticality": "high", "data_shared": "None leaves the PC; it uses a fixed local certificate, no ACME.",
     "security_terms": "https://github.com/caddyserver/caddy/security",
     "controls": "Exact minor version in compose; only the static Caddyfile features are enabled (see vulnerability triage).",
     "exit_plan": "nginx or Traefik with the same certificate.", "risk": "low"},
    {"id": "docker-official", "name": "Docker Official Images (python)", "supplies": "python:3.12-slim base image for the Phase 5 and Phase 6 containers",
     "criticality": "high", "data_shared": "None (image pull only).",
     "security_terms": "https://docs.docker.com/trusted-content/official-images/",
     "controls": "Base image pinned by SHA-256 digest in both Dockerfiles; Trivy weekly scan of the built images.",
     "exit_plan": "Any Debian-based Python image; the digest pin makes a swap a deliberate change.", "risk": "low"},
    {"id": "adoptium", "name": "Eclipse Adoptium (Temurin JDK)", "supplies": "eclipse-temurin:8-jdk-jammy for the CICFlowMeter build",
     "criticality": "medium", "data_shared": "None (image pull only).",
     "security_terms": "https://adoptium.net/support/",
     "controls": "Pinned by SHA-256 digest in the Dockerfile.", "exit_plan": "Any OpenJDK 8 build.", "risk": "low"},
    {"id": "docker-inc", "name": "Docker Inc.", "supplies": "Docker Desktop (container runtime, WSL2 backend)",
     "criticality": "critical", "data_shared": "Docker Desktop usage telemetry may be sent to Docker; no Sentinel data.",
     "security_terms": "https://docs.docker.com/security/security-announcements/",
     "controls": "Installed version recorded in the asset register; services bound to 127.0.0.1 except the MFA proxy.",
     "exit_plan": "Podman / Rancher Desktop run the same compose files.", "risk": "medium"},
    {"id": "pypi", "name": "Python Package Index (PyPI) and package maintainers", "supplies": "Python libraries for all phases",
     "criticality": "high", "data_shared": "None (downloads only).",
     "security_terms": "https://pypi.org/security/",
     "controls": "Container requirement files pin every package with ==; lock files kept for phases 4 and 5; Trivy scans every requirements file weekly.",
     "exit_plan": "Packages can be vendored from the lock files into a local wheel cache.", "risk": "medium"},
    {"id": "google-gemini", "name": "Google (Gemini API)", "supplies": "Cloud LLM planner for 'Ask Sentinel' and 'Investigate'",
     "criticality": "low", "data_shared": "Masked alert and log extracts (user names, hosts and IPs replaced by USER-1/HOST-1/IP-1 before sending). "
     "On the free tier Google's terms allow prompts to be used to improve its products and to be read by human reviewers.",
     "security_terms": "https://ai.google.dev/gemini-api/terms",
     "controls": "Masking before every call; read-only tools; daily call limit; API key only in git-ignored phase-6/.env.gemini; local Ollama fallback.",
     "exit_plan": "Remove the key: the dashboard falls back to local Ollama / fixed rules with no data leaving the PC.", "risk": "medium"},
    {"id": "google-gmail", "name": "Google (Gmail SMTP)", "supplies": "E-mail delivery of High/Critical alert notifications",
     "criticality": "medium", "data_shared": "Alert e-mails (alert type, severity, time, host) to the project's own mailbox.",
     "security_terms": "https://policies.google.com/terms",
     "controls": "STARTTLS with certificate and hostname verification; app password only in git-ignored phase-6/.env.smtp; every send logged.",
     "exit_plan": "Any SMTP relay; settings are env variables only.", "risk": "low"},
    {"id": "microsoft", "name": "Microsoft", "supplies": "Windows 11 host OS, Defender, Windows Update, OneDrive (off-host backup copy)",
     "criticality": "critical", "data_shared": "OneDrive holds the daily Elasticsearch snapshot copy and frozen model files.",
     "security_terms": "https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro",
     "controls": "OS servicing and patch age checked daily (host_maintenance.json); OneDrive copy SHA-256 verified; Defender real-time on.",
     "exit_plan": "Backups can be copied to any external disk; the stack runs on Linux Docker too.", "risk": "high"},
    {"id": "github", "name": "GitHub (Microsoft)", "supplies": "Source code hosting of the project repository",
     "criticality": "medium", "data_shared": "Source code, reports and documentation; never .env, keys, certificates or datasets (.gitignore).",
     "security_terms": "https://docs.github.com/en/site-policy/security-policies",
     "controls": ".gitignore blocks secrets and datasets; pushes without force.",
     "exit_plan": "Full git history is on the lab PC; any git host works.", "risk": "low"},
    {"id": "ollama", "name": "Ollama (open source)", "supplies": "Local LLM runtime for alert explanations and compliance RAG",
     "criticality": "low", "data_shared": "None leaves the PC (local model).",
     "security_terms": "https://github.com/ollama/ollama/security",
     "controls": "Listens on localhost only.", "exit_plan": "llama.cpp runs the same GGUF models.", "risk": "low"},
    {"id": "aquasecurity", "name": "Aqua Security (Trivy)", "supplies": "Vulnerability scanner and its CVE database",
     "criticality": "medium", "data_shared": "None (database download only).",
     "security_terms": "https://github.com/aquasecurity/trivy/security",
     "controls": "Binary SHA-256 checked against the official release; git-ignored.", "exit_plan": "Grype reads the same targets.", "risk": "low"},
    {"id": "datasets", "name": "Dataset publishers (UNB CIC, UNSW, SPEDIA, CERT, OTRF, Hugging Face mirror)", "supplies": "Training and evaluation datasets",
     "criticality": "medium", "data_shared": "None (downloads only).",
     "security_terms": "https://www.unb.ca/cic/datasets/",
     "controls": "Downloaded files checked against published MD5/SHA where the publisher gives one; datasets never committed.",
     "exit_plan": "Frozen models and their hashes do not depend on the publishers staying online.", "risk": "low"},
]
SUPPLIERS.append({"id": "project-built", "name": "Sentinel-AI team (own images)", "supplies": "phase-5 and phase-6 container images",
                  "criticality": "high", "data_shared": "n/a", "security_terms": "phase-5/docs/policies/02_Risk_Management_and_Assessment_Plan.md",
                  "controls": "Built from digest-pinned base + pinned requirements; Trivy weekly scan.", "exit_plan": "n/a", "risk": "low"})


def run(cmd: List[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, **NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def read_text(p: Path) -> str:
    raw = p.read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig", errors="replace")


def supplier_of(image: str) -> str:
    for prefix, sid in IMAGE_SUPPLIER:
        if image.startswith(prefix):
            return sid
    return ""


def declared_images() -> List[Dict[str, Any]]:
    out = []
    files = run(["git", "-C", str(ROOT), "ls-files", "*docker-compose.yml", "*Dockerfile"]).split("\n")
    for rel in filter(None, (f.strip() for f in files)):
        text = read_text(ROOT / rel)
        for m in re.finditer(r"^\s*(?:image:|FROM)\s+([^\s#]+)", text, re.M):
            ref = m.group(1).strip("\"'")
            name, _, digest = ref.partition("@")
            tag = name.rsplit(":", 1)[1] if ":" in name.rsplit("/", 1)[-1] else ""
            out.append({"file": rel, "image": ref, "tag": tag or None, "digest_pinned": bool(digest),
                        "explicit_version": bool(tag) and tag != "latest" and bool(re.search(r"\d", tag)),
                        "supplier": supplier_of(name)})
    return out


def running_images() -> List[Dict[str, Any]]:
    ids = run(["docker", "ps", "-q"]).split()
    out = []
    for c in (json.loads(run(["docker", "inspect", *ids]) or "[]") if ids else []):
        img = c["Config"]["Image"]
        meta = json.loads(run(["docker", "image", "inspect", c["Image"]]) or "[{}]")[0]
        out.append({"container": c["Name"].lstrip("/"), "image": img, "supplier": supplier_of(img),
                    "repo_digest": (meta.get("RepoDigests") or [None])[0]})
    return out


def requirement_pins() -> List[Dict[str, Any]]:
    out = []
    built = set()
    for df in ("phase-5/Dockerfile", "phase-6/Dockerfile"):
        for m in re.finditer(r"-r\s+(\S+)", read_text(ROOT / df)):
            built.add(f"{df.split('/')[0]}/{m.group(1)}")
    for rel in filter(None, run(["git", "-C", str(ROOT), "ls-files", "*requirements*.txt"]).split("\n")):
        lines = [l.split("#")[0].strip() for l in read_text(ROOT / rel).splitlines()]
        pkgs = [l for l in lines if l and not l.startswith("-")]
        pinned = [l for l in pkgs if "==" in l]
        out.append({"file": rel, "packages": len(pkgs), "pinned_exact": len(pinned), "used_in_container_build": rel in built})
    return out


def main() -> None:
    images = declared_images()
    running = running_images()
    reqs = requirement_pins()
    ids = {s["id"] for s in SUPPLIERS}
    checks = {
        "all_declared_images_explicit_version": all(i["explicit_version"] or i["digest_pinned"] for i in images) and bool(images),
        "all_running_images_from_listed_supplier": all(r["supplier"] in ids for r in running) and bool(running),
        "container_requirements_fully_pinned": all(r["packages"] == r["pinned_exact"] for r in reqs if r["used_in_container_build"]),
        "every_supplier_has_terms_data_and_exit_plan": all(s.get("security_terms") and s.get("data_shared") and s.get("exit_plan") for s in SUPPLIERS),
    }
    reg = {
        "control": "A.5.19", "schema": "sentinel-supplier-register-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(), "collector": "scripts/supplier_register.py (read-only)",
        "scope": "Third parties the single-host Sentinel-AI lab depends on. Open-source and free-tier suppliers offer no negotiated "
                 "contract or SLA; their published security policies / terms are recorded instead and the risk is accepted by the FYP team.",
        "owner": "FYP team (SOC & Platform Lead, see policy 01 RACI)",
        "reviewed": REVIEWED, "review_cycle": "Supplier list and terms reviewed at least yearly and before adding a new supplier; "
                                              "technical checks re-run weekly.",
        "prepared_by": "Project AI assistant from repository and Docker facts; FYP team auditor role owns the review.",
        "suppliers": [{**s, "last_review": REVIEWED} for s in SUPPLIERS],
        "declared_images": images, "running_images": running, "python_requirements": reqs,
        "checks": checks, "ok": all(checks.values()),
    }
    text = json.dumps(reg, indent=2, ensure_ascii=False)
    user = os.environ.get("USERNAME", "")
    if user:
        text = re.sub(re.escape(user), "<user>", text, flags=re.I)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_name(OUT.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, OUT)
    print(f"suppliers={len(SUPPLIERS)} images={len(images)} running={len(running)} ok={reg['ok']} {checks}")


if __name__ == "__main__":
    main()
