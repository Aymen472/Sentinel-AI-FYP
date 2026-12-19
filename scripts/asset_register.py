"""Build the Sentinel-AI asset register (NIST CSF 2.0 ID.AM-01) from the running system. Read-only.

Writes:
  phase-5/docs/evidence/asset_register.json        register (safe to share: no serial numbers, users, IPs or secrets)
  phase-5/data/local/installed_software_full.json  full installed-program list (git-ignored; only its count and hash are shared)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List

import requests

ROOT = Path(__file__).resolve().parents[1]
P1 = ROOT / "phase-1" / "Sentinel AI"
OUT = ROOT / "phase-5" / "docs" / "evidence" / "asset_register.json"
FULL = ROOT / "phase-5" / "data" / "local" / "installed_software_full.json"
NO_WINDOW = 0x08000000

PS = r"""
$ErrorActionPreference='SilentlyContinue'
$c=Get-CimInstance Win32_ComputerSystem; $o=Get-CimInstance Win32_OperatingSystem
$k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
[ordered]@{
 host=$env:COMPUTERNAME; manufacturer=$c.Manufacturer; model=$c.Model
 os="$($o.Caption) build $($o.BuildNumber)"
 cpu=@(Get-CimInstance Win32_Processor | % { $_.Name.Trim() })
 memory_gb=[math]::Round($c.TotalPhysicalMemory/1GB,1)
 gpu=@(Get-CimInstance Win32_VideoController | % { $_.Name })
 disks=@(Get-PhysicalDisk | % { [ordered]@{model=$_.FriendlyName;type="$($_.MediaType)";size_gb=[math]::Round($_.Size/1GB)} })
 volumes=@(Get-Volume | ? DriveLetter | % { [ordered]@{drive="$($_.DriveLetter):";size_gb=[math]::Round($_.Size/1GB);filesystem=$_.FileSystem} })
 network_adapters=@(Get-NetAdapter -Physical | % { [ordered]@{name=$_.Name;description=$_.InterfaceDescription} })
 services=@(Get-Service | ? { $_.Name -match 'winlogbeat|docker' } | % { [ordered]@{name=$_.Name;status="$($_.Status)";start="$($_.StartType)"} })
 tasks=@(Get-ScheduledTask | ? TaskName -match 'Sentinel' | % { [ordered]@{name=$_.TaskName;state="$($_.State)"} })
 software=@(Get-ItemProperty $k | ? DisplayName | % { [ordered]@{name="$($_.DisplayName)";version="$($_.DisplayVersion)";publisher="$($_.Publisher)"} } | Sort-Object {$_.name} -Unique)
} | ConvertTo-Json -Depth 5 -Compress
"""


def run(cmd: List[str]) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=110,
                          creationflags=NO_WINDOW).stdout


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def es_indices() -> List[dict]:
    pw = re.search(r"^ELASTIC_PASSWORD=(.*)$", (P1 / ".env").read_text(encoding="utf-8"), re.M).group(1).strip().strip("\"'")
    r = requests.get("https://127.0.0.1:9200/_cat/indices/sentinel-*?format=json&bytes=b&h=index,docs.count,store.size",
                     auth=("elastic", pw), timeout=30,
                     verify=str(P1 / "elasticsearch" / "config" / "certs" / "kibana" / "elasticsearch-ca.pem"))
    r.raise_for_status()
    groups: dict = {}
    for i in r.json():
        g = groups.setdefault(re.sub(r"-\d{4}\.\d{2}\.\d{2}$", "-*", i["index"]), {"indices": 0, "documents": 0, "bytes": 0})
        g["indices"] += 1
        g["documents"] += int(i["docs.count"] or 0)
        g["bytes"] += int(i["store.size"] or 0)
    return [{"name": k, "type": "Elasticsearch indices", **v} for k, v in sorted(groups.items())]


def main() -> None:
    win = json.loads(run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + PS]))
    software = win.pop("software")
    FULL.parent.mkdir(parents=True, exist_ok=True)
    FULL.write_text(json.dumps(software, indent=1, ensure_ascii=False), encoding="utf-8")
    key = re.compile(r"docker|python|winlogbeat|elastic|npcap|wireshark|^git\b|java|jdk|keepass|ollama|onedrive|node\.js", re.I)

    containers = []
    ids = run(["docker", "ps", "-aq"]).split()
    for c in (json.loads(run(["docker", "inspect", *ids])) if ids else []):
        ports = sorted({f"{b['HostIp']}:{b['HostPort']}->{p}" for p, bs in (c["HostConfig"]["PortBindings"] or {}).items()
                        for b in (bs or [])})
        containers.append({"name": c["Name"].lstrip("/"), "compose_service": (c["Config"]["Labels"] or {}).get("com.docker.compose.service"),
                           "image": c["Config"]["Image"], "image_id": c["Image"], "state": c["State"]["Status"], "ports": ports})

    models = [{"path": p.relative_to(ROOT).as_posix(), "bytes": p.stat().st_size, "sha256": sha(p), "classification": "Frozen model"}
              for d in ("phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/models", "phase-4/models")
              for p in sorted((ROOT / d).iterdir()) if p.is_file() and ".bak" not in p.name]
    secrets_: List[Any] = [{"name": n, "type": "Secret store", "location": loc, "classification": "Secret (git-ignored)"}
                           for n, loc in (("Elastic stack environment file", "phase-1"), ("TLS keys and keystores", "phase-1, mfa"),
                                          ("Per-service environment files", "phase-5, phase-6"), ("MFA user database", "mfa"))]
    reg = {
        "control": "ID.AM-01", "schema": "sentinel-asset-register-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(), "collector": "scripts/asset_register.py (read-only)",
        "scope": "Single-host FYP lab: this workstation and everything Sentinel-AI runs on it. Home router, phones and other "
                 "network devices are outside the assessed environment and are not listed.",
        "owner": "FYP team (SOC & Platform Lead, see policy 01 RACI)",
        "hardware": [{k: win[k] for k in ("host", "manufacturer", "model", "os", "cpu", "memory_gb", "gpu", "disks", "volumes", "network_adapters")}],
        "services": containers, "windows_services": win["services"], "scheduled_tasks": win["tasks"],
        "software": {"project_relevant": [s for s in software if key.search(s["name"])],
                     "all_installed_count": len(software), "full_list_sha256": sha(FULL),
                     "full_list": "phase-5/data/local/installed_software_full.json (kept local)"},
        "python_dependencies": [{"file": p, "sha256": sha(ROOT / p)} for p in
                                run(["git", "-C", str(ROOT), "ls-files", "*requirements*.txt"]).split() if (ROOT / p).is_file()],
        "data": es_indices() + [{"name": "Elasticsearch snapshot repository", "type": "Backup", "location": "phase-1/Sentinel AI/es-snapshots + OneDrive copy"}],
        "models": models, "secrets": secrets_,
    }
    text = json.dumps(reg, indent=2, ensure_ascii=False)
    user = os.environ.get("USERNAME", "")
    if user and user.lower() in text.lower():
        text = re.sub(re.escape(user), "<user>", text, flags=re.I)
    tmp = OUT.with_name(OUT.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, OUT)
    print(f"hardware=1 services={len(containers)} software={len(software)} data={len(reg['data'])} models={len(models)}")


if __name__ == "__main__":
    main()
