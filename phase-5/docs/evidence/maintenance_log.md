# Equipment maintenance log (ISO/IEC 27001:2022 A.7.13)

Equipment: the single Sentinel-AI lab laptop (host details in asset_register.json) and the Docker stack on it.
Every entry is a maintenance action that really happened, with the commit or file that shows it. Automated daily facts
(OS servicing, patch age, disk health, Defender signatures) are in host_maintenance.json and are not repeated here.
Rule: add a row for every repair, upgrade, recovery or hardware change; the Phase 5 audit needs a row from the last 90 days.

| Date | Item | Action | Evidence | By |
|---|---|---|---|---|
| 2026-12-16 | Kibana (task manager index) | Recovered after a memory crash: shard backed up, reset, 11 detection rules re-enabled | commit 5917f41; backup D:\Sentinel_AI_Project_backups\kibana_task_manager_shard-20261216 | FYP team with AI assistant |
| 2026-12-16 | Docker Desktop | Stale engine socket repaired with a scripted, non-destructive fix (no factory reset, no volume removal) | scripts/fix_docker_stale_socket.ps1 (commit 5917f41) | FYP team with AI assistant |
| 2026-12-19 | Phase 5 / Phase 6 container images | Rebuilt on digest-pinned python:3.12-slim with newer libraries; critical CVE findings 69 to 24 | commit a52be55; vulnerability_scan.json | FYP team with AI assistant |
| 2026-12-19 | Backup equipment | Daily verified snapshot + weekly restore drill scheduled | commit d2b0c1d; backup_status.json, restore_drill.json | FYP team with AI assistant |
| 2026-12-20 | Laptop system disk | Disk encryption turned on by the owner | disk_encryption.json (local) | Owner |
| 2026-12-21 | Laptop OS | Daily OS servicing and patch-age check added (host_maintenance.json, kept local). Open action recorded for the owner. | host_maintenance.json (local); A.7.13 / ID.RA-01 | FYP team with AI assistant |
| 2026-12-22 | Kibana (task manager index) | Shard corrupted when a Windows sign-out stopped Docker; corrupt files moved to backup, empty shard allocated, all 15 detection rules re-enabled and seen running again | backup D:\Sentinel_AI_Project_backups\kibana_task_manager-20261222 | FYP team with AI assistant |
