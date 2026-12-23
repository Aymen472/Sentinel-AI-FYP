# Sentinel-AI CNI Prototype — Backup, Disaster Recovery & RTO/RPO Policy
**Covers:** `PR.DS-11`, `RC.RP-03`, `RC.RP-05` (IDs aligned to the official NIST CSF 2.0 text on 2026-12-14) | **Version:** `1.0 (Academic CNI Prototype)` | **Review Date:** `2026-12-03`

## 1. Recovery Time & Recovery Point Objectives (internal targets)
- **RTO (Recovery Time Objective):** `<= 15 minutes` to restore ELK, Compliance (`8002`), and Dashboard (`8080`) containers from existing `phase-1\Sentinel AI\elasticsearch\data` volume via `docker compose up -d`.
- **RPO (Recovery Point Objective):** `<= 24 hours` for indexed SIEM alert state; `0` data loss for frozen ML models preserved on `D:\Sentinel_AI_Project` + `C:` backups.

## 2. Backups Created, Protected, Maintained & Tested (`PR.DS-11`, ISO `A.8.13`)
- **Daily (13:00, task `Sentinel-AI Daily Backup`):** `scripts/es_backup_job.py backup` snapshots all `sentinel-*` indices, writes a SHA-256 manifest, copies the repository and the 7 frozen model files with pinned hashes to OneDrive, and hashes every copied file. Code and configuration are in Git. Evidence: `docs/evidence/backup_status.json`.
- Both tasks run only while the PC is on and the user is logged on; a missed run starts later. The daily job waits up to 10 minutes for Elasticsearch and is tried again every hour until that day's backup has succeeded. The audit counts backup evidence only while it is at most 3 days old.
- **Known limit:** the OneDrive copy has no extra encryption of its own (OneDrive account protection only). The additive copy is never pruned automatically; the job refuses to leave less than 3 GB free on the OneDrive drive.

## 3. Backup Integrity Verified Before Restoration (`RC.RP-03`)
- `scripts/es_backup_job.py verify` compares every repository file with its SHA-256 manifest and runs Elasticsearch's `_verify_integrity`. Run it before any real restore. The restore drill always runs it first and stops if it fails.
- Frozen Phase 2/4 model artefacts are SHA-256 verified on every Phase 7 run.

## 4. Restore Testing (`RC.RP-05`)
- **Weekly (Sunday 15:00, task `Sentinel-AI Weekly Restore Drill`):** restores every `sentinel-*` index from the latest snapshot under new names, compares document counts, then deletes only those renamed copies. Evidence: `docs/evidence/restore_drill.json` (counts for at most 10 days).
- **Measured 2026-12-19:** 159 indices (654,789 documents) restored in 1,068 s (about 18 minutes) on this PC under load. This is longer than the 15-minute RTO in section 1, which covers a container restart on the existing data volume, not a full restore from snapshot.
- **Limit:** the drill uses the same cluster. A rebuild on a second machine has not been tested.
