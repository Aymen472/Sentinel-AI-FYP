# Sentinel-AI CNI Prototype — Backup, Disaster Recovery & RTO/RPO Policy
**Covers:** `PR.DS-11`, `RC.RP-03`, `RC.RP-05` (IDs aligned to the official NIST CSF 2.0 text on 2026-12-14) | **Version:** `1.0 (Academic CNI Prototype)` | **Review Date:** `2026-12-03`

## 1. Recovery Time & Recovery Point Objectives (internal targets)
- **RTO (Recovery Time Objective):** `<= 15 minutes` to restore ELK, Compliance (`8002`), and Dashboard (`8080`) containers from existing `phase-1\Sentinel AI\elasticsearch\data` volume via `docker compose up -d`.
- **RPO (Recovery Point Objective):** `<= 24 hours` for indexed SIEM alert state; `0` data loss for frozen ML models preserved on `D:\Sentinel_AI_Project` + `C:` backups.

## 2. Backups Created, Protected, Maintained & Tested (`PR.DS-11`) and Restore Testing (`RC.RP-05`) — *Partially Compliant*
- **Verified in Lab:** `phase-1\Sentinel AI\elasticsearch\data` (`178k+` docs) was cleanly shut down, copied to `D:\Sentinel_AI_Project`, and verified restored with zero index loss; Phase 4 & 5 clean share archives reside in `docs\`.
- **Remaining Gap:** Automated scheduled off-host/cloud Elasticsearch snapshot repository and recurring automated restore drills are pending for production CNI use.

## 3. Backup Integrity Verified Before Restoration (`RC.RP-03`) — *Partially Compliant*
- **Implemented:** frozen Phase 2/4 model artefacts are SHA-256 verified against their manifests on every Phase 7 run (`verify_all_phases.ps1`); the ELK data copy (`C:` -> `D:`) was checked by document count after the migration.
- **Remaining Gap:** no checksum/integrity check of Elasticsearch snapshots or volume copies is run **before** a restore; add a pre-restore checksum step and log it.
- *Note:* RTO/RPO targets (section 1) were previously filed under `RC.RP-03`; in NIST CSF 2.0 `RC.RP-03` is about backup integrity, so the targets are now kept as internal recovery targets.
