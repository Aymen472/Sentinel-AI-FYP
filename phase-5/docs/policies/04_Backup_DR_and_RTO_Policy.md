# Sentinel-AI CNI Prototype — Backup, Disaster Recovery & RTO/RPO Policy
**Covers:** `RC.RP-01`, `RC.RP-03`, `RC.RP-05` | **Version:** `1.0 (Academic CNI Prototype)` | **Review Date:** `2026-12-03`

## 1. Recovery Time & Recovery Point Objectives (`RC.RP-03`)
- **RTO (Recovery Time Objective):** `<= 15 minutes` to restore ELK, Compliance (`8002`), and Dashboard (`8080`) containers from existing `phase-1\Sentinel AI\elasticsearch\data` volume via `docker compose up -d`.
- **RPO (Recovery Point Objective):** `<= 24 hours` for indexed SIEM alert state; `0` data loss for frozen ML models preserved on `D:\Sentinel_AI_Project` + `C:` backups.

## 2. Backup System & Restore Testing (`RC.RP-01`, `RC.RP-05`) — *Partially Compliant*
- **Verified in Lab:** `phase-1\Sentinel AI\elasticsearch\data` (`178k+` docs) was cleanly shut down, copied to `D:\Sentinel_AI_Project`, and verified restored with zero index loss; Phase 4 & 5 clean share archives reside in `docs\`.
- **Remaining Gap:** Automated scheduled off-host/cloud Elasticsearch snapshot repository and recurring automated restore drills are pending for production CNI use.
