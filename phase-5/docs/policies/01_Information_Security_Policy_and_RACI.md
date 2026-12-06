# Sentinel-AI CNI Prototype — Information Security Policy, RACI & Asset Governance
**Covers:** `GV.PO-01`, `A.5.1`, `GV.RR-02`, `A.5.9` | **Version:** `1.0 (Academic CNI Prototype)` | **Review Date:** `2026-12-03`

## 1. Security Policy Statement (`GV.PO-01`, `A.5.1`)
- All Critical National Infrastructure (CNI) monitoring nodes, SIEM telemetry indices, and AI inference pipelines in `D:\Sentinel_AI_Project` enforce authenticated HTTPS (`http.p12` + `elasticsearch-ca.pem`), RBAC credentials stored solely in private `.env` files excluded by `.gitignore`, and mandatory logging across Security, System, Application, and PowerShell channels.
- Prototype Limitation: This policy governs the academic CNI lab environment (`DESKTOP-839O98J` SOC server) and must undergo formal CISO/legal sign-off before enterprise deployment.

## 2. Roles & Responsibilities RACI (`GV.RR-02`)
| Role | SOC / ELK Infrastructure | Network AI (Phases 2–3) | Insider UEBA (Phase 4) | Compliance & Audits (Phase 5–7) |
|---|---|---|---|---|
| **SOC Lead / FYP Admin** | Accountable / Responsible | Consulted | Accountable | Accountable |
| **ML Engineer** | Consulted | Accountable / Responsible | Responsible | Informed |
| **CNI Endpoint Operator** | Informed | Informed | Responsible | Consulted |
| **Internal Auditor** | Informed | Informed | Informed | Responsible (Manual CSV) |

## 3. Asset Management Procedure (`A.5.9`)
- Every tracked asset (Docker services `sentinel-elasticsearch`, `sentinel-logstash`, `sentinel-kibana`, `sentinel-compliance`, `sentinel-dashboard`; CNI endpoint `DESKTOP-839O98J`; frozen ML bundles verified by SHA-256) is inventoried, assigned an owner, and verified automatically via Phase 5 probes and Phase 7 `verify_all_phases.ps1`.
